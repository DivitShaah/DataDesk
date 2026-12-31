"""Security helpers: credential encryption, SSRF protection, and session rate limiting."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import deque
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken

from services.config import get_setting

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)


class SecurityConfigError(RuntimeError):
    """Raised when server-side encryption configuration is missing or invalid."""


class SSRFValidationError(ValueError):
    """Raised when a remote database host fails SSRF/private-network checks."""


def _load_fernet(encryption_key: str | None = None) -> Fernet:
    raw_key = encryption_key or get_setting("DB_CREDENTIAL_KEY")
    if not raw_key:
        raise SecurityConfigError(
            "Server-side DB_CREDENTIAL_KEY is not configured."
        )
    try:
        return Fernet(raw_key.encode("utf-8"))
    except Exception as exc:
        raise SecurityConfigError(
            "Server-side DB_CREDENTIAL_KEY is invalid."
        ) from exc


def encrypt_secret(plaintext: str, *, encryption_key: str | None = None) -> str:
    """Encrypt a database credential using Fernet symmetric encryption."""
    if not isinstance(plaintext, str) or not plaintext:
        raise ValueError("Secret to encrypt must be a non-empty string.")
    fernet = _load_fernet(encryption_key)
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str, *, encryption_key: str | None = None) -> str:
    """Decrypt a stored database credential using Fernet symmetric encryption."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise ValueError("Encrypted secret must be a non-empty string.")
    fernet = _load_fernet(encryption_key)
    try:
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise SecurityConfigError(
            "Stored database credential could not be decrypted."
        ) from exc


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is loopback, private, link-local, or non-global."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_remote_host_ssrf(
    host: str,
    *,
    resolver: Callable[..., list[tuple[object, ...]]] | None = None,
) -> list[str]:
    """Verify a customer PostgreSQL hostname/IP resolves strictly to public IPs.

    Protects against SSRF to localhost, private VPC/LAN ranges, link-local cloud
    metadata endpoints (e.g., 169.254.169.254), and IPv6 local addresses.
    Returns the resolved public IP addresses as strings.
    """
    cleaned = (host or "").strip().lower().rstrip(".")
    if not cleaned:
        raise SSRFValidationError("Database host is required.")
    if any(ch.isspace() for ch in cleaned) or any(ch in cleaned for ch in ("/", "@", "?", "#")):
        # Always reject whitespace, paths, credentials, query strings, and fragments (even for IPv6 literals).
        raise SSRFValidationError("Enter only a hostname or IP address without a URL or path.")
    if "://" in cleaned:
        raise SSRFValidationError("Enter only a hostname or IP address without a URL or path.")
    if cleaned in BLOCKED_HOSTNAMES or cleaned.endswith(".local") or cleaned.endswith(".internal"):
        raise SSRFValidationError("Connections to local or internal hostnames are not allowed.")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            raise SSRFValidationError(
                "Connections to loopback, private, or link-local IP addresses are not allowed."
            )
        return [str(ip_literal)]

    resolve_fn = resolver or socket.getaddrinfo
    try:
        addr_infos = resolve_fn(cleaned, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise SSRFValidationError(
            "Database hostname could not be resolved."
        ) from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        ip_text = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_text)
        if _is_disallowed_ip(ip_obj):
            raise SSRFValidationError(
                "Database hostname resolves to a disallowed private or internal IP address."
            )
        if ip_text not in resolved_ips:
            resolved_ips.append(ip_text)

    if not resolved_ips:
        raise SSRFValidationError("Database hostname returned no valid public IP addresses.")
    return resolved_ips


def mask_host(host: str) -> str:
    """Return a partially masked hostname safe for logs and summary views."""
    cleaned = (host or "").strip()
    if len(cleaned) <= 7:
        return "***"
    if len(cleaned) <= 10:
        return f"{cleaned[:2]}***{cleaned[-2:]}"
    return f"{cleaned[:3]}***{cleaned[-4:]}"


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter with stale-key eviction."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("max_requests and window_seconds must be positive.")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_evict: float | None = None

    def _evict_stale(self, cutoff: float) -> None:
        stale_keys = [
            k for k, dq in self._events.items()
            if not dq or dq[-1] <= cutoff
        ]
        for k in stale_keys:
            del self._events[k]

    def check_and_consume(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) and record a hit if allowed."""
        current = time.monotonic() if now is None else float(now)
        cutoff = current - self.window_seconds
        with self._lock:
            if (
                self._last_evict is None
                or current - self._last_evict >= self.window_seconds
                or current < self._last_evict
            ):
                self._evict_stale(cutoff)
                self._last_evict = current

            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - current) + 1)
                return False, retry_after

            bucket.append(current)
            return True, 0
