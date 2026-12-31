"""Encrypted BYOK AI key storage helpers and global log-redaction filter."""

from __future__ import annotations

import logging
import re
from cryptography.fernet import Fernet, InvalidToken

from services.config import get_setting

_REDACTED = "[REDACTED_API_KEY]"

# Common provider key formats + Bearer headers
_KEY_PATTERNS = (
    re.compile(r"\bgsk_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bpplx-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._+/=-]{16,}"),
    re.compile(r"(?i)(x-(?:goog-)?api-key['\"\s:=]+)[A-Za-z0-9._+/=-]{12,}"),
)

_SENSITIVE_ENV_VARS = (
    "AI_KEY_MASTER_KEY",
    *(f"AI_KEY_MASTER_KEY_V{v}" for v in range(2, 10)),
    "GROQ_API_KEY",
    "GEMINI_API_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "DB_CREDENTIAL_KEY",
)


class AIKeyCryptoError(RuntimeError):
    """Raised when AI_KEY_MASTER_KEY is missing, invalid, or decryption fails."""


def _load_master_fernet(key_version: int = 1) -> Fernet:
    """Load the Fernet cipher for the requested key_version from env only."""
    if key_version < 1:
        raise AIKeyCryptoError("key_version must be >= 1.")
    env_name = "AI_KEY_MASTER_KEY" if key_version == 1 else f"AI_KEY_MASTER_KEY_V{key_version}"
    raw_key = (get_setting(env_name) or "").strip()
    if not raw_key:
        raise AIKeyCryptoError(
            f"{env_name} is required in the environment to encrypt or decrypt AI API keys."
        )
    try:
        return Fernet(raw_key.encode("utf-8"))
    except Exception as exc:
        raise AIKeyCryptoError(f"{env_name} is not a valid Fernet key.") from exc


def get_active_key_version() -> int:
    """Return the highest configured AI_KEY_MASTER_KEY version in the environment."""
    version = 1
    for candidate in range(2, 10):
        if (get_setting(f"AI_KEY_MASTER_KEY_V{candidate}") or "").strip():
            version = candidate
    return version


def encrypt_ai_api_key(plaintext: str, *, key_version: int | None = None) -> tuple[str, int, str]:
    """Encrypt a tenant AI API key with Fernet and return (ciphertext, key_version, last4)."""
    cleaned = (plaintext or "").strip()
    if len(cleaned) < 8:
        raise ValueError("API key is too short to be valid.")
    ver = get_active_key_version() if key_version is None else key_version
    fernet = _load_master_fernet(ver)
    token = fernet.encrypt(cleaned.encode("utf-8")).decode("utf-8")
    last4 = cleaned[-4:]
    return token, ver, last4


def decrypt_ai_api_key(ciphertext: str, *, key_version: int = 1) -> str:
    """Decrypt a stored tenant AI API key using the recorded key_version."""
    if not ciphertext:
        raise AIKeyCryptoError("Encrypted API key is empty.")
    fernet = _load_master_fernet(key_version)
    try:
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise AIKeyCryptoError("Could not decrypt stored AI API key.") from exc


def mask_api_key_last4(last4: str) -> str:
    """Format a safe masked representation showing at most the last 4 characters."""
    clean = (last4 or "").strip()[-4:]
    if not clean:
        return "••••"
    return f"••••{clean}"


def redact_secrets(text: str) -> str:
    """Scrub known secret env values and common API key patterns from text."""
    if not text:
        return text
    sanitized = str(text)
    for env_name in _SENSITIVE_ENV_VARS:
        val = (get_setting(env_name) or "").strip()
        if val and len(val) >= 8 and val in sanitized:
            sanitized = sanitized.replace(val, _REDACTED)
    for pattern in _KEY_PATTERNS:
        if pattern.groups:
            sanitized = pattern.sub(rf"\1{_REDACTED}", sanitized)
        else:
            sanitized = pattern.sub(_REDACTED, sanitized)
    return sanitized


def _sanitize_exception(
    exc: BaseException, seen: dict[int, tuple[BaseException, bool]]
) -> tuple[BaseException, bool]:
    """Recursively redact secrets from an exception, its __notes__, __cause__, and __context__."""
    exc_id = id(exc)
    if exc_id in seen:
        return seen[exc_id]
    seen[exc_id] = (exc, False)

    raw_exc = str(exc)
    msg = redact_secrets(raw_exc)
    scrubbed_args = tuple(redact_secrets(a) if isinstance(a, str) else a for a in exc.args)
    self_changed = msg != raw_exc or scrubbed_args != exc.args

    notes = getattr(exc, "__notes__", None)
    new_notes = None
    notes_changed = False
    if isinstance(notes, list):
        new_notes = [redact_secrets(n) if isinstance(n, str) else n for n in notes]
        notes_changed = new_notes != notes

    cause = exc.__cause__
    new_cause = cause
    cause_changed = False
    if cause is not None:
        new_cause, cause_changed = _sanitize_exception(cause, seen)

    context = exc.__context__
    new_context = context
    context_changed = False
    if context is not None:
        if context is cause:
            new_context = new_cause
            context_changed = cause_changed
        else:
            new_context, context_changed = _sanitize_exception(context, seen)

    if not (self_changed or notes_changed or cause_changed or context_changed):
        result = (exc, False)
        seen[exc_id] = result
        return result

    try:
        redacted_exc = exc.__class__(msg)
    except Exception:
        redacted_exc = RuntimeError(f"{exc.__class__.__name__}: {msg}")
    redacted_exc.__traceback__ = exc.__traceback__
    redacted_exc.__cause__ = new_cause
    redacted_exc.__context__ = new_context
    redacted_exc.__suppress_context__ = exc.__suppress_context__
    if new_notes is not None:
        redacted_exc.__notes__ = new_notes
    result = (redacted_exc, True)
    seen[exc_id] = result
    return result


class ApiKeyRedactionFilter(logging.Filter):
    """Logging filter that strips API keys and master keys from all log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            scrubbed = redact_secrets(rendered)
            if scrubbed != rendered:
                record.msg = scrubbed
                record.args = ()
            if record.exc_info and record.exc_info[1] is not None:
                redacted_exc, changed = _sanitize_exception(record.exc_info[1], {})
                if changed:
                    record.exc_info = (redacted_exc.__class__, redacted_exc, record.exc_info[2])
                    record.exc_text = None
            if record.exc_text:
                record.exc_text = redact_secrets(record.exc_text)
        except Exception:
            pass
        return True


def install_log_redaction() -> None:
    """Attach ApiKeyRedactionFilter to the root logger (idempotent)."""
    root = logging.getLogger()
    for existing in root.filters:
        if isinstance(existing, ApiKeyRedactionFilter):
            return
    root.addFilter(ApiKeyRedactionFilter())


install_log_redaction()
