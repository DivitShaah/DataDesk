"""Server-side verified Supabase Auth, profile lookup, and audit/query logging."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from services.config import get_setting

from services.supabase_client import (
    SupabaseConfigError,
    create_anon_client,
    create_service_client,
)

VALID_ROLES = frozenset({"user", "demo", "admin"})
logger = logging.getLogger(__name__)
_SESSION_CACHE_TTL_SECONDS = 15.0
_SESSION_CACHE: dict[str, tuple[float, AuthenticatedUser]] = {}
_SESSION_USER_KEYS: dict[str, set[str]] = {}
_SESSION_CACHE_LOCK = threading.Lock()


def _session_cache_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _evict_session_cache(token: str) -> None:
    if not token:
        return
    key = _session_cache_key(token)
    with _SESSION_CACHE_LOCK:
        entry = _SESSION_CACHE.pop(key, None)
        if entry is not None:
            uid = entry[1].user_id
            keys = _SESSION_USER_KEYS.get(uid)
            if keys is not None:
                keys.discard(key)
                if not keys:
                    _SESSION_USER_KEYS.pop(uid, None)


def evict_user_sessions(user_id: str) -> None:
    """Evict all cached sessions for a user (e.g., on admin disable or role change)."""
    if not user_id:
        return
    with _SESSION_CACHE_LOCK:
        keys = _SESSION_USER_KEYS.pop(str(user_id), None)
        if keys:
            for key in keys:
                _SESSION_CACHE.pop(key, None)


class AuthenticationError(Exception):
    """Raised for user-facing authentication failures without leaking secrets."""


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified server-side user identity and role derived from Supabase + user_profiles."""

    user_id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    email_verified: bool
    access_token: str
    refresh_token: str
    revoked_other_sessions: bool = True


def _safe_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_email(email: str) -> str:
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
        raise AuthenticationError("Please enter a valid email address.")
    return cleaned


def _extract_attr(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def write_audit_log(
    *,
    event_type: str,
    email: str = "",
    user_id: str | None = None,
    tenant_id: str | None = None,
    actor_role: str = "anonymous",
    status: str = "info",
    detail: str = "",
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Best-effort writer for auth_audit_logs using the server-side service role."""
    payload = {
        "user_id": user_id,
        **({"tenant_id": tenant_id} if tenant_id else {}),
        "email": (email or "")[:255],
        "event_type": event_type[:80],
        "actor_role": actor_role if actor_role in (*VALID_ROLES, "anonymous") else "anonymous",
        "status": status if status in ("success", "failure", "info") else "info",
        "detail": (detail or "")[:400],
    }
    try:
        client = service_client_factory()
        client.table("auth_audit_logs").insert(payload).execute()
    except Exception:
        # Never expose DB details or break auth flows if audit insert fails temporarily.
        logger.warning("Could not persist auth_audit_logs event=%s", event_type)


def record_query_log(
    *,
    workspace_type: str,
    status: str,
    question: str,
    generated_sql: str = "",
    row_count: int = 0,
    error_code: str = "",
    user_id: str | None = None,
    connection_id: str | None = None,
    tenant_id: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Best-effort writer for sanitized query_logs (never stores raw result rows)."""
    if workspace_type not in ("public_demo", "presentation_demo", "customer_postgres"):
        return
    if status not in ("ok", "blocked", "sql_error", "api_error", "empty", "rate_limited"):
        return
    payload = {
        "user_id": user_id,
        **({"tenant_id": tenant_id} if tenant_id else {}),
        "workspace_type": workspace_type,
        "connection_id": connection_id,
        "question_preview": (question or "").strip()[:200],
        "generated_sql": (generated_sql or "").strip()[:2000],
        "status": status,
        "row_count": max(0, int(row_count)),
        "error_code": (error_code or "")[:80],
    }
    try:
        client = service_client_factory()
        client.table("query_logs").insert(payload).execute()
    except Exception:
        logger.warning("Could not persist query_logs status=%s", status)


def _fetch_or_create_profile(
    service_client: Any,
    *,
    user_id: str,
    email: str,
    full_name: str,
) -> dict[str, Any]:
    """Fetch authoritative server-side user profile; provision 'user' row if missing."""
    response = (
        service_client.table("user_profiles")
        .select("id, email, full_name, role, is_active")
        .eq("id", user_id)
        .limit(1)
        .execute()
    )
    rows = _extract_attr(response, "data", None) or []
    if rows:
        row = rows[0]
        role = row.get("role", "user")
        if role not in VALID_ROLES:
            role = "user"
        return {
            "id": row.get("id", user_id),
            "email": row.get("email", email),
            "full_name": row.get("full_name", full_name) or full_name,
            "role": role,
            "is_active": bool(row.get("is_active", True)),
        }

    # Fallback profile creation strictly assigns role='user' (never trusting client claims).
    new_profile = {
        "id": user_id,
        "email": email,
        "full_name": full_name,
        "role": "user",
        "is_active": True,
    }
    service_client.table("user_profiles").upsert(new_profile).execute()
    return new_profile


_COMMON_WEAK_PASSWORDS = frozenset({
    "password", "password123", "12345678", "123456789", "qwerty123",
    "admin123", "welcome123", "letmein123", "changeme123", "iloveyou1",
})


def _validate_password_strength(password: str) -> None:
    if not isinstance(password, str) or len(password) < 8:
        raise AuthenticationError("Password must be at least 8 characters long.")
    if len(password) > 256:
        raise AuthenticationError("Password is too long.")
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        raise AuthenticationError("Password must include at least one letter and one number.")
    if password.strip().lower() in _COMMON_WEAK_PASSWORDS:
        raise AuthenticationError("Please choose a stronger, less common password.")


def sign_up(
    email: str,
    password: str,
    full_name: str = "",
    *,
    email_redirect_to: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> dict[str, Any]:
    """Register a new Supabase Auth user (always provisioned as standard 'user' role)."""
    cleaned_email = _normalize_email(email)
    _validate_password_strength(password)

    import re as _re

    cleaned_name = _re.sub(r"[<>\x00-\x1f\x7f]", "", (full_name or "").strip())[:100]
    options: dict[str, Any] = {"data": {"full_name": cleaned_name}}
    if email_redirect_to:
        options["email_redirect_to"] = email_redirect_to
    try:
        anon = anon_client_factory()
        result = anon.auth.sign_up(
            {
                "email": cleaned_email,
                "password": password,
                "options": options,
            }
        )
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Signup failed for %s: %s", cleaned_email, exc.__class__.__name__)
        raise AuthenticationError(
            "Could not complete signup. Please check your details or sign in if you already have an account."
        ) from exc

    user_obj = _extract_attr(result, "user", None)
    session_obj = _extract_attr(result, "session", None)
    user_id = _extract_attr(user_obj, "id", None)
    if not user_id:
        raise AuthenticationError(
            "Account creation did not complete. Please verify your details and try again."
        )
    identities = _extract_attr(user_obj, "identities", None)
    if isinstance(identities, list) and len(identities) == 0:
        raise AuthenticationError(
            "An account with this email already exists. Kindly sign in instead."
        )

    # Best-effort sync of user_profiles + signup audit event if trigger didn't run in a test mock.
    try:
        svc = service_client_factory()
        _fetch_or_create_profile(
            svc,
            user_id=str(user_id),
            email=cleaned_email,
            full_name=cleaned_name,
        )
    except Exception:
        logger.warning("Could not verify profile after signup for user_id=%s", user_id)

    write_audit_log(
        event_type="signup_requested",
        email=cleaned_email,
        user_id=str(user_id),
        actor_role="user",
        status="success",
        detail="User signed up; email verification may be required depending on project settings",
        service_client_factory=service_client_factory,
    )

    authenticated_user: AuthenticatedUser | None = None
    if session_obj is not None:
        access_token = _extract_attr(session_obj, "access_token", "")
        refresh_token = _extract_attr(session_obj, "refresh_token", "")
        if access_token:
            authenticated_user = verify_session(
                access_token,
                refresh_token=refresh_token,
                anon_client_factory=anon_client_factory,
                service_client_factory=service_client_factory,
            )

    return {
        "requires_email_verification": session_obj is None,
        "user": authenticated_user,
        "user_id": str(user_id),
        "email": cleaned_email,
    }


def login(
    email: str,
    password: str,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Authenticate credentials via Supabase Auth and verify server-side profile."""
    cleaned_email = _normalize_email(email)
    if not password:
        raise AuthenticationError("Password is required.")

    try:
        anon = anon_client_factory()
        result = anon.auth.sign_in_with_password(
            {"email": cleaned_email, "password": password}
        )
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Login failed for %s: %s", cleaned_email, exc.__class__.__name__)
        write_audit_log(
            event_type="login_failed",
            email=cleaned_email,
            actor_role="anonymous",
            status="failure",
            detail="Invalid credentials or unverified email",
            service_client_factory=service_client_factory,
        )
        raise AuthenticationError(
            "Invalid email or password, or your email address is not verified yet."
        ) from exc

    session_obj = _extract_attr(result, "session", None)
    access_token = _extract_attr(session_obj, "access_token", None)
    refresh_token = _extract_attr(session_obj, "refresh_token", "") or ""
    if not access_token:
        write_audit_log(
            event_type="login_failed",
            email=cleaned_email,
            actor_role="anonymous",
            status="failure",
            detail="No session token returned by Supabase Auth",
            service_client_factory=service_client_factory,
        )
        raise AuthenticationError("Login did not return an active session.")

    user = verify_session(
        access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )

    try:
        svc = service_client_factory()
        svc.table("user_profiles").update({"last_login_at": _safe_utc_now_iso()}).eq(
            "id", user.user_id
        ).execute()
    except Exception:
        logger.warning("Failed updating last_login_at for user_id=%s", user.user_id)

    write_audit_log(
        event_type="login_success",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="success",
        detail=f"Authenticated as role={user.role}",
        service_client_factory=service_client_factory,
    )
    return user


def verify_session(
    access_token: str,
    *,
    refresh_token: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Validate JWT server-side via Supabase Auth and load authoritative profile/role."""
    if not access_token or not isinstance(access_token, str):
        raise AuthenticationError("Your session has expired. Please log in again.")

    use_cache = (
        anon_client_factory is create_anon_client
        and service_client_factory is create_service_client
    )
    cache_key = _session_cache_key(access_token)
    if use_cache:
        with _SESSION_CACHE_LOCK:
            cached = _SESSION_CACHE.get(cache_key)
            if cached and cached[0] > time.monotonic():
                return cached[1]

    anon = anon_client_factory()
    current_access = access_token
    current_refresh = refresh_token or ""
    user_obj = None

    try:
        user_resp = anon.auth.get_user(current_access)
        user_obj = _extract_attr(user_resp, "user", None)
    except Exception:
        user_obj = None

    if user_obj is None and current_refresh:
        try:
            refreshed = anon.auth.refresh_session(current_refresh)
            session_obj = _extract_attr(refreshed, "session", None)
            new_access = _extract_attr(session_obj, "access_token", "")
            new_refresh = _extract_attr(session_obj, "refresh_token", current_refresh)
            if new_access:
                current_access = new_access
                current_refresh = new_refresh or current_refresh
                user_resp = anon.auth.get_user(current_access)
                user_obj = _extract_attr(user_resp, "user", None)
        except Exception:
            user_obj = None

    user_id = _extract_attr(user_obj, "id", None)
    if not user_id:
        raise AuthenticationError("Your session is invalid or expired. Please log in again.")

    user_email = str(_extract_attr(user_obj, "email", "") or "").lower()
    metadata = _extract_attr(user_obj, "user_metadata", {}) or {}
    full_name = str(_extract_attr(metadata, "full_name", "") or "")
    email_verified = bool(_extract_attr(user_obj, "email_confirmed_at", None))

    svc = service_client_factory()
    profile = _fetch_or_create_profile(
        svc,
        user_id=str(user_id),
        email=user_email,
        full_name=full_name,
    )

    if not profile["is_active"]:
        write_audit_log(
            event_type="login_failed",
            email=profile["email"],
            user_id=str(user_id),
            actor_role=profile["role"],
            status="failure",
            detail="Inactive account attempted access",
            service_client_factory=service_client_factory,
        )
        raise AuthenticationError(
            "This account has been disabled by an administrator."
        )

    user_obj_out = AuthenticatedUser(
        user_id=str(user_id),
        email=str(profile["email"]),
        full_name=str(profile["full_name"]),
        role=str(profile["role"]),
        is_active=True,
        email_verified=email_verified,
        access_token=current_access,
        refresh_token=current_refresh,
    )
    if use_cache:
        store_key = _session_cache_key(current_access)
        with _SESSION_CACHE_LOCK:
            if len(_SESSION_CACHE) > 512:
                _SESSION_CACHE.clear()
                _SESSION_USER_KEYS.clear()
            if store_key != cache_key:
                # Drop any stale entry under the replaced/expired input token hash.
                old_entry = _SESSION_CACHE.pop(cache_key, None)
                if old_entry is not None:
                    old_keys = _SESSION_USER_KEYS.get(old_entry[1].user_id)
                    if old_keys is not None:
                        old_keys.discard(cache_key)
                        if not old_keys:
                            _SESSION_USER_KEYS.pop(old_entry[1].user_id, None)
            _SESSION_CACHE[store_key] = (
                time.monotonic() + _SESSION_CACHE_TTL_SECONDS,
                user_obj_out,
            )
            _SESSION_USER_KEYS.setdefault(user_obj_out.user_id, set()).add(store_key)
    return user_obj_out


def logout(
    user: AuthenticatedUser | None,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Sign out the current session, revoke tokens in Supabase Auth, and write an audit log."""
    if user is None:
        return
    _evict_session_cache(user.access_token)
    if user.access_token:
        supabase_url = (get_setting("SUPABASE_URL") or "").rstrip("/")
        anon_key = get_setting("SUPABASE_ANON_KEY") or ""
        if supabase_url and anon_key:
            try:
                req = urllib.request.Request(
                    f"{supabase_url}/auth/v1/logout?scope=local",
                    data=b"",
                    method="POST",
                    headers={
                        "Authorization": f"Bearer {user.access_token}",
                        "apikey": anon_key,
                    },
                )
                with urllib.request.urlopen(req, timeout=5):
                    pass
            except Exception:
                logger.debug("Supabase HTTP logout revocation raised non-fatal error")
    try:
        anon = anon_client_factory()
        anon.auth.sign_out()
    except Exception:
        logger.debug("Supabase client sign_out raised non-fatal error")

    write_audit_log(
        event_type="logout",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="info",
        detail="User signed out",
        service_client_factory=service_client_factory,
    )


def request_password_reset(
    email: str,
    *,
    redirect_to: str | None = None,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Send a password reset email via Supabase Auth and log the request."""
    cleaned_email = _normalize_email(email)
    try:
        anon = anon_client_factory()
        options = {"redirect_to": redirect_to} if redirect_to else {}
        anon.auth.reset_password_for_email(cleaned_email, options)
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Password reset failed: %s", exc.__class__.__name__)
        raise AuthenticationError(
            "Could not send password reset email right now."
        ) from exc

    write_audit_log(
        event_type="password_reset_requested",
        email=cleaned_email,
        actor_role="anonymous",
        status="info",
        detail="Password reset email triggered",
        service_client_factory=service_client_factory,
    )


def complete_password_reset_with_token_hash(
    token_hash: str,
    new_password: str,
    *,
    otp_type: str = "recovery",
    anon_client_factory: Callable[[], Any] | None = None,
    service_client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Verify a one-time recovery token_hash and update only that recovery user's password."""
    _validate_password_strength(new_password)
    cleaned_token = (token_hash or "").strip()
    if not cleaned_token:
        raise AuthenticationError("Reset link is missing or invalid. Please request a new reset link.")
    cleaned_type = (otp_type or "recovery").strip().lower()
    if cleaned_type != "recovery":
        raise AuthenticationError("Invalid password reset link type.")

    anon_factory = anon_client_factory or create_anon_client
    svc_factory = service_client_factory or create_service_client
    try:
        anon = anon_factory()
        verify_resp = anon.auth.verify_otp({"token_hash": cleaned_token, "type": "recovery"})
        session_obj = _extract_attr(verify_resp, "session", None)
        user_obj = _extract_attr(verify_resp, "user", None) or _extract_attr(session_obj, "user", None)
        rec_access = str(_extract_attr(session_obj, "access_token", "") or "")
        rec_refresh = str(_extract_attr(session_obj, "refresh_token", "") or "")
        rec_user_id = str(_extract_attr(user_obj, "id", "") or "")
        rec_email = str(_extract_attr(user_obj, "email", "") or "").lower()
        if not rec_user_id or not rec_access:
            raise AuthenticationError("Reset link is invalid or expired. Please request a new reset link.")
        try:
            anon.auth.set_session(rec_access, rec_refresh)
        except Exception:
            pass
        anon.auth.update_user({"password": new_password})
        revoked_other_sessions = False
        try:
            anon.auth.sign_out({"scope": "others"})
            revoked_other_sessions = True
        except Exception:
            revoked_other_sessions = False
    except SupabaseConfigError:
        raise
    except AuthenticationError:
        raise
    except Exception as exc:
        logger.warning("Recovery token_hash password reset failed: %s", exc.__class__.__name__)
        raise AuthenticationError("Reset link is invalid or expired. Please request a new reset link.") from exc

    evict_user_sessions(rec_user_id)
    write_audit_log(
        event_type="password_reset_completed",
        email=rec_email,
        user_id=rec_user_id,
        actor_role="user",
        status="success",
        detail=f"Password reset via recovery token_hash (other_sessions_revoked={revoked_other_sessions})",
        service_client_factory=svc_factory,
    )
    return {
        "user_id": rec_user_id,
        "email": rec_email,
        "revoked_other_sessions": revoked_other_sessions,
    }


def confirm_signup_with_token_hash(
    token_hash: str,
    *,
    otp_type: str = "signup",
    anon_client_factory: Callable[[], Any] | None = None,
    service_client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Verify an email confirmation token_hash without establishing or replacing any browser session."""
    cleaned_token = (token_hash or "").strip()
    if not cleaned_token:
        raise AuthenticationError("Confirmation link is missing or invalid.")
    cleaned_type = (otp_type or "email").strip().lower()
    if cleaned_type not in ("signup", "email"):
        raise AuthenticationError("Invalid email confirmation link type.")

    anon_factory = anon_client_factory or create_anon_client
    svc_factory = service_client_factory or create_service_client
    try:
        anon = anon_factory()
        verify_resp = anon.auth.verify_otp({"token_hash": cleaned_token, "type": cleaned_type})
        session_obj = _extract_attr(verify_resp, "session", None)
        user_obj = _extract_attr(verify_resp, "user", None) or _extract_attr(session_obj, "user", None)
        user_id = str(_extract_attr(user_obj, "id", "") or "")
        email = str(_extract_attr(user_obj, "email", "") or "").lower()
        if not user_id and not email:
            raise AuthenticationError("Confirmation link is invalid or expired.")
    except SupabaseConfigError:
        raise
    except AuthenticationError:
        raise
    except Exception as exc:
        logger.warning("Signup token_hash confirmation failed: %s", exc.__class__.__name__)
        raise AuthenticationError("Confirmation link is invalid or expired.") from exc

    write_audit_log(
        event_type="email_confirmed",
        email=email,
        user_id=user_id or None,
        actor_role="user",
        status="success",
        detail=f"Email confirmed via token_hash (type={cleaned_type})",
        service_client_factory=svc_factory,
    )
    return {
        "status": "ok",
        "email": email,
        "message": "Email confirmed! You can now sign in with your email and password.",
    }


def resend_signup_confirmation(
    email: str,
    *,
    redirect_to: str = "",
    anon_client_factory: Callable[[], Any] | None = None,
    service_client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Resend a signup confirmation email without enumerating account existence."""
    cleaned_email = _normalize_email(email)
    anon_factory = anon_client_factory or create_anon_client
    svc_factory = service_client_factory or create_service_client
    try:
        anon = anon_factory()
        payload: dict[str, Any] = {"type": "signup", "email": cleaned_email}
        if redirect_to:
            payload["options"] = {"email_redirect_to": redirect_to}
        anon.auth.resend(payload)
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Resend signup confirmation failed: %s", exc.__class__.__name__)

    write_audit_log(
        event_type="signup_confirmation_resent",
        email=cleaned_email,
        actor_role="anonymous",
        status="info",
        detail="Signup confirmation resend requested",
        service_client_factory=svc_factory,
    )
    return {
        "status": "ok",
        "message": "If an unconfirmed account exists for that email, a new confirmation link has been sent.",
    }


def _is_oauth_only_user(anon_client: Any, access_token: str) -> bool:
    """Return True only when Supabase reports OAuth-only identities without an email/password provider."""
    try:
        user_resp = anon_client.auth.get_user(access_token)
        user_obj = _extract_attr(user_resp, "user", None)
        app_meta = _extract_attr(user_obj, "app_metadata", {}) or {}
        providers = _extract_attr(app_meta, "providers", None)
        if isinstance(providers, (list, tuple, set)):
            normalized = {str(p).strip().lower() for p in providers if str(p).strip()}
            return bool(normalized) and "email" not in normalized
        single_provider = str(_extract_attr(app_meta, "provider", "") or "").strip().lower()
        return bool(single_provider) and single_provider != "email"
    except Exception:
        return False


def update_user_password(
    access_token: str,
    new_password: str,
    *,
    refresh_token: str = "",
    current_password: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Update the authenticated user's password after re-auth and best-effort revoke other sessions."""
    _validate_password_strength(new_password)

    user = verify_session(
        access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    try:
        anon = anon_client_factory()
        cleaned_current = current_password or ""
        if cleaned_current:
            try:
                reauth_client = anon_client_factory()
                reauth_client.auth.sign_in_with_password({"email": user.email, "password": cleaned_current})
            except Exception as exc:
                raise AuthenticationError("Current password is incorrect.") from exc
        else:
            if not _is_oauth_only_user(anon, user.access_token):
                raise AuthenticationError("Current password is required to change your password.")
            auth_age = _jwt_auth_age_seconds(user.access_token)
            if auth_age is None or auth_age > 600:
                raise AuthenticationError(
                    "Please sign in with Google again before setting a password."
                )

        if user.access_token and user.refresh_token:
            anon.auth.set_session(user.access_token, user.refresh_token)
        elif user.access_token:
            anon.auth.set_session(user.access_token, "")
        anon.auth.update_user({"password": new_password})
        revoked_other_sessions = False
        try:
            anon.auth.sign_out({"scope": "others"})
            revoked_other_sessions = True
        except Exception:
            revoked_other_sessions = False
    except SupabaseConfigError:
        raise
    except AuthenticationError:
        raise
    except Exception as exc:
        logger.warning("Password update failed: %s", exc.__class__.__name__)
        raise AuthenticationError("Could not update password right now.") from exc

    evict_user_sessions(user.user_id)
    write_audit_log(
        event_type="password_updated",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="success",
        detail=f"User updated account password (other_sessions_revoked={revoked_other_sessions})",
        service_client_factory=service_client_factory,
    )
    return AuthenticatedUser(
        user_id=user.user_id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        email_verified=user.email_verified,
        access_token=user.access_token,
        refresh_token=user.refresh_token,
        revoked_other_sessions=revoked_other_sessions,
    )


def _jwt_auth_age_seconds(access_token: str) -> float | None:
    """Decode unverified JWT payload claims (iat/auth_time) for freshness checks after server verification."""
    import base64
    import time

    parts = (access_token or "").split(".")
    if len(parts) < 2:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        issued = claims.get("auth_time") or claims.get("iat")
        if isinstance(issued, (int, float)):
            return max(0.0, time.time() - float(issued))
    except Exception:
        return None
    return None


def delete_user_account(
    access_token: str,
    *,
    refresh_token: str = "",
    confirmation: str = "",
    current_password: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Re-authenticate, preserve tenant data, clean solo datasets, and delete the user."""
    if (confirmation or "").strip() != "DELETE":
        raise AuthenticationError("Type DELETE to confirm account deletion.")

    user = verify_session(
        access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )

    if current_password:
        try:
            anon = anon_client_factory()
            anon.auth.sign_in_with_password({"email": user.email, "password": current_password})
        except SupabaseConfigError:
            raise
        except Exception as exc:
            raise AuthenticationError("Current password is incorrect.") from exc
    else:
        age = _jwt_auth_age_seconds(user.access_token)
        if age is None or age > 600:
            raise AuthenticationError(
                "Please enter your current password or sign in again within the last 10 minutes before deleting your account."
            )

    svc = service_client_factory()
    # Prefer atomic, row-locked Postgres RPC handover when available; fall back to idempotent Python handover.
    used_rpc = False
    rpc_fn = getattr(svc, "rpc", None)
    if callable(rpc_fn):
        try:
            rpc_call = rpc_fn("handover_user_tenant_resources", {"p_user_id": user.user_id})
            if hasattr(rpc_call, "execute"):
                rpc_call.execute()
                used_rpc = True
        except Exception as exc:
            msg = str(exc)
            if "LAST_ACTIVE_ADMIN:" in msg:
                t_name = msg.split("LAST_ACTIVE_ADMIN:", 1)[1].strip().splitlines()[0] or "your company"
                raise AuthenticationError(
                    f"Cannot delete account: you are the last active admin for '{t_name}'. Transfer admin ownership first."
                ) from exc
            # If RPC is not deployed yet (or mock returns non-RPC), fall through to Python handover.
            if "handover_user_tenant_resources" not in msg and "PGRST202" not in msg and "42883" not in msg:
                logger.warning("Atomic handover RPC failed for %s: %s", user.user_id, exc.__class__.__name__)
                raise AuthenticationError("Could not preserve shared company data; account deletion aborted.") from exc

    if not used_rpc:
        # Check active company memberships: block last active admin & find successors for tenant-owned rows.
        try:
            mem_resp = (
                svc.table("tenant_memberships")
                .select("tenant_id, is_active, tenant_roles(is_admin), tenants(name)")
                .eq("user_id", user.user_id)
                .eq("is_active", True)
                .execute()
            )
            memberships = getattr(mem_resp, "data", None) or []
        except Exception as exc:
            logger.warning("Membership check failed during account deletion: %s", exc.__class__.__name__)
            raise AuthenticationError("Could not verify company memberships before deletion.") from exc

        tenant_successors: dict[str, str | None] = {}
        for m in memberships:
            tid = str(m.get("tenant_id") or "")
            if not tid:
                continue
            role_info = m.get("tenant_roles") or {}
            is_admin = bool(role_info.get("is_admin")) if isinstance(role_info, dict) else False
            t_info = m.get("tenants") or {}
            t_name = str(t_info.get("name") or "your company") if isinstance(t_info, dict) else "your company"
            try:
                all_mems = (
                    svc.table("tenant_memberships")
                    .select("user_id, is_active, tenant_roles(is_admin)")
                    .eq("tenant_id", tid)
                    .eq("is_active", True)
                    .execute()
                )
                peers = getattr(all_mems, "data", None) or []
            except Exception as exc:
                raise AuthenticationError("Could not verify company admins before deletion.") from exc
            other_admins = [
                str(p.get("user_id"))
                for p in peers
                if str(p.get("user_id") or "") != user.user_id
                and isinstance(p.get("tenant_roles"), dict)
                and p["tenant_roles"].get("is_admin")
            ]
            if is_admin and not other_admins:
                raise AuthenticationError(
                    f"Cannot delete account: you are the last active admin for '{t_name}'. Transfer admin ownership first."
                )
            tenant_successors[tid] = other_admins[0] if other_admins else None

        # Preserve/reassign tenant-owned connections, dashboards, and widgets before user deletion.
        # Each UPDATE is scoped to user_id=user.user_id so retrying after a partial failure is idempotent.
        for tid, successor_id in tenant_successors.items():
            for tbl in ("user_connections", "dashboards", "dashboard_widgets"):
                try:
                    svc.table(tbl).update({"user_id": successor_id}).eq("tenant_id", tid).eq("user_id", user.user_id).execute()
                except Exception as exc:
                    logger.warning("Failed to reassign %s for tenant %s: %s", tbl, tid, exc.__class__.__name__)
                    raise AuthenticationError("Could not preserve shared company data; account deletion aborted.") from exc

    # Clean up solo uploaded datasets before removing the user.
    try:
        from services.dataset_service import delete_all_user_datasets

        delete_all_user_datasets(user.user_id)
    except Exception as exc:
        logger.warning("Solo dataset cleanup failed for %s: %s", user.user_id, exc.__class__.__name__)
        raise AuthenticationError("Could not clean up uploaded dataset files; account deletion aborted.") from exc

    try:
        svc.auth.admin.delete_user(user.user_id)
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Account deletion failed for %s: %s", user.user_id, exc.__class__.__name__)
        raise AuthenticationError("Could not delete account right now.") from exc

    evict_user_sessions(user.user_id)
    write_audit_log(
        event_type="account_deleted",
        email=user.email,
        user_id=None,
        actor_role=user.role,
        status="info",
        detail="User deleted their account",
        service_client_factory=service_client_factory,
    )


def _check_supabase_provider_enabled(provider: str) -> bool | None:
    """Best-effort check of Supabase /auth/v1/settings external provider flags."""
    url = (get_setting("SUPABASE_URL") or "").strip().rstrip("/")
    anon_key = (get_setting("SUPABASE_ANON_KEY") or "").strip()
    if not url or not anon_key:
        return None
    try:
        req = urllib.request.Request(
            f"{url}/auth/v1/settings",
            headers={"apikey": anon_key},
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        external = payload.get("external") or {}
        if provider in external:
            return bool(external[provider])
    except Exception:
        return None
    return None


def get_oauth_flow(
    provider: str,
    *,
    redirect_to: str,
    anon_client_factory: Callable[[], Any] = create_anon_client,
) -> tuple[str, str]:
    """Return (oauth_url, pkce_code_verifier) for Google or Apple sign-in."""
    norm = (provider or "").strip().lower()
    if norm not in ("google", "apple"):
        raise AuthenticationError("Unsupported OAuth provider. Choose Google or Apple.")
    enabled = _check_supabase_provider_enabled(norm)
    if enabled is False:
        raise AuthenticationError(
            f"{norm.title()} sign-in is not enabled in Supabase Auth yet. "
            f"Enable {norm.title()} in Supabase Dashboard -> Authentication -> Sign In / Providers."
        )
    try:
        anon = anon_client_factory()
        resp = anon.auth.sign_in_with_oauth(
            {"provider": norm, "options": {"redirect_to": redirect_to}}
        )
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("OAuth URL generation failed for %s: %s", norm, exc.__class__.__name__)
        raise AuthenticationError(
            f"Could not start {norm.title()} sign-in. Ensure {norm.title()} provider is enabled in Supabase Auth."
        ) from exc
    url = _extract_attr(resp, "url", "")
    if not url:
        raise AuthenticationError(f"Supabase did not return a {norm.title()} sign-in URL.")
    code_verifier = ""
    try:
        storage = getattr(anon.auth, "_storage", None)
        storage_key = getattr(anon.auth, "_storage_key", "supabase.auth.token")
        if storage is not None:
            raw_v = storage.get_item(f"{storage_key}-code-verifier")
            if raw_v:
                code_verifier = str(raw_v).partition("/")[0]
    except Exception:
        code_verifier = ""
    return str(url), code_verifier


def get_oauth_url(
    provider: str,
    *,
    redirect_to: str,
    anon_client_factory: Callable[[], Any] = create_anon_client,
) -> str:
    """Return the Supabase OAuth authorization URL for Google or Apple sign-in."""
    url, _ = get_oauth_flow(
        provider,
        redirect_to=redirect_to,
        anon_client_factory=anon_client_factory,
    )
    return url


def exchange_oauth_code(
    auth_code: str,
    *,
    code_verifier: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Exchange a Supabase OAuth PKCE code for a verified server-side user session."""
    if not auth_code or not isinstance(auth_code, str):
        raise AuthenticationError("Missing OAuth authorization code.")
    try:
        anon = anon_client_factory()
        params: dict[str, Any] = {"auth_code": auth_code}
        if code_verifier:
            params["code_verifier"] = code_verifier
        result = anon.auth.exchange_code_for_session(params)
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("OAuth code exchange failed: %s", exc.__class__.__name__)
        raise AuthenticationError("OAuth sign-in could not be completed. Please try again.") from exc

    session_obj = _extract_attr(result, "session", None)
    access_token = _extract_attr(session_obj, "access_token", "")
    refresh_token = _extract_attr(session_obj, "refresh_token", "")
    if not access_token:
        raise AuthenticationError("OAuth session did not include an access token.")

    user = verify_session(
        access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    write_audit_log(
        event_type="oauth_login_success",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="success",
        detail=f"OAuth authenticated as role={user.role}",
        service_client_factory=service_client_factory,
    )
    return user
