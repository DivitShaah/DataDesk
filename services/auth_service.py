"""Server-side verified Supabase Auth, profile lookup, and audit/query logging."""

from __future__ import annotations

import contextlib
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
_SESSION_CACHE_EPOCH = 0
_SESSION_CACHE_LOCK = threading.Lock()


def _session_cache_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _evict_session_cache(token: str) -> None:
    if not token:
        return
    global _SESSION_CACHE_EPOCH
    key = _session_cache_key(token)
    with _SESSION_CACHE_LOCK:
        _SESSION_CACHE_EPOCH += 1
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
    global _SESSION_CACHE_EPOCH
    with _SESSION_CACHE_LOCK:
        _SESSION_CACHE_EPOCH += 1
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


def _safe_utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_email(email: str) -> str:
    cleaned = (email or "").strip().lower()
    parts = cleaned.split("@")
    if (
        len(parts) != 2
        or any(ch.isspace() for ch in cleaned)
        or not parts[0]
        or not parts[1]
        or "." not in parts[1]
        or parts[1].startswith(".")
        or parts[1].endswith(".")
        or ".." in parts[1]
    ):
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
    if not password or not password.strip() or len(password) < 8:
        raise AuthenticationError("Password must be at least 8 characters long.")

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
        logger.warning("Signup failed: %s", exc.__class__.__name__)
        raise AuthenticationError(
            "Account creation failed. Verify your email/password or check whether the email is already registered."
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
        # Return a generic verification-required response so existing emails cannot be enumerated.
        return {
            "requires_email_verification": True,
            "user": None,
            "user_id": "",
            "email": cleaned_email,
        }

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
        logger.warning("Login failed: %s", exc.__class__.__name__)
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
    start_epoch = 0
    if use_cache:
        with _SESSION_CACHE_LOCK:
            cached = _SESSION_CACHE.get(cache_key)
            if cached and cached[0] > time.monotonic():
                return cached[1]
            start_epoch = _SESSION_CACHE_EPOCH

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
            if _SESSION_CACHE_EPOCH != start_epoch:
                return user_obj_out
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


_RECENT_REAUTH_WINDOW_SECONDS = 600


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_recent_oauth_only_signin(
    user_obj: Any, *, max_age_seconds: int = _RECENT_REAUTH_WINDOW_SECONDS
) -> bool:
    """Return True if the user is OAuth-only (no email/password identity) and signed in recently."""
    identities = _extract_attr(user_obj, "identities", None)
    providers: set[str] = set()
    if isinstance(identities, list):
        for ident in identities:
            prov = str(_extract_attr(ident, "provider", "") or "").strip().lower()
            if prov:
                providers.add(prov)
    if not providers:
        app_meta = _extract_attr(user_obj, "app_metadata", None) or {}
        raw_provs = _extract_attr(app_meta, "providers", None)
        if isinstance(raw_provs, list):
            providers = {str(p).strip().lower() for p in raw_provs if str(p).strip()}
        else:
            single = str(_extract_attr(app_meta, "provider", "") or "").strip().lower()
            if single:
                providers.add(single)
    if not providers or "email" in providers or not (providers & {"google", "apple"}):
        return False
    last_sign_in = _parse_iso_utc(_extract_attr(user_obj, "last_sign_in_at", None))
    if last_sign_in is None:
        return False
    age = (datetime.now(timezone.utc) - last_sign_in).total_seconds()
    return -30 <= age <= max_age_seconds


def _verify_reauth(
    user: AuthenticatedUser,
    current_password: str,
    *,
    anon_client_factory: Callable[[], Any],
    action_label: str,
) -> None:
    """Require current_password re-auth or a recent Google/Apple-only sign-in."""
    if current_password:
        try:
            anon = anon_client_factory()
            reauth_resp = anon.auth.sign_in_with_password(
                {"email": user.email, "password": current_password}
            )
            reauth_user = _extract_attr(reauth_resp, "user", None)
            reauth_uid = _extract_attr(reauth_user, "id", None)
            if not reauth_uid or str(reauth_uid) != str(user.user_id):
                raise AuthenticationError("Current password is incorrect.")
        except (SupabaseConfigError, AuthenticationError):
            raise
        except Exception as exc:
            logger.warning("Re-auth failed for user_id=%s: %s", user.user_id, exc.__class__.__name__)
            raise AuthenticationError("Current password is incorrect.") from exc
        return

    try:
        anon = anon_client_factory()
        user_resp = anon.auth.get_user(user.access_token)
        auth_user = _extract_attr(user_resp, "user", None)
    except Exception:
        auth_user = None
    if not _is_recent_oauth_only_signin(auth_user):
        raise AuthenticationError(
            f"Please enter your current password (or sign in with Google again within the last 10 minutes) to {action_label}."
        )


def complete_password_reset_with_token_hash(
    token_hash: str,
    new_password: str,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Verify a Supabase recovery token_hash and set a new password."""
    clean_hash = (token_hash or "").strip()
    if not clean_hash:
        raise AuthenticationError("Password reset link is invalid or missing.")
    if not new_password or not new_password.strip() or len(new_password) < 8:
        raise AuthenticationError("New password must be at least 8 characters long.")

    try:
        anon = anon_client_factory()
        otp_resp = anon.auth.verify_otp({"token_hash": clean_hash, "type": "recovery"})
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Password recovery verify_otp failed: %s", exc.__class__.__name__)
        raise AuthenticationError("This password reset link is invalid or has expired.") from exc

    session_obj = _extract_attr(otp_resp, "session", None)
    user_obj = _extract_attr(otp_resp, "user", None)
    access_token = _extract_attr(session_obj, "access_token", "") or ""
    refresh_token = _extract_attr(session_obj, "refresh_token", "") or ""
    user_id = _extract_attr(user_obj, "id", None)
    if not access_token or not user_id:
        raise AuthenticationError("This password reset link is invalid or has expired.")

    try:
        svc = service_client_factory()
        prof_rows = (
            svc.table("user_profiles")
            .select("is_active")
            .eq("id", str(user_id))
            .limit(1)
            .execute()
            .data
            or []
        )
        if prof_rows and not prof_rows[0].get("is_active", True):
            raise AuthenticationError("Your account has been disabled.")
        svc.auth.admin.update_user_by_id(str(user_id), {"password": new_password})
    except (SupabaseConfigError, AuthenticationError):
        raise
    except Exception as exc:
        logger.warning("Password recovery update failed for user_id=%s: %s", user_id, exc.__class__.__name__)
        raise AuthenticationError("Could not update password. Please request a new reset link.") from exc

    evict_user_sessions(str(user_id))
    user = verify_session(
        access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    write_audit_log(
        event_type="password_reset_completed",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="success",
        detail="User completed password reset via recovery token",
        service_client_factory=service_client_factory,
    )
    return user


def update_user_password(
    user: AuthenticatedUser,
    new_password: str,
    current_password: str = "",
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Update the authenticated user's password after current_password or recent Google-only sign-in."""
    if user is None or not user.user_id:
        raise AuthenticationError("You must be signed in to update your password.")
    if not new_password or not new_password.strip() or len(new_password) < 8:
        raise AuthenticationError("New password must be at least 8 characters long.")

    _verify_reauth(
        user,
        current_password,
        anon_client_factory=anon_client_factory,
        action_label="update your password",
    )

    try:
        svc = service_client_factory()
        svc.auth.admin.update_user_by_id(str(user.user_id), {"password": new_password})
    except SupabaseConfigError:
        raise
    except Exception as exc:
        logger.warning("Password update failed for user_id=%s: %s", user.user_id, exc.__class__.__name__)
        raise AuthenticationError("Could not update your password right now.") from exc

    evict_user_sessions(user.user_id)
    write_audit_log(
        event_type="password_updated",
        email=user.email,
        user_id=user.user_id,
        actor_role=user.role,
        status="success",
        detail="User updated account password",
        service_client_factory=service_client_factory,
    )


def _ensure_user_not_last_active_admin(svc: Any, user_id: str) -> list[str]:
    try:
        my_memberships = (
            svc.table("tenant_memberships")
            .select("tenant_id,role_id,is_active,tenant_roles(is_admin)")
            .eq("user_id", str(user_id))
            .eq("is_active", True)
            .execute()
            .data
            or []
        )
    except Exception as exc:
        low = str(exc).lower()
        if "pgrst205" in low or "42p01" in low or "does not exist" in low:
            return []
        logger.warning("Could not verify tenant admin status before account deletion: %s", exc.__class__.__name__)
        raise AuthenticationError("Could not verify workspace admin status. Please try again.") from exc

    admin_tenant_ids = sorted(
        {
            str(m["tenant_id"])
            for m in my_memberships
            if m.get("tenant_id")
            and isinstance(m.get("tenant_roles"), dict)
            and m["tenant_roles"].get("is_admin")
        }
    )
    for tid in admin_tenant_ids:
        members = (
            svc.table("tenant_memberships")
            .select("user_id,is_active,tenant_roles(is_admin)")
            .eq("tenant_id", tid)
            .eq("is_active", True)
            .execute()
            .data
            or []
        )
        other_admins = [
            m
            for m in members
            if str(m.get("user_id")) != str(user_id)
            and isinstance(m.get("tenant_roles"), dict)
            and m["tenant_roles"].get("is_admin")
        ]
        if not other_admins:
            raise AuthenticationError(
                "Cannot delete your account while you are the last active Company Admin. "
                "Promote another member to Company Admin first."
            )
    return admin_tenant_ids


def delete_user_account(
    user: AuthenticatedUser,
    confirmation: str,
    current_password: str = "",
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Delete the authenticated user's account after 'DELETE' confirmation, re-auth, and last-admin check."""
    if user is None or not user.user_id:
        raise AuthenticationError("You must be signed in to delete your account.")
    if (confirmation or "").strip() != "DELETE":
        raise AuthenticationError("Type DELETE to confirm permanent account deletion.")

    _verify_reauth(
        user,
        current_password,
        anon_client_factory=anon_client_factory,
        action_label="delete your account",
    )

    from services.tenant_service import _get_tenant_admin_lock

    svc = service_client_factory()
    # Serialize last-active-admin check + deletion per tenant (sorted to avoid deadlocks).
    candidate_tenant_ids = _ensure_user_not_last_active_admin(svc, str(user.user_id))

    with contextlib.ExitStack() as stack:
        for tid in sorted(set(candidate_tenant_ids)):
            stack.enter_context(_get_tenant_admin_lock(tid))
        _ensure_user_not_last_active_admin(svc, str(user.user_id))
        try:
            svc.auth.admin.delete_user(str(user.user_id))
        except SupabaseConfigError:
            raise
        except Exception as exc:
            logger.warning("Account deletion failed for user_id=%s: %s", user.user_id, exc.__class__.__name__)
            raise AuthenticationError("Could not delete your account right now.") from exc

    evict_user_sessions(user.user_id)
    # auth.users row is already deleted, so omit FK user_id and record deleted_user_id in detail.
    write_audit_log(
        event_type="account_deleted",
        email=user.email,
        user_id=None,
        actor_role=user.role,
        status="success",
        detail=f"User permanently deleted account (deleted_user_id={user.user_id})",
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
