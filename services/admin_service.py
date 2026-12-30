"""Server-side authorized Administrator monitoring and user-management service."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from services.ai_key_crypto import redact_secrets
from services.auth_service import (
    VALID_ROLES,
    AuthenticatedUser,
    evict_user_sessions,
    verify_session,
    write_audit_log,
)
from services.security import mask_host
from services.supabase_client import create_anon_client, create_service_client


class AdminAuthorizationError(PermissionError):
    """Raised when an authenticated non-admin actor requests admin operations (maps to HTTP 403)."""


class AdminAuthenticationError(AdminAuthorizationError):
    """Raised when an unauthenticated or invalid-token caller requests admin operations (maps to HTTP 401)."""


class AdminServiceError(ValueError):
    """Raised for invalid or missing target admin operations (maps to HTTP 400)."""


def _normalize_target_user_id(target_user_id: str) -> str:
    clean_id = str(target_user_id or "").strip().lower()
    try:
        return str(uuid.UUID(clean_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("Invalid target_user_id format.") from exc


def _exact_count(query: Any, fallback: int) -> int:
    resp = query.execute()
    count = getattr(resp, "count", None)
    return int(count) if isinstance(count, int) else fallback


def require_verified_admin(
    access_token: str,
    *,
    refresh_token: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Re-verify JWT and authoritative server-side role == 'admin'."""
    clean_access = (access_token or "").strip()
    clean_refresh = (refresh_token or "").strip()
    if not clean_access and not clean_refresh:
        raise AdminAuthenticationError("Valid administrator session is required.")
    try:
        if not clean_access and clean_refresh:
            anon = anon_client_factory()
            refreshed = anon.auth.refresh_session(clean_refresh)
            session_obj = (
                refreshed.get("session")
                if isinstance(refreshed, dict)
                else getattr(refreshed, "session", None)
            )
            new_access = (
                session_obj.get("access_token")
                if isinstance(session_obj, dict)
                else getattr(session_obj, "access_token", "")
            )
            new_refresh = (
                session_obj.get("refresh_token")
                if isinstance(session_obj, dict)
                else getattr(session_obj, "refresh_token", "")
            )
            if not (new_access or "").strip():
                raise AdminAuthenticationError("Valid administrator session is required.")
            clean_access = str(new_access).strip()
            clean_refresh = str(new_refresh or clean_refresh).strip()
        actor = verify_session(
            clean_access,
            refresh_token=clean_refresh,
            anon_client_factory=anon_client_factory,
            service_client_factory=service_client_factory,
        )
    except AdminAuthenticationError:
        raise
    except Exception as exc:
        raise AdminAuthenticationError("Valid administrator session is required.") from exc

    if actor.role != "admin" or not actor.is_active:
        raise AdminAuthorizationError("Administrator privileges are required.")
    return actor


def get_admin_overview(
    actor_access_token: str,
    *,
    refresh_token: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> dict[str, Any]:
    """Return metrics, users, masked connections, audit logs, and sanitized query logs."""
    actor = require_verified_admin(
        actor_access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    svc = service_client_factory()

    users_resp = (
        svc.table("user_profiles")
        .select("id, email, full_name, role, is_active, created_at, last_login_at", count="exact")
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    users = getattr(users_resp, "data", None) or []

    conns_resp = (
        svc.table("user_connections")
        .select(
            "id, user_id, name, provider, host, port, sslmode, last_status, last_tested_at, created_at",
            count="exact",
        )
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    raw_conns = getattr(conns_resp, "data", None) or []
    connections = [
        {
            "id": row.get("id"),
            "user_id": row.get("user_id"),
            "name": row.get("name"),
            "provider": row.get("provider"),
            "host_masked": mask_host(str(row.get("host", ""))),
            "port": row.get("port"),
            "sslmode": row.get("sslmode"),
            "last_status": row.get("last_status"),
            "last_tested_at": row.get("last_tested_at"),
            "created_at": row.get("created_at"),
        }
        for row in raw_conns
    ]

    audits_resp = (
        svc.table("auth_audit_logs")
        .select("id, user_id, email, event_type, actor_role, status, detail, created_at")
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    raw_audits = getattr(audits_resp, "data", None) or []
    audit_logs = [
        {**row, "detail": redact_secrets(row["detail"])}
        if isinstance(row, dict) and row.get("detail") is not None
        else row
        for row in raw_audits
    ]

    queries_resp = (
        svc.table("query_logs")
        .select(
            "id, user_id, workspace_type, status, row_count, error_code, question_preview, generated_sql, created_at",
            count="exact",
        )
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    raw_queries = getattr(queries_resp, "data", None) or []
    query_logs = [
        {
            **row,
            "question_preview": redact_secrets(row["question_preview"])
            if row.get("question_preview") is not None
            else row.get("question_preview"),
            "generated_sql": redact_secrets(row["generated_sql"])
            if row.get("generated_sql") is not None
            else row.get("generated_sql"),
        }
        if isinstance(row, dict)
        else row
        for row in raw_queries
    ]

    total_users_count = getattr(users_resp, "count", None)
    connected_dbs_count = getattr(conns_resp, "count", None)
    total_queries_count = getattr(queries_resp, "count", None)

    metrics = {
        "total_users": int(total_users_count) if isinstance(total_users_count, int) else len(users),
        "active_users": _exact_count(
            svc.table("user_profiles").select("id", count="exact", head=True).eq("is_active", True),
            sum(1 for u in users if u.get("is_active")),
        ),
        "demo_accounts": _exact_count(
            svc.table("user_profiles").select("id", count="exact", head=True).eq("role", "demo"),
            sum(1 for u in users if u.get("role") == "demo"),
        ),
        "admin_accounts": _exact_count(
            svc.table("user_profiles").select("id", count="exact", head=True).eq("role", "admin"),
            sum(1 for u in users if u.get("role") == "admin"),
        ),
        "connected_databases": int(connected_dbs_count)
        if isinstance(connected_dbs_count, int)
        else len(connections),
        "healthy_databases": _exact_count(
            svc.table("user_connections")
            .select("id", count="exact", head=True)
            .eq("last_status", "ok"),
            sum(1 for c in connections if c.get("last_status") == "ok"),
        ),
        "total_queries_logged": int(total_queries_count)
        if isinstance(total_queries_count, int)
        else len(query_logs),
        "failed_or_blocked_queries": _exact_count(
            svc.table("query_logs")
            .select("id", count="exact", head=True)
            .in_("status", ["sql_error", "api_error", "blocked"]),
            sum(1 for q in query_logs if q.get("status") in ("sql_error", "api_error", "blocked")),
        ),
    }

    return {
        "actor": actor,
        "metrics": metrics,
        "users": users,
        "connections": connections,
        "audit_logs": audit_logs,
        "query_logs": query_logs,
    }


def admin_set_user_active(
    actor_access_token: str,
    target_user_id: str,
    is_active: bool,
    *,
    refresh_token: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Enable or disable a user account after verifying caller is an active admin."""
    actor = require_verified_admin(
        actor_access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    clean_target_id = _normalize_target_user_id(target_user_id)
    if str(actor.user_id or "").strip().lower() == clean_target_id and not is_active:
        raise ValueError("Administrators cannot deactivate their own active account.")

    svc = service_client_factory()
    resp = (
        svc.table("user_profiles")
        .update({"is_active": bool(is_active)})
        .eq("id", clean_target_id)
        .execute()
    )
    updated_rows = getattr(resp, "data", None) or []
    if not updated_rows:
        raise AdminServiceError("User not found.")

    evict_user_sessions(clean_target_id)

    write_audit_log(
        event_type="admin_status_updated",
        email=actor.email,
        user_id=actor.user_id,
        actor_role="admin",
        status="info",
        detail=f"Set is_active={bool(is_active)} for user_id={clean_target_id}",
        service_client_factory=service_client_factory,
    )


def admin_set_user_role(
    actor_access_token: str,
    target_user_id: str,
    new_role: str,
    *,
    refresh_token: str = "",
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Assign a server-side role ('user', 'demo', 'admin') to an account."""
    actor = require_verified_admin(
        actor_access_token,
        refresh_token=refresh_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    if new_role not in VALID_ROLES:
        raise ValueError(f"Role must be one of: {', '.join(sorted(VALID_ROLES))}.")
    clean_target_id = _normalize_target_user_id(target_user_id)
    if str(actor.user_id or "").strip().lower() == clean_target_id and new_role != "admin":
        raise ValueError("Administrators cannot remove their own admin role.")

    svc = service_client_factory()
    resp = (
        svc.table("user_profiles")
        .update({"role": new_role})
        .eq("id", clean_target_id)
        .execute()
    )
    updated_rows = getattr(resp, "data", None) or []
    if not updated_rows:
        raise AdminServiceError("User not found.")

    evict_user_sessions(clean_target_id)

    write_audit_log(
        event_type="admin_role_updated",
        email=actor.email,
        user_id=actor.user_id,
        actor_role="admin",
        status="info",
        detail=f"Assigned role={new_role} to user_id={clean_target_id}",
        service_client_factory=service_client_factory,
    )
