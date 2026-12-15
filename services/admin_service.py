"""Server-side authorized Administrator monitoring and user-management service."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from services.auth_service import (
    VALID_ROLES,
    AuthenticatedUser,
    verify_session,
    write_audit_log,
)
from services.security import mask_host
from services.supabase_client import create_anon_client, create_service_client


class AdminAuthorizationError(PermissionError):
    """Raised when a non-admin or unauthenticated actor requests admin operations."""


def require_verified_admin(
    access_token: str,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> AuthenticatedUser:
    """Re-verify JWT and authoritative server-side role == 'admin'."""
    try:
        actor = verify_session(
            access_token,
            anon_client_factory=anon_client_factory,
            service_client_factory=service_client_factory,
        )
    except Exception as exc:
        raise AdminAuthorizationError("Valid administrator session is required.") from exc

    if actor.role != "admin" or not actor.is_active:
        raise AdminAuthorizationError("Administrator privileges are required.")
    return actor


def get_admin_overview(
    actor_access_token: str,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> dict[str, Any]:
    """Return metrics, users, masked connections, audit logs, and sanitized query logs."""
    actor = require_verified_admin(
        actor_access_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    svc = service_client_factory()

    users_resp = (
        svc.table("user_profiles")
        .select("id, email, full_name, role, is_active, created_at, last_login_at")
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    users = getattr(users_resp, "data", None) or []

    conns_resp = (
        svc.table("user_connections")
        .select(
            "id, user_id, name, provider, host, port, sslmode, last_status, last_tested_at, created_at"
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
    audit_logs = getattr(audits_resp, "data", None) or []

    queries_resp = (
        svc.table("query_logs")
        .select(
            "id, user_id, workspace_type, status, row_count, error_code, question_preview, generated_sql, created_at"
        )
        .order("created_at", desc=True)
        .limit(200)
        .execute()
    )
    query_logs = getattr(queries_resp, "data", None) or []

    metrics = {
        "total_users": len(users),
        "active_users": sum(1 for u in users if u.get("is_active")),
        "demo_accounts": sum(1 for u in users if u.get("role") == "demo"),
        "admin_accounts": sum(1 for u in users if u.get("role") == "admin"),
        "connected_databases": len(connections),
        "healthy_databases": sum(1 for c in connections if c.get("last_status") == "ok"),
        "total_queries_logged": len(query_logs),
        "failed_or_blocked_queries": sum(
            1 for q in query_logs if q.get("status") in ("sql_error", "api_error", "blocked")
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
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Enable or disable a user account after verifying caller is an active admin."""
    actor = require_verified_admin(
        actor_access_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    if actor.user_id == target_user_id and not is_active:
        raise ValueError("Administrators cannot deactivate their own active account.")

    svc = service_client_factory()
    svc.table("user_profiles").update({"is_active": bool(is_active)}).eq(
        "id", target_user_id
    ).execute()

    write_audit_log(
        event_type="admin_status_updated",
        email=actor.email,
        user_id=actor.user_id,
        actor_role="admin",
        status="info",
        detail=f"Set is_active={bool(is_active)} for user_id={target_user_id}",
        service_client_factory=service_client_factory,
    )


def admin_set_user_role(
    actor_access_token: str,
    target_user_id: str,
    new_role: str,
    *,
    anon_client_factory: Callable[[], Any] = create_anon_client,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Assign a server-side role ('user', 'demo', 'admin') to an account."""
    if new_role not in VALID_ROLES:
        raise ValueError(f"Role must be one of: {', '.join(sorted(VALID_ROLES))}.")

    actor = require_verified_admin(
        actor_access_token,
        anon_client_factory=anon_client_factory,
        service_client_factory=service_client_factory,
    )
    if actor.user_id == target_user_id and new_role != "admin":
        raise ValueError("Administrators cannot remove their own admin role.")

    svc = service_client_factory()
    svc.table("user_profiles").update({"role": new_role}).eq(
        "id", target_user_id
    ).execute()

    write_audit_log(
        event_type="admin_role_updated",
        email=actor.email,
        user_id=actor.user_id,
        actor_role="admin",
        status="info",
        detail=f"Assigned role={new_role} to user_id={target_user_id}",
        service_client_factory=service_client_factory,
    )
