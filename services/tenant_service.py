"""Multi-tenant company workspaces, invites, and department RBAC enforcement."""

from __future__ import annotations

import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from services.supabase_client import create_service_client

logger = logging.getLogger(__name__)


class TenantServiceError(RuntimeError):
    """Raised on tenant or RBAC validation/lookup failure."""


class TenantAccessError(PermissionError):
    """Raised when a user lacks tenant membership or role permission."""


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    tenant_name: str
    tenant_slug: str
    role_id: str
    role_name: str
    is_admin: bool
    can_manage_sources: bool
    can_query: bool
    can_export: bool
    membership_active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "tenant_name": self.tenant_name,
            "tenant_slug": self.tenant_slug,
            "role_id": self.role_id,
            "role_name": self.role_name,
            "is_admin": self.is_admin,
            "can_manage_sources": self.can_manage_sources,
            "can_query": self.can_query,
            "can_export": self.can_export,
        }


DEFAULT_ROLES: list[dict[str, Any]] = [
    {
        "name": "Company Admin",
        "description": "Full access to company data sources, team members, and RBAC roles.",
        "is_admin": True,
        "can_manage_sources": True,
        "can_query": True,
        "can_export": True,
    },
    {
        "name": "Sales",
        "description": "Department role restricted to assigned sales databases and tables.",
        "is_admin": False,
        "can_manage_sources": False,
        "can_query": True,
        "can_export": True,
    },
    {
        "name": "Accounts",
        "description": "Department role restricted to assigned finance/accounts databases and tables.",
        "is_admin": False,
        "can_manage_sources": False,
        "can_query": True,
        "can_export": True,
    },
    {
        "name": "Viewer",
        "description": "Read-only query access on assigned tables without data export.",
        "is_admin": False,
        "can_manage_sources": False,
        "can_query": True,
        "can_export": False,
    },
]


def slugify_company(raw: str) -> str:
    """Normalize a company name or code into a safe lowercase slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", (raw or "").strip().lower()).strip("-")
    if len(cleaned) < 2:
        raise TenantServiceError("Company code must be at least 2 alphanumeric characters.")
    return cleaned[:48]


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def get_tenant_by_slug(slug: str) -> dict[str, Any] | None:
    clean = slugify_company(slug)
    client = create_service_client()
    rows = client.table("tenants").select("*").eq("slug", clean).limit(1).execute().data or []
    return rows[0] if rows else None


def create_tenant_with_admin(
    *,
    user_id: str,
    company_name: str,
    company_slug: str = "",
) -> TenantContext:
    """Create a new company tenant, seed default department roles, and make user Company Admin."""
    name = (company_name or "").strip()
    if len(name) < 2:
        raise TenantServiceError("Company name must be at least 2 characters.")
    slug = slugify_company(company_slug or name)

    client = create_service_client()
    existing = client.table("tenants").select("id").eq("slug", slug).limit(1).execute().data or []
    if existing:
        raise TenantServiceError(f"Company code '{slug}' is already registered. Choose another or join via invite.")

    t_rows = (
        client.table("tenants")
        .insert({"name": name, "slug": slug, "created_by": user_id, "is_active": True})
        .execute()
        .data
        or []
    )
    if not t_rows:
        raise TenantServiceError("Could not create company workspace.")
    tenant = t_rows[0]
    tenant_id = str(tenant["id"])

    role_payload = [{**r, "tenant_id": tenant_id} for r in DEFAULT_ROLES]
    inserted_roles = client.table("tenant_roles").insert(role_payload).execute().data or []
    admin_role = next((r for r in inserted_roles if r.get("is_admin")), None)
    if not admin_role:
        raise TenantServiceError("Could not initialize Company Admin role.")

    client.table("tenant_memberships").insert(
        {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "role_id": admin_role["id"],
            "is_active": True,
        }
    ).execute()

    # Attach any pre-existing unattached connections for this founder to their new company.
    try:
        client.table("user_connections").update({"tenant_id": tenant_id}).eq("user_id", user_id).is_("tenant_id", "null").execute()
    except Exception:
        pass

    return TenantContext(
        tenant_id=tenant_id,
        tenant_name=name,
        tenant_slug=slug,
        role_id=str(admin_role["id"]),
        role_name=str(admin_role["name"]),
        is_admin=True,
        can_manage_sources=True,
        can_query=True,
        can_export=True,
    )


def join_tenant_with_invite(
    *,
    user_id: str,
    email: str,
    company_slug: str,
    invite_code: str,
) -> TenantContext:
    """Validate an invite code for a company and enroll the user under the invited role."""
    clean_slug = slugify_company(company_slug)
    code = (invite_code or "").strip().upper()
    if not code:
        raise TenantServiceError("Invite code is required to join an existing company.")

    client = create_service_client()
    tenant = get_tenant_by_slug(clean_slug)
    if not tenant or not tenant.get("is_active", True):
        raise TenantServiceError(f"Company '{clean_slug}' was not found or is inactive.")

    inv_rows = (
        client.table("tenant_invites")
        .select("*")
        .eq("tenant_id", tenant["id"])
        .eq("invite_code", code)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not inv_rows:
        raise TenantServiceError("Invalid invite code for this company.")
    inv = inv_rows[0]
    if inv.get("used_at"):
        raise TenantServiceError("This invite code has already been used.")
    exp = _parse_iso(inv.get("expires_at"))
    if exp and exp < datetime.now(timezone.utc):
        raise TenantServiceError("This invite code has expired. Ask your Company Admin for a new one.")
    inv_email = (inv.get("email") or "").strip().lower()
    if inv_email and inv_email != (email or "").strip().lower():
        raise TenantServiceError("This invite code is restricted to a different email address.")

    role_rows = client.table("tenant_roles").select("*").eq("id", inv["role_id"]).limit(1).execute().data or []
    if not role_rows:
        raise TenantServiceError("Assigned role no longer exists.")
    role = role_rows[0]

    client.table("tenant_memberships").upsert(
        {
            "tenant_id": tenant["id"],
            "user_id": user_id,
            "role_id": role["id"],
            "is_active": True,
        },
        on_conflict="tenant_id,user_id",
    ).execute()

    client.table("tenant_invites").update(
        {"used_by": user_id, "used_at": datetime.now(timezone.utc).isoformat()}
    ).eq("id", inv["id"]).execute()

    return TenantContext(
        tenant_id=str(tenant["id"]),
        tenant_name=str(tenant["name"]),
        tenant_slug=str(tenant["slug"]),
        role_id=str(role["id"]),
        role_name=str(role["name"]),
        is_admin=bool(role.get("is_admin")),
        can_manage_sources=bool(role.get("can_manage_sources")),
        can_query=bool(role.get("can_query", True)),
        can_export=bool(role.get("can_export", True)),
    )


def resolve_user_tenant_context(
    user_id: str,
    *,
    requested_company_slug: str | None = None,
) -> TenantContext | None:
    """Resolve the active TenantContext for a user, optionally enforcing company slug match."""
    if not user_id:
        return None
    client = create_service_client()
    try:
        memberships = (
            client.table("tenant_memberships")
            .select("*")
            .eq("user_id", user_id)
            .execute()
            .data
            or []
        )
    except Exception:
        # Migration 003 not applied yet; allow graceful fallback for legacy single-tenant users.
        return None

    if not memberships:
        if requested_company_slug:
            raise TenantAccessError("Your account does not belong to this company.")
        return None

    tenant_ids = [m["tenant_id"] for m in memberships]
    role_ids = [m["role_id"] for m in memberships]
    tenants = {
        t["id"]: t
        for t in (client.table("tenants").select("*").in_("id", tenant_ids).execute().data or [])
    }
    roles = {
        r["id"]: r
        for r in (client.table("tenant_roles").select("*").in_("id", role_ids).execute().data or [])
    }

    target_slug = slugify_company(requested_company_slug) if requested_company_slug else None
    matched_m = None
    for m in memberships:
        t = tenants.get(m["tenant_id"])
        if not t:
            continue
        if target_slug:
            if t.get("slug") == target_slug:
                matched_m = m
                break
        elif m.get("is_active") and t.get("is_active", True):
            matched_m = m
            break

    if not matched_m:
        if target_slug:
            raise TenantAccessError(f"You are not a member of company '{target_slug}'.")
        return None

    tenant = tenants[matched_m["tenant_id"]]
    role = roles.get(matched_m["role_id"])
    if not matched_m.get("is_active") or not tenant.get("is_active", True) or not role:
        raise TenantAccessError("Your company membership is disabled or inactive.")

    return TenantContext(
        tenant_id=str(tenant["id"]),
        tenant_name=str(tenant["name"]),
        tenant_slug=str(tenant["slug"]),
        role_id=str(role["id"]),
        role_name=str(role["name"]),
        is_admin=bool(role.get("is_admin")),
        can_manage_sources=bool(role.get("can_manage_sources")),
        can_query=bool(role.get("can_query", True)),
        can_export=bool(role.get("can_export", True)),
        membership_active=True,
    )


def get_role_source_permission_map(role_id: str) -> dict[tuple[str, str], dict[str, Any]]:
    """Return {(source_type, source_id): perm_row} for a given role."""
    client = create_service_client()
    rows = (
        client.table("role_source_permissions")
        .select("*")
        .eq("role_id", role_id)
        .execute()
        .data
        or []
    )
    return {(str(r["source_type"]), str(r["source_id"])): r for r in rows}


def filter_tables_for_role(
    ctx: TenantContext | None,
    *,
    source_type: str,
    source_id: str,
    source_tables: list[str],
    perm_map: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> tuple[bool, list[str]]:
    """
    Determine whether a role can access a data source and which tables are allowed.

    Returns (has_source_access, permitted_tables).
    """
    if ctx is None or ctx.is_admin or ctx.can_manage_sources:
        return True, list(source_tables)

    perms = perm_map if perm_map is not None else get_role_source_permission_map(ctx.role_id)
    entry = perms.get((source_type, str(source_id)))
    if not entry:
        return False, []
    if entry.get("allow_all_tables"):
        return True, list(source_tables)

    allowed = set(str(t) for t in (entry.get("allowed_tables") or []))
    if not source_tables:
        return bool(allowed), sorted(allowed)
    filtered = [t for t in source_tables if t in allowed]
    return bool(filtered), filtered


def list_tenant_overview(tenant_id: str) -> dict[str, Any]:
    """Return roles, members, invites, and role-source permissions for a Company Admin."""
    client = create_service_client()
    roles = (
        client.table("tenant_roles")
        .select("*")
        .eq("tenant_id", tenant_id)
        .order("created_at")
        .execute()
        .data
        or []
    )
    members_raw = (
        client.table("tenant_memberships")
        .select("*")
        .eq("tenant_id", tenant_id)
        .order("created_at")
        .execute()
        .data
        or []
    )
    user_ids = [m["user_id"] for m in members_raw]
    profiles = {}
    if user_ids:
        prof_rows = (
            client.table("user_profiles")
            .select("id,email,full_name,last_login_at")
            .in_("id", user_ids)
            .execute()
            .data
            or []
        )
        profiles = {p["id"]: p for p in prof_rows}
    role_by_id = {r["id"]: r for r in roles}
    members = []
    for m in members_raw:
        prof = profiles.get(m["user_id"], {})
        role = role_by_id.get(m["role_id"], {})
        members.append(
            {
                "membership_id": m["id"],
                "user_id": m["user_id"],
                "email": prof.get("email", ""),
                "full_name": prof.get("full_name", ""),
                "role_id": m["role_id"],
                "role_name": role.get("name", ""),
                "is_active": bool(m.get("is_active", True)),
                "last_login_at": prof.get("last_login_at"),
            }
        )

    perms = (
        client.table("role_source_permissions")
        .select("*")
        .eq("tenant_id", tenant_id)
        .execute()
        .data
        or []
    )
    invites = (
        client.table("tenant_invites")
        .select("*")
        .eq("tenant_id", tenant_id)
        .order("created_at", desc=True)
        .limit(30)
        .execute()
        .data
        or []
    )
    return {
        "roles": roles,
        "members": members,
        "permissions": perms,
        "invites": invites,
    }


def _audit_rbac_event(
    *,
    event_type: str,
    tenant_id: str,
    actor_user_id: str | None = None,
    actor_email: str = "",
    detail: str = "",
) -> None:
    try:
        from services.auth_service import write_audit_log

        write_audit_log(
            event_type=event_type,
            email=actor_email,
            user_id=actor_user_id,
            tenant_id=tenant_id,
            actor_role="user" if actor_user_id else "anonymous",
            status="success",
            detail=detail,
        )
    except Exception:
        logger.warning("Could not write RBAC audit event=%s", event_type)


def create_tenant_role(
    *,
    tenant_id: str,
    name: str,
    description: str = "",
    can_manage_sources: bool = False,
    can_query: bool = True,
    can_export: bool = True,
    actor_user_id: str | None = None,
    actor_email: str = "",
) -> dict[str, Any]:
    clean_name = (name or "").strip()
    if len(clean_name) < 2 or len(clean_name) > 40:
        raise TenantServiceError("Role name must be between 2 and 40 characters.")
    client = create_service_client()
    rows = (
        client.table("tenant_roles")
        .insert(
            {
                "tenant_id": tenant_id,
                "name": clean_name,
                "description": (description or "").strip()[:200],
                "is_admin": False,
                "can_manage_sources": bool(can_manage_sources),
                "can_query": bool(can_query),
                "can_export": bool(can_export),
            }
        )
        .execute()
        .data
        or []
    )
    if not rows:
        raise TenantServiceError("Could not create role (name may already exist).")
    _audit_rbac_event(
        event_type="role_created",
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        detail=f"Created role '{clean_name}'",
    )
    return rows[0]


def update_tenant_role(
    *,
    tenant_id: str,
    role_id: str,
    name: str | None = None,
    description: str | None = None,
    can_manage_sources: bool | None = None,
    can_query: bool | None = None,
    can_export: bool | None = None,
    is_admin: bool | None = None,
    actor_user_id: str | None = None,
    actor_email: str = "",
) -> dict[str, Any]:
    client = create_service_client()
    existing = (
        client.table("tenant_roles")
        .select("id,name,description,is_admin,can_manage_sources,can_query,can_export")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not existing:
        raise TenantServiceError("Role not found.")
    cur = existing[0]
    if cur.get("is_admin") and is_admin is False:
        raise TenantServiceError("Company Admin role cannot be stripped of admin privileges.")
    if is_admin is True and not cur.get("is_admin"):
        raise TenantServiceError("Cannot promote a custom role to Company Admin.")
    updates: dict[str, Any] = {}
    if name is not None:
        clean_name = name.strip()
        if len(clean_name) < 2 or len(clean_name) > 40:
            raise TenantServiceError("Role name must be between 2 and 40 characters.")
        updates["name"] = clean_name
    if description is not None:
        updates["description"] = description.strip()[:200]
    if can_manage_sources is not None:
        updates["can_manage_sources"] = bool(can_manage_sources)
    if can_query is not None:
        updates["can_query"] = bool(can_query)
    if can_export is not None:
        updates["can_export"] = bool(can_export)
    if not updates:
        return cur
    rows = (
        client.table("tenant_roles")
        .update(updates)
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .execute()
        .data
        or []
    )
    if not rows:
        raise TenantServiceError("Could not update role.")
    _audit_rbac_event(
        event_type="role_updated",
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        detail=f"Updated role '{rows[0].get('name', cur.get('name'))}'",
    )
    return rows[0]


def delete_tenant_role(
    *,
    tenant_id: str,
    role_id: str,
    actor_user_id: str | None = None,
    actor_email: str = "",
) -> None:
    client = create_service_client()
    rows = (
        client.table("tenant_roles")
        .select("id,name,is_admin")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not rows:
        raise TenantServiceError("Role not found.")
    if rows[0].get("is_admin"):
        raise TenantServiceError("Company Admin role cannot be deleted.")
    assigned = (
        client.table("tenant_memberships")
        .select("id")
        .eq("tenant_id", tenant_id)
        .eq("role_id", role_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if assigned:
        raise TenantServiceError("Reassign members out of this role before deleting it.")
    client.table("tenant_roles").delete().eq("id", role_id).eq("tenant_id", tenant_id).execute()
    _audit_rbac_event(
        event_type="role_deleted",
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        detail=f"Deleted role '{rows[0].get('name', role_id)}'",
    )


def set_role_source_permission(
    *,
    tenant_id: str,
    role_id: str,
    source_type: str,
    source_id: str,
    allow_all_tables: bool,
    allowed_tables: list[str],
    grant_access: bool = True,
) -> dict[str, Any]:
    if source_type not in ("connection", "dataset"):
        raise TenantServiceError("source_type must be 'connection' or 'dataset'.")
    client = create_service_client()
    role_rows = (
        client.table("tenant_roles")
        .select("id,is_admin")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not role_rows:
        raise TenantServiceError("Target role not found in this company.")

    if not grant_access:
        client.table("role_source_permissions").delete().eq("role_id", role_id).eq("source_type", source_type).eq("source_id", str(source_id)).execute()
        return {"revoked": True}

    clean_tables = sorted({str(t).strip() for t in allowed_tables if str(t).strip()})
    row = (
        client.table("role_source_permissions")
        .upsert(
            {
                "tenant_id": tenant_id,
                "role_id": role_id,
                "source_type": source_type,
                "source_id": str(source_id),
                "allow_all_tables": bool(allow_all_tables),
                "allowed_tables": clean_tables,
            },
            on_conflict="role_id,source_type,source_id",
        )
        .execute()
        .data
        or []
    )
    return row[0] if row else {}


def create_tenant_invite(
    *,
    tenant_id: str,
    role_id: str,
    created_by: str,
    email: str = "",
    expires_days: int = 7,
) -> dict[str, Any]:
    client = create_service_client()
    role_rows = (
        client.table("tenant_roles")
        .select("id")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not role_rows:
        raise TenantServiceError("Selected role does not belong to this company.")
    code = "NL2-" + secrets.token_hex(4).upper()
    exp = (datetime.now(timezone.utc) + timedelta(days=max(1, min(30, expires_days)))).isoformat()
    rows = (
        client.table("tenant_invites")
        .insert(
            {
                "tenant_id": tenant_id,
                "role_id": role_id,
                "invite_code": code,
                "email": (email or "").strip().lower(),
                "created_by": created_by,
                "expires_at": exp,
            }
        )
        .execute()
        .data
        or []
    )
    if not rows:
        raise TenantServiceError("Could not generate invite code.")
    return rows[0]


def _ensure_not_last_active_admin(client: Any, *, tenant_id: str, target_user_id: str) -> None:
    members = (
        client.table("tenant_memberships")
        .select("user_id,role_id,is_active,tenant_roles(is_admin)")
        .eq("tenant_id", tenant_id)
        .eq("is_active", True)
        .execute()
        .data
        or []
    )
    active_admins = [
        m
        for m in members
        if isinstance(m.get("tenant_roles"), dict) and m["tenant_roles"].get("is_admin")
    ]
    if any(m.get("user_id") == target_user_id for m in active_admins) and len(active_admins) <= 1:
        raise TenantServiceError("Cannot demote or disable the last active Company Admin.")


def update_member_role(
    *,
    tenant_id: str,
    target_user_id: str,
    role_id: str,
    actor_user_id: str,
    actor_email: str = "",
) -> None:
    if target_user_id == actor_user_id:
        raise TenantServiceError("You cannot change your own admin role.")
    client = create_service_client()
    role_rows = (
        client.table("tenant_roles")
        .select("id,is_admin")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not role_rows:
        raise TenantServiceError("Role not found in this company.")
    if not role_rows[0].get("is_admin"):
        _ensure_not_last_active_admin(client, tenant_id=tenant_id, target_user_id=target_user_id)
    client.table("tenant_memberships").update({"role_id": role_id}).eq("tenant_id", tenant_id).eq("user_id", target_user_id).execute()
    _audit_rbac_event(
        event_type="member_role_updated",
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        detail=f"Assigned role {role_id} to user {target_user_id}",
    )


def toggle_member_active(
    *,
    tenant_id: str,
    target_user_id: str,
    is_active: bool,
    actor_user_id: str,
    actor_email: str = "",
) -> None:
    if target_user_id == actor_user_id and not is_active:
        raise TenantServiceError("You cannot disable your own membership.")
    client = create_service_client()
    if not is_active:
        _ensure_not_last_active_admin(client, tenant_id=tenant_id, target_user_id=target_user_id)
    client.table("tenant_memberships").update({"is_active": bool(is_active)}).eq("tenant_id", tenant_id).eq("user_id", target_user_id).execute()
    _audit_rbac_event(
        event_type="member_status_updated",
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        detail=f"Set user {target_user_id} active={bool(is_active)}",
    )


def provision_company_member(
    *,
    tenant_id: str,
    role_id: str,
    email: str,
    full_name: str,
    password: str,
) -> dict[str, Any]:
    """Allow a Company Admin to directly create a member with their own credentials & role."""
    clean_email = (email or "").strip().lower()
    if "@" not in clean_email or len(password or "") < 8:
        raise TenantServiceError("Provide a valid email and a password of at least 8 characters.")
    client = create_service_client()
    role_rows = (
        client.table("tenant_roles")
        .select("id,name")
        .eq("id", role_id)
        .eq("tenant_id", tenant_id)
        .limit(1)
        .execute()
        .data
        or []
    )
    if not role_rows:
        raise TenantServiceError("Selected role does not belong to this company.")
    created = client.auth.admin.create_user(
        {
            "email": clean_email,
            "password": password,
            "email_confirm": True,
            "user_metadata": {"full_name": (full_name or "").strip()},
        }
    )
    new_user = getattr(created, "user", None)
    if not new_user or not getattr(new_user, "id", None):
        raise TenantServiceError("Could not create member account.")
    uid = str(new_user.id)
    client.table("tenant_memberships").upsert(
        {
            "tenant_id": tenant_id,
            "user_id": uid,
            "role_id": role_id,
            "is_active": True,
        },
        on_conflict="tenant_id,user_id",
    ).execute()
    return {
        "user_id": uid,
        "email": clean_email,
        "full_name": (full_name or "").strip(),
        "role_id": role_id,
        "role_name": role_rows[0]["name"],
    }
