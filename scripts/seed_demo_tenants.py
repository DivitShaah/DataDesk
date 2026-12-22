"""Idempotent seed script for two demo tenants (Acme Demo & Beacon Demo) with fake RBAC data.

Requires DEMO_TENANT_PASSWORD (min 8 characters) in the environment; never prints passwords.

Usage:
    python -m scripts.seed_demo_tenants
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

from services.supabase_client import create_service_client
from services.tenant_service import (
    create_tenant_role,
    create_tenant_with_admin,
    get_tenant_by_slug,
    provision_company_member,
    set_role_source_permission,
)


def _get_demo_password() -> str:
    pw = (os.getenv("DEMO_TENANT_PASSWORD") or "").strip()
    if len(pw) < 8:
        raise SystemExit(
            "ERROR: DEMO_TENANT_PASSWORD must be set (minimum 8 characters) in your environment before running seed_demo_tenants.py."
        )
    return pw


DEMO_TENANTS = [
    {
        "name": "Acme Demo Corp",
        "slug": "acme-demo",
        "admin": ("admin@acme-demo.example", "Acme Demo Admin"),
        "sales": ("sales@acme-demo.example", "Acme Sales User", ["sales", "customers", "orders"]),
        "accounts": ("accounts@acme-demo.example", "Acme Accounts User", ["vendor_invoices", "vendor_payments", "purchase_orders"]),
    },
    {
        "name": "Beacon Demo Corp",
        "slug": "beacon-demo",
        "admin": ("admin@beacon-demo.example", "Beacon Demo Admin"),
        "sales": ("sales@beacon-demo.example", "Beacon Sales User", ["sales", "customers", "orders"]),
        "accounts": ("accounts@beacon-demo.example", "Beacon Accounts User", ["vendor_invoices", "vendor_payments", "purchase_orders"]),
    },
]


def _find_or_create_auth_user(email: str, full_name: str, password: str) -> str:
    svc = create_service_client()
    profiles = svc.table("user_profiles").select("id,email").eq("email", email).limit(1).execute().data or []
    if profiles:
        return str(profiles[0]["id"])
    res = svc.auth.admin.create_user(
        {
            "email": email,
            "password": password,
            "email_confirm": True,
            "user_metadata": {"full_name": full_name},
        }
    )
    user = getattr(res, "user", None)
    if not user or not getattr(user, "id", None):
        raise RuntimeError(f"Could not provision demo user {email}")
    return str(user.id)


def seed_all() -> None:
    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
    demo_password = _get_demo_password()
    svc = create_service_client()

    for spec in DEMO_TENANTS:
        slug = spec["slug"]
        admin_email, admin_name = spec["admin"]
        existing = get_tenant_by_slug(slug)
        if existing:
            tenant_id = str(existing["id"])
        else:
            admin_id = _find_or_create_auth_user(admin_email, admin_name, demo_password)
            ctx = create_tenant_with_admin(company_name=spec["name"], company_slug=slug, user_id=admin_id)
            tenant_id = ctx.tenant_id

        roles = svc.table("tenant_roles").select("id,name").eq("tenant_id", tenant_id).execute().data or []
        role_by_name = {r["name"]: r["id"] for r in roles}

        for dept_key, role_name in (("sales", "Sales"), ("accounts", "Accounts")):
            email, full_name, tables = spec[dept_key]
            if role_name not in role_by_name:
                created = create_tenant_role(
                    tenant_id=tenant_id,
                    name=role_name,
                    description=f"Demo {role_name} department role",
                    can_manage_sources=False,
                    can_query=True,
                    can_export=True,
                )
                role_by_name[role_name] = created["id"]

            role_id = role_by_name[role_name]
            existing_prof = svc.table("user_profiles").select("id").eq("email", email).limit(1).execute().data or []
            if not existing_prof:
                provision_company_member(
                    tenant_id=tenant_id,
                    role_id=role_id,
                    email=email,
                    full_name=full_name,
                    password=demo_password,
                )
            set_role_source_permission(
                tenant_id=tenant_id,
                role_id=role_id,
                source_type="connection",
                source_id=f"demo-{slug}-db",
                allow_all_tables=False,
                allowed_tables=tables,
                grant_access=True,
            )
        print(f"Seeded demo tenant '{slug}' (tenant_id={tenant_id})")


if __name__ == "__main__":
    seed_all()
