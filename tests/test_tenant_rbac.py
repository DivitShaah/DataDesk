"""Tests for multi-tenant company isolation and department RBAC enforcement."""

from __future__ import annotations

import asyncio
import json
import unittest
from unittest.mock import patch

from starlette.requests import Request

import web_app
from services.auth_service import AuthenticatedUser
from services.connection_service import ConnectionSummary
from services.tenant_service import (
    TenantAccessError,
    TenantContext,
    TenantServiceError,
    filter_tables_for_role,
    slugify_company,
)


def _run(coro):
    return asyncio.run(coro)


def _make_request(method: str, path: str, *, json_body: dict | None = None, cookies: dict | None = None) -> Request:
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        headers.append((b"cookie", cookie_str.encode("latin-1")))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
        "query_string": b"",
        "path_params": {},
    }
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": raw_body, "more_body": False}

    return Request(scope, receive)


class MultiTenantRbacTests(unittest.TestCase):
    def test_slugify_company_normalizes_and_rejects_short(self):
        self.assertEqual(slugify_company("  Acme Corp! "), "acme-corp")
        with self.assertRaises(TenantServiceError):
            slugify_company("a")

    def test_filter_tables_for_department_roles(self):
        sales_ctx = TenantContext(
            tenant_id="t-acme",
            tenant_name="Acme Corp",
            tenant_slug="acme-corp",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=True,
        )
        admin_ctx = TenantContext(
            tenant_id="t-acme",
            tenant_name="Acme Corp",
            tenant_slug="acme-corp",
            role_id="r-admin",
            role_name="Company Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        perm_map = {
            ("connection", "conn-main"): {
                "allow_all_tables": False,
                "allowed_tables": ["sales", "customers", "orders"],
            }
        }
        all_tables = ["sales", "customers", "orders", "salary_history", "vendor_invoices"]

        # Admin sees all tables across all company sources
        ok_adm, tbls_adm = filter_tables_for_role(
            admin_ctx, source_type="connection", source_id="conn-main", source_tables=all_tables, perm_map=perm_map
        )
        self.assertTrue(ok_adm)
        self.assertEqual(tbls_adm, all_tables)

        # Sales sees ONLY sales, customers, orders on conn-main
        ok_sales, tbls_sales = filter_tables_for_role(
            sales_ctx, source_type="connection", source_id="conn-main", source_tables=all_tables, perm_map=perm_map
        )
        self.assertTrue(ok_sales)
        self.assertEqual(tbls_sales, ["sales", "customers", "orders"])

        # Sales has ZERO access to an Accounts-only DB
        ok_acc, tbls_acc = filter_tables_for_role(
            sales_ctx, source_type="connection", source_id="conn-accounts", source_tables=["vendor_invoices"], perm_map=perm_map
        )
        self.assertFalse(ok_acc)
        self.assertEqual(tbls_acc, [])

    def test_non_admin_blocked_from_creating_sources_and_restricted_db_queries(self):
        sales_user = AuthenticatedUser(
            user_id="u-sales",
            email="sales@acme.com",
            full_name="Sales Lead",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-1",
            refresh_token="ref-1",
        )
        sales_ctx = TenantContext(
            tenant_id="t-acme",
            tenant_name="Acme Corp",
            tenant_slug="acme-corp",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=True,
        )
        accounts_conn = ConnectionSummary(
            id="conn-acc",
            user_id="u-admin",
            name="Accounts DB",
            provider="postgresql",
            host="db.example.com",
            port=5432,
            dbname="accounts",
            db_user="ro",
            sslmode="require",
            selected_tables=["vendor_invoices", "vendor_payments"],
            cached_schema={"vendor_invoices": [], "vendor_payments": []},
            last_status="ok",
            last_tested_at=None,
        )

        with patch("web_app._require_verified_user", return_value=sales_user), patch(
            "web_app._resolve_tenant_ctx", return_value=sales_ctx
        ):
            create_res = _run(
                web_app.api_connections_create(
                    _make_request("POST", "/api/connections", json_body={"name": "Rogue DB", "provider": "postgresql"})
                )
            )
            self.assertEqual(create_res.status_code, 403)

            req = _make_request("POST", "/api/connections/conn-acc/query", json_body={"question": "Show vendor invoices"})
            req.path_params["conn_id"] = "conn-acc"
            with patch("web_app.get_owned_connection_context", return_value=(accounts_conn, None, "", {})), patch(
                "services.tenant_service.get_role_source_permission_map", return_value={}
            ):
                q_res = _run(web_app.api_connections_query(req))
                self.assertEqual(q_res.status_code, 403)

    def test_cross_company_login_rejected(self):
        user = AuthenticatedUser(
            user_id="u-1",
            email="alice@acme.com",
            full_name="Alice",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="acc-1",
            refresh_token="ref-1",
        )
        with patch("web_app.login", return_value=user), patch(
            "web_app.resolve_user_tenant_context",
            side_effect=TenantAccessError("You are not a member of company 'beta-corp'."),
        ):
            res = _run(
                web_app.api_auth_login(
                    _make_request(
                        "POST",
                        "/api/auth/login",
                        json_body={"company_slug": "beta-corp", "email": "alice@acme.com", "password": "secret"},
                    )
                )
            )
            self.assertEqual(res.status_code, 401)
            self.assertIn("beta-corp", res.body.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
