import json
import os
import unittest
from unittest.mock import MagicMock, patch

from starlette.requests import Request

import web_app
from services.admin_service import AdminAuthorizationError
from services.auth_service import AuthenticatedUser


def _run(coro):
    """Drive an async Starlette handler synchronously without OS event-loop IOCP."""
    try:
        while True:
            coro.send(None)
    except StopIteration as exc:
        return exc.value


def _make_request(
    method: str,
    path: str,
    *,
    json_body: dict | None = None,
    headers: dict[str, str] | None = None,
    path_params: dict[str, str] | None = None,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": raw_headers,
        "path_params": path_params or {},
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope, receive=receive)


class WebAppTests(unittest.TestCase):
    def test_landing_page_preserves_exact_vesper_structure_and_assets(self):
        res = _run(web_app.page_landing(_make_request("GET", "/")))
        self.assertEqual(res.status_code, 200)
        html = res.body.decode("utf-8")
        self.assertIn("background: #000000 !important", html)
        self.assertIn("Instrument Serif", html)
        self.assertIn(
            "https://d8j0ntlcm91z4.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/hf_20260818_072341_50851634-bbc3-4c33-9acc-7647d4db44aa.mp4",
            html,
        )
        self.assertIn('class="grain"', html)
        self.assertIn('class="hero-photo"', html)
        self.assertIn('class="stats"', html)
        self.assertIn("Live <em>Public Demo</em>", html)
        self.assertIn("/login?mode=signup", html)

    def test_app_page_and_health_endpoint(self):
        login_res = _run(web_app.page_login(_make_request("GET", "/login")))
        self.assertEqual(login_res.status_code, 200)
        self.assertIn("Sign in to <em>DataDesk</em>", login_res.body.decode("utf-8"))

        ws_res = _run(web_app.page_workspace(_make_request("GET", "/workspace")))
        self.assertEqual(ws_res.status_code, 200)
        ws_html = ws_res.body.decode("utf-8")
        self.assertIn("Database <em>Workspace</em>", ws_html)
        self.assertIn("Admin <em>Control</em>", ws_html)

        hist_unauth = _run(web_app.api_workspace_history(_make_request("GET", "/api/workspace/history")))
        self.assertEqual(hist_unauth.status_code, 401)

        health_res = _run(web_app.api_health(_make_request("GET", "/api/health")))
        self.assertEqual(health_res.status_code, 200)
        payload = json.loads(health_res.body.decode("utf-8"))
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(len(payload["demo_schema"]), 3)
        self.assertNotIn("company_tables", payload)

    def test_public_demo_query_multi_question_clarify_and_block(self):
        with (
            patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False),
            patch("web_app.is_supabase_admin_configured", return_value=False),
        ):
            ok_res = _run(
                web_app.api_demo_query(
                    _make_request(
                        "POST",
                        "/api/demo/query",
                        json_body={
                            "question": "Show the top 5 employees with the highest salary and average salary in each department"
                        },
                    )
                )
            )
            self.assertEqual(ok_res.status_code, 200)
            ok_data = json.loads(ok_res.body.decode("utf-8"))
            self.assertEqual(ok_data["status"], "ok")
            self.assertEqual(len(ok_data["results"]), 2)

            clarify_res = _run(
                web_app.api_demo_query(
                    _make_request(
                        "POST",
                        "/api/demo/query",
                        json_body={"question": "show top performers"},
                    )
                )
            )
            self.assertEqual(json.loads(clarify_res.body.decode("utf-8"))["status"], "clarify")

            blocked_res = _run(
                web_app.api_demo_query(
                    _make_request(
                        "POST",
                        "/api/demo/query",
                        json_body={"question": "delete an employee"},
                    )
                )
            )
            self.assertEqual(json.loads(blocked_res.body.decode("utf-8"))["status"], "blocked")

    def test_auth_me_requires_bearer_token_and_presentation_enforces_demo_role(self):
        unauth = _run(web_app.api_auth_me(_make_request("GET", "/api/auth/me")))
        self.assertEqual(unauth.status_code, 401)

        normal_user = AuthenticatedUser(
            user_id="u-1",
            email="user@example.com",
            full_name="Normal",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="",
        )
        with patch("web_app.verify_session", return_value=normal_user):
            forbidden = _run(
                web_app.api_presentation_query(
                    _make_request(
                        "POST",
                        "/api/workspace/presentation/query",
                        headers={"Authorization": "Bearer tok"},
                        json_body={"question": "top 5 salaries"},
                    )
                )
            )
        self.assertEqual(forbidden.status_code, 403)

    def test_admin_endpoint_enforces_server_side_rbac(self):
        non_admin = AuthenticatedUser(
            user_id="u-1",
            email="user@example.com",
            full_name="User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="not-admin",
            refresh_token="",
        )
        with (
            patch("web_app._require_verified_user", return_value=non_admin),
            patch(
                "web_app.get_admin_overview",
                side_effect=AdminAuthorizationError("Administrator privileges are required."),
            ),
        ):
            res = _run(
                web_app.api_admin_overview(
                    _make_request(
                        "GET",
                        "/api/admin/overview",
                        headers={"Authorization": "Bearer not-admin"},
                    )
                )
            )
        self.assertEqual(res.status_code, 403)

    def test_not_found_returns_themed_404_page_and_json_for_api(self):
        html_res = _run(web_app.page_not_found(_make_request("GET", "/does-not-exist"), Exception("404")))
        self.assertEqual(html_res.status_code, 404)
        html_body = html_res.body.decode("utf-8")
        self.assertIn("404", html_body)
        self.assertIn("DataDesk", html_body)
        self.assertIn("hf_20260818_072341_50851634-bbc3-4c33-9acc-7647d4db44aa.mp4", html_body)

        api_res = _run(web_app.page_not_found(_make_request("GET", "/api/does-not-exist"), Exception("404")))
        self.assertEqual(api_res.status_code, 404)
        self.assertEqual(json.loads(api_res.body.decode("utf-8"))["error"], "Not found.")

    def test_export_excel_endpoint_returns_valid_xlsx(self):
        res = _run(
            web_app.api_export_excel(
                _make_request(
                    "POST",
                    "/api/export/excel",
                    json_body={
                        "columns": ["name", "salary"],
                        "rows": [{"name": "Alice", "salary": 120000}],
                        "sql": "SELECT name, salary FROM employees LIMIT 1;",
                        "filename": "top_salaries",
                    },
                )
            )
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("spreadsheetml.sheet", res.headers["content-type"])
        self.assertIn('filename="top_salaries.xlsx"', res.headers["content-disposition"])
        self.assertTrue(res.body.startswith(b"PK"))

    def test_oauth_provider_validation_and_session_cookie_persistence(self):
        req_bad = _make_request("GET", "/api/auth/oauth/github")
        req_bad.path_params["provider"] = "github"
        bad = _run(web_app.api_auth_oauth_start(req_bad))
        self.assertEqual(bad.status_code, 400)

        with patch("web_app.get_oauth_url", return_value="https://example.supabase.co/auth/v1/authorize?provider=google"):
            req_ok = _make_request("GET", "/api/auth/oauth/google")
            req_ok.path_params["provider"] = "google"
            ok = _run(web_app.api_auth_oauth_start(req_ok))
            self.assertEqual(ok.status_code, 200)
            self.assertIn("provider=google", json.loads(ok.body.decode("utf-8"))["url"])

        user = AuthenticatedUser(
            user_id="u-1",
            email="user@example.com",
            full_name="Test",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="acc-123",
            refresh_token="ref-456",
        )
        with patch("web_app.login", return_value=user), patch(
            "web_app.resolve_user_tenant_context", return_value=None
        ):
            login_res = _run(
                web_app.api_auth_login(
                    _make_request("POST", "/api/auth/login", json_body={"email": "user@example.com", "password": "secret"})
                )
            )
            self.assertEqual(login_res.status_code, 200)
            set_cookie_headers = [v.decode("latin-1") for k, v in login_res.raw_headers if k == b"set-cookie"]
            self.assertTrue(any("nl2sql_access_token=acc-123" in c and "HttpOnly" in c for c in set_cookie_headers))

            https_login = _run(
                web_app.api_auth_login(
                    _make_request(
                        "POST",
                        "/api/auth/login",
                        headers={"x-forwarded-proto": "https"},
                        json_body={"email": "user@example.com", "password": "secret"},
                    )
                )
            )
            https_cookies = [v.decode("latin-1") for k, v in https_login.raw_headers if k == b"set-cookie"]
            self.assertTrue(any("Secure" in c for c in https_cookies))

    def test_security_headers_middleware_applies_headers(self):
        async def _ok(_req):
            return web_app.JSONResponse({"ok": True})

        mw = web_app.SecurityHeadersMiddleware(web_app.app)
        resp = _run(mw.dispatch(_make_request("GET", "/"), _ok))
        self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
        self.assertEqual(resp.headers["x-frame-options"], "DENY")
        self.assertEqual(resp.headers["referrer-policy"], "strict-origin-when-cross-origin")
        self.assertIn("frame-ancestors 'none'", resp.headers["content-security-policy"])

    def test_connector_query_languages_and_translation(self):
        from services.connectors import resolve_target_language

        cat_res = _run(web_app.api_connectors_catalog(_make_request("GET", "/api/connectors")))
        self.assertEqual(cat_res.status_code, 200)
        payload = json.loads(cat_res.body.decode("utf-8"))
        self.assertEqual(len(payload["connectors"]), 19)
        self.assertTrue(len(payload["dataset_languages"]) >= 3)
        by_id = {c["id"]: c for c in payload["connectors"]}
        self.assertTrue(any(l["id"] == "mongodb_mql" for l in by_id["mongodb"]["query_languages"]))
        self.assertTrue(any(l["id"] == "supabase_js" for l in by_id["supabase"]["query_languages"]))
        with self.assertRaises(ValueError):
            resolve_target_language("postgresql", "mongosh")

        lang = resolve_target_language("postgresql", "sqlalchemy")
        with patch(
            "backend.complete_chat_with_fallback",
            return_value="from sqlalchemy import select\n\nstmt = select(sales.id, sales.name).limit(5)\nresult = session.execute(stmt).all()",
        ):
            out = web_app._apply_target_language(
                {"status": "ok", "sql": "SELECT id, name FROM sales LIMIT 5;", "results": []},
                provider="postgresql",
                target_lang=lang,
                question="Show 5 sales",
            )
        self.assertEqual(out["query_language"], "sqlalchemy")
        self.assertEqual(out["query_language_label"], "SQLAlchemy (Python)")
        self.assertIn("sqlalchemy", out["sql"].lower())
        self.assertIn("sales", out["sql"].lower())
        self.assertTrue(out.get("native_sql"))

    def test_malicious_file_upload_signatures_and_url_redirect_blocked(self):
        from services.dataset_service import DatasetServiceError, import_url_dataset, upload_user_dataset

        # Fake .xlsx (not ZIP PK header)
        with self.assertRaises(DatasetServiceError):
            upload_user_dataset("u-sec", "evil.xlsx", b"MZ\x90\x00not_excel")
        # Fake .parquet (not PAR1)
        with self.assertRaises(DatasetServiceError):
            upload_user_dataset("u-sec", "evil.parquet", b"NOTPARQUET")
        # Fake .db (not SQLite format 3)
        with self.assertRaises(DatasetServiceError):
            upload_user_dataset("u-sec", "../../evil.db", b"#!/bin/sh\nrm -rf /")
        # NUL byte in .csv
        with self.assertRaises(DatasetServiceError):
            upload_user_dataset("u-sec", "evil.csv", b"a,b\n1,\x002\n")
        # Disallowed executable extension
        with self.assertRaises(DatasetServiceError):
            upload_user_dataset("u-sec", "shell.exe", b"MZ\x90\x00")
        # Private/localhost URL rejected by import_url_dataset
        with self.assertRaises(DatasetServiceError):
            import_url_dataset("u-sec", "https://127.0.0.1/secret.csv")

    def test_password_reset_redirect_anti_enumeration_csrf_and_xss_sanitization(self):
        from services.auth_service import sign_up

        # Password reset passes server-derived redirect_to and returns anti-enumeration message
        with patch("web_app.request_password_reset") as mock_reset:
            res = _run(
                web_app.api_auth_reset(
                    _make_request("POST", "/api/auth/reset-password", json_body={"email": "nobody@example.com"})
                )
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn("If an account exists", json.loads(res.body.decode("utf-8"))["message"])
            mock_reset.assert_called_once()
            self.assertTrue(mock_reset.call_args.kwargs["redirect_to"].endswith("/reset-password"))

        # Cookie-authenticated POST without Origin/Referer and without X-Requested-With is blocked by CSRF
        req_no_csrf = _make_request(
            "POST",
            "/api/auth/logout",
            headers={"cookie": "nl2sql_access_token=tok123"},
        )
        self.assertFalse(web_app._is_csrf_origin_valid(req_no_csrf))
        req_with_csrf = _make_request(
            "POST",
            "/api/auth/logout",
            headers={"cookie": "nl2sql_access_token=tok123", "x-requested-with": "fetch"},
        )
        self.assertTrue(web_app._is_csrf_origin_valid(req_with_csrf))

        # Signup strips HTML angle brackets while preserving international Unicode names
        mock_anon = MagicMock()
        mock_anon.auth.sign_up.return_value = MagicMock(
            user=MagicMock(id="u-intl", identities=[{"id": "1"}]),
            session=None,
        )
        mock_svc = MagicMock()
        mock_svc.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.return_value = MagicMock(data=[])
        sign_up(
            "intl@example.com",
            "StrongPass123!",
            "<script>alert(1)</script> José Müller",
            anon_client_factory=lambda: mock_anon,
            service_client_factory=lambda: mock_svc,
        )
        sent_name = mock_anon.auth.sign_up.call_args.args[0]["options"]["data"]["full_name"]
        self.assertNotIn("<", sent_name)
        self.assertNotIn(">", sent_name)
        self.assertIn("José Müller", sent_name)

    def test_csp_uses_per_request_nonce_without_unsafe_inline_scripts_and_dns_pinned_import(self):
        import re
        from services.dataset_service import DatasetServiceError, import_url_dataset

        mw = web_app.SecurityHeadersMiddleware(web_app.app)
        async def _call_page(req):
            return await web_app.page_landing(req)

        res1 = _run(mw.dispatch(_make_request("GET", "/"), _call_page))
        res2 = _run(mw.dispatch(_make_request("GET", "/"), _call_page))
        csp1 = res1.headers.get("Content-Security-Policy", "")
        csp2 = res2.headers.get("Content-Security-Policy", "")
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp1)
        m1 = re.search(r"'nonce-([^']+)'", csp1)
        m2 = re.search(r"'nonce-([^']+)'", csp2)
        self.assertIsNotNone(m1)
        self.assertIsNotNone(m2)
        self.assertNotEqual(m1.group(1), m2.group(1))
        html1 = res1.body.decode("utf-8")
        self.assertIn(f'<script nonce="{m1.group(1)}">', html1)

        # Verify import_url_dataset uses DNS-pinned _PinnedHTTPSConnection and blocks SSRF redirects
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            fake_resp = MagicMock(status=302)
            fake_resp.getheader.return_value = "https://127.0.0.1/secret.csv"
            fake_conn = MagicMock()
            fake_conn.getresponse.return_value = fake_resp
            with patch("services.ai_providers._PinnedHTTPSConnection", return_value=fake_conn) as mock_pinned:
                with self.assertRaises(DatasetServiceError):
                    import_url_dataset("u-sec", "https://example.com/data.csv")
                mock_pinned.assert_called_once()
                self.assertEqual(mock_pinned.call_args.kwargs["pinned_ip"], "93.184.216.34")

    def test_onboarding_recovery_warnings_rendered_safely_in_login_and_workspace(self):
        from pathlib import Path

        login_html = Path("web/login.html").read_text(encoding="utf-8")
        ws_html = Path("web/workspace.html").read_text(encoding="utf-8")
        self.assertIn("onboarding_pending_recovery", login_html)
        self.assertIn("onboarding_recovery_required", login_html)
        self.assertIn("box.textContent = recMsg", login_html)
        self.assertIn("onboarding-recovery-banner", ws_html)
        self.assertIn("onboarding_recovery_required", ws_html)
        self.assertIn("obText.textContent = obMsg", ws_html)
        self.assertIn("obText.textContent = carriedWarn", ws_html)
        self.assertIn('sessionStorage.removeItem("nl2sql_onboarding_warning")', ws_html)
        index_html = Path("web/index.html").read_text(encoding="utf-8")
        self.assertNotIn('url("inter.woff2")', index_html)
        self.assertNotIn('url("instrument-serif-italic.woff2")', index_html)
        self.assertIn('hasUserHint ? api("/api/auth/me") : Promise.resolve(null)', index_html)

    def test_login_and_workspace_ui_cleanup_and_ai_analysis_accuracy(self):
        from pathlib import Path

        login_html = Path("web/login.html").read_text(encoding="utf-8")
        ws_html = Path("web/workspace.html").read_text(encoding="utf-8")
        self.assertNotIn("oauth-apple-btn", login_html)
        self.assertIn("oauth-google-btn", login_html)
        self.assertNotIn("pdf-inc-chart", ws_html)
        self.assertNotIn("&#10024;", ws_html)
        self.assertIn("Optional: Set up a Multi-Tenant Company Workspace", ws_html)
        self.assertIn("ai-solo-hide", ws_html)
        self.assertIn('tInfo ? "Team & RBAC" : "Workspace & AI"', ws_html)
        self.assertIn("scoreMetricCol", ws_html)
        self.assertIn("activity-ribbon__plot", ws_html)
        self.assertIn("activity-ribbon__digits", ws_html)
        self.assertIn("key-reveal-field", ws_html)
        self.assertIn("ai-key-reveal-btn", ws_html)
        self.assertIn(
            "function renderAiVisualHtml(visType, origRows, series, labelCol, metricCol, secondMetric, topLimit, aggMode)",
            ws_html,
        )
        self.assertIn(
            "stateVis.topLimit, stateVis.aggMode)",
            ws_html,
        )
        self.assertNotIn("zoomedB", ws_html)
        self.assertIn("specular-button__light", ws_html)
        self.assertIn("specular-button__label", ws_html)
        self.assertIn("initSpecularButton", ws_html)

    def test_solo_user_can_manage_and_use_own_byok_key_while_non_admin_member_blocked(self):
        from services.tenant_service import TenantContext

        solo_user = AuthenticatedUser(
            user_id="solo-1",
            email="solo@example.com",
            role="user",
            full_name="Solo",
            is_active=True,
            email_verified=True,
            access_token="tok-solo",
            refresh_token="ref-solo",
        )
        member_user = AuthenticatedUser(
            user_id="mem-1",
            email="mem@example.com",
            role="user",
            full_name="Mem",
            is_active=True,
            email_verified=True,
            access_token="tok-mem",
            refresh_token="ref-mem",
        )
        member_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_query=True,
            can_export=True,
            can_manage_sources=False,
        )

        with patch.object(web_app, "_require_verified_user", return_value=solo_user), \
             patch.object(web_app, "_resolve_tenant_ctx", return_value=None), \
             patch("services.ai_key_service.get_user_ai_key_status", return_value={"has_key": False, "provider": None}), \
             patch("services.ai_key_service.set_user_ai_key", return_value={"has_key": True, "provider": "openai", "masked_key": "...1234"}) as mock_set, \
             patch("services.ai_key_service.delete_user_ai_key", return_value={"has_key": False, "provider": None}) as mock_del:
            p_res = _run(web_app.api_tenant_ai_providers(_make_request("GET", "/api/tenant/ai-providers")))
            self.assertEqual(p_res.status_code, 200)
            g_res = _run(web_app.api_tenant_ai_key_get(_make_request("GET", "/api/tenant/ai-key")))
            self.assertEqual(g_res.status_code, 200)
            s_res = _run(web_app.api_tenant_ai_key_set(_make_request("POST", "/api/tenant/ai-key", json_body={"provider": "openai", "api_key": "sk-test-1234"})))
            self.assertEqual(s_res.status_code, 200)
            self.assertEqual(json.loads(s_res.body)["masked_key"], "...1234")
            mock_set.assert_called_once()
            d_res = _run(web_app.api_tenant_ai_key_delete(_make_request("DELETE", "/api/tenant/ai-key")))
            self.assertEqual(d_res.status_code, 200)
            mock_del.assert_called_once()

        with patch.object(web_app, "_require_verified_user", return_value=member_user), \
             patch.object(web_app, "_resolve_tenant_ctx", return_value=member_ctx):
            self.assertEqual(_run(web_app.api_tenant_ai_key_get(_make_request("GET", "/api/tenant/ai-key"))).status_code, 403)
            self.assertEqual(_run(web_app.api_tenant_ai_key_set(_make_request("POST", "/api/tenant/ai-key", json_body={"provider": "openai", "api_key": "sk-x"}))).status_code, 403)
            self.assertEqual(_run(web_app.api_tenant_ai_key_delete(_make_request("DELETE", "/api/tenant/ai-key"))).status_code, 403)

    def test_stale_company_slug_cookie_cleared_on_solo_login_and_ignored_on_session_oauth(self):
        from services.tenant_service import TenantContext

        solo_user = AuthenticatedUser(
            user_id="solo-2",
            email="solo2@example.com",
            full_name="Solo Two",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-s2",
            refresh_token="ref-s2",
        )
        beta_user = AuthenticatedUser(
            user_id="beta-1",
            email="beta@example.com",
            full_name="Beta User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-b1",
            refresh_token="ref-b1",
        )
        beta_ctx = TenantContext(
            tenant_id="t-beta",
            tenant_name="Beta Corp",
            tenant_slug="beta-corp",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=True,
        )

        # Solo login clears stale nl2sql_company_slug cookie
        with patch("web_app.login", return_value=solo_user), \
             patch("web_app.complete_pending_tenant_onboarding", return_value={"status": "none"}), \
             patch("web_app.resolve_user_tenant_context", return_value=None):
            res = _run(
                web_app.api_auth_login(
                    _make_request(
                        "POST",
                        "/api/auth/login",
                        headers={"cookie": "nl2sql_company_slug=stale-corp"},
                        json_body={"email": "solo2@example.com", "password": "secret"},
                    )
                )
            )
            self.assertEqual(res.status_code, 200)
            cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
            self.assertTrue(
                any(c.startswith("nl2sql_company_slug=") and "max-age=0" in c.lower() for c in cookies),
                f"Expected stale nl2sql_company_slug deletion cookie, got: {cookies}",
            )

        # /api/auth/session ignores stale nl2sql_company_slug cookie for Solo user and clears it
        with patch("web_app.verify_session", return_value=solo_user), \
             patch("web_app.complete_pending_tenant_onboarding", return_value={"status": "none"}), \
             patch("web_app.resolve_user_tenant_context", return_value=None) as mock_resolve:
            res = _run(
                web_app.api_auth_session(
                    _make_request(
                        "POST",
                        "/api/auth/session",
                        headers={"cookie": "nl2sql_company_slug=stale-corp"},
                        json_body={"access_token": "tok-s2", "refresh_token": "ref-s2"},
                    )
                )
            )
            self.assertEqual(res.status_code, 200)
            mock_resolve.assert_called_once_with("solo-2")
            cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
            self.assertTrue(
                any(c.startswith("nl2sql_company_slug=") and "max-age=0" in c.lower() for c in cookies),
                f"Expected stale nl2sql_company_slug deletion cookie, got: {cookies}",
            )

        # /api/auth/oauth/exchange ignores stale cookie and sets the new user's own tenant slug
        with patch("web_app.exchange_oauth_code", return_value=beta_user), \
             patch("web_app.complete_pending_tenant_onboarding", return_value={"status": "none"}), \
             patch("web_app.resolve_user_tenant_context", return_value=beta_ctx) as mock_resolve:
            res = _run(
                web_app.api_auth_oauth_exchange(
                    _make_request(
                        "POST",
                        "/api/auth/oauth/exchange",
                        headers={"cookie": "nl2sql_company_slug=stale-corp; nl2sql_pkce_verifier=abc"},
                        json_body={"code": "oauth-code"},
                    )
                )
            )
            self.assertEqual(res.status_code, 200)
            mock_resolve.assert_called_once_with("beta-1")
            cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
            self.assertTrue(any("nl2sql_company_slug=beta-corp" in c for c in cookies))

    def test_admin_user_active_requires_explicit_boolean(self):
        admin_user = AuthenticatedUser(
            user_id="adm-1",
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="adm-tok",
            refresh_token="",
        )
        with (
            patch("web_app._require_verified_user", return_value=admin_user),
            patch("web_app.admin_set_user_active") as mock_set,
        ):
            for bad_body in ({}, {"is_active": None}, {"is_active": "false"}, {"is_active": 0}, {"is_active": 1}):
                res = _run(
                    web_app.api_admin_user_active(
                        _make_request(
                            "POST",
                            "/api/admin/users/u-1/active",
                            headers={"Authorization": "Bearer adm-tok"},
                            path_params={"user_id": "u-1"},
                            json_body=bad_body,
                        )
                    )
                )
                self.assertEqual(res.status_code, 400, f"Expected 400 for body={bad_body!r}")
            mock_set.assert_not_called()

            for valid_val in (False, True):
                res = _run(
                    web_app.api_admin_user_active(
                        _make_request(
                            "POST",
                            "/api/admin/users/u-1/active",
                            headers={"Authorization": "Bearer adm-tok"},
                            path_params={"user_id": "u-1"},
                            json_body={"is_active": valid_val},
                        )
                    )
                )
                self.assertEqual(res.status_code, 200)
                mock_set.assert_called_with("adm-tok", "u-1", valid_val, refresh_token="")

    def test_csrf_rejects_untrusted_x_forwarded_host_and_scheme_mismatch(self):
        # Attacker-controlled X-Forwarded-Host must not authorize a foreign Origin
        req_spoof = _make_request(
            "POST",
            "/api/auth/logout",
            headers={
                "host": "app.example.com",
                "x-forwarded-host": "evil.example",
                "x-forwarded-proto": "https",
                "origin": "https://evil.example",
            },
        )
        self.assertFalse(web_app._is_csrf_origin_valid(req_spoof))

        # Scheme mismatch (http Origin against https request) must be rejected
        req_scheme_mismatch = _make_request(
            "POST",
            "/api/auth/logout",
            headers={
                "host": "app.example.com",
                "x-forwarded-proto": "https",
                "origin": "http://app.example.com",
            },
        )
        self.assertFalse(web_app._is_csrf_origin_valid(req_scheme_mismatch))

        # Matching scheme and host is accepted
        req_ok = _make_request(
            "POST",
            "/api/auth/logout",
            headers={
                "host": "app.example.com",
                "x-forwarded-host": "app.example.com",
                "x-forwarded-proto": "https",
                "origin": "https://app.example.com",
            },
        )
        self.assertTrue(web_app._is_csrf_origin_valid(req_ok))

        # Configured APP_BASE_URL origin is trusted even when request Host differs
        with patch("web_app.get_setting", return_value="https://app.example.com"):
            req_cfg = _make_request(
                "POST",
                "/api/auth/logout",
                headers={
                    "host": "internal.svc",
                    "origin": "https://app.example.com",
                },
            )
            self.assertTrue(web_app._is_csrf_origin_valid(req_cfg))

    def test_rate_limiting_applied_to_auth_tenant_and_admin_endpoints(self):
        blocked = web_app.JSONResponse({"error": "Rate limit exceeded."}, status_code=429)
        cases = [
            (web_app.api_auth_session, "POST", "/api/auth/session", {}, "session"),
            (web_app.api_auth_oauth_start, "GET", "/api/auth/oauth/google", {"provider": "google"}, "oauth_start"),
            (web_app.api_auth_oauth_exchange, "POST", "/api/auth/oauth/exchange", {}, "oauth_exchange"),
            (web_app.api_tenant_create, "POST", "/api/tenant/create", {}, "tenant_create"),
            (web_app.api_tenant_join, "POST", "/api/tenant/join", {}, "tenant_join"),
            (web_app.api_tenant_invite_create, "POST", "/api/tenant/invites", {}, "tenant_invite"),
            (web_app.api_tenant_member_provision, "POST", "/api/tenant/members", {}, "tenant_member_provision"),
            (web_app.api_tenant_member_role, "POST", "/api/tenant/members/u-1/role", {"user_id": "u-1"}, "tenant_member_role"),
            (web_app.api_tenant_member_active, "POST", "/api/tenant/members/u-1/active", {"user_id": "u-1"}, "tenant_member_active"),
            (web_app.api_tenant_ai_key_get, "GET", "/api/tenant/ai-key", {}, "tenant_ai_key_get"),
            (web_app.api_tenant_ai_key_set, "POST", "/api/tenant/ai-key", {}, "tenant_ai_key_set"),
            (web_app.api_tenant_ai_key_delete, "DELETE", "/api/tenant/ai-key", {}, "tenant_ai_key_delete"),
            (web_app.api_admin_overview, "GET", "/api/admin/overview", {}, "admin_overview"),
            (web_app.api_admin_user_active, "POST", "/api/admin/users/u-1/active", {"user_id": "u-1"}, "admin_user_active"),
            (web_app.api_admin_user_role, "POST", "/api/admin/users/u-1/role", {"user_id": "u-1"}, "admin_user_role"),
        ]
        for handler, method, path, path_params, expected_scope in cases:
            with self.subTest(path=path, method=method):
                with patch("web_app._rate_limit_response", return_value=blocked) as mock_rl:
                    res = _run(handler(_make_request(method, path, path_params=path_params)))
                self.assertEqual(res.status_code, 429)
                self.assertEqual(mock_rl.call_args.kwargs.get("scope"), expected_scope)

    def test_agent_update_and_exports_return_400_on_bad_json_or_export_error(self):
        from services.tenant_service import TenantContext

        def _raw_bad_json_request(method: str, path: str) -> Request:
            sent = False

            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": b"{not-json", "more_body": False}
                return {"type": "http.disconnect"}

            return Request(
                {
                    "type": "http",
                    "method": method,
                    "path": path,
                    "headers": [],
                    "path_params": {},
                    "client": ("127.0.0.1", 12345),
                },
                receive=receive,
            )

        admin_user = AuthenticatedUser(
            user_id="adm-1",
            email="adm@example.com",
            full_name="Admin",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-adm",
            refresh_token="ref-adm",
        )
        admin_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-adm",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        with patch.object(web_app, "_require_tenant_admin", return_value=(admin_user, admin_ctx)):
            res = _run(web_app.api_tenant_agent_update(_raw_bad_json_request("PUT", "/api/tenant/agent")))
        self.assertEqual(res.status_code, 400)

        with patch("web_app._rate_limit_response", return_value=None):
            res_xlsx_bad_json = _run(web_app.api_export_excel(_raw_bad_json_request("POST", "/api/export/excel")))
            self.assertEqual(res_xlsx_bad_json.status_code, 400)

            res_pdf_bad_json = _run(web_app.api_export_pdf(_raw_bad_json_request("POST", "/api/export/pdf")))
            self.assertEqual(res_pdf_bad_json.status_code, 400)

            with patch("web_app.dataframe_to_excel_bytes", side_effect=ValueError("bad cell")):
                res_xlsx_err = _run(
                    web_app.api_export_excel(
                        _make_request("POST", "/api/export/excel", json_body={"columns": ["a"], "rows": [{"a": 1}]})
                    )
                )
            self.assertEqual(res_xlsx_err.status_code, 400)

            with patch("web_app.dataframe_to_pdf_bytes", side_effect=OSError("Truncated File Read")):
                res_pdf_err = _run(
                    web_app.api_export_pdf(
                        _make_request("POST", "/api/export/pdf", json_body={"columns": ["a"], "rows": [{"a": 1}]})
                    )
                )
            self.assertEqual(res_pdf_err.status_code, 400)

    def test_immediate_session_signup_tenant_failure_sets_cookies_and_clear_message(self):
        from services.tenant_service import TenantServiceError

        new_user = AuthenticatedUser(
            user_id="u-new",
            email="new@example.com",
            full_name="New User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="acc-new",
            refresh_token="ref-new",
        )
        signup_result = {
            "user": new_user,
            "requires_email_verification": False,
            "email": "new@example.com",
        }
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.validate_pending_onboarding_request", return_value=None),
            patch("web_app.sign_up", return_value=signup_result),
            patch("web_app.create_tenant_with_admin", side_effect=TenantServiceError("Company slug already taken.")),
        ):
            res = _run(
                web_app.api_auth_signup(
                    _make_request(
                        "POST",
                        "/api/auth/signup",
                        json_body={
                            "email": "new@example.com",
                            "password": "StrongPassword123!",
                            "full_name": "New User",
                            "accepted_terms": True,
                            "signup_mode": "create_company",
                            "company_name": "Acme",
                            "company_slug": "acme",
                        },
                    )
                )
            )
        self.assertEqual(res.status_code, 400)
        body = json.loads(res.body.decode("utf-8"))
        self.assertTrue(body["account_created"])
        self.assertTrue(body["onboarding_pending_recovery"])
        self.assertIn("account was created", body["error"].lower())
        cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
        self.assertTrue(any("nl2sql_access_token=acc-new" in c for c in cookies))

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.validate_pending_onboarding_request", return_value=None),
            patch("web_app.sign_up", return_value=signup_result),
            patch("web_app.join_tenant_with_invite", side_effect=TenantServiceError("Invite code already used.")),
        ):
            res_join = _run(
                web_app.api_auth_signup(
                    _make_request(
                        "POST",
                        "/api/auth/signup",
                        json_body={
                            "email": "new@example.com",
                            "password": "StrongPassword123!",
                            "full_name": "New User",
                            "accepted_terms": True,
                            "signup_mode": "join_company",
                            "company_slug": "acme",
                            "invite_code": "NL2-12345678",
                        },
                    )
                )
            )
        self.assertEqual(res_join.status_code, 400)
        join_body = json.loads(res_join.body.decode("utf-8"))
        self.assertTrue(join_body["account_created"])
        self.assertIn("account was created", join_body["error"].lower())
        join_cookies = [v.decode("latin-1") for k, v in res_join.raw_headers if k == b"set-cookie"]
        self.assertTrue(any("nl2sql_access_token=acc-new" in c for c in join_cookies))

    def test_non_postgres_wire_connector_passes_agent_config(self):
        from types import SimpleNamespace
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-mysql",
            email="u@example.com",
            full_name="User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        ctx = TenantContext(
            tenant_id="t-mysql",
            tenant_name="MySQL Corp",
            tenant_slug="mysql-corp",
            role_id="r-admin",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        summary = SimpleNamespace(
            id="conn-mysql",
            provider="mysql",
            host="db.example.com",
            port=3306,
            dbname="sales",
            db_user="ro",
            sslmode="require",
            selected_tables=["orders"],
            cached_schema={"orders": [{"column": "id", "type": "int"}, {"column": "amount", "type": "numeric"}]},
        )
        agent_cfg = {"enabled": True, "token_budget": 4000, "max_review_attempts": 1, "max_tool_calls": 3}

        with (
            patch.object(web_app, "_require_verified_user", return_value=user),
            patch.object(web_app, "_resolve_tenant_ctx", return_value=ctx),
            patch.object(web_app, "_rate_limit_response", return_value=None),
            patch("web_app.get_owned_connection_context", return_value=(summary, None, "secret", {})),
            patch("services.sql_agent.get_tenant_agent_settings", return_value=agent_cfg),
            patch("web_app.process_intelligent_question", return_value={"status": "ok", "sql": "SELECT 1", "df": None}) as mock_piq,
            patch("web_app.record_query_log"),
            patch("web_app.write_audit_log"),
        ):
            res = _run(
                web_app.api_connections_query(
                    _make_request(
                        "POST",
                        "/api/connections/conn-mysql/query",
                        path_params={"conn_id": "conn-mysql"},
                        json_body={"question": "Show orders"},
                    )
                )
            )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(mock_piq.call_args.kwargs.get("agent_config"), agent_cfg)

    def test_admin_routes_pass_refresh_token_and_return_401_vs_403(self):
        from services.admin_service import AdminAuthenticationError

        admin_user = AuthenticatedUser(
            user_id="adm-1",
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="exp-tok",
            refresh_token="ref-tok",
        )
        cookie_headers = {"cookie": "nl2sql_access_token=exp-tok; nl2sql_refresh_token=ref-tok"}
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=admin_user),
        ):
            with patch(
                "web_app.get_admin_overview",
                side_effect=AdminAuthenticationError("Valid administrator session is required."),
            ) as mock_ov:
                res = _run(web_app.api_admin_overview(_make_request("GET", "/api/admin/overview", headers=cookie_headers)))
                self.assertEqual(res.status_code, 401)
                self.assertEqual(mock_ov.call_args.kwargs.get("refresh_token"), "ref-tok")

            with patch(
                "web_app.admin_set_user_role",
                side_effect=AdminAuthenticationError("Valid administrator session is required."),
            ) as mock_role:
                res = _run(
                    web_app.api_admin_user_role(
                        _make_request(
                            "POST",
                            "/api/admin/users/u-1/role",
                            headers=cookie_headers,
                            path_params={"user_id": "u-1"},
                            json_body={"role": "admin"},
                        )
                    )
                )
                self.assertEqual(res.status_code, 401)
                self.assertEqual(mock_role.call_args.kwargs.get("refresh_token"), "ref-tok")

            with patch(
                "web_app.admin_set_user_active",
                side_effect=AdminAuthorizationError("Administrator privileges are required."),
            ):
                res = _run(
                    web_app.api_admin_user_active(
                        _make_request(
                            "POST",
                            "/api/admin/users/u-1/active",
                            headers=cookie_headers,
                            path_params={"user_id": "u-1"},
                            json_body={"is_active": False},
                        )
                    )
                )
                self.assertEqual(res.status_code, 403)

    def test_workspace_history_returns_503_on_supabase_error(self):
        user = AuthenticatedUser(
            user_id="u-1",
            email="u@example.com",
            full_name="User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        broken_svc = MagicMock()
        broken_svc.table.return_value.select.return_value.eq.return_value.order.return_value.limit.return_value.execute.side_effect = RuntimeError("db down")
        with (
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.is_supabase_admin_configured", return_value=True),
            patch("services.supabase_client.create_service_client", return_value=broken_svc),
        ):
            res = _run(web_app.api_workspace_history(_make_request("GET", "/api/workspace/history")))
        self.assertEqual(res.status_code, 503)

    def test_api_health_validates_fernet_key_format(self):
        from cryptography.fernet import Fernet

        with patch("services.security.get_setting", return_value="not-a-valid-fernet-key"):
            res_bad = _run(web_app.api_health(_make_request("GET", "/api/health")))
        self.assertFalse(json.loads(res_bad.body.decode("utf-8"))["encryption_configured"])

        valid_key = Fernet.generate_key().decode("utf-8")
        with patch("services.security.get_setting", return_value=valid_key):
            res_ok = _run(web_app.api_health(_make_request("GET", "/api/health")))
        self.assertTrue(json.loads(res_ok.body.decode("utf-8"))["encryption_configured"])

    def test_multi_query_logs_joined_sql_for_demo_and_presentation(self):
        multi_serialized = {
            "status": "ok",
            "sql": "",
            "row_count": 0,
            "results": [
                {"sql": "SELECT 1;", "row_count": 1},
                {"sql": "SELECT 2;", "row_count": 2},
            ],
        }
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.is_supabase_admin_configured", return_value=True),
            patch("web_app.process_demo_question", return_value={}),
            patch("web_app._serialize_outcome", return_value=multi_serialized),
        ):
            res = _run(
                web_app.api_demo_query(
                    _make_request("POST", "/api/demo/query", json_body={"question": "two queries"})
                )
            )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.background.kwargs["generated_sql"], "SELECT 1;\n\nSELECT 2;")

        demo_user = AuthenticatedUser(
            user_id="d-1",
            email="demo@example.com",
            full_name="Demo",
            role="demo",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        with (
            patch("web_app._require_verified_user", return_value=demo_user),
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.process_intelligent_question", return_value={}),
            patch("web_app._serialize_outcome", return_value=multi_serialized),
        ):
            pres_res = _run(
                web_app.api_presentation_query(
                    _make_request("POST", "/api/workspace/presentation/query", json_body={"question": "two queries"})
                )
            )
        self.assertEqual(pres_res.status_code, 200)
        self.assertEqual(pres_res.background.kwargs["generated_sql"], "SELECT 1;\n\nSELECT 2;")

    def test_auth_endpoints_return_400_on_malformed_or_non_dict_json(self):
        def _raw_req(path: str, raw: bytes) -> Request:
            sent = False

            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": raw, "more_body": False}
                return {"type": "http.disconnect"}

            return Request(
                {"type": "http", "method": "POST", "path": path, "headers": [], "path_params": {}, "client": ("127.0.0.1", 1)},
                receive=receive,
            )

        handlers = [
            (web_app.api_auth_signup, "/api/auth/signup"),
            (web_app.api_auth_login, "/api/auth/login"),
            (web_app.api_auth_reset, "/api/auth/reset-password"),
            (web_app.api_auth_session, "/api/auth/session"),
            (web_app.api_auth_oauth_exchange, "/api/auth/oauth/exchange"),
        ]
        with patch("web_app._rate_limit_response", return_value=None):
            for handler, path in handlers:
                for raw in (b"{bad-json", b'["not","an","object"]'):
                    with self.subTest(path=path, raw=raw):
                        res = _run(handler(_raw_req(path, raw)))
                        self.assertEqual(res.status_code, 400)

    def test_refreshed_session_sets_cookies_on_non_me_endpoint(self):
        rotated_user = AuthenticatedUser(
            user_id="u-rot",
            email="rot@example.com",
            full_name="Rotated User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="new-tok",
            refresh_token="new-ref",
        )
        same_user = AuthenticatedUser(
            user_id="u-rot",
            email="rot@example.com",
            full_name="Rotated User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="old-tok",
            refresh_token="old-ref",
        )
        mw = web_app.SecurityHeadersMiddleware(web_app.app)
        cookie_headers = {
            "cookie": "nl2sql_access_token=old-tok; nl2sql_refresh_token=old-ref; nl2sql_company_slug=acme"
        }

        with (
            patch("web_app.verify_session", return_value=rotated_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.is_supabase_admin_configured", return_value=False),
        ):
            res = _run(
                mw.dispatch(
                    _make_request("GET", "/api/workspace/history", headers=cookie_headers),
                    web_app.api_workspace_history,
                )
            )
        self.assertEqual(res.status_code, 200)
        cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
        self.assertTrue(any(c.startswith("nl2sql_access_token=new-tok;") for c in cookies), cookies)
        self.assertTrue(any(c.startswith("nl2sql_refresh_token=new-ref;") for c in cookies), cookies)
        self.assertTrue(any(c.startswith("nl2sql_company_slug=acme;") for c in cookies), cookies)

        with (
            patch("web_app.verify_session", return_value=same_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.is_supabase_admin_configured", return_value=False),
        ):
            res_same = _run(
                mw.dispatch(
                    _make_request("GET", "/api/workspace/history", headers=cookie_headers),
                    web_app.api_workspace_history,
                )
            )
        self.assertEqual(res_same.status_code, 200)
        same_cookies = [v.decode("latin-1") for k, v in res_same.raw_headers if k == b"set-cookie"]
        self.assertEqual(same_cookies, [])

        logout_headers = {
            **cookie_headers,
            "host": "localhost",
            "origin": "http://localhost",
        }
        with (
            patch("web_app.verify_session", return_value=rotated_user),
            patch("web_app.logout"),
        ):
            res_logout = _run(
                mw.dispatch(
                    _make_request("POST", "/api/auth/logout", headers=logout_headers),
                    web_app.api_auth_logout,
                )
            )
        self.assertEqual(res_logout.status_code, 200)
        logout_cookies = [v.decode("latin-1") for k, v in res_logout.raw_headers if k == b"set-cookie"]
        self.assertFalse(any("new-tok" in c for c in logout_cookies), logout_cookies)
        self.assertTrue(any(c.startswith('nl2sql_access_token="";') or c.startswith("nl2sql_access_token=;") for c in logout_cookies), logout_cookies)

    def test_multi_query_logs_joined_sql_for_connections_and_datasets(self):
        from types import SimpleNamespace
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-mq",
            email="mq@example.com",
            full_name="Multi Query",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        ctx = TenantContext(
            tenant_id="t-mq",
            tenant_name="MQ Corp",
            tenant_slug="mq-corp",
            role_id="r-admin",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        summary = SimpleNamespace(
            id="conn-mq",
            provider="postgres",
            host="db.example.com",
            port=5432,
            dbname="sales",
            db_user="ro",
            sslmode="require",
            selected_tables=["orders"],
            cached_schema={"orders": [{"column": "id", "type": "int"}]},
        )
        multi_outcome = {
            "status": "ok",
            "results": [
                {"question": "q1", "status": "ok", "sql": "SELECT 1 AS a", "df": None},
                {"question": "q2", "status": "ok", "sql": "SELECT 2 AS b", "df": None},
            ],
        }
        expected_sql = "SELECT 1 AS a\n\nSELECT 2 AS b"

        with (
            patch.object(web_app, "_require_verified_user", return_value=user),
            patch.object(web_app, "_resolve_tenant_ctx", return_value=ctx),
            patch.object(web_app, "_rate_limit_response", return_value=None),
            patch("web_app.get_owned_connection_context", return_value=(summary, None, "secret", {})),
            patch("services.sql_agent.get_tenant_agent_settings", return_value={"enabled": False}),
            patch("web_app.process_intelligent_question", return_value=multi_outcome),
            patch("web_app.record_query_log") as mock_log,
            patch("web_app.write_audit_log"),
        ):
            res_conn = _run(
                web_app.api_connections_query(
                    _make_request(
                        "POST",
                        "/api/connections/conn-mq/query",
                        path_params={"conn_id": "conn-mq"},
                        json_body={"question": "q1 and q2"},
                    )
                )
            )
            self.assertEqual(res_conn.status_code, 200)
            self.assertIsNotNone(res_conn.background)
            res_conn.background.func(*res_conn.background.args, **res_conn.background.kwargs)
        self.assertEqual(mock_log.call_args.kwargs.get("generated_sql"), expected_sql)

        with (
            patch.object(web_app, "_require_verified_user", return_value=user),
            patch.object(web_app, "_resolve_tenant_ctx", return_value=ctx),
            patch.object(web_app, "_rate_limit_response", return_value=None),
            patch("web_app.get_owned_dataset_context", return_value=(None, "schema", {"orders"})),
            patch("services.sql_agent.get_tenant_agent_settings", return_value={"enabled": False}),
            patch("web_app.process_intelligent_question", return_value=multi_outcome),
            patch("web_app.record_query_log") as mock_ds_log,
            patch("web_app.write_audit_log"),
        ):
            res_ds = _run(
                web_app.api_datasets_query(
                    _make_request(
                        "POST",
                        "/api/datasets/ds-mq/query",
                        path_params={"dataset_id": "ds-mq"},
                        json_body={"question": "q1 and q2"},
                    )
                )
            )
            self.assertEqual(res_ds.status_code, 200)
            self.assertIsNotNone(res_ds.background)
            res_ds.background.func(*res_ds.background.args, **res_ds.background.kwargs)
        self.assertEqual(mock_ds_log.call_args.kwargs.get("generated_sql"), expected_sql)

    def test_tenant_and_admin_endpoints_return_400_on_malformed_or_non_dict_json(self):
        from services.tenant_service import TenantContext

        def _raw_req(path: str, raw: bytes, path_params: dict[str, str] | None = None) -> Request:
            sent = False

            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": raw, "more_body": False}
                return {"type": "http.disconnect"}

            return Request(
                {
                    "type": "http",
                    "method": "POST",
                    "path": path,
                    "headers": [],
                    "path_params": path_params or {},
                    "client": ("127.0.0.1", 1),
                },
                receive=receive,
            )

        user = AuthenticatedUser(
            user_id="u-adm",
            email="adm@example.com",
            full_name="Admin User",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        ctx = TenantContext(
            tenant_id="t-adm",
            tenant_name="Admin Corp",
            tenant_slug="admin-corp",
            role_id="r-admin",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        handlers = [
            (web_app.api_tenant_create, "/api/tenant/create", {}),
            (web_app.api_tenant_join, "/api/tenant/join", {}),
            (web_app.api_tenant_role_create, "/api/tenant/roles", {}),
            (web_app.api_tenant_role_update, "/api/tenant/roles/r-1", {"role_id": "r-1"}),
            (web_app.api_tenant_permission_set, "/api/tenant/permissions", {}),
            (web_app.api_tenant_invite_create, "/api/tenant/invites", {}),
            (web_app.api_tenant_member_provision, "/api/tenant/members/provision", {}),
            (web_app.api_tenant_member_role, "/api/tenant/members/u-2/role", {"user_id": "u-2"}),
            (web_app.api_tenant_member_active, "/api/tenant/members/u-2/active", {"user_id": "u-2"}),
            (web_app.api_tenant_billing_update, "/api/tenant/billing", {}),
            (web_app.api_tenant_ai_key_set, "/api/tenant/ai-key", {}),
            (web_app.api_admin_user_active, "/api/admin/users/u-2/active", {"user_id": "u-2"}),
            (web_app.api_admin_user_role, "/api/admin/users/u-2/role", {"user_id": "u-2"}),
            (web_app.api_demo_query, "/api/demo/query", {}),
            (web_app.api_presentation_query, "/api/workspace/presentation/query", {}),
            (web_app.api_connections_query, "/api/connections/c-1/query", {"conn_id": "c-1"}),
            (web_app.api_datasets_upload, "/api/datasets/upload", {}),
            (web_app.api_datasets_import_url, "/api/datasets/import-url", {}),
            (web_app.api_datasets_query, "/api/datasets/ds-1/query", {"dataset_id": "ds-1"}),
        ]
        user_demo = AuthenticatedUser(
            user_id="u-demo",
            email="demo@example.com",
            full_name="Demo User",
            role="demo",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=ctx),
        ):
            for handler, path, params in handlers:
                active_user = user_demo if handler is web_app.api_presentation_query else user
                with patch("web_app._require_verified_user", return_value=active_user):
                    for raw in (b"{bad-json", b'["not","an","object"]'):
                        with self.subTest(path=path, raw=raw):
                            res = _run(handler(_raw_req(path, raw, path_params=params)))
                            self.assertEqual(res.status_code, 400)

    def test_low_web_fixes_35_37_38(self):
        from services.connection_service import ConnectionSummary
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-adm",
            email="adm@example.com",
            full_name="Admin User",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        ctx = TenantContext(
            tenant_id="t-adm",
            tenant_name="Admin Corp",
            tenant_slug="admin-corp",
            role_id="r-admin",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )

        # #35: api_connections_query forwards provider and dialect to format_schema_for_prompt
        summary = ConnectionSummary(
            id="c-mysql",
            user_id="u-adm",
            name="MySQL Prod",
            provider="mysql",
            host="db.example.com",
            port=3306,
            dbname="app",
            db_user="ro",
            sslmode="require",
            selected_tables=["orders"],
            cached_schema={"orders": [{"column": "id", "type": "int"}]},
            last_status="ok",
            last_tested_at=None,
        )
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=ctx),
            patch("web_app.get_owned_connection_context", return_value=(summary, None, {}, {})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
            patch("web_app.format_schema_for_prompt", return_value="schema") as mock_fmt,
            patch("services.sql_agent.get_tenant_agent_settings", return_value={"enabled": False}),
            patch("web_app.process_intelligent_question", return_value={"status": "empty", "results": [], "row_count": 0}),
            patch("web_app.record_query_log"),
            patch("web_app.write_audit_log"),
        ):
            res_conn = _run(
                web_app.api_connections_query(
                    _make_request(
                        "POST",
                        "/api/connections/c-mysql/query",
                        path_params={"conn_id": "c-mysql"},
                        json_body={"question": "show orders"},
                    )
                )
            )
        self.assertIn(res_conn.status_code, (200, 400, 502))
        mock_fmt.assert_called_once_with(
            summary.cached_schema,
            ["orders"],
            provider="mysql",
            dialect="mysql",
        )

        # #37a: api_tenant_member_active rejects non-bool is_active values (e.g., "false", 1, missing)
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=ctx),
            patch("web_app.toggle_member_active") as mock_toggle,
        ):
            for bad_body in ({"is_active": "false"}, {"is_active": 1}, {"is_active": None}, {}):
                with self.subTest(bad_body=bad_body):
                    res_bad = _run(
                        web_app.api_tenant_member_active(
                            _make_request(
                                "POST",
                                "/api/tenant/members/u-2/active",
                                path_params={"user_id": "u-2"},
                                json_body=bad_body,
                            )
                        )
                    )
                    self.assertEqual(res_bad.status_code, 400)
            mock_toggle.assert_not_called()

            res_ok = _run(
                web_app.api_tenant_member_active(
                    _make_request(
                        "POST",
                        "/api/tenant/members/u-2/active",
                        path_params={"user_id": "u-2"},
                        json_body={"is_active": False},
                    )
                )
            )
            self.assertEqual(res_ok.status_code, 200)
            mock_toggle.assert_called_once()
            self.assertIs(mock_toggle.call_args.kwargs["is_active"], False)

        # #37b: 6 tenant admin mutation routes enforce _rate_limit_response(_MUTATION_RATE_LIMITER, ...)
        rate_resp = web_app.JSONResponse({"error": "Too many requests."}, status_code=429)
        limited_routes = [
            (web_app.api_tenant_role_create, "POST", "/api/tenant/roles", {}),
            (web_app.api_tenant_role_update, "PATCH", "/api/tenant/roles/r-1", {"role_id": "r-1"}),
            (web_app.api_tenant_role_delete, "DELETE", "/api/tenant/roles/r-1", {"role_id": "r-1"}),
            (web_app.api_tenant_permission_set, "POST", "/api/tenant/permissions", {}),
            (web_app.api_tenant_agent_update, "PUT", "/api/tenant/agent", {}),
            (web_app.api_tenant_billing_update, "PATCH", "/api/tenant/billing", {}),
        ]
        with patch("web_app._rate_limit_response", return_value=rate_resp) as mock_rl:
            for handler, method, path, params in limited_routes:
                with self.subTest(route=path, method=method):
                    res_rl = _run(handler(_make_request(method, path, path_params=params)))
                    self.assertEqual(res_rl.status_code, 429)
        self.assertEqual(mock_rl.call_count, 6)
        for call in mock_rl.call_args_list:
            self.assertIs(call.args[0], web_app._MUTATION_RATE_LIMITER)

    def test_admin_overview_rotated_tokens_emit_set_cookie(self):
        rotated_user = AuthenticatedUser(
            user_id="adm-1",
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="new-access-tok",
            refresh_token="new-refresh-tok",
        )
        overview_payload = {
            "metrics": {},
            "users": [],
            "connections": [],
            "audit_logs": [],
            "query_logs": [],
        }
        req = _make_request(
            "GET",
            "/api/admin/overview",
            headers={"cookie": "nl2sql_access_token=old-access-tok; nl2sql_refresh_token=old-refresh-tok"},
        )
        mw = web_app.SecurityHeadersMiddleware(app=MagicMock())
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.verify_session", return_value=rotated_user) as mock_verify,
            patch("web_app.get_admin_overview", return_value=overview_payload) as mock_overview,
        ):
            res = _run(mw.dispatch(req, web_app.api_admin_overview))

        self.assertEqual(res.status_code, 200)
        mock_verify.assert_called_once_with("old-access-tok", refresh_token="old-refresh-tok")
        mock_overview.assert_called_once_with("new-access-tok", refresh_token="new-refresh-tok")
        cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
        self.assertTrue(any("nl2sql_access_token=new-access-tok" in c for c in cookies), cookies)
        self.assertTrue(any("nl2sql_refresh_token=new-refresh-tok" in c for c in cookies), cookies)

    def test_manual_execute_sql_endpoints_enforce_rbac_ast_and_zero_ai(self):
        import pandas as pd
        from types import SimpleNamespace

        solo_user = AuthenticatedUser(
            user_id="u-solo",
            email="solo@example.com",
            full_name="Solo",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-s",
            refresh_token="ref-s",
        )
        summary = SimpleNamespace(
            id="c-1",
            provider="postgresql",
            host="db.example.com",
            port=5432,
            dbname="appdb",
            db_user="ro",
            sslmode="require",
            selected_tables=["orders"],
            cached_schema={"orders": ["id", "total"], "secrets": ["key"]},
        )

        # 1. Connection manual SQL: permitted SELECT succeeds, disallowed table / DML blocked, zero AI calls
        req_ok = _make_request("POST", "/api/connections/c-1/execute-sql", json_body={"sql": "SELECT id, total FROM orders LIMIT 5"})
        req_ok.path_params["conn_id"] = "c-1"
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=solo_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.get_owned_connection_context", return_value=(summary, MagicMock(), "pw", {})),
            patch("web_app.execute_read_only_query", return_value=pd.DataFrame([{"id": 1, "total": 99}])) as mock_exec,
            patch("services.ai_gateway.invoke_ai_chat", side_effect=AssertionError("AI must not be called")),
        ):
            res = _run(web_app.api_connections_execute_sql(req_ok))
        self.assertEqual(res.status_code, 200)
        body = json.loads(res.body.decode("utf-8"))
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["row_count"], 1)
        mock_exec.assert_called_once()
        self.assertEqual(mock_exec.call_args.kwargs["allowed_tables"], frozenset({"orders"}))

        # 2. Dataset manual SQL: real SQLite read-only execution succeeds on SELECT, blocks DELETE
        from sqlalchemy import create_engine

        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE sales (id INT, amount INT)")
            conn.exec_driver_sql("INSERT INTO sales VALUES (1, 250)")

        req_ds_ok = _make_request("POST", "/api/datasets/d-1/execute-sql", json_body={"sql": "SELECT id, amount FROM sales"})
        req_ds_ok.path_params["dataset_id"] = "d-1"
        req_ds_bad = _make_request("POST", "/api/datasets/d-1/execute-sql", json_body={"sql": "DELETE FROM sales"})
        req_ds_bad.path_params["dataset_id"] = "d-1"
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=solo_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "Table sales", {"sales"})),
        ):
            r_ok = _run(web_app.api_datasets_execute_sql(req_ds_ok))
            r_bad = _run(web_app.api_datasets_execute_sql(req_ds_bad))
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(json.loads(r_ok.body.decode("utf-8"))["rows"], [{"id": 1, "amount": 250}])
        self.assertEqual(r_bad.status_code, 400)
        eng.dispose()

    def test_dashboards_crud_rbac_and_zero_ai_refresh(self):
        from sqlalchemy import create_engine
        from services.tenant_service import TenantContext

        admin_user = AuthenticatedUser(
            user_id="adm-1",
            email="adm@example.com",
            full_name="Admin",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-a",
            refresh_token="ref-a",
        )
        member_user = AuthenticatedUser(
            user_id="mem-1",
            email="mem@example.com",
            full_name="Member",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-m",
            refresh_token="ref-m",
        )
        admin_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-adm",
            role_name="Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        sales_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=False,
        )

        # 1. Non-admin member cannot create or delete dashboards/widgets
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=sales_ctx),
        ):
            r_forbid = _run(web_app.api_dashboards_create(_make_request("POST", "/api/dashboards", json_body={"name": "Ops"})))
        self.assertEqual(r_forbid.status_code, 403)

        # 2. Admin creates dashboard & pins widget
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=admin_user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.create_dashboard", return_value={"id": "d-1", "name": "Daily Ops", "widgets": []}),
        ):
            r_create = _run(web_app.api_dashboards_create(_make_request("POST", "/api/dashboards", json_body={"name": "Daily Ops"})))
        self.assertEqual(r_create.status_code, 201)

        # 3. Widget refresh enforces viewer's RBAC (member without table access is blocked; permitted member gets live SQLite rows with 0 AI calls)
        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE orders (id INT, revenue INT)")
            conn.exec_driver_sql("INSERT INTO orders VALUES (1, 500)")

        widget_row = {
            "id": "w-1",
            "dashboard_id": "d-1",
            "title": "Daily Revenue",
            "source_type": "dataset",
            "source_id": "ds-1",
            "saved_sql": "SELECT id, revenue FROM orders",
            "viz_type": "kpi",
            "viz_config": {},
        }
        req_ref_ok = _make_request("POST", "/api/dashboards/widgets/w-1/refresh")
        req_ref_ok.path_params["widget_id"] = "w-1"
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=sales_ctx),
            patch("web_app.get_dashboard_widget", return_value=widget_row),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "Table orders", {"orders"})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
            patch("services.ai_gateway.invoke_ai_chat", side_effect=AssertionError("AI must not be called")),
        ):
            r_ok = _run(web_app.api_dashboards_refresh_widget(req_ref_ok))
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(json.loads(r_ok.body.decode("utf-8"))["rows"], [{"id": 1, "revenue": 500}])

        # Member denied access when role lacks table permission
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=sales_ctx),
            patch("web_app.get_dashboard_widget", return_value=widget_row),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "Table orders", {"orders"})),
            patch("web_app.filter_tables_for_role", return_value=(False, [])),
        ):
            r_denied = _run(web_app.api_dashboards_refresh_widget(req_ref_ok))
        self.assertEqual(r_denied.status_code, 403)
        eng.dispose()

        # 4. Migration 015 exists and tightens RLS
        mig_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "migrations", "015_dashboards.sql")
        self.assertTrue(os.path.exists(mig_path))
        with open(mig_path, "r", encoding="utf-8") as fh:
            sql_text = fh.read()
        self.assertIn("ENABLE ROW LEVEL SECURITY", sql_text)
        self.assertIn("REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets FROM PUBLIC, anon", sql_text)

    def test_workspace_contains_editable_sql_dashboards_and_theme_modes(self):
        ws_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web", "workspace.html")
        with open(ws_path, "r", encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn('id="ws-theme-toggle"', html)
        self.assertIn('data-theme-opt="system"', html)
        self.assertIn('data-theme-opt="dark"', html)
        self.assertIn('data-theme-opt="light"', html)
        self.assertIn('[data-theme="light"]', html)
        self.assertIn('datadesk_theme', html)
        self.assertIn('id="cust-dash-tab-btn"', html)
        self.assertIn('run-sql-btn', html)

    def test_batch1_password_reset_s2_hash_guard_and_s3_s4_hardening(self):
        # F1: /reset-password route & /api/auth/update-password endpoint
        rp_page = _run(web_app.page_reset_password(_make_request("GET", "/reset-password")))
        self.assertEqual(rp_page.status_code, 200)
        self.assertIn("Set a new password", rp_page.body.decode("utf-8"))

        fake_user = AuthenticatedUser(
            user_id="u-1",
            email="u1@example.com",
            role="user",
            full_name="User One",
            is_active=True,
            email_verified=True,
            access_token="tok-1",
            refresh_token="ref-1",
        )
        with (
            patch("web_app.update_user_password", return_value=fake_user) as upd_mock,
            patch("web_app.resolve_user_tenant_context", return_value=None),
        ):
            req = _make_request(
                "POST",
                "/api/auth/update-password",
                json_body={"new_password": "NewStrongPassword123", "confirm_password": "NewStrongPassword123"},
                headers={"cookie": "nl2sql_access_token=tok-1; nl2sql_refresh_token=ref-1"},
            )
            res = _run(web_app.api_auth_update_password(req))
            self.assertEqual(res.status_code, 200)
            upd_mock.assert_called_once()

        # S2: index.html and login.html must not auto-login via fragment access_token -> /api/auth/session
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "web", "index.html"), "r", encoding="utf-8") as fh:
            idx_html = fh.read()
        with open(os.path.join(root_dir, "web", "login.html"), "r", encoding="utf-8") as fh:
            login_html = fh.read()
        self.assertNotIn("/api/auth/session", idx_html)
        self.assertNotIn("/api/auth/session", login_html)

        # S3: Non-Postgres cross-schema table bypass blocked
        from services.sql_validation import SQLValidationError, parse_read_only_select

        with self.assertRaises(SQLValidationError):
            parse_read_only_select(
                "SELECT * FROM other_schema.orders",
                allowed_tables=frozenset({"orders"}),
                allowed_schemas=frozenset({"sales_db"}),
                dialect="mysql",
            )
        with self.assertRaises(SQLValidationError):
            parse_read_only_select(
                "SELECT * FROM other_schema.orders",
                allowed_tables=frozenset({"orders"}),
                dialect="tsql",
            )

        # S4: SQLite execution registers a progress handler timeout
        import sqlite3
        from sqlalchemy import create_engine
        from services.dataset_service import execute_readonly_sqlite_query

        eng = create_engine("sqlite:///:memory:")
        try:
            with eng.begin() as c:
                c.exec_driver_sql("CREATE TABLE items (id INT, price INT)")
                c.exec_driver_sql("INSERT INTO items VALUES (1, 50)")
            df = execute_readonly_sqlite_query(
                eng,
                "SELECT id, price FROM items",
                allowed_tables=frozenset({"items"}),
                timeout_seconds=5.0,
            )
            self.assertEqual(len(df), 1)
        finally:
            eng.dispose()

    def test_batch2_ux_404_left_join_and_connection_json_validation(self):
        from services.sql_validation import format_sql_for_display

        # F7: LEFT JOIN must stay on one line
        formatted = format_sql_for_display("SELECT e.name FROM employees e LEFT JOIN departments d ON d.id = e.department_id")
        self.assertIn("LEFT JOIN departments", formatted)
        self.assertNotIn("LEFT\nJOIN", formatted)

        # F9: api_connections_test and api_connections_create return 400 on malformed JSON
        solo_user = AuthenticatedUser(
            user_id="u-solo",
            email="solo@example.com",
            full_name="Solo",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-s",
            refresh_token="ref-s",
        )
        bad_req = _make_request("POST", "/api/connections/test")
        bad_req._body = b"{bad-json"
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=solo_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
        ):
            r_test = _run(web_app.api_connections_test(bad_req))
            r_create = _run(web_app.api_connections_create(_make_request("POST", "/api/connections", json_body=[])))
        self.assertEqual(r_test.status_code, 400)
        self.assertEqual(r_create.status_code, 400)

        # U3, U4, U5, U8, U9 checks
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "web", "login.html"), "r", encoding="utf-8") as fh:
            login_html = fh.read()
        with open(os.path.join(root_dir, "web", "404.html"), "r", encoding="utf-8") as fh:
            err_html = fh.read()
        self.assertIn("Reset Password", login_html)
        self.assertIn('role="tab"', login_html)
        self.assertIn("Signing in to a company?", login_html)
        self.assertIn("#85858c", login_html)
        self.assertIn("Go to homepage", err_html)
        self.assertIn("Try the demo", err_html)

    def test_batch3_seo_account_deletion_password_strength_and_client_ip(self):
        from services.auth_service import AuthenticationError, _validate_password_strength

        # S11: Password strength requires letter + number and rejects common passwords
        with self.assertRaises(AuthenticationError):
            _validate_password_strength("onlyletters")
        with self.assertRaises(AuthenticationError):
            _validate_password_strength("12345678")
        with self.assertRaises(AuthenticationError):
            _validate_password_strength("password123")
        _validate_password_strength("StrongPass99")

        # S6: True-Client-IP preferred over X-Forwarded-For when present
        req_tc = _make_request("GET", "/", headers={"true-client-ip": "198.51.100.7", "x-forwarded-for": "1.2.3.4, 10.0.0.1"})
        self.assertEqual(web_app._get_client_ip(req_tc), "198.51.100.7")

        # P6: /robots.txt and /sitemap.xml
        rob = _run(web_app.page_robots(_make_request("GET", "/robots.txt")))
        self.assertEqual(rob.status_code, 200)
        self.assertIn("Sitemap:", rob.body.decode("utf-8"))
        sm = _run(web_app.page_sitemap(_make_request("GET", "/sitemap.xml")))
        self.assertEqual(sm.status_code, 200)
        self.assertIn("<urlset", sm.body.decode("utf-8"))

        # P2: DELETE /api/auth/account
        with patch("web_app.delete_user_account") as del_mock:
            del_req = _make_request(
                "DELETE",
                "/api/auth/account",
                json_body={"confirmation": "DELETE", "current_password": "StrongPass99"},
                headers={"cookie": "nl2sql_access_token=tok-1; nl2sql_refresh_token=ref-1"},
            )
            del_res = _run(web_app.api_auth_delete_account(del_req))
            self.assertEqual(del_res.status_code, 200)
            del_mock.assert_called_once()

    def test_item1_account_deletion_safeguards_reassignment_and_cleanup(self):
        import base64
        import time
        from services.auth_service import AuthenticationError, delete_user_account

        def _fake_jwt(iat: int) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
            pay = base64.urlsafe_b64encode(json.dumps({"iat": iat}).encode()).rstrip(b"=").decode()
            return f"{hdr}.{pay}.sig"

        fresh_user = AuthenticatedUser(
            user_id="u-member", email="m@co.com", full_name="Member", role="user",
            is_active=True, email_verified=True, access_token=_fake_jwt(int(time.time())), refresh_token="r1",
        )
        stale_user = AuthenticatedUser(
            user_id="u-member", email="m@co.com", full_name="Member", role="user",
            is_active=True, email_verified=True, access_token=_fake_jwt(int(time.time()) - 3600), refresh_token="r1",
        )

        # 1. Requires exact "DELETE" confirmation
        with self.assertRaisesRegex(AuthenticationError, "DELETE"):
            delete_user_account("tok", confirmation="delete")

        # 2. Stale session without current_password is rejected
        with patch("services.auth_service.verify_session", return_value=stale_user):
            with self.assertRaisesRegex(AuthenticationError, "current password|sign in again"):
                delete_user_account("tok", confirmation="DELETE", current_password="")

        # 3. Last active Company Admin is blocked
        class _FakeQuery:
            def __init__(self, tbl, store):
                self.tbl = tbl
                self.store = store
                self._filters = {}
                self._upd = None
            def select(self, *_a): return self
            def update(self, data): self._upd = data; return self
            def eq(self, k, v): self._filters[k] = v; return self
            def execute(self):
                if self._upd is not None:
                    self.store["updates"].append((self.tbl, dict(self._filters), dict(self._upd)))
                    if self.store.get("fail_table") == self.tbl:
                        raise RuntimeError("db write failed")
                    return SimpleNamespace(data=[{}])
                return SimpleNamespace(data=self.store.get(self.tbl + "_rows", []))

        class _FakeSvc:
            def __init__(self, store):
                self.store = store
                self.auth = SimpleNamespace(admin=SimpleNamespace(delete_user=MagicMock()))
            def table(self, name): return _FakeQuery(name, self.store)

        from types import SimpleNamespace
        sole_admin_store = {
            "tenant_memberships_rows": [
                {"tenant_id": "t-1", "user_id": "u-member", "is_active": True, "tenant_roles": {"is_admin": True}, "tenants": {"name": "Acme"}},
            ],
            "updates": [],
        }
        sole_svc = _FakeSvc(sole_admin_store)
        with patch("services.auth_service.verify_session", return_value=fresh_user):
            with self.assertRaisesRegex(AuthenticationError, "last active admin"):
                delete_user_account("tok", confirmation="DELETE", service_client_factory=lambda: sole_svc)
        sole_svc.auth.admin.delete_user.assert_not_called()

        # 4. Partial reassignment failure aborts before deleting user
        fail_store = {
            "tenant_memberships_rows": [
                {"tenant_id": "t-1", "user_id": "u-member", "is_active": True, "tenant_roles": {"is_admin": False}, "tenants": {"name": "Acme"}},
                {"tenant_id": "t-1", "user_id": "u-admin2", "is_active": True, "tenant_roles": {"is_admin": True}, "tenants": {"name": "Acme"}},
            ],
            "fail_table": "dashboards",
            "updates": [],
        }
        fail_svc = _FakeSvc(fail_store)
        with patch("services.auth_service.verify_session", return_value=fresh_user):
            with self.assertRaisesRegex(AuthenticationError, "aborted"):
                delete_user_account("tok", confirmation="DELETE", service_client_factory=lambda: fail_svc)
        fail_svc.auth.admin.delete_user.assert_not_called()

        # 5. Valid deletion reassigns tenant connections/dashboards/widgets, cleans solo datasets, evicts cache
        ok_store = {
            "tenant_memberships_rows": [
                {"tenant_id": "t-1", "user_id": "u-member", "is_active": True, "tenant_roles": {"is_admin": False}, "tenants": {"name": "Acme"}},
                {"tenant_id": "t-1", "user_id": "u-admin2", "is_active": True, "tenant_roles": {"is_admin": True}, "tenants": {"name": "Acme"}},
            ],
            "updates": [],
        }
        ok_svc = _FakeSvc(ok_store)
        with (
            patch("services.auth_service.verify_session", return_value=fresh_user),
            patch("services.dataset_service.delete_all_user_datasets") as del_ds_mock,
            patch("services.auth_service.evict_user_sessions") as evict_mock,
        ):
            delete_user_account("tok", confirmation="DELETE", service_client_factory=lambda: ok_svc)
        reassigned_tables = [u[0] for u in ok_store["updates"]]
        self.assertEqual(reassigned_tables, ["user_connections", "dashboards", "dashboard_widgets"])
        self.assertTrue(all(u[2]["user_id"] == "u-admin2" for u in ok_store["updates"]))
        del_ds_mock.assert_called_once_with("u-member")
        evict_mock.assert_called_once_with("u-member")
        ok_svc.auth.admin.delete_user.assert_called_once_with("u-member")

    def test_item2_token_hash_reset_confirmation_and_inapp_password_change(self):
        from types import SimpleNamespace
        from services.auth_service import (
            AuthenticationError,
            AuthenticatedUser,
            complete_password_reset_with_token_hash,
            confirm_signup_with_token_hash,
            update_user_password,
        )

        # 1. Weak password rejected BEFORE verify_otp so token_hash is not burned
        anon_weak = MagicMock()
        with self.assertRaises(AuthenticationError):
            complete_password_reset_with_token_hash(
                "hash-1",
                "short",
                anon_client_factory=lambda: anon_weak,
                service_client_factory=lambda: MagicMock(),
            )
        anon_weak.auth.verify_otp.assert_not_called()

        # 2. Valid token_hash recovery updates only recovery user, ignores active session cookies, clears cookies
        anon_ok = MagicMock()
        anon_ok.auth.verify_otp.return_value = SimpleNamespace(
            session=SimpleNamespace(access_token="rec-acc", refresh_token="rec-ref"),
            user=SimpleNamespace(id="u-user-b", email="userb@example.com"),
        )
        anon_ok.auth.sign_out.side_effect = RuntimeError("revoke failed")
        with (
            patch("services.auth_service.create_anon_client", return_value=anon_ok),
            patch("services.auth_service.write_audit_log"),
            patch("services.auth_service.evict_user_sessions") as evict_mock,
        ):
            req = _make_request(
                "POST",
                "/api/auth/reset-password/confirm",
                json_body={
                    "token_hash": "hash-b",
                    "type": "recovery",
                    "new_password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                },
                headers={"cookie": "nl2sql_access_token=user-a-tok; nl2sql_refresh_token=user-a-ref"},
            )
            res = _run(web_app.api_auth_reset_confirm(req))
        self.assertEqual(res.status_code, 200)
        body = json.loads(res.body.decode("utf-8"))
        self.assertFalse(body["revoked_other_sessions"])
        self.assertIn("could not be revoked", body["message"].lower())
        anon_ok.auth.verify_otp.assert_called_once_with({"token_hash": "hash-b", "type": "recovery"})
        anon_ok.auth.set_session.assert_called_once_with("rec-acc", "rec-ref")
        anon_ok.auth.update_user.assert_called_once_with({"password": "StrongPassword123"})
        evict_mock.assert_called_once_with("u-user-b")
        set_cookies = [v.decode("latin1") if isinstance(v, bytes) else v for k, v in res.raw_headers if k.lower() == b"set-cookie"]
        self.assertTrue(any("nl2sql_access_token=" in c and "max-age=0" in c.lower() for c in set_cookies))

        # 3. Signup confirmation via token_hash confirms without setting/replacing session cookies
        anon_conf = MagicMock()
        anon_conf.auth.verify_otp.return_value = SimpleNamespace(
            session=None,
            user=SimpleNamespace(id="u-new", email="new@example.com"),
        )
        with (
            patch("services.auth_service.create_anon_client", return_value=anon_conf),
            patch("services.auth_service.write_audit_log"),
        ):
            req_ce = _make_request(
                "POST",
                "/api/auth/confirm-email",
                json_body={"token_hash": "signup-hash-1", "type": "signup"},
                headers={"cookie": "nl2sql_access_token=existing-user-tok"},
            )
            res_ce = _run(web_app.api_auth_confirm_email(req_ce))
        self.assertEqual(res_ce.status_code, 200)
        self.assertIn("confirmed", json.loads(res_ce.body.decode("utf-8"))["message"].lower())
        ce_cookies = [v for k, v in res_ce.raw_headers if k.lower() == b"set-cookie"]
        self.assertEqual(ce_cookies, [])

        # 4. recovery_access_token path is removed from /api/auth/update-password
        req_legacy = _make_request(
            "POST",
            "/api/auth/update-password",
            json_body={
                "recovery_access_token": "tok-rec",
                "new_password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
            },
        )
        res_legacy = _run(web_app.api_auth_update_password(req_legacy))
        self.assertEqual(res_legacy.status_code, 401)

        # 5. In-app update_user_password requires current_password for email accounts, allows recent OAuth-only
        email_user = AuthenticatedUser(
            user_id="u-email",
            email="email@example.com",
            full_name="Email User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-email",
            refresh_token="ref-email",
        )
        anon_pw = MagicMock()
        anon_pw.auth.get_user.return_value = SimpleNamespace(
            user=SimpleNamespace(id="u-email", app_metadata={"providers": ["email"]})
        )
        with (
            patch("services.auth_service.verify_session", return_value=email_user),
            patch("services.auth_service.write_audit_log"),
        ):
            with self.assertRaisesRegex(AuthenticationError, "Current password is required"):
                update_user_password(
                    "tok-email",
                    "NewStrongPass123",
                    current_password="",
                    anon_client_factory=lambda: anon_pw,
                    service_client_factory=lambda: MagicMock(),
                )

        # Google-only with recent sign-in succeeds even when sign_out fails, and evicts session cache
        oauth_user = AuthenticatedUser(
            user_id="u-google",
            email="g@example.com",
            full_name="Google User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-google",
            refresh_token="ref-google",
        )
        anon_google = MagicMock()
        anon_google.auth.get_user.return_value = SimpleNamespace(
            user=SimpleNamespace(id="u-google", app_metadata={"providers": ["google"]})
        )
        anon_google.auth.sign_out.side_effect = RuntimeError("revoke fail")
        with (
            patch("services.auth_service.verify_session", return_value=oauth_user),
            patch("services.auth_service._jwt_auth_age_seconds", return_value=60.0),
            patch("services.auth_service.evict_user_sessions") as evict_g,
            patch("services.auth_service.write_audit_log"),
        ):
            updated_g = update_user_password(
                "tok-google",
                "NewStrongPass123",
                current_password="",
                anon_client_factory=lambda: anon_google,
                service_client_factory=lambda: MagicMock(),
            )
        self.assertFalse(updated_g.revoked_other_sessions)
        evict_g.assert_called_once_with("u-google")

        # 6. Post-update tenant lookup failure must NOT fail password update response
        with (
            patch("web_app.update_user_password", return_value=email_user),
            patch("web_app.resolve_user_tenant_context", side_effect=RuntimeError("db blip")),
        ):
            req_ok = _make_request(
                "POST",
                "/api/auth/update-password",
                json_body={"current_password": "Old1", "new_password": "NewStrongPassword123", "confirm_password": "NewStrongPassword123"},
                headers={"cookie": "nl2sql_access_token=tok-email; nl2sql_refresh_token=ref-email"},
            )
            res_ok = _run(web_app.api_auth_update_password(req_ok))
        self.assertEqual(res_ok.status_code, 200)

        # 7. workspace.html binds ws-change-pw-form and ws-delete-acct-btn exactly once
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "web", "workspace.html"), "r", encoding="utf-8") as fh:
            ws_html = fh.read()
        self.assertEqual(ws_html.count('document.getElementById("ws-change-pw-form")'), 1)
        self.assertEqual(ws_html.count('document.getElementById("ws-delete-acct-btn")'), 1)

        # 8. reset_password.html & confirm_email.html strip token_hash from URL on load
        with open(os.path.join(root_dir, "web", "reset_password.html"), "r", encoding="utf-8") as fh:
            rp_html = fh.read()
        with open(os.path.join(root_dir, "web", "confirm_email.html"), "r", encoding="utf-8") as fh:
            ce_html = fh.read()
        self.assertIn("history.replaceState", rp_html)
        self.assertIn("/api/auth/reset-password/confirm", rp_html)
        self.assertIn("history.replaceState", ce_html)
        self.assertIn("/api/auth/confirm-email", ce_html)

    def test_item3_non_blocking_api_routes_and_health_concurrency(self):
        import ast
        import asyncio
        import time
        import httpx

        # 1. Static AST check: every blocking api_* handler uses _run_in_pool and keeps blocking auth/AI calls inside worker
        web_app_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web_app.py")
        with open(web_app_path, "r", encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src)
        allowed_non_pooled = {"api_health", "api_connectors_catalog"}
        blocking_handlers = []
        for node in tree.body:
            if isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("api_"):
                if node.name in allowed_non_pooled:
                    continue
                seg = ast.get_source_segment(src, node) or ""
                if "_run_in_pool" not in seg:
                    blocking_handlers.append(node.name)
        self.assertEqual(blocking_handlers, [])

        # 2. Live ASGI concurrency test: /api/health responds immediately while a slow demo query runs in threadpool
        def _slow_demo(*_args, **_kwargs):
            time.sleep(0.35)
            return {
                "status": "ok",
                "language": "en",
                "sql": "SELECT 1",
                "explanation": "ok",
                "summary": "ok",
                "columns": ["c"],
                "rows": [{"c": 1}],
                "row_count": 1,
            }

        async def _run_concurrent():
            transport = httpx.ASGITransport(app=web_app.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                with patch("web_app.process_demo_question", side_effect=_slow_demo):
                    t0 = time.perf_counter()
                    slow_task = asyncio.create_task(
                        client.post("/api/demo/query", json={"question": "slow query"})
                    )
                    await asyncio.sleep(0.05)
                    t_health_start = time.perf_counter()
                    health_res = await client.get("/api/health")
                    health_elapsed = time.perf_counter() - t_health_start
                    slow_res = await slow_task
                    total_elapsed = time.perf_counter() - t0
            return health_res.status_code, health_elapsed, slow_res.status_code, total_elapsed

        h_code, h_elapsed, s_code, total_elapsed = asyncio.run(_run_concurrent())
        self.assertEqual(h_code, 200)
        self.assertEqual(s_code, 200)
        self.assertLess(h_elapsed, 0.2)
        self.assertGreaterEqual(total_elapsed, 0.3)

    def test_item4_schema_and_catalog_permissions_all_dialects(self):
        from services.connectors import get_connector_allowed_schemas_and_catalogs
        from services.query_service import process_intelligent_question
        from services.sql_agent import run_sql_agent_verification
        from services.sql_validation import SQLValidationError, parse_read_only_select
        from services.tenant_service import TenantContext, filter_tables_for_role

        # 1. Databricks & BigQuery 3-part names require matching configured catalog/project
        for provider, dialect, cat, sch in (
            ("databricks", "databricks", "prod_cat", "sales"),
            ("bigquery", "bigquery", "my_gcp_proj", "analytics"),
        ):
            schemas, catalogs = get_connector_allowed_schemas_and_catalogs(
                provider, dbname=cat, extra={"schema_name": sch}, allowed_tables=frozenset({"orders"})
            )
            # Allowed 3-part name
            parse_read_only_select(
                f"SELECT * FROM {cat}.{sch}.orders",
                allowed_tables=frozenset({"orders"}),
                allowed_schemas=schemas,
                allowed_catalogs=catalogs,
                dialect=dialect,
            )
            # Blocked wrong catalog/project
            with self.assertRaises(SQLValidationError):
                parse_read_only_select(
                    f"SELECT * FROM evil_cat.{sch}.orders",
                    allowed_tables=frozenset({"orders"}),
                    allowed_schemas=schemas,
                    allowed_catalogs=catalogs,
                    dialect=dialect,
                )
            # Blocked wrong schema
            with self.assertRaises(SQLValidationError):
                parse_read_only_select(
                    f"SELECT * FROM {cat}.secret_schema.orders",
                    allowed_tables=frozenset({"orders"}),
                    allowed_schemas=schemas,
                    allowed_catalogs=catalogs,
                    dialect=dialect,
                )

        # 2. SQL Server schema-qualified & legacy dbo permissions without widening access
        mssql_schemas, mssql_catalogs = get_connector_allowed_schemas_and_catalogs(
            "mssql", allowed_tables=frozenset({"dbo.orders", "hr.salaries"})
        )
        parse_read_only_select(
            "SELECT * FROM hr.salaries",
            allowed_tables=frozenset({"dbo.orders", "hr.salaries"}),
            allowed_schemas=mssql_schemas,
            allowed_catalogs=mssql_catalogs,
            dialect="mssql",
        )
        with self.assertRaises(SQLValidationError):
            parse_read_only_select(
                "SELECT * FROM other.salaries",
                allowed_tables=frozenset({"dbo.orders", "hr.salaries"}),
                allowed_schemas=mssql_schemas,
                allowed_catalogs=mssql_catalogs,
                dialect="mssql",
            )
        # Legacy bare role permission ("orders") only matches dbo.orders, never hr.orders
        ctx = TenantContext(
            tenant_id="t-1", tenant_name="Acme", tenant_slug="acme",
            role_id="r-1", role_name="Analyst", is_admin=False,
            can_manage_sources=False, can_query=True, can_export=True,
        )
        has_acc, permitted = filter_tables_for_role(
            ctx,
            source_type="connection",
            source_id="c-1",
            source_tables=["dbo.orders", "hr.orders"],
            perm_map={("connection", "c-1"): {"allow_all_tables": False, "allowed_tables": ["orders"]}},
        )
        self.assertTrue(has_acc)
        self.assertEqual(permitted, ["dbo.orders"])

        # 3. Early validation in query_service.py & sql_agent.py receives allowed_schemas/allowed_catalogs
        exec_called = {"n": 0}
        def _fail_if_called(*_a, **_kw):
            exec_called["n"] += 1
            raise AssertionError("executor_fn should not be called when catalog is blocked")

        with patch(
            "services.query_service.generate_ai_plan",
            return_value={
                "mode": "queries",
                "language": "en",
                "items": [{"sub_question": "q", "sql": "SELECT * FROM other_cat.sales.orders", "explanation": "x"}],
            },
        ):
            res = process_intelligent_question(
                "show orders",
                lambda: None,
                schema_text="orders(id)",
                allowed_tables=frozenset({"orders"}),
                allowed_schemas=frozenset({"sales"}),
                allowed_catalogs=frozenset({"prod_cat"}),
                dialect="databricks",
                executor_fn=_fail_if_called,
            )
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(exec_called["n"], 0)

        with self.assertRaises(SQLValidationError):
            run_sql_agent_verification(
                question="show orders",
                initial_sql="SELECT * FROM other_cat.sales.orders",
                initial_explanation="x",
                schema_text="orders(id)",
                allowed_tables=frozenset({"orders"}),
                allowed_schemas=frozenset({"sales"}),
                allowed_catalogs=frozenset({"prod_cat"}),
                dialect="databricks",
                agent_config={"enabled": True, "max_review_attempts": 0},
            )

        # 4. Allowed and blocked names for every supported dialect
        dialect_cases = [
            ("postgres", "SELECT id FROM public.orders", "SELECT id FROM private.orders", None, None),
            ("sqlite", "SELECT id FROM orders", "SELECT id FROM main_other.orders", None, None),
            ("mysql", "SELECT id FROM sales_db.orders", "SELECT id FROM secret_db.orders", frozenset({"sales_db"}), None),
            ("mariadb", "SELECT id FROM sales_db.orders", "SELECT id FROM secret_db.orders", frozenset({"sales_db"}), None),
            ("mssql", "SELECT id FROM dbo.orders", "SELECT id FROM secret.orders", frozenset({"dbo"}), None),
            ("oracle", "SELECT id FROM app_user.orders", "SELECT id FROM sys_user.orders", frozenset({"app_user"}), None),
            ("snowflake", "SELECT id FROM public.orders", "SELECT id FROM secret.orders", frozenset({"public"}), frozenset({"prod_db"})),
            ("bigquery", "SELECT id FROM my_proj.analytics.orders", "SELECT id FROM other_proj.analytics.orders", frozenset({"analytics"}), frozenset({"my_proj"})),
            ("redshift", "SELECT id FROM public.orders", "SELECT id FROM secret.orders", frozenset({"public"}), None),
            ("databricks", "SELECT id FROM prod_cat.default.orders", "SELECT id FROM other_cat.default.orders", frozenset({"default"}), frozenset({"prod_cat"})),
            ("clickhouse", "SELECT id FROM analytics.orders", "SELECT id FROM system.orders", frozenset({"analytics"}), None),
            ("duckdb", "SELECT id FROM public.orders", "SELECT id FROM secret.orders", None, None),
        ]
        for dial, ok_sql, bad_sql, sch_set, cat_set in dialect_cases:
            parse_read_only_select(
                ok_sql,
                allowed_tables=frozenset({"orders"}),
                allowed_schemas=sch_set,
                allowed_catalogs=cat_set,
                dialect=dial,
            )
            with self.assertRaises(SQLValidationError, msg=f"Dialect {dial} failed to block {bad_sql}"):
                parse_read_only_select(
                    bad_sql,
                    allowed_tables=frozenset({"orders"}),
                    allowed_schemas=sch_set,
                    allowed_catalogs=cat_set,
                    dialect=dial,
                )

    def test_item5_query_time_limits_and_timeout_errors(self):
        from sqlalchemy import create_engine
        from services.ai_intelligence import is_retryable_sql_error
        from services.dataset_service import DatasetServiceError
        from services.demo_db import execute_public_demo_query
        from services.query_service import process_intelligent_question

        # 1. Actual SQLite timeout using a very short deadline on execute_public_demo_query
        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT)")
            conn.exec_driver_sql("INSERT INTO employees (id, name) VALUES (1, 'Alice')")

        slow_sql = (
            "WITH RECURSIVE cnt(x) AS ("
            "SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 5000000"
            ") SELECT COUNT(*) AS n FROM cnt CROSS JOIN employees"
        )
        with self.assertRaisesRegex(TimeoutError, "timed out"):
            execute_public_demo_query(eng, slow_sql, timeout_seconds=0.005)

        # 2. Timeouts are never auto-retried
        self.assertFalse(is_retryable_sql_error(TimeoutError("Query timed out after 0.005s")))
        self.assertFalse(is_retryable_sql_error(RuntimeError("sqlite3.OperationalError: interrupted")))
        self.assertFalse(is_retryable_sql_error(RuntimeError("canceling statement due to statement timeout")))

        with (
            patch(
                "services.query_service.generate_ai_plan",
                return_value={
                    "mode": "queries",
                    "language": "en",
                    "items": [{"sub_question": "q", "sql": "SELECT id FROM employees", "explanation": "x"}],
                },
            ),
            patch("services.query_service.retry_sql_for_error") as retry_mock,
        ):
            res_q = process_intelligent_question(
                "count employees",
                lambda: eng,
                schema_text="employees(id, name)",
                allowed_tables=frozenset({"employees"}),
                dialect="sqlite",
                executor_fn=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("Query timed out after 3s")),
            )
        self.assertEqual(res_q["status"], "sql_error")
        retry_mock.assert_not_called()

        # 3. Manual SQL & dashboard widget refresh return clear timeout message (not generic error)
        from services.auth_service import AuthenticatedUser
        fake_user = AuthenticatedUser(
            user_id="u-1", email="u1@example.com", full_name="User 1",
            role="user", is_active=True, email_verified=True,
            access_token="tok-1", refresh_token="ref-1",
        )
        with (
            patch("web_app._require_verified_user", return_value=fake_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "employees(id)", frozenset({"employees"}))),
            patch("web_app._execute_dataset_manual_sql", side_effect=DatasetServiceError("Query timed out after 5 seconds. Please simplify the query.")),
        ):
            req_ds = _make_request(
                "POST",
                "/api/datasets/ds-1/execute-sql",
                path_params={"dataset_id": "ds-1"},
                json_body={"sql": "SELECT id FROM employees"},
            )
            res_ds = _run(web_app.api_datasets_execute_sql(req_ds))
        self.assertEqual(res_ds.status_code, 408)
        self.assertIn("timed out", json.loads(res_ds.body.decode("utf-8"))["error"].lower())

        with (
            patch("web_app._require_verified_user", return_value=fake_user),
            patch("web_app._resolve_tenant_ctx", return_value=None),
            patch("web_app.get_dashboard_widget", return_value={"source_type": "dataset", "source_id": "ds-1", "saved_sql": "SELECT id FROM employees"}),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "employees(id)", frozenset({"employees"}))),
            patch("web_app._execute_dataset_manual_sql", side_effect=DatasetServiceError("Query timed out after 5 seconds. Please simplify the query.")),
        ):
            req_w = _make_request(
                "POST",
                "/api/dashboards/widgets/w-1/refresh",
                path_params={"widget_id": "w-1"},
            )
            res_w = _run(web_app.api_dashboards_refresh_widget(req_w))
        self.assertEqual(res_w.status_code, 408)
        self.assertIn("timed out", json.loads(res_w.body.decode("utf-8"))["error"].lower())

    def test_review_item1_connection_handover_uniqueness_and_atomicity(self):
        import threading
        from types import SimpleNamespace
        from services.auth_service import AuthenticationError, AuthenticatedUser, delete_user_account
        from services.connection_service import save_user_connection

        # 1. Migration 017 defines partial unique indexes, pre-checks, atomic FOR UPDATE RPC, and rollback SQL
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "migrations", "017_connection_scope_uniqueness_and_handover.sql"), "r", encoding="utf-8") as fh:
            m17 = fh.read()
        self.assertIn("ux_user_connections_tenant_name", m17)
        self.assertIn("ux_user_connections_solo_name", m17)
        self.assertIn("handover_user_tenant_resources", m17)
        self.assertIn("FOR UPDATE", m17)
        self.assertIn("ROLLBACK SQL", m17)

        # 2. Same-named connections (solo Admin A "Prod DB" vs tenant Member B "Prod DB") + failure halfway + retry
        db_lock = threading.Lock()
        state = {
            "user_connections": [
                {"id": "c-solo-a", "user_id": "u-admin-a", "tenant_id": None, "name": "Prod DB"},
                {"id": "c-ten-b", "user_id": "u-mem-b", "tenant_id": "t-1", "name": "Prod DB"},
            ],
            "dashboards": [
                {"id": "d-1", "user_id": "u-mem-b", "tenant_id": "t-1", "name": "Sales"},
            ],
            "dashboard_widgets": [
                {"id": "w-1", "user_id": "u-mem-b", "tenant_id": "t-1", "title": "KPI"},
            ],
            "memberships": [
                {"tenant_id": "t-1", "user_id": "u-admin-a", "is_active": True, "tenant_roles": {"is_admin": True}, "tenants": {"name": "Acme"}},
                {"tenant_id": "t-1", "user_id": "u-mem-b", "is_active": True, "tenant_roles": {"is_admin": False}, "tenants": {"name": "Acme"}},
            ],
            "fail_table": "dashboards",
            "deleted_users": [],
        }

        class _Q:
            def __init__(self, tbl):
                self.tbl = tbl
                self.filters = {}
                self.op = "select"
                self.upd = None

            def select(self, *_a):
                return self

            def update(self, data):
                self.op = "update"
                self.upd = dict(data)
                return self

            def eq(self, k, v):
                self.filters[k] = v
                return self

            def execute(self):
                with db_lock:
                    if self.tbl == "tenant_memberships":
                        uid = self.filters.get("user_id")
                        rows = [r for r in state["memberships"] if r["is_active"] and (uid is None or r["user_id"] == uid)]
                        return SimpleNamespace(data=rows)
                    if self.op == "update":
                        if state.get("fail_table") == self.tbl:
                            raise RuntimeError(f"transient {self.tbl} failure")
                        for r in state[self.tbl]:
                            if all(r.get(k) == v for k, v in self.filters.items()):
                                r.update(self.upd)
                        return SimpleNamespace(data=[])
                return SimpleNamespace(data=[])

        class _Svc:
            def __init__(self):
                self.auth = SimpleNamespace(
                    admin=SimpleNamespace(
                        delete_user=lambda uid: state["deleted_users"].append(uid)
                    )
                )

            def table(self, name):
                return _Q(name)

        mem_b = AuthenticatedUser(
            user_id="u-mem-b", email="b@example.com", full_name="B", role="user",
            is_active=True, email_verified=True, access_token="t-b", refresh_token="r-b",
        )
        # First attempt fails halfway (after user_connections, at dashboards)
        with (
            patch("services.auth_service.verify_session", return_value=mem_b),
            patch("services.auth_service._jwt_auth_age_seconds", return_value=10.0),
        ):
            with self.assertRaisesRegex(AuthenticationError, "aborted"):
                delete_user_account("t-b", confirmation="DELETE", service_client_factory=_Svc)
        self.assertEqual(state["deleted_users"], [])
        self.assertEqual(state["user_connections"][1]["user_id"], "u-admin-a")
        self.assertEqual(state["dashboards"][0]["user_id"], "u-mem-b")

        # Retry succeeds and preserves both same-named connections
        state["fail_table"] = None
        with (
            patch("services.auth_service.verify_session", return_value=mem_b),
            patch("services.auth_service._jwt_auth_age_seconds", return_value=10.0),
            patch("services.dataset_service.delete_all_user_datasets"),
            patch("services.auth_service.evict_user_sessions"),
        ):
            delete_user_account("t-b", confirmation="DELETE", service_client_factory=_Svc)
        self.assertEqual(state["deleted_users"], ["u-mem-b"])
        self.assertEqual(state["user_connections"][0]["name"], "Prod DB")
        self.assertIsNone(state["user_connections"][0]["tenant_id"])
        self.assertEqual(state["user_connections"][1]["name"], "Prod DB")
        self.assertEqual(state["user_connections"][1]["user_id"], "u-admin-a")
        self.assertEqual(state["dashboards"][0]["user_id"], "u-admin-a")
        self.assertEqual(state["dashboard_widgets"][0]["user_id"], "u-admin-a")

        # 3. Two admins deleting concurrently via atomic RPC: one succeeds, second is blocked
        rpc_lock = threading.Lock()
        active_admins = {"u-a1", "u-a2"}
        barrier = threading.Barrier(2)

        class _ConcurrentSvc:
            def __init__(self):
                self.auth = SimpleNamespace(admin=SimpleNamespace(delete_user=lambda _uid: None))

            def rpc(self, fn_name, params):
                uid = params["p_user_id"]
                def _exec():
                    barrier.wait(timeout=3)
                    with rpc_lock:
                        if uid in active_admins and len(active_admins - {uid}) == 0:
                            raise RuntimeError("LAST_ACTIVE_ADMIN:Acme")
                        active_admins.discard(uid)
                        return SimpleNamespace(data=None)
                return SimpleNamespace(execute=_exec)

        results = []
        def _delete_admin(uid):
            u = AuthenticatedUser(
                user_id=uid, email=f"{uid}@ex.com", full_name=uid, role="user",
                is_active=True, email_verified=True, access_token=uid, refresh_token=uid,
            )
            try:
                with (
                    patch("services.auth_service.verify_session", return_value=u),
                    patch("services.auth_service._jwt_auth_age_seconds", return_value=10.0),
                    patch("services.dataset_service.delete_all_user_datasets"),
                    patch("services.auth_service.evict_user_sessions"),
                ):
                    delete_user_account(uid, confirmation="DELETE", service_client_factory=_ConcurrentSvc)
                results.append(("ok", uid))
            except AuthenticationError as exc:
                results.append(("blocked", str(exc)))

        t1 = threading.Thread(target=_delete_admin, args=("u-a1",))
        t2 = threading.Thread(target=_delete_admin, args=("u-a2",))
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(sorted(r[0] for r in results), ["blocked", "ok"])
        self.assertEqual(len(active_admins), 1)

        # 4. save_user_connection scopes solo lookup with is_("tenant_id", "null")
        is_calls = []
        class _SaveQ:
            def select(self, *_a): return self
            def eq(self, *_a): return self
            def is_(self, k, v):
                is_calls.append((k, v))
                return self
            def limit(self, *_a): return self
            def insert(self, data):
                self._ins = dict(data, id="c-new")
                return self
            def execute(self):
                return SimpleNamespace(data=[getattr(self, "_ins", {})] if hasattr(self, "_ins") else [])
        class _SaveSvc:
            def table(self, _name): return _SaveQ()

        with (
            patch("services.connection_service.validate_remote_host_ssrf"),
            patch("services.connection_service.encrypt_secret", return_value="enc"),
            patch("services.connection_service.write_audit_log"),
        ):
            summary = save_user_connection(
                user_id="u-1", user_email="u1@ex.com", name="Prod DB",
                provider="postgresql", host="db.example.com", port=5432,
                dbname="app", db_user="ro", password="pw",
                discover_schema=False, tenant_id=None, service_client_factory=_SaveSvc,
            )
        self.assertEqual(summary.name, "Prod DB")
        self.assertIn(("tenant_id", "null"), is_calls)

    def test_review_item2_migration_016_and_null_user_id_safety(self):
        from services.connection_service import _row_to_summary

        # 1. NULL user_id in user_connections never becomes the string "None"
        summary = _row_to_summary({
            "id": "c-1",
            "user_id": None,
            "name": "Company DB",
            "provider": "postgresql",
            "host": "db.example.com",
            "port": 5432,
            "dbname": "app",
            "db_user": "ro",
            "sslmode": "require",
        })
        self.assertIsNone(summary.user_id)

        # 2. Migration 016 is transactional, idempotent, has pre/post checks, solo cleanup trigger, CHECK, and rollback
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "migrations", "016_account_deletion_preserve_tenant_data.sql"), "r", encoding="utf-8") as fh:
            m16 = fh.read()
        self.assertIn("BEGIN;", m16)
        self.assertIn("COMMIT;", m16)
        self.assertIn("Migration 016 pre-check failed", m16)
        self.assertIn("Migration 016 post-check failed", m16)
        self.assertIn("CHECK (user_id IS NOT NULL OR tenant_id IS NOT NULL)", m16)
        self.assertIn("BEFORE DELETE ON auth.users", m16)
        self.assertIn("DELETE FROM public.user_connections WHERE user_id = OLD.id AND tenant_id IS NULL;", m16)
        self.assertIn("DELETE FROM public.dashboards WHERE user_id = OLD.id AND tenant_id IS NULL;", m16)
        self.assertIn("DELETE FROM public.dashboard_widgets WHERE user_id = OLD.id AND tenant_id IS NULL;", m16)
        self.assertIn("ROLLBACK SQL", m16)

    def test_review_item3_dashboard_connections_query_logs_rls(self):
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "migrations", "018_tighten_dashboards_connections_query_logs_rls.sql"), "r", encoding="utf-8") as fh:
            m18 = fh.read()
        self.assertIn("REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets, public.user_connections, public.query_logs", m18)
        self.assertIn("FROM PUBLIC, anon, authenticated;", m18)
        self.assertIn("dashboards_select_own_or_member", m18)
        self.assertIn("dashboards_write_own_or_admin", m18)
        self.assertIn("dashboards_delete_own_or_admin", m18)
        self.assertIn("dashboard_widgets_select_own_or_member", m18)
        self.assertIn("dashboard_widgets_delete_own_or_admin", m18)
        self.assertIn("tr.is_admin = true", m18)
        self.assertIn("ROLLBACK SQL", m18)

    def test_review_item4_email_confirmation_types_and_resend(self):
        from types import SimpleNamespace
        from services.auth_service import AuthenticationError, confirm_signup_with_token_hash

        # 1. Accepts type=email and type=signup
        for ok_type in ("email", "signup"):
            anon = MagicMock()
            anon.auth.verify_otp.return_value = SimpleNamespace(
                session=None,
                user=SimpleNamespace(id="u-1", email="u1@example.com"),
            )
            res = confirm_signup_with_token_hash(
                "tok-hash-1",
                otp_type=ok_type,
                anon_client_factory=lambda: anon,
                service_client_factory=lambda: MagicMock(),
            )
            self.assertEqual(res["status"], "ok")
            anon.auth.verify_otp.assert_called_once_with({"token_hash": "tok-hash-1", "type": ok_type})

        # 2. Rejects any other type (including email_change, recovery, magiclink)
        for bad_type in ("email_change", "recovery", "magiclink", "invite"):
            anon_bad = MagicMock()
            with self.assertRaisesRegex(AuthenticationError, "Invalid email confirmation link type"):
                confirm_signup_with_token_hash(
                    "tok-hash-1",
                    otp_type=bad_type,
                    anon_client_factory=lambda: anon_bad,
                    service_client_factory=lambda: MagicMock(),
                )
            anon_bad.auth.verify_otp.assert_not_called()

        # 3. Resend confirmation endpoint works without enumerating accounts
        anon_resend = MagicMock()
        with (
            patch("services.auth_service.create_anon_client", return_value=anon_resend),
            patch("services.auth_service.write_audit_log"),
        ):
            req = _make_request(
                "POST",
                "/api/auth/resend-confirmation",
                json_body={"email": "User@Example.COM"},
            )
            res_r = _run(web_app.api_auth_resend_confirmation(req))
        self.assertEqual(res_r.status_code, 200)
        self.assertIn("confirmation link has been sent", json.loads(res_r.body.decode("utf-8"))["message"].lower())
        anon_resend.auth.resend.assert_called_once()
        resend_arg = anon_resend.auth.resend.call_args[0][0]
        self.assertEqual(resend_arg["type"], "signup")
        self.assertEqual(resend_arg["email"], "user@example.com")
        self.assertTrue(resend_arg["options"]["email_redirect_to"].endswith("/confirm-email"))

        # 4. confirm_email.html keeps confirm button, rejects other types, and includes resend form
        root_dir = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root_dir, "web", "confirm_email.html"), "r", encoding="utf-8") as fh:
            ce_html = fh.read()
        self.assertIn('id="ce-btn"', ce_html)
        self.assertIn('otpType !== "email" && otpType !== "signup"', ce_html)
        self.assertIn('id="ce-resend-form"', ce_html)
        self.assertIn("/api/auth/resend-confirmation", ce_html)


if __name__ == "__main__":
    unittest.main()
