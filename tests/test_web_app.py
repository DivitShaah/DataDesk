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
        req_bad = _make_request("GET", "/api/auth/oauth/github", headers={"host": "127.0.0.1:8000"})
        req_bad.path_params["provider"] = "github"
        bad = _run(web_app.api_auth_oauth_start(req_bad))
        self.assertEqual(bad.status_code, 400)

        with patch("web_app.get_oauth_flow", return_value=("https://example.supabase.co/auth/v1/authorize?provider=google", "ver-1")):
            req_ok = _make_request("GET", "/api/auth/oauth/google", headers={"host": "127.0.0.1:8000"})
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
                    _make_request(
                        "POST",
                        "/api/auth/reset-password",
                        json_body={"email": "nobody@example.com"},
                        headers={"host": "127.0.0.1:8000"},
                    )
                )
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn("If an account exists", json.loads(res.body.decode("utf-8"))["message"])
            mock_reset.assert_called_once()
            self.assertTrue(mock_reset.call_args.kwargs["redirect_to"].endswith("/login"))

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
                        headers={"host": "127.0.0.1:8000"},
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
                        headers={"host": "127.0.0.1:8000"},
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

    def test_h2_run_in_pool_offloads_to_threadpool_under_event_loop_and_keeps_contextvars(self):
        import concurrent.futures
        import threading
        from services.ai_gateway import get_ai_request_context

        main_tid = threading.get_ident()
        observed: dict[str, object] = {}

        async def _fake_threadpool(func, *args, **kwargs):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(func, *args, **kwargs).result()

        def _fake_demo(_question, _engine_factory):
            observed["tid"] = threading.get_ident()
            observed["ctx"] = get_ai_request_context()
            return {"status": "empty", "language": "en", "results": []}

        with (
            patch("web_app.asyncio.get_running_loop", return_value=object()),
            patch("web_app.run_in_threadpool", side_effect=_fake_threadpool) as mock_pool,
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.process_demo_question", side_effect=_fake_demo),
        ):
            res = _run(web_app.api_demo_query(_make_request("POST", "/api/demo/query", json_body={"question": "test"})))

        self.assertEqual(res.status_code, 200)
        mock_pool.assert_called_once()
        self.assertNotEqual(observed.get("tid"), main_tid)
        self.assertEqual(observed["ctx"]["workspace_scope"], "public_demo")
        self.assertIsNone(get_ai_request_context())

        auth_tids: list[int] = []
        user = AuthenticatedUser(
            user_id="u-pool",
            email="pool@example.com",
            full_name="Pool User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-pool",
            refresh_token="ref-pool",
        )

        def _fake_auth(_req):
            auth_tids.append(threading.get_ident())
            return user

        with (
            patch("web_app.asyncio.get_running_loop", return_value=object()),
            patch("web_app.run_in_threadpool", side_effect=_fake_threadpool) as mock_pool_me,
            patch("web_app._require_verified_user", side_effect=_fake_auth),
            patch("web_app.complete_pending_tenant_onboarding", return_value={"status": "none"}),
            patch("web_app._resolve_tenant_ctx", return_value=None),
        ):
            me_res = _run(web_app.api_auth_me(_make_request("GET", "/api/auth/me")))

        self.assertEqual(me_res.status_code, 200)
        mock_pool_me.assert_called_once()
        self.assertEqual(len(auth_tids), 1)
        self.assertNotEqual(auth_tids[0], main_tid)

        # Sync _run(coro) fallback still works without a running event loop.
        sync_val = _run(web_app._run_in_pool(lambda x: x + 1, 41))
        self.assertEqual(sync_val, 42)

    def test_h3_get_client_ip_ignores_untrusted_proxy_headers(self):
        def _req_from(client_host: str, headers: dict[str, str]) -> Request:
            raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
            return Request(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/api/health",
                    "headers": raw_headers,
                    "path_params": {},
                    "client": (client_host, 5000),
                }
            )

        spoof_headers = {
            "x-forwarded-for": "1.2.3.4, 5.6.7.8",
            "cf-connecting-ip": "9.9.9.9",
        }
        with patch("web_app.get_setting", return_value=""):
            self.assertEqual(web_app._get_client_ip(_req_from("203.0.113.9", spoof_headers)), "203.0.113.9")

        with patch("web_app.get_setting", return_value="10.0.0.0/8"):
            # Untrusted direct client cannot spoof via headers.
            self.assertEqual(web_app._get_client_ip(_req_from("203.0.113.9", spoof_headers)), "203.0.113.9")
            # Trusted proxy prefers CF-Connecting-IP when present.
            self.assertEqual(
                web_app._get_client_ip(_req_from("10.0.0.1", {"cf-connecting-ip": "198.51.100.42"})),
                "198.51.100.42",
            )
            # Trusted proxy walks X-Forwarded-For from right to left, skipping trusted hops.
            self.assertEqual(
                web_app._get_client_ip(
                    _req_from("10.0.0.1", {"x-forwarded-for": "9.9.9.9, 198.51.100.42, 10.0.0.2"})
                ),
                "198.51.100.42",
            )

    def test_h5_routes_reset_password_confirm_update_password_and_delete_account(self):
        from services.auth_service import AuthenticationError

        route_paths = {(r.path, frozenset(r.methods or ())) for r in web_app.routes}
        self.assertIn(("/reset-password", frozenset({"GET", "HEAD"})), route_paths)
        self.assertIn(("/api/auth/reset-password/confirm", frozenset({"POST"})), route_paths)
        self.assertIn(("/api/auth/update-password", frozenset({"POST"})), route_paths)
        self.assertIn(("/api/auth/account", frozenset({"DELETE"})), route_paths)

        user = AuthenticatedUser(
            user_id="u-h5",
            email="h5@example.com",
            full_name="H5 User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="acc-h5",
            refresh_token="ref-h5",
        )

        # GET /reset-password serves 404 when reset_password.html is absent, 200 when present.
        with patch("pathlib.Path.is_file", return_value=False):
            res_missing = _run(web_app.page_reset_password(_make_request("GET", "/reset-password")))
        self.assertEqual(res_missing.status_code, 404)
        res_page = _run(web_app.page_reset_password(_make_request("GET", "/reset-password")))
        self.assertEqual(res_page.status_code, 200)

        # POST /api/auth/reset-password/confirm
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("services.auth_service.complete_password_reset_with_token_hash", create=True, return_value=user) as mock_confirm,
            patch("web_app.resolve_user_tenant_context", return_value=None),
        ):
            res_confirm = _run(
                web_app.api_auth_reset_confirm(
                    _make_request(
                        "POST",
                        "/api/auth/reset-password/confirm",
                        json_body={"token_hash": "hash-123", "new_password": "NewStrongPassword1!"},
                    )
                )
            )
        self.assertEqual(res_confirm.status_code, 200)
        self.assertEqual(json.loads(res_confirm.body.decode("utf-8"))["status"], "ok")
        mock_confirm.assert_called_once_with(token_hash="hash-123", new_password="NewStrongPassword1!")
        cookies = [v.decode("latin-1") for k, v in res_confirm.raw_headers if k == b"set-cookie"]
        self.assertTrue(any("nl2sql_access_token=acc-h5" in c for c in cookies))

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch(
                "services.auth_service.complete_password_reset_with_token_hash",
                create=True,
                side_effect=AuthenticationError("Invalid or expired token."),
            ),
        ):
            res_confirm_bad = _run(
                web_app.api_auth_reset_confirm(
                    _make_request(
                        "POST",
                        "/api/auth/reset-password/confirm",
                        json_body={"token_hash": "bad", "new_password": "NewStrongPassword1!"},
                    )
                )
            )
        self.assertEqual(res_confirm_bad.status_code, 400)

        # POST /api/auth/update-password requires auth, returns 200 on success, 400 on error.
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", side_effect=AuthenticationError("Authentication required.")),
        ):
            res_upd_401 = _run(
                web_app.api_auth_update_password(
                    _make_request("POST", "/api/auth/update-password", json_body={"new_password": "NewStrongPassword1!"})
                )
            )
        self.assertEqual(res_upd_401.status_code, 401)

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("services.auth_service.update_user_password", create=True, return_value=None) as mock_upd,
        ):
            res_upd = _run(
                web_app.api_auth_update_password(
                    _make_request(
                        "POST",
                        "/api/auth/update-password",
                        json_body={"current_password": "OldPassword1!", "new_password": "NewStrongPassword1!"},
                    )
                )
            )
        self.assertEqual(res_upd.status_code, 200)
        mock_upd.assert_called_once_with(user, new_password="NewStrongPassword1!", current_password="OldPassword1!")

        # DELETE /api/auth/account requires auth, clears cookies on success, returns 400 on error.
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("services.auth_service.delete_user_account", create=True, return_value=None) as mock_del,
        ):
            res_del = _run(
                web_app.api_auth_delete_account(
                    _make_request(
                        "DELETE",
                        "/api/auth/account",
                        json_body={"confirmation": "DELETE", "current_password": "OldPassword1!"},
                    )
                )
            )
        self.assertEqual(res_del.status_code, 200)
        mock_del.assert_called_once_with(user, confirmation="DELETE", current_password="OldPassword1!")
        del_cookies = [v.decode("latin-1") for k, v in res_del.raw_headers if k == b"set-cookie"]
        self.assertTrue(any(c.startswith("nl2sql_access_token=") and "max-age=0" in c.lower() for c in del_cookies))

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch(
                "services.auth_service.delete_user_account",
                create=True,
                side_effect=AuthenticationError("Type DELETE to confirm."),
            ),
        ):
            res_del_bad = _run(
                web_app.api_auth_delete_account(
                    _make_request("DELETE", "/api/auth/account", json_body={"confirmation": "nope"})
                )
            )
        self.assertEqual(res_del_bad.status_code, 400)

        # Rate limiting applied to all 3 H5 mutating endpoints.
        blocked = web_app.JSONResponse({"error": "Rate limit exceeded."}, status_code=429)
        for handler, method, path, expected_scope in (
            (web_app.api_auth_reset_confirm, "POST", "/api/auth/reset-password/confirm", "reset_confirm"),
            (web_app.api_auth_update_password, "POST", "/api/auth/update-password", "update_password"),
            (web_app.api_auth_delete_account, "DELETE", "/api/auth/account", "delete_account"),
        ):
            with self.subTest(path=path):
                with patch("web_app._rate_limit_response", return_value=blocked) as mock_rl:
                    rl_res = _run(handler(_make_request(method, path)))
                self.assertEqual(rl_res.status_code, 429)
                self.assertEqual(mock_rl.call_args.kwargs.get("scope"), expected_scope)

    def test_h15_extract_bearer_tokens_never_falls_back_to_refresh_cookie(self):
        # Bearer header present without X-Refresh-Token must NEVER fall back to nl2sql_refresh_token cookie.
        req_bearer_only = _make_request(
            "GET",
            "/api/auth/me",
            headers={
                "authorization": "Bearer header-tok",
                "cookie": "nl2sql_access_token=cookie-acc; nl2sql_refresh_token=cookie-ref",
            },
        )
        self.assertEqual(web_app._extract_bearer_tokens(req_bearer_only), ("header-tok", ""))

        # Bearer header present WITH X-Refresh-Token uses X-Refresh-Token, not cookie.
        req_bearer_and_header_ref = _make_request(
            "GET",
            "/api/auth/me",
            headers={
                "authorization": "Bearer header-tok",
                "x-refresh-token": "header-ref",
                "cookie": "nl2sql_access_token=cookie-acc; nl2sql_refresh_token=cookie-ref",
            },
        )
        self.assertEqual(web_app._extract_bearer_tokens(req_bearer_and_header_ref), ("header-tok", "header-ref"))

        # Empty Bearer header still must NOT fall back to cookies.
        req_empty_bearer = _make_request(
            "GET",
            "/api/auth/me",
            headers={
                "authorization": "Bearer ",
                "cookie": "nl2sql_access_token=cookie-acc; nl2sql_refresh_token=cookie-ref",
            },
        )
        self.assertEqual(web_app._extract_bearer_tokens(req_empty_bearer), ("", ""))

        # No Authorization header falls back to both cookies as before.
        req_cookies = _make_request(
            "GET",
            "/api/auth/me",
            headers={"cookie": "nl2sql_access_token=cookie-acc; nl2sql_refresh_token=cookie-ref"},
        )
        self.assertEqual(web_app._extract_bearer_tokens(req_cookies), ("cookie-acc", "cookie-ref"))

    def test_m1_export_enforces_can_export_and_sets_truncated_header(self):
        from services.tenant_service import TenantContext

        member_user = AuthenticatedUser(
            user_id="u-noexp",
            email="noexp@example.com",
            full_name="No Export",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-noexp",
            refresh_token="ref-noexp",
        )
        no_export_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-view",
            role_name="Viewer",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=False,
        )

        # can_export=False is blocked (403) on both excel and pdf exports.
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
        ):
            r_xlsx = _run(
                web_app.api_export_excel(
                    _make_request(
                        "POST",
                        "/api/export/excel",
                        headers={"authorization": "Bearer tok-noexp"},
                        json_body={"columns": ["a"], "rows": [{"a": 1}]},
                    )
                )
            )
            r_pdf = _run(
                web_app.api_export_pdf(
                    _make_request(
                        "POST",
                        "/api/export/pdf",
                        headers={"cookie": "nl2sql_access_token=tok-noexp"},
                        json_body={"columns": ["a"], "rows": [{"a": 1}]},
                    )
                )
            )
        self.assertEqual(r_xlsx.status_code, 403)
        self.assertEqual(r_pdf.status_code, 403)

        # Partial auth state (refresh token or company slug cookie without access token) must NOT bypass check.
        with patch("web_app._rate_limit_response", return_value=None):
            r_ref_only = _run(
                web_app.api_export_excel(
                    _make_request(
                        "POST",
                        "/api/export/excel",
                        headers={"cookie": "nl2sql_refresh_token=ref-only"},
                        json_body={"columns": ["a"], "rows": [{"a": 1}]},
                    )
                )
            )
            r_slug_only = _run(
                web_app.api_export_pdf(
                    _make_request(
                        "POST",
                        "/api/export/pdf",
                        headers={"cookie": "nl2sql_company_slug=acme"},
                        json_body={"columns": ["a"], "rows": [{"a": 1}]},
                    )
                )
            )
        self.assertEqual(r_ref_only.status_code, 401)
        self.assertEqual(r_slug_only.status_code, 401)

        # >200 rows sets X-Export-Truncated: true and caps at 200 rows.
        big_rows = [{"a": i} for i in range(205)]
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app.dataframe_to_excel_bytes", return_value=b"PK\x03\x04") as mock_xlsx,
            patch("web_app.dataframe_to_pdf_bytes", return_value=b"%PDF-1.4") as mock_pdf,
        ):
            r_xlsx_big = _run(
                web_app.api_export_excel(
                    _make_request("POST", "/api/export/excel", json_body={"columns": ["a"], "rows": big_rows})
                )
            )
            r_pdf_big = _run(
                web_app.api_export_pdf(
                    _make_request("POST", "/api/export/pdf", json_body={"columns": ["a"], "rows": big_rows})
                )
            )
            r_xlsx_small = _run(
                web_app.api_export_excel(
                    _make_request("POST", "/api/export/excel", json_body={"columns": ["a"], "rows": big_rows[:200]})
                )
            )
        self.assertEqual(r_xlsx_big.status_code, 200)
        self.assertEqual(r_xlsx_big.headers.get("x-export-truncated"), "true")
        self.assertEqual(len(mock_xlsx.call_args_list[0].args[1]), 200)
        self.assertEqual(r_pdf_big.status_code, 200)
        self.assertEqual(r_pdf_big.headers.get("x-export-truncated"), "true")
        self.assertEqual(len(mock_pdf.call_args.args[1]), 200)
        self.assertNotIn("x-export-truncated", r_xlsx_small.headers)

    def test_m2_security_headers_on_early_returns_and_pdf_2mb_limit(self):
        from starlette.responses import JSONResponse

        mw = web_app.SecurityHeadersMiddleware(app=MagicMock())

        async def _ok_call_next(_req):
            return JSONResponse({"ok": True}, status_code=200)

        def _assert_sec_headers(resp):
            self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
            self.assertIn("script-src 'self' 'nonce-", resp.headers.get("content-security-policy", ""))
            self.assertEqual(resp.headers.get("cache-control"), "no-store")

        # 1. CSRF 403 early return gets security headers.
        req_csrf = _make_request(
            "POST",
            "/api/export/pdf",
            headers={"origin": "https://evil.example"},
            json_body={"columns": ["a"], "rows": []},
        )
        res_csrf = _run(mw.dispatch(req_csrf, _ok_call_next))
        self.assertEqual(res_csrf.status_code, 403)
        _assert_sec_headers(res_csrf)

        # 2. /api/export/pdf allows ~1.5 MB payload through middleware.
        pdf_payload = {"columns": ["a"], "rows": [], "chart_image": "x" * (1500 * 1024)}
        pdf_ok_len = len(json.dumps(pdf_payload).encode("utf-8"))
        req_pdf_ok = _make_request(
            "POST",
            "/api/export/pdf",
            headers={
                "host": "testserver",
                "origin": "http://testserver",
                "content-type": "application/json",
                "content-length": str(pdf_ok_len),
            },
            json_body=pdf_payload,
        )
        res_pdf_ok = _run(mw.dispatch(req_pdf_ok, _ok_call_next))
        self.assertEqual(res_pdf_ok.status_code, 200)
        _assert_sec_headers(res_pdf_ok)

        # 3. /api/export/pdf >2 MB returns 413 WITH security headers.
        big_len = str(2 * 1024 * 1024 + 10)
        req_pdf_big = _make_request(
            "POST",
            "/api/export/pdf",
            headers={"host": "testserver", "origin": "http://testserver", "content-length": big_len},
        )
        res_pdf_big = _run(mw.dispatch(req_pdf_big, _ok_call_next))
        self.assertEqual(res_pdf_big.status_code, 413)
        _assert_sec_headers(res_pdf_big)

        # 4. Chunked >512 KB on normal API route returns 413 WITH security headers.
        req_chunk = _make_request(
            "POST",
            "/api/export/excel",
            headers={"host": "testserver", "origin": "http://testserver"},
            json_body={"data": "a" * (600 * 1024)},
        )
        res_chunk = _run(mw.dispatch(req_chunk, _ok_call_next))
        self.assertEqual(res_chunk.status_code, 413)
        _assert_sec_headers(res_chunk)

        # 5. Unauthenticated /api/datasets/upload rejected before buffering 22 MB.
        req_upload = _make_request(
            "POST",
            "/api/datasets/upload",
            headers={"host": "testserver", "origin": "http://testserver", "content-length": str(20 * 1024 * 1024)},
        )
        res_upload = _run(mw.dispatch(req_upload, _ok_call_next))
        self.assertEqual(res_upload.status_code, 401)
        _assert_sec_headers(res_upload)

    def test_m3_manual_execute_sql_logs_query_and_audit_without_rows(self):
        import pandas as pd
        from types import SimpleNamespace
        from services.connectors import ConnectorError
        from services.sql_validation import SQLValidationError
        from services.tenant_service import TenantContext

        demo_user = AuthenticatedUser(
            user_id="u-demo",
            email="demo@example.com",
            full_name="Demo",
            role="demo",
            is_active=True,
            email_verified=True,
            access_token="tok-d",
            refresh_token="ref-d",
        )
        member_user = AuthenticatedUser(
            user_id="u-mem",
            email="mem@example.com",
            full_name="Member",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-m",
            refresh_token="ref-m",
        )
        member_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-1",
            role_name="Analyst",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=True,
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
            cached_schema={"orders": ["id", "total"]},
        )
        secret_row_val = "SUPER_SECRET_ROW_VALUE_999"

        def _drain_bg(resp):
            self.assertIsNotNone(resp.background)
            resp.background.func(*resp.background.args, **resp.background.kwargs)

        # 1. Presentation manual SQL: ok, blocked (SQLValidationError), timeout
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=demo_user),
            patch("web_app._get_company_engine", return_value=MagicMock()),
            patch("web_app.record_query_log") as mock_qlog,
            patch("web_app.write_audit_log") as mock_alog,
        ):
            with patch("web_app.execute_read_only_query", return_value=pd.DataFrame([{"secret": secret_row_val}])):
                r_ok = _run(
                    web_app.api_presentation_execute_sql(
                        _make_request("POST", "/api/workspace/presentation/execute-sql", json_body={"sql": "SELECT secret FROM employees"})
                    )
                )
            _drain_bg(r_ok)
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(mock_qlog.call_args.kwargs["status"], "ok")
            self.assertEqual(mock_qlog.call_args.kwargs["row_count"], 1)
            self.assertNotIn(secret_row_val, str(mock_qlog.call_args))
            self.assertNotIn(secret_row_val, str(mock_alog.call_args))

            with patch("web_app.execute_read_only_query", side_effect=SQLValidationError("DROP not allowed")):
                r_blk = _run(
                    web_app.api_presentation_execute_sql(
                        _make_request("POST", "/api/workspace/presentation/execute-sql", json_body={"sql": "DROP TABLE employees"})
                    )
                )
            _drain_bg(r_blk)
            self.assertEqual(r_blk.status_code, 400)
            self.assertEqual(mock_qlog.call_args.kwargs["status"], "blocked")
            self.assertEqual(mock_alog.call_args.kwargs["event_type"], "query_blocked")

            with patch("web_app.execute_read_only_query", side_effect=TimeoutError("query timed out")):
                r_to = _run(
                    web_app.api_presentation_execute_sql(
                        _make_request("POST", "/api/workspace/presentation/execute-sql", json_body={"sql": "SELECT 1"})
                    )
                )
            _drain_bg(r_to)
            self.assertEqual(r_to.status_code, 400)
            self.assertEqual(mock_qlog.call_args.kwargs["status"], "error")
            self.assertEqual(mock_qlog.call_args.kwargs["error_code"], "timeout")

        # 2. Connection manual SQL: ok, rbac_denied, sql_validation, ConnectorError timeout
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=member_ctx),
            patch("web_app.get_owned_connection_context", return_value=(summary, MagicMock(), "pw", {})),
            patch("web_app.record_query_log") as mock_qlog,
            patch("web_app.write_audit_log") as mock_alog,
        ):
            req_conn = _make_request(
                "POST",
                "/api/connections/c-1/execute-sql",
                path_params={"conn_id": "c-1"},
                json_body={"sql": "SELECT secret FROM orders"},
            )
            with patch("web_app.filter_tables_for_role", return_value=(False, [])):
                r_rbac = _run(web_app.api_connections_execute_sql(req_conn))
            _drain_bg(r_rbac)
            self.assertEqual(r_rbac.status_code, 403)
            self.assertEqual(mock_qlog.call_args.kwargs["error_code"], "rbac_denied")
            self.assertEqual(mock_alog.call_args.kwargs["event_type"], "query_blocked")

            with (
                patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
                patch("web_app._execute_connection_manual_sql", side_effect=ConnectorError("query timed out")),
            ):
                r_to = _run(web_app.api_connections_execute_sql(req_conn))
            _drain_bg(r_to)
            self.assertEqual(r_to.status_code, 400)
            self.assertEqual(mock_qlog.call_args.kwargs["error_code"], "timeout")

            with (
                patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
                patch(
                    "web_app._execute_connection_manual_sql",
                    return_value=({"status": "ok", "row_count": 1, "rows": [{"secret": secret_row_val}]}, "PostgreSQL"),
                ),
            ):
                r_ok = _run(web_app.api_connections_execute_sql(req_conn))
            _drain_bg(r_ok)
            self.assertEqual(r_ok.status_code, 200)
            self.assertNotIn(secret_row_val, str(mock_qlog.call_args))
            self.assertNotIn(secret_row_val, str(mock_alog.call_args))

        # 3. Dataset manual SQL: rbac_denied, sql_validation, timeout
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=member_user),
            patch("web_app._resolve_tenant_ctx", return_value=member_ctx),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: MagicMock(), "schema", {"sales"})),
            patch("web_app.record_query_log") as mock_qlog,
            patch("web_app.write_audit_log") as mock_alog,
        ):
            req_ds = _make_request(
                "POST",
                "/api/datasets/d-1/execute-sql",
                path_params={"dataset_id": "d-1"},
                json_body={"sql": "SELECT 1 FROM sales"},
            )
            with patch("web_app.filter_tables_for_role", return_value=(False, [])):
                r_rbac = _run(web_app.api_datasets_execute_sql(req_ds))
            _drain_bg(r_rbac)
            self.assertEqual(r_rbac.status_code, 403)
            self.assertEqual(mock_qlog.call_args.kwargs["error_code"], "rbac_denied")

            with (
                patch("web_app.filter_tables_for_role", return_value=(True, ["sales"])),
                patch("web_app._execute_dataset_manual_sql", side_effect=SQLValidationError("blocked")),
            ):
                r_blk = _run(web_app.api_datasets_execute_sql(req_ds))
            _drain_bg(r_blk)
            self.assertEqual(r_blk.status_code, 400)
            self.assertEqual(mock_qlog.call_args.kwargs["status"], "blocked")
            self.assertEqual(mock_alog.call_args.kwargs["event_type"], "query_blocked")

            with (
                patch("web_app.filter_tables_for_role", return_value=(True, ["sales"])),
                patch("web_app._execute_dataset_manual_sql", side_effect=TimeoutError("timed out")),
            ):
                r_to = _run(web_app.api_datasets_execute_sql(req_ds))
            _drain_bg(r_to)
            self.assertEqual(r_to.status_code, 400)
            self.assertEqual(mock_qlog.call_args.kwargs["error_code"], "timeout")

    def test_l1_connections_json_validation_and_rate_limits(self):
        admin_user = AuthenticatedUser(
            user_id="u-l1",
            email="admin@example.com",
            full_name="Admin",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-l1",
            refresh_token="ref-l1",
        )
        # 1. Malformed / non-dict JSON returns 400 on test, create, update_tables
        for handler, method, path, path_params in (
            (web_app.api_connections_test, "POST", "/api/connections/test", {}),
            (web_app.api_connections_create, "POST", "/api/connections", {}),
            (web_app.api_connections_update_tables, "PUT", "/api/connections/c-1/tables", {"conn_id": "c-1"}),
        ):
            for raw_body in (b"{bad-json", b'["not","a","dict"]'):
                with (
                    patch("web_app._rate_limit_response", return_value=None),
                    patch("web_app._require_verified_user", return_value=admin_user),
                    patch("web_app._resolve_tenant_ctx", return_value=None),
                ):
                    req = _make_request(method, path, path_params=path_params)
                    req._body = raw_body
                    res = _run(handler(req))
                self.assertEqual(res.status_code, 400, f"{path} failed for {raw_body!r}")

        # 2. selected_tables must be a list
        for bad_tables in ("employees", {"a": 1}, 123, True):
            with (
                patch("web_app._rate_limit_response", return_value=None),
                patch("web_app._require_verified_user", return_value=admin_user),
                patch("web_app._resolve_tenant_ctx", return_value=None),
            ):
                req = _make_request(
                    "PUT",
                    "/api/connections/c-1/tables",
                    path_params={"conn_id": "c-1"},
                    json_body={"selected_tables": bad_tables},
                )
                res = _run(web_app.api_connections_update_tables(req))
            self.assertEqual(res.status_code, 400, f"Expected 400 for selected_tables={bad_tables!r}")
            self.assertIn("list", json.loads(res.body.decode("utf-8"))["error"].lower())

        # 3. Rate limiting applied to all 8 L1 endpoints
        blocked = web_app.JSONResponse({"error": "Rate limit exceeded."}, status_code=429)
        for handler, method, path, path_params, expected_scope in (
            (web_app.api_auth_me, "GET", "/api/auth/me", {}, "me"),
            (web_app.api_auth_logout, "POST", "/api/auth/logout", {}, "logout"),
            (web_app.api_connections_refresh, "POST", "/api/connections/c-1/refresh", {"conn_id": "c-1"}, "conn_refresh"),
            (web_app.api_tenant_overview, "GET", "/api/tenant/overview", {}, "tenant_overview"),
            (web_app.api_tenant_agent_get, "GET", "/api/tenant/agent", {}, "tenant_agent_get"),
            (web_app.api_tenant_billing_get, "GET", "/api/tenant/billing", {}, "tenant_billing_get"),
            (web_app.api_tenant_ai_status, "GET", "/api/tenant/ai-status", {}, "tenant_ai_status"),
            (web_app.api_tenant_ai_providers, "GET", "/api/tenant/ai-providers", {}, "tenant_ai_providers"),
        ):
            with self.subTest(path=path):
                with patch("web_app._rate_limit_response", return_value=blocked) as mock_rl:
                    res = _run(handler(_make_request(method, path, path_params=path_params)))
                self.assertEqual(res.status_code, 429)
                self.assertEqual(mock_rl.call_args.kwargs.get("scope"), expected_scope)

    def test_l9_robots_and_sitemap_use_app_base_url_only(self):
        with patch("web_app.get_setting", return_value="https://datadesk.example.com/"):
            robots = _run(
                web_app.page_robots_txt(
                    _make_request("GET", "/robots.txt", headers={"host": "evil.attacker.test"})
                )
            )
            sitemap = _run(
                web_app.page_sitemap_xml(
                    _make_request("GET", "/sitemap.xml", headers={"host": "evil.attacker.test"})
                )
            )
        robots_text = robots.body.decode("utf-8")
        sitemap_text = sitemap.body.decode("utf-8")
        self.assertEqual(robots.status_code, 200)
        self.assertIn("text/plain", robots.headers["content-type"])
        self.assertIn("Sitemap: https://datadesk.example.com/sitemap.xml", robots_text)
        self.assertNotIn("evil.attacker.test", robots_text)
        for priv in ("/workspace", "/app", "/login", "/reset-password"):
            self.assertIn(f"Disallow: {priv}", robots_text)
            self.assertNotIn(f"datadesk.example.com{priv}</loc>", sitemap_text)

        self.assertEqual(sitemap.status_code, 200)
        self.assertIn("application/xml", sitemap.headers["content-type"])
        self.assertNotIn("evil.attacker.test", sitemap_text)
        for pub in ("/", "/privacy", "/terms", "/cookies"):
            self.assertIn(f"<loc>https://datadesk.example.com{pub}</loc>", sitemap_text)

        # Unset APP_BASE_URL must never fall back to request Host header.
        with patch("web_app.get_setting", return_value=""):
            robots_empty = _run(
                web_app.page_robots_txt(
                    _make_request("GET", "/robots.txt", headers={"host": "evil.attacker.test"})
                )
            )
            sitemap_empty = _run(
                web_app.page_sitemap_xml(
                    _make_request("GET", "/sitemap.xml", headers={"host": "evil.attacker.test"})
                )
            )
        self.assertNotIn("Sitemap:", robots_empty.body.decode("utf-8"))
        self.assertNotIn("evil.attacker.test", robots_empty.body.decode("utf-8"))
        self.assertNotIn("evil.attacker.test", sitemap_empty.body.decode("utf-8"))
        self.assertNotIn("<url>", sitemap_empty.body.decode("utf-8"))

    def test_l14_auth_guards_and_oauth_pkce_verifier_cleanup(self):
        from services.auth_service import AuthenticationError

        # Unauthenticated password/account mutations return 401 before body parsing.
        for handler, method, path in (
            (web_app.api_auth_update_password, "POST", "/api/auth/update-password"),
            (web_app.api_auth_delete_account, "DELETE", "/api/auth/account"),
        ):
            with (
                patch("web_app._rate_limit_response", return_value=None),
                patch("web_app._require_verified_user", side_effect=AuthenticationError("Authentication required.")),
            ):
                req = _make_request(method, path)
                req._body = b"{not-json"
                res = _run(handler(req))
            self.assertEqual(res.status_code, 401)

        # Missing PKCE verifier clears any stale nl2sql_pkce_verifier cookie.
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch(
                "web_app.get_oauth_flow",
                return_value=("https://example.supabase.co/auth/v1/authorize?provider=google", ""),
            ),
        ):
            req = _make_request(
                "GET",
                "/api/auth/oauth/google",
                path_params={"provider": "google"},
                headers={"host": "127.0.0.1:8000"},
            )
            res = _run(web_app.api_auth_oauth_start(req))
        self.assertEqual(res.status_code, 200)
        set_cookies = [v.decode("latin-1") for k, v in res.raw_headers if k == b"set-cookie"]
        self.assertTrue(any(c.startswith("nl2sql_pkce_verifier=") and "max-age=0" in c.lower() for c in set_cookies))

    def test_high5_public_base_url_rejects_untrusted_host_and_uses_app_base_url(self):
        # Configured APP_BASE_URL always wins over spoofed Host headers.
        with patch("web_app.get_setting", return_value="https://app.datadesk.example/"):
            req = _make_request("GET", "/api/auth/oauth/google", headers={"host": "evil.attacker.test"})
            self.assertEqual(web_app._public_base_url(req), "https://app.datadesk.example")

        # When APP_BASE_URL is unset, loopback dev hosts are allowed.
        with patch("web_app.get_setting", return_value=""):
            for host in ("localhost:8000", "127.0.0.1:8000", "[::1]:8000"):
                with self.subTest(host=host):
                    req = _make_request("GET", "/", headers={"host": host})
                    self.assertEqual(web_app._public_base_url(req), f"http://{host}")

            # Non-local / spoofed hosts are rejected directly and at auth endpoints.
            for bad_host in ("evil.attacker.test", "localhost.evil.test", "testserver", ""):
                with self.subTest(bad_host=bad_host):
                    hdrs = {"host": bad_host} if bad_host else {}
                    req = _make_request("GET", "/", headers=hdrs)
                    with self.assertRaises(ValueError):
                        web_app._public_base_url(req)

            spoofed_reset = _make_request(
                "POST",
                "/api/auth/reset-password",
                json_body={"email": "user@example.com"},
                headers={"host": "evil.attacker.test"},
            )
            with patch("web_app._rate_limit_response", return_value=None), patch("web_app.request_password_reset") as mock_reset:
                res_reset = _run(web_app.api_auth_reset(spoofed_reset))
            self.assertEqual(res_reset.status_code, 400)
            mock_reset.assert_not_called()

            spoofed_signup = _make_request(
                "POST",
                "/api/auth/signup",
                json_body={
                    "email": "user@example.com",
                    "password": "StrongPassword123!",
                    "accepted_terms": True,
                },
                headers={"host": "evil.attacker.test"},
            )
            with patch("web_app._rate_limit_response", return_value=None), patch("web_app.sign_up") as mock_signup:
                res_signup = _run(web_app.api_auth_signup(spoofed_signup))
            self.assertEqual(res_signup.status_code, 400)
            mock_signup.assert_not_called()

            spoofed_oauth = _make_request(
                "GET",
                "/api/auth/oauth/google",
                path_params={"provider": "google"},
                headers={"host": "evil.attacker.test"},
            )
            with patch("web_app._rate_limit_response", return_value=None), patch("web_app.get_oauth_flow") as mock_oauth:
                res_oauth = _run(web_app.api_auth_oauth_start(spoofed_oauth))
            self.assertEqual(res_oauth.status_code, 400)
            mock_oauth.assert_not_called()

    def test_high7_outcome_gave_answer_handles_partial_status(self):
        self.assertTrue(web_app._outcome_gave_answer({"status": "ok"}))
        self.assertTrue(web_app._outcome_gave_answer({"status": "empty"}))
        self.assertTrue(
            web_app._outcome_gave_answer(
                {"status": "partial", "results": [{"status": "blocked"}, {"status": "ok"}]}
            )
        )
        self.assertTrue(
            web_app._outcome_gave_answer(
                {"status": "partial", "results": [{"status": "api_error"}, {"status": "empty"}]}
            )
        )
        self.assertFalse(
            web_app._outcome_gave_answer(
                {"status": "partial", "results": [{"status": "blocked"}, {"status": "api_error"}]}
            )
        )
        self.assertFalse(web_app._outcome_gave_answer({"status": "partial", "results": []}))
        self.assertFalse(web_app._outcome_gave_answer({"status": "multi", "results": [{"status": "ok"}]}))
        self.assertFalse(web_app._outcome_gave_answer({"status": "clarify"}))

    def test_med1_effective_max_rows_cap_for_non_export_roles(self):
        import pandas as pd
        from types import SimpleNamespace
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-1",
            email="u@test.local",
            full_name="Test User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        no_export_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-1",
            role_name="Viewer",
            is_admin=False,
            can_query=True,
            can_export=False,
            can_manage_sources=False,
            membership_active=True,
        )
        export_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-2",
            role_name="Analyst",
            is_admin=False,
            can_query=True,
            can_export=True,
            can_manage_sources=False,
            membership_active=True,
        )
        self.assertEqual(web_app._effective_max_rows(no_export_ctx), 50)
        self.assertEqual(web_app._effective_max_rows(export_ctx), web_app.MAX_RETURNED_ROWS)
        self.assertEqual(web_app._effective_max_rows(None), web_app.MAX_RETURNED_ROWS)

        df_50 = pd.DataFrame([{"id": i} for i in range(50)])
        conn_summary = SimpleNamespace(
            id="conn-1",
            provider="postgresql",
            host="db.example.com",
            port=5432,
            dbname="app",
            db_user="ro",
            sslmode="require",
            selected_tables=["orders"],
            cached_schema={"orders": [{"column": "id", "type": "integer"}]},
        )
        captured_max_rows = []

        def _fake_exec_ro(_eng, _sql, allowed_tables=None, max_rows=None):
            captured_max_rows.append(max_rows)
            return df_50

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
            patch("web_app.get_owned_connection_context", return_value=(conn_summary, object(), "sec", {})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
            patch("web_app.execute_read_only_query", side_effect=_fake_exec_ro),
            patch("web_app._manual_sql_log_task", return_value=None),
        ):
            res_conn_sql = _run(
                web_app.api_connections_execute_sql(
                    _make_request(
                        "POST",
                        "/api/connections/conn-1/execute-sql",
                        path_params={"conn_id": "conn-1"},
                        json_body={"sql": "SELECT id FROM orders"},
                    )
                )
            )
        self.assertEqual(res_conn_sql.status_code, 200)
        body_conn_sql = json.loads(res_conn_sql.body.decode("utf-8"))
        self.assertEqual(captured_max_rows[-1], 50)
        self.assertEqual(body_conn_sql["row_cap"], 50)
        self.assertTrue(body_conn_sql["truncated"])

        def _fake_intel(_q, _ef=None, **kwargs):
            captured_max_rows.append(kwargs.get("max_rows"))
            return {"status": "ok", "language": "en", "sql": "SELECT id FROM orders", "df": df_50}

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
            patch("web_app.get_owned_connection_context", return_value=(conn_summary, object(), "sec", {})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
            patch("web_app.process_intelligent_question", side_effect=_fake_intel),
            patch("services.sql_agent.get_tenant_agent_settings", return_value={"enabled": False}),
            patch("web_app.record_query_log"),
            patch("web_app.write_audit_log"),
        ):
            res_conn_q = _run(
                web_app.api_connections_query(
                    _make_request(
                        "POST",
                        "/api/connections/conn-1/query",
                        path_params={"conn_id": "conn-1"},
                        json_body={"question": "list orders"},
                    )
                )
            )
        self.assertEqual(res_conn_q.status_code, 200)
        body_conn_q = json.loads(res_conn_q.body.decode("utf-8"))
        self.assertEqual(captured_max_rows[-1], 50)
        self.assertEqual(body_conn_q["row_cap"], 50)
        self.assertTrue(body_conn_q["truncated"])

        def _fake_sqlite(_eng, _sql, _params, allowed_tables=None, max_rows=None):
            captured_max_rows.append(max_rows)
            return df_50

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: object(), "schema", {"sales"})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["sales"])),
            patch("web_app.execute_readonly_sqlite_query", side_effect=_fake_sqlite),
            patch("web_app._manual_sql_log_task", return_value=None),
        ):
            res_ds_sql = _run(
                web_app.api_datasets_execute_sql(
                    _make_request(
                        "POST",
                        "/api/datasets/ds-1/execute-sql",
                        path_params={"dataset_id": "ds-1"},
                        json_body={"sql": "SELECT id FROM sales"},
                    )
                )
            )
        self.assertEqual(res_ds_sql.status_code, 200)
        body_ds_sql = json.loads(res_ds_sql.body.decode("utf-8"))
        self.assertEqual(captured_max_rows[-1], 50)
        self.assertEqual(body_ds_sql["row_cap"], 50)
        self.assertTrue(body_ds_sql["truncated"])

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: object(), "schema", {"sales"})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["sales"])),
            patch("web_app.process_intelligent_question", side_effect=_fake_intel),
            patch("services.sql_agent.get_tenant_agent_settings", return_value={"enabled": False}),
            patch("web_app.record_query_log"),
            patch("web_app.write_audit_log"),
        ):
            res_ds_q = _run(
                web_app.api_datasets_query(
                    _make_request(
                        "POST",
                        "/api/datasets/ds-1/query",
                        path_params={"dataset_id": "ds-1"},
                        json_body={"question": "list sales"},
                    )
                )
            )
        self.assertEqual(res_ds_q.status_code, 200)
        body_ds_q = json.loads(res_ds_q.body.decode("utf-8"))
        self.assertEqual(captured_max_rows[-1], 50)
        self.assertEqual(body_ds_q["row_cap"], 50)
        self.assertTrue(body_ds_q["truncated"])

        widget = {
            "id": "w-1",
            "source_type": "dataset",
            "source_id": "ds-1",
            "saved_sql": "SELECT id FROM sales",
        }
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_export_ctx),
            patch("web_app.get_dashboard_widget", return_value=widget),
            patch("web_app.get_owned_dataset_context", return_value=(lambda: object(), "schema", {"sales"})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["sales"])),
            patch("web_app.execute_readonly_sqlite_query", side_effect=_fake_sqlite),
        ):
            res_w = _run(
                web_app.api_dashboards_refresh_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/widgets/w-1/refresh",
                        path_params={"widget_id": "w-1"},
                    )
                )
            )
        self.assertEqual(res_w.status_code, 200)
        body_w = json.loads(res_w.body.decode("utf-8"))
        self.assertEqual(captured_max_rows[-1], 50)
        self.assertEqual(body_w["row_cap"], 50)
        self.assertTrue(body_w["truncated"])

    def test_med4_confirm_email_route_and_login_redirect(self):
        from types import SimpleNamespace
        from services.supabase_client import SupabaseConfigError

        def _req_qs(qs: str) -> Request:
            return Request(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/confirm-email",
                    "query_string": qs.encode("utf-8"),
                    "headers": [],
                    "path_params": {},
                    "client": ("127.0.0.1", 12345),
                }
            )

        res_missing = _run(web_app.page_confirm_email(_req_qs("type=signup")))
        self.assertEqual(res_missing.status_code, 400)

        res_bad_type = _run(web_app.page_confirm_email(_req_qs("token_hash=abc&type=recovery")))
        self.assertEqual(res_bad_type.status_code, 400)

        mock_anon = MagicMock()
        mock_anon.auth.verify_otp.return_value = SimpleNamespace(user={"id": "u-1"})
        with patch("services.supabase_client.create_anon_client", return_value=mock_anon):
            res_ok = _run(web_app.page_confirm_email(_req_qs("token_hash=tok123&type=signup")))
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn("Email confirmed", res_ok.body.decode("utf-8"))
        mock_anon.auth.verify_otp.assert_called_once_with({"token_hash": "tok123", "type": "signup"})

        mock_anon_email = MagicMock()
        mock_anon_email.auth.verify_otp.return_value = SimpleNamespace(user={"id": "u-1"})
        with patch("services.supabase_client.create_anon_client", return_value=mock_anon_email):
            res_email = _run(web_app.page_confirm_email(_req_qs("token_hash=tok456&type=email")))
        self.assertEqual(res_email.status_code, 200)
        mock_anon_email.auth.verify_otp.assert_called_once_with({"token_hash": "tok456", "type": "email"})

        mock_anon_fail = MagicMock()
        mock_anon_fail.auth.verify_otp.side_effect = ValueError("expired")
        with patch("services.supabase_client.create_anon_client", return_value=mock_anon_fail):
            res_fail = _run(web_app.page_confirm_email(_req_qs("token_hash=bad&type=signup")))
        self.assertEqual(res_fail.status_code, 400)

        with patch("services.supabase_client.create_anon_client", side_effect=SupabaseConfigError("missing")):
            res_cfg = _run(web_app.page_confirm_email(_req_qs("token_hash=tok&type=signup")))
        self.assertEqual(res_cfg.status_code, 503)

        route_paths = {r.path for r in web_app.routes}
        self.assertIn("/confirm-email", route_paths)

        login_html = _run(web_app.page_login(_make_request("GET", "/login"))).body.decode("utf-8")
        self.assertIn('/confirm-email?token_hash=', login_html)
        self.assertIn('queryType === "signup" || queryType === "email"', login_html)

    def test_med20_add_widget_verifies_source_and_handles_sql_validation_error(self):
        from types import SimpleNamespace
        from services.connection_service import ConnectionServiceError
        from services.dataset_service import DatasetServiceError
        from services.sql_validation import SQLValidationError
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-1",
            email="u@test.local",
            full_name="Test User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        admin_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-1",
            role_name="Admin",
            is_admin=True,
            can_query=True,
            can_export=True,
            can_manage_sources=True,
            membership_active=True,
        )

        # Unowned/missing connection -> 404
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.get_owned_connection_context", side_effect=ConnectionServiceError("Not found")),
        ):
            res_404_c = _run(
                web_app.api_dashboards_add_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/d-1/widgets",
                        path_params={"dashboard_id": "d-1"},
                        json_body={
                            "title": "W",
                            "source_type": "connection",
                            "source_id": "conn-missing",
                            "saved_sql": "SELECT 1",
                        },
                    )
                )
            )
        self.assertEqual(res_404_c.status_code, 404)

        # Unowned/missing dataset -> 404
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.get_owned_dataset_context", side_effect=DatasetServiceError("Not found")),
        ):
            res_404_d = _run(
                web_app.api_dashboards_add_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/d-1/widgets",
                        path_params={"dashboard_id": "d-1"},
                        json_body={
                            "title": "W",
                            "source_type": "dataset",
                            "source_id": "ds-missing",
                            "saved_sql": "SELECT 1",
                        },
                    )
                )
            )
        self.assertEqual(res_404_d.status_code, 404)

        # SQLValidationError from add_dashboard_widget -> 400
        conn_summary = SimpleNamespace(
            id="conn-1",
            selected_tables=["orders"],
            cached_schema={"orders": [{"column": "id", "type": "integer"}]},
        )
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.get_owned_connection_context", return_value=(conn_summary, object(), "sec", {})),
            patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
            patch("web_app.add_dashboard_widget", side_effect=SQLValidationError("Only SELECT allowed")),
        ):
            res_400_sql = _run(
                web_app.api_dashboards_add_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/d-1/widgets",
                        path_params={"dashboard_id": "d-1"},
                        json_body={
                            "title": "W",
                            "source_type": "connection",
                            "source_id": "conn-1",
                            "saved_sql": "DELETE FROM orders",
                        },
                    )
                )
            )
        self.assertEqual(res_400_sql.status_code, 400)

    def test_med22_billing_endpoints_return_503_on_billing_blocked_error(self):
        from services.billing_service import BillingBlockedError
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="u-1",
            email="admin@test.local",
            full_name="Admin User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        admin_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-1",
            role_name="Admin",
            is_admin=True,
            can_query=True,
            can_export=True,
            can_manage_sources=True,
            membership_active=True,
        )
        err = BillingBlockedError("billing_unavailable", "Billing service unavailable.", status_code=503)

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("services.billing_service.get_tenant_billing_summary", side_effect=err),
        ):
            res_get = _run(web_app.api_tenant_billing_get(_make_request("GET", "/api/tenant/billing")))
        self.assertEqual(res_get.status_code, 503)
        self.assertEqual(json.loads(res_get.body.decode("utf-8"))["code"], "billing_unavailable")

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_tenant_admin", return_value=(user, admin_ctx)),
            patch("services.billing_service.update_tenant_billing_settings", side_effect=err),
        ):
            res_put = _run(
                web_app.api_tenant_billing_update(
                    _make_request("PUT", "/api/tenant/billing", json_body={"billing_mode": "platform_managed"})
                )
            )
        self.assertEqual(res_put.status_code, 503)
        self.assertEqual(json.loads(res_put.body.decode("utf-8"))["code"], "billing_unavailable")

    def test_med23_export_list_validation_and_connection_test_port_validation(self):
        from services.tenant_service import TenantContext

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._check_export_permission", return_value=None),
        ):
            for handler, path in (
                (web_app.api_export_excel, "/api/export/excel"),
                (web_app.api_export_pdf, "/api/export/pdf"),
            ):
                for bad_payload in (
                    {"columns": "not-a-list", "rows": []},
                    {"columns": {"a": 1}, "rows": []},
                    {"columns": ["a"], "rows": "not-a-list"},
                    {"columns": ["a"], "rows": 123},
                ):
                    with self.subTest(path=path, payload=bad_payload):
                        res = _run(handler(_make_request("POST", path, json_body=bad_payload)))
                        self.assertEqual(res.status_code, 400)

        user = AuthenticatedUser(
            user_id="u-1",
            email="admin@test.local",
            full_name="Admin User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        admin_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-1",
            role_name="Admin",
            is_admin=True,
            can_query=True,
            can_export=True,
            can_manage_sources=True,
            membership_active=True,
        )
        for bad_port in (True, False, "abc", {"p": 5432}, [5432], -1, 70000):
            with (
                self.subTest(bad_port=bad_port),
                patch("web_app._rate_limit_response", return_value=None),
                patch("web_app._require_verified_user", return_value=user),
                patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
                patch("web_app.test_postgres_connection") as mock_test_conn,
            ):
                res = _run(
                    web_app.api_connections_test(
                        _make_request(
                            "POST",
                            "/api/connections/test",
                            json_body={"provider": "postgresql", "host": "db.example.com", "port": bad_port},
                        )
                    )
                )
                self.assertEqual(res.status_code, 400)
                mock_test_conn.assert_not_called()

    def test_login_html_aria_radiogroup_and_roving_tabindex(self):
        html = _run(web_app.page_login(_make_request("GET", "/login"))).body.decode("utf-8")
        self.assertIn('class="mode-tabs su-mode-tabs" role="radiogroup" aria-label="Account type"', html)
        self.assertIn('role="radio" aria-checked="true" tabindex="0" data-su-mode="solo"', html)
        self.assertNotIn('aria-controls="form-signup" data-su-mode=', html)
        self.assertIn('id="tab-login" role="tab" aria-selected="true" aria-controls="form-login" tabindex="0"', html)
        self.assertIn('id="tab-signup" role="tab" aria-selected="false" aria-controls="form-signup" tabindex="-1"', html)
        self.assertIn('b.setAttribute("tabindex", isAct ? "0" : "-1");', html)
        self.assertIn('x.setAttribute("aria-checked", isAct ? "true" : "false");', html)
        self.assertIn('e.key === "ArrowRight"', html)
        self.assertIn('e.key === "ArrowLeft"', html)

    def test_rate_limit_response_sets_retry_after_header(self):
        limiter = MagicMock()
        limiter.check_and_consume.return_value = (False, 42)
        res = web_app._rate_limit_response(limiter, _make_request("POST", "/api/demo/query"), scope="demo")
        self.assertIsNotNone(res)
        self.assertEqual(res.status_code, 429)
        self.assertEqual(res.headers.get("retry-after"), "42")

        limiter.check_and_consume.return_value = (False, 0)
        res_min = web_app._rate_limit_response(limiter, _make_request("POST", "/api/demo/query"), scope="demo")
        self.assertEqual(res_min.headers.get("retry-after"), "1")

    def test_dashboard_refresh_widget_logs_audit_and_query_without_rows(self):
        from sqlalchemy import create_engine
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="mem-1",
            email="mem@example.com",
            full_name="Member",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-m",
            refresh_token="ref-m",
        )
        ctx = TenantContext(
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
        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE orders (id INT, revenue INT)")
            conn.exec_driver_sql("INSERT INTO orders VALUES (1, 987654)")

        widget_row = {
            "id": "w-1",
            "dashboard_id": "d-1",
            "title": "Daily Revenue",
            "source_type": "dataset",
            "source_id": "ds-1",
            "saved_sql": "SELECT id, revenue FROM orders",
        }
        req = _make_request("POST", "/api/dashboards/widgets/w-1/refresh", path_params={"widget_id": "w-1"})

        try:
            with (
                patch("web_app._rate_limit_response", return_value=None),
                patch("web_app._require_verified_user", return_value=user),
                patch("web_app._resolve_tenant_ctx", return_value=ctx),
                patch("web_app.get_dashboard_widget", return_value=widget_row),
                patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "Table orders", {"orders"})),
                patch("web_app.filter_tables_for_role", return_value=(True, ["orders"])),
                patch("web_app.record_query_log") as mock_qlog,
                patch("web_app.write_audit_log") as mock_alog,
            ):
                r_ok = _run(web_app.api_dashboards_refresh_widget(req))
                self.assertEqual(r_ok.status_code, 200)
                self.assertIsNotNone(r_ok.background)
                r_ok.background.func(*r_ok.background.args, **r_ok.background.kwargs)
                mock_qlog.assert_called_once()
                mock_alog.assert_called_once()
                self.assertEqual(mock_qlog.call_args.kwargs["status"], "ok")
                self.assertEqual(mock_qlog.call_args.kwargs["row_count"], 1)
                self.assertNotIn("987654", repr(mock_qlog.call_args))
                self.assertNotIn("987654", repr(mock_alog.call_args))
                self.assertEqual(mock_alog.call_args.kwargs["event_type"], "query_allowed")

            with (
                patch("web_app._rate_limit_response", return_value=None),
                patch("web_app._require_verified_user", return_value=user),
                patch("web_app._resolve_tenant_ctx", return_value=ctx),
                patch("web_app.get_dashboard_widget", return_value=widget_row),
                patch("web_app.get_owned_dataset_context", return_value=(lambda: eng, "Table orders", {"orders"})),
                patch("web_app.filter_tables_for_role", return_value=(False, [])),
                patch("web_app.record_query_log") as mock_qlog,
                patch("web_app.write_audit_log") as mock_alog,
            ):
                r_blk = _run(web_app.api_dashboards_refresh_widget(req))
                self.assertEqual(r_blk.status_code, 403)
                self.assertIsNotNone(r_blk.background)
                r_blk.background.func(*r_blk.background.args, **r_blk.background.kwargs)
                self.assertEqual(mock_qlog.call_args.kwargs["status"], "blocked")
                self.assertEqual(mock_alog.call_args.kwargs["event_type"], "query_blocked")
        finally:
            eng.dispose()

    def test_dashboards_list_redacts_saved_sql_and_returns_503_on_error(self):
        from services import dashboard_service
        from services.tenant_service import TenantContext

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
        no_query_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-view",
            role_name="Viewer",
            is_admin=False,
            can_manage_sources=False,
            can_query=False,
            can_export=False,
        )
        can_query_ctx = TenantContext(
            tenant_id="t-1",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-q",
            role_name="Analyst",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=False,
        )
        sample_dash = [{"id": "d-1", "name": "Ops", "widgets": [{"id": "w-1", "title": "Rev", "saved_sql": "SELECT secret FROM salary"}]}]

        # Defensively omitted when can_query is False and include_sql=False passed
        with (
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=no_query_ctx),
            patch("web_app.list_dashboards", return_value=sample_dash) as mock_list,
        ):
            r_no_q = _run(web_app.api_dashboards_list(_make_request("GET", "/api/dashboards")))
        self.assertEqual(r_no_q.status_code, 200)
        self.assertFalse(mock_list.call_args.kwargs["include_sql"])
        self.assertNotIn("saved_sql", json.loads(r_no_q.body)["dashboards"][0]["widgets"][0])

        # Retained when can_query is True
        with (
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=can_query_ctx),
            patch("web_app.list_dashboards", return_value=sample_dash) as mock_list,
        ):
            r_yes_q = _run(web_app.api_dashboards_list(_make_request("GET", "/api/dashboards")))
        self.assertEqual(r_yes_q.status_code, 200)
        self.assertTrue(mock_list.call_args.kwargs["include_sql"])
        self.assertIn("saved_sql", json.loads(r_yes_q.body)["dashboards"][0]["widgets"][0])

        # Returns 503 on unexpected error
        with (
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=can_query_ctx),
            patch("web_app.list_dashboards", side_effect=RuntimeError("db down")),
        ):
            r_err = _run(web_app.api_dashboards_list(_make_request("GET", "/api/dashboards")))
        self.assertEqual(r_err.status_code, 503)

        # dashboard_service.list_dashboards omits saved_sql from SELECT when include_sql=False
        mock_svc = MagicMock()
        dash_chain = mock_svc.table.return_value.select.return_value.eq.return_value.order.return_value
        dash_chain.execute.return_value = MagicMock(data=[{"id": "d-1", "name": "Ops"}])
        widget_chain = mock_svc.table.return_value.select.return_value.eq.return_value.order.return_value.order.return_value
        widget_chain.execute.return_value = MagicMock(data=[])
        with patch("services.dashboard_service.create_service_client", return_value=mock_svc):
            dashboard_service.list_dashboards(user_id="u-1", tenant_id="t-1", include_sql=False)
        widget_select = mock_svc.table.return_value.select.call_args_list[1].args[0]
        self.assertNotIn("saved_sql", widget_select)

    def test_dashboard_error_status_400_vs_404_consistency(self):
        from services.dashboard_service import DashboardServiceError
        from services.tenant_service import TenantContext

        user = AuthenticatedUser(
            user_id="adm-1",
            email="adm@example.com",
            full_name="Admin",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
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

        # api_dashboards_delete: invalid UUID -> 400, not found -> 404
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.delete_dashboard", side_effect=DashboardServiceError("Invalid dashboard_id format.")),
        ):
            r_400 = _run(web_app.api_dashboards_delete(_make_request("DELETE", "/api/dashboards/bad", path_params={"dashboard_id": "bad"})))
        self.assertEqual(r_400.status_code, 400)

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.delete_dashboard", side_effect=DashboardServiceError("Dashboard not found or access denied.")),
        ):
            r_404 = _run(web_app.api_dashboards_delete(_make_request("DELETE", "/api/dashboards/missing", path_params={"dashboard_id": "missing"})))
        self.assertEqual(r_404.status_code, 404)

        # api_dashboards_add_widget: missing dashboard -> 404, invalid input -> 400
        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.add_dashboard_widget", side_effect=DashboardServiceError("Dashboard not found or access denied.")),
        ):
            r_add_404 = _run(
                web_app.api_dashboards_add_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/d-miss/widgets",
                        path_params={"dashboard_id": "d-miss"},
                        json_body={"title": "W", "source_type": "invalid", "source_id": "", "saved_sql": "SELECT 1"},
                    )
                )
            )
        self.assertEqual(r_add_404.status_code, 404)

        with (
            patch("web_app._rate_limit_response", return_value=None),
            patch("web_app._require_verified_user", return_value=user),
            patch("web_app._resolve_tenant_ctx", return_value=admin_ctx),
            patch("web_app.add_dashboard_widget", side_effect=DashboardServiceError("Invalid dashboard_id format.")),
        ):
            r_add_400 = _run(
                web_app.api_dashboards_add_widget(
                    _make_request(
                        "POST",
                        "/api/dashboards/bad/widgets",
                        path_params={"dashboard_id": "bad"},
                        json_body={"title": "W", "source_type": "invalid", "source_id": "", "saved_sql": "SELECT 1"},
                    )
                )
            )
        self.assertEqual(r_add_400.status_code, 400)


if __name__ == "__main__":
    unittest.main()
