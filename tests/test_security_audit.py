"""Regression tests for CSRF, SSRF, session revocation, upload safety, tenant isolation, and headers."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from starlette.testclient import TestClient

from services.auth_service import AuthenticatedUser, AuthenticationError, logout, verify_session
from services.dataset_service import (
    MAX_UPLOAD_BYTES,
    DatasetServiceError,
    delete_user_dataset,
    get_owned_dataset_context,
    upload_user_dataset,
)
from services.security import SSRFValidationError, validate_remote_host_ssrf
from web_app import _get_client_ip, app


class SecurityAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_csrf_blocks_cross_origin_state_change(self) -> None:
        resp = self.client.post(
            "/api/auth/logout",
            headers={"Origin": "https://evil-attacker.example.com"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn("CSRF", resp.json()["error"])

    def test_csrf_allows_same_origin_state_change(self) -> None:
        resp = self.client.post(
            "/api/auth/logout",
            headers={"Origin": "http://testserver"},
        )
        self.assertEqual(resp.status_code, 200)

    def test_ssrf_blocks_private_loopback_and_metadata_hosts(self) -> None:
        blocked = [
            "localhost",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "::1",
            "metadata.google.internal",
            "internal-db.local",
        ]
        for host in blocked:
            with self.subTest(host=host):
                with self.assertRaises(SSRFValidationError):
                    validate_remote_host_ssrf(host)

    def test_verify_session_rejects_empty_and_invalid_tokens(self) -> None:
        with self.assertRaises(AuthenticationError):
            verify_session("")

        fake_anon = MagicMock()
        fake_anon.auth.get_user.side_effect = RuntimeError("expired")
        fake_anon.auth.refresh_session.side_effect = RuntimeError("revoked")
        with self.assertRaises(AuthenticationError):
            verify_session(
                "expired.jwt.token",
                refresh_token="revoked-refresh",
                anon_client_factory=lambda: fake_anon,
            )

    def test_logout_revokes_token_in_supabase_auth(self) -> None:
        user = AuthenticatedUser(
            user_id="user-123",
            email="qa@example.com",
            full_name="QA",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="access-xyz",
            refresh_token="refresh-xyz",
        )
        fake_anon = MagicMock()
        fake_svc = MagicMock()

        with (
            patch("services.auth_service.get_setting", side_effect=lambda k, d="": {
                "SUPABASE_URL": "https://proj.supabase.co",
                "SUPABASE_ANON_KEY": "anon-key-123",
            }.get(k, d)),
            patch("services.auth_service.urllib.request.urlopen") as mock_open,
        ):
            logout(
                user,
                anon_client_factory=lambda: fake_anon,
                service_client_factory=lambda: fake_svc,
            )

        self.assertTrue(mock_open.called)
        req = mock_open.call_args[0][0]
        self.assertIn("/auth/v1/logout?scope=local", req.full_url)
        self.assertEqual(req.headers.get("Authorization"), "Bearer access-xyz")
        self.assertEqual(req.headers.get("Apikey"), "anon-key-123")

    def test_uploaded_file_validation_and_tenant_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("services.dataset_service.USER_DATASETS_DIR", Path(tmpdir)):
                with self.assertRaises(DatasetServiceError):
                    upload_user_dataset("tenant-a", "payload.exe", b"MZ...")

                with self.assertRaises(DatasetServiceError):
                    upload_user_dataset("tenant-a", "bad.db", b"NOT_SQLITE_HEADER")

                with self.assertRaises(DatasetServiceError):
                    upload_user_dataset("tenant-a", "huge.csv", b"a" * (MAX_UPLOAD_BYTES + 1))

                rec = upload_user_dataset("tenant-a", "sales.csv", b"region,amount\nNorth,100\n")
                ds_id = rec["id"]

                # Tenant B cannot read or delete Tenant A's dataset
                with self.assertRaises(DatasetServiceError):
                    get_owned_dataset_context("tenant-b", ds_id)
                self.assertFalse(delete_user_dataset("tenant-b", ds_id))

                # Path traversal attempt in dataset_id is sanitized and rejected
                with self.assertRaises(DatasetServiceError):
                    get_owned_dataset_context("tenant-a", "../../etc/passwd")

    def test_security_headers_and_hsts_on_https(self) -> None:
        resp = self.client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
        self.assertIn("max-age=31536000", resp.headers.get("Strict-Transport-Security", ""))

    def test_non_admin_blocked_from_admin_overview(self) -> None:
        regular_user = AuthenticatedUser(
            user_id="user-1",
            email="user@example.com",
            full_name="User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok",
            refresh_token="ref",
        )
        with (
            patch("web_app.verify_session", return_value=regular_user),
            patch("services.admin_service.verify_session", return_value=regular_user),
        ):
            resp = self.client.get("/api/admin/overview", cookies={"nl2sql_access_token": "tok"})
        self.assertEqual(resp.status_code, 403)

    def test_frontend_contains_no_embedded_secrets(self) -> None:
        web_dir = Path(__file__).resolve().parent.parent / "web"
        for html_file in web_dir.glob("*.html"):
            content = html_file.read_text(encoding="utf-8")
            self.assertNotIn("gsk_", content)
            self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", content)
            self.assertNotIn("DB_CREDENTIAL_KEY", content)
            self.assertNotIn("GROQ_API_KEY", content)
            self.assertNotIn('localStorage.setItem("nl2sql_access_token"', content)

    def test_get_client_ip_uses_rightmost_proxy_ip(self) -> None:
        fake_req = MagicMock()
        fake_req.headers = {"x-forwarded-for": "1.2.3.4, 203.0.113.55"}
        fake_req.client = None
        self.assertEqual(_get_client_ip(fake_req), "guest")
        fake_req.client = MagicMock(host="127.0.0.1")
        with patch.dict(os.environ, {"TRUSTED_PROXY_IPS": "127.0.0.1"}):
            self.assertEqual(_get_client_ip(fake_req), "203.0.113.55")

    def test_oversized_payload_rejected_with_413(self) -> None:
        resp = self.client.post(
            "/api/auth/login",
            content=b"{}",
            headers={"Content-Length": str(2 * 1024 * 1024), "Content-Type": "application/json"},
        )
        self.assertEqual(resp.status_code, 413)

    def test_honeypot_blocks_bot_auth_submissions(self) -> None:
        resp = self.client.post(
            "/api/auth/login",
            json={"email": "bot@example.com", "password": "secret", "website": "https://spam.example"},
        )
        self.assertEqual(resp.status_code, 400)

    def test_cookie_csrf_blocks_missing_origin_and_header(self) -> None:
        self.client.cookies.set("nl2sql_access_token", "tok")
        try:
            resp = self.client.post("/api/auth/logout")
            self.assertEqual(resp.status_code, 403)
        finally:
            self.client.cookies.clear()

    def test_chunked_stream_oversized_payload_rejected_with_413(self) -> None:
        def _gen():
            yield b"{" + b"a" * (600 * 1024) + b"}"

        resp = self.client.post(
            "/api/auth/login",
            content=_gen(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(resp.status_code, 413)

    def test_signup_requires_accepted_terms(self) -> None:
        resp = self.client.post(
            "/api/auth/signup",
            json={"email": "new@example.com", "password": "Password123!", "accepted_terms": False},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Terms", resp.json()["error"])

    def test_oauth_pkce_verifier_cookie_roundtrip(self) -> None:
        from unittest.mock import patch
        fake_user = AuthenticatedUser(
            user_id="u-oauth",
            email="g@example.com",
            full_name="G User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="acc-g",
            refresh_token="ref-g",
        )
        with patch("web_app.get_oauth_flow", return_value=("https://accounts.google.com/o/oauth2", "verifier-123")):
            start_resp = self.client.get("/api/auth/oauth/google", headers={"Host": "127.0.0.1:8000"})
        self.assertEqual(start_resp.status_code, 200)
        self.assertIn("nl2sql_pkce_verifier", start_resp.cookies)

        with (
            patch("web_app.exchange_oauth_code", return_value=fake_user) as mock_ex,
            patch("web_app.complete_pending_tenant_onboarding", return_value={"status": "none"}),
            patch("web_app.resolve_user_tenant_context", return_value=None),
        ):
            ex_resp = self.client.post(
                "/api/auth/oauth/exchange",
                json={"code": "auth-code-xyz"},
                headers={"X-Requested-With": "fetch"},
            )
        self.assertEqual(ex_resp.status_code, 200)
        mock_ex.assert_called_once_with("auth-code-xyz", code_verifier="verifier-123")

    def test_duplicate_signup_returns_existing_account_message(self) -> None:
        from types import SimpleNamespace
        from services.auth_service import sign_up

        fake_anon = MagicMock()
        fake_anon.auth.sign_up.return_value = SimpleNamespace(
            user=SimpleNamespace(id="existing-id", identities=[]),
            session=None,
        )
        res = sign_up(
            "already@example.com",
            "Password123!",
            anon_client_factory=lambda: fake_anon,
            service_client_factory=lambda: MagicMock(),
        )
        self.assertTrue(res["requires_email_verification"])
        self.assertIsNone(res["user"])


if __name__ == "__main__":
    unittest.main()
