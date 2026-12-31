"""Milestone 1 tests: Fernet key encryption, log redaction, provider adapters,
centralized AI gateway, admin-only BYOK endpoints, and migration 005 lockdown.
"""
import io
import json
import logging
import os
import pathlib
import re
import unittest
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from starlette.requests import Request


def _run_coro(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Coroutine unexpectedly suspended.")

from services.ai_gateway import invoke_ai_chat, is_gemini_fallback_enabled
from services.ai_key_crypto import (
    AIKeyCryptoError,
    ApiKeyRedactionFilter,
    decrypt_ai_api_key,
    encrypt_ai_api_key,
    mask_api_key_last4,
    redact_secrets,
)
from services.ai_key_service import (
    AIKeyAccessError,
    AIKeyValidationError,
    delete_tenant_ai_key,
    get_tenant_ai_key_status,
    set_tenant_ai_key,
)
from services.ai_providers import (
    ProviderCallError,
    ProviderResponse,
    get_provider_adapter,
    list_supported_providers,
)
from services.auth_service import AuthenticatedUser
from services.tenant_service import TenantContext


class _FakeQuery:
    def __init__(self, store: dict[str, list[dict]], table: str):
        self.store = store
        self.table = table
        self._op = "select"
        self._payload = None
        self._filters: list[tuple[str, str, object]] = []
        self._limit: int | None = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = payload
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = payload
        return self

    def eq(self, col, val):
        self._filters.append(("eq", col, val))
        return self

    def is_(self, col, val):
        self._filters.append(("is", col, val))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, n: int):
        self._limit = n
        return self

    def _matches(self, row: dict) -> bool:
        for kind, col, val in self._filters:
            if kind == "eq" and row.get(col) != val:
                return False
            if kind == "is" and val == "null" and row.get(col) is not None:
                return False
        return True

    def execute(self):
        rows = self.store.setdefault(self.table, [])
        res = MagicMock()
        if self._op == "insert":
            item = dict(self._payload)
            item.setdefault("id", f"{self.table}-{len(rows) + 1}")
            item.setdefault("created_at", "2026-12-23T00:00:00+00:00")
            rows.append(item)
            res.data = [dict(item)]
            return res
        if self._op == "update":
            updated = []
            for row in rows:
                if self._matches(row):
                    row.update(self._payload)
                    updated.append(dict(row))
            res.data = updated
            return res
        matched = [dict(r) for r in rows if self._matches(r)]
        if self._limit is not None:
            matched = matched[: self._limit]
        res.data = matched
        return res


class _FakeServiceClient:
    def __init__(self):
        self.store: dict[str, list[dict]] = {
            "tenant_api_keys": [],
            "auth_audit_logs": [],
        }

    def table(self, name: str):
        return _FakeQuery(self.store, name)


class AIKeyCryptoAndRedactionTests(unittest.TestCase):
    def test_encrypt_decrypt_and_version_rotation(self):
        k1 = Fernet.generate_key().decode()
        k2 = Fernet.generate_key().decode()
        secret = "sk-test-super-secret-value-9988"

        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": k1}, clear=False):
            ct1, ver1, last4 = encrypt_ai_api_key(secret)
            self.assertEqual(ver1, 1)
            self.assertEqual(last4, "9988")
            self.assertNotIn(secret, ct1)
            self.assertEqual(decrypt_ai_api_key(ct1, key_version=ver1), secret)
            self.assertEqual(mask_api_key_last4(last4), "••••9988")

        # Rotate to v2 while v1 ciphertext still decrypts
        with patch.dict(
            os.environ,
            {"AI_KEY_MASTER_KEY": k1, "AI_KEY_MASTER_KEY_V2": k2},
            clear=False,
        ):
            self.assertEqual(decrypt_ai_api_key(ct1, key_version=1), secret)
            ct2, ver2, _ = encrypt_ai_api_key(secret)
            self.assertEqual(ver2, 2)
            self.assertEqual(decrypt_ai_api_key(ct2, key_version=2), secret)

    def test_missing_master_key_raises_without_generating(self):
        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": ""}, clear=False):
            with patch("services.ai_key_crypto.get_setting", return_value=""):
                with self.assertRaises(AIKeyCryptoError):
                    encrypt_ai_api_key("sk-test-12345678")

    def test_log_redaction_filter_scrubs_secrets(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(ApiKeyRedactionFilter())
        test_logger = logging.getLogger("test.redaction")
        test_logger.handlers = [handler]
        test_logger.setLevel(logging.INFO)
        test_logger.propagate = False

        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_live_abc123456789xyz"}, clear=False):
            test_logger.error(
                "Auth failed with gsk_live_abc123456789xyz and sk-ant-secretkey12345 and AIzaSyDemoKeyValue123456"
            )
        logged = stream.getvalue()
        self.assertNotIn("gsk_live_abc123456789xyz", logged)
        self.assertNotIn("sk-ant-secretkey12345", logged)
        self.assertNotIn("AIzaSyDemoKeyValue123456", logged)
        self.assertIn("[REDACTED_API_KEY]", logged)
        self.assertNotIn("sk-proj-", redact_secrets("Authorization: Bearer sk-proj-abcdef1234567890"))

    def test_tampered_ciphertext_and_invalid_master_key_raise(self):
        k1 = Fernet.generate_key().decode()
        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": k1}, clear=False):
            ct, ver, _ = encrypt_ai_api_key("sk-test-12345678")
            tampered = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
            with self.assertRaises(AIKeyCryptoError):
                decrypt_ai_api_key(tampered, key_version=ver)

        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": "not-a-valid-fernet-key"}, clear=False):
            with self.assertRaises(AIKeyCryptoError):
                encrypt_ai_api_key("sk-test-12345678")

    def test_log_redaction_scrubs_v9_key_and_exception_tracebacks(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(ApiKeyRedactionFilter())
        test_logger = logging.getLogger("test.redaction.tb")
        test_logger.handlers = [handler]
        test_logger.setLevel(logging.INFO)
        test_logger.propagate = False

        v9_secret = "V9SuperSecretFernetKeyValue1234567890="
        leaked_key = "sk-live-" + "secret999999"
        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY_V9": v9_secret}, clear=False):
            try:
                raise RuntimeError(f"boom with {leaked_key} and {v9_secret}")
            except RuntimeError:
                test_logger.exception("Unhandled failure")
        logged = stream.getvalue()
        self.assertNotIn(v9_secret, logged)
        self.assertNotIn(leaked_key, logged)
        self.assertIn("[REDACTED_API_KEY]", logged)

    def test_log_redaction_scrubs_multi_arg_exception_subclasses(self):
        class MultiArgError(Exception):
            def __init__(self, code, detail):
                super().__init__(f"{code}: {detail}")
                self.code = code
                self.detail = detail

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(ApiKeyRedactionFilter())
        test_logger = logging.getLogger("test.redaction.multiarg")
        test_logger.handlers = [handler]
        test_logger.setLevel(logging.INFO)
        test_logger.propagate = False

        leaked_key = "sk-live-multiarg-999999"
        try:
            raise MultiArgError(401, f"bad token {leaked_key}")
        except MultiArgError:
            test_logger.exception("Multi-arg failure")

        logged = stream.getvalue()
        self.assertNotIn(leaked_key, logged)
        self.assertIn("[REDACTED_API_KEY]", logged)
        self.assertIn("MultiArgError", logged)

        # Cached record.exc_text must also be scrubbed
        rec = logging.LogRecord(
            name="test.redaction.multiarg",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="cached",
            args=(),
            exc_info=None,
        )
        rec.exc_text = f"Traceback leak {leaked_key}"
        ApiKeyRedactionFilter().filter(rec)
        self.assertNotIn(leaked_key, rec.exc_text)
        self.assertIn("[REDACTED_API_KEY]", rec.exc_text)


    def test_log_redaction_scrubs_chained_cause_context_and_notes(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(ApiKeyRedactionFilter())
        test_logger = logging.getLogger("test.redaction.chained")
        test_logger.handlers = [handler]
        test_logger.setLevel(logging.INFO)
        test_logger.propagate = False

        cause_key = "sk-live-cause-secret-123456"
        ctx_key = "gsk_context_secret_1234567890"
        note_key = "AIzaNoteSecretKeyValue12345678"
        try:
            try:
                raise ValueError(f"context leak {ctx_key}")
            except ValueError:
                err = RuntimeError("outer failure")
                err.add_note(f"note leak {note_key}")
                raise err from KeyError(f"cause leak {cause_key}")
        except RuntimeError:
            test_logger.exception("Chained failure")

        logged = stream.getvalue()
        self.assertNotIn(cause_key, logged)
        self.assertNotIn(ctx_key, logged)
        self.assertNotIn(note_key, logged)
        self.assertGreaterEqual(logged.count("[REDACTED_API_KEY]"), 2)
        self.assertIn("outer failure", logged)

    def test_redact_secrets_handles_x_goog_api_key_and_base64_bearer_tokens(self):
        goog_key = "testGoogKeyValue+123/456=="
        bearer_tok = "abc+def/ghi=jkl+mno/pqr=="
        text = f"headers={{'x-goog-api-key': '{goog_key}', 'Authorization': 'Bearer {bearer_tok}'}}"
        redacted = redact_secrets(text)
        self.assertNotIn(goog_key, redacted)
        self.assertNotIn(bearer_tok, redacted)
        self.assertGreaterEqual(redacted.count("[REDACTED_API_KEY]"), 2)

        # Also covers unquoted x-goog-api-key header format
        raw_hdr = f"x-goog-api-key: {goog_key}"
        redacted_hdr = redact_secrets(raw_hdr)
        self.assertNotIn(goog_key, redacted_hdr)
        self.assertIn("[REDACTED_API_KEY]", redacted_hdr)


class ProviderAdapterAndGatewayTests(unittest.TestCase):
    def test_universal_provider_registry_and_custom_https_guard(self):
        ids = {p["provider"] for p in list_supported_providers()}
        for expected in ("groq", "openai", "anthropic", "gemini", "deepseek", "openrouter", "mistral", "custom"):
            self.assertIn(expected, ids)

        custom = get_provider_adapter("custom")
        for bad_url in (
            "http://insecure.example.com/v1",
            "https://localhost/v1",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/v1",
            "https://10.0.0.1/v1",
            "https://192.168.1.1/v1",
            "https://[::1]/v1",
            "https://user:pass@api.example.com/v1",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ProviderCallError):
                    custom.chat_completion(
                        "sk-custom-12345678",
                        "sys",
                        "user",
                        base_url=bad_url,
                    )

    def test_ssrf_blocks_dns_resolving_to_private_ip_and_pins_validated_ip(self):
        from services.ai_providers import _PinnedHTTPSConnection, _http_post_json, _validate_https_base_url

        # DNS resolves to private IPv4 or IPv6 ULA/link-local -> rejected
        for priv_ip in ("10.20.30.40", "fe80::1", "fc00::1"):
            with patch("services.ai_providers.socket.getaddrinfo", return_value=[(2, 1, 6, "", (priv_ip, 443))]):
                with self.assertRaises(ProviderCallError):
                    _validate_https_base_url("https://rebind.attacker.example/v1")

        # DNS pinning: _PinnedHTTPSConnection connects strictly to validated IP,
        # never re-resolves hostname, and preserves original_host for TLS SNI + cert check.
        for public_ip in ("93.184.216.34", "2606:4700:4700::1111"):
            mock_ctx = MagicMock()
            mock_raw_sock = MagicMock()
            mock_tls_sock = MagicMock()
            mock_ctx.wrap_socket.return_value = mock_tls_sock
            conn = _PinnedHTTPSConnection("api.example.com", pinned_ip=public_ip, port=443, timeout=10.0, context=mock_ctx)
            with patch("services.ai_providers.socket.create_connection", return_value=mock_raw_sock) as m_conn:
                conn.connect()
                m_conn.assert_called_once_with((public_ip, 443), 10.0, None)
                mock_ctx.wrap_socket.assert_called_once_with(mock_raw_sock, server_hostname="api.example.com")

        # Redirects (301/302/307/308) raise ProviderCallError and never forward credentials
        mock_resp_302 = MagicMock(status=302)
        mock_resp_302.read.return_value = b""
        with patch("services.ai_providers.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), patch(
            "services.ai_providers._PinnedHTTPSConnection.request"
        ), patch("services.ai_providers._PinnedHTTPSConnection.getresponse", return_value=mock_resp_302), patch(
            "services.ai_providers._PinnedHTTPSConnection.close"
        ):
            with self.assertRaises(ProviderCallError) as ctx:
                _http_post_json("https://api.example.com/v1/chat/completions", headers={"Authorization": "Bearer sk-secret123456"}, payload={}, timeout_seconds=5.0)
            self.assertEqual(ctx.exception.category, "bad_request")
            self.assertEqual(ctx.exception.status_code, 302)

        # Provider HTTP 401 & timeout sanitization
        mock_resp_401 = MagicMock(status=401)
        mock_resp_401.read.return_value = b'{"error":"invalid sk-secret123456"}'
        with patch("services.ai_providers.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), patch(
            "services.ai_providers._PinnedHTTPSConnection.request"
        ), patch("services.ai_providers._PinnedHTTPSConnection.getresponse", return_value=mock_resp_401), patch(
            "services.ai_providers._PinnedHTTPSConnection.close"
        ):
            with self.assertRaises(ProviderCallError) as e_auth:
                _http_post_json("https://api.openai.com/v1/chat/completions", headers={"Authorization": "Bearer sk-secret123456"}, payload={}, timeout_seconds=5.0)
            self.assertEqual(e_auth.exception.category, "auth_error")
            self.assertNotIn("sk-secret123456", str(e_auth.exception))

        with patch("services.ai_providers.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), patch(
            "services.ai_providers._PinnedHTTPSConnection.request", side_effect=TimeoutError("timed out")
        ), patch("services.ai_providers._PinnedHTTPSConnection.close"):
            with self.assertRaises(ProviderCallError) as e_to:
                _http_post_json("https://api.openai.com/v1/chat/completions", headers={}, payload={}, timeout_seconds=5.0)
            self.assertEqual(e_to.exception.category, "timeout")

    def test_has_llm_api_key_respects_gemini_fallback_flag(self):
        from services.config import has_llm_api_key

        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "", "GEMINI_API_KEY": "AIzaDemoOnly1234567890", "ENABLE_GEMINI_FALLBACK": "0"},
            clear=False,
        ):
            with patch("services.config.get_setting", side_effect=lambda k: os.environ.get(k, "")):
                self.assertFalse(has_llm_api_key())

        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "", "GEMINI_API_KEY": "AIzaDemoOnly1234567890", "ENABLE_GEMINI_FALLBACK": "1"},
            clear=False,
        ):
            with patch("services.config.get_setting", side_effect=lambda k: os.environ.get(k, "")):
                self.assertTrue(has_llm_api_key())

    def test_gateway_uses_groq_by_default_and_gates_gemini(self):
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_12345678", "GEMINI_API_KEY": "AIzaTest1234567890123"},
            clear=False,
        ):
            self.assertFalse(is_gemini_fallback_enabled())
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse("{}", 10, 5, "llama-3.3-70b-versatile", "groq"),
            ) as mock_groq, patch(
                "services.ai_gateway.GeminiAdapter.chat_completion"
            ) as mock_gemini:
                out = invoke_ai_chat("sys", "user")
                self.assertEqual(out, "{}")
                mock_groq.assert_called_once()
                mock_gemini.assert_not_called()

    def test_gateway_gemini_fallback_only_when_explicitly_enabled(self):
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        with patch.dict(
            os.environ,
            {
                "GROQ_API_KEY": "gsk_test_12345678",
                "GEMINI_API_KEY": "AIzaTest1234567890123",
                "ENABLE_GEMINI_FALLBACK": "1",
            },
            clear=False,
        ):
            self.assertTrue(is_gemini_fallback_enabled())
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                side_effect=ProviderCallError("rate_limit", "rate limit"),
            ), patch(
                "services.ai_gateway.GeminiAdapter.chat_completion",
                return_value=ProviderResponse('{"ok":true}', 12, 6, "gemini-2.5-flash", "gemini"),
            ) as mock_gemini:
                out = invoke_ai_chat("sys", "user")
                self.assertEqual(out, '{"ok":true}')
                mock_gemini.assert_called_once()

    def test_gateway_default_platform_scope_enforces_kill_switch_and_strict_pricing(self):
        from services.billing_service import BillingBlockedError
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_12345678", "PLATFORM_AI_KILL_SWITCH": "1"},
            clear=False,
        ), patch("services.billing_service.create_service_client", return_value=svc), patch(
            "services.ai_gateway.GroqAdapter.chat_completion"
        ) as mock_groq:
            with self.assertRaises(BillingBlockedError) as ctx:
                invoke_ai_chat("sys", "user")
            self.assertEqual(ctx.exception.code, "kill_switch")
            mock_groq.assert_not_called()

        # Without model_pricing configured, strict=True blocks default platform scope.
        svc.store["model_pricing"] = []
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_12345678", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ), patch("services.billing_service.create_service_client", return_value=svc), patch(
            "services.ai_gateway.GroqAdapter.chat_completion"
        ) as mock_groq:
            with self.assertRaises(BillingBlockedError) as ctx:
                invoke_ai_chat("sys", "user")
            self.assertEqual(ctx.exception.code, "model_pricing_unavailable")
            mock_groq.assert_not_called()

    def test_gemini_adapter_validates_model_override_against_url_injection(self):
        adapter = get_provider_adapter("gemini")
        for bad_model in (
            "../other-endpoint",
            "models/gemini-2.5-flash/extra",
            "gemini-2.5-flash..evil",
            "gemini-2.5-flash?key=injected",
            "gemini-2.5-flash#frag",
            "gemini 2.5 flash",
            "models/",
        ):
            with self.subTest(bad_model=bad_model):
                with self.assertRaises(ProviderCallError) as ctx:
                    adapter.chat_completion(
                        "AIzaTestKey1234567890",
                        "sys",
                        "user",
                        model=bad_model,
                    )
                self.assertEqual(ctx.exception.category, "bad_request")

        fake_body = {
            "candidates": [{"content": {"parts": [{"text": '{"ok":true}'}]}}],
            "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3},
        }
        with patch("services.ai_providers._http_post_json", return_value=fake_body) as mock_post:
            resp = adapter.chat_completion(
                "AIzaTestKey1234567890",
                "sys",
                "user",
                model="models/gemini-2.5-flash",
            )
            self.assertEqual(resp.model, "gemini-2.5-flash")
            self.assertEqual(
                mock_post.call_args.args[0],
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            )

    def test_no_groq_or_gemini_calls_outside_ai_gateway_and_providers(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        allowed = {
            root / "services" / "ai_gateway.py",
            root / "services" / "ai_providers.py",
        }
        forbidden_patterns = (
            re.compile(r"\bfrom\s+groq\s+import\b"),
            re.compile(r"\bimport\s+groq\b"),
            re.compile(r"\bGroq\s*\("),
            re.compile(r"generativelanguage\.googleapis\.com"),
        )
        for py_file in list(root.glob("*.py")) + list((root / "services").glob("*.py")):
            if py_file in allowed:
                continue
            text = py_file.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    f"Forbidden direct LLM call ({pat.pattern}) found in {py_file.name}; must go through services/ai_gateway.py.",
                )

        # Verify MongoDB path in web_app.py imports invoke_ai_chat from services.ai_gateway
        web_text = (root / "web_app.py").read_text(encoding="utf-8")
        self.assertIn("from services.ai_gateway import invoke_ai_chat", web_text)


class TenantBYOKKeyServiceAndEndpointTests(unittest.TestCase):
    def test_service_validates_encrypts_masks_and_audits_without_key_material(self):
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "tenant-byok",
                "billing_mode": "own_key",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        master_key = Fernet.generate_key().decode()
        raw_api_key = "sk-openai-secret-987654321"

        bad_adapter = MagicMock()
        bad_adapter.provider_id = "openai"
        bad_adapter.validate_key.return_value = (False, "Your API key was rejected by the provider.")

        good_adapter = MagicMock()
        good_adapter.provider_id = "openai"
        good_adapter.validate_key.return_value = (True, "ok")

        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": master_key}, clear=False):
            # Non-admin denied
            with self.assertRaises(AIKeyAccessError):
                set_tenant_ai_key(
                    "tenant-1",
                    user_id="u-sales",
                    is_admin=False,
                    provider="openai",
                    api_key=raw_api_key,
                    service_client_factory=lambda: svc,
                    adapter_resolver=lambda _p: good_adapter,
                )

            # Invalid key fails validation and stores nothing
            with self.assertRaises(AIKeyValidationError):
                set_tenant_ai_key(
                    "tenant-1",
                    user_id="u-admin",
                    is_admin=True,
                    provider="openai",
                    api_key="sk-bad-key-0000",
                    service_client_factory=lambda: svc,
                    adapter_resolver=lambda _p: bad_adapter,
                )
            self.assertEqual(len(svc.store["tenant_api_keys"]), 0)

            # Valid key saves encrypted value, returns masked only
            status = set_tenant_ai_key(
                "tenant-1",
                user_id="u-admin",
                user_email="admin@acme.test",
                is_admin=True,
                provider="openai",
                api_key=raw_api_key,
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            self.assertTrue(status["has_key"])
            self.assertEqual(status["last4"], "4321")
            self.assertEqual(status["masked_key"], "••••4321")
            self.assertNotIn(raw_api_key, json.dumps(status))

            stored_row = svc.store["tenant_api_keys"][0]
            self.assertNotIn(raw_api_key, stored_row["encrypted_secret"])
            self.assertEqual(
                decrypt_ai_api_key(stored_row["encrypted_secret"], key_version=stored_row["key_version"]),
                raw_api_key,
            )

            # Audit log contains api_key_set and NO raw key
            audit_json = json.dumps(svc.store["auth_audit_logs"])
            self.assertIn("api_key_set", audit_json)
            self.assertNotIn(raw_api_key, audit_json)

            # Delete revokes and audits api_key_deleted
            deleted = delete_tenant_ai_key(
                "tenant-1",
                user_id="u-admin",
                user_email="admin@acme.test",
                is_admin=True,
                service_client_factory=lambda: svc,
            )
            self.assertFalse(deleted["has_key"])
            self.assertIn("api_key_deleted", json.dumps(svc.store["auth_audit_logs"]))

    def test_http_endpoints_enforce_admin_role_and_ignore_client_tenant(self):
        import web_app

        def _req(method: str, path: str, body: dict | None = None) -> Request:
            raw = json.dumps(body or {}).encode("utf-8") if body is not None else b""

            async def _receive():
                return {"type": "http.request", "body": raw, "more_body": False}

            scope = {
                "type": "http",
                "method": method,
                "path": path,
                "headers": [(b"x-requested-with", b"fetch")],
                "query_string": b"",
                "client": ("127.0.0.1", 12345),
            }
            return Request(scope, _receive)

        sales_user = AuthenticatedUser(
            "u-sales", "sales@acme.test", "Sales", "user", True, True, "tok", ""
        )
        sales_ctx = TenantContext(
            tenant_id="tenant-a",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-sales",
            role_name="Sales",
            is_admin=False,
            can_manage_sources=False,
            can_query=True,
            can_export=True,
        )
        with patch("web_app._require_verified_user", return_value=sales_user), patch(
            "web_app._resolve_tenant_ctx", return_value=sales_ctx
        ):
            r1 = _run_coro(web_app.api_tenant_ai_key_get(_req("GET", "/api/tenant/ai-key")))
            self.assertEqual(r1.status_code, 403)
            r2 = _run_coro(
                web_app.api_tenant_ai_key_set(
                    _req(
                        "POST",
                        "/api/tenant/ai-key",
                        {"tenant_id": "tenant-b", "provider": "openai", "api_key": "sk-12345678"},
                    )
                )
            )
            self.assertEqual(r2.status_code, 403)

        admin_user = AuthenticatedUser(
            "u-admin", "admin@acme.test", "Admin", "user", True, True, "tok", ""
        )
        admin_ctx = TenantContext(
            tenant_id="tenant-a",
            tenant_name="Acme",
            tenant_slug="acme",
            role_id="r-admin",
            role_name="Company Admin",
            is_admin=True,
            can_manage_sources=True,
            can_query=True,
            can_export=True,
        )
        with patch("web_app._require_verified_user", return_value=admin_user), patch(
            "web_app._resolve_tenant_ctx", return_value=admin_ctx
        ), patch("services.ai_key_service.set_tenant_ai_key", return_value={"has_key": True, "last4": "5678"}) as mock_set:
            r3 = _run_coro(
                web_app.api_tenant_ai_key_set(
                    _req(
                        "POST",
                        "/api/tenant/ai-key",
                        {"tenant_id": "tenant-b", "provider": "openai", "api_key": "sk-12345678"},
                    )
                )
            )
            self.assertEqual(r3.status_code, 200)
            self.assertEqual(mock_set.call_args.args[0], "tenant-a")

    def test_cross_tenant_key_isolation_for_get_and_delete(self):
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "tenant-byok",
                "billing_mode": "own_key",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        master_key = Fernet.generate_key().decode()
        good_adapter = MagicMock()
        good_adapter.provider_id = "openai"
        good_adapter.validate_key.return_value = (True, "ok")

        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": master_key}, clear=False):
            set_tenant_ai_key(
                "tenant-a",
                user_id="u-a",
                is_admin=True,
                provider="openai",
                api_key="sk-tenant-a-9999",
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            # Tenant B admin sees no key and cannot delete Tenant A's key
            b_status = get_tenant_ai_key_status("tenant-b", is_admin=True, service_client_factory=lambda: svc)
            self.assertFalse(b_status["has_key"])
            delete_tenant_ai_key("tenant-b", user_id="u-b", is_admin=True, service_client_factory=lambda: svc)
            a_status = get_tenant_ai_key_status("tenant-a", is_admin=True, service_client_factory=lambda: svc)
            self.assertTrue(a_status["has_key"])
            self.assertEqual(a_status["last4"], "9999")

    def test_gateway_resolves_tenant_byok_context_and_non_admin_ai_status_is_safe(self):
        import web_app
        from services.ai_gateway import reset_ai_tenant_context, set_ai_tenant_context
        from services.ai_key_service import get_tenant_ai_display_status

        def _req(method: str, path: str) -> Request:
            async def _receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            return Request(
                {
                    "type": "http",
                    "method": method,
                    "path": path,
                    "headers": [(b"x-requested-with", b"fetch")],
                    "query_string": b"",
                    "client": ("127.0.0.1", 12345),
                },
                _receive,
            )

        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "tenant-byok",
                "billing_mode": "own_key",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        master_key = Fernet.generate_key().decode()
        good_adapter = MagicMock()
        good_adapter.provider_id = "openai"
        good_adapter.validate_key.return_value = (True, "ok")

        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": master_key, "GROQ_API_KEY": ""}, clear=False):
            set_tenant_ai_key(
                "tenant-byok",
                user_id="u-adm",
                is_admin=True,
                provider="openai",
                api_key="sk-tenant-byok-7788",
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            display = get_tenant_ai_display_status("tenant-byok", service_client_factory=lambda: svc)
            self.assertEqual(display, {"mode": "own_key", "provider": "openai"})
            self.assertNotIn("7788", json.dumps(display))

            tok = set_ai_tenant_context("tenant-byok")
            try:
                with patch(
                    "services.ai_key_service.create_service_client", return_value=svc
                ), patch(
                    "services.billing_service.create_service_client", return_value=svc
                ), patch(
                    "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                    return_value=ProviderResponse('{"sql":"SELECT 1"}', 15, 7, "gpt-4o-mini", "openai"),
                ) as mock_oai:
                    out = invoke_ai_chat("sys", "user")
                    self.assertEqual(out, '{"sql":"SELECT 1"}')
                    mock_oai.assert_called_once()
                    self.assertEqual(mock_oai.call_args.args[0], "sk-tenant-byok-7788")
            finally:
                reset_ai_tenant_context(tok)

        # Non-admin denied on DELETE /api/tenant/ai-key, allowed on GET /api/tenant/ai-status
        sales_user = AuthenticatedUser("u-s", "s@acme.test", "Sales", "user", True, True, "tok", "")
        sales_ctx = TenantContext("tenant-byok", "Acme", "acme", "r-s", "Sales", False, False, True, True)
        with patch("web_app._require_verified_user", return_value=sales_user), patch(
            "web_app._resolve_tenant_ctx", return_value=sales_ctx
        ), patch("services.ai_key_service.get_tenant_ai_display_status", return_value={"mode": "own_key", "provider": "openai"}):
            st_resp = _run_coro(web_app.api_tenant_ai_status(_req("GET", "/api/tenant/ai-status")))
            self.assertEqual(st_resp.status_code, 200)
            del_resp = _run_coro(web_app.api_tenant_ai_key_delete(_req("DELETE", "/api/tenant/ai-key")))
            self.assertEqual(del_resp.status_code, 403)


class Migration005SecurityInspectionTests(unittest.TestCase):
    def test_migration_005_locks_down_tables_and_rpcs(self):
        mig = (
            pathlib.Path(__file__).resolve().parent.parent
            / "migrations"
            / "005_ai_provider_billing.sql"
        ).read_text(encoding="utf-8")

        for tbl in (
            "tenant_billing",
            "tenant_api_keys",
            "usage_events",
            "credit_ledger",
            "model_pricing",
            "platform_limits",
            "usage_alerts",
            "solo_usage",
        ):
            self.assertIn(f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;", mig)
            self.assertIn(f"public.{tbl}", mig)

        self.assertNotIn("CREATE POLICY", mig)
        self.assertIn("FROM PUBLIC, anon, authenticated;", mig)
        self.assertIn("FROM nl2sql_app;", mig)
        self.assertIn("SECURITY DEFINER", mig)
        self.assertIn("SET search_path = public, pg_temp", mig)
        self.assertIn("TO service_role;", mig)
        self.assertIn("status = 'reserved'", mig)
        self.assertIn("v_pending_count", mig)
        self.assertIn("v_pending_reserved", mig)
        self.assertIn("p_tenant_id IS NULL", mig)


class LowBillingSecurityRegressionTests(unittest.TestCase):
    def test_encrypt_ai_api_key_rejects_key_version_zero(self):
        k1 = Fernet.generate_key().decode()
        with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": k1}, clear=False):
            with self.assertRaises(AIKeyCryptoError):
                encrypt_ai_api_key("sk-test-12345678", key_version=0)

    def test_validate_https_url_rejects_empty_and_invalid_port(self):
        from services.ai_providers import _validate_and_resolve_https_url

        for bad_url in (
            "",
            "   ",
            "https://api.example.com:0/v1",
            "https://93.184.216.34:0/v1",
            "https://[2606:4700:4700::1111]:0/v1",
            "https://api.example.com:notaport/v1",
            "https://api.example.com:99999/v1",
            "https://93.184.216.34:notaport/v1",
            "https://93.184.216.34:99999/v1",
            "https://[2606:4700:4700::1111]:99999/v1",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ProviderCallError) as ctx:
                    _validate_and_resolve_https_url(bad_url)
                self.assertEqual(ctx.exception.category, "bad_request")

    def test_pinned_https_get_bytes_rejects_non_2xx_non_redirect_status(self):
        from services.ai_providers import pinned_https_get_bytes

        for status_code in (100, 300, 304, 305, 306):
            with self.subTest(status_code=status_code):
                mock_resp = MagicMock(status=status_code)
                with patch(
                    "services.ai_providers.socket.getaddrinfo",
                    return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
                ), patch("services.ai_providers._PinnedHTTPSConnection.request"), patch(
                    "services.ai_providers._PinnedHTTPSConnection.getresponse",
                    return_value=mock_resp,
                ), patch("services.ai_providers._PinnedHTTPSConnection.close"):
                    with self.assertRaises(ProviderCallError) as ctx:
                        pinned_https_get_bytes(
                            "https://api.example.com/data.csv",
                            max_bytes=1024,
                            timeout_seconds=5.0,
                        )
                    self.assertEqual(ctx.exception.category, "bad_response")
                    self.assertEqual(ctx.exception.status_code, status_code)
                    mock_resp.read.assert_not_called()

    def test_sanitize_exception_memoizes_diamond_graph(self):
        from services.ai_key_crypto import _sanitize_exception

        secret = "sk-live-diamond-secret-987654"
        shared = ValueError(f"shared leak {secret}")
        left = RuntimeError("left branch")
        left.__cause__ = shared
        right = RuntimeError("right branch")
        right.__context__ = shared
        root = RuntimeError("root")
        root.__cause__ = left
        root.__context__ = right

        sanitized, changed = _sanitize_exception(root, {})
        self.assertTrue(changed)
        self.assertIsNot(sanitized.__cause__.__cause__, shared)
        self.assertIsNot(sanitized.__context__.__context__, shared)
        self.assertIs(sanitized.__cause__.__cause__, sanitized.__context__.__context__)
        self.assertNotIn(secret, str(sanitized.__cause__.__cause__))
        self.assertNotIn(secret, str(sanitized.__context__.__context__))
        self.assertIn("[REDACTED_API_KEY]", str(sanitized.__cause__.__cause__))

    def test_invoke_ai_chat_handles_ai_key_crypto_error_with_fallback(self):
        from services.ai_gateway import (
            is_tenant_byok_active,
            reset_ai_request_context,
            set_ai_request_context,
        )
        from tests.test_billing_enforcement import _FakeBillingServiceClient

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-crypto",
                "billing_mode": "own_key",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 1000,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        tok = set_ai_request_context(tenant_id="t-crypto", user_id="u-1", workspace_scope="tenant")
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key",
                side_effect=AIKeyCryptoError("bad key"),
            ):
                self.assertFalse(is_tenant_byok_active())
                with self.assertRaises(RuntimeError) as ctx:
                    invoke_ai_chat("sys", "user")
                self.assertIn("could not be decrypted", str(ctx.exception))
        finally:
            reset_ai_request_context(tok)

        # With allow_platform_fallback=True, falls back to platform_fallback
        svc.store["tenant_billing"][0]["allow_platform_fallback"] = True
        tok2 = set_ai_request_context(tenant_id="t-crypto", user_id="u-1", workspace_scope="tenant")
        try:
            with patch.dict(
                os.environ,
                {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"},
                clear=False,
            ), patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key",
                side_effect=AIKeyCryptoError("bad key"),
            ), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 20, 10, "llama-3.3-70b-versatile", "groq"),
            ):
                out = invoke_ai_chat("sys", "user")
                self.assertEqual(out, '{"sql":"SELECT 1"}')
        finally:
            reset_ai_request_context(tok2)

        self.assertEqual(len(svc.store["usage_events"]), 1)
        self.assertEqual(svc.store["usage_events"][0]["key_source"], "platform_fallback")


class MedAiGatewayRegressionTests(unittest.TestCase):
    def test_tenant_byok_releases_reservation_on_non_provider_exception(self):
        from services.ai_gateway import reset_ai_request_context, set_ai_request_context

        billing_row = {
            "tenant_id": "t-byok-err",
            "billing_mode": "own_key",
            "allow_platform_fallback": False,
        }
        fake_adapter = MagicMock()
        fake_adapter.provider_id = "openai"
        fake_adapter.default_model = "gpt-4o-mini"
        fake_adapter.chat_completion.side_effect = ValueError("unexpected adapter crash")

        tok = set_ai_request_context(tenant_id="t-byok-err", user_id="u-1", workspace_scope="tenant")
        try:
            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.get_or_init_tenant_billing", return_value=billing_row
            ), patch(
                "services.ai_gateway.enforce_tenant_rate_limit"
            ), patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key",
                return_value={"provider": "openai", "api_key": "sk-test-12345678", "model_override": ""},
            ), patch(
                "services.ai_gateway.get_provider_adapter", return_value=fake_adapter
            ), patch(
                "services.ai_gateway.reserve_tenant_usage"
            ) as mock_reserve, patch(
                "services.ai_gateway.release_tenant_usage"
            ) as mock_release:
                with self.assertRaises(ValueError):
                    invoke_ai_chat("sys", "user")

            reserved_req_id = mock_reserve.call_args.kwargs["request_id"]
            mock_release.assert_called_once_with(
                request_id=reserved_req_id,
                final_status="failed",
            )
        finally:
            reset_ai_request_context(tok)

    def test_commit_deferred_trial_unit_keeps_pending_and_releases_on_settle_failure_tenant(self):
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            get_ai_request_context,
            reset_ai_request_context,
            set_ai_request_context,
        )

        tok = set_ai_request_context(
            tenant_id="t-def", user_id="u-1", workspace_scope="tenant", question_id="q-t-1", defer_trial_unit=True
        )
        try:
            ctx = get_ai_request_context()
            pending = {
                "scope": "tenant",
                "tenant_id": "t-def",
                "user_id": "u-1",
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
                "question_id": "q-t-1",
            }
            ctx["_deferred_trial_pending"] = dict(pending)

            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_tenant_usage"
            ), patch(
                "services.ai_gateway.settle_tenant_usage", return_value=False
            ), patch(
                "services.ai_gateway.release_tenant_usage"
            ) as mock_release:
                self.assertFalse(commit_deferred_trial_unit())
                mock_release.assert_called_once_with(request_id="trial:q-t-1", final_status="failed")
                self.assertIsNotNone(ctx["_deferred_trial_pending"])
                self.assertFalse(ctx["trial_unit_consumed"])

            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_tenant_usage"
            ), patch(
                "services.ai_gateway.settle_tenant_usage", side_effect=RuntimeError("db blip")
            ), patch(
                "services.ai_gateway.release_tenant_usage"
            ) as mock_release:
                with self.assertRaises(RuntimeError):
                    commit_deferred_trial_unit()
                mock_release.assert_called_once_with(request_id="trial:q-t-1", final_status="failed")
                self.assertIsNotNone(ctx["_deferred_trial_pending"])
                self.assertFalse(ctx["trial_unit_consumed"])

            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_tenant_usage"
            ), patch(
                "services.ai_gateway.settle_tenant_usage", return_value=True
            ), patch(
                "services.ai_gateway.release_tenant_usage"
            ) as mock_release:
                self.assertTrue(commit_deferred_trial_unit())
                mock_release.assert_not_called()
                self.assertIsNone(ctx["_deferred_trial_pending"])
                self.assertTrue(ctx["trial_unit_consumed"])
        finally:
            reset_ai_request_context(tok)

    def test_commit_deferred_trial_unit_keeps_pending_and_releases_on_settle_failure_solo(self):
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            get_ai_request_context,
            reset_ai_request_context,
            set_ai_request_context,
        )

        tok = set_ai_request_context(
            tenant_id=None, user_id="u-solo", workspace_scope="solo", question_id="q-s-1", defer_trial_unit=True
        )
        try:
            ctx = get_ai_request_context()
            pending = {
                "scope": "solo",
                "user_id": "u-solo",
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
                "question_id": "q-s-1",
            }
            ctx["_deferred_trial_pending"] = dict(pending)

            for bad_result in ({}, {"settled": False}):
                with self.subTest(bad_result=bad_result):
                    with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                        "services.ai_gateway.reserve_solo_usage"
                    ), patch(
                        "services.ai_gateway.settle_solo_usage", return_value=bad_result
                    ), patch(
                        "services.ai_gateway.release_solo_usage"
                    ) as mock_release:
                        self.assertFalse(commit_deferred_trial_unit())
                        mock_release.assert_called_once_with(request_id="trial:q-s-1", final_status="failed")
                        self.assertIsNotNone(ctx["_deferred_trial_pending"])
                        self.assertFalse(ctx["trial_unit_consumed"])

            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_solo_usage"
            ), patch(
                "services.ai_gateway.settle_solo_usage", side_effect=RuntimeError("db blip")
            ), patch(
                "services.ai_gateway.release_solo_usage"
            ) as mock_release:
                with self.assertRaises(RuntimeError):
                    commit_deferred_trial_unit()
                mock_release.assert_called_once_with(request_id="trial:q-s-1", final_status="failed")
                self.assertIsNotNone(ctx["_deferred_trial_pending"])
                self.assertFalse(ctx["trial_unit_consumed"])

            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_solo_usage"
            ), patch(
                "services.ai_gateway.settle_solo_usage", return_value={"settled": True}
            ), patch(
                "services.ai_gateway.release_solo_usage"
            ) as mock_release:
                self.assertTrue(commit_deferred_trial_unit())
                mock_release.assert_not_called()
                self.assertIsNone(ctx["_deferred_trial_pending"])
                self.assertTrue(ctx["trial_unit_consumed"])
        finally:
            reset_ai_request_context(tok)

    def test_solo_byok_crypto_error_fails_closed_without_platform_fallback(self):
        from services.ai_gateway import reset_ai_request_context, set_ai_request_context

        tok = set_ai_request_context(tenant_id=None, user_id="u-solo", workspace_scope="solo")
        try:
            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_key_service.get_decrypted_user_ai_key",
                side_effect=AIKeyCryptoError("corrupted key"),
            ), patch(
                "services.ai_gateway.reserve_solo_usage"
            ) as mock_reserve, patch(
                "services.ai_gateway.GroqAdapter.chat_completion"
            ) as mock_groq:
                with self.assertRaises(RuntimeError) as ctx:
                    invoke_ai_chat("sys", "user")
                self.assertIn("could not be decrypted", str(ctx.exception))
                mock_reserve.assert_not_called()
                mock_groq.assert_not_called()
        finally:
            reset_ai_request_context(tok)


if __name__ == "__main__":
    unittest.main()
