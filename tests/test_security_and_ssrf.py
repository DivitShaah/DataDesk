import os
import pathlib
import re
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet

from services.config import get_setting
from services.security import (
    SSRFValidationError,
    SecurityConfigError,
    SlidingWindowRateLimiter,
    decrypt_secret,
    encrypt_secret,
    mask_host,
    validate_remote_host_ssrf,
)


class SecurityAndSSRFTests(unittest.TestCase):
    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("utf-8")

    def test_fernet_encryption_roundtrip_and_tamper_rejection(self):
        ciphertext = encrypt_secret("s3cr3t-db-pass", encryption_key=self.fernet_key)
        self.assertNotEqual(ciphertext, "s3cr3t-db-pass")
        self.assertNotIn("s3cr3t-db-pass", ciphertext)
        self.assertEqual(
            decrypt_secret(ciphertext, encryption_key=self.fernet_key),
            "s3cr3t-db-pass",
        )

        with self.assertRaises(SecurityConfigError):
            decrypt_secret(ciphertext + "tampered", encryption_key=self.fernet_key)

    def test_missing_or_invalid_encryption_key_raises_config_error(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SecurityConfigError):
                encrypt_secret("secret")
        with self.assertRaises(SecurityConfigError):
            encrypt_secret("secret", encryption_key="not-a-valid-fernet-key")

    def test_ssrf_blocks_private_loopback_metadata_and_url_hosts(self):
        disallowed = [
            "localhost",
            "metadata.google.internal",
            "db.internal",
            "printer.local",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.12.1",
            "192.168.1.50",
            "169.254.169.254",
            "::1",
            "postgresql://user:pass@db.example.com:5432/app",
            "",
        ]
        for host in disallowed:
            with self.subTest(host=host):
                with self.assertRaises(SSRFValidationError):
                    validate_remote_host_ssrf(host)

    def test_ssrf_blocks_hostname_resolving_to_private_ip_and_allows_public(self):
        def fake_private_resolver(_host, _port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", ("10.20.30.40", 0))]

        def fake_public_resolver(_host, _port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", ("93.184.216.34", 0))]

        with self.assertRaises(SSRFValidationError):
            validate_remote_host_ssrf("internal.corp.example", resolver=fake_private_resolver)

        resolved = validate_remote_host_ssrf(
            "db.customer-cloud.example", resolver=fake_public_resolver
        )
        self.assertEqual(resolved, ["93.184.216.34"])

    def test_sliding_window_rate_limiter(self):
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        self.assertEqual(limiter.check_and_consume("guest", now=10.0), (True, 0))
        self.assertEqual(limiter.check_and_consume("guest", now=20.0), (True, 0))
        allowed, retry = limiter.check_and_consume("guest", now=30.0)
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)
        self.assertEqual(limiter.check_and_consume("guest", now=71.0), (True, 0))

    def test_sliding_window_rate_limiter_evicts_stale_keys_and_is_thread_safe(self):
        import threading

        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        self.assertEqual(limiter.check_and_consume("stale-a", now=1.0), (True, 0))
        self.assertEqual(limiter.check_and_consume("stale-b", now=5.0), (True, 0))
        self.assertEqual(limiter.check_and_consume("fresh", now=50.0), (True, 0))
        # Trigger periodic eviction once a full window has elapsed.
        self.assertEqual(limiter.check_and_consume("trigger", now=66.0), (True, 0))
        self.assertNotIn("stale-a", limiter._events)
        self.assertNotIn("stale-b", limiter._events)
        self.assertIn("fresh", limiter._events)
        self.assertIn("trigger", limiter._events)

        conc_limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        results: list[bool] = []
        res_lock = threading.Lock()
        barrier = threading.Barrier(12)

        def worker():
            barrier.wait()
            allowed, _ = conc_limiter.check_and_consume("shared-ip", now=100.0)
            with res_lock:
                results.append(allowed)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 7)

    def test_mask_host_and_config_secrets_fallback(self):
        self.assertEqual(mask_host("short"), "***")
        self.assertEqual(mask_host("1.2.3.4"), "***")
        self.assertEqual(mask_host("1.2.3.45"), "1.***45")
        self.assertEqual(mask_host("a.bcde.com"), "a.***om")
        self.assertTrue(mask_host("db.supabase.co").startswith("db."))
        self.assertNotIn("supabase.co", mask_host("db.supabase.co"))

        fake_st = SimpleNamespace(secrets={"TEST_KEY": "from_secrets"})
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.dict("sys.modules", {"streamlit": fake_st}),
        ):
            self.assertEqual(get_setting("TEST_KEY"), "from_secrets")
        with (
            patch.dict(os.environ, {"TEST_KEY": "from_env"}, clear=True),
            patch.dict("sys.modules", {"streamlit": fake_st}),
        ):
            self.assertEqual(get_setting("TEST_KEY"), "from_env")

    def test_rls_tightening_migration_checks_tenant_membership(self):
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        sql_path = repo_root / "migrations" / "013_tighten_rls_policies.sql"
        self.assertTrue(sql_path.is_file(), "013_tighten_rls_policies.sql is missing")
        sql = sql_path.read_text(encoding="utf-8")
        # Strip SQL line comments so assertions inspect executable statements only.
        executable = "\n".join(
            line for line in sql.splitlines() if not line.lstrip().startswith("--")
        )

        self.assertIn("DROP POLICY IF EXISTS user_connections_own_all ON public.user_connections;", executable)
        self.assertIn("DROP POLICY IF EXISTS query_logs_insert_own ON public.query_logs;", executable)

        for table in ("user_connections", "query_logs"):
            with self.subTest(table=table):
                pattern = re.compile(
                    rf"ON\s+public\.{table}\b.*?WITH\s+CHECK\s*\((.*?)\)\s*;",
                    re.IGNORECASE | re.DOTALL,
                )
                match = pattern.search(executable)
                self.assertIsNotNone(match, f"Missing WITH CHECK policy for public.{table}")
                check_expr = " ".join(match.group(1).split())
                self.assertIn("auth.uid() = user_id", check_expr)
                self.assertIn("tenant_id IS NULL", check_expr)
                self.assertIn("FROM public.tenant_memberships tm", check_expr)
                self.assertIn(f"tm.tenant_id = {table}.tenant_id", check_expr)
                self.assertIn("tm.user_id = auth.uid()", check_expr)
                self.assertIn("tm.is_active = true", check_expr)

    def test_004_rollback_does_not_escalate_audit_log_privileges(self):
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        sql_path = repo_root / "migrations" / "004_rollback.sql"
        sql = sql_path.read_text(encoding="utf-8")
        executable = "\n".join(
            line for line in sql.splitlines() if not line.lstrip().startswith("--")
        )
        self.assertIsNone(
            re.search(
                r"\bGRANT\b.*?\b(UPDATE|DELETE|TRUNCATE)\b.*?\bauth_audit_logs\b.*?\bauthenticated\b",
                executable,
                re.IGNORECASE | re.DOTALL,
            ),
            "004_rollback.sql must not grant UPDATE/DELETE/TRUNCATE on auth_audit_logs to authenticated",
        )

    def test_ssrf_rejects_delimiter_chars_even_with_colon(self):
        malformed = [
            "::1 extra",
            "::1?foo=1",
            "::1#frag",
            "::1/path",
            "user:pass@db.example.com",
            "2001:db8::1\tbad",
        ]
        for host in malformed:
            with self.subTest(host=host):
                with self.assertRaises(SSRFValidationError):
                    validate_remote_host_ssrf(host)

    def test_migration_014_revokes_public_anon_and_allows_fk_set_null(self):
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        sql_path = repo_root / "migrations" / "014_audit_fk_and_grants_hygiene.sql"
        self.assertTrue(sql_path.is_file(), "014_audit_fk_and_grants_hygiene.sql is missing")
        sql = sql_path.read_text(encoding="utf-8")
        executable = "\n".join(
            line for line in sql.splitlines() if not line.lstrip().startswith("--")
        )
        self.assertIn("FROM PUBLIC, anon", executable)
        for table in (
            "public.tenants",
            "public.tenant_roles",
            "public.tenant_memberships",
            "public.role_source_permissions",
            "public.tenant_invites",
        ):
            self.assertIn(table, executable)
        self.assertIn("NEW.user_id IS NULL AND OLD.user_id IS NOT NULL", executable)
        self.assertIn("NEW.tenant_id IS NULL AND OLD.tenant_id IS NOT NULL", executable)
        self.assertIn("RAISE EXCEPTION", executable)


if __name__ == "__main__":
    unittest.main()
