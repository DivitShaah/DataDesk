"""Real PostgreSQL concurrency, RPC accounting, and role-lockdown tests for migration 005.

Requires an ISOLATED test PostgreSQL database (never production) with migrations
002, 003, and 005 applied, configured via TEST_BILLING_PG_DSN.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import unittest
import uuid

import psycopg2
from psycopg2.extras import RealDictCursor

TEST_DSN = (os.environ.get("TEST_BILLING_PG_DSN") or "").strip()


@unittest.skipUnless(
    TEST_DSN,
    "Set TEST_BILLING_PG_DSN to an isolated test PostgreSQL database (never production) to run live concurrency tests.",
)
class LivePostgresBillingConcurrencyTests(unittest.TestCase):
    """Executes real concurrent PostgreSQL transactions against migration 005 RPCs."""

    @classmethod
    def setUpClass(cls):
        cls.conn = psycopg2.connect(TEST_DSN)
        cls.conn.autocommit = True

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()

    def _create_isolated_tenant(self, *, mode: str = "free_trial", quota: int = 50, used: int = 0, credits: int = 0) -> str:
        tid = str(uuid.uuid4())
        slug = f"test-{tid[:8]}"
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO public.tenants (id, name, slug) VALUES (%s, %s, %s)",
                (tid, f"Test {slug}", slug),
            )
            cur.execute(
                """
                INSERT INTO public.tenant_billing (tenant_id, billing_mode, free_quota_total, free_quota_used, credits_balance_minor)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id) DO UPDATE
                SET billing_mode = EXCLUDED.billing_mode,
                    free_quota_total = EXCLUDED.free_quota_total,
                    free_quota_used = EXCLUDED.free_quota_used,
                    credits_balance_minor = EXCLUDED.credits_balance_minor
                """,
                (tid, mode, quota, used, credits),
            )
        return tid

    def _cleanup_tenant(self, tid: str) -> None:
        with self.conn:
            with self.conn.cursor() as cur:
                cur.execute("ALTER TABLE public.credit_ledger DISABLE TRIGGER trg_credit_ledger_no_delete")
                cur.execute("ALTER TABLE public.usage_events DISABLE TRIGGER trg_usage_events_no_delete")
                try:
                    cur.execute("DELETE FROM public.tenants WHERE id = %s", (tid,))
                finally:
                    cur.execute("ALTER TABLE public.usage_events ENABLE TRIGGER trg_usage_events_no_delete")
                    cur.execute("ALTER TABLE public.credit_ledger ENABLE TRIGGER trg_credit_ledger_no_delete")

    def _call_reserve(self, tid: str, req_id: str, reserved_minor: int = 10) -> dict:
        conn = psycopg2.connect(TEST_DSN)
        try:
            with conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        "SELECT public.billing_reserve_usage(%s, %s, NULL, 'groq', 'llama-3.3-70b-versatile', 'platform', 100, %s) AS res",
                        (req_id, tid, reserved_minor),
                    )
                    return dict(cur.fetchone()["res"])
        finally:
            conn.close()

    def test_concurrent_free_trial_reservations_cannot_exceed_quota(self):
        tid = self._create_isolated_tenant(mode="free_trial", quota=50, used=49)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                futures = [
                    pool.submit(self._call_reserve, tid, f"req-ft-{tid}-{i}", 0)
                    for i in range(5)
                ]
                results = [f.result() for f in futures]
            allowed_count = sum(1 for r in results if r.get("allowed") is True)
            self.assertEqual(allowed_count, 1)
        finally:
            self._cleanup_tenant(tid)

    def test_concurrent_credit_reservations_cannot_exceed_balance(self):
        tid = self._create_isolated_tenant(mode="credits", quota=0, used=0, credits=10)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                futures = [
                    pool.submit(self._call_reserve, tid, f"req-cr-{tid}-{i}", 8)
                    for i in range(5)
                ]
                results = [f.result() for f in futures]
            allowed_count = sum(1 for r in results if r.get("allowed") is True)
            self.assertEqual(allowed_count, 1)
        finally:
            self._cleanup_tenant(tid)

    def test_settlement_duplicate_settlement_and_release_accounting(self):
        tid = self._create_isolated_tenant(mode="credits", quota=0, used=0, credits=100)
        try:
            r1 = self._call_reserve(tid, f"req-settle-{tid}", 25)
            self.assertTrue(r1["allowed"])

            with self.conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT public.billing_settle_usage(%s, 500, 200, 25, 'query-1') AS res",
                    (f"req-settle-{tid}",),
                )
                s1 = dict(cur.fetchone()["res"])
                self.assertTrue(s1["settled"])

                # Duplicate settlement must be rejected without double-deducting
                cur.execute(
                    "SELECT public.billing_settle_usage(%s, 500, 200, 25, 'query-1') AS res",
                    (f"req-settle-{tid}",),
                )
                s2 = dict(cur.fetchone()["res"])
                self.assertFalse(s2["settled"])
                self.assertEqual(s2["reason"], "already_finalized")

                cur.execute("SELECT credits_balance_minor FROM public.tenant_billing WHERE tenant_id = %s", (tid,))
                bal = cur.fetchone()["credits_balance_minor"]
                self.assertEqual(bal, 75)

            # Release frees reservation with 0 charge
            r2 = self._call_reserve(tid, f"req-rel-{tid}", 50)
            self.assertTrue(r2["allowed"])
            with self.conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT public.billing_release_usage(%s, 'released') AS res",
                    (f"req-rel-{tid}",),
                )
                rel = dict(cur.fetchone()["res"])
                self.assertTrue(rel["released"])
                cur.execute("SELECT credits_balance_minor FROM public.tenant_billing WHERE tenant_id = %s", (tid,))
                self.assertEqual(cur.fetchone()["credits_balance_minor"], 75)
        finally:
            self._cleanup_tenant(tid)

    def test_concurrent_credit_additions_and_reservations_match_ledger_sum(self):
        tid = self._create_isolated_tenant(mode="credits", quota=0, used=0, credits=0)
        try:
            def _topup(i: int):
                c = psycopg2.connect(TEST_DSN)
                try:
                    with c:
                        with c.cursor() as cur:
                            cur.execute(
                                "SELECT public.billing_apply_credit_entry(%s, 'topup', 100, %s, NULL)",
                                (tid, f"topup-{i}"),
                            )
                finally:
                    c.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(_topup, range(4)))

            with self.conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT credits_balance_minor FROM public.tenant_billing WHERE tenant_id = %s", (tid,))
                cached = cur.fetchone()["credits_balance_minor"]
                cur.execute("SELECT COALESCE(SUM(amount_minor), 0) AS total FROM public.credit_ledger WHERE tenant_id = %s", (tid,))
                ledger_sum = cur.fetchone()["total"]
                self.assertEqual(cached, 400)
                self.assertEqual(cached, ledger_sum)
        finally:
            self._cleanup_tenant(tid)

    def test_invalid_rpc_arguments_raise_22023(self):
        with self.conn.cursor() as cur:
            for sql, params in (
                ("SELECT public.billing_reserve_usage('r1', NULL, NULL, 'groq', 'm', 'platform', 10, 1)", ()),
                ("SELECT public.billing_reserve_usage('', %s, NULL, 'groq', 'm', 'platform', 10, 1)", (str(uuid.uuid4()),)),
                ("SELECT public.billing_reserve_usage('r2', %s, NULL, 'groq', 'm', 'bad_src', 10, 1)", (str(uuid.uuid4()),)),
                ("SELECT public.billing_apply_credit_entry(%s, 'topup', 0, 'ref', NULL)", (str(uuid.uuid4()),)),
            ):
                with self.subTest(sql=sql):
                    with self.assertRaises(psycopg2.Error) as ctx:
                        cur.execute(sql, params)
                    self.assertEqual(ctx.exception.pgcode, "22023")

    def test_unauthorized_roles_cannot_read_tables_or_execute_rpcs(self):
        restricted_rpcs = (
            "public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text)",
            "public.billing_settle_usage(text, integer, integer, bigint, text, boolean)",
            "public.billing_release_usage(text, text)",
            "public.billing_apply_credit_entry(uuid, text, bigint, text, uuid)",
            "public.billing_consume_solo_quota(uuid, integer)",
            "public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer)",
            "public.billing_settle_solo_usage(text, integer, integer, boolean, bigint)",
            "public.billing_release_solo_usage(text, text)",
            "public.billing_reserve_public_demo_usage(text, text, text, integer, text, text, integer, bigint)",
            "public.billing_settle_public_demo_usage(text, integer, integer, bigint)",
        )
        with self.conn.cursor() as cur:
            for role in ("public", "anon", "authenticated", "nl2sql_app"):
                if role != "public":
                    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
                    if cur.fetchone() is None:
                        continue
                for tbl in ("tenant_billing", "tenant_api_keys", "usage_events", "credit_ledger", "tenant_agent_settings", "agent_runs"):
                    cur.execute("SELECT has_table_privilege(%s, %s, 'SELECT')", (role, f"public.{tbl}"))
                    self.assertFalse(cur.fetchone()[0], f"{role} must not have SELECT on {tbl}")
                for fn in restricted_rpcs:
                    cur.execute("SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, fn))
                    self.assertFalse(cur.fetchone()[0], f"{role} must not have EXECUTE on {fn}")

            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'service_role'")
            if cur.fetchone() is not None:
                for fn in restricted_rpcs:
                    cur.execute("SELECT has_function_privilege('service_role', %s, 'EXECUTE')", (fn,))
                    self.assertTrue(cur.fetchone()[0], f"service_role must have EXECUTE on {fn}")


if __name__ == "__main__":
    unittest.main()
