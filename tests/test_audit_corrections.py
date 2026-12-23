"""Focused tests for final pre-deployment audit corrections (Findings #1-#4)."""

import concurrent.futures
import os
import threading
import unittest
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet

from services.ai_gateway import (
    invoke_ai_chat,
    reset_ai_request_context,
    set_ai_request_context,
    set_ai_step,
)
from services.ai_key_service import set_tenant_ai_key
from services.ai_providers import ProviderCallError, ProviderResponse
from services.billing_service import (
    BillingBlockedError,
    check_platform_caps,
    evaluate_post_settlement_usage_alerts,
    get_or_init_tenant_billing,
    release_solo_usage,
    reserve_solo_usage,
    reserve_tenant_usage,
    settle_solo_usage,
)
from tests.test_billing_enforcement import _FakeBillingServiceClient


class AuditFindings1To4Tests(unittest.TestCase):
    # ------------------------------------------------------------------
    # Finding #1: question_id and step persisted in usage_events
    # ------------------------------------------------------------------
    def test_question_id_and_step_persisted_for_platform_byok_and_no_context(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-q1",
                "billing_mode": "free_trial",
                "free_quota_total": 10,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-qbyok",
                "billing_mode": "own_key",
                "free_quota_total": 10,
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

        with patch.dict(
            os.environ,
            {"AI_KEY_MASTER_KEY": master_key, "GROQ_API_KEY": "gsk_test_12345678", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            set_tenant_ai_key(
                "t-qbyok",
                user_id="u-1",
                is_admin=True,
                provider="openai",
                api_key="sk-byok-12345678",
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 50, 20, "llama-3.3-70b-versatile", "groq"),
            ), patch(
                "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 40, 15, "gpt-4o-mini", "openai"),
            ):
                # Question 1 (platform-funded): plan -> generate -> review -> repair share question_id
                t1 = set_ai_request_context(tenant_id="t-q1", user_id="u-1", workspace_scope="tenant")
                try:
                    for step in ("plan", "generate", "review", "repair"):
                        set_ai_step(step)
                        invoke_ai_chat("sys", f"q1-{step}")
                finally:
                    reset_ai_request_context(t1)

                # Question 2 (platform-funded): separate question_id
                t2 = set_ai_request_context(tenant_id="t-q1", user_id="u-1", workspace_scope="tenant")
                try:
                    invoke_ai_chat("sys", "q2")
                finally:
                    reset_ai_request_context(t2)

                # Question 3 (BYOK)
                t3 = set_ai_request_context(tenant_id="t-qbyok", user_id="u-1", workspace_scope="tenant")
                try:
                    set_ai_step("review")
                    invoke_ai_chat("sys", "q3-byok")
                finally:
                    reset_ai_request_context(t3)

                # Call without question context still works
                out_raw = invoke_ai_chat("sys", "no-context")
                self.assertEqual(out_raw, '{"sql":"SELECT 1"}')

        q1_events = [e for e in svc.store["usage_events"] if e["tenant_id"] == "t-q1"]
        self.assertEqual(len(q1_events), 5)
        self.assertEqual([e["step"] for e in q1_events[:4]], ["plan", "generate", "review", "repair"])
        self.assertEqual(len({e["question_id"] for e in q1_events[:4]}), 1)
        self.assertNotEqual(q1_events[4]["question_id"], q1_events[0]["question_id"])
        self.assertEqual(len({e["request_id"] for e in svc.store["usage_events"]}), len(svc.store["usage_events"]))

        byok_events = [e for e in svc.store["usage_events"] if e["tenant_id"] == "t-qbyok"]
        self.assertEqual(len(byok_events), 1)
        self.assertEqual(byok_events[0]["step"], "review")
        self.assertIsNotNone(byok_events[0]["question_id"])

    # ------------------------------------------------------------------
    # Finding #2: Fail closed on DB errors (while preserving missing-table dev & BYOK)
    # ------------------------------------------------------------------
    def test_billing_fails_closed_on_db_errors_and_allows_missing_schema_only_when_dev(self):
        class _DbErr(RuntimeError):
            def __init__(self, msg: str, code: str = ""):
                super().__init__(msg)
                self.code = code

        def _failing_client(exc: Exception):
            c = MagicMock()
            c.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.execute.side_effect = exc
            c.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.side_effect = exc
            c.rpc.return_value.execute.side_effect = exc
            return c

        with patch.dict(os.environ, {"BILLING_FAIL_CLOSED": "0"}, clear=False):
            # Missing table/function in dev returns gracefully
            missing_tbl = _DbErr("Could not find the table 'public.usage_events' in the schema cache", "PGRST205")
            check_platform_caps(tenant_id="t-1", limits={"global_daily_cap_minor": "100"}, service_client_factory=lambda: _failing_client(missing_tbl))
            self.assertIsNone(get_or_init_tenant_billing("t-1", service_client_factory=lambda: _failing_client(missing_tbl)))
            self.assertTrue(
                reserve_tenant_usage(
                    request_id="r-m", tenant_id="t-1", user_id=None, provider="groq", model="m", key_source="platform",
                    estimated_tokens=1, reserved_minor=0, service_client_factory=lambda: _failing_client(missing_tbl),
                ).get("untracked")
            )

            # Connection failure, timeout, permission denied, and unexpected error ALL fail closed (503)
            for err in (
                ConnectionError("connection refused"),
                TimeoutError("statement timeout"),
                _DbErr("permission denied for table usage_events", "42501"),
                RuntimeError("unexpected db failure"),
            ):
                with self.subTest(err=repr(err)):
                    with self.assertRaises(BillingBlockedError) as ctx1:
                        check_platform_caps(tenant_id="t-1", limits={"global_daily_cap_minor": "100"}, service_client_factory=lambda: _failing_client(err))
                    self.assertEqual(ctx1.exception.status_code, 503)

                    with self.assertRaises(BillingBlockedError) as ctx2:
                        reserve_tenant_usage(
                            request_id="r-x", tenant_id="t-1", user_id=None, provider="groq", model="m", key_source="platform",
                            estimated_tokens=1, reserved_minor=0, service_client_factory=lambda: _failing_client(err),
                        )
                    self.assertEqual(ctx2.exception.status_code, 503)

                    with self.assertRaises(BillingBlockedError) as ctx3:
                        reserve_solo_usage(
                            request_id="r-s", user_id="u-1", provider="groq", model="m", limits={},
                            service_client_factory=lambda: _failing_client(err),
                        )
                    self.assertEqual(ctx3.exception.status_code, 503)

        # Production BILLING_FAIL_CLOSED=1 fails closed even on missing table
        with patch.dict(os.environ, {"BILLING_FAIL_CLOSED": "1"}, clear=False):
            missing_tbl = _DbErr("relation does not exist", "42P01")
            with self.assertRaises(BillingBlockedError) as ctx_prod:
                check_platform_caps(tenant_id="t-1", limits={"global_daily_cap_minor": "100"}, service_client_factory=lambda: _failing_client(missing_tbl))
            self.assertEqual(ctx_prod.exception.status_code, 503)

    # ------------------------------------------------------------------
    # Finding #3: Solo reserve / settle / release & concurrency
    # ------------------------------------------------------------------
    def test_solo_reserve_settle_release_idempotency_and_concurrency(self):
        svc = _FakeBillingServiceClient()
        svc.store["solo_usage"].append({"user_id": "u-solo", "free_quota_total": 25, "free_quota_used": 23})

        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc):
                # 1. Failed/timed-out solo call releases reservation and consumes 0 quota
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    side_effect=ProviderCallError("timeout", "The AI provider request timed out."),
                ):
                    t1 = set_ai_request_context(user_id="u-solo", workspace_scope="solo")
                    try:
                        with self.assertRaises(RuntimeError):
                            invoke_ai_chat("sys", "solo-timeout")
                    finally:
                        reset_ai_request_context(t1)
                self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 23)
                self.assertEqual(svc.store["usage_events"][0]["status"], "uncertain")

                # 2. Successful solo call settles and consumes 1 quota (23 -> 24)
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    return_value=ProviderResponse('{"sql":"SELECT 1"}', 30, 10, "llama-3.3-70b-versatile", "groq"),
                ):
                    t2 = set_ai_request_context(user_id="u-solo", workspace_scope="solo")
                    try:
                        invoke_ai_chat("sys", "solo-ok")
                    finally:
                        reset_ai_request_context(t2)
                self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 24)

                # Duplicate settle & duplicate release are idempotent
                s_dup = settle_solo_usage(request_id=svc.store["usage_events"][1]["request_id"], input_tokens=30, output_tokens=10, service_client_factory=lambda: svc)
                self.assertFalse(s_dup.get("settled"))
                r_dup = release_solo_usage(request_id=svc.store["usage_events"][0]["request_id"], final_status="released", service_client_factory=lambda: svc)
                self.assertFalse(r_dup.get("released"))
                self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 24)

                # 3. Concurrent solo reservations when 1 slot left (24/25) allow at most 1
                lock = threading.Lock()
                orig_rpc = svc.rpc

                def _locked_rpc(fn_name, params):
                    with lock:
                        return orig_rpc(fn_name, params)

                with patch.object(svc, "rpc", side_effect=_locked_rpc):
                    def _attempt(i: int) -> bool:
                        try:
                            reserve_solo_usage(
                                request_id=f"conc-solo-{i}",
                                user_id="u-solo",
                                provider="groq",
                                model="llama-3.3-70b-versatile",
                                limits={"solo_free_quota_total": "25"},
                                service_client_factory=lambda: svc,
                            )
                            return True
                        except BillingBlockedError:
                            return False

                    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                        allowed_results = list(pool.map(_attempt, range(5)))
                    self.assertEqual(sum(1 for x in allowed_results if x), 1)

    # ------------------------------------------------------------------
    # Finding #4: Post-settlement 50/80/100% usage alerts
    # ------------------------------------------------------------------
    def test_post_settlement_usage_alerts_thresholds_dedup_and_failed_settlement(self):
        svc = _FakeBillingServiceClient()
        billing_row = {
            "tenant_id": "t-al",
            "billing_mode": "credits",
            "free_quota_total": 0,
            "free_quota_used": 0,
            "credits_balance_minor": 1000,
            "monthly_spend_limit_minor": 100,
            "allow_platform_fallback": False,
        }
        svc.store["tenant_billing"].append(billing_row)

        # Failed settlement -> no alerts
        svc.store["usage_events"].append(
            {"request_id": "r-f", "tenant_id": "t-al", "key_source": "platform", "cost_minor": 0, "status": "failed", "created_at": "2099-01-01T00:00:00+00:00"}
        )
        self.assertEqual(evaluate_post_settlement_usage_alerts("t-al", billing_row, service_client_factory=lambda: svc), [])

        # Below 50% (40/100) -> no alerts
        svc.store["usage_events"].append(
            {"request_id": "r-1", "tenant_id": "t-al", "key_source": "platform", "cost_minor": 40, "status": "settled", "created_at": "2099-01-01T00:00:00+00:00"}
        )
        self.assertEqual(evaluate_post_settlement_usage_alerts("t-al", billing_row, service_client_factory=lambda: svc), [])

        # Cross 50% (55/100) -> triggers [50]; re-running does not duplicate
        svc.store["usage_events"].append(
            {"request_id": "r-2", "tenant_id": "t-al", "key_source": "platform", "cost_minor": 15, "status": "settled", "created_at": "2099-01-01T00:00:00+00:00"}
        )
        self.assertEqual(evaluate_post_settlement_usage_alerts("t-al", billing_row, service_client_factory=lambda: svc), [50])
        self.assertEqual(evaluate_post_settlement_usage_alerts("t-al", billing_row, service_client_factory=lambda: svc), [])

        # Cross 80% and 100% (105/100) -> triggers [80, 100], total 3 alert rows
        svc.store["usage_events"].append(
            {"request_id": "r-3", "tenant_id": "t-al", "key_source": "platform", "cost_minor": 50, "status": "settled", "created_at": "2099-01-01T00:00:00+00:00"}
        )
        self.assertEqual(evaluate_post_settlement_usage_alerts("t-al", billing_row, service_client_factory=lambda: svc), [80, 100])
        self.assertEqual(len(svc.store["usage_alerts"]), 3)


if __name__ == "__main__":
    unittest.main()
