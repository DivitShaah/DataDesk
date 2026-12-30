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
            c.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.order.return_value.range.return_value.execute.side_effect = exc
            c.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.order.return_value.execute.side_effect = exc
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
            with (
                patch("services.billing_service.create_service_client", return_value=svc),
                patch("services.ai_key_service.create_service_client", return_value=svc),
            ):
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

    # ------------------------------------------------------------------
    # Solo uncertain-outcome hardening
    # ------------------------------------------------------------------
    def test_solo_estimated_reservation_and_uncertain_global_cap_no_double_count(self):
        svc = _FakeBillingServiceClient()

        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_plat_1234", "BILLING_FAIL_CLOSED": "1", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            with (
                patch("services.billing_service.create_service_client", return_value=svc),
                patch("services.ai_key_service.create_service_client", return_value=svc),
            ):
                # 1. Solo timeout -> uncertain row retains reserved_minor > 0 and cost_minor == 0
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    side_effect=ProviderCallError("timeout", "The AI provider request timed out."),
                ):
                    t1 = set_ai_request_context(user_id="solo-u1", workspace_scope="solo")
                    try:
                        with self.assertRaises(RuntimeError):
                            invoke_ai_chat("sys", "hi")
                    finally:
                        reset_ai_request_context(t1)

                uncertain_ev = svc.store["usage_events"][0]
                self.assertEqual(uncertain_ev["workspace_scope"], "solo")
                self.assertEqual(uncertain_ev["status"], "uncertain")
                self.assertGreater(uncertain_ev["reserved_minor"], 0)
                self.assertEqual(uncertain_ev["cost_minor"], 0)

                # Global daily cap equal to uncertain reserved_minor blocks next platform call
                with self.assertRaises(BillingBlockedError) as ctx:
                    check_platform_caps(
                        tenant_id=None,
                        limits={"global_daily_cap_minor": str(uncertain_ev["reserved_minor"])},
                        service_client_factory=lambda: svc,
                    )
                self.assertEqual(ctx.exception.status_code, 429)

                # 2. Second solo user succeeds -> settled row counts cost_minor, not reserved_minor + cost_minor
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    return_value=ProviderResponse('{"sql":"SELECT 1"}', 100, 50, "llama-3.3-70b-versatile", "groq"),
                ):
                    t2 = set_ai_request_context(user_id="solo-u2", workspace_scope="solo")
                    try:
                        invoke_ai_chat("sys", "hi")
                    finally:
                        reset_ai_request_context(t2)

                settled_ev = svc.store["usage_events"][1]
                self.assertEqual(settled_ev["status"], "settled")
                self.assertGreater(settled_ev["reserved_minor"], 0)
                self.assertGreater(settled_ev["cost_minor"], 0)

                # Cap = uncertain.reserved_minor + settled.cost_minor exactly -> blocks if equal, allows if +1
                exact_spent = uncertain_ev["reserved_minor"] + settled_ev["cost_minor"]
                with self.assertRaises(BillingBlockedError):
                    check_platform_caps(
                        tenant_id=None,
                        limits={"global_daily_cap_minor": str(exact_spent)},
                        service_client_factory=lambda: svc,
                    )
                check_platform_caps(
                    tenant_id=None,
                    limits={"global_daily_cap_minor": str(exact_spent + 1)},
                    service_client_factory=lambda: svc,
                )

    def test_solo_uncertain_daily_cap_blocks_abuse_and_preserves_25_quota(self):
        svc = _FakeBillingServiceClient()

        # Yesterday's uncertain row must NOT count toward today's cap
        svc.store["usage_events"].append(
            {
                "id": "ev-old",
                "request_id": "req-old",
                "tenant_id": None,
                "user_id": "solo-cap",
                "workspace_scope": "solo",
                "key_source": "platform",
                "reserved_minor": 100,
                "cost_minor": 0,
                "status": "uncertain",
                "created_at": "2000-01-01T00:00:00+00:00",
            }
        )

        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_plat_1234", "BILLING_FAIL_CLOSED": "1", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            with (
                patch("services.billing_service.create_service_client", return_value=svc),
                patch("services.ai_key_service.create_service_client", return_value=svc),
            ):
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    side_effect=ProviderCallError("timeout", "The AI provider request timed out."),
                ) as mock_chat:
                    for _ in range(3):
                        t = set_ai_request_context(user_id="solo-cap", workspace_scope="solo")
                        try:
                            with self.assertRaises(RuntimeError):
                                invoke_ai_chat("sys", "hi")
                        finally:
                            reset_ai_request_context(t)

                    # 4th call blocked BEFORE provider is invoked
                    mock_chat.reset_mock()
                    t4 = set_ai_request_context(user_id="solo-cap", workspace_scope="solo")
                    try:
                        with self.assertRaises(BillingBlockedError) as ctx:
                            invoke_ai_chat("sys", "hi")
                    finally:
                        reset_ai_request_context(t4)
                    self.assertEqual(ctx.exception.status_code, 429)
                    mock_chat.assert_not_called()

                # Duplicate finalize idempotency: settling twice does not double-increment free_quota_used
                resv = reserve_solo_usage(
                    user_id="solo-idem",
                    request_id="req-idem-1",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    estimated_tokens=500,
                    reserved_minor=150,
                    limits={},
                    service_client_factory=lambda: svc,
                )
                self.assertTrue(resv["allowed"])
                first = settle_solo_usage(
                    request_id="req-idem-1",
                    input_tokens=10,
                    output_tokens=10,
                    cost_minor=25,
                    service_client_factory=lambda: svc,
                )
                second = settle_solo_usage(
                    request_id="req-idem-1",
                    input_tokens=10,
                    output_tokens=10,
                    cost_minor=25,
                    service_client_factory=lambda: svc,
                )
                rel = release_solo_usage(
                    request_id="req-idem-1",
                    final_status="uncertain",
                    service_client_factory=lambda: svc,
                )
                self.assertTrue(first["settled"])
                self.assertFalse(second["settled"])
                self.assertFalse(rel["released"])
                solo_row = next(x for x in svc.store["solo_usage"] if x["user_id"] == "solo-idem")
                self.assertEqual(solo_row["free_quota_used"], 1)

                # Normal solo 25-query quota intact
                with patch(
                    "services.ai_gateway.GroqAdapter.chat_completion",
                    return_value=ProviderResponse('{"sql":"SELECT 1"}', 10, 10, "llama-3.3-70b-versatile", "groq"),
                ):
                    for _ in range(25):
                        t_ok = set_ai_request_context(user_id="solo-25", workspace_scope="solo")
                        try:
                            invoke_ai_chat("sys", "hi")
                        finally:
                            reset_ai_request_context(t_ok)
                    t_26 = set_ai_request_context(user_id="solo-25", workspace_scope="solo")
                    try:
                        with self.assertRaises(BillingBlockedError) as ctx25:
                            invoke_ai_chat("sys", "hi")
                    finally:
                        reset_ai_request_context(t_26)
                    self.assertEqual(ctx25.exception.status_code, 402)

    def test_solo_concurrent_uncertain_reservations_respect_cap(self):
        svc = _FakeBillingServiceClient()
        lock = threading.Lock()
        orig_rpc = svc.rpc

        def locked_rpc(fn_name, params=None):
            with lock:
                return orig_rpc(fn_name, params)

        svc.rpc = locked_rpc

        def worker(i: int):
            try:
                return reserve_solo_usage(
                    user_id="solo-conc",
                    request_id=f"req-conc-{i}",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    estimated_tokens=500,
                    reserved_minor=150,
                    limits={},
                    service_client_factory=lambda: svc,
                )
            except BillingBlockedError as exc:
                return {"blocked": True, "status": exc.status_code}

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(worker, range(6)))

        allowed_count = sum(1 for r in results if r.get("allowed"))
        blocked_count = sum(1 for r in results if r.get("blocked"))
        self.assertEqual(allowed_count, 3)
        self.assertEqual(blocked_count, 3)

    # ------------------------------------------------------------------
    # Production fail-closed default + BYOK preservation under kill switch
    # ------------------------------------------------------------------
    def test_production_fail_closed_defaults_and_byok_kill_switch_preservation(self):
        from services.billing_service import _is_billing_fail_closed

        # Production indicators always force fail-closed even if BILLING_FAIL_CLOSED is unset or "0"
        for env_patch in (
            {"APP_ENV": "production"},
            {"APP_ENV": "production", "BILLING_FAIL_CLOSED": "0"},
            {"ENVIRONMENT": "production", "BILLING_FAIL_CLOSED": "0"},
            {"RENDER": "true", "BILLING_FAIL_CLOSED": "0"},
        ):
            with patch.dict(os.environ, env_patch, clear=True):
                self.assertTrue(_is_billing_fail_closed(), f"Expected fail-closed for {env_patch}")

        # Dev allows opt-out when unset, or fail-closed when BILLING_FAIL_CLOSED=1
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(_is_billing_fail_closed())
        with patch.dict(os.environ, {"BILLING_FAIL_CLOSED": "1"}, clear=True):
            self.assertTrue(_is_billing_fail_closed())

        # Missing-schema error (42P01) fails closed in production, tolerated only in dev
        err_42p01 = RuntimeError("relation public.usage_events does not exist 42P01")
        err_svc = MagicMock()
        err_svc.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.execute.side_effect = err_42p01
        err_svc.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.order.return_value.range.return_value.execute.side_effect = err_42p01
        err_svc.table.return_value.select.return_value.in_.return_value.in_.return_value.gte.return_value.order.return_value.execute.side_effect = err_42p01
        err_svc.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.side_effect = err_42p01
        err_svc.rpc.return_value.execute.side_effect = err_42p01

        with patch.dict(os.environ, {"APP_ENV": "production"}, clear=True):
            with self.assertRaises(BillingBlockedError) as ctx_caps:
                check_platform_caps(
                    tenant_id="t-prod",
                    limits={"global_daily_cap_minor": "100"},
                    service_client_factory=lambda: err_svc,
                )
            self.assertEqual(ctx_caps.exception.status_code, 503)
            with self.assertRaises(BillingBlockedError) as ctx_bill:
                get_or_init_tenant_billing("t-prod", service_client_factory=lambda: err_svc)
            self.assertEqual(ctx_bill.exception.status_code, 503)

        with patch.dict(os.environ, {}, clear=True):
            check_platform_caps(
                tenant_id="t-dev",
                limits={"global_daily_cap_minor": "100"},
                service_client_factory=lambda: err_svc,
            )
            self.assertIsNone(get_or_init_tenant_billing("t-dev", service_client_factory=lambda: err_svc))

        # BYOK remains allowed when PLATFORM_AI_KILL_SWITCH=1 in production
        svc = _FakeBillingServiceClient()
        master_key = Fernet.generate_key().decode("ascii")
        good_adapter = MagicMock()
        good_adapter.provider_id = "openai"
        good_adapter.validate_key.return_value = (True, "ok")

        with patch.dict(
            os.environ,
            {
                "APP_ENV": "production",
                "AI_KEY_MASTER_KEY": master_key,
                "PLATFORM_AI_KILL_SWITCH": "1",
            },
            clear=False,
        ):
            svc.store["tenant_billing"].append(
                {
                    "tenant_id": "t-byok-ks",
                    "billing_mode": "own_key",
                    "free_quota_total": 10,
                    "free_quota_used": 0,
                    "credits_balance_minor": 0,
                    "monthly_spend_limit_minor": None,
                    "allow_platform_fallback": False,
                }
            )
            set_tenant_ai_key(
                "t-byok-ks",
                user_id="u-admin",
                is_admin=True,
                provider="openai",
                api_key="sk-byok-12345678",
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch(
                "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 15, 5, "gpt-4o-mini", "openai"),
            ):
                t_byok = set_ai_request_context(tenant_id="t-byok-ks", user_id="u-admin", workspace_scope="tenant")
                try:
                    resp = invoke_ai_chat("sys", "hi")
                finally:
                    reset_ai_request_context(t_byok)
            self.assertEqual(resp, '{"sql":"SELECT 1"}')

    # ------------------------------------------------------------------
    # Global daily cap accounting (in-flight reserved, settled, uncertain, released, BYOK, fallback)
    # ------------------------------------------------------------------
    def test_global_daily_cap_lifecycle_accounting_and_concurrent_reservation(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-gcap",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 10000,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )

        # 1. In-flight reserved row counts against global_daily_cap_minor
        next(r for r in svc.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "200"
        r1 = reserve_tenant_usage(
            request_id="gcap-r1",
            tenant_id="t-gcap",
            user_id="u-1",
            provider="groq",
            model="llama-3.3-70b-versatile",
            key_source="platform",
            estimated_tokens=100,
            reserved_minor=150,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r1["allowed"])

        # Second reservation of 60 would reach 210 > 200 -> blocked atomically
        with self.assertRaises(BillingBlockedError) as ctx_over:
            reserve_tenant_usage(
                request_id="gcap-r2",
                tenant_id="t-gcap",
                user_id="u-1",
                provider="groq",
                model="llama-3.3-70b-versatile",
                key_source="platform",
                estimated_tokens=100,
                reserved_minor=60,
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx_over.exception.status_code, 429)

        # check_platform_caps also sees the in-flight reserved row if cap <= 150
        with self.assertRaises(BillingBlockedError):
            check_platform_caps(tenant_id="t-gcap", limits={"global_daily_cap_minor": "150"}, service_client_factory=lambda: svc)

        # 2. Settling gcap-r1 with actual cost_minor=40 replaces 150 (no double-count)
        from services.billing_service import settle_tenant_usage, release_tenant_usage

        self.assertTrue(
            settle_tenant_usage(
                request_id="gcap-r1", input_tokens=50, output_tokens=20, cost_minor=40, service_client_factory=lambda: svc
            )
        )
        # Now 160 remaining (200 - 40): a 160 reservation succeeds
        r3 = reserve_tenant_usage(
            request_id="gcap-r3",
            tenant_id="t-gcap",
            user_id="u-1",
            provider="groq",
            model="llama-3.3-70b-versatile",
            key_source="platform",
            estimated_tokens=100,
            reserved_minor=160,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r3["allowed"])

        # 3. Released/failed rows do not consume capacity
        release_tenant_usage(request_id="gcap-r3", final_status="released", service_client_factory=lambda: svc)
        r4 = reserve_tenant_usage(
            request_id="gcap-r4",
            tenant_id="t-gcap",
            user_id="u-1",
            provider="groq",
            model="llama-3.3-70b-versatile",
            key_source="platform",
            estimated_tokens=100,
            reserved_minor=160,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r4["allowed"])

        # 4. Uncertain row retains reserved_minor=160 (40 + 160 = 200 -> full)
        release_tenant_usage(request_id="gcap-r4", final_status="uncertain", service_client_factory=lambda: svc)
        with self.assertRaises(BillingBlockedError):
            reserve_solo_usage(
                request_id="gcap-s1",
                user_id="solo-g1",
                provider="groq",
                model="llama-3.3-70b-versatile",
                estimated_tokens=10,
                reserved_minor=1,
                limits={"global_daily_cap_minor": "200"},
                service_client_factory=lambda: svc,
            )

        # 5. BYOK (key_source="tenant") is allowed even when global_daily_cap_minor is full, and does not count
        r_byok = reserve_tenant_usage(
            request_id="gcap-byok",
            tenant_id="t-gcap",
            user_id="u-1",
            provider="openai",
            model="gpt-4o-mini",
            key_source="tenant",
            estimated_tokens=0,
            reserved_minor=0,
            consume_trial_unit=False,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r_byok["allowed"])

        # 6. Platform fallback counts toward global_daily_cap_minor
        next(r for r in svc.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "300"
        r_fb = reserve_tenant_usage(
            request_id="gcap-fb",
            tenant_id="t-gcap",
            user_id="u-1",
            provider="groq",
            model="llama-3.3-70b-versatile",
            key_source="platform_fallback",
            estimated_tokens=100,
            reserved_minor=100,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r_fb["allowed"])
        # Now 40 + 160 + 100 = 300 -> next platform call blocked
        with self.assertRaises(BillingBlockedError):
            reserve_tenant_usage(
                request_id="gcap-fb2",
                tenant_id="t-gcap",
                user_id="u-1",
                provider="groq",
                model="llama-3.3-70b-versatile",
                key_source="platform",
                estimated_tokens=10,
                reserved_minor=1,
                service_client_factory=lambda: svc,
            )

        # 7. Concurrent reservations (mocked thread-locked RPC) cannot exceed global_daily_cap_minor
        svc2 = _FakeBillingServiceClient()
        next(r for r in svc2.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "250"
        lock = threading.Lock()
        orig_rpc = svc2.rpc

        def locked_rpc(fn_name, params=None):
            with lock:
                return orig_rpc(fn_name, params)

        svc2.rpc = locked_rpc

        def worker(i: int):
            try:
                return reserve_solo_usage(
                    user_id=f"solo-gc-{i}",
                    request_id=f"req-gc-{i}",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    estimated_tokens=100,
                    reserved_minor=100,
                    limits={"global_daily_cap_minor": "250"},
                    service_client_factory=lambda: svc2,
                )
            except BillingBlockedError as exc:
                return {"blocked": True, "status": exc.status_code}

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(worker, range(5)))

        self.assertEqual(sum(1 for r in results if r.get("allowed")), 2)
        self.assertEqual(sum(1 for r in results if r.get("blocked")), 3)

    # ------------------------------------------------------------------
    # Missing or unavailable model pricing
    # ------------------------------------------------------------------
    def test_missing_or_db_error_model_pricing_blocks_platform_and_fallback_but_preserves_byok(self):
        svc = _FakeBillingServiceClient()
        svc.store["model_pricing"] = []  # No active pricing configured
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-noprice",
                "billing_mode": "free_trial",
                "free_quota_total": 10,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )

        with patch.dict(
            os.environ,
            {"APP_ENV": "production", "GROQ_API_KEY": "gsk_test_plat_1234", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.GroqAdapter.chat_completion"
            ) as mock_groq:
                # 1. Tenant platform call blocked on missing pricing
                t1 = set_ai_request_context(tenant_id="t-noprice", user_id="u-1", workspace_scope="tenant")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx_t:
                        invoke_ai_chat("sys", "hi")
                finally:
                    reset_ai_request_context(t1)
                self.assertEqual(ctx_t.exception.status_code, 503)
                self.assertEqual(ctx_t.exception.code, "model_pricing_unavailable")

                # 2. Solo platform call blocked on missing pricing
                t2 = set_ai_request_context(user_id="solo-noprice", workspace_scope="solo")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx_s:
                        invoke_ai_chat("sys", "hi")
                finally:
                    reset_ai_request_context(t2)
                self.assertEqual(ctx_s.exception.status_code, 503)

                # 3. Platform fallback cannot bypass pricing checks
                master_key = Fernet.generate_key().decode("ascii")
                good_adapter = MagicMock()
                good_adapter.provider_id = "openai"
                good_adapter.validate_key.return_value = (True, "ok")
                svc.store["tenant_billing"].append(
                    {
                        "tenant_id": "t-fb-noprice",
                        "billing_mode": "own_key",
                        "free_quota_total": 10,
                        "free_quota_used": 0,
                        "credits_balance_minor": 0,
                        "monthly_spend_limit_minor": None,
                        "allow_platform_fallback": True,
                    }
                )
                with patch.dict(os.environ, {"AI_KEY_MASTER_KEY": master_key}, clear=False):
                    set_tenant_ai_key(
                        "t-fb-noprice",
                        user_id="u-1",
                        is_admin=True,
                        provider="openai",
                        api_key="sk-byok-12345678",
                        service_client_factory=lambda: svc,
                        adapter_resolver=lambda _p: good_adapter,
                    )
                    with patch("services.ai_key_service.create_service_client", return_value=svc), patch(
                        "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                        side_effect=ProviderCallError("rate_limit", "429"),
                    ):
                        t3 = set_ai_request_context(tenant_id="t-fb-noprice", user_id="u-1", workspace_scope="tenant")
                        try:
                            with self.assertRaises(BillingBlockedError) as ctx_fb:
                                invoke_ai_chat("sys", "hi")
                        finally:
                            reset_ai_request_context(t3)
                        self.assertEqual(ctx_fb.exception.status_code, 503)

                    # 4. BYOK itself still works when platform pricing is unavailable
                    with patch("services.ai_key_service.create_service_client", return_value=svc), patch(
                        "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                        return_value=ProviderResponse('{"sql":"SELECT 1"}', 10, 5, "gpt-4o-mini", "openai"),
                    ):
                        t4 = set_ai_request_context(tenant_id="t-fb-noprice", user_id="u-1", workspace_scope="tenant")
                        try:
                            ok_resp = invoke_ai_chat("sys", "hi")
                        finally:
                            reset_ai_request_context(t4)
                        self.assertEqual(ok_resp, '{"sql":"SELECT 1"}')

                mock_groq.assert_not_called()
                self.assertEqual(len([e for e in svc.store["usage_events"] if e["key_source"] != "tenant"]), 0)

        # 5. DB error during pricing lookup blocks platform call (503 billing_unavailable)
        from services.billing_service import get_model_pricing

        err_client = MagicMock()
        err_client.table.return_value.select.return_value.eq.return_value.eq.return_value.eq.return_value.limit.return_value.execute.side_effect = ConnectionError("db down")
        with patch.dict(os.environ, {"APP_ENV": "production"}, clear=False):
            with self.assertRaises(BillingBlockedError) as ctx_db:
                get_model_pricing("groq", "llama-3.3-70b-versatile", strict=True, service_client_factory=lambda: err_client)
            self.assertEqual(ctx_db.exception.status_code, 503)
            self.assertEqual(ctx_db.exception.code, "billing_unavailable")

    # ------------------------------------------------------------------
    # Settlement overrun, Public Demo atomic cap, and missing token metadata
    # ------------------------------------------------------------------
    def test_settlement_overrun_public_demo_cap_and_missing_usage_metadata_policy(self):
        svc = _FakeBillingServiceClient()
        next(r for r in svc.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "200"
        svc.store["usage_events"].append(
            {
                "id": "ev-base",
                "request_id": "req-base",
                "tenant_id": "t-base",
                "workspace_scope": "tenant",
                "key_source": "platform",
                "reserved_minor": 100,
                "cost_minor": 100,
                "status": "settled",
                "created_at": "2099-01-01T00:00:00+00:00",
            }
        )
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-over",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 5000,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )

        # 1. Request reserves 50 (100 + 50 <= 200), settles at actual cost 120 -> full 120 recorded (220 total)
        from services.billing_service import settle_tenant_usage

        r_over = reserve_tenant_usage(
            request_id="req-over",
            tenant_id="t-over",
            user_id="u-1",
            provider="groq",
            model="llama-3.3-70b-versatile",
            key_source="platform",
            estimated_tokens=100,
            reserved_minor=50,
            service_client_factory=lambda: svc,
        )
        self.assertTrue(r_over["allowed"])
        self.assertTrue(
            settle_tenant_usage(
                request_id="req-over", input_tokens=5000, output_tokens=5000, cost_minor=120, service_client_factory=lambda: svc
            )
        )
        ev_over = next(e for e in svc.store["usage_events"] if e["request_id"] == "req-over")
        self.assertEqual(ev_over["cost_minor"], 120)

        # Subsequent reservation is blocked because actual spend (220) >= cap (200)
        with self.assertRaises(BillingBlockedError) as ctx_blk:
            reserve_solo_usage(
                request_id="req-after-over",
                user_id="solo-after",
                provider="groq",
                model="llama-3.3-70b-versatile",
                estimated_tokens=10,
                reserved_minor=1,
                limits={"global_daily_cap_minor": "200"},
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx_blk.exception.code, "global_daily_cap")

        # 2. Public Demo uses atomic reservation/settlement and respects global_daily_cap_minor & missing metadata policy
        next(r for r in svc.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "5000"
        with patch.dict(
            os.environ,
            {"APP_ENV": "production", "GROQ_API_KEY": "gsk_test_plat_1234", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 0, 0, "llama-3.3-70b-versatile", "groq"),
            ):
                t_demo = set_ai_request_context(workspace_scope="public_demo")
                try:
                    invoke_ai_chat("sys", "demo question")
                finally:
                    reset_ai_request_context(t_demo)

        demo_evs = [e for e in svc.store["usage_events"] if e.get("workspace_scope") == "public_demo"]
        self.assertEqual(len(demo_evs), 1)
        self.assertEqual(demo_evs[0]["status"], "settled")
        self.assertGreater(demo_evs[0]["reserved_minor"], 0)
        # Missing token metadata (0, 0) on non-empty completion retains conservative reserved_minor instead of 0
        self.assertEqual(demo_evs[0]["cost_minor"], demo_evs[0]["reserved_minor"])

        # Public Demo is also blocked when global_daily_cap_minor is reached
        next(r for r in svc.store["platform_limits"] if r["key"] == "global_daily_cap_minor")["value"] = "220"
        with patch.dict(
            os.environ,
            {"APP_ENV": "production", "GROQ_API_KEY": "gsk_test_plat_1234", "PLATFORM_AI_KILL_SWITCH": "0"},
            clear=False,
        ):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.GroqAdapter.chat_completion"
            ) as mock_groq:
                t_demo2 = set_ai_request_context(workspace_scope="public_demo")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx_demo_blk:
                        invoke_ai_chat("sys", "demo blocked")
                finally:
                    reset_ai_request_context(t_demo2)
                self.assertEqual(ctx_demo_blk.exception.code, "global_daily_cap")
                mock_groq.assert_not_called()


if __name__ == "__main__":
    unittest.main()
