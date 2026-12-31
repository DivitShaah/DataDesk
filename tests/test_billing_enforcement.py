"""Milestone 2 tests: Billing modes, metering, limits, pricing, reconciliation, and RBAC."""

import json
import os
import unittest
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from starlette.requests import Request

from services.ai_gateway import invoke_ai_chat, reset_ai_request_context, set_ai_request_context
from services.ai_key_service import set_tenant_ai_key
from services.ai_providers import ProviderCallError, ProviderResponse
from services.auth_service import AuthenticatedUser
from services.billing_service import (
    BillingAccessError,
    BillingBlockedError,
    BillingValidationError,
    calculate_token_cost_minor,
    classify_provider_failure,
    get_tenant_billing_summary,
    reconcile_tenant_credit_balance,
    update_tenant_billing_settings,
)
from services.tenant_service import TenantContext


def _run_coro(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Coroutine unexpectedly suspended.")


class _FakeBillingQuery:
    def __init__(self, store: dict[str, list[dict]], table: str):
        self.store = store
        self.table = table
        self._op = "select"
        self._payload = None
        self._filters: list[tuple[str, str, object]] = []
        self._limit: int | None = None
        self._range: tuple[int, int] | None = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = payload
        return self

    def upsert(self, payload, **_kwargs):
        self._op = "upsert"
        self._payload = payload
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = payload
        return self

    def eq(self, col, val):
        self._filters.append(("eq", col, val))
        return self

    def in_(self, col, vals):
        self._filters.append(("in", col, list(vals)))
        return self

    def gte(self, col, val):
        self._filters.append(("gte", col, val))
        return self

    def is_(self, col, val):
        self._filters.append(("is", col, val))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, n: int):
        self._limit = n
        return self

    def range(self, start: int, end: int):
        self._range = (start, end)
        return self

    def _matches(self, row: dict) -> bool:
        for kind, col, val in self._filters:
            if kind == "eq" and row.get(col) != val:
                return False
            if kind == "in" and row.get(col) not in val:
                return False
            if kind == "is" and val == "null" and row.get(col) is not None:
                return False
            if kind == "gte" and str(row.get(col) or "") < str(val):
                return False
        return True

    def execute(self):
        rows = self.store.setdefault(self.table, [])
        res = MagicMock()
        if self._op == "insert":
            item = dict(self._payload)
            item.setdefault("id", f"{self.table}-{len(rows) + 1}")
            item.setdefault("created_at", "2099-01-01T00:00:00+00:00")
            rows.append(item)
            res.data = [dict(item)]
            return res
        if self._op == "upsert":
            item = dict(self._payload)
            tid = item.get("tenant_id")
            for existing in rows:
                if tid and existing.get("tenant_id") == tid:
                    existing.update(item)
                    res.data = [dict(existing)]
                    return res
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
        if self._range is not None:
            start, end = self._range
            matched = matched[start : end + 1]
        elif self._limit is not None:
            matched = matched[: self._limit]
        res.data = matched
        return res


class _FakeBillingServiceClient:
    def __init__(self):
        self.store: dict[str, list[dict]] = {
            "tenant_billing": [],
            "tenant_api_keys": [],
            "usage_events": [],
            "credit_ledger": [],
            "model_pricing": [
                {
                    "provider": "groq",
                    "model": "llama-3.3-70b-versatile",
                    "input_price_per_1k_minor": 6,
                    "output_price_per_1k_minor": 8,
                    "margin_bps": 2000,
                    "active": True,
                }
            ],
            "platform_limits": [
                {"key": "platform_kill_switch", "value": "false"},
                {"key": "global_daily_cap_minor", "value": "500000"},
                {"key": "uncertain_daily_cap_per_tenant", "value": "10"},
                {"key": "public_demo_daily_cap", "value": "200"},
                {"key": "solo_free_quota_total", "value": "25"},
                {"key": "default_tenant_free_quota", "value": "50"},
                {"key": "max_prompt_chars", "value": "24000"},
                {"key": "max_output_tokens", "value": "1500"},
            ],
            "usage_alerts": [],
            "solo_usage": [],
            "auth_audit_logs": [],
        }

    def table(self, name: str):
        return _FakeBillingQuery(self.store, name)

    def rpc(self, fn_name: str, params: dict):
        res = self._exec_rpc(fn_name, params)
        return type("RpcCall", (), {"execute": lambda _self: res})()

    def _check_global_cap(self, reserved_minor: int) -> bool:
        cap_row = next((r for r in self.store["platform_limits"] if r.get("key") == "global_daily_cap_minor"), None)
        raw_cap = cap_row.get("value", "500000") if cap_row else "500000"
        global_cap = int(raw_cap) if str(raw_cap).isdigit() else 500000
        if global_cap <= 0:
            return True
        spent = sum(
            (int(e.get("cost_minor") or 0) if e.get("status") == "settled" else int(e.get("reserved_minor") or 0))
            for e in self.store["usage_events"]
            if e.get("key_source") in ("platform", "platform_fallback")
            and e.get("status") in ("reserved", "settled", "uncertain")
            and str(e.get("created_at") or "")[:10] >= "2099-01-01"
        )
        return not (spent >= global_cap or (spent + reserved_minor) > global_cap)

    def _exec_rpc(self, fn_name: str, params: dict):
        res = MagicMock()
        if fn_name == "billing_reserve_usage":
            tid = params["p_tenant_id"]
            b = next((x for x in self.store["tenant_billing"] if x["tenant_id"] == tid), None)
            if b is None:
                b = {
                    "tenant_id": tid,
                    "billing_mode": "free_trial",
                    "free_quota_total": 50,
                    "free_quota_used": 0,
                    "credits_balance_minor": 0,
                }
                self.store["tenant_billing"].append(b)
            ks = params["p_key_source"]
            if ks in ("platform", "platform_fallback"):
                if not self._check_global_cap(int(params.get("p_reserved_minor") or 0)):
                    res.data = {"allowed": False, "reason": "global_daily_cap"}
                    return res
                pending_cnt = sum(
                    1
                    for e in self.store["usage_events"]
                    if e["tenant_id"] == tid and e["status"] == "reserved" and e["key_source"] in ("platform", "platform_fallback")
                )
                pending_min = sum(
                    e["reserved_minor"]
                    for e in self.store["usage_events"]
                    if e["tenant_id"] == tid and e["status"] == "reserved" and e["key_source"] in ("platform", "platform_fallback")
                )
                if b["billing_mode"] == "free_trial":
                    if params.get("p_consume_trial_unit", True) and (b["free_quota_used"] + pending_cnt >= b["free_quota_total"]):
                        res.data = {"allowed": False, "reason": "free_quota_exhausted"}
                        return res
                elif b["billing_mode"] == "credits" or ks == "platform_fallback":
                    if ks == "platform_fallback" and (b["free_quota_used"] + pending_cnt) < b["free_quota_total"]:
                        pass
                    elif (b["credits_balance_minor"] - pending_min) < max(params["p_reserved_minor"], 1):
                        res.data = {"allowed": False, "reason": "insufficient_credits"}
                        return res
            self.store["usage_events"].append(
                {
                    "id": f"ev-{len(self.store['usage_events']) + 1}",
                    "request_id": params["p_request_id"],
                    "tenant_id": tid,
                    "user_id": params["p_user_id"],
                    "workspace_scope": "tenant",
                    "provider": params["p_provider"],
                    "model": params["p_model"],
                    "key_source": ks,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "estimated_tokens": params["p_estimated_tokens"],
                    "reserved_minor": params["p_reserved_minor"],
                    "cost_minor": 0,
                    "status": "reserved",
                    "question_id": params.get("p_question_id"),
                    "step": params.get("p_step"),
                    "created_at": "2099-01-01T00:00:00+00:00",
                }
            )
            res.data = {"allowed": True, "billing_mode": b["billing_mode"]}
            return res

        if fn_name == "billing_settle_usage":
            ev = next((e for e in self.store["usage_events"] if e["request_id"] == params["p_request_id"]), None)
            if not ev or ev["status"] != "reserved":
                res.data = {"settled": False, "reason": "already_finalized"}
                return res
            b = next(x for x in self.store["tenant_billing"] if x["tenant_id"] == ev["tenant_id"])
            if ev["key_source"] in ("platform", "platform_fallback"):
                if b["free_quota_used"] < b["free_quota_total"] and (
                    b["billing_mode"] == "free_trial" or ev["key_source"] == "platform_fallback"
                ):
                    if params.get("p_consume_trial_unit", True):
                        b["free_quota_used"] += 1
                elif params["p_cost_minor"] > 0:
                    new_bal = max(b["credits_balance_minor"] - params["p_cost_minor"], 0)
                    delta = -(b["credits_balance_minor"] - new_bal)
                    b["credits_balance_minor"] = new_bal
                    self.store["credit_ledger"].append(
                        {
                            "tenant_id": ev["tenant_id"],
                            "entry_type": "usage",
                            "amount_minor": delta,
                            "balance_after_minor": new_bal,
                            "reference": params["p_request_id"],
                        }
                    )
            ev["input_tokens"] = params["p_input_tokens"]
            ev["output_tokens"] = params["p_output_tokens"]
            ev["cost_minor"] = params["p_cost_minor"]
            ev["status"] = "settled"
            res.data = {"settled": True}
            return res

        if fn_name == "billing_release_usage":
            ev = next((e for e in self.store["usage_events"] if e["request_id"] == params["p_request_id"]), None)
            if not ev or ev["status"] != "reserved":
                res.data = {"released": False}
                return res
            ev["status"] = params["p_final_status"]
            ev["cost_minor"] = 0
            res.data = {"released": True, "status": params["p_final_status"]}
            return res

        if fn_name in ("billing_reserve_solo_usage", "billing_consume_solo_quota"):
            uid = params["p_user_id"]
            s = next((x for x in self.store["solo_usage"] if x["user_id"] == uid), None)
            if s is None:
                s = {"user_id": uid, "free_quota_total": params.get("p_default_quota", 25), "free_quota_used": 0}
                self.store["solo_usage"].append(s)
            if not self._check_global_cap(int(params.get("p_reserved_minor") or 0)):
                res.data = {"allowed": False, "reason": "global_daily_cap"}
                return res
            pending_solo = sum(
                1
                for e in self.store["usage_events"]
                if e.get("user_id") == uid and e.get("workspace_scope") == "solo" and e.get("status") == "reserved"
            )
            today_iso = "2099-01-01"
            uncertain_today = sum(
                1
                for e in self.store["usage_events"]
                if e.get("user_id") == uid
                and e.get("workspace_scope") == "solo"
                and e.get("status") == "uncertain"
                and str(e.get("created_at") or "")[:10] >= today_iso
            )
            uncertain_cap = int(params.get("p_uncertain_daily_cap") or 3)
            if uncertain_cap > 0 and (uncertain_today + pending_solo >= uncertain_cap):
                res.data = {
                    "allowed": False,
                    "reason": "solo_uncertain_daily_cap",
                    "used": s["free_quota_used"],
                    "total": s["free_quota_total"],
                    "uncertain_today": uncertain_today,
                }
                return res
            if params.get("p_consume_trial_unit", True) and (s["free_quota_used"] + pending_solo >= s["free_quota_total"]):
                res.data = {"allowed": False, "used": s["free_quota_used"], "total": s["free_quota_total"]}
                return res
            if fn_name == "billing_reserve_solo_usage":
                self.store["usage_events"].append(
                    {
                        "id": f"ev-{len(self.store['usage_events']) + 1}",
                        "request_id": params["p_request_id"],
                        "tenant_id": None,
                        "user_id": uid,
                        "workspace_scope": "solo",
                        "provider": params.get("p_provider") or "groq",
                        "model": params.get("p_model") or "llama-3.3-70b-versatile",
                        "key_source": "platform",
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "estimated_tokens": int(params.get("p_estimated_tokens") or 0),
                        "reserved_minor": int(params.get("p_reserved_minor") or 0),
                        "cost_minor": 0,
                        "status": "reserved",
                        "question_id": params.get("p_question_id"),
                        "step": params.get("p_step"),
                        "created_at": "2099-01-01T00:00:00+00:00",
                    }
                )
            else:
                s["free_quota_used"] += 1
            res.data = {"allowed": True, "used": s["free_quota_used"], "total": s["free_quota_total"]}
            return res

        if fn_name == "billing_settle_solo_usage":
            ev = next((e for e in self.store["usage_events"] if e["request_id"] == params["p_request_id"]), None)
            if not ev or ev["status"] != "reserved":
                res.data = {"settled": False, "reason": "already_finalized"}
                return res
            if params.get("p_consume_trial_unit", True):
                s = next((x for x in self.store["solo_usage"] if x["user_id"] == ev["user_id"]), None)
                if s is not None:
                    s["free_quota_used"] += 1
            ev["input_tokens"] = params["p_input_tokens"]
            ev["output_tokens"] = params["p_output_tokens"]
            ev["cost_minor"] = int(params.get("p_cost_minor") or 0)
            ev["status"] = "settled"
            res.data = {"settled": True}
            return res

        if fn_name == "billing_release_solo_usage":
            ev = next((e for e in self.store["usage_events"] if e["request_id"] == params["p_request_id"]), None)
            if not ev or ev["status"] != "reserved":
                res.data = {"released": False, "reason": "already_finalized"}
                return res
            ev["status"] = params["p_final_status"]
            res.data = {"released": True, "status": params["p_final_status"]}
            return res

        if fn_name == "billing_reserve_public_demo_usage":
            if not self._check_global_cap(int(params.get("p_reserved_minor") or 0)):
                res.data = {"allowed": False, "reason": "global_daily_cap"}
                return res
            demo_cap = int(params.get("p_demo_daily_cap") or 200)
            demo_today = sum(
                1
                for e in self.store["usage_events"]
                if e.get("workspace_scope") == "public_demo"
                and e.get("status") in ("reserved", "settled", "uncertain")
                and str(e.get("created_at") or "")[:10] >= "2099-01-01"
            )
            if demo_cap > 0 and demo_today >= demo_cap:
                res.data = {"allowed": False, "reason": "public_demo_daily_cap", "used": demo_today, "total": demo_cap}
                return res
            self.store["usage_events"].append(
                {
                    "id": f"ev-{len(self.store['usage_events']) + 1}",
                    "request_id": params["p_request_id"],
                    "tenant_id": None,
                    "user_id": None,
                    "workspace_scope": "public_demo",
                    "provider": params.get("p_provider") or "groq",
                    "model": params.get("p_model") or "llama-3.3-70b-versatile",
                    "key_source": "platform",
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "estimated_tokens": int(params.get("p_estimated_tokens") or 0),
                    "reserved_minor": int(params.get("p_reserved_minor") or 0),
                    "cost_minor": 0,
                    "status": "reserved",
                    "question_id": params.get("p_question_id"),
                    "step": params.get("p_step"),
                    "created_at": "2099-01-01T00:00:00+00:00",
                }
            )
            res.data = {"allowed": True}
            return res

        if fn_name == "billing_settle_public_demo_usage":
            ev = next((e for e in self.store["usage_events"] if e["request_id"] == params["p_request_id"]), None)
            if not ev or ev["status"] != "reserved":
                res.data = {"settled": False, "reason": "already_finalized"}
                return res
            ev["input_tokens"] = params["p_input_tokens"]
            ev["output_tokens"] = params["p_output_tokens"]
            ev["cost_minor"] = int(params.get("p_cost_minor") or 0)
            ev["status"] = "settled"
            res.data = {"settled": True}
            return res

        res.data = {}
        return res


class Milestone2BillingTests(unittest.TestCase):
    def test_integer_model_pricing_and_zero_token_honesty(self):
        pricing = {"input_price_per_1k_minor": 6, "output_price_per_1k_minor": 8, "margin_bps": 2000}
        self.assertEqual(calculate_token_cost_minor(0, 0, pricing), 0)
        # 1000 in (6) + 1000 out (8) = 14 base; +20% (2000 bps) ceil = 3 -> 17
        self.assertEqual(calculate_token_cost_minor(1000, 1000, pricing), 17)

    def test_byok_bypasses_platform_credits_and_survives_kill_switch(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-byok",
                "billing_mode": "own_key",
                "free_quota_total": 50,
                "free_quota_used": 50,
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
            {"AI_KEY_MASTER_KEY": master_key, "PLATFORM_AI_KILL_SWITCH": "1", "GROQ_API_KEY": ""},
            clear=False,
        ):
            set_tenant_ai_key(
                "t-byok",
                user_id="u-adm",
                is_admin=True,
                provider="openai",
                api_key="sk-byok-secret-1122",
                service_client_factory=lambda: svc,
                adapter_resolver=lambda _p: good_adapter,
            )
            tok = set_ai_request_context(tenant_id="t-byok", user_id="u-adm", workspace_scope="tenant")
            try:
                with patch("services.billing_service.create_service_client", return_value=svc), patch(
                    "services.ai_key_service.create_service_client", return_value=svc
                ), patch(
                    "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                    return_value=ProviderResponse('{"sql":"SELECT 1"}', 100, 50, "gpt-4o-mini", "openai"),
                ):
                    out = invoke_ai_chat("sys", "user")
                    self.assertEqual(out, '{"sql":"SELECT 1"}')
            finally:
                reset_ai_request_context(tok)

        self.assertEqual(len(svc.store["usage_events"]), 1)
        self.assertEqual(svc.store["usage_events"][0]["key_source"], "tenant")
        self.assertEqual(svc.store["usage_events"][0]["cost_minor"], 0)
        self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 50)
        self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 0)

    def test_free_trial_question_level_allowance_and_exhaustion_block(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-ft",
                "billing_mode": "free_trial",
                "free_quota_total": 1,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 120, 40, "llama-3.3-70b-versatile", "groq"),
            ):
                # One user question with TWO internal AI calls consumes only 1 trial unit
                tok1 = set_ai_request_context(tenant_id="t-ft", user_id="u-1", workspace_scope="tenant")
                try:
                    invoke_ai_chat("sys", "q1-sql")
                    invoke_ai_chat("sys", "q1-translate")
                finally:
                    reset_ai_request_context(tok1)
                self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 1)
                self.assertEqual(len(svc.store["usage_events"]), 2)

                # Second question is blocked before calling Groq
                tok2 = set_ai_request_context(tenant_id="t-ft", user_id="u-1", workspace_scope="tenant")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx:
                        invoke_ai_chat("sys", "q2")
                    self.assertEqual(ctx.exception.code, "free_quota_exhausted")
                finally:
                    reset_ai_request_context(tok2)

    def test_credits_deduction_insufficient_balance_and_reconciliation_mismatch(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-cr",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 100,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        svc.store["credit_ledger"].append(
            {"tenant_id": "t-cr", "entry_type": "topup", "amount_minor": 100, "balance_after_minor": 100}
        )
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 1000, 1000, "llama-3.3-70b-versatile", "groq"),
            ):
                tok = set_ai_request_context(tenant_id="t-cr", user_id="u-1", workspace_scope="tenant")
                try:
                    invoke_ai_chat("sys", "q1")
                finally:
                    reset_ai_request_context(tok)

        # 100 - 17 = 83
        self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 83)
        rec_ok = reconcile_tenant_credit_balance("t-cr", is_admin=True, service_client_factory=lambda: svc)
        self.assertTrue(rec_ok["matched"])

        # Deliberate mismatch is detected and reported, never silently fixed
        svc.store["tenant_billing"][0]["credits_balance_minor"] = 999
        rec_bad = reconcile_tenant_credit_balance("t-cr", is_admin=True, service_client_factory=lambda: svc)
        self.assertFalse(rec_bad["matched"])
        self.assertEqual(rec_bad["discrepancy_minor"], 999 - 83)
        self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 999)

    def test_provider_failure_classification_and_no_charge_release(self):
        self.assertEqual(classify_provider_failure(ProviderCallError("connection_refused", "refused")), "released")
        self.assertEqual(classify_provider_failure(ProviderCallError("auth_error", "rejected")), "failed")
        self.assertEqual(classify_provider_failure(ProviderCallError("timeout", "timed out")), "uncertain")

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-fail",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 500,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch(
                "services.ai_gateway.GroqAdapter.chat_completion",
                side_effect=ProviderCallError("timeout", "The AI provider request timed out."),
            ):
                tok = set_ai_request_context(tenant_id="t-fail", user_id="u-1", workspace_scope="tenant")
                try:
                    with self.assertRaises(RuntimeError):
                        invoke_ai_chat("sys", "q1")
                finally:
                    reset_ai_request_context(tok)

        self.assertEqual(svc.store["usage_events"][0]["status"], "uncertain")
        self.assertEqual(svc.store["usage_events"][0]["cost_minor"], 0)
        self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 500)

    def test_kill_switch_solo_25_limit_and_monthly_alerts(self):
        svc = _FakeBillingServiceClient()
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "1"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc):
                tok = set_ai_request_context(workspace_scope="public_demo")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx:
                        invoke_ai_chat("sys", "q")
                    self.assertEqual(ctx.exception.code, "kill_switch")
                finally:
                    reset_ai_request_context(tok)

        # Solo user hits 25-query cap
        svc.store["solo_usage"].append({"user_id": "u-solo", "free_quota_total": 25, "free_quota_used": 25})
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc):
                tok = set_ai_request_context(user_id="u-solo", workspace_scope="solo")
                try:
                    with self.assertRaises(BillingBlockedError) as ctx:
                        invoke_ai_chat("sys", "q")
                    self.assertEqual(ctx.exception.code, "solo_quota_exhausted")
                    self.assertIn("Create or join a company to continue.", ctx.exception.safe_message)
                finally:
                    reset_ai_request_context(tok)

    def test_billing_rbac_mode_switch_preserves_history_and_hides_costs_from_non_admin(self):
        import web_app

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-rbac",
                "billing_mode": "free_trial",
                "free_quota_total": 50,
                "free_quota_used": 12,
                "credits_balance_minor": 900,
                "monthly_spend_limit_minor": 1000,
                "allow_platform_fallback": False,
            }
        )
        svc.store["usage_events"].append(
            {
                "request_id": "r-hist",
                "tenant_id": "t-rbac",
                "user_id": "u-1",
                "key_source": "platform",
                "input_tokens": 100,
                "output_tokens": 50,
                "cost_minor": 10,
                "status": "settled",
            }
        )

        # Non-admin sees read-only quota only, never credits_balance_minor or total_cost_minor
        non_admin = get_tenant_billing_summary("t-rbac", is_admin=False, service_client_factory=lambda: svc)
        self.assertEqual(non_admin["free_quota_remaining"], 38)
        self.assertNotIn("credits_balance_minor", non_admin)
        self.assertNotIn("total_cost_minor", non_admin)

        with self.assertRaises(BillingAccessError):
            update_tenant_billing_settings("t-rbac", user_id="u-s", is_admin=False, billing_mode="credits", service_client_factory=lambda: svc)

        # Admin switching mode preserves historical usage_events and writes audit log
        updated = update_tenant_billing_settings(
            "t-rbac",
            user_id="u-adm",
            user_email="adm@acme.test",
            is_admin=True,
            billing_mode="credits",
            service_client_factory=lambda: svc,
        )
        self.assertEqual(updated["billing_mode"], "credits")
        self.assertEqual(len(svc.store["usage_events"]), 1)
        self.assertIn("billing_mode_changed", json.dumps(svc.store["auth_audit_logs"]))

        # HTTP endpoint enforces 403 for non-admin PUT /api/tenant/billing
        sales_user = AuthenticatedUser("u-s", "s@acme.test", "Sales", "user", True, True, "tok", "")
        sales_ctx = TenantContext("t-rbac", "Acme", "acme", "r-s", "Sales", False, False, True, True)

        async def _recv():
            return {"type": "http.request", "body": b'{"billing_mode":"credits"}', "more_body": False}

        req = Request({"type": "http", "method": "PUT", "path": "/api/tenant/billing", "headers": [(b"x-requested-with", b"fetch")], "query_string": b"", "client": ("127.0.0.1", 1)}, _recv)
        with patch("web_app._require_verified_user", return_value=sales_user), patch("web_app._resolve_tenant_ctx", return_value=sales_ctx):
            resp = _run_coro(web_app.api_tenant_billing_update(req))
            self.assertEqual(resp.status_code, 403)

    def test_deferred_trial_unit_not_consumed_on_blocked_or_error_only_on_answer(self):
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            invoke_ai_chat,
            reset_ai_request_context,
            set_ai_request_context,
        )
        from services.ai_providers import ProviderResponse
        import web_app

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-def",
                "billing_mode": "free_trial",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        fake_resp = ProviderResponse("SELECT 1", 10, 5, "llama-3.3-70b-versatile", "groq", "req-1")

        # 1. Blocked / sql_error outcome must NOT consume free trial unit
        tok = set_ai_request_context(tenant_id="t-def", user_id="u-1", workspace_scope="tenant", defer_trial_unit=True)
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), \
                 patch("services.ai_key_service.get_decrypted_tenant_ai_key", return_value=None), \
                 patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
                invoke_ai_chat("sys", "usr")
                self.assertFalse(web_app._outcome_gave_answer({"status": "blocked"}))
                self.assertFalse(web_app._outcome_gave_answer({"status": "sql_error"}))
                self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 0)
        finally:
            reset_ai_request_context(tok)

        # 2. Successful answer ('ok') DOES consume 1 free trial unit
        tok2 = set_ai_request_context(tenant_id="t-def", user_id="u-1", workspace_scope="tenant", defer_trial_unit=True)
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), \
                 patch("services.ai_key_service.get_decrypted_tenant_ai_key", return_value=None), \
                 patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
                invoke_ai_chat("sys", "usr")
                self.assertTrue(web_app._outcome_gave_answer({"status": "ok"}))
                self.assertTrue(commit_deferred_trial_unit())
                self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 1)
                trial_events = [e for e in svc.store["usage_events"] if str(e.get("request_id", "")).startswith("trial:")]
                self.assertEqual(len(trial_events), 1)
                self.assertIn(trial_events[0]["step"], ("plan", "generate", "review", "repair"))
        finally:
            reset_ai_request_context(tok2)

    def test_solo_deferred_trial_unit_and_valid_step(self):
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            invoke_ai_chat,
            reset_ai_request_context,
            set_ai_request_context,
        )
        from services.ai_providers import ProviderResponse
        import web_app

        svc = _FakeBillingServiceClient()
        svc.store["solo_usage"].append({"user_id": "u-solo-def", "free_quota_total": 25, "free_quota_used": 0})
        fake_resp = ProviderResponse("SELECT 1", 10, 5, "llama-3.3-70b-versatile", "groq", "req-solo-1")

        # 1. Blocked / sql_error outcome must NOT consume a Solo trial unit
        tok = set_ai_request_context(user_id="u-solo-def", workspace_scope="solo", defer_trial_unit=True)
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), \
                 patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
                 patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
                invoke_ai_chat("sys", "usr")
                self.assertFalse(web_app._outcome_gave_answer({"status": "blocked"}))
                self.assertFalse(web_app._outcome_gave_answer({"status": "sql_error"}))
                self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 0)
        finally:
            reset_ai_request_context(tok)

        # 2. Successful answer ('ok') DOES consume 1 Solo trial unit with a valid DB CHECK step
        tok2 = set_ai_request_context(user_id="u-solo-def", workspace_scope="solo", defer_trial_unit=True)
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), \
                 patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
                 patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
                invoke_ai_chat("sys", "usr")
                self.assertTrue(web_app._outcome_gave_answer({"status": "ok"}))
                self.assertTrue(commit_deferred_trial_unit())
                self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 1)
                trial_events = [e for e in svc.store["usage_events"] if str(e.get("request_id", "")).startswith("trial:")]
                self.assertEqual(len(trial_events), 1)
                self.assertEqual(trial_events[0]["step"], "generate")
                self.assertIn(trial_events[0]["step"], ("plan", "generate", "review", "repair"))
        finally:
            reset_ai_request_context(tok2)

    def test_solo_and_public_demo_update_tokens_used_for_token_budget(self):
        from services.ai_gateway import (
            get_ai_request_context,
            invoke_ai_chat,
            reset_ai_request_context,
            set_ai_request_context,
        )

        svc = _FakeBillingServiceClient()
        svc.store["solo_usage"].append({"user_id": "u-tok", "free_quota_total": 25, "free_quota_used": 0})
        fake_resp = ProviderResponse("SELECT 1", 60, 40, "llama-3.3-70b-versatile", "groq", "req-tok")

        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
             patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
            # Solo platform call increments tokens_used and blocks next call past token_budget
            tok_solo = set_ai_request_context(user_id="u-tok", workspace_scope="solo", token_budget=100)
            try:
                invoke_ai_chat("sys", "step1")
                self.assertEqual(get_ai_request_context()["tokens_used"], 100)
                with self.assertRaises(BillingBlockedError) as ctx:
                    invoke_ai_chat("sys", "step2")
                self.assertEqual(ctx.exception.code, "agent_token_budget")
            finally:
                reset_ai_request_context(tok_solo)

            # Public Demo platform call increments tokens_used and blocks next call past token_budget
            tok_demo = set_ai_request_context(workspace_scope="public_demo", token_budget=100)
            try:
                invoke_ai_chat("sys", "step1")
                self.assertEqual(get_ai_request_context()["tokens_used"], 100)
                with self.assertRaises(BillingBlockedError) as ctx:
                    invoke_ai_chat("sys", "step2")
                self.assertEqual(ctx.exception.code, "agent_token_budget")
            finally:
                reset_ai_request_context(tok_demo)

    def test_billing_aggregations_paginate_past_1000_rows(self):
        from services.billing_service import (
            _fetch_monthly_settled_spend_minor,
            check_platform_caps,
        )

        # Wrap fake client to enforce PostgREST's 1,000-row per-response ceiling.
        svc = _FakeBillingServiceClient()

        class _CappedQuery(_FakeBillingQuery):
            def execute(self):
                res = super().execute()
                if self._op == "select" and len(res.data) > 1000:
                    res.data = res.data[:1000]
                return res

        def _capped_table(name: str):
            return _CappedQuery(svc.store, name)

        svc.table = _capped_table
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-big",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 1205,
                "monthly_spend_limit_minor": 1000,
                "allow_platform_fallback": False,
            }
        )
        for i in range(1205):
            svc.store["usage_events"].append(
                {
                    "id": f"ev-{i}",
                    "tenant_id": "t-big",
                    "workspace_scope": "tenant",
                    "key_source": "platform",
                    "status": "settled",
                    "input_tokens": 2,
                    "output_tokens": 1,
                    "cost_minor": 1,
                    "reserved_minor": 1,
                    "created_at": "2099-01-01T00:00:00+00:00",
                }
            )
            svc.store["credit_ledger"].append(
                {
                    "id": f"cl-{i}",
                    "tenant_id": "t-big",
                    "entry_type": "topup",
                    "amount_minor": 1,
                    "balance_after_minor": i + 1,
                }
            )

        spent = _fetch_monthly_settled_spend_minor("t-big", service_client_factory=lambda: svc)
        self.assertEqual(spent, 1205)

        summary = get_tenant_billing_summary("t-big", is_admin=True, service_client_factory=lambda: svc)
        self.assertEqual(summary["total_queries"], 1205)
        self.assertEqual(summary["total_cost_minor"], 1205)
        self.assertEqual(summary["total_input_tokens"], 2410)
        self.assertEqual(summary["total_output_tokens"], 1205)

        rec = reconcile_tenant_credit_balance("t-big", is_admin=True, service_client_factory=lambda: svc)
        self.assertTrue(rec["matched"])
        self.assertEqual(rec["ledger_sum_minor"], 1205)

        with self.assertRaises(BillingBlockedError) as ctx:
            check_platform_caps(
                tenant_id="t-big",
                limits={"global_daily_cap_minor": "1200"},
                workspace_scope="tenant",
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx.exception.code, "global_daily_cap")

    def test_gemini_platform_fallback_records_and_bills_gemini_provider_and_pricing(self):
        from services.ai_gateway import commit_deferred_trial_unit

        svc = _FakeBillingServiceClient()
        svc.store["model_pricing"].append(
            {
                "provider": "gemini",
                "model": "gemini-2.5-flash",
                "input_price_per_1k_minor": 1,
                "output_price_per_1k_minor": 2,
                "margin_bps": 0,
                "active": True,
            }
        )
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-gem",
                "billing_mode": "credits",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 100,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        svc.store["solo_usage"].append({"user_id": "u-gem-solo", "free_quota_total": 25, "free_quota_used": 0})
        gemini_resp = ProviderResponse('{"sql":"SELECT 1"}', 1000, 1000, "gemini-2.5-flash", "gemini")

        with patch.dict(
            os.environ,
            {
                "GROQ_API_KEY": "gsk_platform_12345678",
                "GEMINI_API_KEY": "AIzaPlatformFallback123456",
                "ENABLE_GEMINI_FALLBACK": "1",
                "PLATFORM_AI_KILL_SWITCH": "0",
            },
            clear=False,
        ), patch("services.billing_service.create_service_client", return_value=svc), patch(
            "services.ai_key_service.create_service_client", return_value=svc
        ), patch(
            "services.ai_gateway.GroqAdapter.chat_completion",
            side_effect=ProviderCallError("rate_limit", "rate limit"),
        ), patch(
            "services.ai_gateway.GeminiAdapter.chat_completion",
            return_value=gemini_resp,
        ):
            # 1. Tenant credits mode bills Gemini pricing (1+2=3), not Groq (17)
            tok_t = set_ai_request_context(tenant_id="t-gem", user_id="u-1", workspace_scope="tenant")
            try:
                invoke_ai_chat("sys", "q-tenant")
            finally:
                reset_ai_request_context(tok_t)

            t_ev = svc.store["usage_events"][-1]
            self.assertEqual(t_ev["provider"], "gemini")
            self.assertEqual(t_ev["model"], "gemini-2.5-flash")
            self.assertEqual(t_ev["cost_minor"], 3)
            self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 97)

            # 2. Solo mode with deferred trial unit records Gemini on both usage and trial events
            tok_s = set_ai_request_context(
                user_id="u-gem-solo", workspace_scope="solo", defer_trial_unit=True
            )
            try:
                invoke_ai_chat("sys", "q-solo")
                self.assertTrue(commit_deferred_trial_unit())
            finally:
                reset_ai_request_context(tok_s)

            solo_evs = [e for e in svc.store["usage_events"] if e.get("workspace_scope") == "solo"]
            self.assertEqual(len(solo_evs), 2)
            for ev in solo_evs:
                self.assertEqual(ev["provider"], "gemini")
                self.assertEqual(ev["model"], "gemini-2.5-flash")
            main_solo = next(e for e in solo_evs if not str(e["request_id"]).startswith("trial:"))
            self.assertEqual(main_solo["cost_minor"], 3)

            # 3. Public Demo mode records Gemini and bills Gemini pricing (3)
            tok_d = set_ai_request_context(workspace_scope="public_demo")
            try:
                invoke_ai_chat("sys", "q-demo")
            finally:
                reset_ai_request_context(tok_d)

            demo_ev = next(e for e in svc.store["usage_events"] if e.get("workspace_scope") == "public_demo")
            self.assertEqual(demo_ev["provider"], "gemini")
            self.assertEqual(demo_ev["model"], "gemini-2.5-flash")
            self.assertEqual(demo_ev["cost_minor"], 3)

            # 4. Unconfigured fallback model still updates provider/model and falls back to reserved pricing (17)
            unpriced_resp = ProviderResponse('{"sql":"SELECT 1"}', 1000, 1000, "gemini-unknown-model", "gemini")
            with patch("services.ai_gateway.GeminiAdapter.chat_completion", return_value=unpriced_resp):
                tok_u = set_ai_request_context(tenant_id="t-gem", user_id="u-1", workspace_scope="tenant")
                try:
                    invoke_ai_chat("sys", "q-unpriced")
                finally:
                    reset_ai_request_context(tok_u)

            u_ev = svc.store["usage_events"][-1]
            self.assertEqual(u_ev["provider"], "gemini")
            self.assertEqual(u_ev["model"], "gemini-unknown-model")
            self.assertEqual(u_ev["cost_minor"], 17)
            self.assertEqual(svc.store["tenant_billing"][0]["credits_balance_minor"], 80)

    def test_solo_deferred_trial_fails_closed_on_solo_usage_db_error(self):
        svc = _FakeBillingServiceClient()
        real_table = svc.table

        class _FailingSoloUsageQuery:
            def select(self, *_args):
                return self

            def eq(self, *_args):
                return self

            def limit(self, *_args):
                return self

            def execute(self):
                raise RuntimeError("db connection lost")

        def _failing_table(name: str):
            if name == "solo_usage":
                return _FailingSoloUsageQuery()
            return real_table(name)

        svc.table = _failing_table

        # Non-gating summary callers (fail_closed=False) still get a dict
        summary = get_tenant_billing_summary(
            None, user_id="u-solo-err", service_client_factory=lambda: svc
        )
        self.assertEqual(summary["scope"], "solo")
        self.assertEqual(summary["free_quota_used"], 0)

        # Explicit fail_closed=True raises BillingBlockedError(503)
        with self.assertRaises(BillingBlockedError) as ctx:
            get_tenant_billing_summary(
                None,
                user_id="u-solo-err",
                fail_closed=True,
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx.exception.code, "billing_unavailable")
        self.assertEqual(ctx.exception.status_code, 503)

        # Solo defer_trial_unit gateway path fails closed before calling the provider
        provider_mock = MagicMock()
        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
             patch("services.ai_gateway._call_platform_provider", provider_mock):
            tok = set_ai_request_context(
                user_id="u-solo-err", workspace_scope="solo", defer_trial_unit=True
            )
            try:
                with self.assertRaises(BillingBlockedError) as ctx2:
                    invoke_ai_chat("sys", "usr")
                self.assertEqual(ctx2.exception.code, "billing_unavailable")
                self.assertEqual(ctx2.exception.status_code, 503)
                provider_mock.assert_not_called()
            finally:
                reset_ai_request_context(tok)

    def test_tenant_deferred_trial_blocks_concurrent_overshoot_and_releases_on_cleanup(self):
        import threading
        from services.ai_gateway import (
            _DEFERRED_TRIAL_INFLIGHT,
            commit_deferred_trial_unit,
        )

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-conc",
                "billing_mode": "free_trial",
                "free_quota_total": 1,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        fake_resp = ProviderResponse("SELECT 1", 10, 5, "llama-3.3-70b-versatile", "groq", "req-t-conc")
        entered = threading.Event()
        release = threading.Event()
        results: list[tuple[str, str]] = []
        results_lock = threading.Lock()

        def _slow_provider(**_kwargs):
            entered.set()
            release.wait(timeout=5)
            return fake_resp

        def _worker(should_commit: bool):
            tok = set_ai_request_context(
                tenant_id="t-conc", user_id="u-1", workspace_scope="tenant", defer_trial_unit=True
            )
            try:
                invoke_ai_chat("sys", "usr")
                if should_commit:
                    commit_deferred_trial_unit()
                with results_lock:
                    results.append(("ok", ""))
            except BillingBlockedError as exc:
                with results_lock:
                    results.append(("blocked", exc.code))
            finally:
                reset_ai_request_context(tok)

        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_tenant_ai_key", return_value=None), \
             patch("services.ai_gateway._call_platform_provider", side_effect=_slow_provider):
            t1 = threading.Thread(target=_worker, args=(False,))
            t1.start()
            self.assertTrue(entered.wait(timeout=5))

            # Second concurrent request sees 1 in-flight deferred slot and is blocked immediately
            t2 = threading.Thread(target=_worker, args=(True,))
            t2.start()
            t2.join(timeout=5)

            release.set()
            t1.join(timeout=5)

        self.assertIn(("ok", ""), results)
        self.assertIn(("blocked", "free_quota_exhausted"), results)
        # First request did not commit, so DB quota stays 0 and in-flight slot is released
        self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 0)
        self.assertNotIn(("tenant", "t-conc"), _DEFERRED_TRIAL_INFLIGHT)

        # Follow-up multi-step request in one context does NOT self-block and commits 1 unit
        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_tenant_ai_key", return_value=None), \
             patch("services.ai_gateway._call_platform_provider", return_value=fake_resp):
            tok = set_ai_request_context(
                tenant_id="t-conc", user_id="u-1", workspace_scope="tenant", defer_trial_unit=True
            )
            try:
                invoke_ai_chat("sys", "step1")
                invoke_ai_chat("sys", "step2")
                self.assertTrue(commit_deferred_trial_unit())
            finally:
                reset_ai_request_context(tok)

        self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 1)
        self.assertNotIn(("tenant", "t-conc"), _DEFERRED_TRIAL_INFLIGHT)

    def test_solo_deferred_trial_blocks_concurrent_overshoot_and_releases_on_error(self):
        import threading
        from services.ai_gateway import (
            _DEFERRED_TRIAL_INFLIGHT,
            commit_deferred_trial_unit,
        )

        svc = _FakeBillingServiceClient()
        svc.store["solo_usage"].append(
            {"user_id": "u-solo-conc", "free_quota_total": 1, "free_quota_used": 0}
        )
        fake_resp = ProviderResponse("SELECT 1", 10, 5, "llama-3.3-70b-versatile", "groq", "req-s-conc")
        entered = threading.Event()
        release = threading.Event()
        results: list[tuple[str, str]] = []
        results_lock = threading.Lock()

        def _slow_provider(**_kwargs):
            entered.set()
            release.wait(timeout=5)
            return fake_resp

        def _worker(should_commit: bool):
            tok = set_ai_request_context(
                user_id="u-solo-conc", workspace_scope="solo", defer_trial_unit=True
            )
            try:
                invoke_ai_chat("sys", "usr")
                if should_commit:
                    commit_deferred_trial_unit()
                with results_lock:
                    results.append(("ok", ""))
            except BillingBlockedError as exc:
                with results_lock:
                    results.append(("blocked", exc.code))
            finally:
                reset_ai_request_context(tok)

        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
             patch("services.ai_gateway._call_platform_provider", side_effect=_slow_provider):
            t1 = threading.Thread(target=_worker, args=(True,))
            t1.start()
            self.assertTrue(entered.wait(timeout=5))

            t2 = threading.Thread(target=_worker, args=(True,))
            t2.start()
            t2.join(timeout=5)

            release.set()
            t1.join(timeout=5)

        self.assertIn(("ok", ""), results)
        self.assertIn(("blocked", "solo_quota_exhausted"), results)
        self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 1)
        self.assertNotIn(("solo", "u-solo-conc"), _DEFERRED_TRIAL_INFLIGHT)

        # Provider failure on a fresh solo quota releases the in-flight slot
        svc.store["solo_usage"][0]["free_quota_used"] = 0
        with patch("services.billing_service.create_service_client", return_value=svc), \
             patch("services.ai_key_service.get_decrypted_user_ai_key", return_value=None), \
             patch(
                 "services.ai_gateway._call_platform_provider",
                 side_effect=ProviderCallError("server_error", "boom"),
             ):
            tok = set_ai_request_context(
                user_id="u-solo-conc", workspace_scope="solo", defer_trial_unit=True
            )
            try:
                with self.assertRaises(RuntimeError):
                    invoke_ai_chat("sys", "usr")
            finally:
                reset_ai_request_context(tok)
        self.assertEqual(svc.store["solo_usage"][0]["free_quota_used"], 0)
        self.assertNotIn(("solo", "u-solo-conc"), _DEFERRED_TRIAL_INFLIGHT)

    def test_commit_deferred_trial_unit_preserves_pending_on_reserve_error(self):
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            get_ai_request_context,
        )

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-retry",
                "billing_mode": "free_trial",
                "free_quota_total": 5,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        tok = set_ai_request_context(
            tenant_id="t-retry", user_id="u-1", workspace_scope="tenant", defer_trial_unit=True
        )
        try:
            ctx = get_ai_request_context()
            ctx["_deferred_trial_pending"] = {
                "scope": "tenant",
                "tenant_id": "t-retry",
                "user_id": "u-1",
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
                "question_id": "q-retry-1",
            }
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_gateway.reserve_tenant_usage",
                side_effect=BillingBlockedError("billing_unavailable", "temp", status_code=503),
            ):
                with self.assertRaises(BillingBlockedError):
                    commit_deferred_trial_unit()
            # Pending charge must remain set so a retry succeeds.
            self.assertIsNotNone(ctx["_deferred_trial_pending"])
            self.assertFalse(ctx["trial_unit_consumed"])

            with patch("services.billing_service.create_service_client", return_value=svc):
                self.assertTrue(commit_deferred_trial_unit())
            self.assertIsNone(ctx["_deferred_trial_pending"])
            self.assertTrue(ctx["trial_unit_consumed"])
            self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 1)
        finally:
            reset_ai_request_context(tok)

    def test_monthly_spend_limit_includes_reserved_and_uncertain_rows(self):
        from services.billing_service import (
            _fetch_monthly_settled_spend_minor,
            check_monthly_spend_limit_and_alerts,
        )

        svc = _FakeBillingServiceClient()
        svc.store["usage_events"].extend(
            [
                {
                    "id": "ev-m-1",
                    "tenant_id": "t-lim",
                    "key_source": "platform",
                    "status": "settled",
                    "cost_minor": 40,
                    "reserved_minor": 50,
                    "created_at": "2099-01-01T00:00:00+00:00",
                },
                {
                    "id": "ev-m-2",
                    "tenant_id": "t-lim",
                    "key_source": "platform",
                    "status": "reserved",
                    "cost_minor": 0,
                    "reserved_minor": 35,
                    "created_at": "2099-01-01T00:00:00+00:00",
                },
                {
                    "id": "ev-m-3",
                    "tenant_id": "t-lim",
                    "key_source": "platform",
                    "status": "uncertain",
                    "cost_minor": 0,
                    "reserved_minor": 25,
                    "created_at": "2099-01-01T00:00:00+00:00",
                },
            ]
        )
        spent = _fetch_monthly_settled_spend_minor("t-lim", service_client_factory=lambda: svc)
        self.assertEqual(spent, 100)
        with self.assertRaises(BillingBlockedError) as ctx:
            check_monthly_spend_limit_and_alerts(
                "t-lim",
                {"monthly_spend_limit_minor": 100},
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx.exception.code, "monthly_spend_limit")

    def test_check_platform_caps_malformed_limit_fails_closed(self):
        from services.billing_service import check_platform_caps

        svc = _FakeBillingServiceClient()
        with self.assertRaises(BillingBlockedError) as ctx:
            check_platform_caps(
                tenant_id="t-1",
                limits={"global_daily_cap_minor": "not-a-number"},
                workspace_scope="tenant",
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx.exception.code, "billing_unavailable")
        self.assertEqual(ctx.exception.status_code, 503)

    def test_is_tenant_byok_active_checks_scope_and_billing_mode(self):
        from services.ai_gateway import is_tenant_byok_active

        # Solo scope must not hit tenant BYOK even if tenant_id is present
        tok_solo = set_ai_request_context(tenant_id="t-1", workspace_scope="solo")
        try:
            with patch("services.ai_key_service.get_decrypted_tenant_ai_key") as m_key:
                self.assertFalse(is_tenant_byok_active())
                m_key.assert_not_called()
        finally:
            reset_ai_request_context(tok_solo)

        # Tenant scope with key present but billing_mode != 'own_key' -> False
        tok_tenant = set_ai_request_context(tenant_id="t-1", workspace_scope="tenant")
        try:
            with patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key",
                return_value={"api_key": "sk-test-12345678", "provider": "openai"},
            ), patch(
                "services.ai_gateway.get_platform_limits",
                return_value={"default_tenant_free_quota": 50},
            ), patch(
                "services.ai_gateway.get_or_init_tenant_billing",
                return_value={"billing_mode": "credits"},
            ):
                self.assertFalse(is_tenant_byok_active())
            with patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key",
                return_value={"api_key": "sk-test-12345678", "provider": "openai"},
            ), patch(
                "services.ai_gateway.get_platform_limits",
                return_value={"default_tenant_free_quota": 50},
            ), patch(
                "services.ai_gateway.get_or_init_tenant_billing",
                return_value={"billing_mode": "own_key"},
            ):
                self.assertTrue(is_tenant_byok_active())
        finally:
            reset_ai_request_context(tok_tenant)

    def test_invoke_ai_chat_override_enforces_token_budget_and_tracks_usage(self):
        tok = set_ai_request_context(
            workspace_scope="solo",
            token_budget=10,
        )
        try:
            with patch("services.ai_gateway.get_platform_limits", return_value={"max_prompt_chars": 24000, "max_output_tokens": 1500}), patch(
                "services.ai_gateway.sync_llm_env_from_secrets"
            ), patch(
                "services.ai_providers.OpenAICompatibleAdapter.chat_completion",
                return_value=ProviderResponse('{"sql":"SELECT 1"}', 7, 5, "gpt-4o-mini", "openai"),
            ):
                out = invoke_ai_chat(
                    "sys",
                    "user",
                    provider_override="openai",
                    api_key_override="sk-override-12345678",
                )
                self.assertEqual(out, '{"sql":"SELECT 1"}')
                # Next call must be blocked because tokens_used (12) >= token_budget (10)
                with self.assertRaises(BillingBlockedError) as ctx:
                    invoke_ai_chat(
                        "sys",
                        "user",
                        provider_override="openai",
                        api_key_override="sk-override-12345678",
                    )
                self.assertEqual(ctx.exception.code, "agent_token_budget")
                self.assertEqual(ctx.exception.status_code, 429)
        finally:
            reset_ai_request_context(tok)

    def test_reconcile_tenant_credit_balance_defaults_fail_closed(self):
        svc = _FakeBillingServiceClient()
        with self.assertRaises(BillingAccessError):
            reconcile_tenant_credit_balance("t-1", service_client_factory=lambda: svc)

    def test_commit_deferred_trial_unit_keeps_inflight_slot_on_retryable_failure(self):
        from services import ai_gateway

        tok = set_ai_request_context(
            tenant_id="t-retry",
            user_id="u-retry",
            workspace_scope="tenant",
            defer_trial_unit=True,
        )
        key = ("tenant", "t-retry")
        try:
            req_ctx = ai_gateway.get_ai_request_context()
            req_ctx["_deferred_trial_pending"] = {
                "scope": "tenant",
                "tenant_id": "t-retry",
                "user_id": "u-retry",
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
                "question_id": "q-retry-1",
            }
            self.assertTrue(
                ai_gateway._acquire_deferred_trial_inflight(
                    req_ctx,
                    scope="tenant",
                    entity_id="t-retry",
                    remaining=1,
                    error_code="free_quota_exhausted",
                    error_message="exhausted",
                )
            )
            self.assertEqual(ai_gateway._DEFERRED_TRIAL_INFLIGHT.get(key), 1)

            # Transient reserve failure keeps _deferred_trial_pending and must keep the in-flight slot
            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_tenant_usage",
                side_effect=RuntimeError("transient db error"),
            ):
                with self.assertRaises(RuntimeError):
                    ai_gateway.commit_deferred_trial_unit()
            self.assertIsNotNone(req_ctx.get("_deferred_trial_pending"))
            self.assertEqual(ai_gateway._DEFERRED_TRIAL_INFLIGHT.get(key), 1)

            # Retry succeeds -> clears pending and releases in-flight slot
            with patch("services.ai_gateway.get_platform_limits", return_value={}), patch(
                "services.ai_gateway.reserve_tenant_usage"
            ), patch("services.ai_gateway.settle_tenant_usage"):
                self.assertTrue(ai_gateway.commit_deferred_trial_unit())
            self.assertIsNone(req_ctx.get("_deferred_trial_pending"))
            self.assertNotIn(key, ai_gateway._DEFERRED_TRIAL_INFLIGHT)
        finally:
            reset_ai_request_context(tok)
        self.assertNotIn(key, ai_gateway._DEFERRED_TRIAL_INFLIGHT)

    def test_get_platform_limits_fails_closed_on_db_error_and_default_solo_quota_is_25(self):
        from services.billing_service import DEFAULT_PLATFORM_LIMITS, get_platform_limits

        self.assertEqual(DEFAULT_PLATFORM_LIMITS["solo_free_quota_total"], "25")

        def _failing_factory():
            raise RuntimeError("db connection lost")

        # Non-schema DB error fails closed even outside prod
        with patch.dict(os.environ, {"APP_ENV": "dev", "BILLING_FAIL_CLOSED": "0"}, clear=False):
            with self.assertRaises(BillingBlockedError) as ctx:
                get_platform_limits(service_client_factory=_failing_factory)
            self.assertEqual(ctx.exception.code, "billing_unavailable")
            self.assertEqual(ctx.exception.status_code, 503)

        def _missing_table_factory():
            err = RuntimeError("relation platform_limits does not exist")
            err.code = "42P01"
            raise err

        # Missing schema falls back in dev, but fails closed in prod / strict mode
        with patch.dict(os.environ, {"APP_ENV": "dev", "BILLING_FAIL_CLOSED": "0"}, clear=False):
            dev_limits = get_platform_limits(service_client_factory=_missing_table_factory)
            self.assertEqual(dev_limits["solo_free_quota_total"], "25")

        with patch.dict(os.environ, {"APP_ENV": "production", "BILLING_FAIL_CLOSED": "0"}, clear=False):
            with self.assertRaises(BillingBlockedError) as ctx_prod:
                get_platform_limits(service_client_factory=_missing_table_factory)
            self.assertEqual(ctx_prod.exception.code, "billing_unavailable")
            self.assertEqual(ctx_prod.exception.status_code, 503)

        with patch.dict(os.environ, {"APP_ENV": "dev", "BILLING_FAIL_CLOSED": "1"}, clear=False):
            with self.assertRaises(BillingBlockedError) as ctx_strict:
                get_platform_limits(service_client_factory=_missing_table_factory)
            self.assertEqual(ctx_strict.exception.code, "billing_unavailable")
            self.assertEqual(ctx_strict.exception.status_code, 503)

    def test_reserve_rpcs_fail_closed_on_missing_or_malformed_allowed(self):
        from services.billing_service import (
            reserve_public_demo_usage,
            reserve_solo_usage,
            reserve_tenant_usage,
        )

        class _StaticRpcClient:
            def __init__(self, response):
                self._response = response

            def rpc(self, _name: str, _params: dict):
                resp = self._response
                return type("RpcCall", (), {"execute": lambda _self: resp})()

        bad_responses = [
            None,
            MagicMock(data=None),
            MagicMock(data={}),
            MagicMock(data={"reason": "unknown"}),
            MagicMock(data={"allowed": "true"}),
            MagicMock(data={"allowed": 1}),
            MagicMock(data=["unexpected"]),
        ]
        for bad_resp in bad_responses:
            factory = lambda r=bad_resp: _StaticRpcClient(r)
            with self.assertRaises(BillingBlockedError) as ctx_s:
                reserve_solo_usage(
                    request_id="req-s",
                    user_id="u-1",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    limits={"solo_free_quota_total": "25"},
                    service_client_factory=factory,
                )
            self.assertEqual(ctx_s.exception.code, "billing_unavailable")
            self.assertEqual(ctx_s.exception.status_code, 503)

            with self.assertRaises(BillingBlockedError) as ctx_d:
                reserve_public_demo_usage(
                    request_id="req-d",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    limits={"public_demo_daily_cap": "200"},
                    service_client_factory=factory,
                )
            self.assertEqual(ctx_d.exception.code, "billing_unavailable")
            self.assertEqual(ctx_d.exception.status_code, 503)

            with self.assertRaises(BillingBlockedError) as ctx_t:
                reserve_tenant_usage(
                    request_id="req-t",
                    tenant_id="t-1",
                    user_id="u-1",
                    provider="groq",
                    model="llama-3.3-70b-versatile",
                    key_source="platform",
                    estimated_tokens=10,
                    reserved_minor=1,
                    service_client_factory=factory,
                )
            self.assertEqual(ctx_t.exception.code, "billing_unavailable")
            self.assertEqual(ctx_t.exception.status_code, 503)

    def test_deferred_trial_inflight_tracks_multiple_tenants_without_leak(self):
        from services import ai_gateway

        tok = set_ai_request_context(
            tenant_id="t-nest-1",
            user_id="u-nest",
            workspace_scope="tenant",
            defer_trial_unit=True,
        )
        k1 = ("tenant", "t-nest-1")
        k2 = ("tenant", "t-nest-2")
        try:
            req_ctx = ai_gateway.get_ai_request_context()
            self.assertTrue(
                ai_gateway._acquire_deferred_trial_inflight(
                    req_ctx,
                    scope="tenant",
                    entity_id="t-nest-1",
                    remaining=1,
                    error_code="free_quota_exhausted",
                    error_message="exhausted",
                )
            )
            self.assertTrue(
                ai_gateway._acquire_deferred_trial_inflight(
                    req_ctx,
                    scope="tenant",
                    entity_id="t-nest-2",
                    remaining=1,
                    error_code="free_quota_exhausted",
                    error_message="exhausted",
                )
            )
            self.assertEqual(ai_gateway._DEFERRED_TRIAL_INFLIGHT.get(k1), 1)
            self.assertEqual(ai_gateway._DEFERRED_TRIAL_INFLIGHT.get(k2), 1)

            # Releasing k2 must not release k1
            ai_gateway._release_deferred_trial_inflight(req_ctx, key=k2)
            self.assertEqual(ai_gateway._DEFERRED_TRIAL_INFLIGHT.get(k1), 1)
            self.assertNotIn(k2, ai_gateway._DEFERRED_TRIAL_INFLIGHT)
        finally:
            reset_ai_request_context(tok)
        self.assertNotIn(k1, ai_gateway._DEFERRED_TRIAL_INFLIGHT)
        self.assertNotIn(k2, ai_gateway._DEFERRED_TRIAL_INFLIGHT)

    def test_deferred_trial_free_quota_total_zero_blocks_instead_of_default_50(self):
        from services import ai_gateway

        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-zero-q",
                "billing_mode": "free_trial",
                "free_quota_total": 0,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        tok = set_ai_request_context(
            tenant_id="t-zero-q",
            user_id="u-zero",
            workspace_scope="tenant",
            defer_trial_unit=True,
        )
        try:
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.get_decrypted_tenant_ai_key", return_value=None
            ), patch("services.ai_gateway._call_platform_provider") as m_call:
                with self.assertRaises(BillingBlockedError) as ctx:
                    invoke_ai_chat("sys", "usr")
                self.assertEqual(ctx.exception.code, "free_quota_exhausted")
                m_call.assert_not_called()
        finally:
            reset_ai_request_context(tok)
        self.assertNotIn(("tenant", "t-zero-q"), ai_gateway._DEFERRED_TRIAL_INFLIGHT)

    def test_monthly_spend_limit_includes_incoming_reserved_minor(self):
        from services.billing_service import check_monthly_spend_limit_and_alerts

        svc = _FakeBillingServiceClient()
        svc.store["usage_events"].append(
            {
                "id": "ev-inc-1",
                "tenant_id": "t-inc",
                "key_source": "platform",
                "status": "settled",
                "cost_minor": 80,
                "reserved_minor": 80,
                "created_at": "2099-01-01T00:00:00+00:00",
            }
        )
        # Exactly at limit (80 + 20 == 100) is allowed
        check_monthly_spend_limit_and_alerts(
            "t-inc",
            {"monthly_spend_limit_minor": 100},
            reserved_minor=20,
            service_client_factory=lambda: svc,
        )
        # Exceeding limit (80 + 21 > 100) is blocked
        with self.assertRaises(BillingBlockedError) as ctx:
            check_monthly_spend_limit_and_alerts(
                "t-inc",
                {"monthly_spend_limit_minor": 100},
                reserved_minor=21,
                service_client_factory=lambda: svc,
            )
        self.assertEqual(ctx.exception.code, "monthly_spend_limit")

    def test_update_tenant_billing_settings_rejects_bool_and_non_int_limit(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-val",
                "billing_mode": "free_trial",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        for bad_val in (True, False, 12.5, "100", "abc", [], {}):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(BillingValidationError):
                    update_tenant_billing_settings(
                        "t-val",
                        user_id="u-adm",
                        is_admin=True,
                        monthly_spend_limit_minor=bad_val,
                        service_client_factory=lambda: svc,
                    )
        updated = update_tenant_billing_settings(
            "t-val",
            user_id="u-adm",
            is_admin=True,
            monthly_spend_limit_minor=0,
            service_client_factory=lambda: svc,
        )
        self.assertEqual(updated["monthly_spend_limit_minor"], 0)
        cleared = update_tenant_billing_settings(
            "t-val",
            user_id="u-adm",
            is_admin=True,
            monthly_spend_limit_minor=None,
            service_client_factory=lambda: svc,
        )
        self.assertIsNone(cleared["monthly_spend_limit_minor"])

    def test_med22_allow_platform_fallback_requires_strict_bool(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-bool",
                "billing_mode": "free_trial",
                "free_quota_total": 50,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        for bad_val in ("false", "true", "0", "1", 0, 1, [], {}):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(BillingValidationError):
                    update_tenant_billing_settings(
                        "t-bool",
                        user_id="u-adm",
                        is_admin=True,
                        allow_platform_fallback=bad_val,
                        service_client_factory=lambda: svc,
                    )
        enabled = update_tenant_billing_settings(
            "t-bool",
            user_id="u-adm",
            is_admin=True,
            allow_platform_fallback=True,
            service_client_factory=lambda: svc,
        )
        self.assertIs(enabled["allow_platform_fallback"], True)
        disabled = update_tenant_billing_settings(
            "t-bool",
            user_id="u-adm",
            is_admin=True,
            allow_platform_fallback=False,
            service_client_factory=lambda: svc,
        )
        self.assertIs(disabled["allow_platform_fallback"], False)

    def test_med22_solo_free_quota_zero_is_preserved(self):
        svc = _FakeBillingServiceClient()
        svc.store["solo_usage"].append(
            {"user_id": "u-zero", "free_quota_total": 0, "free_quota_used": 0}
        )
        summary = get_tenant_billing_summary(
            None,
            user_id="u-zero",
            service_client_factory=lambda: svc,
        )
        self.assertEqual(summary["free_quota_total"], 0)
        self.assertEqual(summary["free_quota_remaining"], 0)

    def test_med22_can_manage_billing_preserves_is_admin_false(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-mgr",
                "billing_mode": "free_trial",
                "free_quota_total": 50,
                "free_quota_used": 2,
                "credits_balance_minor": 100,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        summary = get_tenant_billing_summary(
            "t-mgr",
            is_admin=False,
            can_manage_billing=True,
            service_client_factory=lambda: svc,
        )
        self.assertIs(summary["is_admin"], False)
        self.assertEqual(summary["credits_balance_minor"], 100)

        updated = update_tenant_billing_settings(
            "t-mgr",
            user_id="u-mgr",
            is_admin=False,
            can_manage_billing=True,
            allow_platform_fallback=True,
            service_client_factory=lambda: svc,
        )
        self.assertIs(updated["is_admin"], False)
        self.assertIs(updated["allow_platform_fallback"], True)

    def test_enforce_prompt_and_output_limits_malformed_strings_fail_closed(self):
        from services.billing_service import enforce_prompt_and_output_limits

        for bad_limits in (
            {"max_prompt_chars": "not-an-int"},
            {"max_output_tokens": "abc"},
            {"max_prompt_chars": "12.5"},
        ):
            with self.subTest(bad_limits=bad_limits):
                with self.assertRaises(BillingBlockedError) as ctx:
                    enforce_prompt_and_output_limits("sys", "user", 500, bad_limits)
                self.assertEqual(ctx.exception.code, "billing_unavailable")
                self.assertEqual(ctx.exception.status_code, 503)

    def test_check_platform_caps_explicit_zero_blocks_instead_of_unlimited(self):
        from services.billing_service import check_platform_caps

        svc = _FakeBillingServiceClient()
        for val in ("0", 0):
            with self.subTest(cap="global_daily_cap_minor", val=val):
                with self.assertRaises(BillingBlockedError) as ctx:
                    check_platform_caps(
                        tenant_id="t-zero",
                        limits={"global_daily_cap_minor": val},
                        workspace_scope="tenant",
                        service_client_factory=lambda: svc,
                    )
                self.assertEqual(ctx.exception.code, "global_daily_cap")
                self.assertEqual(ctx.exception.status_code, 429)

            with self.subTest(cap="uncertain_daily_cap_per_tenant", val=val):
                with self.assertRaises(BillingBlockedError) as ctx:
                    check_platform_caps(
                        tenant_id="t-zero",
                        limits={"uncertain_daily_cap_per_tenant": val},
                        workspace_scope="tenant",
                        service_client_factory=lambda: svc,
                    )
                self.assertEqual(ctx.exception.code, "uncertain_daily_cap")
                self.assertEqual(ctx.exception.status_code, 429)

            with self.subTest(cap="public_demo_daily_cap", val=val):
                with self.assertRaises(BillingBlockedError) as ctx:
                    check_platform_caps(
                        tenant_id=None,
                        limits={"public_demo_daily_cap": val},
                        workspace_scope="public_demo",
                        service_client_factory=lambda: svc,
                    )
                self.assertEqual(ctx.exception.code, "public_demo_daily_cap")
                self.assertEqual(ctx.exception.status_code, 429)

        # Absent / None keeps existing unlimited/default behavior
        check_platform_caps(
            tenant_id="t-ok",
            limits={},
            workspace_scope="tenant",
            service_client_factory=lambda: svc,
        )
        check_platform_caps(
            tenant_id=None,
            limits={"public_demo_daily_cap": None},
            workspace_scope="public_demo",
            service_client_factory=lambda: svc,
        )

    def test_get_or_init_tenant_billing_reselects_on_unique_constraint_race(self):
        from services.billing_service import get_or_init_tenant_billing

        existing_row = {
            "tenant_id": "t-race",
            "billing_mode": "free_trial",
            "free_quota_total": 50,
            "free_quota_used": 3,
            "credits_balance_minor": 0,
        }

        class _RaceQuery:
            def __init__(self, state):
                self._state = state
                self._op = "select"

            def select(self, *_args):
                self._op = "select"
                return self

            def insert(self, _payload):
                self._op = "insert"
                return self

            def eq(self, *_args):
                return self

            def limit(self, *_args):
                return self

            def execute(self):
                res = MagicMock()
                if self._op == "select":
                    self._state["select_calls"] += 1
                    res.data = [dict(existing_row)] if self._state["select_calls"] >= 2 else []
                    return res
                err = RuntimeError("duplicate key value violates unique constraint")
                err.code = "23505"
                raise err

        state = {"select_calls": 0}
        svc = MagicMock()
        svc.table.side_effect = lambda _name: _RaceQuery(state)

        row = get_or_init_tenant_billing("t-race", service_client_factory=lambda: svc)
        self.assertEqual(row, existing_row)
        self.assertEqual(state["select_calls"], 2)


if __name__ == "__main__":
    unittest.main()
