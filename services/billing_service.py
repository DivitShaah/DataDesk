"""Billing, usage metering, limits enforcement, and ledger reconciliation."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any

from services.ai_providers import ProviderCallError
from services.auth_service import write_audit_log
from services.config import get_setting
from services.security import SlidingWindowRateLimiter
from services.supabase_client import create_service_client

logger = logging.getLogger(__name__)

VALID_BILLING_MODES = frozenset({"own_key", "free_trial", "credits"})
_TENANT_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)

DEFAULT_PLATFORM_LIMITS: dict[str, str] = {
    "platform_kill_switch": "false",
    "global_daily_cap_minor": "500000",
    "uncertain_daily_cap_per_tenant": "10",
    "uncertain_daily_cap_per_solo_user": "3",
    "public_demo_daily_cap": "200",
    "solo_free_quota_total": "25",
    "default_tenant_free_quota": "50",
    "max_prompt_chars": "24000",
    "max_output_tokens": "1500",
}


class BillingAccessError(PermissionError):
    """Raised when a non-admin attempts to read or modify billing settings."""


class BillingValidationError(ValueError):
    """Raised on invalid billing mode or limit values."""


class BillingBlockedError(RuntimeError):
    """Raised when a query is blocked by quota, credits, rate limit, or platform cap."""

    def __init__(self, code: str, safe_message: str, *, status_code: int = 402) -> None:
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message
        self.status_code = status_code


def _utc_today_start_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


def _utc_month_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _utc_month_start_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()


def calculate_token_cost_minor(
    input_tokens: int,
    output_tokens: int,
    pricing: dict[str, Any],
) -> int:
    """Calculate integer minor-unit cost from actual tokens, prices, and margin_bps."""
    in_tok = max(int(input_tokens or 0), 0)
    out_tok = max(int(output_tokens or 0), 0)
    if in_tok == 0 and out_tok == 0:
        return 0
    in_price = max(int(pricing.get("input_price_per_1k_minor") or 0), 0)
    out_price = max(int(pricing.get("output_price_per_1k_minor") or 0), 0)
    margin_bps = max(int(pricing.get("margin_bps") or 0), 0)

    raw_numerator = in_tok * in_price + out_tok * out_price
    if raw_numerator == 0:
        return 0
    base_cost = (raw_numerator + 999) // 1000
    margin_cost = (base_cost * margin_bps + 9999) // 10000
    return base_cost + margin_cost


def resolve_actual_settlement_cost_minor(
    *,
    response_text: str,
    input_tokens: int,
    output_tokens: int,
    pricing: dict[str, Any],
    reserved_minor: int,
) -> int:
    """Compute actual cost; fall back conservatively to reserved_minor if provider omits token metadata."""
    actual = calculate_token_cost_minor(input_tokens, output_tokens, pricing)
    if (
        actual == 0
        and int(input_tokens or 0) <= 0
        and int(output_tokens or 0) <= 0
        and bool((response_text or "").strip())
        and int(reserved_minor or 0) > 0
    ):
        logger.warning(
            "Provider returned completion without token usage metadata; retaining conservative reserved_minor=%s.",
            int(reserved_minor),
        )
        return int(reserved_minor)
    return actual


def estimate_reservation_minor(
    prompt_chars: int,
    max_output_tokens: int,
    pricing: dict[str, Any],
    *,
    strict: bool = False,
) -> int:
    """Conservative integer reservation estimate before calling the provider."""
    if not pricing.get("configured"):
        if strict:
            raise BillingBlockedError(
                "model_pricing_unavailable",
                "AI model pricing is not configured for this platform model. Use your own API key (BYOK) or contact support.",
                status_code=503,
            )
        return 0
    est_in = max(prompt_chars // 4, 1)
    est_out = max(int(max_output_tokens or 0), 1)
    cost = calculate_token_cost_minor(est_in, est_out, pricing)
    return max(cost, 1)


def get_model_pricing(
    provider: str,
    model: str,
    *,
    strict: bool = False,
    service_client_factory=None,
) -> dict[str, Any]:
    """Load configurable model pricing from model_pricing (never invents commercial rates)."""
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("model_pricing")
            .select("provider,model,input_price_per_1k_minor,output_price_per_1k_minor,margin_bps,active")
            .eq("provider", (provider or "").strip().lower())
            .eq("model", (model or "").strip())
            .eq("active", True)
            .limit(1)
            .execute()
        )
        rows = res.data or []
        if rows:
            row = rows[0]
            return {
                "provider": str(row.get("provider") or provider),
                "model": str(row.get("model") or model),
                "input_price_per_1k_minor": int(row.get("input_price_per_1k_minor") or 0),
                "output_price_per_1k_minor": int(row.get("output_price_per_1k_minor") or 0),
                "margin_bps": int(row.get("margin_bps") or 0),
                "configured": True,
            }
        if strict:
            logger.warning("Model pricing not configured for provider=%s model=%s.", provider, model)
            raise BillingBlockedError(
                "model_pricing_unavailable",
                "AI model pricing is not configured for this platform model. Use your own API key (BYOK) or contact support.",
                status_code=503,
            )
    except BillingBlockedError:
        raise
    except Exception as exc:
        if strict and not _is_missing_billing_schema_error(exc):
            logger.warning("Model pricing lookup failed (%s).", exc.__class__.__name__)
            _raise_billing_unavailable(exc)
    return {
        "provider": provider,
        "model": model,
        "input_price_per_1k_minor": 0,
        "output_price_per_1k_minor": 0,
        "margin_bps": 0,
        "configured": False,
    }


_VALID_AGENT_STEPS = frozenset({"plan", "generate", "review", "repair"})


def _is_production_env() -> bool:
    for var in ("APP_ENV", "ENVIRONMENT"):
        val = (get_setting(var) or os.environ.get(var) or "").strip().lower()
        if val in ("prod", "production", "live"):
            return True
    render_val = (get_setting("RENDER") or os.environ.get("RENDER") or "").strip().lower()
    return render_val in ("1", "true", "yes", "on")


def _is_billing_fail_closed() -> bool:
    # Production always fails closed regardless of BILLING_FAIL_CLOSED setting.
    if _is_production_env():
        return True
    val = (get_setting("BILLING_FAIL_CLOSED") or os.environ.get("BILLING_FAIL_CLOSED") or "0").strip().lower()
    return val in ("1", "true", "yes", "on")


def _is_missing_billing_schema_error(exc: Exception) -> bool:
    """Return True ONLY when migration 005/006 tables/RPCs are absent and fail-closed is off."""
    if _is_billing_fail_closed():
        return False
    code = str(getattr(exc, "code", "") or "").upper()
    msg = str(exc).lower()
    if code in ("42P01", "42883", "PGRST205", "PGRST202"):
        return True
    if any(
        needle in msg
        for needle in (
            "does not exist",
            "could not find the table",
            "could not find the function",
            "pgrst205",
            "pgrst202",
        )
    ):
        return True
    return False


def _raise_billing_unavailable(exc: Exception) -> None:
    logger.warning("Billing DB check failed closed (%s).", exc.__class__.__name__)
    raise BillingBlockedError(
        "billing_unavailable",
        "AI billing verification is temporarily unavailable. Please try again shortly.",
        status_code=503,
    ) from exc


def get_platform_limits(*, service_client_factory=None) -> dict[str, str]:
    """Load platform_limits rows with safe defaults; env kill switch always wins."""
    limits = dict(DEFAULT_PLATFORM_LIMITS)
    try:
        svc = (service_client_factory or create_service_client)()
        res = svc.table("platform_limits").select("key,value").execute()
        for row in res.data or []:
            k = str(row.get("key") or "")
            if k:
                limits[k] = str(row.get("value") or "")
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            _raise_billing_unavailable(exc)
    env_kill = (get_setting("PLATFORM_AI_KILL_SWITCH") or os.environ.get("PLATFORM_AI_KILL_SWITCH") or "").strip().lower()
    if env_kill in ("1", "true", "yes", "on"):
        limits["platform_kill_switch"] = "true"
    return limits


def is_kill_switch_active(limits: dict[str, str]) -> bool:
    return str(limits.get("platform_kill_switch") or "false").strip().lower() in ("1", "true", "yes", "on")


def enforce_tenant_rate_limit(tenant_id: str) -> None:
    allowed, retry_after = _TENANT_RATE_LIMITER.check_and_consume(f"tenant:{tenant_id}")
    if not allowed:
        raise BillingBlockedError(
            "tenant_rate_limit",
            f"Company AI rate limit reached. Try again in {retry_after}s.",
            status_code=429,
        )


def _parse_optional_cap(limits: dict[str, str], key: str, default: int | None) -> int | None:
    raw = limits.get(key)
    if raw is None or (isinstance(raw, str) and raw.strip() == ""):
        return default
    return max(int(raw), 0)


def enforce_prompt_and_output_limits(
    system_prompt: str,
    user_prompt: str,
    max_output_tokens: int,
    limits: dict[str, str],
) -> int:
    try:
        max_chars = max(int(limits.get("max_prompt_chars") or 24000), 500)
        cap_out = max(int(limits.get("max_output_tokens") or 1500), 64)
    except (TypeError, ValueError) as exc:
        _raise_billing_unavailable(exc)
    total_chars = len(system_prompt or "") + len(user_prompt or "")
    if total_chars > max_chars:
        raise BillingBlockedError(
            "prompt_too_large",
            "Question and schema exceed the maximum allowed prompt size.",
            status_code=400,
        )
    return min(max(int(max_output_tokens or cap_out), 1), cap_out)


_POSTGREST_PAGE_SIZE = 1000


def _fetch_all_rows(query_factory, *, page_size: int = _POSTGREST_PAGE_SIZE) -> list[dict[str, Any]]:
    """Paginate a PostgREST select query past the default 1,000-row cap."""
    rows: list[dict[str, Any]] = []
    offset = 0
    while True:
        res = query_factory().range(offset, offset + page_size - 1).execute()
        batch = list(res.data or [])
        rows.extend(batch)
        if len(batch) < page_size:
            break
        offset += page_size
    return rows


def check_platform_caps(
    *,
    tenant_id: str | None,
    limits: dict[str, str],
    workspace_scope: str = "tenant",
    service_client_factory=None,
) -> None:
    """Enforce kill switch, global daily cap, uncertain daily cap, and public_demo daily cap."""
    if is_kill_switch_active(limits):
        raise BillingBlockedError(
            "kill_switch",
            "Platform AI generation is temporarily paused. Configure your own API key (BYOK) to continue.",
            status_code=503,
        )

    today_start = _utc_today_start_iso()

    try:
        global_cap = _parse_optional_cap(limits, "global_daily_cap_minor", None)
        uncertain_cap = _parse_optional_cap(limits, "uncertain_daily_cap_per_tenant", 10)
        demo_cap = _parse_optional_cap(limits, "public_demo_daily_cap", 200)
        svc = (service_client_factory or create_service_client)()
        if global_cap is not None:
            if global_cap == 0:
                raise BillingBlockedError(
                    "global_daily_cap",
                    "Platform daily AI capacity reached. Configure your own API key (BYOK) or try again tomorrow.",
                    status_code=429,
                )
            rows = _fetch_all_rows(
                lambda: svc.table("usage_events")
                .select("cost_minor,reserved_minor,status")
                .in_("key_source", ["platform", "platform_fallback"])
                .in_("status", ["reserved", "settled", "uncertain"])
                .gte("created_at", today_start)
                .order("id")
            )
            spent_today = 0
            for r in rows:
                if r.get("status") == "settled":
                    spent_today += int(r.get("cost_minor") or 0)
                else:
                    spent_today += int(r.get("reserved_minor") or 0)
            if spent_today >= global_cap:
                raise BillingBlockedError(
                    "global_daily_cap",
                    "Platform daily AI capacity reached. Configure your own API key (BYOK) or try again tomorrow.",
                    status_code=429,
                )

        if tenant_id and workspace_scope == "tenant":
            if uncertain_cap == 0:
                raise BillingBlockedError(
                    "uncertain_daily_cap",
                    "Too many timed-out AI requests today. Please try again later.",
                    status_code=429,
                )
            u_rows = _fetch_all_rows(
                lambda: svc.table("usage_events")
                .select("id")
                .eq("tenant_id", tenant_id)
                .eq("status", "uncertain")
                .gte("created_at", today_start)
                .order("id")
            )
            if len(u_rows) >= uncertain_cap:
                raise BillingBlockedError(
                    "uncertain_daily_cap",
                    "Too many timed-out AI requests today. Please try again later.",
                    status_code=429,
                )

        if workspace_scope == "public_demo":
            if demo_cap == 0:
                raise BillingBlockedError(
                    "public_demo_daily_cap",
                    "Public Demo daily AI limit reached. Sign in to continue.",
                    status_code=429,
                )
            d_rows = _fetch_all_rows(
                lambda: svc.table("usage_events")
                .select("id")
                .eq("workspace_scope", "public_demo")
                .in_("status", ["reserved", "settled", "uncertain"])
                .gte("created_at", today_start)
                .order("id")
            )
            if len(d_rows) >= demo_cap:
                raise BillingBlockedError(
                    "public_demo_daily_cap",
                    "Public Demo daily AI limit reached. Sign in to continue.",
                    status_code=429,
                )
    except BillingBlockedError:
        raise
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            _raise_billing_unavailable(exc)


def _fetch_monthly_settled_spend_minor(
    tenant_id: str,
    *,
    service_client_factory=None,
) -> int:
    month_start = _utc_month_start_iso()
    svc = (service_client_factory or create_service_client)()
    rows = _fetch_all_rows(
        lambda: svc.table("usage_events")
        .select("cost_minor,reserved_minor,status")
        .eq("tenant_id", tenant_id)
        .in_("key_source", ["platform", "platform_fallback"])
        .in_("status", ["settled", "reserved", "uncertain"])
        .gte("created_at", month_start)
        .order("id")
    )
    total = 0
    for r in rows:
        if r.get("status") == "settled":
            total += int(r.get("cost_minor") or 0)
        else:
            total += int(r.get("reserved_minor") or 0)
    return total


def check_monthly_spend_limit_and_alerts(
    tenant_id: str,
    billing_row: dict[str, Any],
    *,
    reserved_minor: int = 0,
    service_client_factory=None,
) -> None:
    """Pre-call check: block if monthly_spend_limit_minor (100%) is reached or exceeded by reserved_minor."""
    limit_minor = billing_row.get("monthly_spend_limit_minor")
    if limit_minor is None:
        return
    limit_val = int(limit_minor)
    if limit_val <= 0:
        raise BillingBlockedError(
            "monthly_spend_limit",
            "Monthly AI spending limit reached. Increase the limit in Team & RBAC to continue.",
        )

    try:
        spent_month = _fetch_monthly_settled_spend_minor(
            tenant_id, service_client_factory=service_client_factory
        )
        incoming = max(int(reserved_minor or 0), 0)
        if spent_month >= limit_val or (incoming > 0 and spent_month + incoming > limit_val):
            raise BillingBlockedError(
                "monthly_spend_limit",
                "Monthly AI spending limit reached. Increase the limit in Team & RBAC to continue.",
            )
    except BillingBlockedError:
        raise
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            _raise_billing_unavailable(exc)


def evaluate_post_settlement_usage_alerts(
    tenant_id: str,
    billing_row: dict[str, Any] | None,
    *,
    service_client_factory=None,
) -> list[int]:
    """Evaluate 50/80/100% spend thresholds after actual settlement using integer math."""
    if not billing_row:
        return []
    limit_minor = billing_row.get("monthly_spend_limit_minor")
    if limit_minor is None or int(limit_minor) <= 0:
        return []
    limit_val = int(limit_minor)
    period = _utc_month_period()
    triggered: list[int] = []
    try:
        svc = (service_client_factory or create_service_client)()
        spent_month = _fetch_monthly_settled_spend_minor(
            tenant_id, service_client_factory=service_client_factory
        )
        pct = (spent_month * 100) // limit_val
        existing_res = (
            svc.table("usage_alerts")
            .select("threshold")
            .eq("tenant_id", tenant_id)
            .eq("period", period)
            .execute()
        )
        existing_thresholds = {int(r.get("threshold") or 0) for r in (existing_res.data or [])}
        for threshold in (50, 80, 100):
            if pct >= threshold and threshold not in existing_thresholds:
                try:
                    svc.table("usage_alerts").insert(
                        {"tenant_id": tenant_id, "threshold": threshold, "period": period}
                    ).execute()
                    triggered.append(threshold)
                except Exception:
                    # Ignore unique-constraint races from concurrent settlements
                    pass
    except Exception:
        pass
    return triggered


def get_or_init_tenant_billing(
    tenant_id: str,
    *,
    default_free_quota: int = 50,
    service_client_factory=None,
) -> dict[str, Any] | None:
    """Load tenant_billing row (creating default free_trial if missing). Fails closed on DB errors."""
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("tenant_billing")
            .select("*")
            .eq("tenant_id", tenant_id)
            .limit(1)
            .execute()
        )
        if res.data:
            return dict(res.data[0])
        try:
            ins = (
                svc.table("tenant_billing")
                .insert(
                    {
                        "tenant_id": tenant_id,
                        "billing_mode": "free_trial",
                        "free_quota_total": max(int(default_free_quota), 0),
                        "free_quota_used": 0,
                        "credits_balance_minor": 0,
                    }
                )
                .execute()
            )
            if ins.data:
                return dict(ins.data[0])
        except Exception as ins_exc:
            code = str(getattr(ins_exc, "code", "") or "").upper()
            msg = str(ins_exc).lower()
            is_unique_violation = code == "23505" or "duplicate key" in msg or "unique constraint" in msg
            if is_unique_violation:
                retry = (
                    svc.table("tenant_billing")
                    .select("*")
                    .eq("tenant_id", tenant_id)
                    .limit(1)
                    .execute()
                )
                if retry.data:
                    return dict(retry.data[0])
            raise
    except Exception as exc:
        if _is_missing_billing_schema_error(exc):
            return None
        _raise_billing_unavailable(exc)
    return None


def reserve_solo_usage(
    *,
    request_id: str,
    user_id: str,
    provider: str,
    model: str,
    limits: dict[str, str],
    consume_trial_unit: bool = True,
    question_id: str | None = None,
    step: str | None = None,
    estimated_tokens: int = 0,
    reserved_minor: int = 0,
    service_client_factory=None,
) -> dict[str, Any]:
    """Atomically reserve 1 solo free-allowance slot & uncertain cap before calling provider."""
    default_quota = max(int(limits.get("solo_free_quota_total") or 25), 0)
    uncertain_cap = max(int(limits.get("uncertain_daily_cap_per_solo_user") or 3), 1)
    clean_step = step if step in _VALID_AGENT_STEPS else None
    rpc_params: dict[str, Any] = {
        "p_request_id": request_id,
        "p_user_id": user_id,
        "p_provider": provider,
        "p_model": model,
        "p_default_quota": default_quota,
        "p_consume_trial_unit": bool(consume_trial_unit),
        "p_estimated_tokens": max(int(estimated_tokens), 0),
        "p_reserved_minor": max(int(reserved_minor), 0),
        "p_uncertain_daily_cap": uncertain_cap,
    }
    if question_id is not None:
        rpc_params["p_question_id"] = question_id
    if clean_step is not None:
        rpc_params["p_step"] = clean_step

    try:
        svc = (service_client_factory or create_service_client)()
        try:
            res = svc.rpc("billing_reserve_solo_usage", rpc_params).execute()
        except Exception as exc_inner:
            if _is_missing_billing_schema_error(exc_inner):
                for opt_k in ("p_question_id", "p_step", "p_estimated_tokens", "p_reserved_minor", "p_uncertain_daily_cap"):
                    rpc_params.pop(opt_k, None)
                res = svc.rpc("billing_reserve_solo_usage", rpc_params).execute()
            else:
                raise
        raw_data = getattr(res, "data", None)
        payload = raw_data if isinstance(raw_data, dict) else {}
        if payload.get("allowed") is False:
            reason = str(payload.get("reason") or "solo_quota_exhausted")
            if reason == "global_daily_cap":
                raise BillingBlockedError(
                    "global_daily_cap",
                    "Platform daily AI capacity reached. Configure your own API key (BYOK) or try again tomorrow.",
                    status_code=429,
                )
            if reason == "solo_uncertain_daily_cap":
                raise BillingBlockedError(
                    "solo_uncertain_daily_cap",
                    "Too many timed-out AI requests today. Please try again tomorrow.",
                    status_code=429,
                )
            raise BillingBlockedError(
                "solo_quota_exhausted",
                "Create or join a company to continue.",
            )
        if payload.get("allowed") is not True:
            _raise_billing_unavailable(ValueError("Malformed billing_reserve_solo_usage RPC response"))
        return payload
    except BillingBlockedError:
        raise
    except Exception as exc:
        if _is_missing_billing_schema_error(exc):
            return {"allowed": True, "untracked": True}
        _raise_billing_unavailable(exc)
    return {"allowed": True}


def settle_solo_usage(
    *,
    request_id: str,
    input_tokens: int,
    output_tokens: int,
    consume_trial_unit: bool = True,
    cost_minor: int = 0,
    service_client_factory=None,
) -> dict[str, Any]:
    """Settle a reserved solo usage event on provider success (replaces estimate with actual cost)."""
    try:
        svc = (service_client_factory or create_service_client)()
        rpc_params = {
            "p_request_id": request_id,
            "p_input_tokens": max(int(input_tokens or 0), 0),
            "p_output_tokens": max(int(output_tokens or 0), 0),
            "p_consume_trial_unit": bool(consume_trial_unit),
            "p_cost_minor": max(int(cost_minor or 0), 0),
        }
        try:
            res = svc.rpc("billing_settle_solo_usage", rpc_params).execute()
        except Exception as exc_inner:
            if _is_missing_billing_schema_error(exc_inner):
                rpc_params.pop("p_cost_minor", None)
                res = svc.rpc("billing_settle_solo_usage", rpc_params).execute()
            else:
                raise
        return res.data if isinstance(res.data, dict) else {}
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            logger.warning("Could not settle solo usage event %s (%s)", request_id, exc.__class__.__name__)
        return {}


def reserve_public_demo_usage(
    *,
    request_id: str,
    provider: str,
    model: str,
    limits: dict[str, str],
    question_id: str | None = None,
    step: str | None = None,
    estimated_tokens: int = 0,
    reserved_minor: int = 0,
    service_client_factory=None,
) -> dict[str, Any]:
    """Atomically reserve global + public_demo daily capacity before calling the platform provider."""
    demo_cap = max(int(limits.get("public_demo_daily_cap") or 200), 0)
    clean_step = step if step in _VALID_AGENT_STEPS else None
    rpc_params: dict[str, Any] = {
        "p_request_id": request_id,
        "p_provider": provider,
        "p_model": model,
        "p_demo_daily_cap": demo_cap,
        "p_estimated_tokens": max(int(estimated_tokens), 0),
        "p_reserved_minor": max(int(reserved_minor), 0),
    }
    if question_id is not None:
        rpc_params["p_question_id"] = question_id
    if clean_step is not None:
        rpc_params["p_step"] = clean_step

    try:
        svc = (service_client_factory or create_service_client)()
        res = svc.rpc("billing_reserve_public_demo_usage", rpc_params).execute()
        raw_data = getattr(res, "data", None)
        payload = raw_data if isinstance(raw_data, dict) else {}
        if payload.get("allowed") is False:
            reason = str(payload.get("reason") or "public_demo_daily_cap")
            if reason == "global_daily_cap":
                raise BillingBlockedError(
                    "global_daily_cap",
                    "Platform daily AI capacity reached. Configure your own API key (BYOK) or try again tomorrow.",
                    status_code=429,
                )
            raise BillingBlockedError(
                "public_demo_daily_cap",
                "Public Demo daily AI limit reached. Sign in to continue.",
                status_code=429,
            )
        if payload.get("allowed") is not True:
            _raise_billing_unavailable(ValueError("Malformed billing_reserve_public_demo_usage RPC response"))
        return payload
    except BillingBlockedError:
        raise
    except Exception as exc:
        if _is_missing_billing_schema_error(exc):
            return {"allowed": True, "untracked": True}
        _raise_billing_unavailable(exc)
    return {"allowed": True}


def settle_public_demo_usage(
    *,
    request_id: str,
    input_tokens: int,
    output_tokens: int,
    cost_minor: int = 0,
    service_client_factory=None,
) -> dict[str, Any]:
    """Settle a reserved Public Demo usage event on provider success."""
    try:
        svc = (service_client_factory or create_service_client)()
        res = svc.rpc(
            "billing_settle_public_demo_usage",
            {
                "p_request_id": request_id,
                "p_input_tokens": max(int(input_tokens or 0), 0),
                "p_output_tokens": max(int(output_tokens or 0), 0),
                "p_cost_minor": max(int(cost_minor or 0), 0),
            },
        ).execute()
        return res.data if isinstance(res.data, dict) else {}
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            logger.warning("Could not settle public_demo usage event %s (%s)", request_id, exc.__class__.__name__)
        return {}


def release_solo_usage(
    *,
    request_id: str,
    final_status: str,
    service_client_factory=None,
) -> dict[str, Any]:
    """Release a reserved solo usage event on provider failure/timeout without consuming quota."""
    try:
        svc = (service_client_factory or create_service_client)()
        res = svc.rpc(
            "billing_release_solo_usage",
            {"p_request_id": request_id, "p_final_status": final_status},
        ).execute()
        return res.data if isinstance(res.data, dict) else {}
    except Exception as exc:
        if not _is_missing_billing_schema_error(exc):
            logger.warning("Could not release solo usage event %s (%s)", request_id, exc.__class__.__name__)
        return {}


def reserve_tenant_usage(
    *,
    request_id: str,
    tenant_id: str,
    user_id: str | None,
    provider: str,
    model: str,
    key_source: str,
    estimated_tokens: int,
    reserved_minor: int,
    consume_trial_unit: bool = True,
    question_id: str | None = None,
    step: str | None = None,
    service_client_factory=None,
) -> dict[str, Any]:
    """Reserve quota or credits atomically via billing_reserve_usage RPC."""
    clean_step = step if step in _VALID_AGENT_STEPS else None
    rpc_params: dict[str, Any] = {
        "p_request_id": request_id,
        "p_tenant_id": tenant_id,
        "p_user_id": user_id,
        "p_provider": provider,
        "p_model": model,
        "p_key_source": key_source,
        "p_estimated_tokens": max(int(estimated_tokens), 0),
        "p_reserved_minor": max(int(reserved_minor), 0),
        "p_consume_trial_unit": bool(consume_trial_unit),
    }
    if question_id is not None:
        rpc_params["p_question_id"] = question_id
    if clean_step is not None:
        rpc_params["p_step"] = clean_step

    try:
        svc = (service_client_factory or create_service_client)()
        try:
            res = svc.rpc("billing_reserve_usage", rpc_params).execute()
        except Exception as exc_inner:
            if ("p_question_id" in rpc_params or "p_step" in rpc_params) and _is_missing_billing_schema_error(exc_inner):
                rpc_params.pop("p_question_id", None)
                rpc_params.pop("p_step", None)
                res = svc.rpc("billing_reserve_usage", rpc_params).execute()
            else:
                raise
        raw_data = getattr(res, "data", None)
        data = raw_data if isinstance(raw_data, dict) else {}
        if data.get("allowed") is False:
            reason = str(data.get("reason") or "blocked")
            if reason == "global_daily_cap":
                raise BillingBlockedError(
                    "global_daily_cap",
                    "Platform daily AI capacity reached. Configure your own API key (BYOK) or try again tomorrow.",
                    status_code=429,
                )
            if reason == "free_quota_exhausted":
                raise BillingBlockedError(
                    "free_quota_exhausted",
                    "Free allowance used up. Add your own key or credits to continue.",
                )
            raise BillingBlockedError(
                "insufficient_credits",
                "Insufficient credits balance. Add your own API key or top up credits to continue.",
            )
        if data.get("allowed") is not True:
            _raise_billing_unavailable(ValueError("Malformed billing_reserve_usage RPC response"))
        return data
    except BillingBlockedError:
        raise
    except Exception as exc:
        if _is_missing_billing_schema_error(exc):
            return {"allowed": True, "untracked": True}
        _raise_billing_unavailable(exc)
    return {"allowed": True}


def settle_tenant_usage(
    *,
    request_id: str,
    input_tokens: int,
    output_tokens: int,
    cost_minor: int,
    consume_trial_unit: bool = True,
    service_client_factory=None,
) -> bool:
    try:
        svc = (service_client_factory or create_service_client)()
        res = svc.rpc(
            "billing_settle_usage",
            {
                "p_request_id": request_id,
                "p_input_tokens": max(int(input_tokens or 0), 0),
                "p_output_tokens": max(int(output_tokens or 0), 0),
                "p_cost_minor": max(int(cost_minor or 0), 0),
                "p_reference": request_id,
                "p_consume_trial_unit": bool(consume_trial_unit),
            },
        ).execute()
        data = res.data if isinstance(res.data, dict) else {}
        return bool(data.get("settled", True))
    except Exception as exc:
        logger.warning("Could not settle usage event %s (%s)", request_id, exc.__class__.__name__)
        return False


def release_tenant_usage(
    *,
    request_id: str,
    final_status: str,
    service_client_factory=None,
) -> None:
    try:
        svc = (service_client_factory or create_service_client)()
        svc.rpc(
            "billing_release_usage",
            {
                "p_request_id": request_id,
                "p_final_status": final_status,
            },
        ).execute()
    except Exception:
        logger.warning("Could not release usage event %s (%s)", request_id, final_status)


def record_non_tenant_usage_event(
    *,
    request_id: str,
    user_id: str | None,
    workspace_scope: str,
    provider: str,
    model: str,
    input_tokens: int,
    output_tokens: int,
    status: str,
    question_id: str | None = None,
    step: str | None = None,
    service_client_factory=None,
) -> None:
    """Best-effort observability row for public_demo or solo platform calls."""
    clean_step = step if step in _VALID_AGENT_STEPS else None
    payload: dict[str, Any] = {
        "request_id": request_id,
        "tenant_id": None,
        "user_id": user_id,
        "workspace_scope": workspace_scope,
        "provider": provider,
        "model": model,
        "key_source": "platform",
        "input_tokens": max(int(input_tokens or 0), 0),
        "output_tokens": max(int(output_tokens or 0), 0),
        "estimated_tokens": 0,
        "reserved_minor": 0,
        "cost_minor": 0,
        "status": status,
    }
    if question_id:
        payload["question_id"] = question_id
    if clean_step:
        payload["step"] = clean_step
    try:
        svc = (service_client_factory or create_service_client)()
        try:
            svc.table("usage_events").insert(payload).execute()
        except Exception as exc_inner:
            if ("question_id" in payload or "step" in payload) and _is_missing_billing_schema_error(exc_inner):
                payload.pop("question_id", None)
                payload.pop("step", None)
                svc.table("usage_events").insert(payload).execute()
    except Exception:
        pass


def classify_provider_failure(exc: ProviderCallError) -> str:
    """Classify provider failure conservatively: connection_refused->released, timeout->uncertain, else->failed."""
    if exc.category == "connection_refused":
        return "released"
    if exc.category in ("timeout", "unknown"):
        return "uncertain"
    return "failed"


def get_tenant_billing_summary(
    tenant_id: str | None,
    *,
    user_id: str | None = None,
    is_admin: bool = False,
    can_manage_billing: bool = False,
    fail_closed: bool = False,
    service_client_factory=None,
) -> dict[str, Any]:
    """Return billing status: full summary for Company Admin, read-only quota line for others."""
    if not tenant_id:
        limits = get_platform_limits(service_client_factory=service_client_factory)
        raw_default_solo = limits.get("solo_free_quota_total")
        default_solo = int(raw_default_solo) if raw_default_solo is not None else 25
        used = 0
        has_solo_key = False
        solo_provider = "groq"
        if user_id:
            svc = None
            try:
                svc = (service_client_factory or create_service_client)()
                r = svc.table("solo_usage").select("free_quota_total,free_quota_used").eq("user_id", user_id).limit(1).execute()
                if r.data:
                    raw_solo_total = r.data[0].get("free_quota_total")
                    default_solo = int(raw_solo_total) if raw_solo_total is not None else default_solo
                    used = int(r.data[0].get("free_quota_used") or 0)
            except Exception as exc:
                if fail_closed and not _is_missing_billing_schema_error(exc):
                    _raise_billing_unavailable(exc)
            if svc is not None:
                try:
                    k_res = (
                        svc.table("user_api_keys")
                        .select("provider")
                        .eq("user_id", user_id)
                        .is_("revoked_at", "null")
                        .order("created_at", desc=True)
                        .limit(1)
                        .execute()
                    )
                    if k_res.data:
                        has_solo_key = True
                        solo_provider = str(k_res.data[0].get("provider") or "groq")
                except Exception:
                    pass
        return {
            "scope": "solo",
            "billing_mode": "own_key" if has_solo_key else "free_trial",
            "has_active_key": has_solo_key,
            "provider": solo_provider,
            "free_quota_total": default_solo,
            "free_quota_used": used,
            "free_quota_remaining": max(default_solo - used, 0),
            "is_admin": False,
        }

    billing = get_or_init_tenant_billing(tenant_id, service_client_factory=service_client_factory) or {
        "billing_mode": "free_trial",
        "free_quota_total": 50,
        "free_quota_used": 0,
        "credits_balance_minor": 0,
        "monthly_spend_limit_minor": None,
        "allow_platform_fallback": False,
    }
    has_key = False
    active_provider = "groq"
    try:
        svc = (service_client_factory or create_service_client)()
        k_res = (
            svc.table("tenant_api_keys")
            .select("provider")
            .eq("tenant_id", tenant_id)
            .is_("revoked_at", "null")
            .limit(1)
            .execute()
        )
        if k_res.data:
            has_key = True
            active_provider = str(k_res.data[0].get("provider") or "groq")
    except Exception:
        pass

    q_total = int(billing.get("free_quota_total") or 0)
    q_used = int(billing.get("free_quota_used") or 0)
    q_rem = max(q_total - q_used, 0)

    if not (is_admin or can_manage_billing):
        return {
            "scope": "tenant",
            "billing_mode": str(billing.get("billing_mode") or "free_trial"),
            "has_active_key": has_key,
            "provider": active_provider if has_key else "groq",
            "free_quota_total": q_total,
            "free_quota_remaining": q_rem,
            "is_admin": False,
        }

    total_queries = 0
    total_in_tokens = 0
    total_out_tokens = 0
    total_cost_minor = 0
    uncertain_count = 0
    alerts: list[dict[str, Any]] = []
    try:
        svc = (service_client_factory or create_service_client)()
        ev_rows = _fetch_all_rows(
            lambda: svc.table("usage_events")
            .select("input_tokens,output_tokens,cost_minor,status,key_source")
            .eq("tenant_id", tenant_id)
            .order("id")
        )
        for ev in ev_rows:
            st = ev.get("status")
            if st == "settled":
                total_queries += 1
                total_in_tokens += int(ev.get("input_tokens") or 0)
                total_out_tokens += int(ev.get("output_tokens") or 0)
                total_cost_minor += int(ev.get("cost_minor") or 0)
            elif st == "uncertain":
                uncertain_count += 1
        al_res = (
            svc.table("usage_alerts")
            .select("threshold,period,triggered_at")
            .eq("tenant_id", tenant_id)
            .eq("period", _utc_month_period())
            .execute()
        )
        alerts = list(al_res.data or [])
    except Exception:
        pass

    return {
        "scope": "tenant",
        "is_admin": bool(is_admin),
        "billing_mode": str(billing.get("billing_mode") or "free_trial"),
        "has_active_key": has_key,
        "provider": active_provider if has_key else "groq",
        "free_quota_total": q_total,
        "free_quota_used": q_used,
        "free_quota_remaining": q_rem,
        "credits_balance_minor": int(billing.get("credits_balance_minor") or 0),
        "monthly_spend_limit_minor": billing.get("monthly_spend_limit_minor"),
        "allow_platform_fallback": bool(billing.get("allow_platform_fallback")),
        "total_queries": total_queries,
        "total_input_tokens": total_in_tokens,
        "total_output_tokens": total_out_tokens,
        "total_cost_minor": total_cost_minor,
        "uncertain_count": uncertain_count,
        "alerts": alerts,
    }


def update_tenant_billing_settings(
    tenant_id: str,
    *,
    user_id: str,
    user_email: str = "",
    role_name: str = "Company Admin",
    is_admin: bool,
    can_manage_billing: bool = False,
    billing_mode: str | None = None,
    monthly_spend_limit_minor: int | None | object = ...,
    allow_platform_fallback: bool | None = None,
    service_client_factory=None,
) -> dict[str, Any]:
    """Admin-only update of billing_mode, spending limit, and fallback toggle (keeps history intact)."""
    if not (is_admin or can_manage_billing):
        raise BillingAccessError("Only Company Admins can update billing settings.")
    if not tenant_id:
        raise BillingValidationError("Tenant context is required.")

    current = get_or_init_tenant_billing(tenant_id, service_client_factory=service_client_factory)
    if current is None:
        raise BillingValidationError("Billing tables are not initialized yet (apply migration 005).")

    patch_data: dict[str, Any] = {}
    if billing_mode is not None:
        clean_mode = str(billing_mode).strip().lower()
        if clean_mode not in VALID_BILLING_MODES:
            raise BillingValidationError(f"Unsupported billing_mode '{clean_mode}'.")
        if clean_mode == "own_key":
            svc = (service_client_factory or create_service_client)()
            k_res = (
                svc.table("tenant_api_keys")
                .select("id")
                .eq("tenant_id", tenant_id)
                .is_("revoked_at", "null")
                .limit(1)
                .execute()
            )
            if not k_res.data:
                raise BillingValidationError("Save a validated API key before switching to own_key mode.")
        patch_data["billing_mode"] = clean_mode

    if monthly_spend_limit_minor is not ...:
        if monthly_spend_limit_minor is None:
            patch_data["monthly_spend_limit_minor"] = None
        elif isinstance(monthly_spend_limit_minor, bool) or not isinstance(monthly_spend_limit_minor, int):
            raise BillingValidationError("monthly_spend_limit_minor must be an integer or null.")
        elif monthly_spend_limit_minor < 0:
            raise BillingValidationError("monthly_spend_limit_minor must be >= 0.")
        else:
            patch_data["monthly_spend_limit_minor"] = monthly_spend_limit_minor

    if allow_platform_fallback is not None:
        if not isinstance(allow_platform_fallback, bool):
            raise BillingValidationError("allow_platform_fallback must be a boolean.")
        patch_data["allow_platform_fallback"] = allow_platform_fallback

    if patch_data:
        svc = (service_client_factory or create_service_client)()
        svc.table("tenant_billing").update(patch_data).eq("tenant_id", tenant_id).execute()

        if "billing_mode" in patch_data and patch_data["billing_mode"] != current.get("billing_mode"):
            write_audit_log(
                event_type="billing_mode_changed",
                email=user_email,
                user_id=user_id,
                tenant_id=tenant_id,
                actor_role=role_name,
                status="ok",
                detail=f"{current.get('billing_mode')} -> {patch_data['billing_mode']}",
                service_client_factory=service_client_factory or create_service_client,
            )
        if "monthly_spend_limit_minor" in patch_data:
            write_audit_log(
                event_type="spending_limit_changed",
                email=user_email,
                user_id=user_id,
                tenant_id=tenant_id,
                actor_role=role_name,
                status="ok",
                detail=f"monthly_spend_limit_minor={patch_data['monthly_spend_limit_minor']}",
                service_client_factory=service_client_factory or create_service_client,
            )

    return get_tenant_billing_summary(
        tenant_id,
        is_admin=bool(is_admin),
        can_manage_billing=bool(can_manage_billing),
        service_client_factory=service_client_factory,
    )


def reconcile_tenant_credit_balance(
    tenant_id: str,
    *,
    is_admin: bool = False,
    can_manage_billing: bool = False,
    service_client_factory=None,
) -> dict[str, Any]:
    """Compare cached tenant_billing.credits_balance_minor with credit_ledger sum and report mismatches."""
    if not (is_admin or can_manage_billing):
        raise BillingAccessError("Only Company Admins can reconcile tenant credit balances.")
    svc = (service_client_factory or create_service_client)()
    b_res = svc.table("tenant_billing").select("credits_balance_minor").eq("tenant_id", tenant_id).limit(1).execute()
    if not b_res.data:
        raise BillingValidationError("Tenant billing record not found.")
    cached = int(b_res.data[0].get("credits_balance_minor") or 0)
    l_rows = _fetch_all_rows(
        lambda: svc.table("credit_ledger")
        .select("amount_minor")
        .eq("tenant_id", tenant_id)
        .order("id")
    )
    ledger_sum = sum(int(r.get("amount_minor") or 0) for r in l_rows)
    discrepancy = cached - ledger_sum
    return {
        "tenant_id": tenant_id,
        "matched": discrepancy == 0,
        "cached_balance_minor": cached,
        "ledger_sum_minor": ledger_sum,
        "discrepancy_minor": discrepancy,
    }
