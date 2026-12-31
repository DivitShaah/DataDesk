"""Centralized AI Gateway — the ONLY module permitted to invoke AI providers."""

from __future__ import annotations

import contextvars
import logging
import os
import threading
import uuid
from typing import Any

from services.ai_key_crypto import AIKeyCryptoError, redact_secrets
from services.ai_providers import (
    GeminiAdapter,
    GroqAdapter,
    ProviderCallError,
    ProviderResponse,
    get_provider_adapter,
)
from services.billing_service import (
    BillingBlockedError,
    calculate_token_cost_minor,
    check_monthly_spend_limit_and_alerts,
    check_platform_caps,
    classify_provider_failure,
    enforce_prompt_and_output_limits,
    enforce_tenant_rate_limit,
    estimate_reservation_minor,
    evaluate_post_settlement_usage_alerts,
    get_model_pricing,
    get_or_init_tenant_billing,
    get_platform_limits,
    record_non_tenant_usage_event,
    release_solo_usage,
    release_tenant_usage,
    reserve_public_demo_usage,
    reserve_solo_usage,
    reserve_tenant_usage,
    resolve_actual_settlement_cost_minor,
    settle_public_demo_usage,
    settle_solo_usage,
    settle_tenant_usage,
)
from services.config import get_setting, sync_llm_env_from_secrets

logger = logging.getLogger(__name__)

DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_OUTPUT_TOKENS = 1500

_AI_REQUEST_CTX: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "_AI_REQUEST_CTX", default=None
)
_DEFERRED_TRIAL_LOCK = threading.Lock()
_DEFERRED_TRIAL_INFLIGHT: dict[tuple[str, str], int] = {}


def _acquire_deferred_trial_inflight(
    req_ctx: dict[str, Any],
    *,
    scope: str,
    entity_id: str,
    remaining: int,
    error_code: str,
    error_message: str,
) -> bool:
    """Reserve one in-flight deferred-trial slot per (scope, id); True if newly acquired."""
    key = (scope, entity_id)
    with _DEFERRED_TRIAL_LOCK:
        reserved = req_ctx.setdefault("_deferred_trial_reserved_keys", set())
        if key in reserved:
            return False
        inflight = _DEFERRED_TRIAL_INFLIGHT.get(key, 0)
        if remaining - inflight <= 0:
            raise BillingBlockedError(error_code, error_message, status_code=402)
        _DEFERRED_TRIAL_INFLIGHT[key] = inflight + 1
        reserved.add(key)
    return True


def _release_deferred_trial_inflight(
    req_ctx: dict[str, Any] | None,
    key: tuple[str, str] | None = None,
) -> None:
    """Release in-flight deferred-trial slot(s) held by req_ctx."""
    if not req_ctx:
        return
    with _DEFERRED_TRIAL_LOCK:
        reserved = req_ctx.get("_deferred_trial_reserved_keys")
        if not reserved:
            return
        if key is not None:
            if key not in reserved:
                return
            keys_to_release = [key]
            reserved.discard(key)
        else:
            keys_to_release = list(reserved)
            reserved.clear()
        for k in keys_to_release:
            cur = _DEFERRED_TRIAL_INFLIGHT.get(k, 0)
            if cur <= 1:
                _DEFERRED_TRIAL_INFLIGHT.pop(k, None)
            else:
                _DEFERRED_TRIAL_INFLIGHT[k] = cur - 1


def set_ai_request_context(
    *,
    tenant_id: str | None = None,
    user_id: str | None = None,
    workspace_scope: str = "tenant",
    question_id: str | None = None,
    step: str = "generate",
    token_budget: int | None = None,
    defer_trial_unit: bool = False,
) -> contextvars.Token[dict[str, Any] | None]:
    """Bind server-resolved request/question billing context for the current query."""
    return _AI_REQUEST_CTX.set(
        {
            "tenant_id": tenant_id or "",
            "user_id": user_id or "",
            "workspace_scope": workspace_scope,
            "question_id": question_id or str(uuid.uuid4()),
            "step": step,
            "token_budget": token_budget,
            "tokens_used": 0,
            "trial_unit_consumed": False,
            "defer_trial_unit": bool(defer_trial_unit),
            "_deferred_trial_pending": None,
            "_deferred_trial_reserved_keys": set(),
        }
    )


def commit_deferred_trial_unit() -> bool:
    """Deduct 1 free-trial query unit only after a query produces an answer."""
    req_ctx = _AI_REQUEST_CTX.get()
    if not req_ctx or req_ctx.get("trial_unit_consumed"):
        return False
    pending = req_ctx.get("_deferred_trial_pending")
    if not pending:
        return False
    qid = str(pending.get("question_id") or req_ctx.get("question_id") or uuid.uuid4())
    trial_req_id = f"trial:{qid}"
    limits = get_platform_limits()
    scope = pending.get("scope")
    try:
        if scope == "tenant" and pending.get("tenant_id"):
            reserve_tenant_usage(
                request_id=trial_req_id,
                tenant_id=str(pending["tenant_id"]),
                user_id=pending.get("user_id"),
                provider=str(pending.get("provider") or "groq"),
                model=str(pending.get("model") or DEFAULT_GROQ_MODEL),
                key_source="platform",
                estimated_tokens=0,
                reserved_minor=0,
                consume_trial_unit=True,
                question_id=qid,
                step="generate",
            )
            try:
                settled = settle_tenant_usage(
                    request_id=trial_req_id,
                    input_tokens=0,
                    output_tokens=0,
                    cost_minor=0,
                    consume_trial_unit=True,
                )
            except Exception:
                release_tenant_usage(request_id=trial_req_id, final_status="failed")
                raise
            if not settled:
                release_tenant_usage(request_id=trial_req_id, final_status="failed")
                return False
            # Clear only after settle succeeds so transient errors keep the charge retryable.
            req_ctx["_deferred_trial_pending"] = None
            req_ctx["trial_unit_consumed"] = True
            return True
        if scope == "solo" and pending.get("user_id"):
            reserve_solo_usage(
                request_id=trial_req_id,
                user_id=str(pending["user_id"]),
                provider=str(pending.get("provider") or "groq"),
                model=str(pending.get("model") or DEFAULT_GROQ_MODEL),
                limits=limits,
                consume_trial_unit=True,
                question_id=qid,
                step="generate",
                estimated_tokens=0,
                reserved_minor=0,
            )
            try:
                settled = settle_solo_usage(
                    request_id=trial_req_id,
                    input_tokens=0,
                    output_tokens=0,
                    consume_trial_unit=True,
                    cost_minor=0,
                )
            except Exception:
                release_solo_usage(request_id=trial_req_id, final_status="failed")
                raise
            if not settled or (isinstance(settled, dict) and not settled.get("settled", True)):
                release_solo_usage(request_id=trial_req_id, final_status="failed")
                return False
            # Clear only after settle succeeds so transient errors keep the charge retryable.
            req_ctx["_deferred_trial_pending"] = None
            req_ctx["trial_unit_consumed"] = True
            return True
        return False
    finally:
        # Keep the in-flight slot while pending stays set for retry; reset_ai_request_context cleans up.
        if not req_ctx.get("_deferred_trial_pending"):
            _release_deferred_trial_inflight(req_ctx)


def get_ai_request_context() -> dict[str, Any] | None:
    """Return the active per-question AI request context, if any."""
    return _AI_REQUEST_CTX.get()


def set_ai_step(step: str) -> str:
    """Update the active agent step ('plan', 'generate', 'review', 'repair') and return previous."""
    ctx = _AI_REQUEST_CTX.get()
    if ctx is None:
        return "generate"
    prev = str(ctx.get("step") or "generate")
    ctx["step"] = step
    return prev


def reset_ai_request_context(token: contextvars.Token[dict[str, Any] | None]) -> None:
    _release_deferred_trial_inflight(_AI_REQUEST_CTX.get())
    _AI_REQUEST_CTX.reset(token)


def set_ai_tenant_context(tenant_id: str | None) -> contextvars.Token[dict[str, Any] | None]:
    """Backwards-compatible wrapper binding tenant_id for centralized gateway calls."""
    return set_ai_request_context(
        tenant_id=tenant_id,
        workspace_scope="tenant" if tenant_id else "solo",
    )


def reset_ai_tenant_context(token: contextvars.Token[dict[str, Any] | None]) -> None:
    reset_ai_request_context(token)


def is_tenant_byok_active() -> bool:
    """Return True when the current request context has a tenant BYOK key active."""
    req_ctx = _AI_REQUEST_CTX.get()
    if not req_ctx or req_ctx.get("workspace_scope") == "solo":
        return False
    tid = req_ctx.get("tenant_id") or ""
    if not tid:
        return False
    from services.ai_key_service import get_decrypted_tenant_ai_key

    try:
        byok = get_decrypted_tenant_ai_key(tid)
    except AIKeyCryptoError:
        logger.warning("Could not decrypt tenant BYOK key for tenant_id=%s.", tid)
        return False
    if not (byok and byok.get("api_key") and byok.get("provider")):
        return False
    limits = get_platform_limits()
    billing_row = get_or_init_tenant_billing(
        tid,
        default_free_quota=int(limits.get("default_tenant_free_quota") or 50),
    )
    return billing_row is None or billing_row.get("billing_mode") == "own_key"


def is_gemini_fallback_enabled() -> bool:
    """Return True only when ENABLE_GEMINI_FALLBACK is explicitly enabled."""
    val = (get_setting("ENABLE_GEMINI_FALLBACK") or os.environ.get("ENABLE_GEMINI_FALLBACK") or "0").strip().lower()
    return val in ("1", "true", "yes", "on")


def _call_platform_provider(
    *,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    json_mode: bool,
    groq_model: str,
    max_output_tokens: int,
    timeout_seconds: float,
    request_id: str,
) -> ProviderResponse:
    groq_key = (os.environ.get("GROQ_API_KEY") or get_setting("GROQ_API_KEY") or "").strip()
    if groq_key:
        try:
            resp = GroqAdapter().chat_completion(
                groq_key,
                system_prompt,
                user_prompt,
                model=groq_model or DEFAULT_GROQ_MODEL,
                temperature=temperature,
                json_mode=json_mode,
                max_output_tokens=max_output_tokens,
                timeout_seconds=timeout_seconds,
                request_id=request_id,
            )
            if resp.text:
                return resp
            raise ProviderCallError("server_error", "AI provider returned an empty response.")
        except ProviderCallError as exc:
            logger.warning("Platform Groq call failed (%s): %s", exc.category, redact_secrets(exc.safe_message))
            if not is_gemini_fallback_enabled():
                raise
        except Exception as exc:
            logger.warning("Platform Groq call failed: %s", exc.__class__.__name__)
            if not is_gemini_fallback_enabled():
                raise ProviderCallError("server_error", "AI query generation failed.") from exc

    if is_gemini_fallback_enabled():
        gemini_key = (os.environ.get("GEMINI_API_KEY") or get_setting("GEMINI_API_KEY") or "").strip()
        if gemini_key:
            gemini_model = (os.environ.get("GEMINI_MODEL") or get_setting("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL).strip()
            resp = GeminiAdapter().chat_completion(
                gemini_key,
                system_prompt,
                user_prompt,
                model=gemini_model,
                temperature=temperature,
                json_mode=json_mode,
                max_output_tokens=max_output_tokens,
                timeout_seconds=timeout_seconds,
                request_id=request_id,
            )
            if resp.text:
                return resp
            raise ProviderCallError("server_error", "AI provider returned an empty response.")

    if not groq_key:
        raise RuntimeError("GROQ_API_KEY is not configured.")
    raise ProviderCallError("server_error", "AI query generation failed.")


def _resolve_settlement_pricing_and_update_event(
    *,
    request_id: str,
    reserved_provider: str,
    reserved_model: str,
    reserved_pricing: dict[str, Any],
    actual_provider: str,
    actual_model: str,
) -> dict[str, Any]:
    """Use actual provider/model pricing and update usage_events when fallback switches providers."""
    clean_provider = (actual_provider or "").strip().lower() or reserved_provider
    clean_model = (actual_model or "").strip() or reserved_model
    if clean_provider == reserved_provider and clean_model == reserved_model:
        return reserved_pricing
    try:
        from services.billing_service import create_service_client

        svc = create_service_client()
        svc.table("usage_events").update(
            {"provider": clean_provider, "model": clean_model}
        ).eq("request_id", request_id).execute()
    except Exception as exc:
        logger.warning(
            "Could not update usage event %s to actual provider=%s model=%s (%s)",
            request_id,
            clean_provider,
            clean_model,
            exc.__class__.__name__,
        )
    actual_pricing = get_model_pricing(clean_provider, clean_model, strict=False)
    if actual_pricing.get("configured"):
        return actual_pricing
    logger.warning(
        "No model pricing configured for fallback provider=%s model=%s; using reserved pricing for settlement.",
        clean_provider,
        clean_model,
    )
    return reserved_pricing


def _execute_metered_platform_for_tenant(
    *,
    tenant_id: str,
    user_id: str | None,
    billing_row: dict[str, Any] | None,
    limits: dict[str, str],
    key_source: str,
    req_ctx: dict[str, Any] | None,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    json_mode: bool,
    groq_model: str,
    max_output_tokens: int,
    timeout_seconds: float,
    request_id: str,
) -> str:
    enforce_tenant_rate_limit(tenant_id)
    check_platform_caps(tenant_id=tenant_id, limits=limits, workspace_scope="tenant")

    model_name = groq_model or DEFAULT_GROQ_MODEL
    pricing = get_model_pricing("groq", model_name, strict=True)
    est_tokens = max((len(system_prompt) + len(user_prompt)) // 4 + max_output_tokens, 1)
    est_minor = estimate_reservation_minor(
        len(system_prompt) + len(user_prompt), max_output_tokens, pricing, strict=True
    )
    if billing_row is not None:
        check_monthly_spend_limit_and_alerts(
            tenant_id, billing_row, reserved_minor=est_minor
        )

    consume_trial = True
    defer_trial = bool(
        req_ctx is not None
        and req_ctx.get("defer_trial_unit")
        and billing_row is not None
        and billing_row.get("billing_mode") == "free_trial"
        and key_source == "platform"
    )
    question_id = (req_ctx or {}).get("question_id") or None
    step = (req_ctx or {}).get("step") or ("generate" if req_ctx is not None else None)
    acquired_deferred_slot = False
    if defer_trial:
        raw_total = billing_row.get("free_quota_total")
        quota_total = 50 if raw_total is None else int(raw_total)
        remaining = quota_total - int(billing_row.get("free_quota_used") or 0)
        acquired_deferred_slot = _acquire_deferred_trial_inflight(
            req_ctx,
            scope="tenant",
            entity_id=tenant_id,
            remaining=remaining,
            error_code="free_quota_exhausted",
            error_message="Your company's free trial quota is exhausted. Configure a BYOK key or add credits to continue.",
        )
        consume_trial = False
    elif req_ctx is not None:
        consume_trial = not bool(req_ctx.get("trial_unit_consumed"))

    try:
        reserve_tenant_usage(
            request_id=request_id,
            tenant_id=tenant_id,
            user_id=user_id,
            provider="groq",
            model=model_name,
            key_source=key_source,
            estimated_tokens=est_tokens,
            reserved_minor=est_minor,
            consume_trial_unit=consume_trial,
            question_id=question_id,
            step=step,
        )

        try:
            resp = _call_platform_provider(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=temperature,
                json_mode=json_mode,
                groq_model=model_name,
                max_output_tokens=max_output_tokens,
                timeout_seconds=timeout_seconds,
                request_id=request_id,
            )
        except ProviderCallError as exc:
            release_tenant_usage(
                request_id=request_id,
                final_status=classify_provider_failure(exc),
            )
            raise RuntimeError(exc.safe_message) from exc
        except Exception:
            release_tenant_usage(request_id=request_id, final_status="failed")
            raise

        actual_provider = (resp.provider or "").strip().lower() or "groq"
        actual_model = (resp.model or "").strip() or model_name
        settlement_pricing = _resolve_settlement_pricing_and_update_event(
            request_id=request_id,
            reserved_provider="groq",
            reserved_model=model_name,
            reserved_pricing=pricing,
            actual_provider=actual_provider,
            actual_model=actual_model,
        )
        actual_cost = resolve_actual_settlement_cost_minor(
            response_text=resp.text,
            input_tokens=resp.input_tokens,
            output_tokens=resp.output_tokens,
            pricing=settlement_pricing,
            reserved_minor=est_minor,
        )
        consume_trial = True
        if defer_trial:
            consume_trial = False
        elif req_ctx is not None:
            consume_trial = not bool(req_ctx.get("trial_unit_consumed"))
        if req_ctx is not None:
            req_ctx["tokens_used"] = int(req_ctx.get("tokens_used") or 0) + int(resp.input_tokens or 0) + int(resp.output_tokens or 0)

        settled = settle_tenant_usage(
            request_id=request_id,
            input_tokens=resp.input_tokens,
            output_tokens=resp.output_tokens,
            cost_minor=actual_cost,
            consume_trial_unit=consume_trial,
        )
        if req_ctx is not None:
            if defer_trial:
                req_ctx["_deferred_trial_pending"] = {
                    "scope": "tenant",
                    "tenant_id": tenant_id,
                    "user_id": user_id,
                    "provider": actual_provider,
                    "model": actual_model,
                    "question_id": question_id,
                }
            else:
                req_ctx["trial_unit_consumed"] = True
        if settled and actual_cost > 0 and billing_row is not None:
            evaluate_post_settlement_usage_alerts(tenant_id, billing_row)
        return resp.text
    except Exception:
        pending = req_ctx.get("_deferred_trial_pending") if req_ctx is not None else None
        pending_key = (
            (
                pending.get("scope"),
                pending.get("tenant_id") if pending.get("scope") == "tenant" else pending.get("user_id"),
            )
            if isinstance(pending, dict)
            else None
        )
        if acquired_deferred_slot and req_ctx is not None and pending_key != ("tenant", tenant_id):
            _release_deferred_trial_inflight(req_ctx, key=("tenant", tenant_id))
        raise


def invoke_ai_chat(
    system_prompt: str,
    user_prompt: str,
    *,
    temperature: float = 0.0,
    json_mode: bool = True,
    groq_model: str = DEFAULT_GROQ_MODEL,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    provider_override: str = "",
    api_key_override: str = "",
    model_override: str = "",
    base_url_override: str = "",
    tenant_id: str | None = None,
) -> str:
    """Centralized AI Gateway: resolves BYOK or platform metering, enforces limits, and settles usage."""
    sync_llm_env_from_secrets()
    request_id = str(uuid.uuid4())
    limits = get_platform_limits()
    bounded_max_tokens = enforce_prompt_and_output_limits(
        system_prompt, user_prompt, max_output_tokens, limits
    )

    req_ctx = _AI_REQUEST_CTX.get()
    if req_ctx is not None and req_ctx.get("token_budget") is not None:
        if int(req_ctx.get("tokens_used") or 0) >= int(req_ctx["token_budget"]):
            raise BillingBlockedError(
                "agent_token_budget",
                "Question token budget reached.",
                status_code=429,
            )

    if api_key_override and provider_override:
        adapter = get_provider_adapter(provider_override)
        resp = adapter.chat_completion(
            api_key_override,
            system_prompt,
            user_prompt,
            model=model_override,
            temperature=temperature,
            json_mode=json_mode,
            max_output_tokens=bounded_max_tokens,
            timeout_seconds=timeout_seconds,
            request_id=request_id,
            base_url=base_url_override,
        )
        if req_ctx is not None:
            req_ctx["tokens_used"] = (
                int(req_ctx.get("tokens_used") or 0)
                + int(resp.input_tokens or 0)
                + int(resp.output_tokens or 0)
            )
        return resp.text

    effective_tenant_id = tenant_id if tenant_id is not None else ((req_ctx or {}).get("tenant_id") or "")
    effective_user_id = ((req_ctx or {}).get("user_id") or "") or None
    workspace_scope = (req_ctx or {}).get("workspace_scope") or ("tenant" if effective_tenant_id else "platform")

    # 1. Tenant-scoped AI call (BYOK or metered free_trial / credits)
    if effective_tenant_id:
        from services.ai_key_service import get_decrypted_tenant_ai_key

        billing_row = get_or_init_tenant_billing(
            effective_tenant_id,
            default_free_quota=int(limits.get("default_tenant_free_quota") or 50),
        )
        byok = None
        byok_crypto_error: AIKeyCryptoError | None = None
        try:
            byok = get_decrypted_tenant_ai_key(effective_tenant_id)
        except AIKeyCryptoError as exc:
            byok_crypto_error = exc
            logger.warning(
                "Could not decrypt tenant BYOK key for tenant_id=%s (%s).",
                effective_tenant_id,
                exc.__class__.__name__,
            )
        if byok_crypto_error is not None and (
            billing_row is None or billing_row.get("billing_mode") == "own_key"
        ):
            allow_fallback = bool(billing_row and billing_row.get("allow_platform_fallback"))
            if allow_fallback:
                return _execute_metered_platform_for_tenant(
                    tenant_id=effective_tenant_id,
                    user_id=effective_user_id,
                    billing_row=billing_row,
                    limits=limits,
                    key_source="platform_fallback",
                    req_ctx=req_ctx,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    temperature=temperature,
                    json_mode=json_mode,
                    groq_model=groq_model,
                    max_output_tokens=bounded_max_tokens,
                    timeout_seconds=timeout_seconds,
                    request_id=request_id,
                )
            raise RuntimeError(
                "Stored tenant API key could not be decrypted. Please re-save your API key."
            ) from byok_crypto_error
        use_byok = bool(byok and byok.get("api_key") and byok.get("provider")) and (
            billing_row is None or billing_row.get("billing_mode") == "own_key"
        )

        if use_byok and byok is not None:
            adapter = get_provider_adapter(byok["provider"])
            chosen_model = (byok.get("model_override") or "").strip() or adapter.default_model
            question_id = (req_ctx or {}).get("question_id") or None
            step = (req_ctx or {}).get("step") or ("generate" if req_ctx is not None else None)
            reserve_tenant_usage(
                request_id=request_id,
                tenant_id=effective_tenant_id,
                user_id=effective_user_id,
                provider=adapter.provider_id,
                model=chosen_model,
                key_source="tenant",
                estimated_tokens=0,
                reserved_minor=0,
                consume_trial_unit=False,
                question_id=question_id,
                step=step,
            )
            try:
                resp = adapter.chat_completion(
                    byok["api_key"],
                    system_prompt,
                    user_prompt,
                    model=byok.get("model_override") or "",
                    temperature=temperature,
                    json_mode=json_mode,
                    max_output_tokens=bounded_max_tokens,
                    timeout_seconds=timeout_seconds,
                    request_id=request_id,
                    base_url=byok.get("base_url") or "",
                )
                settle_tenant_usage(
                    request_id=request_id,
                    input_tokens=resp.input_tokens,
                    output_tokens=resp.output_tokens,
                    cost_minor=0,
                    consume_trial_unit=False,
                )
                if req_ctx is not None:
                    req_ctx["tokens_used"] = int(req_ctx.get("tokens_used") or 0) + int(resp.input_tokens or 0) + int(resp.output_tokens or 0)
                return resp.text
            except ProviderCallError as exc:
                release_tenant_usage(
                    request_id=request_id,
                    final_status=classify_provider_failure(exc),
                )
                allow_fallback = bool(billing_row and billing_row.get("allow_platform_fallback"))
                if allow_fallback and exc.category in ("auth_error", "quota_exhausted", "rate_limit"):
                    return _execute_metered_platform_for_tenant(
                        tenant_id=effective_tenant_id,
                        user_id=effective_user_id,
                        billing_row=billing_row,
                        limits=limits,
                        key_source="platform_fallback",
                        req_ctx=req_ctx,
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        temperature=temperature,
                        json_mode=json_mode,
                        groq_model=groq_model,
                        max_output_tokens=bounded_max_tokens,
                        timeout_seconds=timeout_seconds,
                        request_id=str(uuid.uuid4()),
                    )
                raise RuntimeError(exc.safe_message) from exc
            except Exception:
                release_tenant_usage(request_id=request_id, final_status="failed")
                raise

        return _execute_metered_platform_for_tenant(
            tenant_id=effective_tenant_id,
            user_id=effective_user_id,
            billing_row=billing_row,
            limits=limits,
            key_source="platform",
            req_ctx=req_ctx,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=temperature,
            json_mode=json_mode,
            groq_model=groq_model,
            max_output_tokens=bounded_max_tokens,
            timeout_seconds=timeout_seconds,
            request_id=request_id,
        )

    # 2. Solo BYOK or Public Demo / Solo user platform call
    if workspace_scope == "solo" and effective_user_id:
        from services.ai_key_service import get_decrypted_user_ai_key

        solo_byok = None
        try:
            solo_byok = get_decrypted_user_ai_key(effective_user_id)
        except AIKeyCryptoError as exc:
            logger.warning(
                "Could not decrypt solo BYOK key for user_id=%s (%s).",
                effective_user_id,
                exc.__class__.__name__,
            )
            raise RuntimeError(
                "Stored API key could not be decrypted. Please re-save your API key."
            ) from exc
        if solo_byok and solo_byok.get("api_key") and solo_byok.get("provider"):
            adapter = get_provider_adapter(solo_byok["provider"])
            try:
                resp = adapter.chat_completion(
                    solo_byok["api_key"],
                    system_prompt,
                    user_prompt,
                    model=solo_byok.get("model_override") or "",
                    temperature=temperature,
                    json_mode=json_mode,
                    max_output_tokens=bounded_max_tokens,
                    timeout_seconds=timeout_seconds,
                    request_id=request_id,
                    base_url=solo_byok.get("base_url") or "",
                )
                if req_ctx is not None:
                    req_ctx["tokens_used"] = int(req_ctx.get("tokens_used") or 0) + int(resp.input_tokens or 0) + int(resp.output_tokens or 0)
                return resp.text
            except ProviderCallError as exc:
                raise RuntimeError(exc.safe_message) from exc

    question_id = (req_ctx or {}).get("question_id") or None
    step = (req_ctx or {}).get("step") or ("generate" if req_ctx is not None else None)
    solo_reserved = False
    demo_reserved = False
    defer_solo_trial = bool(
        req_ctx is not None
        and req_ctx.get("defer_trial_unit")
        and workspace_scope == "solo"
        and effective_user_id
    )
    acquired_solo_deferred_slot = False
    if defer_solo_trial:
        from services.billing_service import get_tenant_billing_summary

        solo_summary = get_tenant_billing_summary(
            None, user_id=effective_user_id, fail_closed=True
        )
        acquired_solo_deferred_slot = _acquire_deferred_trial_inflight(
            req_ctx,
            scope="solo",
            entity_id=effective_user_id,
            remaining=int(solo_summary.get("free_quota_remaining") or 0),
            error_code="solo_quota_exhausted",
            error_message="Your free Solo queries are exhausted. Add your own API key (BYOK) in Workspace & AI or create a company.",
        )
        solo_consume_trial = False
    else:
        solo_consume_trial = not bool((req_ctx or {}).get("trial_unit_consumed"))

    platform_pricing: dict[str, Any] = {}
    platform_est_minor = 0
    if workspace_scope in ("public_demo", "solo", "platform"):
        try:
            check_platform_caps(tenant_id=None, limits=limits, workspace_scope=workspace_scope)
            platform_model = groq_model or DEFAULT_GROQ_MODEL
            platform_pricing = get_model_pricing("groq", platform_model, strict=True)
            platform_est_tokens = max((len(system_prompt) + len(user_prompt)) // 4 + bounded_max_tokens, 1)
            platform_est_minor = estimate_reservation_minor(
                len(system_prompt) + len(user_prompt), bounded_max_tokens, platform_pricing, strict=True
            )
            if workspace_scope == "solo" and effective_user_id:
                res_solo = reserve_solo_usage(
                    request_id=request_id,
                    user_id=effective_user_id,
                    provider="groq",
                    model=platform_model,
                    limits=limits,
                    consume_trial_unit=solo_consume_trial,
                    question_id=question_id,
                    step=step,
                    estimated_tokens=platform_est_tokens,
                    reserved_minor=platform_est_minor,
                )
                solo_reserved = not bool(res_solo.get("untracked"))
            elif workspace_scope == "public_demo":
                res_demo = reserve_public_demo_usage(
                    request_id=request_id,
                    provider="groq",
                    model=platform_model,
                    limits=limits,
                    question_id=question_id,
                    step=step,
                    estimated_tokens=platform_est_tokens,
                    reserved_minor=platform_est_minor,
                )
                demo_reserved = not bool(res_demo.get("untracked"))
        except Exception:
            if acquired_solo_deferred_slot and req_ctx is not None:
                _release_deferred_trial_inflight(req_ctx, key=("solo", effective_user_id))
            raise

    try:
        resp = _call_platform_provider(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=temperature,
            json_mode=json_mode,
            groq_model=groq_model,
            max_output_tokens=bounded_max_tokens,
            timeout_seconds=timeout_seconds,
            request_id=request_id,
        )
        if workspace_scope == "solo" and effective_user_id and solo_reserved:
            actual_provider = (resp.provider or "").strip().lower() or "groq"
            actual_model = (resp.model or "").strip() or platform_model
            settlement_pricing = _resolve_settlement_pricing_and_update_event(
                request_id=request_id,
                reserved_provider="groq",
                reserved_model=platform_model,
                reserved_pricing=platform_pricing,
                actual_provider=actual_provider,
                actual_model=actual_model,
            )
            solo_actual_cost = resolve_actual_settlement_cost_minor(
                response_text=resp.text,
                input_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                pricing=settlement_pricing,
                reserved_minor=platform_est_minor,
            )
            settle_solo_usage(
                request_id=request_id,
                input_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                consume_trial_unit=solo_consume_trial,
                cost_minor=solo_actual_cost,
            )
            if req_ctx is not None:
                if defer_solo_trial:
                    req_ctx["_deferred_trial_pending"] = {
                        "scope": "solo",
                        "user_id": effective_user_id,
                        "provider": actual_provider,
                        "model": actual_model,
                        "question_id": question_id,
                    }
                else:
                    req_ctx["trial_unit_consumed"] = True
        elif workspace_scope == "public_demo" and demo_reserved:
            actual_provider = (resp.provider or "").strip().lower() or "groq"
            actual_model = (resp.model or "").strip() or platform_model
            settlement_pricing = _resolve_settlement_pricing_and_update_event(
                request_id=request_id,
                reserved_provider="groq",
                reserved_model=platform_model,
                reserved_pricing=platform_pricing,
                actual_provider=actual_provider,
                actual_model=actual_model,
            )
            demo_actual_cost = resolve_actual_settlement_cost_minor(
                response_text=resp.text,
                input_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                pricing=settlement_pricing,
                reserved_minor=platform_est_minor,
            )
            settle_public_demo_usage(
                request_id=request_id,
                input_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                cost_minor=demo_actual_cost,
            )
        elif workspace_scope in ("public_demo", "solo"):
            record_non_tenant_usage_event(
                request_id=request_id,
                user_id=effective_user_id,
                workspace_scope=workspace_scope,
                provider=resp.provider,
                model=resp.model,
                input_tokens=resp.input_tokens,
                output_tokens=resp.output_tokens,
                status="settled",
                question_id=question_id,
                step=step,
            )
        if req_ctx is not None:
            req_ctx["tokens_used"] = (
                int(req_ctx.get("tokens_used") or 0)
                + int(resp.input_tokens or 0)
                + int(resp.output_tokens or 0)
            )
        return resp.text
    except ProviderCallError as exc:
        if workspace_scope == "solo" and effective_user_id and solo_reserved:
            release_solo_usage(
                request_id=request_id,
                final_status=classify_provider_failure(exc),
            )
        elif workspace_scope == "public_demo" and demo_reserved:
            release_tenant_usage(
                request_id=request_id,
                final_status=classify_provider_failure(exc),
            )
        elif workspace_scope in ("public_demo", "solo"):
            record_non_tenant_usage_event(
                request_id=request_id,
                user_id=effective_user_id,
                workspace_scope=workspace_scope,
                provider="groq",
                model=groq_model or DEFAULT_GROQ_MODEL,
                input_tokens=0,
                output_tokens=0,
                status=classify_provider_failure(exc),
                question_id=question_id,
                step=step,
            )
        if acquired_solo_deferred_slot and req_ctx is not None:
            _release_deferred_trial_inflight(req_ctx, key=("solo", effective_user_id))
        raise RuntimeError(exc.safe_message) from exc
    except Exception:
        if workspace_scope == "solo" and effective_user_id and solo_reserved:
            release_solo_usage(request_id=request_id, final_status="failed")
        elif workspace_scope == "public_demo" and demo_reserved:
            release_tenant_usage(request_id=request_id, final_status="failed")
        if acquired_solo_deferred_slot and req_ctx is not None:
            _release_deferred_trial_inflight(req_ctx, key=("solo", effective_user_id))
        raise
