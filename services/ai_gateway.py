"""Centralized AI Gateway — the ONLY module permitted to invoke AI providers."""

from __future__ import annotations

import contextvars
import logging
import os
import uuid
from typing import Any

from services.ai_key_crypto import redact_secrets
from services.ai_providers import (
    GeminiAdapter,
    GroqAdapter,
    ProviderCallError,
    ProviderResponse,
    get_provider_adapter,
)
from services.config import get_setting, sync_llm_env_from_secrets

logger = logging.getLogger(__name__)

DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_OUTPUT_TOKENS = 1500

_AI_TENANT_ID: contextvars.ContextVar[str] = contextvars.ContextVar("_AI_TENANT_ID", default="")


def set_ai_tenant_context(tenant_id: str | None) -> contextvars.Token[str]:
    """Bind the server-resolved tenant_id for centralized gateway BYOK resolution."""
    return _AI_TENANT_ID.set(tenant_id or "")


def reset_ai_tenant_context(token: contextvars.Token[str]) -> None:
    """Restore the previous tenant context after a request completes."""
    _AI_TENANT_ID.reset(token)


def is_gemini_fallback_enabled() -> bool:
    """Return True only when ENABLE_GEMINI_FALLBACK is explicitly enabled."""
    val = (get_setting("ENABLE_GEMINI_FALLBACK") or os.environ.get("ENABLE_GEMINI_FALLBACK") or "0").strip().lower()
    return val in ("1", "true", "yes", "on")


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
    """Route every LLM call through one central gateway (BYOK if active, else Groq default)."""
    sync_llm_env_from_secrets()
    request_id = str(uuid.uuid4())

    # Direct BYOK/adapter override path
    if api_key_override and provider_override:
        adapter = get_provider_adapter(provider_override)
        resp = adapter.chat_completion(
            api_key_override,
            system_prompt,
            user_prompt,
            model=model_override,
            temperature=temperature,
            json_mode=json_mode,
            max_output_tokens=max_output_tokens,
            timeout_seconds=timeout_seconds,
            request_id=request_id,
            base_url=base_url_override,
        )
        return resp.text

    # Tenant BYOK resolution (server-side only from encrypted tenant_api_keys)
    effective_tenant_id = tenant_id if tenant_id is not None else _AI_TENANT_ID.get()
    if effective_tenant_id:
        from services.ai_key_service import get_decrypted_tenant_ai_key

        byok = get_decrypted_tenant_ai_key(effective_tenant_id)
        if byok and byok.get("api_key") and byok.get("provider"):
            adapter = get_provider_adapter(byok["provider"])
            resp = adapter.chat_completion(
                byok["api_key"],
                system_prompt,
                user_prompt,
                model=byok.get("model_override") or "",
                temperature=temperature,
                json_mode=json_mode,
                max_output_tokens=max_output_tokens,
                timeout_seconds=timeout_seconds,
                request_id=request_id,
                base_url=byok.get("base_url") or "",
            )
            return resp.text

    # Platform path: Groq default
    groq_key = (os.environ.get("GROQ_API_KEY") or get_setting("GROQ_API_KEY") or "").strip()
    if groq_key:
        try:
            resp: ProviderResponse = GroqAdapter().chat_completion(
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
                return resp.text
        except ProviderCallError as exc:
            logger.warning("Platform Groq call failed (%s): %s", exc.category, redact_secrets(exc.safe_message))
            if not is_gemini_fallback_enabled():
                raise RuntimeError(exc.safe_message) from exc
        except Exception as exc:
            logger.warning("Platform Groq call failed: %s", exc.__class__.__name__)
            if not is_gemini_fallback_enabled():
                raise RuntimeError("AI query generation failed.") from exc

    # Optional Gemini fallback — strictly disabled unless ENABLE_GEMINI_FALLBACK=1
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
                return resp.text

    if not groq_key:
        raise RuntimeError("GROQ_API_KEY is not configured.")
    raise RuntimeError("AI query generation failed.")
