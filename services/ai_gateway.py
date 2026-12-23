"""Centralized AI Gateway — the ONLY module permitted to invoke AI providers."""

from __future__ import annotations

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
) -> str:
    """Route every LLM call through one central gateway (Groq default; Gemini gated)."""
    sync_llm_env_from_secrets()
    request_id = str(uuid.uuid4())

    # Direct BYOK/adapter override path (used by Milestone 2+ tenant BYOK & tests)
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
