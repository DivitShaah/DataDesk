"""Unified configuration lookup across process environment (.env) and Streamlit secrets."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping


def get_setting(key: str, default: str | None = None) -> str | None:
    """Return a non-empty string setting from os.environ or Streamlit secrets.

    Process environment variables take precedence so local `.env` files, CLI
    scripts, and automated tests behave consistently. When running on Streamlit
    Community Cloud, `st.secrets` is checked as a fallback without exposing
    or crashing when Streamlit is not initialized.
    """
    env_val = os.environ.get(key)
    if env_val is not None:
        stripped = str(env_val).strip()
        if stripped:
            return stripped

    if "streamlit" in sys.modules:
        try:
            import streamlit as st

            secrets = getattr(st, "secrets", None)
            if isinstance(secrets, Mapping) and key in secrets:
                secret_val = secrets[key]
                if secret_val is not None:
                    stripped = str(secret_val).strip()
                    if stripped:
                        return stripped
        except Exception:
            # Running outside Streamlit or without a secrets.toml file is expected.
            pass

    return default


def sync_llm_env_from_secrets() -> None:
    """Populate GEMINI_API_KEY, GEMINI_MODEL, and GROQ_API_KEY in os.environ if unset."""
    for env_key in ("GEMINI_API_KEY", "GEMINI_MODEL", "GROQ_API_KEY"):
        if not (os.environ.get(env_key) or "").strip():
            val = get_setting(env_key)
            if val:
                os.environ[env_key] = val.strip()


def sync_groq_env_from_secrets() -> None:
    """Backwards-compatible alias for sync_llm_env_from_secrets."""
    sync_llm_env_from_secrets()


def has_llm_api_key() -> bool:
    """Return True when GROQ_API_KEY is set, or GEMINI_API_KEY when Gemini fallback is enabled."""
    sync_llm_env_from_secrets()
    if (os.environ.get("GROQ_API_KEY") or "").strip():
        return True
    gemini_enabled = (
        (get_setting("ENABLE_GEMINI_FALLBACK") or os.environ.get("ENABLE_GEMINI_FALLBACK") or "0")
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    return bool(gemini_enabled and (os.environ.get("GEMINI_API_KEY") or "").strip())


def is_supabase_auth_configured() -> bool:
    """Return True when Supabase URL and anon key are configured."""
    return bool(get_setting("SUPABASE_URL") and get_setting("SUPABASE_ANON_KEY"))


def is_supabase_admin_configured() -> bool:
    """Return True when Supabase service-role client credentials are configured."""
    return bool(
        get_setting("SUPABASE_URL") and get_setting("SUPABASE_SERVICE_ROLE_KEY")
    )
