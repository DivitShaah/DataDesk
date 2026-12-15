"""Supabase client factories separated into anon (Auth) and service-role (server-only)."""

from __future__ import annotations

from typing import Any

from services.config import get_setting


class SupabaseConfigError(RuntimeError):
    """Raised when required Supabase Auth or service-role configuration is missing."""


def create_anon_client() -> Any:
    """Create a Supabase client using SUPABASE_URL and SUPABASE_ANON_KEY."""
    url = get_setting("SUPABASE_URL")
    anon_key = get_setting("SUPABASE_ANON_KEY")
    if not url or not anon_key:
        raise SupabaseConfigError(
            "SUPABASE_URL and SUPABASE_ANON_KEY must be configured."
        )
    from supabase import create_client

    return create_client(url, anon_key)


def create_service_client() -> Any:
    """Create a server-only Supabase client using SUPABASE_SERVICE_ROLE_KEY.

    SECURITY: Never expose SUPABASE_SERVICE_ROLE_KEY or this client's raw credentials
    to Streamlit widgets, browser state, URLs, or logs.
    """
    url = get_setting("SUPABASE_URL")
    service_key = get_setting("SUPABASE_SERVICE_ROLE_KEY")
    if not url or not service_key:
        raise SupabaseConfigError(
            "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured."
        )
    from supabase import create_client

    return create_client(url, service_key)
