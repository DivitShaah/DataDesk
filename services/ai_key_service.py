"""Tenant BYOK AI key management (encrypted at rest, admin-only, pre-validated)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from services.ai_key_crypto import (
    AIKeyCryptoError,
    decrypt_ai_api_key,
    encrypt_ai_api_key,
    mask_api_key_last4,
)
from services.ai_providers import get_provider_adapter
from services.auth_service import write_audit_log
from services.supabase_client import create_service_client

logger = logging.getLogger(__name__)


class AIKeyAccessError(PermissionError):
    """Raised when a non-admin attempts to read or modify tenant AI key settings."""


class AIKeyValidationError(ValueError):
    """Raised when a tenant AI key fails validation or has invalid parameters."""


def _require_billing_admin(*, is_admin: bool, can_manage_billing: bool = False) -> None:
    if not (is_admin or can_manage_billing):
        raise AIKeyAccessError("Only Company Admins can manage tenant AI provider keys.")


def _masked_key_payload(row: dict[str, Any] | None) -> dict[str, Any]:
    if not row:
        return {
            "has_key": False,
            "provider": None,
            "model_override": "",
            "base_url": "",
            "last4": "",
            "masked_key": "",
            "validated_at": None,
            "key_version": None,
        }
    last4 = str(row.get("last4") or "")
    return {
        "has_key": True,
        "provider": str(row.get("provider") or ""),
        "model_override": str(row.get("model_override") or ""),
        "base_url": str(row.get("base_url") or ""),
        "last4": last4,
        "masked_key": mask_api_key_last4(last4),
        "validated_at": row.get("validated_at"),
        "key_version": row.get("key_version"),
    }


def get_tenant_ai_key_status(
    tenant_id: str,
    *,
    is_admin: bool,
    can_manage_billing: bool = False,
    service_client_factory=create_service_client,
) -> dict[str, Any]:
    """Return masked metadata for the tenant's active BYOK key (never the key itself)."""
    _require_billing_admin(is_admin=is_admin, can_manage_billing=can_manage_billing)
    if not tenant_id:
        raise AIKeyValidationError("Tenant context is required.")
    svc = service_client_factory()
    res = (
        svc.table("tenant_api_keys")
        .select("id,tenant_id,provider,model_override,base_url,last4,validated_at,key_version,created_at,revoked_at")
        .eq("tenant_id", tenant_id)
        .is_("revoked_at", "null")
        .order("created_at", desc=True)
        .limit(1)
        .execute()
    )
    rows = res.data or []
    return _masked_key_payload(rows[0] if rows else None)


def set_tenant_ai_key(
    tenant_id: str,
    *,
    user_id: str,
    user_email: str = "",
    role_name: str = "Company Admin",
    is_admin: bool,
    can_manage_billing: bool = False,
    provider: str,
    api_key: str,
    model_override: str = "",
    base_url: str = "",
    service_client_factory=create_service_client,
    adapter_resolver=get_provider_adapter,
) -> dict[str, Any]:
    """Validate a BYOK key with one test call, encrypt it, and save/replace it."""
    _require_billing_admin(is_admin=is_admin, can_manage_billing=can_manage_billing)
    if not tenant_id:
        raise AIKeyValidationError("Tenant context is required.")

    clean_provider = (provider or "").strip().lower()
    clean_key = (api_key or "").strip()
    clean_model = (model_override or "").strip()
    clean_base_url = (base_url or "").strip()

    try:
        adapter = adapter_resolver(clean_provider)
    except Exception as exc:
        raise AIKeyValidationError(str(exc)) from exc

    ok, msg = adapter.validate_key(
        clean_key,
        model=clean_model,
        base_url=clean_base_url,
    )
    if not ok:
        raise AIKeyValidationError(msg or "Your API key was rejected by the provider.")

    encrypted_secret, key_version, last4 = encrypt_ai_api_key(clean_key)
    now_iso = datetime.now(timezone.utc).isoformat()

    svc = service_client_factory()
    existing_res = (
        svc.table("tenant_api_keys")
        .select("id")
        .eq("tenant_id", tenant_id)
        .is_("revoked_at", "null")
        .execute()
    )
    had_existing = bool(existing_res.data)
    if had_existing:
        (
            svc.table("tenant_api_keys")
            .update({"revoked_at": now_iso})
            .eq("tenant_id", tenant_id)
            .is_("revoked_at", "null")
            .execute()
        )

    inserted = (
        svc.table("tenant_api_keys")
        .insert(
            {
                "tenant_id": tenant_id,
                "provider": adapter.provider_id,
                "model_override": clean_model,
                "base_url": clean_base_url,
                "encrypted_secret": encrypted_secret,
                "key_version": key_version,
                "last4": last4,
                "validated_at": now_iso,
                "created_by": user_id,
            }
        )
        .execute()
    )
    row = (inserted.data or [{}])[0]

    event_type = "api_key_replaced" if had_existing else "api_key_set"
    write_audit_log(
        event_type=event_type,
        email=user_email,
        user_id=user_id,
        tenant_id=tenant_id,
        actor_role=role_name,
        status="ok",
        detail=f"provider={adapter.provider_id} last4={last4} key_version={key_version}",
        service_client_factory=service_client_factory,
    )
    try:
        svc.table("tenant_billing").upsert(
            {"tenant_id": tenant_id, "billing_mode": "own_key"},
            on_conflict="tenant_id",
        ).execute()
    except Exception:
        pass

    return _masked_key_payload(row)


def delete_tenant_ai_key(
    tenant_id: str,
    *,
    user_id: str,
    user_email: str = "",
    role_name: str = "Company Admin",
    is_admin: bool,
    can_manage_billing: bool = False,
    service_client_factory=create_service_client,
) -> dict[str, Any]:
    """Revoke the tenant's active BYOK key and record an audit event without key material."""
    _require_billing_admin(is_admin=is_admin, can_manage_billing=can_manage_billing)
    if not tenant_id:
        raise AIKeyValidationError("Tenant context is required.")

    now_iso = datetime.now(timezone.utc).isoformat()
    svc = service_client_factory()
    existing_res = (
        svc.table("tenant_api_keys")
        .select("id,provider,last4")
        .eq("tenant_id", tenant_id)
        .is_("revoked_at", "null")
        .execute()
    )
    rows = existing_res.data or []
    if rows:
        (
            svc.table("tenant_api_keys")
            .update({"revoked_at": now_iso})
            .eq("tenant_id", tenant_id)
            .is_("revoked_at", "null")
            .execute()
        )
        first = rows[0]
        write_audit_log(
            event_type="api_key_deleted",
            email=user_email,
            user_id=user_id,
            tenant_id=tenant_id,
            actor_role=role_name,
            status="ok",
            detail=f"provider={first.get('provider', '')} last4={first.get('last4', '')}",
            service_client_factory=service_client_factory,
        )
        try:
            b_res = svc.table("tenant_billing").select("billing_mode,credits_balance_minor").eq("tenant_id", tenant_id).limit(1).execute()
            if b_res.data and b_res.data[0].get("billing_mode") == "own_key":
                next_mode = "credits" if int(b_res.data[0].get("credits_balance_minor") or 0) > 0 else "free_trial"
                svc.table("tenant_billing").update({"billing_mode": next_mode}).eq("tenant_id", tenant_id).execute()
        except Exception:
            pass
    return _masked_key_payload(None)


def get_decrypted_tenant_ai_key(
    tenant_id: str,
    *,
    service_client_factory=None,
) -> dict[str, str] | None:
    """Internal server-side only: decrypt the tenant's active BYOK key for AI gateway calls.

    Never expose the returned dictionary to HTTP responses, logs, or frontend JS.
    Returns None when no active key exists or before migration 005 is applied.
    """
    if not tenant_id:
        return None
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("tenant_api_keys")
            .select("provider,model_override,base_url,encrypted_secret,key_version")
            .eq("tenant_id", tenant_id)
            .is_("revoked_at", "null")
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
    except Exception:
        return None
    rows = res.data or []
    if not rows:
        return None
    row = rows[0]
    try:
        plaintext = decrypt_ai_api_key(
            str(row.get("encrypted_secret") or ""),
            key_version=int(row.get("key_version") or 1),
        )
    except AIKeyCryptoError as exc:
        logger.warning(
            "Failed to decrypt tenant AI key for tenant_id=%s (%s).",
            tenant_id,
            exc.__class__.__name__,
        )
        raise
    return {
        "provider": str(row.get("provider") or ""),
        "api_key": plaintext,
        "model_override": str(row.get("model_override") or ""),
        "base_url": str(row.get("base_url") or ""),
    }


def get_tenant_ai_display_status(
    tenant_id: str | None,
    *,
    service_client_factory=None,
) -> dict[str, str]:
    """Return non-secret AI provider status for any authenticated workspace user."""
    if not tenant_id:
        return {"mode": "platform", "provider": "groq"}
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("tenant_api_keys")
            .select("provider")
            .eq("tenant_id", tenant_id)
            .is_("revoked_at", "null")
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
        rows = res.data or []
        if rows:
            return {"mode": "own_key", "provider": str(rows[0].get("provider") or "")}
    except Exception:
        pass
    return {"mode": "platform", "provider": "groq"}


def _validate_and_encrypt_key(
    *,
    provider: str,
    api_key: str,
    model_override: str = "",
    base_url: str = "",
    adapter_resolver=get_provider_adapter,
) -> tuple[Any, str, str, str, int, str]:
    clean_provider = (provider or "").strip().lower()
    clean_key = (api_key or "").strip()
    clean_model = (model_override or "").strip()
    clean_base_url = (base_url or "").strip()
    try:
        adapter = adapter_resolver(clean_provider)
    except Exception as exc:
        raise AIKeyValidationError(str(exc)) from exc
    ok, msg = adapter.validate_key(clean_key, model=clean_model, base_url=clean_base_url)
    if not ok:
        raise AIKeyValidationError(msg or "Your API key was rejected by the provider.")
    encrypted_secret, key_version, last4 = encrypt_ai_api_key(clean_key)
    return adapter, clean_model, clean_base_url, encrypted_secret, key_version, last4


def get_user_ai_key_status(
    user_id: str,
    *,
    service_client_factory=create_service_client,
) -> dict[str, Any]:
    """Return masked metadata for a Solo user's active BYOK key (never the key itself)."""
    if not user_id:
        raise AIKeyValidationError("User context is required.")
    try:
        svc = service_client_factory()
        res = (
            svc.table("user_api_keys")
            .select("id,user_id,provider,model_override,base_url,last4,validated_at,key_version,created_at,revoked_at")
            .eq("user_id", user_id)
            .is_("revoked_at", "null")
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
        rows = res.data or []
        return _masked_key_payload(rows[0] if rows else None)
    except Exception:
        return _masked_key_payload(None)


def set_user_ai_key(
    user_id: str,
    *,
    user_email: str = "",
    provider: str,
    api_key: str,
    model_override: str = "",
    base_url: str = "",
    service_client_factory=create_service_client,
    adapter_resolver=get_provider_adapter,
) -> dict[str, Any]:
    """Validate, encrypt, and save/replace a Solo user's BYOK key."""
    if not user_id:
        raise AIKeyValidationError("User context is required.")
    adapter, clean_model, clean_base_url, encrypted_secret, key_version, last4 = _validate_and_encrypt_key(
        provider=provider,
        api_key=api_key,
        model_override=model_override,
        base_url=base_url,
        adapter_resolver=adapter_resolver,
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    svc = service_client_factory()
    existing_res = (
        svc.table("user_api_keys")
        .select("id")
        .eq("user_id", user_id)
        .is_("revoked_at", "null")
        .execute()
    )
    had_existing = bool(existing_res.data)
    if had_existing:
        (
            svc.table("user_api_keys")
            .update({"revoked_at": now_iso})
            .eq("user_id", user_id)
            .is_("revoked_at", "null")
            .execute()
        )
    inserted = (
        svc.table("user_api_keys")
        .insert(
            {
                "user_id": user_id,
                "provider": adapter.provider_id,
                "model_override": clean_model,
                "base_url": clean_base_url,
                "encrypted_secret": encrypted_secret,
                "key_version": key_version,
                "last4": last4,
                "validated_at": now_iso,
            }
        )
        .execute()
    )
    row = (inserted.data or [{}])[0]
    write_audit_log(
        event_type="solo_api_key_replaced" if had_existing else "solo_api_key_set",
        email=user_email,
        user_id=user_id,
        tenant_id=None,
        actor_role="user",
        status="ok",
        detail=f"provider={adapter.provider_id} last4={last4} key_version={key_version}",
        service_client_factory=service_client_factory,
    )
    return _masked_key_payload(row)


def delete_user_ai_key(
    user_id: str,
    *,
    user_email: str = "",
    service_client_factory=create_service_client,
) -> dict[str, Any]:
    """Revoke a Solo user's active BYOK key and record an audit event."""
    if not user_id:
        raise AIKeyValidationError("User context is required.")
    now_iso = datetime.now(timezone.utc).isoformat()
    svc = service_client_factory()
    existing_res = (
        svc.table("user_api_keys")
        .select("id,provider,last4")
        .eq("user_id", user_id)
        .is_("revoked_at", "null")
        .execute()
    )
    rows = existing_res.data or []
    if rows:
        (
            svc.table("user_api_keys")
            .update({"revoked_at": now_iso})
            .eq("user_id", user_id)
            .is_("revoked_at", "null")
            .execute()
        )
        first = rows[0]
        write_audit_log(
            event_type="solo_api_key_deleted",
            email=user_email,
            user_id=user_id,
            tenant_id=None,
            actor_role="user",
            status="ok",
            detail=f"provider={first.get('provider', '')} last4={first.get('last4', '')}",
            service_client_factory=service_client_factory,
        )
    return _masked_key_payload(None)


def get_decrypted_user_ai_key(
    user_id: str,
    *,
    service_client_factory=None,
) -> dict[str, str] | None:
    """Internal server-side only: decrypt a Solo user's active BYOK key."""
    if not user_id:
        return None
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("user_api_keys")
            .select("provider,model_override,base_url,encrypted_secret,key_version")
            .eq("user_id", user_id)
            .is_("revoked_at", "null")
            .order("created_at", desc=True)
            .limit(1)
            .execute()
        )
    except Exception:
        return None
    rows = res.data or []
    if not rows:
        return None
    row = rows[0]
    try:
        plaintext = decrypt_ai_api_key(
            str(row.get("encrypted_secret") or ""),
            key_version=int(row.get("key_version") or 1),
        )
    except AIKeyCryptoError as exc:
        logger.warning(
            "Failed to decrypt solo AI key for user_id=%s (%s).",
            user_id,
            exc.__class__.__name__,
        )
        raise
    return {
        "provider": str(row.get("provider") or ""),
        "api_key": plaintext,
        "model_override": str(row.get("model_override") or ""),
        "base_url": str(row.get("base_url") or ""),
    }
