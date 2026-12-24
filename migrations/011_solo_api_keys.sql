-- Solo user BYOK API keys (one active key per user + provider).
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Mirrors public.tenant_api_keys security posture from 005_ai_provider_billing.sql:
--   1. RLS enabled and forced with ZERO policies for anon or authenticated.
--   2. REVOKE ALL from PUBLIC, anon, authenticated, and nl2sql_app.
--   3. Accessed strictly server-side via service_role.

CREATE TABLE IF NOT EXISTS public.user_api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    provider text NOT NULL,
    model_override text NOT NULL DEFAULT '',
    base_url text NOT NULL DEFAULT '',
    encrypted_secret text NOT NULL,
    key_version integer NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    last4 text NOT NULL DEFAULT '',
    validated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_user_api_keys_user_active
    ON public.user_api_keys (user_id)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_user_api_keys_active_provider
    ON public.user_api_keys (user_id, provider)
    WHERE revoked_at IS NULL;

ALTER TABLE public.user_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_api_keys FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.user_api_keys FROM PUBLIC, anon, authenticated, nl2sql_app;
GRANT ALL ON TABLE public.user_api_keys TO service_role;
