-- Migration 010: Table-only server-side pending tenant onboarding with lease-based claim recovery
-- Stores create_company / join_company intent strictly under service_role until email is verified.

CREATE TABLE IF NOT EXISTS public.pending_tenant_onboarding (
    user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    mode text NOT NULL CHECK (mode IN ('create_company', 'join_company')),
    company_name text NOT NULL DEFAULT '',
    company_slug text NOT NULL DEFAULT '',
    invite_code text NOT NULL DEFAULT '',
    email text NOT NULL DEFAULT '',
    claim_token text,
    claimed_at timestamptz,
    claim_expires_at timestamptz,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pending_tenant_onboarding_expires
    ON public.pending_tenant_onboarding (expires_at);

DROP TRIGGER IF EXISTS trg_pending_tenant_onboarding_updated_at ON public.pending_tenant_onboarding;
CREATE TRIGGER trg_pending_tenant_onboarding_updated_at
    BEFORE UPDATE ON public.pending_tenant_onboarding
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

ALTER TABLE public.pending_tenant_onboarding ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.pending_tenant_onboarding FORCE ROW LEVEL SECURITY;

REVOKE ALL ON public.pending_tenant_onboarding FROM PUBLIC, anon, authenticated;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON public.pending_tenant_onboarding FROM nl2sql_app;
    END IF;
END
$$;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.pending_tenant_onboarding TO service_role;
