-- Block 5 / Milestone 3: Intelligent SQL Planning & Verification Agent
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Apply AFTER migrations/005_ai_provider_billing.sql.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Associate usage_events with a shared question_id and agent step
ALTER TABLE public.usage_events
    ADD COLUMN IF NOT EXISTS question_id text,
    ADD COLUMN IF NOT EXISTS step text
        CHECK (step IS NULL OR step IN ('plan', 'generate', 'review', 'repair'));

CREATE INDEX IF NOT EXISTS idx_usage_events_question_id
    ON public.usage_events (question_id, created_at)
    WHERE question_id IS NOT NULL;

-- 2. Per-tenant agent configuration (OFF by default)
CREATE TABLE IF NOT EXISTS public.tenant_agent_settings (
    tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    max_review_attempts integer NOT NULL DEFAULT 2 CHECK (max_review_attempts BETWEEN 0 AND 2),
    max_tool_calls integer NOT NULL DEFAULT 6 CHECK (max_tool_calls BETWEEN 1 AND 6),
    token_budget integer NOT NULL DEFAULT 8000 CHECK (token_budget >= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- 3. Agent execution observability records (no chain-of-thought or result rows)
CREATE TABLE IF NOT EXISTS public.agent_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    question_id text NOT NULL,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    status text NOT NULL
        CHECK (status IN ('ok', 'simplified', 'repaired', 'clarify', 'blocked', 'budget_exceeded', 'error')),
    verdict text NOT NULL DEFAULT 'ok'
        CHECK (verdict IN ('ok', 'simplify', 'incorrect', 'ambiguous', 'skipped')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    tool_calls integer NOT NULL DEFAULT 0 CHECK (tool_calls >= 0),
    token_usage integer NOT NULL DEFAULT 0 CHECK (token_usage >= 0),
    duration_ms integer NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agent_runs_tenant_created
    ON public.agent_runs (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_agent_runs_question_id
    ON public.agent_runs (question_id);

-- 4. Updated-at trigger for tenant_agent_settings
DROP TRIGGER IF EXISTS trg_tenant_agent_settings_updated_at ON public.tenant_agent_settings;
CREATE TRIGGER trg_tenant_agent_settings_updated_at
    BEFORE UPDATE ON public.tenant_agent_settings
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 5. Row Level Security (enabled, ZERO policies for anon or authenticated)
ALTER TABLE public.tenant_agent_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_runs ENABLE ROW LEVEL SECURITY;

-- 6. Strict privilege revocation from PUBLIC, anon, authenticated, and nl2sql_app
REVOKE ALL ON TABLE
    public.tenant_agent_settings,
    public.agent_runs
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE
            public.tenant_agent_settings,
            public.agent_runs
        FROM nl2sql_app;
    END IF;
END $$;

GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_agent_settings TO service_role;
GRANT SELECT, INSERT ON TABLE public.agent_runs TO service_role;
