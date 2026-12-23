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

-- 7. Upgrade reservation RPCs to persist question_id and step cleanly
DROP FUNCTION IF EXISTS public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean);
CREATE OR REPLACE FUNCTION public.billing_reserve_usage(
    p_request_id text,
    p_tenant_id uuid,
    p_user_id uuid,
    p_provider text,
    p_model text,
    p_key_source text,
    p_estimated_tokens integer,
    p_reserved_minor bigint,
    p_consume_trial_unit boolean DEFAULT true,
    p_question_id text DEFAULT NULL,
    p_step text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_billing public.tenant_billing%ROWTYPE;
    v_event_id uuid;
    v_pending_count integer := 0;
    v_pending_reserved bigint := 0;
    v_clean_step text;
BEGIN
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'p_tenant_id cannot be null.' USING ERRCODE = '22023';
    END IF;
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF NULLIF(btrim(p_provider), '') IS NULL OR NULLIF(btrim(p_model), '') IS NULL THEN
        RAISE EXCEPTION 'p_provider and p_model cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_key_source IS NULL OR p_key_source NOT IN ('platform', 'tenant', 'platform_fallback') THEN
        RAISE EXCEPTION 'Invalid p_key_source: %', p_key_source USING ERRCODE = '22023';
    END IF;
    IF p_estimated_tokens IS NULL OR p_estimated_tokens < 0 THEN
        RAISE EXCEPTION 'p_estimated_tokens must be >= 0.' USING ERRCODE = '22023';
    END IF;
    IF p_reserved_minor IS NULL OR p_reserved_minor < 0 THEN
        RAISE EXCEPTION 'p_reserved_minor must be >= 0.' USING ERRCODE = '22023';
    END IF;
    v_clean_step := NULLIF(btrim(COALESCE(p_step, '')), '');
    IF v_clean_step IS NOT NULL AND v_clean_step NOT IN ('plan', 'generate', 'review', 'repair') THEN
        RAISE EXCEPTION 'Invalid p_step: %', v_clean_step USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_billing
    FROM public.tenant_billing
    WHERE tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        INSERT INTO public.tenant_billing (tenant_id, billing_mode, free_quota_total, free_quota_used)
        VALUES (p_tenant_id, 'free_trial', 50, 0)
        ON CONFLICT (tenant_id) DO NOTHING;

        SELECT * INTO v_billing
        FROM public.tenant_billing
        WHERE tenant_id = p_tenant_id
        FOR UPDATE;
    END IF;

    IF p_key_source IN ('platform', 'platform_fallback') THEN
        SELECT
            COUNT(*),
            COALESCE(SUM(reserved_minor), 0)
        INTO v_pending_count, v_pending_reserved
        FROM public.usage_events
        WHERE tenant_id = p_tenant_id
          AND status = 'reserved'
          AND key_source IN ('platform', 'platform_fallback');

        IF v_billing.billing_mode = 'free_trial' THEN
            IF COALESCE(p_consume_trial_unit, true)
               AND (v_billing.free_quota_used + v_pending_count) >= v_billing.free_quota_total THEN
                RETURN jsonb_build_object('allowed', false, 'reason', 'free_quota_exhausted');
            END IF;
        ELSIF v_billing.billing_mode = 'credits' OR p_key_source = 'platform_fallback' THEN
            IF p_key_source = 'platform_fallback'
               AND (v_billing.free_quota_used + v_pending_count) < v_billing.free_quota_total THEN
                NULL;
            ELSIF (v_billing.credits_balance_minor - v_pending_reserved) < GREATEST(p_reserved_minor, 1) THEN
                RETURN jsonb_build_object('allowed', false, 'reason', 'insufficient_credits');
            END IF;
        END IF;
    END IF;

    INSERT INTO public.usage_events (
        request_id, tenant_id, user_id, workspace_scope,
        provider, model, key_source,
        estimated_tokens, reserved_minor, status,
        question_id, step
    )
    VALUES (
        btrim(p_request_id), p_tenant_id, p_user_id, 'tenant',
        btrim(p_provider), btrim(p_model), p_key_source,
        p_estimated_tokens, p_reserved_minor, 'reserved',
        NULLIF(btrim(COALESCE(p_question_id, '')), ''), v_clean_step
    )
    RETURNING id INTO v_event_id;

    RETURN jsonb_build_object(
        'allowed', true,
        'event_id', v_event_id,
        'billing_mode', v_billing.billing_mode
    );
END;
$$;

DROP FUNCTION IF EXISTS public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean);
CREATE OR REPLACE FUNCTION public.billing_reserve_solo_usage(
    p_request_id text,
    p_user_id uuid,
    p_provider text,
    p_model text,
    p_default_quota integer DEFAULT 25,
    p_consume_trial_unit boolean DEFAULT true,
    p_question_id text DEFAULT NULL,
    p_step text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_solo public.solo_usage%ROWTYPE;
    v_quota integer;
    v_pending_count integer := 0;
    v_clean_step text;
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'p_user_id cannot be null.' USING ERRCODE = '22023';
    END IF;
    v_clean_step := NULLIF(btrim(COALESCE(p_step, '')), '');
    IF v_clean_step IS NOT NULL AND v_clean_step NOT IN ('plan', 'generate', 'review', 'repair') THEN
        RAISE EXCEPTION 'Invalid p_step: %', v_clean_step USING ERRCODE = '22023';
    END IF;
    v_quota := GREATEST(COALESCE(p_default_quota, 25), 0);

    SELECT * INTO v_solo
    FROM public.solo_usage
    WHERE user_id = p_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        INSERT INTO public.solo_usage (user_id, free_quota_total, free_quota_used)
        VALUES (p_user_id, v_quota, 0)
        ON CONFLICT (user_id) DO NOTHING;

        SELECT * INTO v_solo
        FROM public.solo_usage
        WHERE user_id = p_user_id
        FOR UPDATE;
    END IF;

    SELECT COUNT(*) INTO v_pending_count
    FROM public.usage_events
    WHERE user_id = p_user_id
      AND workspace_scope = 'solo'
      AND status = 'reserved';

    IF COALESCE(p_consume_trial_unit, true)
       AND (v_solo.free_quota_used + v_pending_count) >= v_solo.free_quota_total THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'used', v_solo.free_quota_used,
            'total', v_solo.free_quota_total
        );
    END IF;

    INSERT INTO public.usage_events (
        request_id, tenant_id, user_id, workspace_scope,
        provider, model, key_source,
        estimated_tokens, reserved_minor, status,
        question_id, step
    )
    VALUES (
        btrim(p_request_id), NULL, p_user_id, 'solo',
        COALESCE(NULLIF(btrim(p_provider), ''), 'groq'),
        COALESCE(NULLIF(btrim(p_model), ''), 'llama-3.3-70b-versatile'),
        'platform', 0, 0, 'reserved',
        NULLIF(btrim(COALESCE(p_question_id, '')), ''), v_clean_step
    );

    RETURN jsonb_build_object(
        'allowed', true,
        'used', v_solo.free_quota_used,
        'total', v_solo.free_quota_total
    );
END;
$$;

REVOKE ALL ON FUNCTION
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text)
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION
            public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
            public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text)
        FROM nl2sql_app;
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text)
TO service_role;
