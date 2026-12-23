-- Block 7 / Final Hardening: Atomic Global Daily Cap Enforcement (including in-flight reserved rows)
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Apply AFTER migrations/005_ai_provider_billing.sql, 006_sql_agent.sql, and 007_solo_uncertain_hardening.sql.

-- 1. Transaction-locked global daily cap helper for platform-funded reservations
CREATE OR REPLACE FUNCTION public._billing_reserve_global_cap(
    p_reserved_minor bigint
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_global_cap bigint := 500000;
    v_cap_text text;
    v_utc_day_start timestamptz;
    v_spent_today bigint := 0;
BEGIN
    IF p_reserved_minor IS NULL OR p_reserved_minor < 0 THEN
        RAISE EXCEPTION 'p_reserved_minor must be >= 0.' USING ERRCODE = '22023';
    END IF;

    -- Serialize platform-funded global-cap checks within the reservation transaction;
    -- automatically released on COMMIT or ROLLBACK, and never acquired by BYOK (tenant) calls.
    PERFORM pg_advisory_xact_lock(948271653);

    SELECT value INTO v_cap_text
    FROM public.platform_limits
    WHERE key = 'global_daily_cap_minor'
    LIMIT 1;

    IF v_cap_text IS NOT NULL AND btrim(v_cap_text) ~ '^[0-9]+$' THEN
        v_global_cap := btrim(v_cap_text)::bigint;
    END IF;

    IF v_global_cap <= 0 THEN
        RETURN true;
    END IF;

    v_utc_day_start := (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');

    SELECT COALESCE(SUM(
        CASE
            WHEN status = 'settled' THEN cost_minor
            WHEN status IN ('reserved', 'uncertain') THEN reserved_minor
            ELSE 0
        END
    ), 0)
    INTO v_spent_today
    FROM public.usage_events
    WHERE key_source IN ('platform', 'platform_fallback')
      AND status IN ('reserved', 'settled', 'uncertain')
      AND created_at >= v_utc_day_start;

    IF v_spent_today >= v_global_cap OR (v_spent_today + p_reserved_minor) > v_global_cap THEN
        RETURN false;
    END IF;

    RETURN true;
END;
$$;

-- 2. Enforce atomic global daily cap inside billing_reserve_usage (11-arg signature preserved)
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

    -- Acquire global-cap lock BEFORE tenant_billing row lock to maintain consistent lock ordering.
    IF p_key_source IN ('platform', 'platform_fallback') THEN
        IF NOT public._billing_reserve_global_cap(p_reserved_minor) THEN
            RETURN jsonb_build_object('allowed', false, 'reason', 'global_daily_cap');
        END IF;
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

-- 3. Enforce atomic global daily cap inside billing_reserve_solo_usage (11-arg signature preserved)
CREATE OR REPLACE FUNCTION public.billing_reserve_solo_usage(
    p_request_id text,
    p_user_id uuid,
    p_provider text,
    p_model text,
    p_default_quota integer DEFAULT 25,
    p_consume_trial_unit boolean DEFAULT true,
    p_question_id text DEFAULT NULL,
    p_step text DEFAULT NULL,
    p_estimated_tokens integer DEFAULT 0,
    p_reserved_minor bigint DEFAULT 0,
    p_uncertain_daily_cap integer DEFAULT 3
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_solo public.solo_usage%ROWTYPE;
    v_quota integer;
    v_uncertain_cap integer;
    v_pending_count integer := 0;
    v_uncertain_today integer := 0;
    v_utc_day_start timestamptz;
    v_clean_step text;
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'p_user_id cannot be null.' USING ERRCODE = '22023';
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

    v_quota := GREATEST(COALESCE(p_default_quota, 25), 0);
    v_uncertain_cap := GREATEST(COALESCE(p_uncertain_daily_cap, 3), 1);
    v_utc_day_start := (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');

    -- Acquire global-cap lock BEFORE solo_usage row lock to maintain consistent lock ordering.
    IF NOT public._billing_reserve_global_cap(p_reserved_minor) THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'reason', 'global_daily_cap'
        );
    END IF;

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

    SELECT COUNT(*) INTO v_uncertain_today
    FROM public.usage_events
    WHERE user_id = p_user_id
      AND workspace_scope = 'solo'
      AND status = 'uncertain'
      AND created_at >= v_utc_day_start;

    IF (v_uncertain_today + v_pending_count) >= v_uncertain_cap THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'reason', 'solo_uncertain_daily_cap',
            'uncertain_today', v_uncertain_today
        );
    END IF;

    IF COALESCE(p_consume_trial_unit, true)
       AND (v_solo.free_quota_used + v_pending_count) >= v_solo.free_quota_total THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'reason', 'solo_quota_exhausted',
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
        'platform', p_estimated_tokens, p_reserved_minor, 'reserved',
        NULLIF(btrim(COALESCE(p_question_id, '')), ''), v_clean_step
    );

    RETURN jsonb_build_object(
        'allowed', true,
        'used', v_solo.free_quota_used,
        'total', v_solo.free_quota_total
    );
END;
$$;

-- 4. Lock down EXECUTE permissions strictly to service_role (helper stays internal)
REVOKE ALL ON FUNCTION
    public._billing_reserve_global_cap(bigint),
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer)
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION
            public._billing_reserve_global_cap(bigint),
            public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
            public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer)
        FROM nl2sql_app;
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean, text, text),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer)
TO service_role;
