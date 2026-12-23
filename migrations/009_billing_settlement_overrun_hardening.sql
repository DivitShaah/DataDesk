-- Block 8 / Final Closure: Public Demo Atomic Global-Cap & Daily-Cap Reservation/Settlement
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Apply AFTER migrations/005_ai_provider_billing.sql, 006_sql_agent.sql, 007_solo_uncertain_hardening.sql, and 008_global_billing_cap_hardening.sql.

-- 1. Atomic Public Demo reservation (enforces global_daily_cap_minor + public_demo_daily_cap)
CREATE OR REPLACE FUNCTION public.billing_reserve_public_demo_usage(
    p_request_id text,
    p_provider text,
    p_model text,
    p_demo_daily_cap integer DEFAULT 200,
    p_question_id text DEFAULT NULL,
    p_step text DEFAULT NULL,
    p_estimated_tokens integer DEFAULT 0,
    p_reserved_minor bigint DEFAULT 0
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_demo_cap integer;
    v_demo_today integer := 0;
    v_utc_day_start timestamptz;
    v_clean_step text;
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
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

    v_demo_cap := GREATEST(COALESCE(p_demo_daily_cap, 200), 0);
    v_utc_day_start := (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC');

    -- Acquires pg_advisory_xact_lock(948271653) and enforces global_daily_cap_minor.
    IF NOT public._billing_reserve_global_cap(p_reserved_minor) THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'reason', 'global_daily_cap'
        );
    END IF;

    IF v_demo_cap > 0 THEN
        SELECT COUNT(*) INTO v_demo_today
        FROM public.usage_events
        WHERE workspace_scope = 'public_demo'
          AND status IN ('reserved', 'settled', 'uncertain')
          AND created_at >= v_utc_day_start;

        IF v_demo_today >= v_demo_cap THEN
            RETURN jsonb_build_object(
                'allowed', false,
                'reason', 'public_demo_daily_cap',
                'used', v_demo_today,
                'total', v_demo_cap
            );
        END IF;
    END IF;

    INSERT INTO public.usage_events (
        request_id, tenant_id, user_id, workspace_scope,
        provider, model, key_source,
        estimated_tokens, reserved_minor, status,
        question_id, step
    )
    VALUES (
        btrim(p_request_id), NULL, NULL, 'public_demo',
        COALESCE(NULLIF(btrim(p_provider), ''), 'groq'),
        COALESCE(NULLIF(btrim(p_model), ''), 'llama-3.3-70b-versatile'),
        'platform', p_estimated_tokens, p_reserved_minor, 'reserved',
        NULLIF(btrim(COALESCE(p_question_id, '')), ''), v_clean_step
    );

    RETURN jsonb_build_object('allowed', true);
END;
$$;

-- 2. Atomic Public Demo settlement (records full actual cost_minor, replacing reserved_minor)
CREATE OR REPLACE FUNCTION public.billing_settle_public_demo_usage(
    p_request_id text,
    p_input_tokens integer,
    p_output_tokens integer,
    p_cost_minor bigint DEFAULT 0
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_event public.usage_events%ROWTYPE;
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_cost_minor IS NULL OR p_cost_minor < 0 THEN
        RAISE EXCEPTION 'p_cost_minor must be >= 0.' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_event
    FROM public.usage_events
    WHERE request_id = btrim(p_request_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('settled', false, 'reason', 'event_not_found');
    END IF;
    IF v_event.status <> 'reserved' THEN
        RETURN jsonb_build_object('settled', false, 'reason', 'already_finalized', 'status', v_event.status);
    END IF;

    UPDATE public.usage_events
    SET
        input_tokens = GREATEST(COALESCE(p_input_tokens, 0), 0),
        output_tokens = GREATEST(COALESCE(p_output_tokens, 0), 0),
        cost_minor = p_cost_minor,
        status = 'settled'
    WHERE id = v_event.id;

    RETURN jsonb_build_object('settled', true, 'event_id', v_event.id);
END;
$$;

-- 3. Lock down EXECUTE permissions strictly to service_role
REVOKE ALL ON FUNCTION
    public.billing_reserve_public_demo_usage(text, text, text, integer, text, text, integer, bigint),
    public.billing_settle_public_demo_usage(text, integer, integer, bigint)
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION
            public.billing_reserve_public_demo_usage(text, text, text, integer, text, text, integer, bigint),
            public.billing_settle_public_demo_usage(text, integer, integer, bigint)
        FROM nl2sql_app;
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION
    public.billing_reserve_public_demo_usage(text, text, text, integer, text, text, integer, bigint),
    public.billing_settle_public_demo_usage(text, integer, integer, bigint)
TO service_role;
