-- Block 6 / Final Hardening: Solo Uncertain-Outcome Limits & Estimated Cost Tracking
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Apply AFTER migrations/005_ai_provider_billing.sql and migrations/006_sql_agent.sql.

INSERT INTO public.platform_limits (key, value)
VALUES ('uncertain_daily_cap_per_solo_user', '3')
ON CONFLICT (key) DO NOTHING;

-- 1. Upgrade billing_reserve_solo_usage with estimated cost + atomic per-user daily uncertain cap
DROP FUNCTION IF EXISTS public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text);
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

-- 2. Upgrade billing_settle_solo_usage to replace estimated reservation with actual cost_minor
DROP FUNCTION IF EXISTS public.billing_settle_solo_usage(text, integer, integer, boolean);
CREATE OR REPLACE FUNCTION public.billing_settle_solo_usage(
    p_request_id text,
    p_input_tokens integer,
    p_output_tokens integer,
    p_consume_trial_unit boolean DEFAULT true,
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

    IF COALESCE(p_consume_trial_unit, true) AND v_event.user_id IS NOT NULL THEN
        PERFORM 1 FROM public.solo_usage WHERE user_id = v_event.user_id FOR UPDATE;
        UPDATE public.solo_usage
        SET free_quota_used = free_quota_used + 1
        WHERE user_id = v_event.user_id;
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

REVOKE ALL ON FUNCTION
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer),
    public.billing_settle_solo_usage(text, integer, integer, boolean, bigint)
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION
            public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer),
            public.billing_settle_solo_usage(text, integer, integer, boolean, bigint)
        FROM nl2sql_app;
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean, text, text, integer, bigint, integer),
    public.billing_settle_solo_usage(text, integer, integer, boolean, bigint)
TO service_role;
