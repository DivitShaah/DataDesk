-- Block 4 / Milestone 1: AI Provider Options (BYOK) & Usage Billing
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.
-- Places all billing/key tables in `public` (consistent with 002/003) with:
--   1. RLS enabled and ZERO policies for `anon` or `authenticated`.
--   2. REVOKE ALL from PUBLIC, anon, authenticated, and nl2sql_app on every table.
--   3. SECURITY DEFINER transactional RPCs with fixed search_path = public, pg_temp,
--      EXECUTE revoked from PUBLIC, anon, authenticated, nl2sql_app and granted ONLY to service_role.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Add billing permission flag to tenant_roles (granted to system admin roles)
ALTER TABLE public.tenant_roles
    ADD COLUMN IF NOT EXISTS can_manage_billing boolean NOT NULL DEFAULT false;

UPDATE public.tenant_roles
SET can_manage_billing = true
WHERE is_admin = true AND can_manage_billing = false;

-- 2. Per-tenant billing mode, free allowance, cached credit balance, limits
CREATE TABLE IF NOT EXISTS public.tenant_billing (
    tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id) ON DELETE CASCADE,
    billing_mode text NOT NULL DEFAULT 'free_trial'
        CHECK (billing_mode IN ('own_key', 'free_trial', 'credits')),
    free_quota_total integer NOT NULL DEFAULT 50 CHECK (free_quota_total >= 0),
    free_quota_used integer NOT NULL DEFAULT 0 CHECK (free_quota_used >= 0),
    credits_balance_minor bigint NOT NULL DEFAULT 0 CHECK (credits_balance_minor >= 0),
    monthly_spend_limit_minor bigint
        CHECK (monthly_spend_limit_minor IS NULL OR monthly_spend_limit_minor >= 0),
    allow_platform_fallback boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Backfill existing tenants to free_trial (50 queries) without touching existing data
INSERT INTO public.tenant_billing (tenant_id, billing_mode, free_quota_total, free_quota_used)
SELECT id, 'free_trial', 50, 0
FROM public.tenants
ON CONFLICT (tenant_id) DO NOTHING;

-- 3. Encrypted tenant BYOK API keys (one active key per tenant + provider)
CREATE TABLE IF NOT EXISTS public.tenant_api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    provider text NOT NULL,
    model_override text NOT NULL DEFAULT '',
    base_url text NOT NULL DEFAULT '',
    encrypted_secret text NOT NULL,
    key_version integer NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    last4 text NOT NULL DEFAULT '',
    validated_at timestamptz,
    created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_tenant_active
    ON public.tenant_api_keys (tenant_id)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_api_keys_active_provider
    ON public.tenant_api_keys (tenant_id, provider)
    WHERE revoked_at IS NULL;

-- 4. Append-only / state-transition-guarded usage events
CREATE TABLE IF NOT EXISTS public.usage_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id text NOT NULL,
    tenant_id uuid REFERENCES public.tenants(id) ON DELETE CASCADE,
    user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    workspace_scope text NOT NULL DEFAULT 'tenant'
        CHECK (workspace_scope IN ('tenant', 'solo', 'public_demo')),
    provider text NOT NULL,
    model text NOT NULL,
    key_source text NOT NULL
        CHECK (key_source IN ('platform', 'tenant', 'platform_fallback')),
    input_tokens integer NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens integer NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    estimated_tokens integer NOT NULL DEFAULT 0 CHECK (estimated_tokens >= 0),
    reserved_minor bigint NOT NULL DEFAULT 0 CHECK (reserved_minor >= 0),
    cost_minor bigint NOT NULL DEFAULT 0 CHECK (cost_minor >= 0),
    status text NOT NULL
        CHECK (status IN ('reserved', 'settled', 'released', 'failed', 'uncertain', 'blocked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Automatic retries after a timeout are disabled (max_retries=0) until attempt-level
-- billing semantics are designed; therefore request_id remains globally unique.
CREATE UNIQUE INDEX IF NOT EXISTS uq_usage_events_request_id
    ON public.usage_events (request_id);

CREATE INDEX IF NOT EXISTS idx_usage_events_tenant_created
    ON public.usage_events (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_usage_events_scope_created
    ON public.usage_events (workspace_scope, created_at DESC);

-- 5. Append-only credit ledger (source of truth for prepaid credits)
CREATE TABLE IF NOT EXISTS public.credit_ledger (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    entry_type text NOT NULL
        CHECK (entry_type IN ('topup', 'usage', 'adjustment', 'refund')),
    amount_minor bigint NOT NULL,
    balance_after_minor bigint NOT NULL CHECK (balance_after_minor >= 0),
    reference text NOT NULL DEFAULT '',
    created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_credit_ledger_tenant_created
    ON public.credit_ledger (tenant_id, created_at DESC);

-- 6. Configurable model pricing & platform margin (minor units, e.g. 1/10000 USD or cents)
CREATE TABLE IF NOT EXISTS public.model_pricing (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider text NOT NULL,
    model text NOT NULL,
    input_price_per_1k_minor bigint NOT NULL CHECK (input_price_per_1k_minor >= 0),
    output_price_per_1k_minor bigint NOT NULL CHECK (output_price_per_1k_minor >= 0),
    margin_bps integer NOT NULL DEFAULT 2000 CHECK (margin_bps >= 0),
    active boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, model)
);

INSERT INTO public.model_pricing (provider, model, input_price_per_1k_minor, output_price_per_1k_minor, margin_bps, active)
VALUES
    ('groq', 'llama-3.3-70b-versatile', 6, 8, 2000, true),
    ('groq', 'llama-3.1-8b-instant', 1, 1, 2000, true)
ON CONFLICT (provider, model) DO NOTHING;

-- 7. Platform-wide limits & kill switch
CREATE TABLE IF NOT EXISTS public.platform_limits (
    key text PRIMARY KEY,
    value text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.platform_limits (key, value)
VALUES
    ('platform_kill_switch', 'false'),
    ('global_daily_cap_minor', '500000'),
    ('uncertain_daily_cap_per_tenant', '10'),
    ('public_demo_daily_cap', '200'),
    ('solo_free_quota_total', '25'),
    ('default_tenant_free_quota', '50'),
    ('max_prompt_chars', '24000'),
    ('max_output_tokens', '1500')
ON CONFLICT (key) DO NOTHING;

-- 8. In-app spending threshold alerts (50%, 80%, 100%)
CREATE TABLE IF NOT EXISTS public.usage_alerts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    threshold integer NOT NULL CHECK (threshold IN (50, 80, 100)),
    period text NOT NULL,
    triggered_at timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    UNIQUE (tenant_id, threshold, period)
);

-- 9. Solo-user free-allowance tracking (25 free queries per user_id; no BYOK/credits in v1)
CREATE TABLE IF NOT EXISTS public.solo_usage (
    user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    free_quota_total integer NOT NULL DEFAULT 25 CHECK (free_quota_total >= 0),
    free_quota_used integer NOT NULL DEFAULT 0 CHECK (free_quota_used >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- 10. Updated-at triggers
DROP TRIGGER IF EXISTS trg_tenant_billing_updated_at ON public.tenant_billing;
CREATE TRIGGER trg_tenant_billing_updated_at
    BEFORE UPDATE ON public.tenant_billing
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_usage_events_updated_at ON public.usage_events;
CREATE TRIGGER trg_usage_events_updated_at
    BEFORE UPDATE ON public.usage_events
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_model_pricing_updated_at ON public.model_pricing;
CREATE TRIGGER trg_model_pricing_updated_at
    BEFORE UPDATE ON public.model_pricing
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_platform_limits_updated_at ON public.platform_limits;
CREATE TRIGGER trg_platform_limits_updated_at
    BEFORE UPDATE ON public.platform_limits
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_solo_usage_updated_at ON public.solo_usage;
CREATE TRIGGER trg_solo_usage_updated_at
    BEFORE UPDATE ON public.solo_usage
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 11. Append-only & transition integrity triggers
CREATE OR REPLACE FUNCTION public.prevent_credit_ledger_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'credit_ledger is append-only; % is not allowed.', TG_OP
        USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_credit_ledger_no_update ON public.credit_ledger;
CREATE TRIGGER trg_credit_ledger_no_update
    BEFORE UPDATE ON public.credit_ledger
    FOR EACH ROW EXECUTE FUNCTION public.prevent_credit_ledger_mutation();

DROP TRIGGER IF EXISTS trg_credit_ledger_no_delete ON public.credit_ledger;
CREATE TRIGGER trg_credit_ledger_no_delete
    BEFORE DELETE ON public.credit_ledger
    FOR EACH ROW EXECUTE FUNCTION public.prevent_credit_ledger_mutation();

DROP TRIGGER IF EXISTS trg_credit_ledger_no_truncate ON public.credit_ledger;
CREATE TRIGGER trg_credit_ledger_no_truncate
    BEFORE TRUNCATE ON public.credit_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_credit_ledger_mutation();

CREATE OR REPLACE FUNCTION public.guard_usage_events_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'usage_events cannot be deleted or truncated.'
            USING ERRCODE = '42501';
    END IF;
    IF OLD.status <> 'reserved' THEN
        RAISE EXCEPTION 'usage_events status % is terminal and cannot transition to %.', OLD.status, NEW.status
            USING ERRCODE = '22023';
    END IF;
    IF NEW.status NOT IN ('settled', 'released', 'failed', 'uncertain') THEN
        RAISE EXCEPTION 'Invalid usage_events transition from reserved to %.', NEW.status
            USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_usage_events_guard_update ON public.usage_events;
CREATE TRIGGER trg_usage_events_guard_update
    BEFORE UPDATE ON public.usage_events
    FOR EACH ROW EXECUTE FUNCTION public.guard_usage_events_mutation();

DROP TRIGGER IF EXISTS trg_usage_events_no_delete ON public.usage_events;
CREATE TRIGGER trg_usage_events_no_delete
    BEFORE DELETE ON public.usage_events
    FOR EACH ROW EXECUTE FUNCTION public.guard_usage_events_mutation();

DROP TRIGGER IF EXISTS trg_usage_events_no_truncate ON public.usage_events;
CREATE TRIGGER trg_usage_events_no_truncate
    BEFORE TRUNCATE ON public.usage_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.guard_usage_events_mutation();

-- 12. Transactional row-locked reservation, settlement, release, and credit ledger RPCs
CREATE OR REPLACE FUNCTION public.billing_reserve_usage(
    p_request_id text,
    p_tenant_id uuid,
    p_user_id uuid,
    p_provider text,
    p_model text,
    p_key_source text,
    p_estimated_tokens integer,
    p_reserved_minor bigint,
    p_consume_trial_unit boolean DEFAULT true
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
        -- Account for all in-flight reserved rows while holding the tenant_billing lock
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
                -- Fallback uses remaining free quota first
                NULL;
            ELSIF (v_billing.credits_balance_minor - v_pending_reserved) < GREATEST(p_reserved_minor, 1) THEN
                RETURN jsonb_build_object('allowed', false, 'reason', 'insufficient_credits');
            END IF;
        END IF;
    END IF;

    INSERT INTO public.usage_events (
        request_id, tenant_id, user_id, workspace_scope,
        provider, model, key_source,
        estimated_tokens, reserved_minor, status
    )
    VALUES (
        btrim(p_request_id), p_tenant_id, p_user_id, 'tenant',
        btrim(p_provider), btrim(p_model), p_key_source,
        p_estimated_tokens, p_reserved_minor, 'reserved'
    )
    RETURNING id INTO v_event_id;

    RETURN jsonb_build_object(
        'allowed', true,
        'event_id', v_event_id,
        'billing_mode', v_billing.billing_mode
    );
END;
$$;

CREATE OR REPLACE FUNCTION public.billing_settle_usage(
    p_request_id text,
    p_input_tokens integer,
    p_output_tokens integer,
    p_cost_minor bigint,
    p_reference text DEFAULT '',
    p_consume_trial_unit boolean DEFAULT true
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_event public.usage_events%ROWTYPE;
    v_billing public.tenant_billing%ROWTYPE;
    v_new_balance bigint;
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_input_tokens IS NULL OR p_input_tokens < 0 OR p_output_tokens IS NULL OR p_output_tokens < 0 THEN
        RAISE EXCEPTION 'Token counts must be >= 0.' USING ERRCODE = '22023';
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

    SELECT * INTO v_billing
    FROM public.tenant_billing
    WHERE tenant_id = v_event.tenant_id
    FOR UPDATE;

    IF v_event.key_source IN ('platform', 'platform_fallback') THEN
        IF v_billing.free_quota_used < v_billing.free_quota_total AND (
            v_billing.billing_mode = 'free_trial' OR v_event.key_source = 'platform_fallback'
        ) THEN
            IF COALESCE(p_consume_trial_unit, true) THEN
                UPDATE public.tenant_billing
                SET free_quota_used = free_quota_used + 1
                WHERE tenant_id = v_event.tenant_id;
            END IF;
        ELSIF p_cost_minor > 0 THEN
            v_new_balance := GREATEST(v_billing.credits_balance_minor - p_cost_minor, 0);
            INSERT INTO public.credit_ledger (
                tenant_id, entry_type, amount_minor, balance_after_minor, reference, created_by
            )
            VALUES (
                v_event.tenant_id, 'usage', - (v_billing.credits_balance_minor - v_new_balance),
                v_new_balance, COALESCE(NULLIF(p_reference, ''), btrim(p_request_id)), v_event.user_id
            );
            UPDATE public.tenant_billing
            SET credits_balance_minor = v_new_balance
            WHERE tenant_id = v_event.tenant_id;
        END IF;
    END IF;

    UPDATE public.usage_events
    SET
        input_tokens = p_input_tokens,
        output_tokens = p_output_tokens,
        cost_minor = p_cost_minor,
        status = 'settled'
    WHERE id = v_event.id;

    RETURN jsonb_build_object('settled', true, 'event_id', v_event.id);
END;
$$;

CREATE OR REPLACE FUNCTION public.billing_release_usage(
    p_request_id text,
    p_final_status text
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
    IF p_final_status IS NULL OR p_final_status NOT IN ('released', 'failed', 'uncertain') THEN
        RAISE EXCEPTION 'Invalid release status: %', p_final_status USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_event
    FROM public.usage_events
    WHERE request_id = btrim(p_request_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('released', false, 'reason', 'event_not_found');
    END IF;

    IF v_event.status <> 'reserved' THEN
        RETURN jsonb_build_object('released', false, 'reason', 'already_finalized', 'status', v_event.status);
    END IF;

    UPDATE public.usage_events
    SET status = p_final_status, cost_minor = 0
    WHERE id = v_event.id;

    RETURN jsonb_build_object('released', true, 'status', p_final_status);
END;
$$;

CREATE OR REPLACE FUNCTION public.billing_apply_credit_entry(
    p_tenant_id uuid,
    p_entry_type text,
    p_amount_minor bigint,
    p_reference text,
    p_created_by uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_billing public.tenant_billing%ROWTYPE;
    v_new_balance bigint;
BEGIN
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'p_tenant_id cannot be null.' USING ERRCODE = '22023';
    END IF;
    IF p_entry_type IS NULL OR p_entry_type NOT IN ('topup', 'usage', 'adjustment', 'refund') THEN
        RAISE EXCEPTION 'Invalid credit_ledger entry_type: %', p_entry_type USING ERRCODE = '22023';
    END IF;
    IF p_amount_minor IS NULL OR p_amount_minor = 0 THEN
        RAISE EXCEPTION 'p_amount_minor must be a non-zero integer.' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_billing
    FROM public.tenant_billing
    WHERE tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant_billing row not found for tenant %', p_tenant_id USING ERRCODE = 'P0002';
    END IF;

    v_new_balance := v_billing.credits_balance_minor + p_amount_minor;
    IF v_new_balance < 0 THEN
        RAISE EXCEPTION 'Insufficient credits balance (would become negative: %)', v_new_balance USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.credit_ledger (
        tenant_id, entry_type, amount_minor, balance_after_minor, reference, created_by
    )
    VALUES (
        p_tenant_id, p_entry_type, p_amount_minor, v_new_balance, COALESCE(p_reference, ''), p_created_by
    );

    UPDATE public.tenant_billing
    SET credits_balance_minor = v_new_balance
    WHERE tenant_id = p_tenant_id;

    RETURN jsonb_build_object(
        'tenant_id', p_tenant_id,
        'balance_after_minor', v_new_balance
    );
END;
$$;

-- 12b. Solo-user question-level free-allowance check & atomic increment
CREATE OR REPLACE FUNCTION public.billing_consume_solo_quota(
    p_user_id uuid,
    p_default_quota integer DEFAULT 25
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_solo public.solo_usage%ROWTYPE;
    v_quota integer;
BEGIN
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'p_user_id cannot be null.' USING ERRCODE = '22023';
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

    IF v_solo.free_quota_used >= v_solo.free_quota_total THEN
        RETURN jsonb_build_object(
            'allowed', false,
            'used', v_solo.free_quota_used,
            'total', v_solo.free_quota_total
        );
    END IF;

    UPDATE public.solo_usage
    SET free_quota_used = free_quota_used + 1
    WHERE user_id = p_user_id;

    RETURN jsonb_build_object(
        'allowed', true,
        'used', v_solo.free_quota_used + 1,
        'total', v_solo.free_quota_total
    );
END;
$$;

-- 12c. Transactional solo-user quota reservation, settlement, and release
CREATE OR REPLACE FUNCTION public.billing_reserve_solo_usage(
    p_request_id text,
    p_user_id uuid,
    p_provider text,
    p_model text,
    p_default_quota integer DEFAULT 25,
    p_consume_trial_unit boolean DEFAULT true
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
BEGIN
    IF NULLIF(btrim(p_request_id), '') IS NULL THEN
        RAISE EXCEPTION 'p_request_id cannot be empty.' USING ERRCODE = '22023';
    END IF;
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'p_user_id cannot be null.' USING ERRCODE = '22023';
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
        estimated_tokens, reserved_minor, status
    )
    VALUES (
        btrim(p_request_id), NULL, p_user_id, 'solo',
        COALESCE(NULLIF(btrim(p_provider), ''), 'groq'),
        COALESCE(NULLIF(btrim(p_model), ''), 'llama-3.3-70b-versatile'),
        'platform', 0, 0, 'reserved'
    );

    RETURN jsonb_build_object(
        'allowed', true,
        'used', v_solo.free_quota_used,
        'total', v_solo.free_quota_total
    );
END;
$$;

CREATE OR REPLACE FUNCTION public.billing_settle_solo_usage(
    p_request_id text,
    p_input_tokens integer,
    p_output_tokens integer,
    p_consume_trial_unit boolean DEFAULT true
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
        cost_minor = 0,
        status = 'settled'
    WHERE id = v_event.id;

    RETURN jsonb_build_object('settled', true, 'event_id', v_event.id);
END;
$$;

CREATE OR REPLACE FUNCTION public.billing_release_solo_usage(
    p_request_id text,
    p_final_status text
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
    IF p_final_status IS NULL OR p_final_status NOT IN ('released', 'failed', 'uncertain') THEN
        RAISE EXCEPTION 'Invalid release status: %', p_final_status USING ERRCODE = '22023';
    END IF;

    SELECT * INTO v_event
    FROM public.usage_events
    WHERE request_id = btrim(p_request_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('released', false, 'reason', 'event_not_found');
    END IF;
    IF v_event.status <> 'reserved' THEN
        RETURN jsonb_build_object('released', false, 'reason', 'already_finalized', 'status', v_event.status);
    END IF;

    UPDATE public.usage_events
    SET status = p_final_status, cost_minor = 0
    WHERE id = v_event.id;

    RETURN jsonb_build_object('released', true, 'status', p_final_status);
END;
$$;

-- 13. Row Level Security (enabled, ZERO policies for anon or authenticated)
ALTER TABLE public.tenant_billing ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.credit_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.model_pricing ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.solo_usage ENABLE ROW LEVEL SECURITY;

-- 14. Strict privilege revocation from PUBLIC, anon, authenticated, and nl2sql_app
REVOKE ALL ON TABLE
    public.tenant_billing,
    public.tenant_api_keys,
    public.usage_events,
    public.credit_ledger,
    public.model_pricing,
    public.platform_limits,
    public.usage_alerts,
    public.solo_usage
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE
            public.tenant_billing,
            public.tenant_api_keys,
            public.usage_events,
            public.credit_ledger,
            public.model_pricing,
            public.platform_limits,
            public.usage_alerts,
            public.solo_usage
        FROM nl2sql_app;
    END IF;
END $$;

GRANT SELECT, INSERT, UPDATE ON TABLE
    public.tenant_billing,
    public.tenant_api_keys,
    public.model_pricing,
    public.platform_limits,
    public.usage_alerts,
    public.solo_usage
TO service_role;

GRANT SELECT, INSERT, UPDATE ON TABLE public.usage_events TO service_role;
GRANT SELECT, INSERT ON TABLE public.credit_ledger TO service_role;

-- 15. Lock down EXECUTE on all billing functions strictly to service_role
REVOKE ALL ON FUNCTION
    public.prevent_credit_ledger_mutation(),
    public.guard_usage_events_mutation(),
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean),
    public.billing_settle_usage(text, integer, integer, bigint, text, boolean),
    public.billing_release_usage(text, text),
    public.billing_apply_credit_entry(uuid, text, bigint, text, uuid),
    public.billing_consume_solo_quota(uuid, integer),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean),
    public.billing_settle_solo_usage(text, integer, integer, boolean),
    public.billing_release_solo_usage(text, text)
FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION
            public.prevent_credit_ledger_mutation(),
            public.guard_usage_events_mutation(),
            public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean),
            public.billing_settle_usage(text, integer, integer, bigint, text, boolean),
            public.billing_release_usage(text, text),
            public.billing_apply_credit_entry(uuid, text, bigint, text, uuid),
            public.billing_consume_solo_quota(uuid, integer),
            public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean),
            public.billing_settle_solo_usage(text, integer, integer, boolean),
            public.billing_release_solo_usage(text, text)
        FROM nl2sql_app;
    END IF;
END $$;

GRANT EXECUTE ON FUNCTION
    public.billing_reserve_usage(text, uuid, uuid, text, text, text, integer, bigint, boolean),
    public.billing_settle_usage(text, integer, integer, bigint, text, boolean),
    public.billing_release_usage(text, text),
    public.billing_apply_credit_entry(uuid, text, bigint, text, uuid),
    public.billing_consume_solo_quota(uuid, integer),
    public.billing_reserve_solo_usage(text, uuid, text, text, integer, boolean),
    public.billing_settle_solo_usage(text, integer, integer, boolean),
    public.billing_release_solo_usage(text, text)
TO service_role;
