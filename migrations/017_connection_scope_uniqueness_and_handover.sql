-- Migration 017: Scope user_connections uniqueness (per-tenant vs per-solo-user)
-- and provide atomic, concurrency-safe tenant resource handover on account deletion.
-- Run manually in Supabase SQL Editor after Migration 016.

BEGIN;

-- Pre-check 1: ensure no duplicate connection names within any tenant
DO $$
DECLARE
    dup_count integer;
BEGIN
    SELECT COUNT(*) INTO dup_count
    FROM (
        SELECT tenant_id, name
        FROM public.user_connections
        WHERE tenant_id IS NOT NULL
        GROUP BY tenant_id, name
        HAVING COUNT(*) > 1
    ) t;
    IF dup_count > 0 THEN
        RAISE EXCEPTION 'Migration 017 aborted: % duplicate (tenant_id, name) pairs exist in user_connections.', dup_count;
    END IF;
END $$;

-- Pre-check 2: ensure no duplicate solo connection names for any user
DO $$
DECLARE
    dup_count integer;
BEGIN
    SELECT COUNT(*) INTO dup_count
    FROM (
        SELECT user_id, name
        FROM public.user_connections
        WHERE tenant_id IS NULL AND user_id IS NOT NULL
        GROUP BY user_id, name
        HAVING COUNT(*) > 1
    ) t;
    IF dup_count > 0 THEN
        RAISE EXCEPTION 'Migration 017 aborted: % duplicate solo (user_id, name) pairs exist in user_connections.', dup_count;
    END IF;
END $$;

-- Replace global UNIQUE (user_id, name) with scope-aware partial unique indexes
ALTER TABLE public.user_connections
    DROP CONSTRAINT IF EXISTS user_connections_user_id_name_key;

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_connections_tenant_name
    ON public.user_connections (tenant_id, name)
    WHERE tenant_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS ux_user_connections_solo_name
    ON public.user_connections (user_id, name)
    WHERE tenant_id IS NULL AND user_id IS NOT NULL;

-- Atomic, row-locked handover of tenant-owned connections, dashboards, and widgets
CREATE OR REPLACE FUNCTION public.handover_user_tenant_resources(p_user_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    m_rec record;
    v_successor uuid;
BEGIN
    -- Lock memberships in deterministic tenant_id order to prevent two concurrent
    -- Company Admin deletions from both passing the last-admin check.
    FOR m_rec IN
        SELECT tm.tenant_id, tr.is_admin, t.name AS tenant_name
        FROM public.tenant_memberships tm
        JOIN public.tenant_roles tr ON tr.id = tm.role_id
        JOIN public.tenants t ON t.id = tm.tenant_id
        WHERE tm.user_id = p_user_id
          AND tm.is_active = true
        ORDER BY tm.tenant_id
        FOR UPDATE OF tm
    LOOP
        SELECT tm2.user_id INTO v_successor
        FROM public.tenant_memberships tm2
        JOIN public.tenant_roles tr2 ON tr2.id = tm2.role_id
        WHERE tm2.tenant_id = m_rec.tenant_id
          AND tm2.is_active = true
          AND tm2.user_id <> p_user_id
          AND tr2.is_admin = true
        ORDER BY tm2.created_at ASC, tm2.user_id ASC
        LIMIT 1
        FOR UPDATE OF tm2;

        IF m_rec.is_admin AND v_successor IS NULL THEN
            RAISE EXCEPTION 'LAST_ACTIVE_ADMIN:%', COALESCE(m_rec.tenant_name, 'your company');
        END IF;

        UPDATE public.user_connections
        SET user_id = v_successor
        WHERE tenant_id = m_rec.tenant_id AND user_id = p_user_id;

        UPDATE public.dashboards
        SET user_id = v_successor
        WHERE tenant_id = m_rec.tenant_id AND user_id = p_user_id;

        UPDATE public.dashboard_widgets
        SET user_id = v_successor
        WHERE tenant_id = m_rec.tenant_id AND user_id = p_user_id;
    END LOOP;
END;
$$;

REVOKE ALL ON FUNCTION public.handover_user_tenant_resources(uuid) FROM PUBLIC, anon, authenticated;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION public.handover_user_tenant_resources(uuid) FROM nl2sql_app;
    END IF;
END $$;
GRANT EXECUTE ON FUNCTION public.handover_user_tenant_resources(uuid) TO service_role;

COMMIT;

-- ROLLBACK SQL (run manually only if reverting Migration 017):
-- BEGIN;
-- DROP FUNCTION IF EXISTS public.handover_user_tenant_resources(uuid);
-- DROP INDEX IF EXISTS public.ux_user_connections_tenant_name;
-- DROP INDEX IF EXISTS public.ux_user_connections_solo_name;
-- ALTER TABLE public.user_connections ADD CONSTRAINT user_connections_user_id_name_key UNIQUE (user_id, name);
-- COMMIT;
