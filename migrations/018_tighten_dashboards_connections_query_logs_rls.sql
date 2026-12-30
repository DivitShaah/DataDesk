-- Migration 018: Revoke direct authenticated table grants on server-only tables
-- (dashboards, dashboard_widgets, user_connections, query_logs) and restrict
-- company dashboard/widget write RLS policies to active Company Admins only.
-- Transactional, idempotent, with rollback SQL. Run manually in Supabase SQL Editor.

BEGIN;

-- 1. Remove direct browser/PostgREST grants (all access goes through web_app.py service_role)
REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets, public.user_connections, public.query_logs
    FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets, public.user_connections, public.query_logs
            FROM nl2sql_app;
    END IF;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dashboards, public.dashboard_widgets, public.user_connections
    TO service_role;
GRANT SELECT, INSERT ON TABLE public.query_logs TO service_role;

-- 2. Defense-in-depth RLS policies for dashboards:
--    Members can read; only solo owner (tenant_id IS NULL) or active Company Admin can write.
DROP POLICY IF EXISTS dashboards_own_or_tenant ON public.dashboards;
DROP POLICY IF EXISTS dashboards_select_own_or_member ON public.dashboards;
DROP POLICY IF EXISTS dashboards_write_own_or_admin ON public.dashboards;
DROP POLICY IF EXISTS dashboards_update_own_or_admin ON public.dashboards;
DROP POLICY IF EXISTS dashboards_delete_own_or_admin ON public.dashboards;

CREATE POLICY dashboards_select_own_or_member
    ON public.dashboards
    FOR SELECT
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );

CREATE POLICY dashboards_write_own_or_admin
    ON public.dashboards
    FOR INSERT
    TO authenticated
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

CREATE POLICY dashboards_update_own_or_admin
    ON public.dashboards
    FOR UPDATE
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    )
    WITH CHECK (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

CREATE POLICY dashboards_delete_own_or_admin
    ON public.dashboards
    FOR DELETE
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

-- 3. Defense-in-depth RLS policies for dashboard_widgets:
--    Members can read; only solo owner (tenant_id IS NULL) or active Company Admin can write.
DROP POLICY IF EXISTS dashboard_widgets_own_or_tenant ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_select_own_or_member ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_write_own_or_admin ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_update_own_or_admin ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_delete_own_or_admin ON public.dashboard_widgets;

CREATE POLICY dashboard_widgets_select_own_or_member
    ON public.dashboard_widgets
    FOR SELECT
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );

CREATE POLICY dashboard_widgets_write_own_or_admin
    ON public.dashboard_widgets
    FOR INSERT
    TO authenticated
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

CREATE POLICY dashboard_widgets_update_own_or_admin
    ON public.dashboard_widgets
    FOR UPDATE
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    )
    WITH CHECK (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

CREATE POLICY dashboard_widgets_delete_own_or_admin
    ON public.dashboard_widgets
    FOR DELETE
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr ON tr.id = tm.role_id
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

COMMIT;

-- ROLLBACK SQL (only if reverting Migration 018):
-- BEGIN;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dashboards, public.dashboard_widgets, public.user_connections TO authenticated;
-- GRANT SELECT, INSERT ON TABLE public.query_logs TO authenticated;
-- COMMIT;
