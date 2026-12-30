-- Tighten dashboards and dashboard_widgets grants and RLS policies.
-- Revokes direct write grants from authenticated (mutations go through service_role
-- after server-side RBAC checks) and restricts company dashboard/widget writes in
-- RLS to active Company Admins (is_admin = true) while preserving solo user control.
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.

REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets FROM PUBLIC, anon;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets FROM nl2sql_app;
    END IF;
END $$;

REVOKE INSERT, UPDATE, DELETE ON TABLE public.dashboards, public.dashboard_widgets FROM authenticated;
GRANT SELECT ON TABLE public.dashboards, public.dashboard_widgets TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dashboards, public.dashboard_widgets TO service_role;

DROP POLICY IF EXISTS dashboards_own_or_tenant ON public.dashboards;
DROP POLICY IF EXISTS dashboards_select_own_or_tenant ON public.dashboards;
DROP POLICY IF EXISTS dashboards_insert_own_or_admin ON public.dashboards;
DROP POLICY IF EXISTS dashboards_update_own_or_admin ON public.dashboards;
DROP POLICY IF EXISTS dashboards_delete_own_or_admin ON public.dashboards;

CREATE POLICY dashboards_select_own_or_tenant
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

CREATE POLICY dashboards_insert_own_or_admin
    ON public.dashboards
    FOR INSERT
    TO authenticated
    WITH CHECK (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );

DROP POLICY IF EXISTS dashboard_widgets_own_or_tenant ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_select_own_or_tenant ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_insert_own_or_admin ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_update_own_or_admin ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_delete_own_or_admin ON public.dashboard_widgets;

CREATE POLICY dashboard_widgets_select_own_or_tenant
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

CREATE POLICY dashboard_widgets_insert_own_or_admin
    ON public.dashboard_widgets
    FOR INSERT
    TO authenticated
    WITH CHECK (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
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
                JOIN public.tenant_roles tr
                  ON tr.id = tm.role_id
                 AND tr.tenant_id = tm.tenant_id
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
                  AND tr.is_admin = true
            )
        )
    );
