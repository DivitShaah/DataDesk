-- Tighten dashboard_widgets RLS WITH CHECK so dashboard_id must belong to the
-- same solo user_id (when tenant_id IS NULL) or the same tenant_id.
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.

DROP POLICY IF EXISTS dashboard_widgets_insert_own_or_admin ON public.dashboard_widgets;
DROP POLICY IF EXISTS dashboard_widgets_update_own_or_admin ON public.dashboard_widgets;

CREATE POLICY dashboard_widgets_insert_own_or_admin
    ON public.dashboard_widgets
    FOR INSERT
    TO authenticated
    WITH CHECK (
        (
            tenant_id IS NULL
            AND auth.uid() = user_id
            AND EXISTS (
                SELECT 1
                FROM public.dashboards d
                WHERE d.id = dashboard_widgets.dashboard_id
                  AND d.tenant_id IS NULL
                  AND d.user_id = dashboard_widgets.user_id
            )
        )
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.dashboards d
                WHERE d.id = dashboard_widgets.dashboard_id
                  AND d.tenant_id = dashboard_widgets.tenant_id
            )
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
        (
            tenant_id IS NULL
            AND auth.uid() = user_id
            AND EXISTS (
                SELECT 1
                FROM public.dashboards d
                WHERE d.id = dashboard_widgets.dashboard_id
                  AND d.tenant_id IS NULL
                  AND d.user_id = dashboard_widgets.user_id
            )
        )
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.dashboards d
                WHERE d.id = dashboard_widgets.dashboard_id
                  AND d.tenant_id = dashboard_widgets.tenant_id
            )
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
