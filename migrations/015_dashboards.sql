-- Multi-Dashboard Hub: dashboards & pinned zero-AI widgets with strict user/tenant RLS.
-- Review and apply manually in Supabase SQL Editor.

CREATE TABLE IF NOT EXISTS public.dashboards (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES public.tenants(id) ON DELETE CASCADE,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.dashboard_widgets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dashboard_id uuid NOT NULL REFERENCES public.dashboards(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES public.tenants(id) ON DELETE CASCADE,
    title text NOT NULL,
    source_type text NOT NULL CHECK (source_type IN ('connection', 'dataset')),
    source_id text NOT NULL,
    saved_sql text NOT NULL,
    viz_type text NOT NULL DEFAULT 'table' CHECK (viz_type IN ('kpi', 'line', 'bar', 'table')),
    viz_config jsonb NOT NULL DEFAULT '{}'::jsonb,
    position integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dashboards_user_tenant ON public.dashboards (user_id, tenant_id);
CREATE INDEX IF NOT EXISTS idx_dashboard_widgets_dashboard ON public.dashboard_widgets (dashboard_id, position, created_at);

ALTER TABLE public.dashboards ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dashboard_widgets ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets FROM PUBLIC, anon;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE public.dashboards, public.dashboard_widgets FROM nl2sql_app;
    END IF;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dashboards, public.dashboard_widgets TO authenticated, service_role;

DROP POLICY IF EXISTS dashboards_own_or_tenant ON public.dashboards;
CREATE POLICY dashboards_own_or_tenant
    ON public.dashboards
    FOR ALL
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    )
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1 FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboards.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );

DROP POLICY IF EXISTS dashboard_widgets_own_or_tenant ON public.dashboard_widgets;
CREATE POLICY dashboard_widgets_own_or_tenant
    ON public.dashboard_widgets
    FOR ALL
    TO authenticated
    USING (
        (tenant_id IS NULL AND auth.uid() = user_id)
        OR (
            tenant_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    )
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1 FROM public.tenant_memberships tm
                WHERE tm.tenant_id = dashboard_widgets.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );
