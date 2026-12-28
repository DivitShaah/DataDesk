-- Tighten RLS WITH CHECK policies on user_connections and query_logs so authenticated
-- users can only insert/update rows for NULL (solo) tenant_id or an active tenant
-- membership of auth.uid().
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.

DROP POLICY IF EXISTS user_connections_own_all ON public.user_connections;
CREATE POLICY user_connections_own_all
    ON public.user_connections
    FOR ALL
    TO authenticated
    USING (auth.uid() = user_id)
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                WHERE tm.tenant_id = user_connections.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );

DROP POLICY IF EXISTS query_logs_insert_own ON public.query_logs;
CREATE POLICY query_logs_insert_own
    ON public.query_logs
    FOR INSERT
    TO authenticated
    WITH CHECK (
        auth.uid() = user_id
        AND (
            tenant_id IS NULL
            OR EXISTS (
                SELECT 1
                FROM public.tenant_memberships tm
                WHERE tm.tenant_id = query_logs.tenant_id
                  AND tm.user_id = auth.uid()
                  AND tm.is_active = true
            )
        )
    );
