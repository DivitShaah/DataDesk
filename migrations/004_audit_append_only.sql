-- Block 4: Enforce append-only immutability on auth_audit_logs
-- Run in Supabase SQL Editor after 003_multi_tenant_rbac.sql.

REVOKE UPDATE, DELETE, TRUNCATE ON public.auth_audit_logs
    FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON public.auth_audit_logs FROM nl2sql_app;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'auth_audit_logs is append-only; % operations are prohibited.', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_update ON public.auth_audit_logs;
CREATE TRIGGER trg_auth_audit_logs_no_update
    BEFORE UPDATE ON public.auth_audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_delete ON public.auth_audit_logs;
CREATE TRIGGER trg_auth_audit_logs_no_delete
    BEFORE DELETE ON public.auth_audit_logs
    FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_truncate ON public.auth_audit_logs;
CREATE TRIGGER trg_auth_audit_logs_no_truncate
    BEFORE TRUNCATE ON public.auth_audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_audit_log_mutation();
