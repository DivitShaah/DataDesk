-- Rollback for 004_audit_append_only.sql
-- Do NOT run unless reverting migration 004.

DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_truncate ON public.auth_audit_logs;
DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_delete ON public.auth_audit_logs;
DROP TRIGGER IF EXISTS trg_auth_audit_logs_no_update ON public.auth_audit_logs;
DROP FUNCTION IF EXISTS public.prevent_audit_log_mutation();

-- 002 only granted SELECT on public.auth_audit_logs to authenticated; do not re-grant mutation privileges.
