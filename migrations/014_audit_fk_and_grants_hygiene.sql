-- Block 14: Audit log FK SET NULL trigger hygiene & explicit PUBLIC/anon revokes on 003 tables
-- Additive migration: does NOT modify 003_multi_tenant_rbac.sql, 004_audit_append_only.sql, or 011_solo_api_keys.sql.
-- Review carefully before applying manually to any shared or production database.

-- 1. Explicitly revoke all privileges from PUBLIC and anon on multi-tenant RBAC tables added in 003.
REVOKE ALL ON TABLE
    public.tenants,
    public.tenant_roles,
    public.tenant_memberships,
    public.role_source_permissions,
    public.tenant_invites
FROM PUBLIC, anon;

-- 2. Allow ON DELETE SET NULL foreign-key cascades on auth_audit_logs (user_id, tenant_id)
-- while preserving append-only immutability for all other UPDATE, DELETE, and TRUNCATE operations.
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (
            (NEW.user_id IS NULL AND OLD.user_id IS NOT NULL)
            OR (NEW.tenant_id IS NULL AND OLD.tenant_id IS NOT NULL)
        )
        AND NEW.id IS NOT DISTINCT FROM OLD.id
        AND NEW.email IS NOT DISTINCT FROM OLD.email
        AND NEW.event_type IS NOT DISTINCT FROM OLD.event_type
        AND NEW.actor_role IS NOT DISTINCT FROM OLD.actor_role
        AND NEW.status IS NOT DISTINCT FROM OLD.status
        AND NEW.detail IS NOT DISTINCT FROM OLD.detail
        AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at
        AND (NEW.user_id IS NOT DISTINCT FROM OLD.user_id OR NEW.user_id IS NULL)
        AND (NEW.tenant_id IS NOT DISTINCT FROM OLD.tenant_id OR NEW.tenant_id IS NULL)
        THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'auth_audit_logs is append-only; % operations are prohibited.', TG_OP;
END;
$$;
