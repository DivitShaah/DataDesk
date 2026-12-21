-- Block 3: Multi-Tenant Company Workspaces & Department RBAC
-- Run in Supabase SQL Editor. Preserves existing tables and adds tenant/role isolation.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Companies / Organizations (Tenants)
CREATE TABLE IF NOT EXISTS public.tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    slug text NOT NULL UNIQUE,
    created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tenants_slug ON public.tenants (slug);

-- 2. Department / Custom RBAC Roles within a Company
CREATE TABLE IF NOT EXISTS public.tenant_roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    is_admin boolean NOT NULL DEFAULT false,
    can_manage_sources boolean NOT NULL DEFAULT false,
    can_query boolean NOT NULL DEFAULT true,
    can_export boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_tenant_roles_tenant_id ON public.tenant_roles (tenant_id);

-- 3. User <-> Company Membership + Assigned Role
CREATE TABLE IF NOT EXISTS public.tenant_memberships (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES public.tenant_roles(id) ON DELETE RESTRICT,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_memberships_user ON public.tenant_memberships (user_id);
CREATE INDEX IF NOT EXISTS idx_tenant_memberships_tenant ON public.tenant_memberships (tenant_id);

-- 4. Role -> Data Source & Table-Level Permissions Matrix
-- source_type: 'connection' (remote DB) or 'dataset' (uploaded CSV/Excel/SQLite)
-- allowed_tables: [] means all permitted tables on that source if allow_all is true,
--                 otherwise strictly the listed table names.
CREATE TABLE IF NOT EXISTS public.role_source_permissions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES public.tenant_roles(id) ON DELETE CASCADE,
    source_type text NOT NULL CHECK (source_type IN ('connection', 'dataset')),
    source_id text NOT NULL,
    allow_all_tables boolean NOT NULL DEFAULT false,
    allowed_tables jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (role_id, source_type, source_id)
);

CREATE INDEX IF NOT EXISTS idx_role_source_perms_role ON public.role_source_permissions (role_id);
CREATE INDEX IF NOT EXISTS idx_role_source_perms_tenant ON public.role_source_permissions (tenant_id);

-- 5. Company Team Invite Codes (issued by Company Admin for a specific role)
CREATE TABLE IF NOT EXISTS public.tenant_invites (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES public.tenant_roles(id) ON DELETE CASCADE,
    invite_code text NOT NULL UNIQUE,
    email text NOT NULL DEFAULT '',
    created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
    used_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tenant_invites_code ON public.tenant_invites (invite_code);

-- 6. Link existing connections, query logs, and audit logs to tenants
ALTER TABLE public.user_connections
    ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES public.tenants(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_user_connections_tenant_id
    ON public.user_connections (tenant_id);

ALTER TABLE public.query_logs
    ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES public.tenants(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_query_logs_tenant_created
    ON public.query_logs (tenant_id, created_at DESC);

ALTER TABLE public.auth_audit_logs
    ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES public.tenants(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_auth_audit_logs_tenant_created
    ON public.auth_audit_logs (tenant_id, created_at DESC);

-- 7. Updated-at triggers
DROP TRIGGER IF EXISTS trg_tenants_updated_at ON public.tenants;
CREATE TRIGGER trg_tenants_updated_at
    BEFORE UPDATE ON public.tenants
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_tenant_roles_updated_at ON public.tenant_roles;
CREATE TRIGGER trg_tenant_roles_updated_at
    BEFORE UPDATE ON public.tenant_roles
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_tenant_memberships_updated_at ON public.tenant_memberships;
CREATE TRIGGER trg_tenant_memberships_updated_at
    BEFORE UPDATE ON public.tenant_memberships
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_role_source_perms_updated_at ON public.role_source_permissions;
CREATE TRIGGER trg_role_source_perms_updated_at
    BEFORE UPDATE ON public.role_source_permissions
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 8. Row Level Security & Least-Privilege Isolation
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_source_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_invites ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenants_member_select ON public.tenants;
CREATE POLICY tenants_member_select ON public.tenants
    FOR SELECT TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.tenant_memberships tm
            WHERE tm.tenant_id = tenants.id AND tm.user_id = auth.uid() AND tm.is_active = true
        )
    );

DROP POLICY IF EXISTS tenant_roles_member_select ON public.tenant_roles;
CREATE POLICY tenant_roles_member_select ON public.tenant_roles
    FOR SELECT TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.tenant_memberships tm
            WHERE tm.tenant_id = tenant_roles.tenant_id AND tm.user_id = auth.uid() AND tm.is_active = true
        )
    );

DROP POLICY IF EXISTS tenant_memberships_self_select ON public.tenant_memberships;
CREATE POLICY tenant_memberships_self_select ON public.tenant_memberships
    FOR SELECT TO authenticated
    USING (user_id = auth.uid());

DROP POLICY IF EXISTS role_source_perms_member_select ON public.role_source_permissions;
CREATE POLICY role_source_perms_member_select ON public.role_source_permissions
    FOR SELECT TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.tenant_memberships tm
            WHERE tm.tenant_id = role_source_permissions.tenant_id AND tm.user_id = auth.uid() AND tm.is_active = true
        )
    );

-- Explicitly lock down new SaaS tables from the read-only demo role if it exists
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON TABLE
            public.tenants,
            public.tenant_roles,
            public.tenant_memberships,
            public.role_source_permissions,
            public.tenant_invites
        FROM nl2sql_app;
    END IF;
END $$;
