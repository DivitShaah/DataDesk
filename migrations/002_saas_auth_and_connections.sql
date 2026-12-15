-- Block 1 SaaS Authentication, Audit Logging, Customer Connections & Query Logs
-- IMPORTANT: Review carefully before running manually in Supabase SQL Editor.
-- This script creates NEW tables only and explicitly revokes access from nl2sql_app.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. User profiles linked to Supabase auth.users
CREATE TABLE IF NOT EXISTS public.user_profiles (
    id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email text NOT NULL,
    full_name text NOT NULL DEFAULT '',
    role text NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'demo', 'admin')),
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz
);

-- 2. Authentication, connection, and admin audit trail
CREATE TABLE IF NOT EXISTS public.auth_audit_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    email text NOT NULL DEFAULT '',
    event_type text NOT NULL,
    actor_role text NOT NULL DEFAULT 'anonymous',
    status text NOT NULL DEFAULT 'info' CHECK (status IN ('success', 'failure', 'info')),
    detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auth_audit_logs_created_at
    ON public.auth_audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_audit_logs_user_created
    ON public.auth_audit_logs (user_id, created_at DESC);

-- 3. Encrypted customer database connections (never storing plaintext passwords)
CREATE TABLE IF NOT EXISTS public.user_connections (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    name text NOT NULL,
    provider text NOT NULL DEFAULT 'postgresql' CHECK (provider IN ('postgresql', 'supabase')),
    host text NOT NULL,
    port integer NOT NULL DEFAULT 5432 CHECK (port BETWEEN 1 AND 65535),
    dbname text NOT NULL,
    db_user text NOT NULL,
    encrypted_password text NOT NULL,
    sslmode text NOT NULL DEFAULT 'require' CHECK (sslmode IN ('require', 'verify-ca', 'verify-full')),
    selected_tables jsonb NOT NULL DEFAULT '[]'::jsonb,
    cached_schema jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_tested_at timestamptz,
    last_status text NOT NULL DEFAULT 'untested' CHECK (last_status IN ('untested', 'ok', 'error')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, name)
);

CREATE INDEX IF NOT EXISTS idx_user_connections_user_id
    ON public.user_connections (user_id);

-- 4. Sanitized query usage and failure logs (no raw result rows stored)
CREATE TABLE IF NOT EXISTS public.query_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
    workspace_type text NOT NULL CHECK (
        workspace_type IN ('public_demo', 'presentation_demo', 'customer_postgres')
    ),
    connection_id uuid REFERENCES public.user_connections(id) ON DELETE SET NULL,
    question_preview text NOT NULL DEFAULT '',
    generated_sql text NOT NULL DEFAULT '',
    status text NOT NULL CHECK (
        status IN ('ok', 'blocked', 'sql_error', 'api_error', 'empty', 'rate_limited')
    ),
    row_count integer NOT NULL DEFAULT 0,
    error_code text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_query_logs_created_at
    ON public.query_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_query_logs_user_created
    ON public.query_logs (user_id, created_at DESC);

-- 5. Updated-at maintenance trigger helper
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_user_profiles_updated_at ON public.user_profiles;
CREATE TRIGGER trg_user_profiles_updated_at
    BEFORE UPDATE ON public.user_profiles
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_user_connections_updated_at ON public.user_connections;
CREATE TRIGGER trg_user_connections_updated_at
    BEFORE UPDATE ON public.user_connections
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 6. Automatically provision a standard 'user' profile on Supabase Auth signup.
-- Client signup metadata is NEVER trusted to assign 'admin' or 'demo'.
CREATE OR REPLACE FUNCTION public.handle_new_auth_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth
AS $$
BEGIN
    INSERT INTO public.user_profiles (id, email, full_name, role, is_active)
    VALUES (
        NEW.id,
        COALESCE(NEW.email, ''),
        COALESCE(NEW.raw_user_meta_data ->> 'full_name', ''),
        'user',
        true
    )
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO public.auth_audit_logs (user_id, email, event_type, actor_role, status, detail)
    VALUES (
        NEW.id,
        COALESCE(NEW.email, ''),
        'signup',
        'user',
        'success',
        'Account provisioned via auth trigger'
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.handle_new_auth_user();

-- 7. Strict Row Level Security on all SaaS tables
ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.query_logs ENABLE ROW LEVEL SECURITY;

-- Users can read only their own profile; they CANNOT insert or update their own role/is_active.
DROP POLICY IF EXISTS user_profiles_select_own ON public.user_profiles;
CREATE POLICY user_profiles_select_own
    ON public.user_profiles
    FOR SELECT
    TO authenticated
    USING (auth.uid() = id);

-- Users can view only their own audit log rows.
DROP POLICY IF EXISTS auth_audit_logs_select_own ON public.auth_audit_logs;
CREATE POLICY auth_audit_logs_select_own
    ON public.auth_audit_logs
    FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);

-- Users can manage only their own saved database connections.
DROP POLICY IF EXISTS user_connections_own_all ON public.user_connections;
CREATE POLICY user_connections_own_all
    ON public.user_connections
    FOR ALL
    TO authenticated
    USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

-- Users can read and record only their own query logs.
DROP POLICY IF EXISTS query_logs_select_own ON public.query_logs;
CREATE POLICY query_logs_select_own
    ON public.query_logs
    FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);

DROP POLICY IF EXISTS query_logs_insert_own ON public.query_logs;
CREATE POLICY query_logs_insert_own
    ON public.query_logs
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = user_id);

-- 8. Explicitly isolate new SaaS tables from the existing nl2sql_app demo role and anon visitors
REVOKE ALL ON public.user_profiles, public.auth_audit_logs, public.user_connections, public.query_logs
    FROM PUBLIC, anon;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON public.user_profiles, public.auth_audit_logs, public.user_connections, public.query_logs
            FROM nl2sql_app;
    END IF;
END
$$;

GRANT SELECT ON public.user_profiles, public.auth_audit_logs TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.user_connections TO authenticated;
GRANT SELECT, INSERT ON public.query_logs TO authenticated;
