-- Migration 016: Preserve tenant-owned connections, dashboards, and widgets on member deletion,
-- while deleting solo rows (including encrypted credentials) when a user is deleted from auth.users.
-- Transactional, idempotent (safe to re-run), with pre-checks, post-checks, and rollback SQL.
-- Run manually in Supabase SQL Editor before deploying member account deletion.

BEGIN;

-- Pre-check: abort if any row already violates (user_id IS NOT NULL OR tenant_id IS NOT NULL)
DO $$
DECLARE
    orphan_conns integer;
    orphan_dashes integer;
    orphan_widgets integer;
BEGIN
    SELECT COUNT(*) INTO orphan_conns FROM public.user_connections WHERE user_id IS NULL AND tenant_id IS NULL;
    SELECT COUNT(*) INTO orphan_dashes FROM public.dashboards WHERE user_id IS NULL AND tenant_id IS NULL;
    SELECT COUNT(*) INTO orphan_widgets FROM public.dashboard_widgets WHERE user_id IS NULL AND tenant_id IS NULL;
    IF orphan_conns > 0 OR orphan_dashes > 0 OR orphan_widgets > 0 THEN
        RAISE EXCEPTION 'Migration 016 pre-check failed: orphaned rows with both user_id and tenant_id NULL (user_connections=%, dashboards=%, dashboard_widgets=%).',
            orphan_conns, orphan_dashes, orphan_widgets;
    END IF;
END $$;

DO $$
DECLARE
    con_name text;
BEGIN
    -- 1. user_connections.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.user_connections ALTER COLUMN user_id DROP NOT NULL;
    FOR con_name IN
        SELECT tc.constraint_name
        FROM information_schema.table_constraints tc
        JOIN information_schema.key_column_usage kcu
          ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
        WHERE tc.table_schema = 'public' AND tc.table_name = 'user_connections'
          AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LOOP
        EXECUTE format('ALTER TABLE public.user_connections DROP CONSTRAINT %I', con_name);
    END LOOP;
    ALTER TABLE public.user_connections
        ADD CONSTRAINT user_connections_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;

    -- 2. dashboards.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.dashboards ALTER COLUMN user_id DROP NOT NULL;
    FOR con_name IN
        SELECT tc.constraint_name
        FROM information_schema.table_constraints tc
        JOIN information_schema.key_column_usage kcu
          ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
        WHERE tc.table_schema = 'public' AND tc.table_name = 'dashboards'
          AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LOOP
        EXECUTE format('ALTER TABLE public.dashboards DROP CONSTRAINT %I', con_name);
    END LOOP;
    ALTER TABLE public.dashboards
        ADD CONSTRAINT dashboards_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;

    -- 3. dashboard_widgets.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.dashboard_widgets ALTER COLUMN user_id DROP NOT NULL;
    FOR con_name IN
        SELECT tc.constraint_name
        FROM information_schema.table_constraints tc
        JOIN information_schema.key_column_usage kcu
          ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
        WHERE tc.table_schema = 'public' AND tc.table_name = 'dashboard_widgets'
          AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LOOP
        EXECUTE format('ALTER TABLE public.dashboard_widgets DROP CONSTRAINT %I', con_name);
    END LOOP;
    ALTER TABLE public.dashboard_widgets
        ADD CONSTRAINT dashboard_widgets_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;
END $$;

-- Enforce that no row can ever have both user_id IS NULL and tenant_id IS NULL
ALTER TABLE public.user_connections DROP CONSTRAINT IF EXISTS user_connections_owner_present_chk;
ALTER TABLE public.user_connections
    ADD CONSTRAINT user_connections_owner_present_chk CHECK (user_id IS NOT NULL OR tenant_id IS NOT NULL);

ALTER TABLE public.dashboards DROP CONSTRAINT IF EXISTS dashboards_owner_present_chk;
ALTER TABLE public.dashboards
    ADD CONSTRAINT dashboards_owner_present_chk CHECK (user_id IS NOT NULL OR tenant_id IS NOT NULL);

ALTER TABLE public.dashboard_widgets DROP CONSTRAINT IF EXISTS dashboard_widgets_owner_present_chk;
ALTER TABLE public.dashboard_widgets
    ADD CONSTRAINT dashboard_widgets_owner_present_chk CHECK (user_id IS NOT NULL OR tenant_id IS NOT NULL);

-- Delete solo rows (including encrypted credentials) before ON DELETE SET NULL fires,
-- even when a user is deleted directly from the Supabase Dashboard. Company rows survive.
CREATE OR REPLACE FUNCTION public.cleanup_solo_resources_on_user_delete()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth
AS $$
BEGIN
    DELETE FROM public.dashboard_widgets WHERE user_id = OLD.id AND tenant_id IS NULL;
    DELETE FROM public.dashboards WHERE user_id = OLD.id AND tenant_id IS NULL;
    DELETE FROM public.user_connections WHERE user_id = OLD.id AND tenant_id IS NULL;
    RETURN OLD;
END;
$$;

REVOKE ALL ON FUNCTION public.cleanup_solo_resources_on_user_delete() FROM PUBLIC, anon, authenticated;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nl2sql_app') THEN
        REVOKE ALL ON FUNCTION public.cleanup_solo_resources_on_user_delete() FROM nl2sql_app;
    END IF;
END $$;

DROP TRIGGER IF EXISTS trg_cleanup_solo_resources_on_user_delete ON auth.users;
CREATE TRIGGER trg_cleanup_solo_resources_on_user_delete
    BEFORE DELETE ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.cleanup_solo_resources_on_user_delete();

-- Post-checks: verify FKs, owner CHECK constraints, and auth.users BEFORE DELETE trigger exist
DO $$
DECLARE
    fk_count integer;
    chk_count integer;
    trg_count integer;
BEGIN
    SELECT COUNT(*) INTO fk_count
    FROM pg_constraint
    WHERE conname IN ('user_connections_user_id_fkey', 'dashboards_user_id_fkey', 'dashboard_widgets_user_id_fkey')
      AND confdeltype = 'n';
    IF fk_count <> 3 THEN
        RAISE EXCEPTION 'Migration 016 post-check failed: expected 3 ON DELETE SET NULL FKs, found %.', fk_count;
    END IF;

    SELECT COUNT(*) INTO chk_count
    FROM pg_constraint
    WHERE conname IN ('user_connections_owner_present_chk', 'dashboards_owner_present_chk', 'dashboard_widgets_owner_present_chk');
    IF chk_count <> 3 THEN
        RAISE EXCEPTION 'Migration 016 post-check failed: expected 3 owner CHECK constraints, found %.', chk_count;
    END IF;

    SELECT COUNT(*) INTO trg_count
    FROM pg_trigger t
    JOIN pg_class c ON c.oid = t.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'auth' AND c.relname = 'users' AND t.tgname = 'trg_cleanup_solo_resources_on_user_delete' AND NOT t.tgisinternal;
    IF trg_count <> 1 THEN
        RAISE EXCEPTION 'Migration 016 post-check failed: solo cleanup trigger on auth.users missing.';
    END IF;
END $$;

COMMIT;

-- ROLLBACK SQL (run manually only if reverting Migration 016; fails if any tenant row has user_id IS NULL):
-- BEGIN;
-- DROP TRIGGER IF EXISTS trg_cleanup_solo_resources_on_user_delete ON auth.users;
-- DROP FUNCTION IF EXISTS public.cleanup_solo_resources_on_user_delete();
-- ALTER TABLE public.user_connections DROP CONSTRAINT IF EXISTS user_connections_owner_present_chk;
-- ALTER TABLE public.dashboards DROP CONSTRAINT IF EXISTS dashboards_owner_present_chk;
-- ALTER TABLE public.dashboard_widgets DROP CONSTRAINT IF EXISTS dashboard_widgets_owner_present_chk;
-- ALTER TABLE public.user_connections DROP CONSTRAINT IF EXISTS user_connections_user_id_fkey,
--     ADD CONSTRAINT user_connections_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
--     ALTER COLUMN user_id SET NOT NULL;
-- ALTER TABLE public.dashboards DROP CONSTRAINT IF EXISTS dashboards_user_id_fkey,
--     ADD CONSTRAINT dashboards_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
--     ALTER COLUMN user_id SET NOT NULL;
-- ALTER TABLE public.dashboard_widgets DROP CONSTRAINT IF EXISTS dashboard_widgets_user_id_fkey,
--     ADD CONSTRAINT dashboard_widgets_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
--     ALTER COLUMN user_id SET NOT NULL;
-- COMMIT;
