-- Migration 016: Preserve tenant-owned connections, dashboards, and widgets on member deletion
-- Run in Supabase SQL Editor before deploying member account deletion.

DO $$
DECLARE
    con_name text;
BEGIN
    -- 1. user_connections.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.user_connections ALTER COLUMN user_id DROP NOT NULL;
    SELECT tc.constraint_name INTO con_name
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
    WHERE tc.table_schema = 'public' AND tc.table_name = 'user_connections'
      AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.user_connections DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE public.user_connections
        ADD CONSTRAINT user_connections_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;

    -- 2. dashboards.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.dashboards ALTER COLUMN user_id DROP NOT NULL;
    SELECT tc.constraint_name INTO con_name
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
    WHERE tc.table_schema = 'public' AND tc.table_name = 'dashboards'
      AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.dashboards DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE public.dashboards
        ADD CONSTRAINT dashboards_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;

    -- 3. dashboard_widgets.user_id -> nullable, ON DELETE SET NULL
    ALTER TABLE public.dashboard_widgets ALTER COLUMN user_id DROP NOT NULL;
    SELECT tc.constraint_name INTO con_name
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
    WHERE tc.table_schema = 'public' AND tc.table_name = 'dashboard_widgets'
      AND tc.constraint_type = 'FOREIGN KEY' AND kcu.column_name = 'user_id'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.dashboard_widgets DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE public.dashboard_widgets
        ADD CONSTRAINT dashboard_widgets_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE SET NULL;
END $$;
