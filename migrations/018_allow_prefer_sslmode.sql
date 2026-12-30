-- Allow standard libpq/psycopg2 'prefer' sslmode alongside legacy 'preferred'
-- in public.user_connections without breaking existing saved connections.

ALTER TABLE public.user_connections
    DROP CONSTRAINT IF EXISTS user_connections_sslmode_check;

ALTER TABLE public.user_connections
    ADD CONSTRAINT user_connections_sslmode_check CHECK (
        sslmode IN ('require', 'verify-ca', 'verify-full', 'prefer', 'preferred')
    );
