-- Expand public.user_connections provider and sslmode CHECK constraints to support
-- Neon and all remote connectors in services/connectors.py.
-- DO NOT APPLY WITHOUT EXPLICIT REVIEW AND APPROVAL.

ALTER TABLE public.user_connections
    DROP CONSTRAINT IF EXISTS user_connections_provider_check;

ALTER TABLE public.user_connections
    ADD CONSTRAINT user_connections_provider_check CHECK (
        provider IN (
            'postgresql', 'supabase', 'neon', 'mysql', 'mariadb', 'mssql',
            'oracle', 'snowflake', 'bigquery', 'redshift', 'databricks',
            'clickhouse', 'duckdb', 'turso', 'cloudflare_d1', 'mongodb'
        )
    );

ALTER TABLE public.user_connections
    DROP CONSTRAINT IF EXISTS user_connections_sslmode_check;

ALTER TABLE public.user_connections
    ADD CONSTRAINT user_connections_sslmode_check CHECK (
        sslmode IN ('require', 'verify-ca', 'verify-full', 'preferred')
    );
