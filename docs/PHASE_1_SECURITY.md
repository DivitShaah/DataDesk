# Phase 1 database security setup

> **Status (2026-12-15):** The Phase 1 application-role migration (`migrations/001_readonly_app_role.sql`) has been manually applied and verified active on Supabase. This file is preserved as the one-time setup runbook; see [`docs/SECURITY.md`](SECURITY.md) for the current verified security posture and planned SaaS controls.

The application runtime requires the dedicated `nl2sql_app` PostgreSQL login. It does not fall back to the existing `user`/`password` maintenance credentials. The Supabase role and access policy migration is prepared in [`migrations/001_readonly_app_role.sql`](../migrations/001_readonly_app_role.sql) and is intentionally not run by the application.

## Before applying the migration

The current Supabase login was observed to be `postgres`, with `BYPASSRLS`, `CREATEDB`, `CREATEROLE`, and `REPLICATION`; all 23 public tables had RLS enabled but no policies. Do not use that login for app traffic. Review the migration and confirm all 23 current public tables are intended to be readable by this shared sample-data application.

The migration creates a new login role without a password, grants it SELECT on the listed tables, enables RLS, and adds a SELECT-only policy for those tables. It does not edit or delete table data. It requires an administrator able to create roles, grant privileges, and create policies. It is not idempotent: stop if `nl2sql_app` already exists and review that role before adapting or applying the migration.

The database currently grants `CONNECT` and `TEMPORARY` to `PUBLIC` and `USAGE` on the `public` schema. The migration does not revoke these shared grants because doing so could affect other Supabase roles. The application marks every query transaction read-only, which prevents temporary-table DDL in its query path. Review this inherited `TEMPORARY` privilege separately if the database policy requires the login to have no temporary-object capability.

## Manual approval and application steps

1. Back up or otherwise confirm recovery access for the Supabase project. Review the migration's role and table list.
2. With explicit database-owner approval, apply `migrations/001_readonly_app_role.sql` once using the Supabase SQL Editor or an administrator connection. Do not run it from `app.py`, `create_db.py`, or `scale_sample_data.py`.
3. Set a strong password for `nl2sql_app` through the Supabase dashboard or a secure administrator `psql` session (for example, `\password nl2sql_app`). Do not put the password in the migration, source code, shell history, or chat.
4. Add `APP_DB_USER` and `APP_DB_PASSWORD=<secure password>` to the ignored root `.env`. For a Supabase pooler host, use `nl2sql_app.<project-ref>` as the connection username; the suffix must match the existing maintenance username's tenant suffix. For a direct database host, use `nl2sql_app`. The application validates the configured format and the PostgreSQL role remains `nl2sql_app`. Keep the existing `user` and `password` values only for explicitly run maintenance/seed scripts. The host, port, and database name continue to use the current `host`, `port`, and `dbname` settings.
5. Restart Streamlit and run `main.py` to test the restricted app connection. Verify that `current_user` is `nl2sql_app`, expected SELECTs work, table-changing commands are denied, and RLS returns the expected shared sample data.
6. If new tables are added later, review and explicitly add their SELECT grants and RLS policies before exposing them through query generation.

The policy `USING (true)` intentionally gives the shared application role read access to all rows in the listed synthetic sample tables. It is not per-user row isolation. No authentication or user-specific authorization is part of Phase 1.

## Runtime protections

The query service parses SQL as PostgreSQL, allows one SELECT over the approved public tables and an allowlist of built-in functions, and rejects writes, transaction commands, row locks, `SELECT INTO`, unapproved tables/functions, and multiple statements. PostgreSQL still enforces the application's read-only transaction and restricted account privileges. Each query has a 5-second statement timeout and an outer 1,000-row cap. Dynamic values passed by application code use bound parameters; raw generated SQL is never formed by concatenating the user's question.

The privileged connection factory remains available only for explicit database maintenance scripts. Normal application traffic uses `APP_DB_USER` and `APP_DB_PASSWORD`, validates the tenant-qualified Supabase login format, and never falls back to maintenance credentials.
