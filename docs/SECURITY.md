# Security Architecture & Controls

This document details the security controls currently implemented in **DataDesk** and the requirements governing upcoming Blocks 2 and 3. Historical Phase 0/1 role setup notes remain preserved in [`docs/PHASE_1_SECURITY.md`](PHASE_1_SECURITY.md).

---

## 1. Existing 23-Table Company DB Controls (Implemented & Verified)

### Least-Privilege Role (`db.py`, `migrations/001_readonly_app_role.sql`)
- Runtime Presentation Demo connections use only `nl2sql_app` (`rolsuper=false`, `rolinherit=false`, `rolcreaterole=false`, `rolcreatedb=false`, `rolcanlogin=true`, `rolreplication=false`, `rolbypassrls=false`, `rolconnlimit=20`).
- `SELECT` granted exclusively on the 23 synthetic `public` tables; zero write privileges (`INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `CREATE`) and zero access to internal schemas (`auth`, `extensions`, `storage`, `vault`).
- `db.create_database_engine()` validates `APP_DB_USER` (`nl2sql_app` or `nl2sql_app.<project-ref>`) and never falls back to maintenance `user` / `password`.
- **TLS Transport Scope:** `db.py` uses `sslmode=require` (`TLSv1.3` verified to the Supabase pooler), which encrypts data in transit without strict CA/hostname verification (`verify-ca`/`verify-full` are selectable per customer connection in Block 1).

### Row-Level Security on the 23 Synthetic Tables
- RLS (`relrowsecurity = true`) is active on all 23 sample tables with `nl2sql_app_read` (`FOR SELECT TO nl2sql_app USING (true)`).
- **Important Scope Note:** Because `USING (true)` grants shared read access to the synthetic dataset, those 23 tables are exposed **only** through the authenticated `role = 'demo'` Presentation Demo account—never to unauthenticated Public Demo visitors or arbitrary SaaS tenants.

---

## 2. Block 1 SaaS Security Controls (Implemented)

### Public Guest Demo Isolation (`services/demo_db.py`, `ui/public_demo.py`)
- Uses a separate minimal 3-table SQLite file (`data/public_demo.db`: `departments`, `employees`, `customers`)—never `company.db` and never the 23-table Supabase DB.
- Connects via SQLite read-only URI (`?mode=ro`) plus `PRAGMA query_only = ON`, validates SQL strictly against `DEMO_ALLOWED_TABLES` with `sqlglot` (`dialect="sqlite"`), caps rows at `200`, and rate-limits sessions via `SlidingWindowRateLimiter` (15 queries/60s).

### Server-Side Authentication & Role Integrity (`services/auth_service.py`, `migrations/002_saas_auth_and_connections.sql`)
- **JWT Verification:** Active sessions are re-verified server-side on load through Supabase `auth.get_user(access_token)` (with `refresh_session` fallback). Client session state never supplies trusted `user_id` or `role` values.
- **Privilege Separation:** `handle_new_auth_user()` signup trigger and `sign_up()` always provision accounts with `role = 'user'`. RLS on `user_profiles` grants authenticated users `SELECT` on their own row only—no `INSERT` or `UPDATE` policy exists for `authenticated`, preventing self-promotion to `demo` or `admin`.
- **Disabled Accounts & Audit Logging:** `is_active = false` blocks login/session verification immediately. Signups, logins, failed logins, logouts, password reset requests, connection mutations, and admin actions are recorded in `auth_audit_logs`.
- **Role Isolation from `nl2sql_app`:** `migrations/002_saas_auth_and_connections.sql` explicitly executes `REVOKE ALL` on `user_profiles`, `auth_audit_logs`, `user_connections`, and `query_logs` from `PUBLIC`, `anon`, and `nl2sql_app`.

### Customer Database Credentials, SSRF & Tenant Isolation (`services/security.py`, `services/connection_service.py`)
- **Credential Encryption:** Database passwords are encrypted server-side with `cryptography.fernet.Fernet` (`DB_CREDENTIAL_KEY`) before persisting to `user_connections`. Plaintext passwords and `encrypted_password` are never returned in `ConnectionSummary`, UI forms (`clear_on_submit=True`), logs, or Groq prompts.
- **SSRF Prevention:** `validate_remote_host_ssrf()` rejects URLs/paths, reserved/internal hostnames (`localhost`, `.local`, `.internal`, `metadata.google.internal`), direct non-global IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`), and hostnames resolving to non-global IPs.
- **Pool Isolation:** SQLAlchemy engines in `_ENGINE_CACHE` are keyed strictly by `(user_id, connection_id, sha256_config_digest)` with `pool_size=2`, `max_overflow=0`, `connect_timeout=10`, and `sslmode` in `{'require', 'verify-ca', 'verify-full'}`. Updating or deleting a connection disposes stale pools immediately.
- **Dynamic AST Validation:** `services/sql_validation.py` parses generated queries with `sqlglot` (`MAX_SQL_LENGTH = 10_000`) and restricts customer queries to that user's selected `public` tables (`SELECT` / `UNION` / CTEs only, bounded `5000ms` timeout, `1000`-row cap).

### Admin Access Control (`services/admin_service.py`)
- Every admin operation calls `require_verified_admin(access_token)` to re-verify the JWT and confirm `role == 'admin'` and `is_active == True` server-side before querying or mutating data.
- Self-deactivation and self-demotion are explicitly blocked, hostnames in connection overviews are masked (`mask_host`), and query logs exclude raw result rows and credentials.

---

## 3. Known Limitations

1. **Pooler `pg_stat_ssl = false`:** PostgreSQL reports internal pooler-to-DB status separately; client-to-pooler transport is encrypted via `sslmode=require`.
2. **Manual Supabase Setup Required for Multi-User Auth:** Live Auth, audit logging, and encrypted connection persistence remain inactive in Block 1 until an administrator executes `migrations/002_saas_auth_and_connections.sql` and supplies `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `DB_CREDENTIAL_KEY`.
3. **LLM Prompt Egress:** Natural-language questions and permitted table/column names (never passwords or raw rows) are sent to Groq (`openai/gpt-oss-120b`) when `GROQ_API_KEY` is configured.
4. **Accepted `TEMP` Privilege on Demo DB:** `nl2sql_app` inherits default `TEMPORARY` database privilege, mitigated by `SET TRANSACTION READ ONLY`.

---

## 4. Planned Security Requirements (Blocks 2 & 3)

| Block | Control Area | Mandatory Requirement |
|---|---|---|
| **Block 2** | AI Retries & Summaries | Never send DB credentials, raw result rows, or PII to Groq; compute 2-sentence summaries solely from local aggregate statistics; always re-validate every retried SQL query via `parse_read_only_select()` before execution. |
| **Block 3** | Exports, Charts & History | Scope exports (`CSV`/`Excel`) strictly to already-authorized in-memory query results (formula-injection mitigation such as escaping leading `=`, `+`, `-`, `@` cells in spreadsheet exports); enforce strict per-user RLS (`auth.uid() = user_id`) on Query History retrieval; render charts from validated tabular outputs without executing arbitrary scripts. |

## 5. Multi-Tenant & Department RBAC Controls

- **Tenant & Role Isolation (`migrations/003_multi_tenant_rbac.sql`):** Company workspaces (`tenants`), memberships (`tenant_roles`, `tenant_memberships`), `role_source_permissions`, and `tenant_invites` isolate connections, datasets, and logs per company. `nl2sql_app` has `REVOKE ALL` on all platform tables (`tenants`, `tenant_roles`, `tenant_memberships`, `role_source_permissions`, `tenant_invites`, `user_connections`, `query_logs`, `auth_audit_logs`).
- **Role Management Guards:** `Company Admin` cannot be deleted or stripped of `is_admin`, and the last active `Company Admin` cannot be demoted or disabled.
- **Server-Side Export & History Enforcement:** `/api/export/excel` and `/api/export/pdf` enforce `can_export` (`403`) for authenticated users while leaving Public Demo exports accessible; `/api/workspace/history` scopes `query_logs` by `tenant_id`.
- **Audit Trail (`auth_audit_logs`):** `write_audit_log()` records `query_allowed`, `query_blocked`, and role/member changes with `tenant_id`; `migrations/004_audit_append_only.sql` revokes `UPDATE`/`DELETE`/`TRUNCATE` from `PUBLIC`, `anon`, and `authenticated` and adds `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers. Note: the table owner, a role holding `SUPABASE_SERVICE_ROLE_KEY`, or a PostgreSQL superuser can still drop triggers; this protection defends against the application's normal runtime paths.
- **Known v1 RBAC & Rate-Limit Limitations:**
  - **One role per user per tenant (v1):** `tenant_memberships` enforces `UNIQUE (tenant_id, user_id)`; multi-role union is deferred.
  - **Per-IP rate limiting:** `SlidingWindowRateLimiter` throttles requests per client IP rather than per tenant ID.

---

## 4. AI Provider Keys & Billing Isolation (Milestone 1)

- **Separate DB Identities (Milestone 0):** Verified via `tests/test_db_identities.py` on a live `nl2sql_app` connection: `nl2sql_app` has `rolsuper=False`, `rolbypassrls=False`, cannot `SET ROLE` to `postgres`/`service_role`/`authenticated`/`anon`, and is denied `SELECT` on all platform tables.
- **Migration 005 Lockdown (`migrations/005_ai_provider_billing.sql`, unapplied):** All 8 billing/key tables enable RLS with zero policies for `anon`/`authenticated`, revoke all table and function privileges from `PUBLIC`, `anon`, `authenticated`, and `nl2sql_app`, and restrict transactional RPC execution strictly to `service_role`.
- **BYOK Encryption & Log Redaction (`services/ai_key_crypto.py`):** Keys are encrypted at rest with Fernet (`AI_KEY_MASTER_KEY` from env only, supporting `key_version` rotation) and never returned to clients or written to audit logs. `ApiKeyRedactionFilter` scrubs secrets from logs and exception values.
- **Custom Provider SSRF & DNS Pinning (`services/ai_providers.py`):** Rejects `http://`, embedded credentials, `localhost`, `.local`/`.internal`, cloud metadata (`169.254.169.254`, `metadata.google.internal`), and private/non-global IPv4/IPv6 addresses; pins the TCP socket to the pre-validated IP (`_PinnedHTTPSConnection`) while preserving TLS SNI and certificate hostname verification; rejects all HTTP redirects (`301/302/303/307/308`).
- **Remaining Limitations:** Full live PostgreSQL concurrency verification (`tests/test_billing_concurrency_pg.py`) is pending an isolated test PostgreSQL instance; Milestone 2 will wire quota/credit enforcement into `invoke_ai_chat()`.
- **Solo BYOK & Pending Onboarding Isolation (`migrations/010_pending_tenant_onboarding.sql`, `migrations/011_solo_api_keys.sql`, unapplied):** Both `public.pending_tenant_onboarding` and `public.user_api_keys` enable `FORCE ROW LEVEL SECURITY` with zero policies for `anon`/`authenticated`, revoke all privileges from `PUBLIC`, `anon`, `authenticated`, and `nl2sql_app`, and are accessed strictly server-side via `service_role`. Solo users can manage only their own `user_api_keys` record while non-admin company members remain blocked (`403`) from `/api/tenant/ai-key`.
- **Browser & Import Hardening (`web_app.py`, `services/dataset_service.py`):** Per-request CSP nonces replace `unsafe-inline` script execution; URL dataset imports reuse DNS-pinned HTTPS connections with validated per-hop redirects (max 3 hops, private/reserved IP blocking, credential/cookie header stripping).
