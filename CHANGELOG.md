# Changelog

All notable project milestones from Day 1 of the internship project through the Phase 0 SaaS baseline are documented here in chronological order.

**Status legend:**
- **Implemented** – Code, schema, or documentation exists in the repository.
- **Tested** – Verified by documented automated tests or direct execution.
- **Planned** – Approved on the roadmap for an upcoming phase.
- **Pending** – Proposed and awaiting separate review/approval or future implementation.
- **Deferred** – Intentionally postponed to a later review cycle.

---

## Pre-Commit / Week 1 Foundation (Exact date unrecorded; prior to 2026-12-09)
*Reconstructed from [`README.md`](README.md), [`docs/TECHNICAL.md`](docs/TECHNICAL.md), and initial commit `9984efc`.*

- **Status:** Implemented; Tested (manual checks)
- **What was done:** Built the initial Natural Language to SQL Generator prototype (`app.py`, `backend.py`, `create_db.py`, `company.db`) covering Week 1 LLM and OpenAI-style API fundamentals.
- **Why:** Enable non-technical users (managers, HR, sales) to ask plain-English questions about employees and departments without writing SQL.
- **How it was implemented:**
  - Created a light-themed Streamlit UI (`app.py`, `.streamlit/config.toml`) with example question buttons, `format_sql`, and inline error states.
  - Integrated Groq SDK (`openai/gpt-oss-120b`, `temperature=0`) using system/user prompting, schema context (`SCHEMA_TEXT`), and JSON reply parsing (`parse_reply`), alongside a no-key local rule fallback (`generate_sql_demo`).
  - Seeded a 2-table local SQLite database (`company.db` with `departments` and `employees`) and added a regex-based single-SELECT check (`is_single_select`).
- **Outcome:** Working single-page prototype with four example queries and deterministic demo error triggers (`offline`, `delete`, `bonus`, blank input).
- **Tests performed:** Manual UI walkthroughs; no automated test suite existed at this stage (as documented in initial `docs/TECHNICAL.md`).

---

## 2026-12-09 — Initial GitHub Repository & Prototype Commits (`cfc1d73`, `9984efc`, `1a860bc`)
*Verified via `git log --stat --format=fuller`.*

- **Status:** Implemented
- **What was done:** Created the GitHub repository (`DivitShaah/nl2sql`), pushed the initial `README.md` (`cfc1d73`, 15:42 IST), committed the complete SQLite + Streamlit + Groq prototype (`9984efc`, 15:59 IST, 11 files), and merged remote `README.md` updates (`1a860bc`, 16:30 IST).
- **Why:** Establish version control, exclude `.env`/`.venv/` via `.gitignore`, and document Week 1 learning outcomes and troubleshooting in `docs/TECHNICAL.md`.
- **How it was implemented:** Standard Git repository initialization with `README.md`, `docs/TECHNICAL.md`, `docs/USER_GUIDE.md` (empty placeholder), and `docs/screenshot.png`.
- **Outcome:** Repository cleanly versioned on `main`.
- **Tests performed:** No automated test suite existed yet; manual UI/syntax check instructions were documented in `docs/TECHNICAL.md`.

---

## 2026-12-09 — Migration to Supabase PostgreSQL & 23-Table Schema (`ca3fc2e`)
*Verified via commit `ca3fc2e` (`2026-12-09 19:06:11 +0530`) and `company.db` inspection.*

- **Status:** Implemented
- **What was done:** Migrated runtime execution from local SQLite to hosted **Supabase PostgreSQL**, expanded the schema from 2 tables to **23 related tables**, and updated `company.db` to a 19,165-row offline snapshot.
- **Why:** Replace the tiny local SQLite file with a realistic, multi-domain relational company dataset (HR, projects, sales/orders, procurement, vendor payments, and customer support) on hosted PostgreSQL.
- **How it was implemented:**
  - Added `db.py` (SQLAlchemy `postgresql+psycopg2` engine with `sslmode=require` and `pool_pre_ping=True`) and `main.py` (connection smoke test).
  - Expanded `create_db.py` to create 23 tables, 26 indexes, RLS enablement, and `en_IN` Faker synthetic data; added `Faker`, `SQLAlchemy`, and `psycopg2` to `requirements.txt`.
  - Updated `app.py` (`SCHEMA`) and `backend.py` (`SCHEMA_TEXT`) with all 23 table definitions and revenue/office-history rules.
- **Outcome:** App ran against hosted Supabase PostgreSQL; `company.db` remained an unused 1.59 MB legacy SQLite snapshot.
- **Tests performed:** Connection smoke check via `main.py` and manual example queries.

---

## 2026-12-10 — Dataset Scaling, Security Audit & Service-Layer Refactor (Uncommitted Baseline Work)
*Verified via [`audit/REPORT.md`](audit/REPORT.md) (`2026-12-10`), [`migrations/001_readonly_app_role.sql`](migrations/001_readonly_app_role.sql), and file timestamps.*

- **Status:** Implemented; Tested (initial suite)
- **What was done:**
  1. Authored `scale_sample_data.py` *(historical, removed)* and scaled Supabase fact/history tables to **1,520,828 rows** (`220.7`–`220.8 MB`), with a 460 MB storage guard.
  2. Conducted a read-only database health audit ([`audit/REPORT.md`](audit/REPORT.md)), identifying that the runtime connection used the privileged `postgres` role (`BYPASSRLS`, `CREATEDB`, `CREATEROLE`, `REPLICATION`) while RLS was enabled without policies.
  3. Refactored query generation, validation, execution, and orchestration out of `app.py` into [`services/`](services/__init__.py):
     - [`services/sql_validation.py`](services/sql_validation.py): PostgreSQL AST validation (`sqlglot>=26.0`) enforcing one `SELECT`/set-op over 23 `ALLOWED_TABLES` and 42 `ALLOWED_FUNCTIONS`.
     - [`services/query_execution.py`](services/query_execution.py): Re-validation, outer `LIMIT 1000`, `SET TRANSACTION READ ONLY`, `5000ms` statement timeout, `search_path = pg_catalog, public`, and bound `:params`.
     - [`services/sql_generation.py`](services/sql_generation.py) and [`services/query_service.py`](services/query_service.py): Unified generation routing and safe UI status mapping.
  4. Split `db.py` into least-privilege `create_database_engine()` (`APP_DB_USER` / `APP_DB_PASSWORD`, `nl2sql_app`) and `create_admin_database_engine()` (`user` / `password`), and authored [`migrations/001_readonly_app_role.sql`](migrations/001_readonly_app_role.sql) and `docs/PHASE_1_SECURITY.md` *(historical, consolidated into `docs/SECURITY.md`)*.
  5. Added the automated test suite in `tests/` (`test_database_config.py`, `test_query_service.py`, `test_sql_validation.py`, `test_query_execution.py`).
- **Why:** Replace regex SQL checking (`is_single_select`) with AST-level allowlisting, eliminate privileged `postgres` credentials from app runtime, and establish regression tests.
- **Outcome:** Core security refactoring implemented; live `nl2sql_app` role setup awaited manual database-owner approval, so `test_query_execution.py` initially used `create_admin_database_engine()`.
- **Tests performed:** Unit tests for config, query service, and SQL validation, plus read-only execution tests against Supabase.

---

## 2026-12-15 — Restricted Role Closure, Live Database Audit & Phase 0 SaaS Baseline
*Verified via [`audit/REPORT.md`](audit/REPORT.md) closure update, live Supabase diagnostics, Git inspection, and test runs.*

- **Status:** Implemented; Tested
- **What was done:**
  1. Confirmed [`migrations/001_readonly_app_role.sql`](migrations/001_readonly_app_role.sql) is active on Supabase (`nl2sql_app` role verified with `NOSUPERUSER`, `NOBYPASSRLS`, `SELECT`-only on all 23 tables, RLS policies `nl2sql_app_read` active, zero access to `auth`/`storage`/`vault`/`extensions`). Documented inherited `PUBLIC` `TEMP` database privilege as an accepted limitation mitigated by `SET TRANSACTION READ ONLY`.
  2. Verified Streamlit app startup (`http://localhost:8501`) in `.venv` and configured local Git `main` to track `origin/main` without altering uncommitted work.
  3. Completed Phase 0 SaaS baseline audit (code, Supabase DB health, security, and gaps toward the 3-block SaaS architecture).
  4. Hardened [`db.py`](db.py) with explicit `connect_timeout = 10` and independent `APP_DB_USER` validation (no longer fails when maintenance `user` is omitted in runtime-only `.env`).
  5. Updated stale `salary_history` cardinality text in [`backend.py`](backend.py) (`SCHEMA_TEXT`) from `"one or two records"` to `"2 to 21 per employee in the scaled dataset"`.
  6. Expanded tests: added `db.py` timeout/validation tests in [`tests/test_database_config.py`](tests/test_database_config.py), added [`tests/test_backend.py`](tests/test_backend.py), and added `RestrictedAppRoleExecutionTests` in [`tests/test_query_execution.py`](tests/test_query_execution.py) testing actual `nl2sql_app` role privileges (including write rejection without `SET TRANSACTION READ ONLY` and non-`public` schema denial).
  7. Created `CHANGELOG.md`, `docs/DEVELOPMENT_PLAN.md` *(historical, removed)*, [`docs/SECURITY.md`](docs/SECURITY.md), and `docs/TESTING.md` *(historical, removed)*; updated [`README.md`](README.md) and [`docs/TECHNICAL.md`](docs/TECHNICAL.md); explicitly documented `company.db` as a legacy synthetic SQLite snapshot never to be used for Public Demo.
- **Why:** Establish a clean, verified, well-documented, and strictly separated baseline before implementing the 3-block multi-user SaaS roadmap.
- **Outcome:** All Phase 0 code, test, and documentation deliverables completed; baseline commit staged/pushed only after explicit user review.
- **Tests performed:** Separate offline unit test suite and live Supabase integration test suite (including restricted `nl2sql_app` role verification); exact results recorded in `docs/TESTING.md` *(historical, removed)*.

---

## 2026-12-15 — Block 1 SaaS Architecture Implementation (Public Demo, Auth, Customer DBs & Admin Dashboard)
*Verified via `compileall`, 45 offline unit tests, and 10 live Supabase `nl2sql_app` regression tests.*

- **Status:** Implemented; Tested (offline unit + live 23-table Supabase regression; live Supabase Auth signup/login pending manual SQL migration & Auth env keys)
- **What was done:**
  1. Installed `supabase` (`2.34.2`) and `cryptography` (`51.0.1`) and added them to [`requirements.txt`](requirements.txt).
  2. Authored [`migrations/002_saas_auth_and_connections.sql`](migrations/002_saas_auth_and_connections.sql) (for manual review/execution) defining `user_profiles`, `auth_audit_logs`, `user_connections`, `query_logs`, signup provisioning trigger (`role='user'`), strict RLS policies, and `REVOKE ALL` isolation from `nl2sql_app`.
  3. Added Block 1 SaaS security & configuration modules: [`services/config.py`](services/config.py) (`.env` + Streamlit `st.secrets` support, also wired into [`db.py`](db.py)), [`services/security.py`](services/security.py) (`Fernet` credential encryption, DNS-resolving SSRF/private-IP validation, and `SlidingWindowRateLimiter`), and [`services/demo_db.py`](services/demo_db.py) (isolated 3-table SQLite `data/public_demo.db` for guests, never touching `company.db`).
  4. Extended [`backend.py`](backend.py), [`services/sql_validation.py`](services/sql_validation.py), [`services/sql_generation.py`](services/sql_generation.py), [`services/query_execution.py`](services/query_execution.py), and [`services/query_service.py`](services/query_service.py) with schema/dialect injection (`process_demo_question`, `process_custom_postgres_question`) while preserving `process_question()` backward compatibility.
  5. Added [`services/supabase_client.py`](services/supabase_client.py), [`services/auth_service.py`](services/auth_service.py) (Signup, Login, Logout, server-side JWT verify/refresh, password reset, `auth_audit_logs` & `query_logs`), [`services/connection_service.py`](services/connection_service.py) (PostgreSQL/Supabase test, `information_schema` discovery, `Fernet` persistence, tenant-isolated `(user_id, connection_id)` engine cache), and [`services/admin_service.py`](services/admin_service.py) (server-side RBAC overview & user role/status controls).
  6. Modularized the Streamlit frontend across `app.py` and `ui/` (`ui/shared.py`, `ui/public_demo.py`, `ui/workspace.py`, `ui/admin_dashboard.py` — *historical Streamlit UI, removed*) into the 3-block navigation: **Public Demo**, **User Workspace** (`demo` 23-table account vs customer DB workspace), and **Admin Dashboard**.
  7. Added 23 offline unit tests across 5 new test files ([`tests/test_public_demo.py`](tests/test_public_demo.py), [`tests/test_security_and_ssrf.py`](tests/test_security_and_ssrf.py), [`tests/test_auth_service.py`](tests/test_auth_service.py), [`tests/test_connections_and_isolation.py`](tests/test_connections_and_isolation.py), [`tests/test_admin_service.py`](tests/test_admin_service.py)) and populated [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).
- **Why:** Transition the single-user internal prototype into a tenant-isolated SaaS platform where unauthenticated visitors can explore a safe 3-table demo, registered users query their own PostgreSQL/Supabase databases, the 23-table company dataset is gated behind an administrator-configured Presentation Demo account, and admins monitor users, auth/query logs, and connection health.
- **Outcome:** Block 1 code, SQL migration, offline unit tests (`45/45` PASS), and live 23-table regression tests (`10/10` PASS) complete; ready for user to apply `migrations/002_saas_auth_and_connections.sql` and add Supabase Auth + `DB_CREDENTIAL_KEY` credentials.
- **Tests performed:** `compileall` across all modules, `45` offline unit tests (`2.829s`), and `10` live Supabase `nl2sql_app` integration tests (`23.631s`); full breakdown recorded in `docs/TESTING.md` *(historical, removed)*.

---

## 2026-12-15 — Block 2 AI Intelligence Implementation (Multilingual, Multi-Query, Clarify, Retries & Summaries)
*Verified via `compileall`, 50 offline unit tests, and 10 live Supabase `nl2sql_app` regression tests.*

- **Status:** Implemented; Tested
- **What was done:**
  1. Added [`services/ai_intelligence.py`](services/ai_intelligence.py) with language detection (`en`, `hi`, `mr`, `hinglish`), heuristic multi-question splitting for offline fallback, retryable vs non-retryable SQL error classification (`is_retryable_sql_error`, `sanitize_db_error_for_retry`), and strict aggregate-only 2-sentence summary generation (`compute_aggregate_summary_stats`, `summarize_aggregates` — zero raw PII rows ever sent to Groq).
  2. Extended [`backend.py`](backend.py) (`build_intelligent_system_prompt`, `parse_intelligent_reply`, `analyze_and_generate_queries`, `correct_sql_with_error`), [`services/sql_generation.py`](services/sql_generation.py) (`generate_ai_plan`, `retry_sql_for_error`), and [`services/query_service.py`](services/query_service.py) (`process_intelligent_question`) with up to 4 independent sub-queries per prompt, interactive clarifying questions, and bounded SQL correction (`MAX_SQL_RETRIES = 2`) with mandatory `parse_read_only_select()` revalidation on every retry.
  3. Updated `ui/shared.py`, `ui/public_demo.py`, and `ui/workspace.py` *(historical Streamlit UI, removed)* to display detected language badges, selectable clarification option buttons, multi-question result blocks, auto-correction notices, and 2-sentence AI summaries.
  4. Added 5 unit tests in [`tests/test_ai_intelligence.py`](tests/test_ai_intelligence.py) and updated [`tests/test_connections_and_isolation.py`](tests/test_connections_and_isolation.py).
- **Why:** Support natural multilingual queries across English, Hindi, Marathi, and Hinglish, handle compound prompts and ambiguous requests cleanly, recover from minor SQL syntax/column errors safely, and give non-technical users privacy-preserving aggregate summaries.
- **Outcome:** Block 2 backend, UI, and tests complete (`50/50` offline unit tests PASS in `3.320s`; `10/10` live Supabase integration tests PASS in `21.112s`).
- **Tests performed:** `compileall`, `50` offline unit tests, and `10` live Supabase `nl2sql_app` integration tests; details recorded in `docs/TESTING.md` *(historical, removed)*.

---

## 2026-12-15 — Custom Dark Liquid-Glass Web App (`web_app.py`, `web/index.html`, `web/app.html`)
*Verified via `compileall`, 55 offline unit tests, and live Uvicorn startup (`http://127.0.0.1:8000`).*

- **Status:** Implemented; Tested
- **What was done:**
  1. Built [`web_app.py`](web_app.py) on Starlette + Uvicorn serving `/` ([`web/index.html`](web/index.html)), `/app` (`web/workspace.html`, formerly `web/app.html`), and REST APIs backed by all existing `services/` modules (`demo_db`, `auth_service`, `connection_service`, `admin_service`, `ai_intelligence`, `query_service`).
  2. Implemented [`web/index.html`](web/index.html) matching the exact pure-black `#000000` single-viewport landing specification: `Inter` + `Instrument Serif` italic hero typography, `.grain` noise overlay, ambient `.hero-photo` video backdrop, 3-column header with liquid-metal nav pills, mobile `.burger` drawer, sparkle `.badge`, liquid-glass `.btn-solid` / `.btn-ghost` buttons, entrance keyframes + rAF fallback, and 3-stat footer.
  3. Implemented `web/app.html` *(historical, replaced by [`web/workspace.html`](web/workspace.html))* sharing the same `#000000` + liquid-glass design system for **Public Demo**, **User Workspace** (Supabase Auth, **Presentation Demo** 23-table workspace, and **Customer PostgreSQL/Supabase** connections), and **Admin Dashboard** (server-verified `role == 'admin'`), including Copy SQL, multi-query cards, clickable clarification buttons, and 2-sentence aggregate summaries.
  4. Added [`tests/test_web_app.py`](tests/test_web_app.py) (5 unit tests) while keeping `app.py` (Streamlit, later removed) intact.
- **Outcome:** Full web app runs live at `http://127.0.0.1:8000`; `55/55` offline unit tests PASS in `2.450s`.

---

## 2026-12-16 — Block 3 Results & Exports, Split-Screen Auth, Dataset Uploads, OAuth & Unslop Polish
*Verified via `compileall`, 69 offline unit tests, live Supabase `/auth/v1/settings` OAuth verification, and live Supabase `test_query_execution` regression.*

- **Status:** Implemented; Tested
- **What was done:**
  1. **Block 3 Results, Charts & Exports ([`services/export_service.py`](services/export_service.py), [`requirements.txt`](requirements.txt)):** Added `openpyxl>=3.1`, formula-injection-safe CSV & Excel (`.xlsx` with `Results` + `Query` metadata sheets) via `POST /api/export/excel`, automatic `Bar` / `Line` / `Hide` chart toggles (`recommend_chart_spec`), row-limit truncation notices, and clickable Query History reload + export.
  2. **Tenant-Isolated User Dataset Uploads ([`services/dataset_service.py`](services/dataset_service.py), [`web_app.py`](web_app.py), [`web/workspace.html`](web/workspace.html)):** Registered users can upload CSV, multi-sheet Excel (`.xlsx`), and SQLite (`.db`/`.sqlite`) files into private per-user storage (`data/user_datasets/<user_id>/`), queried strictly read-only (`mode=ro` + `PRAGMA query_only = ON` + SQLGlot AST allowlist).
  3. **Dedicated Auth, OAuth & Persistent Sessions ([`web/login.html`](web/login.html), [`services/auth_service.py`](services/auth_service.py)):** Added split-screen `/login` with a custom transparent 3D AI mascot ([`web/assets/mascot.png`](web/assets/mascot.png)), Google & Apple OAuth endpoints (`GET /api/auth/oauth/{provider}`, `POST /api/auth/oauth/exchange`, live `/auth/v1/settings` check; Google enabled & verified live), email confirmation `email_redirect_to` + hash/PKCE callback handling, and `HttpOnly; SameSite=Lax` session cookies so sessions persist across refreshes and homepage navigation.
  4. **Custom 404, Multi-Line SQL Formatting & Unslop Polish ([`web/404.html`](web/404.html), [`services/sql_validation.py`](services/sql_validation.py)):** Added themed global 404 handler (`page_not_found`), `format_sql_for_display()` for multi-line clause formatting, and ran an `unslop` polish pass removing noise overlays, colored button glows, and decorative hero badges across all four pages.
  5. **Animated How-It-Works Showcase & Landing Flow ([`web/index.html`](web/index.html)):** Upgraded `#how-it-works` into a 2-column animated pipeline walkthrough (`Read → Access → Write SQL → AST Check → Run`, Hinglish typing, count-up figure, and animated department bars), removed the redundant `#preview` card, and ordered the page flow as Hero → Animated How It Works → Live Public Demo → FAQs → Footer.
  6. **QA Security, Loading, Mobile, Workflow & Speed Hardening ([`services/query_service.py`](services/query_service.py), [`services/ai_intelligence.py`](services/ai_intelligence.py), [`web_app.py`](web_app.py), [`web/`](web/index.html)):** Added pre-AI destructive write-intent guard (`_DESTRUCTIVE_INTENT_RE`), HTTP security headers middleware (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) + `Cache-Control: no-store` on `/api/*`, dynamic HTTPS `Secure` flag on session cookies, per-IP rate limiting on `/api/auth/*` and `/api/export/excel`, `GZipMiddleware`, `BackgroundTask` query logging, fast `llama-3.1-8b-instant` aggregate summaries, route prefetching & parallel bootstrap, optimized `mascot.png` (`688 KB` → `246 KB`), eliminated loading flashes (`#ws-loader`, `#auth-overlay`), auto-redirected signed-in `/` → `/workspace`, removed Public Demo link from Workspace, made example/schema-aware chips fill-only (manual **Generate SQL** run), added Query History to Presentation Demo, personalized `<Name>’s Workspace` header, upgraded Bar & SVG Area-Line charts (Max/Avg/Min KPIs, top-12 slice for any `2+` row result, emerald top-performer bar, zoomed axis, 2-decimal formatting), and tightened mobile responsiveness (`16px` mobile inputs, responsive charts/headers).
  7. **Automated Tests:** Added [`tests/test_exports.py`](tests/test_exports.py), [`tests/test_datasets.py`](tests/test_datasets.py), and expanded [`tests/test_web_app.py`](tests/test_web_app.py), [`tests/test_ai_intelligence.py`](tests/test_ai_intelligence.py), and [`tests/test_sql_validation.py`](tests/test_sql_validation.py) (`69` offline unit tests total).
- **Why:** Complete Block 3 deliverables, let users query local CSV/Excel/SQLite files alongside PostgreSQL/Supabase, support Google OAuth & persistent sessions, and ship a refined, cohesive web interface.
- **Outcome:** Block 1, Block 2, and Block 3 complete and verified live at `http://127.0.0.1:8000`.

---

## 2026-12-21 — Product Rename
- **What was done:** Renamed the product to DataDesk.

---

## 2026-12-22 — Multi-Tenant RBAC Completion & Audit Hardening
- **What was done:**
  - **Role Management & Last-Admin Protection:** Added `update_tenant_role` (`PUT`/`PATCH /api/tenant/roles/{role_id}`) in `services/tenant_service.py` and `web_app.py`, prevented stripping `is_admin` from `Company Admin`, and prevented demoting or deactivating the last active `Company Admin`.
  - **RBAC Audit & Query Isolation:** Extended `write_audit_log()` and `record_query_log()` in `services/auth_service.py` with `tenant_id`, logged `query_allowed`, `query_blocked`, `role_created`, `role_updated`, `role_deleted`, `member_role_updated`, and `member_status_updated` events, enforced `can_export` on `/api/export/excel` and `/api/export/pdf` (while keeping Public Demo exports working), and scoped `/api/workspace/history` by `tenant_id`.
  - **Frontend & Seed/Migration:** Added Role Edit/Delete controls and `"No access. Contact your admin."` state in `web/workspace.html`, added idempotent demo tenant seed script `scripts/seed_demo_tenants.py`, and prepared `migrations/004_audit_append_only.sql` (append-only trigger for `auth_audit_logs`, pending DB approval).
  - **Testing:** Expanded `tests/test_tenant_rbac.py` to 11 tests covering cross-company rejection, role CRUD & admin protection, last-admin guard, export RBAC, dataset RBAC, tenant-scoped history, audit logging, and `"No access. Contact your admin."`.

---

## 2026-12-23 — Milestone 1: AI Provider Options (BYOK) & Billing Foundation (Branch `feature/ai-provider-billing`)
- **Status:** Implemented (Milestone 1); Unit/Security Tests Passed; Live PG Concurrency Tests Skipped (no isolated test DB); Migration `005` Unapplied
- **What was done:**
  - **Database Identity Verification (`tests/test_db_identities.py`):** Verified `nl2sql_app` query-path isolation against live PostgreSQL (no superuser/BYPASSRLS, no role escalation, denied on all platform tables).
  - **Encryption & Redaction (`services/ai_key_crypto.py`):** Added Fernet encryption/decryption using `AI_KEY_MASTER_KEY` (with `key_version` rotation `V2..V9`) and global `ApiKeyRedactionFilter`.
  - **Universal Provider Adapters & SSRF Hardening (`services/ai_providers.py`):** Added `AIProviderAdapter` supporting Groq, OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, Mistral, Together, Fireworks, xAI, Perplexity, and `custom` HTTPS endpoints with DNS-pinned `_PinnedHTTPSConnection` (TLS SNI + cert verification preserved, redirects blocked).
  - **Centralized AI Gateway (`services/ai_gateway.py`):** Routed all LLM calls (including `backend.py` and MongoDB path in `web_app.py`) through `invoke_ai_chat()`, with Groq as platform default, Gemini behind `ENABLE_GEMINI_FALLBACK`, and tenant BYOK resolution via `set_ai_tenant_context()`.
  - **BYOK Management & Workspace UI (`services/ai_key_service.py`, `web_app.py`, `web/workspace.html`):** Added admin-only `/api/tenant/ai-providers`, `/api/tenant/ai-key` (`GET/POST/DELETE`), member-safe `/api/tenant/ai-status`, and the **AI Provider & API Key (BYOK)** card in `Team & RBAC`.
  - **Migration `005_ai_provider_billing.sql` (Not Applied):** Prepared billing/key tables with RLS, `REVOKE ALL` from `PUBLIC`/`anon`/`authenticated`/`nl2sql_app`, append-only triggers, and row-locked transactional RPCs (`billing_reserve_usage`, `billing_settle_usage`, `billing_release_usage`, `billing_apply_credit_entry`), plus `tests/test_billing_concurrency_pg.py`.
  - **Engineering Guidelines (`AGENTS.md`):** Added project-specific Ponytail Full Mode guidelines.

---

## 2026-12-23 — Milestone 2: Billing, Usage Metering & Enforcement (Branch `feature/ai-provider-billing`)
- **Status:** Implemented (Milestone 2); Unit/Enforcement Tests Passed; Live PG Concurrency Tests Skipped (no isolated test DB); Migration `005` Unapplied
- **What was done:**
  - **Centralized Metering (`services/billing_service.py`, `services/ai_gateway.py`):** Implemented `own_key`, `free_trial`, and `credits` enforcement, question-level trial unit tracking (`p_consume_trial_unit`), integer `model_pricing` math, `platform_kill_switch`, `global_daily_cap_minor`, `monthly_spend_limit_minor` + 50/80/100% `usage_alerts`, per-tenant rate limit, `public_demo_daily_cap`, `solo_usage` 25-query RPC (`billing_consume_solo_quota`), failure classification (`released`/`failed`/`uncertain`), and `reconcile_tenant_credit_balance()`.
  - **Endpoints & UI (`web_app.py`, `web/workspace.html`):** Added `GET/PUT /api/tenant/billing`, wired `set_ai_request_context()` + `BillingBlockedError` handling on query routes, and added **Billing Mode & Usage** controls + live status pill in `web/workspace.html`.
  - **Tests & Docs:** Added `tests/test_billing_enforcement.py` (`7` tests) and updated `docs/TECHNICAL.md` and `docs/TESTING.md`.

---

## 2026-12-23 — Milestone 3: Intelligent SQL Planning & Verification Agent (Branch `feature/ai-provider-billing`)
- **Status:** Implemented (Milestone 3); Unit/Security Tests Passed; Live PG Concurrency Tests Skipped (no isolated test DB); Migrations `005` & `006` Unapplied
- **What was done:**
  - **SQL Planning & Verification Agent (`services/sql_agent.py`, `services/query_service.py`):** Added opt-in per-tenant agent (OFF by default) with complexity gating, 4 RBAC-scoped tools (`list_allowed_tables`, `describe_table`, `analyze_sql_structure`, read-only `EXPLAIN` without `ANALYZE`), reviewer verdicts (`ok`, `simplify`, `incorrect`, `ambiguous`), bounded review/repair loops (`<= 2`), tool caps (`<= 6`), `token_budget` enforcement, and mandatory deterministic SQLGlot validation.
  - **Gateway, API & UI (`services/ai_gateway.py`, `web_app.py`, `web/workspace.html`):** Added `question_id`, `step`, and `token_budget` tracking in `ai_gateway.py`, `GET/PUT /api/tenant/agent`, admin toggle in `Team & RBAC`, and concise step progress display in `Query Database`.
  - **Migration `006_sql_agent.sql` (Not Applied):** Added `question_id`/`step` on `usage_events`, `tenant_agent_settings`, and `agent_runs` with RLS & `REVOKE ALL` lockdown.
  - **Tests, Benchmark & Docs:** Added `tests/test_sql_agent.py` (`7` tests), `scripts/benchmark_sql_agent.py` (26 questions × 3 reps), and updated `docs/TECHNICAL.md` and `docs/TESTING.md`.

---

## 2026-12-24 — Security Hardening, Solo BYOK & Workspace UI Polish (`main`)
- **Status:** Implemented & Unit-Tested (`tests.test_web_app`, `tests.test_billing_enforcement`); Migrations `010` & `011` Unapplied (SQL ready for Supabase SQL Editor)
- **What was done:**
  - **Security & Redirect Hardening (`web_app.py`, `services/ai_providers.py`, `services/dataset_service.py`):** Added per-request CSP nonces without `unsafe-inline` scripts, DNS-pinned HTTPS connections, and validated HTTPS redirects (max 3 hops, private/reserved IP blocking, header stripping) for Google Sheets CSV imports while keeping AI provider requests at 0 redirects.
  - **Pending Tenant Onboarding (`migrations/010_pending_tenant_onboarding.sql`, `services/tenant_service.py`, `web_app.py`, `web/login.html`, `web/workspace.html`):** Preserved create/join company onboarding across email verification with PostgREST claim leases, recovery banners, and stale-claim cleanup.
  - **Solo BYOK Support (`migrations/011_solo_api_keys.sql`, `services/ai_key_service.py`, `services/billing_service.py`, `services/ai_gateway.py`, `web_app.py`, `web/workspace.html`):** Enabled Solo users to validate, store, and query with their own encrypted BYOK API key (`public.user_api_keys`) in **Workspace & AI** without requiring a company workspace, while keeping `403` enforcement for non-admin company members.
  - **Workspace & Login UI Upgrades (`web/login.html`, `web/workspace.html`):** Removed Apple OAuth button and broken `Include Chart` PDF checkbox; improved AI Analysis axis/metric selection (`scoreMetricCol`, strict date detection, zero-based bar axis); replaced the AI Analysis line chart with an interactive emerald **ActivityRibbon** scrubber; added a hold-to-reveal **KeyReveal** wrapper (5s auto-hide) for the BYOK input; and upgraded `#cust-run-btn` to a WebGL2 **SpecularButton** with CSS border fallback.

---

## 2026-12-28 — Multi-Agent Security & Reliability Audit Hardening (`main`)
- **Status:** Implemented & Unit-Tested across `tests/`; Migrations `013` & `014` prepared (unapplied, awaiting explicit DB approval)
- **What was done:**
  - **SQL Validation, AST & Query Execution (`935e547`, `94722c1`, `65d33e8`, `f922a19`, `ae1686f`, `12a552c`):**
    - Rejected MySQL/MariaDB executable comments (`/*!...*/`) in `services/sql_validation.py`.
    - Fixed lexical CTE scoping, preserved quoted CTE case, enforced parameterized `LIMIT` handling, and hardened named parameter binding in `services/sql_validation.py` and `services/query_execution.py`.
    - Added dialect-specific system prompt notes (`backend.py`), retry URI/password redaction (`services/ai_intelligence.py`), strict boolean handling, solo BYOK routing, and multi-query SQL agent telemetry (`services/sql_agent.py`, `services/query_service.py`).
  - **Billing, AI Gateway & Quota Protection (`ea62fe5`, `2fe0ea7`, `6976a08`, `2f6b5c7`, `81d7a9b`):**
    - Fixed solo deferred-trial fail-open and concurrent quota overshoot, preserved deferred charges, removed invalid `settle_trial` step, and enforced fail-closed platform limits/caps/pricing with pending spend included (`services/ai_gateway.py`, `services/billing_service.py`).
    - Billed actual Gemini fallback provider/model, validated Gemini models, tracked `token_budget`, and fixed pagination.
    - Hardened `services/ai_key_crypto.py` to redact chained exceptions and multi-arg `exc_info` payloads.
  - **Connectors, SSRF & TLS Verification (`ca903e3`, `4a6a39c`, `b136242`, `9641a34`, `3cd59eb`):**
    - Fixed `get_tenant_engine()` to unpack v2 connector secret envelopes (`services/connection_service.py`).
    - Fixed MongoDB pipeline validation, tenant refresh scoping, and MySQL/MSSQL TLS certificate verification (`services/connectors.py`).
    - Hardened connector SSRF checks, `LIMIT` handling, error translation, escaping, DuckDB URI encoding, and connection scoping/tenant audit logs.
  - **Auth, Multi-Tenant RBAC & Admin Guards (`77c4983`, `4bc7e98`, `5fcc9b3`, `d0614e5`, `e18101b`):**
    - Failed closed in `resolve_user_tenant_context()` when all memberships are disabled or inactive, and cleared stale company cookies.
    - Refreshed missing `access_token` and verified auth before role validation in `services/admin_service.py`; validated strict `is_active` booleans.
    - Fixed medium/low auth, admin, and tenant RBAC scoping bugs across `services/auth_service.py`, `services/admin_service.py`, and `services/tenant_service.py`.
  - **Web App, Sessions, CSRF, Rate Limiting & Logging (`e72fc07`, `5edc511`, `c730388`, `e18101b`):**
    - Persisted rotated auth session cookies via middleware (`web_app.py`).
    - Hardened `SlidingWindowRateLimiter`, CSRF `Origin` checks, signup recovery flow, and agent config validation (`services/security.py`, `web_app.py`).
    - Added multi-query SQL logging and strict JSON body validation on tenant/admin endpoints.
  - **Datasets, Exports & UI Fixes (`dd42301`, `109b800`, `7c7c76a`, `e1ddcd7`):**
    - Hardened upload/metadata handling in `services/dataset_service.py` and formula/formatting safeguards in `services/export_service.py`.
    - Fixed Solo AI platform pane visibility, `ActivityRibbon` SVG/PNG exports, and low-severity UI issues in `web/login.html`, `web/workspace.html`, and `web/index.html`.
  - **Database Migrations (`d1e7057`, `e18101b` — Prepared, Not Applied):**
    - `migrations/013_tighten_rls_policies.sql`: Tightened RLS `WITH CHECK` policies on `public.user_connections` and `public.query_logs` to allow only `tenant_id IS NULL` (solo) or an active membership in `public.tenant_memberships`.
    - `migrations/014_audit_fk_and_grants_hygiene.sql`: Explicitly revoked `PUBLIC` and `anon` privileges on `003` multi-tenant RBAC tables and updated `prevent_audit_log_mutation()` to allow `ON DELETE SET NULL` FK cascades on `auth_audit_logs(user_id, tenant_id)` while preserving append-only immutability for all other operations.
    - Dropped grant escalation in `migrations/004_rollback.sql`.

---

## 2026-12-29 — Final Showdown HIGH/MEDIUM/LOW Hardening & Config/Docs Sync (`main`)
- **Status:** Implemented across `main`
- **What was done:**
  - **SQL Validation, Execution & Error Redaction (`64af7a9`, `f61724c`, `cdb4fdf`, `4d20bec`, `8a32b0b`):** Fixed medium SQL bugs #6–#9 (placeholders, heredoc, SQLite params, solo BYOK), capped `LIMIT ALL` and non-parameter `exp.Var` limits to `max_rows`, stripped ClickHouse `LIMIT BY` from offset/limit during row capping, fixed credential redaction for doubled SQL quotes and URI quotes in `sanitize_db_error_for_retry()`, and resolved LOW NL2SQL validation/prompt/fallback bugs (#23–#28).
  - **Connectors, Datasets, Exports & SSRF (`06110a5`, `c333b52`, `e5d7618`, `04cafff`, `2ca82c2`):** Fixed connector IPv6/SRV/SSL/pipeline validation, preserved tenant creator `user_id` (#11–#14), resolved LOW connector/deletion bugs (#33–#35), hashed uppercase `user_id` and eliminated underscore collisions in `_safe_user_dir`, enforced `workbook.xml` size cap, and fixed sheet title trim and PDF Unicode mapping.
  - **Billing, AI Providers & Tests (`c5dbe8c`, `c9b3988`, `c2e2f9e`):** Retained deferred trial slot on failed commit, validated port before IP return, fixed LOW billing/AI bugs (#29–#32) with regression tests, and mocked platform billing helpers in offline public demo retry test.
  - **Web App, Auth Cookies & UI (`b4847fb`, `22a7c43`, `8a89c52`, `5f390e0`, `5f9468d`):** Persisted rotated auth cookies on admin routes (#16), booted landing page when hash session exchange fails (#18), persisted onboarding recovery warning on HTTP 400 signup failure, fixed LOW `web_app.py` bugs (#35, #37, #38), and showed Solo platform AI quota summary while hiding company copy.
  - **Config & Documentation Sync:** Added `.env.example`, updated `.gitignore` (`*.db`, `*.sqlite`, `*.key`, `*.pem`), updated `requirements.txt` (added `certifi`, `snowflake-connector-python`; removed unused `Faker`), aligned Solo free quota docs to `40` and local URL to `http://127.0.0.1:8000`, fixed duplicate `## 4.` heading and stale Milestone 2 note in `docs/SECURITY.md`, and cleaned broken historical links/commands across `docs/TECHNICAL.md` and `CHANGELOG.md`.

---

## Deferred Items

- **Deferred (Separate DB Approval Required):** `migrations/002_performance_indexes.sql` — missing FK index on `vendor_invoices(vendor_id)` and targeted indexes on high-frequency filter columns. Not executed.
