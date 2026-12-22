# Development Plan

This document tracks the evolution of **Natural Language to SQL Generator (NL2SQL)** from its verified Phase 0 baseline into a three-block multi-user SaaS platform.

## Product Structure

1. **Block 1 – Public Demo, Auth, Tenant Workspaces & Admin Dashboard** *(Core SaaS Foundation — Implemented; awaiting Supabase SQL migration + `.env` Auth keys for live multi-user execution)*
   - **Public Guest Demo:** Unauthenticated visitors explore NL2SQL against an isolated 3-table sample SQLite database (`departments`, `employees`, `customers`), protected by sliding-window session rate limiting and zero access to the 23-table Supabase DB or `company.db`.
   - **Supabase Authentication & Audit Trail:** Signup, Login, Logout, server-side JWT verification/refresh, password reset, email verification handling, and Supabase audit logs (`auth_audit_logs`, `query_logs`).
   - **Presentation Demo Account (`role = 'demo'`):** Dedicated authenticated workspace pre-connected read-only (`nl2sql_app`) to the 23-table, 1.52M-row synthetic company Supabase dataset.
   - **Customer PostgreSQL / Supabase Workspace (`role = 'user' / 'admin'`):** Add/test/save PostgreSQL or Supabase connections with SSRF protection, `Fernet` encrypted credentials (`DB_CREDENTIAL_KEY`), `information_schema` discovery, table selection, dynamic AST validation, and `(user_id, connection_id)` pool isolation. *(Optional CSV/SQLite upload deferred until after PostgreSQL workspace verification.)*
   - **Admin Dashboard (`role = 'admin'`):** Server-side authorized dashboard for user metrics, role/status management, auth/admin audit logs, masked connection status, and sanitized query logs.
2. **Block 2 – AI Intelligence Enhancements** *(Implemented & Unit-Tested)*
   - Multilingual support (English, Hindi, Marathi, Hinglish) with matching-language explanations and summaries.
   - Multiple independent questions per prompt (`MAX_SUB_QUERIES = 4`).
   - Interactive AI-powered clarifying questions for ambiguous prompts with selectable UI options.
   - Controlled SQL error classification, bounded correction retry (`MAX_SQL_RETRIES = 2`), and mandatory AST revalidation.
   - Concise two-sentence AI result summaries computed strictly from local aggregates (never raw PII rows).
3. **Block 3 – Results, Charts, Exports & Query History** *(Implemented & Verified)*
   - Automatic `bar` and `line` charts (`recommend_chart_spec`) with Bar/Line/Hide toggles.
   - Formula-safe CSV and Excel (`.xlsx` via `openpyxl`) export (`services/export_service.py` + `POST /api/export/excel`).
   - One-click Copy SQL, row-limit truncation notices, and clickable Query History reload/export.
   - Bonus Workspace Enhancement: Tenant-isolated CSV, multi-sheet Excel (`.xlsx`), and SQLite (`.db`/`.sqlite`) dataset uploads (`services/dataset_service.py`).

---

## Block Roadmap & Status

| Block | Scope | Status | Key Dependencies |
|---|---|---|---|
| **Phase 0** | Existing Project Audit, Baseline Hardening & Documentation | **Implemented & Verified** | Existing codebase, `nl2sql_app` setup |
| **Block 1** | Public Demo, Supabase Auth & Audit Logs, Customer DB Connections, Presentation Demo, Admin Dashboard | **Implemented & Live-Verified** | `migrations/002_saas_auth_and_connections.sql` applied; Google OAuth & `HttpOnly` cookies verified |
| **Block 2** | Multilingual (EN/HI/MR/Hinglish), Multi-Query, Clarify, Retry, Aggregate Summaries | **Implemented & Verified** | `services/ai_intelligence.py` + Groq/fallback (`67` offline + `10` live integration tests pass) |
| **Block 3** | Auto Charts (Bar/Line), CSV/Excel Export, Copy SQL, Query History, Dataset Uploads | **Implemented & Verified** | `services/export_service.py`, `services/dataset_service.py`, `openpyxl>=3.1` |

---

## Approved Architectural Decisions

1. **Preserve Existing Repository & Working Baseline:** Keep `https://github.com/DivitShaah/nl2sql` and existing `process_question`, `backend.py`, `db.py`, and `nl2sql_app` read-only safeguards backward-compatible.
2. **Preserve `company.db` as Legacy Snapshot Only:** `company.db` (1.59 MB, 23 tables, 19,165 synthetic rows) remains tracked unchanged and must **never** be used by the Public Demo.
3. **Dedicated 3-Table SQLite Sandbox (`data/public_demo.db`):** Public Demo creates and runs read-only (`mode=ro` + `PRAGMA query_only = ON`) strictly on `departments`, `employees`, and `customers`.
4. **Separate Unit Tests from Live Integration Tests:** Keep offline unit suites isolated from live Supabase integration tests (`tests/test_query_execution.py`), reporting verified counts distinctly without silent skips.
5. **Local `.env` + Streamlit Cloud `st.secrets` Compatibility:** `services/config.py` unifies local `.env` and hosted `st.secrets` lookups without changing credential privacy boundaries.
6. **Optional Local File Upload (CSV / SQLite) Deferred:** Prioritized live PostgreSQL/Supabase connections first in Block 1; optional customer file upload remains cleanly deferrable if needed for presentations.
7. **Multi-Tenant Workspaces & Department RBAC (2026-12-22):** Added company-isolated multi-tenant workspaces with department RBAC (`migrations/003_multi_tenant_rbac.sql`), role CRUD with system/last-admin protection, `tenant_id`-scoped `query_logs` and `auth_audit_logs`, server-side `can_export` enforcement, and `scripts/seed_demo_tenants.py` for demo tenant provisioning.
8. **Single Role per User per Tenant (v1 Decision):** Each member holds one assigned department role per company (`UNIQUE (tenant_id, user_id)` on `tenant_memberships`) rather than multi-role union in v1.
9. **Per-IP Rate Limiting:** API rate limiting (`SlidingWindowRateLimiter`) is keyed by client IP address.

---

## Deferred Database Performance Proposal (Separate Review Required)

**Proposal:** Performance indexes (`vendor_invoices(vendor_id)` + targeted B-tree indexes on `employees(salary)`, `employees(hire_date)`, `sales(sale_date)`, `orders(order_date)`) remain deferred for separate approval.

- **Low-Cardinality Caution:** `leave_requests.status` and `vendor_payments.status` have only 4 distinct values across `100,000` rows; consider partial indexes only if minority statuses are filtered regularly.
- **Transaction Compatibility:** `CREATE INDEX CONCURRENTLY` cannot run inside `BEGIN; ... COMMIT;` and must run standalone with autocommit enabled.
- **Rollback Plan:** `DROP INDEX CONCURRENTLY IF EXISTS public.<index_name>;`
