# DataDesk — Skills & Technical Capabilities

An overview of the engineering, AI, database, security, frontend, and DevOps skills used to build **DataDesk**.

---

## 1. AI & LLM Engineering
- **Natural-Language Query Prompt Engineering:** Schema-aware system prompting (`temperature=0`, structured JSON output) with multilingual support (**English, Hindi, Marathi, Hinglish**) across SQL dialects and MongoDB MQL.
- **Centralized AI Gateway (`services/ai_gateway.py`):** Single control plane routing platform defaults (**Groq** `llama-3.3-70b-versatile`, optional **Gemini** `gemini-2.5-flash` fallback), **12 BYOK providers** (OpenAI, Anthropic Claude, Google Gemini, DeepSeek, Groq, OpenRouter, Mistral, Together, Fireworks, xAI, Perplexity, and Custom HTTPS endpoints), and local rule-based demo fallbacks.
- **SQL Planning & Verification Agent (`services/sql_agent.py`):** Opt-in agentic workflow with complexity gating, RBAC-scoped tools (`list_allowed_tables`, `describe_table`, `analyze_sql_structure`, read-only `EXPLAIN`), bounded repair loops (`<= 2`), and token budgets.
- **Privacy-Preserving Summarization (`services/ai_intelligence.py`):** Multi-question splitting, clarifying questions, and aggregate-only summaries (no raw database rows sent to external LLMs).

## 2. Backend, API & SaaS Architecture
- **Python ASGI Web Server:** **Starlette + Uvicorn** (`web_app.py`) serving HTML views, REST APIs, security middleware, and `HttpOnly; SameSite=Lax` session cookies.
- **Multi-Tenant SaaS & RBAC (`services/tenant_service.py`):** Company workspaces, invite codes, custom department roles, table-level permissions (`role_source_permissions`), and email-verified pending onboarding recovery.
- **Usage Metering & Billing (`services/billing_service.py`):** Solo (`40` free queries) & Company (`50` free queries) trial allowances, answer-only trial deduction, integer minor-unit `credits` ledger, `own_key` (BYOK) bypass, global/monthly spend caps, and platform kill switch.

## 3. Databases & Multi-Source Connectors
- **PostgreSQL & Supabase:** Supabase Auth (Email/Password + Google OAuth), PostgREST, Row Level Security (`RLS` / `FORCE ROW LEVEL SECURITY`), and PL/pgSQL RPCs (`migrations/001`–`012`).
- **19-Connector Catalog (`services/connectors.py`, `services/connection_service.py`):**
  - **Relational & Serverless:** PostgreSQL, Supabase, Neon, MySQL, MariaDB, Microsoft SQL Server, Oracle, DuckDB.
  - **Cloud Warehouses & Edge:** Databricks SQL, Snowflake, Google BigQuery, Amazon Redshift, ClickHouse, Turso, Cloudflare D1.
  - **NoSQL & Files:** MongoDB (read-only MQL), CSV, multi-sheet Excel (`.xlsx`), SQLite, Parquet, JSON/NDJSON, and Google Sheets CSV imports.

## 4. Application & Database Security
- **SQL AST Validation (`services/sql_validation.py`):** **SQLGlot** dialect-aware AST parsing allowing a single `SELECT` over approved tables and read-only functions, paired with `SET TRANSACTION READ ONLY`, statement timeouts, and row caps.
- **Least-Privilege Isolation:** Dedicated `nl2sql_app` read-only role (`rolsuper=false`, `rolbypassrls=false`, `REVOKE ALL` on platform tables).
- **Cryptography & Secret Hygiene (`services/ai_key_crypto.py`, `services/security.py`):** **Fernet** authenticated encryption at rest for DB credentials and BYOK keys (with `key_version` rotation) and automatic log/exception redaction (`ApiKeyRedactionFilter`).
- **Web & Network Hardening:** Per-request **CSP nonces** (no `unsafe-inline` scripts), **SSRF & DNS-rebinding protection** (DNS-pinned HTTPS sockets, private/reserved IP blocking, validated per-hop redirects), sliding-window rate limiting, append-only `auth_audit_logs`, and formula-injection-safe exports.

## 5. Frontend & Interactive Data Visualization
- **UI Engineering (`web/`):** Vanilla HTML5, CSS3, and ES6+ JavaScript with zero external frontend build dependencies.
- **Custom Interactive Components:**
  - **ActivityRibbon:** Physics-driven spline curve scrubber with rolling digit readout, delta badges, and keyboard/pointer accessibility.
  - **KeyReveal:** Hold-to-reveal BYOK input wrapper with a 5-second auto-hide countdown ring.
  - **SpecularButton:** Custom **WebGL2 / GLSL** cursor-tracking specular rim CTA with CSS border fallback.
- **Charts & Exports (`services/export_service.py`):** Interactive SVG Bar, Donut, Scatter, and KPI views plus formula-safe **CSV**, **Excel (`.xlsx`)**, and **PDF** (`fpdf2`) exports.

## 6. Testing, Git & Cloud Deployment
- **Automated Testing (`tests/`):** `unittest` suites covering SQL validation, SSRF, RBAC, tenant isolation, billing enforcement, connectors, onboarding, and web endpoints.
- **Git, GitHub & Cloud Ops:** Atomic commits, `.gitignore` secret hygiene, structured `docs/`, and **Render** cloud deployment.
