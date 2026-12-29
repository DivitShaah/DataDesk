# DataDesk

A multi-tenant **AI Data & Natural-Language Query** SaaS platform built with Python (**Starlette + Uvicorn**), **SQLGlot**, **Supabase**, and **Groq / BYOK AI providers**. Ask questions in plain English, Hindi, Marathi, or Hinglish across **19 databases, warehouses, NoSQL (MongoDB), and file connectors** and get validated read-only queries, plain-language explanations, interactive charts, and exports.

![DataDesk](docs/screenshot.png)

---

## Key Features

- **Public Demo (`/`)**: Isolated 3-table SQLite sandbox (`departments`, `employees`, `customers`) with no login required and rate limiting.
- **Solo Workspace & BYOK (`/workspace`)**: Connect your own PostgreSQL, Supabase, Neon, Databricks, MySQL, MongoDB, CSV/Excel/SQLite datasets, or Google Sheets CSV links. Includes **40 free platform queries (Groq)** or **Bring Your Own Key (BYOK)** for OpenAI, Anthropic Claude, Google Gemini, DeepSeek, Groq, and custom HTTPS endpoints.
- **Multi-Tenant Company Workspaces & RBAC**: Create or join a company, define custom department roles (`Sales`, `Accounts`, `HR`), restrict table-level access per role, manage team members, and configure billing/credits and the opt-in **SQL Planning & Verification Agent**.
- **Interactive AI Analysis & Exports**: Automatic metric/axis selection, KPI cards, horizontal bar charts, donut charts, scatter plots, an interactive **ActivityRibbon** scrubber, and formula-safe **CSV / Excel (`.xlsx`) / PDF** exports.
- **Admin Control**: Dedicated `admin` dashboard for monitoring users, audit logs, query telemetry, and connection health.

---

## Security Highlights

- **SQLGlot AST Validation & Read-Only Execution**: Permits a single `SELECT` over allowlisted tables/functions inside a read-only, time-limited transaction with parameterized row caps, lexical CTE scoping, and rejection of executable SQL comments (e.g., MySQL `/*!...*/`).
- **Encrypted Credentials, Keys & Redaction**: Database passwords (`DB_CREDENTIAL_KEY`, v2 envelope format) and BYOK API keys (`AI_KEY_MASTER_KEY`) use Fernet authenticated encryption at rest, never leave the server, and are scrubbed from logs and chained exceptions (`ApiKeyRedactionFilter`).
- **SSRF, TLS & Web Hardening**: DNS-pinned HTTPS connections with validated per-hop redirects (max 3 hops for dataset imports, 0 for AI providers), private/reserved IP blocking, enforced TLS verification (MySQL/MSSQL/PostgreSQL), rotated `HttpOnly` session cookies, CSRF origin validation, rate limiting, per-request CSP nonces, and fail-closed multi-tenant RBAC with append-only `auth_audit_logs`.
- **Fail-Closed Billing & Quota Controls**: Atomic quota reservation/settlement prevents concurrent trial overshoot, honors pending spend and platform caps/pricing, and bills fallback providers accurately.

---

## Quick Start (Local)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn web_app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` (on macOS/Linux, activate with `source .venv/bin/activate`).

### Environment Variables (`.env`)

Copy [`.env.example`](.env.example) to `.env` and populate your own values:

- **Application & Logging:** `APP_BASE_URL` (default `http://127.0.0.1:8000`), `LOG_LEVEL` (default `INFO`)
- **Read-Only Demo DB Role:** `APP_DB_USER` (`nl2sql_app`), `APP_DB_PASSWORD`
- **Supabase Auth & Storage:** `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`
- **Encryption (Fernet keys):** `DB_CREDENTIAL_KEY`, `AI_KEY_MASTER_KEY`
- **Platform AI:** `GROQ_API_KEY`; optional Gemini fallback via `ENABLE_GEMINI_FALLBACK=1`, `GEMINI_API_KEY`, and `GEMINI_MODEL`
- **Billing & Safety Controls:** `BILLING_FAIL_CLOSED` (`1` by default), `PLATFORM_AI_KILL_SWITCH` (`0` by default)

---

## Project Structure

| Path | Purpose |
|---|---|
| `web_app.py`, `web/` | Starlette + Uvicorn server (`/`, `/login`, `/workspace`, `/404`) and REST APIs |
| `services/auth_service.py`, `services/tenant_service.py` | Supabase Auth (Email + Google OAuth), session cookies, multi-tenant RBAC, pending onboarding |
| `services/ai_gateway.py`, `services/ai_key_service.py`, `services/ai_providers.py` | Centralized AI gateway, Solo/Tenant BYOK encryption, DNS-pinned provider adapters |
| `services/billing_service.py`, `services/sql_agent.py` | Free-trial/credit metering, rate limits, and opt-in SQL planning & verification agent |
| `services/sql_generation.py`, `services/sql_validation.py`, `services/query_execution.py`, `services/query_service.py` | Schema-aware SQL generation, SQLGlot AST allowlisting, read-only execution |
| `services/connection_service.py`, `services/dataset_service.py`, `services/export_service.py` | Encrypted DB connections, CSV/XLSX/SQLite/URL dataset imports, CSV/Excel/PDF exports |
| `migrations/001_*.sql` – `014_*.sql` | Database schema, `nl2sql_app` role/RLS, RBAC, append-only audits, billing/BYOK, onboarding, Solo BYOK (`011`), 16-connector support (`012`), tightened tenant RLS `WITH CHECK` (`013`), and audit FK/grants hygiene (`014`) |
| `tests/` | Offline unit/security suites and live PostgreSQL integration tests |

---

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [Technical Documentation](docs/TECHNICAL.md)
- [Security Architecture](docs/SECURITY.md)
- [Skills & Capabilities](SKILLS.md)
- [Changelog](CHANGELOG.md)
