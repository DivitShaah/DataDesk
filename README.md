# DataDesk

A multi-tenant **AI Data & Natural-Language Query** SaaS platform built with Python (**Starlette + Uvicorn**), **SQLGlot**, **Supabase**, and **Groq / BYOK AI providers**. Ask questions in plain English, Hindi, Marathi, or Hinglish across **19 databases, warehouses, NoSQL (MongoDB), and file connectors** and get validated read-only queries, plain-language explanations, interactive charts, and exports.

![DataDesk](docs/screenshot.png)

---

## Key Features

- **Public Demo (`/`)**: Isolated 3-table SQLite sandbox (`departments`, `employees`, `customers`) with no login required and rate limiting.
- **Solo Workspace & BYOK (`/workspace`)**: Connect your own PostgreSQL, Supabase, MySQL, MongoDB, CSV/Excel/SQLite datasets, or Google Sheets CSV links. Includes **25 free platform queries (Groq)** or **Bring Your Own Key (BYOK)** for OpenAI, Anthropic Claude, Google Gemini, DeepSeek, Groq, and custom HTTPS endpoints.
- **Multi-Tenant Company Workspaces & RBAC**: Create or join a company, define custom department roles (`Sales`, `Accounts`, `HR`), restrict table-level access per role, manage team members, and configure billing/credits and the opt-in **SQL Planning & Verification Agent**.
- **Interactive AI Analysis & Exports**: Automatic metric/axis selection, KPI cards, horizontal bar charts, donut charts, scatter plots, an interactive **ActivityRibbon** scrubber, and formula-safe **CSV / Excel (`.xlsx`) / PDF** exports.
- **Presentation Demo & Admin Control**: Dedicated `demo` account showcasing a 23-table synthetic dataset (`1,520,828` rows) via a restricted `nl2sql_app` read-only role, plus an `admin` dashboard for users, audit logs, and connection health.

---

## Security Highlights

- **SQLGlot AST Validation & Read-Only Execution**: Permits a single `SELECT` over allowlisted tables/functions inside a read-only, time-limited transaction with row caps.
- **Encrypted Credentials & Keys**: Database passwords (`DB_CREDENTIAL_KEY`) and BYOK API keys (`AI_KEY_MASTER_KEY`) use Fernet authenticated encryption at rest, never leave the server, and are scrubbed from logs (`ApiKeyRedactionFilter`).
- **SSRF & Web Hardening**: DNS-pinned HTTPS connections with validated per-hop redirects (max 3 hops for dataset imports, 0 for AI providers), private/reserved IP blocking, per-request CSP nonces without `unsafe-inline` scripts, and append-only `auth_audit_logs`.

---

## Quick Start (Local)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn web_app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` (on macOS/Linux, activate with `source .venv/bin/activate`).

### Required Environment Variables (`.env`)
- **Supabase Auth & Storage:** `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`
- **Encryption:** `DB_CREDENTIAL_KEY`, `AI_KEY_MASTER_KEY` (Fernet keys)
- **Platform AI:** `GROQ_API_KEY` (optional `GEMINI_API_KEY` with `ENABLE_GEMINI_FALLBACK=1`)
- **Presentation Demo DB:** `APP_DB_USER`, `APP_DB_PASSWORD`, `host`, `port`, `dbname`

Review [Phase 1 database security setup](docs/PHASE_1_SECURITY.md) before configuring `nl2sql_app`.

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
| `migrations/001_*.sql` – `012_*.sql` | Database schema, `nl2sql_app` role/RLS, RBAC, append-only audits, billing/BYOK, onboarding, Solo BYOK (`011`), and 16-connector support (`012`) |
| `tests/` | Offline unit/security suites and live PostgreSQL integration tests |

---

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [Technical Documentation](docs/TECHNICAL.md)
- [Security Architecture](docs/SECURITY.md)
- [Phase 1 DB Setup](docs/PHASE_1_SECURITY.md)
- [Testing Guide](docs/TESTING.md)
- [Changelog](CHANGELOG.md)
