# DataDesk

A multi-user **DataDesk** SaaS platform built with Python (Starlette + Uvicorn), Groq/BYOK AI Providers, SQLGlot, and Supabase. Visitors can explore a safe 3-table **Public Demo** with no login required, registered Solo users can connect their own databases/datasets and use either **25 free queries** or **Bring Your Own Key (BYOK)**, **Multi-Tenant Companies** get department-level RBAC + SQL Verification Agent, a dedicated **Presentation Demo** showcases the 23-table synthetic company dataset (`1,520,828` rows), and verified **Administrators** monitor users, audit trails, and database health.

Screenshot of the tool:
![DataDesk](docs/screenshot.png)

## Who it is for

Non-technical managers, HR and sales staff, who need answers from employee data without writing SQL.

## What it does

1. The user types a question or clicks one of four example questions.
2. `generate_sql` uses Groq when `GROQ_API_KEY` is set, or the local demo rules otherwise, to return SQL and a short explanation.
3. `services.sql_validation` parses the PostgreSQL query and allows only one SELECT over approved tables and functions.
4. `services.query_execution` runs the validated query on Supabase PostgreSQL in a read-only, time-limited transaction and caps returned rows.
5. The page shows the SQL, an explanation ("How it works") and the results table.

If a step fails, the page shows a short message in plain language. It never shows a stack trace. Details go to the terminal.

## Current status

This is a working sample for demonstration.

| Part | Status |
|---|---|
| Block 1: Public Demo (isolated 3-table SQLite sandbox + rate limit) | Implemented and unit-tested (`data/public_demo.db`) |
| Block 1: Supabase Auth, Audit Logs, Customer DB Connections & Admin Dashboard | Implemented and unit-tested offline; requires [`migrations/002_saas_auth_and_connections.sql`](migrations/002_saas_auth_and_connections.sql) & Auth/Fernet env keys for live multi-user runs |
| Presentation Demo (`role=demo` -> 23-table Supabase via `nl2sql_app`) | Implemented and verified (`nl2sql_app` role and RLS active) |
| Block 2: Multilingual (EN/HI/MR/Hinglish), Multi-Query, Clarify, Bounded Retry & Aggregate Summaries | Implemented and unit-tested (`services/ai_intelligence.py`) |
| Block 3 (Charts, ActivityRibbon, CSV/Excel/PDF Exports, Query History, BYOK, Solo BYOK, RBAC & SQL Agent) | Implemented and unit-tested (`web/workspace.html`, `services/export_service.py`, `services/ai_key_service.py`, `services/sql_agent.py`) |
| Groq SQL generation (`backend.py`) & local demo fallbacks | Implemented; selects Groq when `GROQ_API_KEY` is configured |

The Supabase database has 23 related tables and 1,520,828 synthetic rows. Large transaction and history tables contain up to 100,000 rows each; smaller lookup tables remain compact. The dataset covers employee history and training, purchasing and vendor payments, customer support, sales and projects. `orders` and `order_items` normalize the sales data; use one representation at a time when calculating revenue to avoid double-counting. The measured Supabase database size is 220.8 MB.

## Quick start (Windows, PowerShell)

Run these in the project folder:

```
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn web_app:app --host 127.0.0.1 --port 8000
```

Before starting the app, review [Phase 1 database security setup](docs/PHASE_1_SECURITY.md). The app requires the restricted `nl2sql_app` role and `APP_DB_USER` / `APP_DB_PASSWORD` settings in the root `.env`; for Supabase pooler connections, the login name includes the project tenant suffix. It never falls back to maintenance/admin credentials.

`create_db.py` and `scale_sample_data.py` are maintenance scripts that use the existing `user`, `password`, `host`, `port`, and `dbname` settings. Run them only when intentionally creating or expanding sample data. `scale_sample_data.py` monitors database size and can be rerun to resume; on Supabase Free, check the current quota before running it.

The web app opens at http://127.0.0.1:8000 (legacy Streamlit entrypoint: `streamlit run app.py` at http://localhost:8501). Press Ctrl+C in the terminal to stop it.

On Mac or Linux, replace the activate line with `source .venv/bin/activate` and skip the `Set-ExecutionPolicy` line.

To bootstrap a new sample database, run `create_db.py`, optionally run `scale_sample_data.py`, then review and apply the restricted-role migration before starting the app. Both data scripts preserve existing rows. Generated dates are relative to the day the scripts run.

Keep these settings in the root `.env` locally (or Streamlit `st.secrets` on Streamlit Community Cloud; both are excluded by `.gitignore` and never committed):
- **23-table Presentation Demo:** `APP_DB_USER`, `APP_DB_PASSWORD`, `host`, `port`, `dbname` (and maintenance `user`/`password` only for setup scripts).
- **Block 1 Auth, Audit Logs & Credential Encryption:** `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `DB_CREDENTIAL_KEY` (a Fernet key), after reviewing and executing [`migrations/002_saas_auth_and_connections.sql`](migrations/002_saas_auth_and_connections.sql).
- **AI Generation:** Optional `GROQ_API_KEY` (Public Demo falls back locally when unset).

## Project files

| File | Purpose |
|---|---|
| `web_app.py`, `web/` | Starlette + Uvicorn web server (`/`, `/login` with custom 3D mascot, `/workspace`, `/404` + REST APIs) |
| `app.py`, `ui/` | Legacy/alternate Streamlit entrypoint and modular UI (`public_demo.py`, `workspace.py`, `admin_dashboard.py`, `shared.py`) |
| `services/config.py`, `services/security.py` | `.env` / `st.secrets` lookup, `Fernet` encryption, DNS SSRF validator, session rate limiter |
| `services/demo_db.py` | Isolated 3-table SQLite Public Demo sandbox (`data/public_demo.db`) |
| `services/dataset_service.py` | Tenant-isolated CSV, multi-sheet Excel (`.xlsx`), and SQLite (`.db`/`.sqlite`) uploads (`data/user_datasets/`) |
| `services/export_service.py` | Formula-safe CSV & Excel (`.xlsx`) workbook export + `bar`/`line` chart recommendation |
| `services/supabase_client.py`, `services/auth_service.py` | Supabase Auth (Email, Google OAuth, JWT verify/refresh), `auth_audit_logs` & `query_logs` |
| `services/connection_service.py`, `services/admin_service.py` | Encrypted customer Postgres connections, schema discovery, tenant pools, Admin RBAC backend |
| `services/sql_generation.py`, `services/sql_validation.py`, `services/query_execution.py`, `services/query_service.py` | Schema-injectable Groq/demo generation, `sqlglot` AST allowlisting, multi-line `format_sql_for_display`, read-only execution |
| `create_db.py` | Creates tables and seeds sample rows using maintenance credentials |
| `db.py` | Creates separate restricted-app and maintenance SQLAlchemy engines |
| `migrations/001_readonly_app_role.sql` – `011_solo_api_keys.sql` | `nl2sql_app` role/RLS (`001`), SaaS auth (`002`), RBAC (`003`), append-only audit (`004`), BYOK/billing (`005`–`009`), pending onboarding (`010`), and Solo BYOK keys (`011`) |
| `docs/PHASE_1_SECURITY.md` | Manual database role and credential setup instructions |
| `services/ai_intelligence.py` | Language detection (EN/HI/MR/Hinglish), aggregate-only summaries, retry classifier |
| `tests/` | Separated offline unit tests (`67` tests) and live Supabase integration tests (`10` tests) |
| `main.py` | Tests the Supabase database connection |
| `company.db` | Legacy synthetic SQLite snapshot (23 tables, 19,165 rows); unused at runtime and must never be used for Public Demo |
| `scale_sample_data.py` | Expands Supabase fact and history tables to their configured row targets |
| `.streamlit/config.toml` | Theme: colours and font |
| `requirements.txt` | Python packages: Streamlit, pandas, Groq SDK, python-dotenv, Faker, SQLAlchemy, psycopg2, SQLGlot, supabase, cryptography, openpyxl |
| `backend.py` | Groq chat-completion request, prompt, and response parsing |
| `CHANGELOG.md` | Chronological project history reconstructed from Day 1 |
| `docs/DEVELOPMENT_PLAN.md` | 3-Block SaaS roadmap, approved decisions, and deferred DB proposals |
| `docs/SECURITY.md` | Consolidated security controls and SaaS security invariants |
| `docs/TESTING.md` | Test strategy, separated unit/integration commands, and test-case register |
| `docs/TECHNICAL.md` | Technical documentation |
| `docs/USER_GUIDE.md` | Usage guide for Public Demo, User Workspace, Presentation Demo, and Admin Dashboard |

## Technology and why

| Technology | Used for | Why |
|---|---|---|
| Python | Everything | One language for interface and logic |
| Streamlit | Interface | Builds a web page from Python, with no frontend code |
| pandas | Query results | Streamlit displays a pandas DataFrame directly as a table |
| Supabase PostgreSQL | Database | Hosted relational database connected to the Python app through SQLAlchemy. |
| Groq SDK | LLM-based SQL generation | Sends system and user messages to a Groq chat-completion model |
| Custom CSS | Page details | Handles what the Streamlit theme cannot: page width, section rules, SQL block border, button styles |

## Example questions

- Show the top 5 employees with the highest salary
- Average salary in each department
- Which departments have no employees
- Employees hired in the last two years

Similar questions also work, for example "top 3 employees by salary", "who works in sales" and "how many employees in each department".

## Messages the page can show

| Message | Meaning |
|---|---|
| Enter a question first. | The question box was empty. |
| Only read-only SELECT queries are allowed. | The generated query tried to change data, so it was blocked. |
| The query could not be run on the database. | The SQL was valid to the checker but failed on the database, for example an unknown column. |
| The query could not be generated. | The SQL-generation step failed. |

To see the demo error states, run without `GROQ_API_KEY`, then type a question containing "delete", "bonus" or "offline", or submit an empty box. With the key configured, questions are sent to Groq instead.

## Groq integration and demo fallback

`services.sql_generation` calls Groq through `backend.py` when `GROQ_API_KEY` is set. `python-dotenv` loads the root `.env` file, and the Groq client reads the key from the environment. Without a key, `generate_sql_demo` keeps the app usable with local keyword rules. Both paths return a dictionary containing `"sql"` and `"explanation"`; `services.query_execution` returns a pandas DataFrame.

The system message provides the database schema and rules, including a one-SELECT constraint and a JSON response shape. The user message contains the natural-language question. The model's text response is parsed as JSON before its SQL and explanation are used. See `docs/TECHNICAL.md` for the request details and limitations.

## Week 1 learning outcomes

1. **Understand LLMs:** The system message and schema give the model context for the user question. The model can still hallucinate columns or produce incorrect SQL; context reduces this risk but does not guarantee correctness.
2. **Prompting techniques:** The prompt demonstrates system and user roles, schema-aware context, explicit constraints, a requested JSON shape, and `temperature=0`. Temperature controls response variability, not factual accuracy.
3. **OpenAI-style APIs:** `backend.py` authenticates through `GROQ_API_KEY`, initializes the Groq client, sends chat-completion messages, selects a model, extracts the response text, parses JSON, and raises errors for unusable responses.
4. **Simple AI applications:** Streamlit collects a question; Python calls Groq (or the demo fallback), parses the result, validates the SQL, runs it against Supabase PostgreSQL in a read-only transaction, and displays the explanation and rows.

## Limitations

- LLM output can be plausible but wrong (a hallucination), including using a valid-looking but incorrect table, column, filter, or interpretation. The prompt and schema do not prove that the generated query answers the question.
- SQLGlot validates PostgreSQL syntax and enforces a table/function allowlist; it cannot establish that an allowed SELECT is correct. Read-only transactions, the restricted database login, the statement timeout, and the result cap provide independent execution safeguards.
- When Groq is not configured, `generate_sql_demo` recognises only fixed keyword patterns; other questions use its fallback query.
- The Groq path sends the user's question to Groq. Do not include sensitive information in questions.
- The data is sample data. It is not connected to any real employee records.
