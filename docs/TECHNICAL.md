# Technical documentation

This document describes the implementation as it is built today. Supabase PostgreSQL stores the sample data. Groq provides LLM-based SQL generation when `GROQ_API_KEY` is configured; a local rule-based demo is used otherwise.

## 1. Overview

The tool turns a plain-language question into a SQL query, checks the query, runs it on Supabase PostgreSQL and shows the result. It is a single Streamlit page, `app.py`, plus `backend.py` for Groq requests and `db.py` for database connections.

### Request flow

1. The user types a question, or clicks an example, which fills the text box.
2. The user clicks Generate SQL. Streamlit reruns `app.py` from top to bottom, and the button reports `True` for that one run.
3. `services.query_service.process_question` calls `services.sql_generation.generate_sql`. It uses `backend.generate_sql` when `GROQ_API_KEY` is set and otherwise uses `generate_sql_demo`.
4. In the Groq path, the backend sends a system message and the user's question as a user message, extracts the completion text and parses its JSON into SQL and an explanation.
5. `services.sql_validation.parse_read_only_select` parses PostgreSQL syntax and allows only one SELECT over approved tables and built-in functions.
6. `services.query_execution.execute_read_only_query` runs the query on Supabase PostgreSQL in a read-only transaction with a statement timeout and row cap.
7. `process_question` returns a result dictionary, which is stored in `st.session_state["outcome"]`.
8. The page draws the SQL, the explanation and the results table, or an inline message if a step failed.

```
question
   |
   v
generate_sql
   |-- GROQ_API_KEY set --> backend.generate_sql --> Groq completion --> JSON parsing
   |-- key not set ------> generate_sql_demo
   |
   v
SQL AST validator -- rejected --> inline blocked message
   |
   v
query executor --- fails -----> inline database error
   |
   v
SQL + explanation + results table
```

Generation exceptions (including invalid or unparseable model responses) are logged and shown as an inline generation error. The SQL safety check runs before database execution.

## 2. Files

| File | Purpose |
|---|---|
| `app.py`, `ui/` | 3-Block SaaS shell and view modules (`public_demo.py`, `workspace.py`, `admin_dashboard.py`, `shared.py`) |
| `services/config.py`, `services/security.py` | `.env`/`st.secrets` loader, `Fernet` encryption, SSRF/private-IP blocker, sliding-window rate limiter |
| `services/demo_db.py` | Isolated 3-table SQLite Public Demo (`departments`, `employees`, `customers`) |
| `services/supabase_client.py`, `services/auth_service.py`, `services/connection_service.py`, `services/admin_service.py` | Supabase Auth/JWT verification, audit & query logs, customer Postgres connections & pool isolation, Admin RBAC API |
| `services/sql_generation.py` | Groq/local-demo query generation routing and schema-injectable target generation |
| `services/sql_validation.py` | Dialect-aware (`postgres`/`sqlite`) AST validator and table/function allowlists |
| `services/query_execution.py` | Read-only, timed, row-capped query execution |
| `services/query_service.py` | Coordinates `process_question`, `process_demo_question`, and `process_custom_postgres_question` |
| `create_db.py` | Creates Supabase tables and seeds rows with maintenance credentials |
| `scale_sample_data.py` | Expands large Supabase fact and history tables to configured targets |
| `db.py` | Creates restricted application (`nl2sql_app`) and maintenance SQLAlchemy engines via `services.config` |
| `migrations/001_readonly_app_role.sql` | Applied SELECT-only role (`nl2sql_app`), grants and RLS policies on 23 company tables |
| `migrations/002_saas_auth_and_connections.sql` | Manual SaaS migration for `user_profiles`, `auth_audit_logs`, `user_connections`, `query_logs` & strict RLS |
| `docs/SECURITY.md` | Consolidated security architecture and SaaS security invariants |
| `CHANGELOG.md` | Chronological project history reconstructed from Day 1 |
| `tests/` | Unit, security, RBAC, billing, and integration tests |
| `requirements.txt` | Streamlit, pandas, Groq SDK, python-dotenv, Faker, SQLAlchemy, psycopg2 and SQLGlot |
| `backend.py` | Groq chat-completion request, system prompt and response parser |

## 3. Structure of app.py

The file is divided into numbered sections, each marked with a comment.

| Section | Contents |
|---|---|
| 1. Imports and page setup | Imports, `st.set_page_config`, environment setup |
| 2. Page styling | `CUSTOM_CSS`, injected once with `st.markdown(..., unsafe_allow_html=True)` |
| 3. Example questions and table descriptions | `EXAMPLES` list and `SCHEMA` dictionary |
| 4. SQL generation and database access | Imported service functions; SQL generation and execution live outside the UI module |
| 5. Query safety checks and result handling | `services.sql_validation` and `services.query_service` |
| 6. Session state and example selection | Session state defaults and the `use_example` callback |
| 7. Reusable display helpers | `section_heading`, `show_error`, `format_sql`, `show_table` |
| 8. Question input and generation controls | Title, text area, example buttons, Generate SQL button |
| 9. Query results and inline error states | Results sections or the matching inline message |
| 10. Database table reference | The collapsed "Database tables" expander |

## 4. Function reference

### generate_sql_demo(question)

| | |
|---|---|
| Input | The question text (string) |
| Returns | A dictionary with `"sql"` and `"explanation"` (both strings) |
| Raises | `ConnectionError` when the question contains "offline" (demo trigger) |
| Module | `services/sql_generation.py` |
| Status | Local fallback used when `GROQ_API_KEY` is not set |

It lowercases the question and checks rules from top to bottom. The first match wins.

| Order | Rule | Result |
|---|---|---|
| 1 | Contains "offline" | Raises an error (demonstrates the API-failure message) |
| 2 | Contains "delete" | Returns a DELETE statement (demonstrates the blocked message) |
| 3 | Contains "bonus" | Returns SQL using a column that does not exist (demonstrates the SQL-failure message) |
| 4 | "top" followed by a number | Highest salaries, limited to that number |
| 5 | Mentions engineering, sales, hr or finance | Employees in that department, unless the question also says average, avg, how many or count |
| 6 | "no employees", "without employees" or "empty department" | Departments with no employees |
| 7 | "how many", "count" or "number of", with "department" | Employee count per department |
| 8 | "average" or "avg", with "salary" | Average salary per department |
| 9 | "hired", "joined", "recent" or "new hire" | Employees hired in the last two years |
| 10 | Anything else | First ten employees |

The order matters. A new rule placed too high can take over questions meant for a later rule.

### generate_sql(question)

This dispatcher checks `os.environ["GROQ_API_KEY"]`. If present, it calls `backend.generate_sql`; otherwise it calls `generate_sql_demo`. Both return `"sql"` and `"explanation"` fields. The app also calls `load_dotenv` at startup so values in the root `.env` file are available in the environment.

### execute_read_only_query(engine, sql, params=None)

| | |
|---|---|
| Input | SQL text (string) |
| Returns | A pandas DataFrame with at most 1,000 rows |
| Raises | `SQLValidationError` or a database error. The query service maps failures to safe statuses. |
| Module | `services/query_execution.py` |

It validates again before acquiring a connection, wraps the query with a row limit, starts a transaction in read-only mode, applies the statement timeout and fixed search path, then explicitly closes the result/connection through context managers. Values supplied by application code are passed as bound parameters.

### Groq prompt and API flow

`backend.py` defines `MODEL` as `openai/gpt-oss-120b` and builds `SYSTEM_PROMPT` with the PostgreSQL schema, allowed query constraints, date guidance, readable column aliases, explanation style and requested JSON object. This is system prompting and schema-aware prompting: the schema gives the model the table and column context it needs, while the rules constrain the requested response.

The user's question is sent separately as a `{"role": "user", "content": question}` message. The backend imports `Groq`, initializes `Groq()` (which reads `GROQ_API_KEY` from the process environment), then makes an OpenAI-style chat-completions request through the Groq SDK with the model, `temperature=0` and the system/user messages. `temperature=0` reduces sampling variability; it does not guarantee correctness or eliminate hallucinations.

The backend reads `completion.choices[0].message.content`, then `parse_reply` extracts JSON text, parses it with `json.loads`, rejects an explicit `"answerable": false`, and returns the `"sql"` and `"explanation"` fields. The prompt requests JSON, but the code does not use a provider-enforced JSON schema; malformed or unusable output raises an exception. `process_question` logs generation exceptions and shows the existing inline generation error.

Authentication is supplied through `GROQ_API_KEY`. `app.py` calls `load_dotenv` on the root `.env` file, and `.gitignore` excludes `.env`. Never commit the key. When the Groq path is active, the user's question is sent to Groq; do not include sensitive data.

### parse_read_only_select(sql)

| | |
|---|---|
| Input | SQL text (string) |
| Returns | Parsed SQLGlot PostgreSQL AST |
| Raises | `SQLValidationError` when the query is not permitted |
| Module | `services/sql_validation.py` |

It requires one parsed SELECT/UNION query, rejects DML/DDL and transaction commands (including operations inside CTEs), row locks, `SELECT INTO`, multiple statements, non-allowlisted functions, and relations outside the approved public tables. `is_read_only_select` is a boolean wrapper for tests and callers that need a predicate.

### process_question(question)

Runs the whole flow and returns a dictionary with a `"status"`. The page reads only this dictionary.

| Status | When | Extra keys |
|---|---|---|
| `empty` | The question is blank or only spaces | none |
| `api_error` | `generate_sql` raised any exception | none |
| `blocked` | PostgreSQL AST validation rejected the SQL | none |
| `sql_error` | Query execution or database connection failed | none |
| `ok` | Everything worked | `sql`, `explanation`, `df` |

Failures are logged to the terminal with `logging.exception`. The page shows only the short message. Database configuration and connection errors are not returned to the page.

### use_example(text)

A button callback. It sets `st.session_state["question"]` to the example text. It is a callback because Streamlit does not allow changing a widget's value after the widget has been drawn in the same run. Callbacks run before the page is redrawn.

### section_heading(text), show_error(title, hint), show_table(df)

| Function | Purpose |
|---|---|
| `section_heading` | Draws a small heading with the `section-heading` style. Text is escaped with `html.escape`. |
| `show_error` | Draws an inline message: a title line and a hint line, with a red left rule. Text is escaped. |
| `format_sql` | Formats SQL clauses and top-level select expressions for display; it does not change the SQL passed to validation or execution. |
| `show_table` | Draws the DataFrame at full width. It tries `width="stretch"` first and falls back to `use_container_width=True`, because older Streamlit versions reject the first form. |

## 5. Session state

Streamlit reruns the whole script on every interaction. Values that must survive a rerun are kept in `st.session_state`.

| Key | Holds | Why it is needed |
|---|---|---|
| `question` | The text in the question box | The text area is linked to it with `key="question"`. The example buttons change it through the callback. |
| `outcome` | The last result dictionary from `process_question`, or `None` | The Generate SQL button is `True` for one run only. Without saving the result, it would disappear on the next click. |

## 6. Interface states

| State | Trigger | What the page shows |
|---|---|---|
| Empty | First load | Title, text box, four example links, Generate SQL button |
| Loading | While `process_question` runs | The text "Generating query" |
| Success | `status` is `ok` | SQL, How it works, Results with a row count |
| Blank question | `status` is `empty` | "Enter a question first." |
| Blocked | `status` is `blocked` | "Only read-only SELECT queries are allowed." |
| SQL failure | `status` is `sql_error` | "The query could not be run on the database." |
| Generation failure | `status` is `api_error` | "The query could not be generated." |

Each message has a one-line hint under it.

## 7. Security

Runtime controls are layered; SQL parsing is not the security boundary by itself:

1. **AST validation:** SQLGlot parses using PostgreSQL syntax. Only one SELECT over the explicit public-table allowlist and built-in function allowlist is accepted. DML/DDL, transaction commands, SELECT INTO, row locks, unapproved functions/tables, and multiple statements are rejected.
2. **Read-only transaction:** each database query sets the transaction read-only before execution.
3. **Resource limits:** a five-second PostgreSQL statement timeout and an outer 1,000-row limit are applied. The search path is set explicitly to `pg_catalog, public`.
4. **Database permissions:** runtime connects only with the dedicated `nl2sql_app` account. Its migration grants SELECT only and enables a read policy for the sample tables. The migration is not automatic and must be applied after review and approval.

An earlier pre-closure audit initially found RLS enabled without policies while queries ran under `postgres`. On 2026-12-15, the manual role migration (`migrations/001_readonly_app_role.sql`) was verified active on Supabase: `nl2sql_app` connects with `NOSUPERUSER`, `NOBYPASSRLS`, `SELECT`-only table grants, and active `nl2sql_app_read` RLS policies across all 23 tables (see [`docs/SECURITY.md`](SECURITY.md) and [`docs/PHASE_1_SECURITY.md`](PHASE_1_SECURITY.md)). If `APP_DB_USER` / `APP_DB_PASSWORD` are missing or invalid, normal app database connections intentionally fail rather than falling back to maintenance credentials.

The shared role's policy permits reads of all rows in the synthetic sample; it is not per-user isolation. Generated SQL can still be semantically incorrect or expensive within configured limits, so the result should be verified before consequential use.

## 8. Theme and styling

| Setting | Where | Value or purpose |
|---|---|---|
| Light theme | `config.toml` | `base = "light"` |
| Accent colour | `config.toml` | `primaryColor = "#1F5C4D"` |
| Page background | `config.toml` | `backgroundColor = "#F7F6F2"` |
| Light grey | `config.toml` | `secondaryBackgroundColor = "#EFEDE6"` |
| Text colour | `config.toml` | `textColor = "#1B1B1B"` |
| Font | `config.toml` | `font = "sans serif"` |
| Page width (820px), padding | `CUSTOM_CSS` | The theme has no setting for it |
| Hiding Streamlit menu, footer, deploy button | `CUSTOM_CSS` | Not available in the theme |
| Thin rules between sections | `CUSTOM_CSS` | Restyles the default divider |
| SQL block (grey, 3px green left border) | `CUSTOM_CSS` | Targets `[data-testid="stCode"]` |
| Example links, primary button | `CUSTOM_CSS` | Targets the containers named `examples` and `generate` |
| Error messages (red left rule) | `CUSTOM_CSS` | Custom classes `msg-error`, `msg-title`, `msg-hint` |

Why containers have keys: `st.container(key="examples")` gives the container the CSS class `st-key-examples`. This is how CSS reaches one group of buttons without affecting all buttons.

Colours used: background `#F7F6F2`, text `#1B1B1B`, secondary text `#6B6B66`, hairline `#DAD8D0`, light grey `#EFEDE6`, accent `#1F5C4D`, error `#A63D2F`.

## 9. Database

`create_db.py` creates the tables in Supabase and inserts the baseline synthetic sample rows. It uses `CREATE TABLE IF NOT EXISTS` and conflict-safe inserts; rerunning it does not delete existing records. It uses the privileged `user` / `password` maintenance connection settings in the root `.env`.

`scale_sample_data.py` expands large fact and history tables after the baseline tables exist. It preserves rows, checks each table against its target, and can be rerun to resume. It uses the maintenance connection, monitors PostgreSQL database size and stops if usage exceeds its 460 MB safety cutoff. Confirm the current Supabase project quota before running it.

`db.create_database_engine()` is for normal app traffic only. It requires `APP_DB_USER` (`nl2sql_app` or `nl2sql_app.<project-ref>`, independent of whether maintenance `user` is present) and `APP_DB_PASSWORD`, applies `connect_timeout = 10` seconds, and does not fall back to admin credentials. `db.create_admin_database_engine()` exists for the explicit schema/data maintenance scripts only. `main.py` checks the restricted app connection.

**departments**

| Column | Description |
|---|---|
| id | Unique number |
| name | Department name |
| location | Office city |

**employees**

| Column | Description |
|---|---|
| id | Unique number |
| name | Full name |
| department_id | Matches `departments.id` |
| job_title | Job title |
| salary | Annual salary |
| hire_date | Date as YYYY-MM-DD |

**projects**

| Column | Description |
|---|---|
| id | Unique number |
| name | Synthetic project name |
| department_id | Matches `departments.id` |
| status | Planning, In Progress, Completed, or On Hold |
| budget | Project budget |

**employee_projects**

| Column | Description |
|---|---|
| id | Unique number |
| employee_id | Matches `employees.id` |
| project_id | Matches `projects.id` |
| assigned_date | Date as YYYY-MM-DD |
| hours_per_week | Planned weekly hours |

**sales**

| Column | Description |
|---|---|
| id | Unique number |
| employee_id | Matches `employees.id` |
| customer | Synthetic customer company |
| product | Product or service |
| amount | Sale amount |
| sale_date | Date as YYYY-MM-DD |

**customers**

| Column | Description |
|---|---|
| id | Unique number |
| name | Synthetic customer company; matches `sales.customer` |
| industry | Customer industry |
| city | Customer city |
| state | Customer state |
| created_at | Date the customer record was created |

**products**

| Column | Description |
|---|---|
| id | Unique number |
| name | Product name; matches `sales.product` |
| category | Product category |
| list_price | Standard listed price |

**orders**

| Column | Description |
|---|---|
| id | Unique number; maps to the corresponding `sales.id` |
| customer_id | Matches `customers.id` |
| employee_id | Matches `employees.id` |
| order_date | Matches the corresponding sale date |
| status | Pending, Completed, or Cancelled |

**order_items**

| Column | Description |
|---|---|
| id | Unique number |
| order_id | Matches `orders.id` |
| product_id | Matches `products.id` |
| quantity | Number of units |
| unit_price | Price per unit; order total is `SUM(quantity * unit_price)` |

Each seeded order has one item and mirrors one row in `sales`. Use either `sales.amount` or `order_items` to calculate revenue, not both in the same aggregation.

**salary_history**

| Column | Description |
|---|---|
| id | Unique number |
| employee_id | Matches `employees.id` |
| effective_date | Date this salary took effect |
| salary | Annual salary from that date |

**project_milestones**

| Column | Description |
|---|---|
| id | Unique number |
| project_id | Matches `projects.id` |
| name | Requirements, Design, Implementation, or Launch |
| due_date | Milestone due date |
| status | Not Started, In Progress, or Completed |

Current Supabase row counts after scaling (23 tables, 1,520,828 rows total):

| Table | Relationships and purpose | Sample rows |
|---|---|---:|
| `departments` | Department lookup | 8 |
| `employees` | Employees across departments | 10,000 |
| `projects` | Department projects | 2,000 |
| `employee_projects` | Employee-to-project assignments | 100,000 |
| `sales` | Sales transactions | 100,000 |
| `customers` | Customer directory | 10,000 |
| `products` | Product catalog | 10 |
| `orders` | Orders corresponding to sales | 100,000 |
| `order_items` | Product lines corresponding to sales | 100,000 |
| `salary_history` | Employee salary changes | 100,000 |
| `project_milestones` | Project delivery milestones | 100,000 |
| `office_locations` | Office directory used by employee location history | 8 |
| `employee_location_history` | Employee-to-office assignments; `end_date IS NULL` means current | 100,000 |
| `performance_reviews` | Employee reviews, with a different employee as reviewer | 100,000 |
| `leave_requests` | Employee leave type, dates, requested days, and approval status | 100,000 |
| `training_courses` | Course catalog | 12 |
| `employee_training` | Employee enrollment, completion status, and score | 100,000 |
| `vendors` | Vendor directory | 40 |
| `purchase_orders` | Vendor orders created by employees | 99,375 |
| `purchase_order_items` | Product lines for purchase orders | 100,000 |
| `vendor_invoices` | Vendor invoices linked to purchase orders | 99,375 |
| `vendor_payments` | Payments linked to invoices | 100,000 |
| `support_tickets` | Customer issues with optional employee assignment | 100,000 |

The expanded Supabase database measured 220.7 MB after loading. The local `company.db` file remains the original 19,165-row SQLite snapshot and is not used by the app. It has not been refreshed with the expanded Supabase data. Faker generates synthetic names and business data; generated dates are relative to the day each script runs.

The table and column descriptions appear in the `SCHEMA` dictionary in `app.py` and `SCHEMA_TEXT` in `backend.py`; both should stay aligned with the database.

## 10. Prompt design

The prompt demonstrates these techniques:

- **System prompt:** `SYSTEM_PROMPT` sets the model's role and supplies the schema, dialect, restrictions and explanation requirements.
- **User prompt:** the submitted natural-language question is sent in a separate user message.
- **Schema-aware context:** `SCHEMA_TEXT` lists the actual tables, columns, relationship and useful value/date information. Keep it synchronized with `create_db.py`.
- **Instructions and constraints:** the system prompt asks for one read-only PostgreSQL SELECT, forbids invented schema names, requests readable aliases and limits the explanation to plain language.
- **Structured response:** the system prompt requests one JSON object with `answerable`, `sql` and `explanation`. `parse_reply` parses and validates required content, but this is prompt-requested JSON rather than provider-enforced schema output.
- **Temperature:** the request sets `temperature=0` to reduce variation. It is not a factuality or safety guarantee.

The schema and constraints help the model but cannot prevent hallucinations. The model may invent a column, misunderstand the user's intent, or return a plausible query with incorrect logic. JSON parsing checks response shape and the PostgreSQL AST validator enforces the supported query policy; neither proves that the result is correct. The result should be verified before being used for consequential decisions.

## 11. Known limitations

- The Groq response is not guaranteed to be correct, even when it parses and passes AST validation.
- The SQL validator only admits a subset of PostgreSQL. Safe expressions outside the table/function allowlists are rejected until reviewed and added.
- The database role migration and restricted app credentials require an administrator's manual setup; the current admin login is not used as a fallback.
- Without `GROQ_API_KEY`, `generate_sql_demo` uses fixed keyword rules and falls back to a general first-ten-rows query.
- There is no user login or per-user data isolation. Rate limiting is outside this phase.
- The sample data is not real employee data.

## 12. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `.venv\Scripts\activate` is blocked by PowerShell | Script execution is disabled | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` in that terminal, then activate again. The setting lasts for that terminal only. |
| `streamlit` is not recognised | The venv is not active, so the package went to the user install | Activate the venv and run `pip install -r requirements.txt`. Or use `python -m streamlit run app.py`. |
| Welcome prompt asks for an email on first run | Streamlit's one-time prompt | Press Enter to leave it blank. |
| Browser page is blank | Server not running, or an old tab | Check the terminal for a Local URL. Open a fresh tab and press Ctrl+Shift+R. Check whether the port is 8502 or higher. |
| Theme not applied (background is white) | `.streamlit` is a file, not a folder, or is in the wrong place | It must be a folder named `.streamlit`, next to `app.py`, containing `config.toml`. |
| Ctrl+C shows `ConnectionResetError` | Windows closes the browser connection during shutdown | Harmless. Close the browser tab, or kill the terminal. |
| App database connection fails | Restricted app credentials or role migration are missing | Follow `docs/PHASE_1_SECURITY.md`, verify `APP_DB_USER` / `APP_DB_PASSWORD`, and run `python main.py`. Do not point the app to the maintenance/admin login. |
| Groq generation fails | `GROQ_API_KEY` is missing/invalid, the model is unavailable, or the API response is unusable | Check the key in `.env`, the terminal log and the current Groq model list. Without a key, the app uses the local demo rules. |
| Table does not appear | Older Streamlit version | `show_table` already falls back. Upgrade with `pip install --upgrade streamlit` if it persists. |
| Nothing happens after clicking Generate SQL | The question box is empty, or the file was not saved | Enter a question, save the file, and click Rerun. |

## 13. Week 1 learning outcomes

1. **Understand how LLMs work:** The backend sends a system prompt plus a user question to a chat-completion model. The schema provides context; the model generates SQL and an explanation. Hallucinations remain possible, so generated SQL and results need review.
2. **Learn prompting techniques:** The implementation demonstrates system prompting, user prompting, schema-aware prompting, explicit instructions and constraints, a requested structured JSON response, and the effect/limitation of `temperature=0`.
3. **Get familiar with OpenAI-style APIs:** The Groq SDK uses chat-completion message roles and a completion response. The code shows environment-based authentication, client initialization, model selection, request creation, content extraction, JSON parsing and exception handling.
4. **Build a simple AI application:** The Streamlit question flows through Python to Groq (or the local fallback), JSON parsing, the SQL safety check, a read-only PostgreSQL transaction, DataFrame creation and display of the SQL, explanation and results.

## 14. What happens during an LLM request

The Groq model has already been trained before this app calls it. A request is inference, not additional training: the system instructions and user question form the context, and the model generates a response conditioned on that context by predicting likely next tokens in sequence. `SCHEMA_TEXT` helps by providing the database names and relationships for this request; it does not change the model or the database.

The model can still produce a confident-looking answer that is wrong. It may misunderstand the question, use a real column incorrectly, or invent something that sounds plausible. The SQL checker only applies its text rules, so it does not confirm that the result answers the user's question. Check generated queries and results before relying on them.

## 15. Maintenance map

| If a change is needed in... | Update... | Reason |
|---|---|---|
| Database tables, columns or sample rows | `create_db.py`, `backend.py` (`SCHEMA_TEXT`) and `app.py` (`SCHEMA`) | The database, model context and page's schema reference need to agree. |
| Model instructions or response format | `backend.py` (`SYSTEM_PROMPT` and `parse_reply`) | The prompt describes what the model should return; the parser determines what the app can accept. |
| Groq model or request settings | `backend.py` (`MODEL` and `generate_sql`) | The model ID, temperature and messages are set at the API boundary. Check the current Groq model list before changing the ID. |
| No-key demo responses | `services/sql_generation.py` (`generate_sql_demo`) | These keyword rules are only the local fallback, not the Groq prompt. |
| SQL safety policy | `services/sql_validation.py` | PostgreSQL AST policy and table/function allowlists run before execution. |
| Query execution limits | `services/query_execution.py` | Read-only transaction, statement timeout, search path, row cap and connection cleanup. |
| Query orchestration | `services/query_service.py` | Generation, validation, execution, and safe status mapping. |
| Page wording or display | `app.py` sections 2 and 7–10 | CSS, shared display helpers and page sections live in the same file. `format_sql` changes display formatting only. |
| Python packages | `requirements.txt` | Keep installed dependencies documented with the project. |
| API/database credentials | Root `.env` and `.gitignore` | Keep `GROQ_API_KEY` and Supabase database credentials out of source code and version control. Never paste values into documentation or screenshots. |

Run unit tests separately from live Supabase integration tests (see [`docs/TESTING.md`](TESTING.md) for full details and the test-case register). In `tests/test_query_execution.py`, `PostgreSQLQueryExecutionTests` uses `create_admin_database_engine()` only inside read-only transactions to check executor mechanics, whereas `RestrictedAppRoleExecutionTests` uses `create_database_engine()` (`nl2sql_app`) to verify runtime-role privileges and write denial.

## 16. Run and check changes

The setup commands are in `README.md`. The usual app command is:

```
python -m streamlit run app.py
```

For a quick syntax check after Python edits:

```
python -m compileall -q app.py backend.py db.py services ui tests
```

Then run offline unit tests (50 tests) and live Supabase integration tests (10 tests) separately:

```
python -m unittest tests.test_database_config tests.test_query_service tests.test_sql_validation tests.test_backend tests.test_public_demo tests.test_security_and_ssrf tests.test_auth_service tests.test_connections_and_isolation tests.test_admin_service tests.test_ai_intelligence -v
python -m unittest tests.test_query_execution -v
```

To check the Groq path, use a valid key and a non-sensitive test question; that sends the question to Groq.

## 17. Suggested project walkthrough

1. Start with the problem: users need answers from employee data without writing SQL.
2. Show the Streamlit page and enter one of the example questions.
3. Trace the request: `app.py` selects the Groq path when the key is configured; `backend.py` sends the system prompt and question, then parses the completion as JSON. Without a key, the local demo rules are used.
4. Explain the validation and execution layers: SQLGlot enforces the query policy, then the restricted database role and read-only timed transaction provide independent execution controls.
5. Show the displayed SQL, explanation and result rows. Explain that generated SQL is not guaranteed correct and should be checked before being used for decisions.

The main learning point is the complete path from a natural-language request to a result table, not just the model call. The schema and prompt guide generation, while Python handles parsing, safety checks, database access and display.

## 18. Change record

| Date | Change | Reason / impact |
|---|---|---|
| 2026-12-09 | Tightened the example and page spacing, added structured SQL display, and aligned the README and technical guide with the current Groq flow and Week 1 outcomes. Clarified that temperature zero reduces variability but does not ensure correctness. | Makes the page easier to scan and keeps the project notes aligned with the implementation. No query-generation or database behavior was changed in this documentation update. |
| 2026-12-15 | Completed Phase 0 SaaS baseline hardening and documentation: added `connect_timeout = 10` and independent `APP_DB_USER` validation in `db.py`, updated `salary_history` schema description in `backend.py`, added `test_backend.py` and `RestrictedAppRoleExecutionTests` (`nl2sql_app`), reconstructed `CHANGELOG.md` from Day 1, and added `DEVELOPMENT_PLAN.md`, `SECURITY.md`, and `TESTING.md`. | Establishes a verified, cleanly documented, and separately tested baseline before Phase 1 Public Demo implementation. |
| 2026-12-15 | Implemented Block 1 SaaS architecture: isolated 3-table SQLite Public Demo (`services/demo_db.py`), Supabase Auth + audit/query logs (`services/auth_service.py`, `migrations/002_saas_auth_and_connections.sql`), encrypted tenant-isolated PostgreSQL connections with SSRF protection (`services/connection_service.py`, `services/security.py`), server-verified Admin Dashboard (`services/admin_service.py`, `ui/admin_dashboard.py`), and modular 3-block Streamlit shell (`app.py`, `ui/`). | Delivers public exploration, multi-user BYO-database workspaces, dedicated 23-table Presentation Demo access, and admin governance while preserving all 23-table `nl2sql_app` safeguards. Verified by `compileall`, 45 offline unit tests PASS, and 10 live Supabase `nl2sql_app` integration tests PASS. |
| 2026-12-16 | Completed Block 2 AI Intelligence (`services/ai_intelligence.py`), Block 3 Results/Charts/Exports (`services/export_service.py`, `openpyxl`), tenant-isolated CSV/Excel/SQLite dataset uploads (`services/dataset_service.py`), Google/Apple OAuth + `HttpOnly` session cookies (`services/auth_service.py`, `web_app.py`), multi-line SQL clause formatting (`format_sql_for_display`), custom Starlette web UI (`web/index.html` with animated `#how-it-works` first and `#demo` second, `web/login.html` + `web/assets/mascot.png`, `web/workspace.html`, `web/404.html`), loading/refresh flash fixes (`#ws-loader`, `#auth-overlay`, `Cache-Control: no-store`, `try/finally` submit guards), and `unslop` UI polish. | Completes the full 3-block SaaS platform across both the custom web app (`http://127.0.0.1:8000`) and Streamlit. Verified by `compileall`, `git diff --check`, `69` offline unit tests PASS (`3.902s`), `10` live Supabase integration tests PASS (`21.309s`), and live Supabase Google OAuth verification. |
| 2026-12-22 | Completed Multi-Tenant RBAC (`services/tenant_service.py`, `services/auth_service.py`, `web_app.py`, `web/workspace.html`, `migrations/003_multi_tenant_rbac.sql`, `migrations/004_audit_append_only.sql`, `scripts/seed_demo_tenants.py`, `tests/test_tenant_rbac.py`): added role editing (`PUT /api/tenant/roles/{role_id}`), last-admin protection, `tenant_id`-scoped `query_logs` and `auth_audit_logs`, server-side `can_export` enforcement, and `"No access. Contact your admin."` UI state. | Enforces tenant and department isolation across queries, exports, history, and role management; verified via full automated test suite. |
| 2026-12-28 | Multi-agent security & reliability audit hardening (`ea62fe5`..`94722c1`): rejected MySQL executable comments, fixed lexical CTE scoping/quoted case/parameterized `LIMIT`, enforced MySQL/MSSQL TLS verification and MongoDB pipeline validation, unpacked v2 connector secret envelopes, failed closed in `resolve_user_tenant_context()`, persisted rotated session cookies via middleware, hardened CSRF/rate-limiting/JSON validation, closed solo deferred-trial fail-open and concurrent quota overshoot, included pending spend in billing caps, redacted chained exceptions & retry URIs, hardened dataset/export handling, and prepared `migrations/013_tighten_rls_policies.sql` and `migrations/014_audit_fk_and_grants_hygiene.sql` (unapplied). | Resolves HIGH, MEDIUM, and LOW audit findings across SQL validation, connectors, auth/RBAC, billing/gateway, web middleware, datasets/exports, and migrations; see `CHANGELOG.md` and `docs/SECURITY.md` for details. |

Add a dated row here when making a project change. Note the files affected, why the change was needed and which checks were run.

---

## AI Provider Options (BYOK) & Usage Billing Architecture (Milestone 1)

### 1. Centralized AI Gateway (`services/ai_gateway.py`)
- Every LLM call across the application (`backend.complete_chat_with_fallback`, `services/ai_intelligence.py`, `services/connectors.py`, `web_app.py` MongoDB query path) routes through `invoke_ai_chat()`.
- `web_app.api_connections_query` and `web_app.api_datasets_query` bind the server-resolved `tenant_id` using `set_ai_tenant_context()` / `reset_ai_tenant_context()`.
- **Resolution order:**
  1. If an active encrypted BYOK key exists for the tenant in `tenant_api_keys`, `invoke_ai_chat()` decrypts it server-side (`get_decrypted_tenant_ai_key`) and calls that provider's `AIProviderAdapter`.
  2. Otherwise, it uses the platform's `GroqAdapter` (`GROQ_API_KEY`).
  3. Gemini fallback (`GeminiAdapter`) is disabled by default and runs only when `ENABLE_GEMINI_FALLBACK=1` and `GEMINI_API_KEY` is set.

### 2. Universal Provider Adapters (`services/ai_providers.py`)
- `AIProviderAdapter` defines `chat_completion()` and `validate_key()` (one minimal test call before saving).
- Supported adapters (zero new dependencies): `groq`, `openai` (supports custom `https://` base URL), `anthropic`, `gemini`, `deepseek`, `openrouter`, `mistral`, `together`, `fireworks`, `xai`, `perplexity`, and `custom` (any OpenAI-compatible `https://` endpoint).
- Custom `https://` URLs pass `_validate_and_resolve_https_url()` and `_PinnedHTTPSConnection`: DNS is resolved once, private/loopback/link-local/metadata/multicast/reserved IPs are rejected, TCP connects strictly to the pre-validated IP (preserving `original_host` for TLS SNI and certificate hostname verification), and HTTP `301/302/303/307/308` redirects are rejected without forwarding credentials.

### 3. Encrypted Key Management & Endpoints (`services/ai_key_crypto.py`, `services/ai_key_service.py`)
- `encrypt_ai_api_key()` / `decrypt_ai_api_key()` use Fernet authenticated encryption with `AI_KEY_MASTER_KEY` from the environment (supporting rotation via `AI_KEY_MASTER_KEY_V2`..`V9` and per-row `key_version`).
- `ApiKeyRedactionFilter` is installed on the root logger to scrub `AI_KEY_MASTER_KEY*`, `GROQ_API_KEY`, `GEMINI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `DB_CREDENTIAL_KEY`, and common token prefixes (`gsk_`, `sk-`, `sk-ant-`, `AIza`, `Bearer`).
- Endpoints in `web_app.py`:
  - `GET /api/tenant/ai-status` — authenticated workspace members (returns non-secret `mode` and `provider` only).
  - `GET /api/tenant/ai-providers` — Company Admin only.
  - `GET /POST /DELETE /api/tenant/ai-key` — Company Admin only (`_require_tenant_admin`); returns masked metadata (`••••last4`) and records `api_key_set`, `api_key_replaced`, `api_key_deleted` in `public.auth_audit_logs` with zero key material.
- UI in `web/workspace.html`: **AI Provider & API Key (BYOK)** card inside `Team & RBAC` (admin-only) and read-only `#cust-ai-status-line` in `Query Database`.

### 4. Migration `005_ai_provider_billing.sql` & Configuration Variables
- **Status:** Prepared and **not applied** (awaiting explicit review/approval).
- **Tables (in `public` with RLS enabled, zero `anon`/`authenticated` policies, `REVOKE ALL` from `PUBLIC`, `anon`, `authenticated`, `nl2sql_app`):**
  - `tenant_billing`, `tenant_api_keys`, `usage_events`, `credit_ledger` (append-only trigger), `model_pricing`, `platform_limits`, `usage_alerts`, `solo_usage`.
- **Transactional RPCs (`SECURITY DEFINER`, `SET search_path = public, pg_temp`, `EXECUTE` granted only to `service_role`):**
  - `billing_reserve_usage`, `billing_settle_usage`, `billing_release_usage`, `billing_apply_credit_entry` — lock `tenant_billing ... FOR UPDATE`, account for in-flight `'reserved'` rows, validate all arguments (`ERRCODE = '22023'`), and keep `credit_ledger` and `credits_balance_minor` consistent.
- **Environment variables:** `AI_KEY_MASTER_KEY` (required for BYOK encryption, optional `AI_KEY_MASTER_KEY_V2`..`V9` for rotation), `GROQ_API_KEY`, `ENABLE_GEMINI_FALLBACK` (`0` by default), `GEMINI_API_KEY`, `TEST_BILLING_PG_DSN` (isolated test PostgreSQL only).
- **Remaining steps (Milestone 2+ & Deployment):** Review and apply `migrations/005_ai_provider_billing.sql`, run `tests/test_billing_concurrency_pg.py` against an isolated PostgreSQL test DB, set `AI_KEY_MASTER_KEY` on Render, and wire Milestone 2 metering/quota enforcement in `invoke_ai_chat()`.

---

## Milestone 2 — Billing, Usage Metering & Enforcement (`services/billing_service.py`)

- **Billing Modes (`tenant_billing.billing_mode`):**
  - `own_key` (BYOK): Decrypts the tenant's active key, calls their `AIProviderAdapter`, records `key_source = 'tenant'` with `cost_minor = 0`, and consumes zero platform allowance or credits (also unaffected by `PLATFORM_AI_KILL_SWITCH` or `global_daily_cap_minor`).
  - `free_trial`: Platform `GroqAdapter` (default) up to `free_quota_total` (`50` per tenant default). One user question consumes **1** trial unit across internal calls (`p_consume_trial_unit`) while recording every actual provider call in `usage_events`.
  - `credits`: Pay-as-you-go prepaid balance (`credits_balance_minor`) deducted in minor units using integer arithmetic (`calculate_token_cost_minor` against `model_pricing`).
- **Platform & Solo/Demo Controls:**
  - `platform_kill_switch` (`PLATFORM_AI_KILL_SWITCH=1` or `platform_limits`), `global_daily_cap_minor`, `uncertain_daily_cap_per_tenant`, per-tenant rate limit (`SlidingWindowRateLimiter`, 30 req/60s), `max_prompt_chars`, `max_output_tokens`, `monthly_spend_limit_minor` (blocks at 100%, creates `usage_alerts` at 50/80/100%), `public_demo_daily_cap`, and `solo_usage` (`25` free queries per `user_id` via `billing_consume_solo_quota`, showing `"Create or join a company to continue."` when exhausted).
- **Failure Classification & Reconciliation:**
  - `connection_refused` -> `released` (0 charge); `auth_error`/`bad_request`/`rate_limit`/`quota_exhausted`/`server_error` -> `failed` (0 charge); `timeout`/`unknown` -> `uncertain` (0 charge to tenant; estimated `reserved_minor` kept for global cap & operator reconciliation).
  - `reconcile_tenant_credit_balance()` compares `tenant_billing.credits_balance_minor` against `SUM(credit_ledger.amount_minor)` and reports any mismatch without silently modifying balances.
- **Endpoints & UI:** `GET /api/tenant/billing` (full summary for Company Admin, read-only quota line for members/solo), `PUT /api/tenant/billing` (admin-only `billing_mode`, `monthly_spend_limit_minor`, `allow_platform_fallback`), and the **Billing Mode & Usage** controls in [web/workspace.html](file:///c:/Users/Divit%20Shah/nl2sql/web/workspace.html).

---

## Milestone 3 — Intelligent SQL Planning & Verification Agent (`services/sql_agent.py`)

- **Configuration (OFF by default):** Per-tenant `tenant_agent_settings` (`enabled = false`, `max_review_attempts = 2`, `max_tool_calls = 6`, `token_budget = 8000`), configurable by `Company Admin` via `GET/PUT /api/tenant/agent` and the `Team & RBAC` UI panel in [web/workspace.html](file:///c:/Users/Divit%20Shah/nl2sql/web/workspace.html).
- **Workflow & Complexity Gate:**
  1. When `enabled = false`, the single-call NL-to-SQL flow is unchanged.
  2. When `enabled = true`, `needs_agent_verification()` skips extra LLM calls for simple valid single-table queries and activates for joins, CTEs, `SELECT *`, wide projections, or aggregation/analytical cues.
  3. Runs RBAC-scoped tools (`list_allowed_tables`, `describe_table`, `analyze_sql_structure`, and read-only `explain_query` — never `EXPLAIN ANALYZE`, never returns result rows).
  4. Reviewer LLM (`step = "review"`) emits a verdict (`ok`, `simplify`, `incorrect`, `ambiguous`). Only `simplify` and `incorrect` trigger repair (`step = "repair"`), followed by mandatory deterministic SQLGlot validation (`parse_read_only_select`).
- **Billing & Security:** All agent calls pass through `services/ai_gateway.py` with a shared `question_id` and `step` (`plan`/`generate`/`review`/`repair`), consuming **1** free-trial unit per user question while metering every actual provider call individually. Zero database result rows or chain-of-thought ever leave the server; UI shows only simple step labels (`Planning → Generating SQL → Checking SQL → Improving SQL`).
- **Migration `006_sql_agent.sql` (Not Applied):** Adds `question_id`/`step` to `usage_events`, `tenant_agent_settings`, and `agent_runs` with RLS enabled, zero `anon`/`authenticated` policies, and `REVOKE ALL` from `PUBLIC`, `anon`, `authenticated`, and `nl2sql_app`.
- **Synthetic Benchmark (`scripts/benchmark_sql_agent.py`, 26 questions × 3 reps = 78 runs, mocked reviewer/repair responses):**
  - Baseline: `60/78` (`76.9%`) correct, `9` unnecessary JOINs, `15` `SELECT *` queries, `22,230` tokens, `234` minor units, `4.355 ms` avg latency.
  - Agent-Enabled: `66/78` (`84.6%`) correct, `0` unnecessary JOINs, `0` `SELECT *` queries, `96` review calls, `30` repair calls, `50,820` tokens, `486` minor units, `8.698 ms` avg latency.

---

## Solo BYOK & Workspace UI Updates (`migrations/011_solo_api_keys.sql`, `web/workspace.html`)

- **Solo BYOK (`services/ai_key_service.py`, `services/billing_service.py`, `services/ai_gateway.py`, `web_app.py`):**
  - `get_user_ai_key_status()`, `set_user_ai_key()`, `delete_user_ai_key()`, and `get_decrypted_user_ai_key()` manage per-user Fernet-encrypted keys in `public.user_api_keys` (`011_solo_api_keys.sql`, `FORCE ROW LEVEL SECURITY`, `service_role`-only).
  - `/api/tenant/ai-providers` and `GET/POST/DELETE /api/tenant/ai-key` route Solo users (`ctx is None`) to `user_api_keys` while keeping `403` enforcement for non-admin company members.
  - When a Solo user has an active BYOK key, `ai_gateway.invoke_ai_chat()` executes with their key without consuming `solo_usage` free-trial quota; otherwise it falls back to the 25-query `solo_usage` allowance.
- **Workspace & Login UI (`web/login.html`, `web/workspace.html`):**
  - Removed Apple OAuth from `/login` (Google OAuth + Email/Password remain).
  - Solo users see **Workspace & AI** (with **AI Provider & Key** BYOK controls and **Free Allowance Remaining**, plus optional Create/Join Company below).
  - AI Analysis uses `scoreMetricCol()` and strict date detection, replaces the polyline line chart with an interactive emerald **ActivityRibbon** scrubber, wraps the BYOK key input in a hold-to-reveal **KeyReveal** field (5s auto-hide), and renders `#cust-run-btn` as a WebGL2 **SpecularButton** with CSS border fallback.
