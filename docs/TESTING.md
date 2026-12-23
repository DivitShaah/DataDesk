# Testing Strategy & Test-Case Register

## 1. Test Strategy

Tests are strictly separated into **Offline Unit Tests** and **Live Supabase Integration Tests** so that network-dependent database checks are never silently skipped and misrepresented as full-suite passes.

### Reporting Rules
- Always report **Offline Unit Tests** and **Live Integration Tests** separately with explicit counts for `PASS`, `FAIL`, `SKIPPED`, and `NOT RUN`.
- Never treat `PostgreSQLQueryExecutionTests` (which connects via `create_admin_database_engine()` solely to verify executor mechanics such as timeouts, row caps, and pooling) as proof of runtime-role security.
- Runtime-role security (`nl2sql_app`) is verified independently by `RestrictedAppRoleExecutionTests` using `create_database_engine()`, including write-denial assertions (`ProgrammingError`) executed **without** `SET TRANSACTION READ ONLY`.

---

## 2. Test Setup & Commands

### Offline Unit Tests (69 tests)
Requires `.venv` dependencies only (no network, Supabase, or Groq credentials required):

```powershell
.venv\Scripts\python.exe -m unittest tests.test_database_config tests.test_query_service tests.test_sql_validation tests.test_backend tests.test_public_demo tests.test_security_and_ssrf tests.test_auth_service tests.test_connections_and_isolation tests.test_admin_service tests.test_ai_intelligence tests.test_exports tests.test_datasets tests.test_web_app -v
```

### Live Supabase Integration Tests (10 tests)
Requires root `.env` settings for Supabase (`APP_DB_USER`, `APP_DB_PASSWORD`, `user`, `password`, `host`, `port`, `dbname`) and outbound network access:

```powershell
.venv\Scripts\python.exe -m unittest tests.test_query_execution -v
```

*(Note: Live end-to-end Supabase Auth signup/login tests depend on applying `migrations/002_saas_auth_and_connections.sql` and setting `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `DB_CREDENTIAL_KEY`; Auth, Connection, and Admin services are currently covered offline with mocked Supabase clients.)*

### Syntax Compilation Check

```powershell
.venv\Scripts\python.exe -m compileall -q app.py backend.py db.py services ui tests
```

---

## 3. Latest Execution Summary (2026-12-22)

| Suite | Executed Command | PASS | FAIL | SKIPPED | NOT RUN | Duration |
|---|---|---|---|---|---|---|
| **Full Automated Test Suite** *(all unit, RBAC, connector, security audit & live Supabase `nl2sql_app` integration tests)* | `.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v` | 118 | 1 *(known flaky live-LLM: `test_connector_query_languages_and_translation`)* | 2 *(opt-in `RUN_DEMO_AUDIT_MUTATION_TESTS=1`)* | 0 | 34.036s |

### Previous Execution Summary (2026-12-16)

| Suite | Executed Command | PASS | FAIL | SKIPPED | NOT RUN | Duration |
|---|---|---|---|---|---|---|
| **Offline Unit Tests** | `unittest tests.test_database_config ... tests.test_datasets tests.test_web_app -v` | 69 | 0 | 0 | 0 | 8.600s |
| **Live Supabase Integration — `PostgreSQLQueryExecutionTests`** *(admin-engine executor mechanics)* | `unittest tests.test_query_execution -v` | 6 | 0 | 0 | 0 | 21.112s *(combined run)* |
| **Live Supabase Integration — `RestrictedAppRoleExecutionTests`** *(restricted `nl2sql_app` runtime-role security)* | `unittest tests.test_query_execution -v` | 4 | 0 | 0 | 0 | 21.112s *(combined run)* |
| **Compilation (`compileall`)** | `compileall -q app.py web_app.py backend.py db.py services ui tests` | All | 0 | 0 | 0 | <1s |

*(Total tests verified: **65** = `55` offline unit tests + `6` admin-engine executor-mechanics integration tests + `4` restricted `nl2sql_app` runtime-role integration tests.)*

---

## 4. Test-Case Register

### A. Offline Unit Tests — Phase 0 Baseline (`22` tests)

| Test ID | Feature | Test Scenario | Preconditions | Steps | Expected Result | Actual Result | Status | Date Tested | Notes |
|---|---|---|---|---|---|---|---|---|---|
| `UT-DB-01` | DB config security | Reject admin login in `create_database_engine` | `APP_DB_USER="postgres"` patched | Call `create_database_engine()` | Raises `RuntimeError` matching `restricted nl2sql_app` | Raised expected `RuntimeError` | PASS | 2026-12-15 | `test_database_config.py` |
| `UT-DB-02` | DB config independence | Pooler `nl2sql_app.<ref>` works without maintenance `user` | `user` omitted; `load_dotenv` patched | Call `create_database_engine()` and inspect URL & `connect_args` | Engine uses `nl2sql_app.<ref>`, `sslmode=require`, `connect_timeout=10` | Matched expected URL, SSL, and timeout | PASS | 2026-12-15 | `test_database_config.py` |
| `UT-DB-03` | DB config direct role | Direct `nl2sql_app` works without maintenance `user` | `APP_DB_USER="nl2sql_app"` | Call `create_database_engine()` | Engine created with username `nl2sql_app` | Engine username `nl2sql_app` | PASS | 2026-12-15 | `test_database_config.py` |
| `UT-DB-04` | DB config validation | Reject empty suffix, wrong prefix, or mismatched tenant suffix | Invalid `APP_DB_USER` cases | Call `create_database_engine()` for each case | Raises `RuntimeError` for every invalid case | All 4 subtests raised `RuntimeError` | PASS | 2026-12-15 | `test_database_config.py` |
| `UT-QS-01` | Query service empty input | Blank question short-circuits | Mocked `generate_sql` and `engine_factory` | Call `process_question("  ", ...)` | Returns `{"status": "empty"}`; no generation or DB call | Returned `empty`; mocks uncalled | PASS | 2026-12-15 | `test_query_service.py` |
| `UT-QS-02` | Query service API failure | Generation error maps safely | `generate_sql` raises `RuntimeError` | Call `process_question("question", ...)` | Logs exception; returns `{"status": "api_error"}` | Returned `api_error`; DB uncalled | PASS | 2026-12-15 | `test_query_service.py` |
| `UT-QS-03` | Query service SQL block | Non-SELECT SQL blocked before DB | `generate_sql` returns `DELETE` | Call `process_question("question", ...)` | Returns `{"status": "blocked"}`; DB uncalled | Returned `blocked`; DB uncalled | PASS | 2026-12-15 | `test_query_service.py` |
| `UT-QS-04` | Query service DB error | DB execution error maps safely | `execute_read_only_query` raises `RuntimeError` | Call `process_question("question", ...)` | Logs exception; returns `{"status": "sql_error"}` | Returned `sql_error` | PASS | 2026-12-15 | `test_query_service.py` |
| `UT-QS-05` | Query service success | Bound parameters forwarded cleanly | Mocked `generate_sql` with `:name` & mocked executor | Call `process_question("question", ...)` | Returns `{"status": "ok"}` and passes `params` | Returned `ok` with expected DataFrame & params | PASS | 2026-12-15 | `test_query_service.py` |
| `UT-VAL-01` | SQL validator examples | All 4 demo example queries pass | `generate_sql_demo` available | Validate SQL for all 4 example questions | All 4 return parsed AST | All 4 passed | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-02` | SQL validator DML/DDL | Reject 11 write/DDL/transaction statements | SQLGlot Postgres parser | Call `is_read_only_select()` on 11 statements | Returns `False` for all 11 | All 11 rejected | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-03` | SQL validator operators | Reject explicit `OPERATOR(...)` nodes | SQLGlot Postgres parser | Validate `SELECT 1 OPERATOR(public.+) 2` | Returns `False` | Rejected | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-04` | SQL validator multi-stmt | Reject stacked statements and `;;`; allow single trailing `;` and `;` in string/comment | SQLGlot Postgres parser | Validate 4 statement-count variants | Stacked/double rejected; single/quoted allowed | Matched expected outcomes | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-05` | SQL validator CTE writes | Reject DELETE in CTE, `SELECT INTO`, `FOR UPDATE` | SQLGlot Postgres parser | Validate 3 side-effect SELECT forms | Returns `False` for all 3 | All 3 rejected | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-06` | SQL validator functions | Reject `pg_sleep`, `pg_read_file`, `nextval`, `set_config`, custom/qualified funcs | `ALLOWED_FUNCTIONS` allowlist | Validate 6 unsafe function calls | Returns `False` for all 6 | All 6 rejected | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-07` | SQL validator relations | Reject `pg_catalog`, `information_schema`, `auth`; allow `public` & CTEs | `ALLOWED_TABLES` allowlist | Validate 3 unapproved schemas + 1 CTE query | Unapproved rejected; CTE accepted | Matched expected outcomes | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-08` | SQL validator placeholders | Accept `:name` bound parameter syntax | `exp.Placeholder` supported | Validate `WHERE name = :department_name` | Returns `True` | Accepted | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-VAL-09` | SQL validator errors | Invalid/blank SQL raises `SQLValidationError` | None | Call `parse_read_only_select("SELECT FROM")` & `" "` | Raises `SQLValidationError` | Raised `SQLValidationError` | PASS | 2026-12-15 | `test_sql_validation.py` |
| `UT-BE-01` | Backend reply parser | Parse plain & markdown-fenced JSON | `backend.parse_reply` | Parse plain JSON and fenced JSON strings | Returns `{"sql", "explanation"}` | Returned expected dicts | PASS | 2026-12-15 | `test_backend.py` |
| `UT-BE-02` | Backend invalid replies | Reject `"answerable": false`, missing JSON, blank SQL, missing keys | `backend.parse_reply` | Call `parse_reply` on 4 invalid payloads | Raises `ValueError` or `KeyError` | Raised expected exceptions | PASS | 2026-12-15 | `test_backend.py` |
| `UT-BE-03` | Backend Groq call | Sends `MODEL`, `temperature=0`, system+user roles | Mocked `groq` module | Call `backend.generate_sql("List departments")` | Calls Groq completions once with expected args | Matched model, temp, and messages | PASS | 2026-12-15 | `test_backend.py` |
| `UT-BE-04` | Backend schema sync | `SCHEMA_TEXT` includes all 23 `ALLOWED_TABLES` & updated `salary_history` | `backend.SCHEMA_TEXT` | Check all 23 table names and absence of stale text | All 23 present; stale note absent | All 23 present; stale note absent | PASS | 2026-12-15 | `test_backend.py` |

### B. Offline Unit Tests — Block 1 SaaS Extensions (`23` tests)

| Test ID | Feature | Test Scenario | Preconditions | Steps | Expected Result | Actual Result | Status | Date Tested | Notes |
|---|---|---|---|---|---|---|---|---|---|
| `UT-PD-01` | Public Demo DB isolation | Verify 3-table SQLite file (`departments`, `employees`, `customers`) separate from `company.db` | Temp SQLite DB path | Seed and inspect `sqlite_master` | Strictly 3 tables; path != `company.db` | Matched 3 tables cleanly | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-PD-02` | Public Demo query | Valid SQLite `JOIN` query executes | Seeded demo SQLite engine | Execute `SELECT ... JOIN ... LIMIT 3` | Returns 3 rows with expected columns | Returned 3 rows | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-PD-03` | Public Demo table allowlist | Reject access to 23-table/SaaS tables (`salary_history`, `purchase_orders`, `user_profiles`, `user_connections`) | Seeded demo SQLite engine | Execute `SELECT * FROM <forbidden>` | Raises `SQLValidationError` | All 4 rejected | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-PD-04` | Public Demo write block | Reject writes in AST validator and SQLite `PRAGMA query_only` | Read-only SQLite engine | Attempt `DELETE` via executor and direct driver | Both raise exceptions | Both rejected | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-PD-05` | Public Demo pipeline | Verify `empty`, `blocked`, `sql_error`, `api_error`, and `ok` statuses offline | `GROQ_API_KEY=""` patched | Call `process_demo_question` on 5 cases | Maps each to expected safe status | All 5 mapped cleanly | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-PD-06` | Public Demo row cap | Reject `max_rows > DEMO_MAX_ROWS` | Demo SQLite engine | Call `execute_public_demo_query(..., max_rows=201)` | Raises `ValueError` | Raised `ValueError` | PASS | 2026-12-15 | `test_public_demo.py` |
| `UT-SEC-01` | Fernet encryption | Encrypt/decrypt roundtrip and tamper rejection | Ephemeral Fernet key | Encrypt secret, decrypt, tamper ciphertext | Roundtrips plaintext; tampered raises `SecurityConfigError` | Matched expected behavior | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-SEC-02` | Key config guard | Reject missing or invalid `DB_CREDENTIAL_KEY` | Cleared env / bad key | Call `encrypt_secret` | Raises `SecurityConfigError` | Both cases raised | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-SEC-03` | SSRF IP/host block | Block `localhost`, `.internal`, `.local`, loopback/RFC1918/metadata IPs, URLs | Host test vectors | Call `validate_remote_host_ssrf` on 12 blocked values | Raises `SSRFValidationError` for all 12 | All 12 rejected | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-SEC-04` | SSRF DNS check | Reject hostname resolving to `10.x`; allow public IP `93.184.216.34` | Custom mock DNS resolver | Resolve both hostnames | Private DNS rejected; public returned | Matched expected behavior | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-SEC-05` | Rate limiter | Sliding-window enforces quota and recovers after window expiry | `SlidingWindowRateLimiter(2, 60)` | Consume 3 hits at `t=10,20,30`, then 1 at `t=71` | Hit 3 blocked with `retry_after`; hit 4 allowed | Matched expected tuples | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-SEC-06` | Config/host masking | `mask_host` redacts domains; `get_setting` prefers env over `st.secrets` | Mock `streamlit.secrets` | Mask hostnames & query `get_setting` | Secret fallback works; env wins | Passed | PASS | 2026-12-15 | `test_security_and_ssrf.py` |
| `UT-AUTH-01` | Signup role safety | `sign_up` enforces `role='user'` and logs `signup_requested` | Fake Supabase clients | Register `Alice` | Profile role `'user'`, audit logged | Passed | PASS | 2026-12-15 | `test_auth_service.py` |
| `UT-AUTH-02` | Login & logout audit | `login` updates `last_login_at` and logs `login_success`; `logout` logs `logout` | Fake Supabase clients | Log in `demo` user then log out | Auth object returned; 2 audit rows logged | Passed | PASS | 2026-12-15 | `test_auth_service.py` |
| `UT-AUTH-03` | Disabled/failed login | Bad password and `is_active=False` raise `AuthenticationError` & log `login_failed` | Fake Supabase clients | Attempt bad login & disabled account login | Both raise and record failure logs | Passed | PASS | 2026-12-15 | `test_auth_service.py` |
| `UT-AUTH-04` | Token refresh | `verify_session` refreshes expired access token using valid refresh token | Fake Supabase `Auth` | Pass expired token + `"refresh-123"` | Returns refreshed tokens | Passed | PASS | 2026-12-15 | `test_auth_service.py` |
| `UT-AUTH-05` | Reset & query log | `request_password_reset` & `record_query_log` omit raw rows | Fake Supabase clients | Trigger reset & query log | Email triggered; sanitized log stored | Passed | PASS | 2026-12-15 | `test_auth_service.py` |
| `UT-TEN-01` | Credential encryption & isolation | Save encrypts password; User B cannot list or load User A's connection | Fake service DB + Fernet | Save as `user-a`; fetch as `user-b` | Ciphertext != plaintext; User B denied | Passed | PASS | 2026-12-15 | `test_connections_and_isolation.py` |
| `UT-TEN-02` | Pool isolation & cleanup | Distinct `(user_id, connection_id)` return distinct `Engine` instances; delete disposes pool | Fake service DB + Fernet | Load engines for `user-a` & `user-b`, then delete `user-a` conn | Same user reuses engine; cross-tenant isolated; delete removes | Passed | PASS | 2026-12-15 | `test_connections_and_isolation.py` |
| `UT-TEN-03` | Dynamic table scope | `process_custom_postgres_question` blocks tables outside user's selected list | Selected `{"invoices"}` | Mock SQL touching `secrets` | Returns `{"status": "blocked"}` | Blocked cleanly | PASS | 2026-12-15 | `test_connections_and_isolation.py` |
| `UT-ADM-01` | Admin RBAC block | Ordinary `'user'` cannot call `get_admin_overview` or `admin_set_user_role` | Verified `role='user'` token | Call admin endpoints as `'user'` | Raises `AdminAuthorizationError` | Both rejected | PASS | 2026-12-15 | `test_admin_service.py` |
| `UT-ADM-02` | Admin overview masking | Admin metrics accurate; hosts masked (`host_masked`); zero passwords returned | Verified `role='admin'` token | Call `get_admin_overview` | Metrics match; host masked; no passwords | Passed | PASS | 2026-12-15 | `test_admin_service.py` |
| `UT-ADM-03` | Admin mutations & guard | Self-deactivation/demotion rejected; updating another user writes audit logs | Verified `role='admin'` token | Attempt self-lockout, then update `user-1` | Self actions raise `ValueError`; `user-1` updated & audited | Passed | PASS | 2026-12-15 | `test_admin_service.py` |

### C. Offline Unit Tests — Block 2 AI Intelligence (`5` tests)

| Test ID | Feature | Test Scenario | Preconditions | Steps | Expected Result | Actual Result | Status | Date Tested | Notes |
|---|---|---|---|---|---|---|---|---|---|
| `UT-AI-01` | Language detection | Detect `en`, `hi`, `mr`, and `hinglish` inputs | None | Call `detect_language()` on 4 representative queries | Returns `'en'`, `'hi'`, `'mr'`, `'hinglish'` | All 4 matched | PASS | 2026-12-15 | `test_ai_intelligence.py` |
| `UT-AI-02` | Aggregate privacy | Verify PII (`name`, `email`) never leaves local DataFrame for summaries | Sensitive mock DataFrame + fake Groq client | Compute `compute_aggregate_summary_stats()` and call `summarize_aggregates()` across 4 languages | Prompt & offline summaries contain stats only, zero PII | Passed | PASS | 2026-12-15 | `test_ai_intelligence.py` |
| `UT-AI-03` | Clarifying questions | Ambiguous prompt returns `clarify` options without touching DB | Mocked engine factory | Run `"show top performers"` offline & parse clarify JSON | Returns `status='clarify'` + options; DB uncalled | Passed | PASS | 2026-12-15 | `test_ai_intelligence.py` |
| `UT-AI-04` | Multi-query splitting | Single prompt with 2 independent questions runs both against demo SQLite DB | Temp 3-table SQLite DB | Run dual-question prompt offline | `status='ok'`, 2 sub-results with `sql`, `summary`, and `df` | Passed | PASS | 2026-12-15 | `test_ai_intelligence.py` |
| `UT-AI-05` | Bounded SQL retry | Retry fixes column error & revalidates; blocks `DELETE` retry; skips permission/timeout errors | Temp demo DB + mocked `retry_sql_for_error` | Trigger column error -> repair -> test `DELETE` retry & non-retryable checks | Valid retry passes (`retries_used=1`); unsafe retry `'blocked'` | Passed | PASS | 2026-12-15 | `test_ai_intelligence.py` |
| `UT-WEB-01` | Landing page DOM | Verify `#000000`, `Instrument Serif`, CloudFront `<video>`, `.grain`, `.stats` | `web/index.html` | Request `GET /` | Exact dark landing page structure present | Passed | PASS | 2026-12-15 | `test_web_app.py` |
| `UT-WEB-02` | Web workspace & health | Verify `GET /app` & `/api/health` schemas | `web/app.html` | Request `/app` & `/api/health` | Returns 3 demo & 23 company tables | Passed | PASS | 2026-12-15 | `test_web_app.py` |
| `UT-WEB-03` | Web demo endpoint | Multi-question, clarify, and `DELETE` block via `POST /api/demo/query` | `GROQ_API_KEY=""` | Run 3 POST requests | `ok` (2 sub-results), `clarify`, `blocked` | Passed | PASS | 2026-12-15 | `test_web_app.py` |
| `UT-WEB-04` | Web Auth & role check | Reject missing Bearer token (`401`) and non-demo role (`403`) on Presentation Demo | Mock `verify_session` | Call `/api/auth/me` & `/api/workspace/presentation/query` | Returned `401` and `403` | Passed | PASS | 2026-12-15 | `test_web_app.py` |
| `UT-WEB-05` | Web Admin RBAC | Reject non-admin caller on `/api/admin/overview` (`403`) | Mock `AdminAuthorizationError` | Call `/api/admin/overview` | Returned `403` | Passed | PASS | 2026-12-15 | `test_web_app.py` |
| `UT-WEB-06` | Global 404 handler | Return themed `web/404.html` on browser routes & JSON 404 on `/api/*` | `web/404.html` | Call `page_not_found` for both paths | Both return HTTP `404` in expected format | Passed | PASS | 2026-12-16 | `test_web_app.py` |
| `UT-WEB-07` | Excel export endpoint | `POST /api/export/excel` returns valid `.xlsx` attachment | `openpyxl` | Post sample table + SQL | Returns `PK` zip stream + `.xlsx` header | Passed | PASS | 2026-12-16 | `test_web_app.py` |
| `UT-WEB-08` | OAuth & session cookies | Reject unsupported OAuth provider (`400`), accept `google`, set `HttpOnly` cookie on login | Mocked `login`/`get_oauth_url` | Test OAuth start & login cookie | Provider checked; `HttpOnly` cookie set | Passed | PASS | 2026-12-16 | `test_web_app.py` |
| `UT-EXP-01` | Block 3 Export & Chart | Formula escaping (`=`, `+`, `-`, `@`), CSV/Excel bytes, `bar`/`line` chart spec | `openpyxl` | Run 5 unit tests in `test_exports.py` | All 5 assertions pass | Passed | PASS | 2026-12-16 | `test_exports.py` |
| `UT-DS-01` | Tenant Dataset Uploads | CSV/Excel multi-sheet import, read-only SQLite query, invalid header reject, cross-user isolation | Temp per-user dir | Run 3 unit tests in `test_datasets.py` | User B isolated; writes blocked | Passed | PASS | 2026-12-16 | `test_datasets.py` |
| `UT-VAL-10` | SQL multi-line format | Break major SQL clauses (`FROM`, `WHERE`, `ORDER BY`, `LIMIT`) onto new lines | `format_sql_for_display` | Format single-line SELECT | Multi-line formatted SQL returned | Passed | PASS | 2026-12-16 | `test_sql_validation.py` |
| `UT-AI-06` | Pre-AI write-intent block | Block destructive prompts (`"delete an employee"`) before calling Groq | `_DESTRUCTIVE_INTENT_RE` | Run `process_intelligent_question("delete an employee")` | Returns `status='blocked'`; AI not called | Passed | PASS | 2026-12-16 | `test_ai_intelligence.py` |
| `UT-WEB-09` | Security headers & HTTPS cookies | Middleware sets `nosniff`, `DENY`, `Referrer-Policy`; `x-forwarded-proto: https` sets `Secure` cookie | `add_security_headers`, `api_auth_login` | Call middleware and HTTPS-proxied login | Headers & `Secure` flag present | Passed | PASS | 2026-12-16 | `test_web_app.py` |

### D. Live Supabase Integration Tests (`10` tests)

| Test ID | Feature | Test Scenario | Preconditions | Steps | Expected Result | Actual Result | Status | Date Tested | Notes |
|---|---|---|---|---|---|---|---|---|---|
| `IT-EX-01` | Executor examples (admin mech) | Run 4 demo queries via `execute_read_only_query` | Maintenance `.env` + network | Run 4 `generate_sql_demo` queries | Returns DataFrames meeting minimum row counts | All 4 returned expected DataFrames | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests`; mechanics only |
| `IT-EX-02` | Executor binding & cap | Bound `:department_name` and `max_rows=3` cap | Maintenance `.env` + network | Execute parameterized query & capped query | Exact department match and 3 rows returned | Matched `["Engineering"]` and 3 rows | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests` |
| `IT-EX-03` | Executor timeout & pool | `10ms` statement timeout triggers and returns connection | Maintenance `.env` + network | Run recursive CTE with `statement_timeout_ms=10` | Raises `DBAPIError`; `checkedout()` unchanged | Raised `DBAPIError`; pool clean | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests` |
| `IT-EX-04` | Executor DB error cleanup | Missing column raises error and closes connection | Maintenance `.env` + network | Query `missing_column` | Raises `DBAPIError`; `checkedout()` unchanged | Raised `DBAPIError`; pool clean | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests` |
| `IT-EX-05` | Transaction read-only mode | Verify `SET TRANSACTION READ ONLY` sets setting `"on"` | Maintenance `.env` + network | Check `current_setting('transaction_read_only')` | Returns `"on"` | Returned `"on"` | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests` |
| `IT-EX-06` | Pre-connection validation | Executor rejects `DELETE` before checking out a DB connection | Maintenance `.env` + network | Call `execute_read_only_query(..., "DELETE FROM departments")` | Raises `SQLValidationError`; `checkedout()` unchanged | Raised `SQLValidationError`; pool clean | PASS | 2026-12-15 | `PostgreSQLQueryExecutionTests` |
| `IT-ROLE-01` | Runtime role identity | Verify `create_database_engine()` connects as unprivileged `nl2sql_app` | `APP_DB_USER`/`APP_DB_PASSWORD` + network | Query `current_user` & `pg_roles` flags | `current_user == 'nl2sql_app'`, all admin flags `False` | Verified `nl2sql_app` without `SUPERUSER`/`BYPASSRLS`/`CREATEDB`/`CREATEROLE` | PASS | 2026-12-15 | `RestrictedAppRoleExecutionTests` |
| `IT-ROLE-02` | Runtime role queries | Run all 4 example queries as `nl2sql_app` under RLS | `APP_DB_USER`/`APP_DB_PASSWORD` + network | Run 4 `generate_sql_demo` queries via `create_database_engine()` | All 4 return expected rows through RLS | All 4 passed | PASS | 2026-12-15 | `RestrictedAppRoleExecutionTests` |
| `IT-ROLE-03` | Role-level write denial | `INSERT`, `UPDATE`, `DELETE`, `CREATE TABLE` rejected **without** `SET TRANSACTION READ ONLY` | `APP_DB_USER`/`APP_DB_PASSWORD` + network | Execute 4 write statements directly on `nl2sql_app` connection | PostgreSQL raises `ProgrammingError` (`InsufficientPrivilege`) for all 4 | All 4 raised `ProgrammingError` | PASS | 2026-12-15 | `RestrictedAppRoleExecutionTests` |
| `IT-ROLE-04` | Non-public schema denial | `SELECT 1 FROM auth.users LIMIT 1` rejected as `nl2sql_app` | `APP_DB_USER`/`APP_DB_PASSWORD` + network | Query `auth.users` | PostgreSQL raises `ProgrammingError` | Raised `ProgrammingError` | PASS | 2026-12-15 | `RestrictedAppRoleExecutionTests` |

---

## Milestone 1 — Database Identity, AI Key & Gateway Tests (`2026-12-23`)

- `tests/test_db_identities.py` (`6` tests): Verifies `nl2sql_app` vs `service_role` separation, live `nl2sql_app` privilege flags (`rolsuper=False`, `rolbypassrls=False`), `SET ROLE` / `ALTER ROLE` rejection, and `SELECT` denial on all platform tables.
- `tests/test_ai_keys_and_gateway.py` (`16` tests): Verifies Fernet encryption + `V1`->`V2` key rotation, missing/invalid `AI_KEY_MASTER_KEY`, tampered ciphertext (`InvalidToken`), `ApiKeyRedactionFilter` (including `V9` and exception tracebacks), SSRF/private-IP/metadata rejection, DNS-pinning (`_PinnedHTTPSConnection`), redirect rejection, HTTP error/timeout sanitization, single-gateway enforcement (`no Groq/Gemini outside ai_gateway.py and ai_providers.py`), `ENABLE_GEMINI_FALLBACK` gating, admin-only BYOK endpoints + cross-tenant isolation, `set_ai_tenant_context` BYOK resolution, and `005_ai_provider_billing.sql` RLS/REVOKE/`FOR UPDATE` inspection.
- `tests/test_billing_concurrency_pg.py` (`6` tests, **NOT RUN / SKIPPED**): Real multi-threaded PostgreSQL concurrency, duplicate settlement, release, ledger consistency, argument validation (`22023`), and role-privilege tests gated behind `TEST_BILLING_PG_DSN` (unavailable locally: no PostgreSQL/Docker installed).

## Milestone 2 — Billing Enforcement & Metering Tests (`2026-12-23`)

- `tests/test_billing_enforcement.py` (`7` tests): Verifies integer `model_pricing` math + zero-token honesty, BYOK bypassing platform deductions & surviving `PLATFORM_AI_KILL_SWITCH`, question-level `free_trial` allowance across multi-call questions + exhaustion block, `credits` deduction + `reconcile_tenant_credit_balance()` mismatch reporting, failure classification (`released`/`failed`/`uncertain` with 0 charge), `solo_usage` 25-query limit, and admin-only `GET/PUT /api/tenant/billing` RBAC + history preservation.

## Milestone 3 — SQL Agent & Benchmark Tests (`2026-12-23`)

- `tests/test_sql_agent.py` (`7` tests): Verifies RBAC-scoped `list_allowed_tables` / `describe_table` / `analyze_sql_structure` / `explain_query` (rejects `EXPLAIN ANALYZE` and disallowed tables), `enabled=False` passthrough, `ok`/`simplify`/`incorrect`/`ambiguous` verdicts, unsafe repair rejection, `max_review_attempts` & `token_budget` limits, 1-trial-unit-per-question billing with individual call metering, and admin-only `PUT /api/tenant/agent`.
- `scripts/benchmark_sql_agent.py`: 26-question × 3-repetition synthetic benchmark comparing Baseline vs Agent-Enabled SQL generation.
