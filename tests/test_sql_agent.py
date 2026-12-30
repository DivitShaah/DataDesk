"""Milestone 3 tests: Intelligent SQL Planning & Verification Agent."""

import json
import os
import unittest
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from starlette.requests import Request

from services.ai_gateway import get_ai_request_context, reset_ai_request_context, set_ai_request_context
from services.ai_providers import ProviderResponse
from services.auth_service import AuthenticatedUser
from services.query_service import process_intelligent_question
from services.sql_agent import (
    AgentAccessError,
    AgentValidationError,
    analyze_sql_structure,
    describe_table,
    explain_query,
    list_allowed_tables,
    run_sql_agent_verification,
    update_tenant_agent_settings,
)
from services.sql_validation import SQLValidationError
from services.tenant_service import TenantContext
from tests.test_billing_enforcement import _FakeBillingServiceClient, _run_coro


class SqlAgentUnitAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self.schema = (
            "Table sales (id, customer_id, product, amount, sale_date)\n"
            "Table customers (id, name, region)\n"
            "Table vendor_invoices (id, vendor_id, total_amount)"
        )
        self.sales_tables = frozenset({"sales", "customers"})

    def test_agent_tools_enforce_rbac_and_reject_explain_analyze(self):
        self.assertEqual(list_allowed_tables(self.sales_tables), ["customers", "sales"])

        # Role-restricted describe_table blocks unpermitted vendor_invoices
        denied = describe_table("vendor_invoices", self.schema, self.sales_tables)
        self.assertIn("Access denied", denied["error"])

        ok_desc = describe_table("sales", self.schema, self.sales_tables)
        self.assertEqual(ok_desc["table"], "sales")
        self.assertIn("amount", ok_desc["columns"])

        # explain_query rejects EXPLAIN ANALYZE and non-SELECTs
        res_analyze = explain_query("SELECT * FROM sales ANALYZE", None, self.sales_tables)
        self.assertFalse(res_analyze["ok"])
        res_write = explain_query("DELETE FROM sales", None, self.sales_tables)
        self.assertFalse(res_write["ok"])
        res_unpermitted = explain_query("SELECT id FROM vendor_invoices", None, self.sales_tables)
        self.assertFalse(res_unpermitted["ok"])

        struct = analyze_sql_structure("SELECT s.id, c.name FROM sales s JOIN customers c ON s.customer_id = c.id", self.sales_tables)
        self.assertTrue(struct["valid"])
        self.assertEqual(struct["joins_count"], 1)
        self.assertFalse(struct["has_select_star"])

    def test_agent_disabled_leaves_existing_pipeline_unchanged(self):
        from services.dataset_service import execute_readonly_sqlite_query

        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as c:
            c.exec_driver_sql("CREATE TABLE sales (id INTEGER, customer_id INTEGER, product TEXT, amount INTEGER, sale_date TEXT)")
            c.exec_driver_sql("INSERT INTO sales VALUES (1, 10, 'Pro', 500, '2026-01-01')")

        with patch("services.sql_agent.run_sql_agent_verification") as m_agent, patch.dict(
            os.environ, {"GROQ_API_KEY": ""}, clear=False
        ):
            out = process_intelligent_question(
                "Show first 10 rows from sales",
                lambda: eng,
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="sqlite",
                executor_fn=lambda e, s, p, max_rows=10: execute_readonly_sqlite_query(
                    e, s, p, allowed_tables=self.sales_tables, max_rows=max_rows
                ),
                fallback_generator=lambda _q: {
                    "sql": "SELECT id, product, amount FROM sales LIMIT 10",
                    "explanation": "Selects sales rows.",
                },
                agent_config={"enabled": False},
            )
            self.assertEqual(out["status"], "ok")
            m_agent.assert_not_called()

    def test_ok_verdict_keeps_sql_unchanged_and_runs_before_execution(self):
        initial = "SELECT c.region, SUM(s.amount) AS total FROM sales s JOIN customers c ON s.customer_id = c.id GROUP BY c.region"
        with patch(
            "services.sql_agent.invoke_ai_chat",
            return_value=json.dumps({"verdict": "ok", "issue": ""}),
        ) as m_llm:
            res = run_sql_agent_verification(
                question="Total sales per region",
                initial_sql=initial,
                initial_explanation="Sums sales by region.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="PostgreSQL",
                agent_config={"enabled": True},
            )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["verdict"], "ok")
        self.assertEqual(res["sql"], initial)
        m_llm.assert_called_once()
        # Verify no database result rows are ever sent in reviewer prompt
        self.assertNotIn("rows", m_llm.call_args.args[1].lower())

    def test_simplify_and_incorrect_repairs_revalidate_deterministically(self):
        bad_sql = "SELECT * FROM sales s JOIN customers c ON s.customer_id = c.id"
        simplified_sql = "SELECT id, product, amount FROM sales LIMIT 50"
        side_effects = [
            json.dumps({"verdict": "simplify", "issue": "Unnecessary JOIN and SELECT *"}),
            json.dumps({"sql": simplified_sql, "explanation": "Direct sales query without unnecessary JOIN."}),
            json.dumps({"verdict": "ok", "issue": ""}),
        ]
        with patch("services.sql_agent.invoke_ai_chat", side_effect=side_effects):
            res = run_sql_agent_verification(
                question="Show sales products and amounts",
                initial_sql=bad_sql,
                initial_explanation="Initial.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="PostgreSQL",
                agent_config={"enabled": True, "max_review_attempts": 2},
            )
        self.assertEqual(res["status"], "simplified")
        self.assertEqual(res["sql"], simplified_sql)
        self.assertIn("Improving SQL", res["steps"])

        # Unsafe repair SQL (touching disallowed table) is rejected by deterministic validation
        unsafe_side_effects = [
            json.dumps({"verdict": "incorrect", "issue": "Needs repair"}),
            json.dumps({"sql": "SELECT id FROM vendor_invoices", "explanation": "Bad"}),
            json.dumps({"verdict": "ok", "issue": ""}),
        ]
        with patch("services.sql_agent.invoke_ai_chat", side_effect=unsafe_side_effects):
            res2 = run_sql_agent_verification(
                question="Show total sales",
                initial_sql="SELECT SUM(amount) AS total FROM sales",
                initial_explanation="Initial.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="PostgreSQL",
                agent_config={"enabled": True, "max_review_attempts": 2},
            )
        self.assertEqual(res2["sql"], "SELECT SUM(amount) AS total FROM sales")

    def test_ambiguous_verdict_returns_clarify_and_respects_max_attempts_and_budget(self):
        with patch(
            "services.sql_agent.invoke_ai_chat",
            return_value=json.dumps(
                {
                    "verdict": "ambiguous",
                    "clarifying_question": "By top customers, do you mean total amount or order count?",
                    "options": ["Top customers by total amount", "Top customers by count"],
                }
            ),
        ):
            res = run_sql_agent_verification(
                question="Show top customers",
                initial_sql="SELECT customer_id, SUM(amount) FROM sales GROUP BY customer_id",
                initial_explanation="Initial.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                agent_config={"enabled": True},
            )
        self.assertEqual(res["status"], "clarify")
        self.assertEqual(len(res["options"]), 2)

        # Max review attempts cap (2) prevents infinite repair loops
        with patch(
            "services.sql_agent.invoke_ai_chat",
            side_effect=[
                json.dumps({"verdict": "incorrect", "issue": "Fix 1"}),
                json.dumps({"sql": "SELECT SUM(amount) FROM sales", "explanation": "R1"}),
                json.dumps({"verdict": "incorrect", "issue": "Fix 2"}),
                json.dumps({"sql": "SELECT SUM(amount) AS total FROM sales", "explanation": "R2"}),
            ],
        ):
            res_max = run_sql_agent_verification(
                question="Total sales amount",
                initial_sql="SELECT amount FROM sales",
                initial_explanation="Init",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                agent_config={"enabled": True, "max_review_attempts": 2},
            )
        self.assertEqual(res_max["attempts"], 2)

        # Token budget exhaustion stops before calling reviewer
        tok = set_ai_request_context(tenant_id="t-1", user_id="u-1", token_budget=500)
        try:
            ctx = get_ai_request_context()
            ctx["tokens_used"] = 600
            res_budget = run_sql_agent_verification(
                question="Total sales per region",
                initial_sql="SELECT SUM(amount) FROM sales",
                initial_explanation="Init",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                agent_config={"enabled": True, "token_budget": 500},
            )
            self.assertEqual(res_budget["status"], "budget_exceeded")
            self.assertEqual(res_budget["attempts"], 0)
        finally:
            reset_ai_request_context(tok)

    def test_billing_integration_one_trial_unit_per_question_and_individual_metering(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_billing"].append(
            {
                "tenant_id": "t-agent",
                "billing_mode": "free_trial",
                "free_quota_total": 5,
                "free_quota_used": 0,
                "credits_balance_minor": 0,
                "monthly_spend_limit_minor": None,
                "allow_platform_fallback": False,
            }
        )
        responses = [
            ProviderResponse(json.dumps({"verdict": "simplify", "issue": "Drop *"}), 80, 20, "llama-3.3-70b-versatile", "groq"),
            ProviderResponse(json.dumps({"sql": "SELECT id, amount FROM sales LIMIT 10", "explanation": "Clean"}), 90, 30, "llama-3.3-70b-versatile", "groq"),
            ProviderResponse(json.dumps({"verdict": "ok", "issue": ""}), 70, 15, "llama-3.3-70b-versatile", "groq"),
        ]
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_platform_12345678", "PLATFORM_AI_KILL_SWITCH": "0"}, clear=False):
            with patch("services.billing_service.create_service_client", return_value=svc), patch(
                "services.ai_key_service.create_service_client", return_value=svc
            ), patch("services.ai_gateway.GroqAdapter.chat_completion", side_effect=responses):
                tok = set_ai_request_context(tenant_id="t-agent", user_id="u-1", workspace_scope="tenant", token_budget=8000)
                try:
                    res = run_sql_agent_verification(
                        question="Show total sales by product",
                        initial_sql="SELECT * FROM sales",
                        initial_explanation="Init",
                        schema_text=self.schema,
                        allowed_tables=self.sales_tables,
                        agent_config={"enabled": True, "max_review_attempts": 2},
                    )
                finally:
                    reset_ai_request_context(tok)

        self.assertEqual(res["status"], "simplified")
        # 3 provider calls metered individually, but only 1 free-trial allowance unit consumed!
        self.assertEqual(len(svc.store["usage_events"]), 3)
        self.assertEqual(svc.store["tenant_billing"][0]["free_quota_used"], 1)

    def test_admin_only_agent_settings_and_tenant_isolation(self):
        import web_app

        svc = _FakeBillingServiceClient()
        svc.store["tenant_agent_settings"] = []
        with self.assertRaises(AgentAccessError):
            update_tenant_agent_settings("t-1", user_id="u-s", is_admin=False, enabled=True, service_client_factory=lambda: svc)
        with self.assertRaises(AgentValidationError):
            update_tenant_agent_settings("t-1", user_id="u-a", is_admin=True, max_review_attempts=9, service_client_factory=lambda: svc)

        sales_user = AuthenticatedUser("u-s", "s@acme.test", "Sales", "user", True, True, "tok", "")
        sales_ctx = TenantContext("t-1", "Acme", "acme", "r-s", "Sales", False, False, True, True)

        async def _recv():
            return {"type": "http.request", "body": b'{"enabled":true}', "more_body": False}

        req = Request({"type": "http", "method": "PUT", "path": "/api/tenant/agent", "headers": [(b"x-requested-with", b"fetch")], "query_string": b"", "client": ("127.0.0.1", 1)}, _recv)
        with patch("web_app._require_verified_user", return_value=sales_user), patch("web_app._resolve_tenant_ctx", return_value=sales_ctx):
            resp = _run_coro(web_app.api_tenant_agent_update(req))
            self.assertEqual(resp.status_code, 403)

    def test_update_tenant_agent_settings_coerces_enabled_strictly(self):
        svc = _FakeBillingServiceClient()
        svc.store["tenant_agent_settings"] = []
        for falsy in ("false", "FALSE", "0", "no", "off", False, 0):
            res = update_tenant_agent_settings(
                "t-1", user_id="u-a", is_admin=True, enabled=falsy, service_client_factory=lambda: svc
            )
            self.assertFalse(res["enabled"], msg=f"expected False for {falsy!r}")
        for truthy in ("true", "1", "yes", "on", True, 1):
            res = update_tenant_agent_settings(
                "t-1", user_id="u-a", is_admin=True, enabled=truthy, service_client_factory=lambda: svc
            )
            self.assertTrue(res["enabled"], msg=f"expected True for {truthy!r}")
        with self.assertRaises(AgentValidationError):
            update_tenant_agent_settings(
                "t-1", user_id="u-a", is_admin=True, enabled="maybe", service_client_factory=lambda: svc
            )

    def test_agent_tools_and_verification_forward_allowed_functions(self):
        allowed_fns = frozenset({"sum"})
        bad_fn_sql = "SELECT custom_fn(amount) FROM sales"

        struct = analyze_sql_structure(bad_fn_sql, self.sales_tables, allowed_functions=allowed_fns)
        self.assertFalse(struct["valid"])

        exp_res = explain_query(bad_fn_sql, None, self.sales_tables, allowed_functions=allowed_fns)
        self.assertFalse(exp_res["ok"])

        with patch(
            "services.sql_agent.analyze_sql_structure",
            wraps=analyze_sql_structure,
        ) as m_struct, patch(
            "services.sql_agent.explain_query",
            wraps=explain_query,
        ) as m_explain, patch(
            "services.sql_agent.invoke_ai_chat",
            return_value=json.dumps({"verdict": "ok", "issue": ""}),
        ):
            res = run_sql_agent_verification(
                question="Total sales sum",
                initial_sql="SELECT SUM(amount) AS total FROM sales",
                initial_explanation="Sums sales.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                allowed_functions=allowed_fns,
                dialect="PostgreSQL",
                agent_config={"enabled": True},
            )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(m_struct.call_args.kwargs["allowed_functions"], allowed_fns)
        self.assertEqual(m_explain.call_args.kwargs["allowed_functions"], allowed_fns)

    def test_explain_query_ignores_explain_analyze_in_literals_and_quoted_identifiers(self):
        lit_res = explain_query(
            "SELECT 'EXPLAIN ANALYZE' AS note FROM sales",
            None,
            self.sales_tables,
        )
        self.assertTrue(lit_res["ok"], msg=lit_res)

        ident_res = explain_query(
            'SELECT "explain", "analyze" FROM sales',
            None,
            self.sales_tables,
        )
        self.assertTrue(ident_res["ok"], msg=ident_res)

        self.assertFalse(explain_query("EXPLAIN SELECT id FROM sales", None, self.sales_tables)["ok"])
        self.assertFalse(explain_query("SELECT * FROM sales ANALYZE", None, self.sales_tables)["ok"])

    def test_sanitize_db_error_redacts_all_uri_schemes_spaces_and_escaped_quotes(self):
        from services.ai_intelligence import sanitize_db_error_for_retry

        uri_cases = [
            ("mysql+pymysql://app:my secret pass@db.internal:3306/sales", "my secret pass"),
            ("mssql+pyodbc://sa:p@ss word!@sql.corp:1433/app", "p@ss word!"),
            ("oracle://admin:s3cr3t pw@ora.host:1521/orcl", "s3cr3t pw"),
            ("postgresql+psycopg://u:pass with spaces@db.local:5432/prod", "pass with spaces"),
            ("postgres://u:pa'ss@db.local:5432/prod", "db.local"),
            ('mysql://u:p"w@host/db', "host/db"),
        ]
        for uri, secret in uri_cases:
            with self.subTest(uri=uri):
                sanitized = sanitize_db_error_for_retry(RuntimeError(f"failed connecting to {uri}"))
                self.assertIn("[redacted-uri]", sanitized)
                self.assertNotIn(secret, sanitized)

        err_escaped = RuntimeError(
            r"""auth failed: password='it\'s a secret'; passwd="my \"quoted\" pw"; pwd=plain_tok"""
        )
        sanitized_kv = sanitize_db_error_for_retry(err_escaped)
        self.assertNotIn("secret", sanitized_kv)
        self.assertNotIn("quoted", sanitized_kv)
        self.assertNotIn("plain_tok", sanitized_kv)
        self.assertIn("password=[redacted]", sanitized_kv)
        self.assertIn("passwd=[redacted]", sanitized_kv)
        self.assertIn("pwd=[redacted]", sanitized_kv)

        err_sql_doubled = RuntimeError(
            "auth failed: password='it''s a secret'; passwd='a''b''c'; pwd='x''y'; tail=ok"
        )
        sanitized_doubled = sanitize_db_error_for_retry(err_sql_doubled)
        self.assertNotIn("secret", sanitized_doubled)
        self.assertNotIn("b''c", sanitized_doubled)
        self.assertNotIn("x''y", sanitized_doubled)
        self.assertIn("password=[redacted]", sanitized_doubled)
        self.assertIn("passwd=[redacted]", sanitized_doubled)
        self.assertIn("pwd=[redacted]", sanitized_doubled)
        self.assertIn("tail=ok", sanitized_doubled)

    def test_build_system_prompt_emits_dialect_specific_notes(self):
        from backend import build_system_prompt

        cases = [
            ("SQLite", "DATE('now', '-2 years')"),
            ("MySQL", "DATE_SUB(CURDATE(), INTERVAL 2 YEAR)"),
            ("MSSQL", "DATEADD(year, -2, GETDATE())"),
            ("Snowflake", "DATEADD(year, -2, CURRENT_DATE())"),
            ("BigQuery", "DATE_SUB(CURRENT_DATE(), INTERVAL 2 YEAR)"),
            ("Oracle", "ADD_MONTHS(SYSDATE, -24)"),
            ("Databricks", "DATE_SUB(CURRENT_DATE(), 730)"),
            ("ClickHouse", "today() - INTERVAL 2 YEAR"),
            ("DuckDB", "CURRENT_DATE - INTERVAL '2 years'"),
            ("Redshift", "DATEADD(year, -2, CURRENT_DATE)"),
            ("PostgreSQL", "CURRENT_DATE - INTERVAL '2 years'"),
        ]
        for dialect, expected_note in cases:
            with self.subTest(dialect=dialect):
                prompt = build_system_prompt("Table t (id, created_at)", dialect=dialect)
                self.assertIn(expected_note, prompt)
                if dialect.lower() != "postgresql" and dialect.lower() != "duckdb":
                    self.assertNotIn("CURRENT_DATE - INTERVAL '5 years'", prompt)

    def test_has_explain_or_analyze_keyword_ignores_dollar_quoted_heredoc_strings(self):
        from services.sql_agent import _has_explain_or_analyze_keyword

        self.assertFalse(_has_explain_or_analyze_keyword("SELECT $$EXPLAIN$$ AS label", "postgres"))
        self.assertFalse(_has_explain_or_analyze_keyword("SELECT $tag$ANALYZE$tag$ AS label", "postgres"))
        self.assertTrue(_has_explain_or_analyze_keyword("EXPLAIN SELECT 1", "postgres"))
        self.assertTrue(_has_explain_or_analyze_keyword("SELECT * FROM sales ANALYZE", "postgres"))

    def test_run_sql_agent_verification_handles_none_agent_config_values(self):
        with patch(
            "services.sql_agent.invoke_ai_chat",
            return_value=json.dumps({"verdict": "ok", "issue": ""}),
        ):
            res = run_sql_agent_verification(
                question="Total sales per customer",
                initial_sql="SELECT customer_id, SUM(amount) AS total FROM sales GROUP BY customer_id",
                initial_explanation="Sums sales per customer.",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="PostgreSQL",
                agent_config={
                    "enabled": True,
                    "token_budget": None,
                    "max_review_attempts": None,
                    "max_tool_calls": None,
                },
            )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["verdict"], "ok")
        self.assertEqual(res["attempts"], 1)

    def test_m8_multi_query_agent_blocked_or_clarify_preserves_succeeded_subqueries(self):
        from services.dataset_service import execute_readonly_sqlite_query

        eng = create_engine("sqlite:///:memory:")
        with eng.begin() as c:
            c.exec_driver_sql("CREATE TABLE sales (id INTEGER, product TEXT, amount INTEGER)")
            c.exec_driver_sql("INSERT INTO sales VALUES (1, 'Pro', 500)")

        plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {"sub_question": "First", "sql": "SELECT id, amount FROM sales", "explanation": "First query"},
                {"sub_question": "Second", "sql": "SELECT id, product FROM sales", "explanation": "Second query"},
            ],
        }
        executor = lambda e, s, p, max_rows=10: execute_readonly_sqlite_query(
            e, s, p, allowed_tables=self.sales_tables, max_rows=max_rows
        )

        # Case 1: second sub-query raises SQLValidationError in agent
        with patch("services.query_service.generate_ai_plan", return_value=plan), patch(
            "services.sql_agent.run_sql_agent_verification",
            side_effect=[
                {"status": "ok", "sql": "SELECT id, amount FROM sales", "explanation": "ok", "verdict": "ok", "steps": ["Planning"]},
                SQLValidationError("blocked by policy"),
            ],
        ):
            out = process_intelligent_question(
                "First and second",
                lambda: eng,
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="sqlite",
                executor_fn=executor,
                agent_config={"enabled": True},
            )
        self.assertEqual(out["status"], "partial")
        self.assertEqual(len(out["results"]), 2)
        self.assertEqual(out["results"][0]["status"], "ok")
        self.assertIsNotNone(out["results"][0]["df"])
        self.assertEqual(out["results"][1]["status"], "blocked")

        # Case 2: second sub-query returns clarify in agent
        with patch("services.query_service.generate_ai_plan", return_value=plan), patch(
            "services.sql_agent.run_sql_agent_verification",
            side_effect=[
                {"status": "ok", "sql": "SELECT id, amount FROM sales", "explanation": "ok", "verdict": "ok", "steps": ["Planning"]},
                {
                    "status": "clarify",
                    "clarifying_question": "Which product?",
                    "options": ["Pro", "All"],
                    "verdict": "ambiguous",
                    "steps": ["Checking SQL"],
                },
            ],
        ):
            out2 = process_intelligent_question(
                "First and second",
                lambda: eng,
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="sqlite",
                executor_fn=executor,
                agent_config={"enabled": True},
            )
        self.assertEqual(out2["status"], "partial")
        self.assertEqual(out2["results"][0]["status"], "ok")
        self.assertEqual(out2["results"][1]["status"], "clarify")
        self.assertEqual(out2["results"][1]["clarifying_question"], "Which product?")
        self.assertEqual(out2["results"][1]["options"], ["Pro", "All"])

    def test_m10_describe_table_numeric_precision_and_dialect_aliases(self):
        schema = "Table sales (id INT, amount NUMERIC(10, 2), tax DECIMAL(8, 4), note VARCHAR(50))"
        desc = describe_table("sales", schema, self.sales_tables)
        self.assertEqual(
            desc["columns"],
            ["id INT", "amount NUMERIC(10, 2)", "tax DECIMAL(8, 4)", "note VARCHAR(50)"],
        )

        pg = analyze_sql_structure("SELECT id, amount FROM sales LIMIT 5", self.sales_tables, dialect="postgresql")
        self.assertTrue(pg["valid"])
        ms = analyze_sql_structure("SELECT TOP 5 id, amount FROM sales", self.sales_tables, dialect="mssql")
        self.assertTrue(ms["valid"])
        ma = analyze_sql_structure("SELECT `id`, `amount` FROM `sales` LIMIT 5", self.sales_tables, dialect="mariadb")
        self.assertTrue(ma["valid"])

    def test_m10_extract_json_obj_multiple_braces_and_non_dict(self):
        from services.sql_agent import _extract_json_obj

        raw = 'Note: ignore {not json} here. Result: {"verdict": "ok", "issue": ""} (ref {1})'
        self.assertEqual(_extract_json_obj(raw), {"verdict": "ok", "issue": ""})
        with self.assertRaises(ValueError):
            _extract_json_obj("[1, 2, 3]")
        with self.assertRaises(ValueError):
            _extract_json_obj("no json here")

    def test_m10_token_budget_before_repair_refresh_explain_and_repair_rejected(self):
        # 1. token_budget exhausted by review prevents calling repair
        tok = set_ai_request_context(tenant_id="t-1", user_id="u-1", token_budget=500)
        try:
            ctx = get_ai_request_context()

            def review_consumes_budget(**_kwargs):
                ctx["tokens_used"] = 600
                return {"verdict": "incorrect", "issue": "wrong"}

            with patch("services.sql_agent._review_sql_with_llm", side_effect=review_consumes_budget), patch(
                "services.sql_agent._repair_sql_with_llm"
            ) as m_repair:
                res = run_sql_agent_verification(
                    question="Total sales per region",
                    initial_sql="SELECT SUM(amount) FROM sales",
                    initial_explanation="Init",
                    schema_text=self.schema,
                    allowed_tables=self.sales_tables,
                    agent_config={"enabled": True, "token_budget": 500, "max_review_attempts": 1},
                )
            self.assertEqual(res["status"], "budget_exceeded")
            m_repair.assert_not_called()
        finally:
            reset_ai_request_context(tok)

        # 2. Rejected repair on verdict='incorrect' does not return status='ok'
        with patch(
            "services.sql_agent.invoke_ai_chat",
            side_effect=[
                json.dumps({"verdict": "incorrect", "issue": "Needs fix"}),
                json.dumps({"sql": "DELETE FROM sales", "explanation": "Unsafe"}),
            ],
        ):
            res_rej = run_sql_agent_verification(
                question="Total sales per region",
                initial_sql="SELECT SUM(amount) FROM sales",
                initial_explanation="Init",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                agent_config={"enabled": True, "max_review_attempts": 1},
            )
        self.assertEqual(res_rej["status"], "repair_rejected")
        self.assertEqual(res_rej["verdict"], "incorrect")

        # 3. explain_info is refreshed after repair succeeds
        seen_explains = []

        def fake_explain(sql, *_args, **_kwargs):
            return {"ok": True, "plan": f"PLAN_FOR:{sql}"}

        def fake_review(**kwargs):
            seen_explains.append(kwargs["explain_info"])
            if len(seen_explains) == 1:
                return {"verdict": "simplify", "issue": "Simplify"}
            return {"verdict": "ok", "issue": ""}

        with patch("services.sql_agent.explain_query", side_effect=fake_explain), patch(
            "services.sql_agent._review_sql_with_llm", side_effect=fake_review
        ), patch(
            "services.sql_agent._repair_sql_with_llm",
            return_value={"sql": "SELECT id, amount FROM sales LIMIT 5", "explanation": "Simple"},
        ):
            res_exp = run_sql_agent_verification(
                question="Total sales per region",
                initial_sql="SELECT * FROM sales",
                initial_explanation="Init",
                schema_text=self.schema,
                allowed_tables=self.sales_tables,
                dialect="PostgreSQL",
                agent_config={"enabled": True, "max_review_attempts": 2, "max_tool_calls": 6},
            )
        self.assertEqual(res_exp["status"], "simplified")
        self.assertEqual(len(seen_explains), 2)
        self.assertIn("SELECT * FROM sales", seen_explains[0]["plan"])
        self.assertIn("SELECT id, amount FROM sales LIMIT 5", seen_explains[1]["plan"])


if __name__ == "__main__":
    unittest.main()
