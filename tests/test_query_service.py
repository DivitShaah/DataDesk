import unittest
from unittest.mock import Mock, patch

import pandas as pd

from services.query_service import process_question


class QueryServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine_factory = Mock()

    def test_empty_question_does_not_generate_or_connect(self):
        with patch("services.query_service.generate_sql") as generate:
            result = process_question("  ", self.engine_factory)
        self.assertEqual(result, {"status": "empty"})
        generate.assert_not_called()
        self.engine_factory.assert_not_called()

    def test_generation_failure_maps_to_safe_status(self):
        with patch(
            "services.query_service.generate_sql",
            side_effect=RuntimeError("private provider details"),
        ):
            with self.assertLogs("root", level="ERROR"):
                result = process_question("question", self.engine_factory)
        self.assertEqual(result, {"status": "api_error"})
        self.engine_factory.assert_not_called()

    def test_invalid_sql_is_blocked_before_connecting(self):
        with patch(
            "services.query_service.generate_sql",
            return_value={"sql": "DELETE FROM employees", "explanation": "No"},
        ):
            result = process_question("question", self.engine_factory)
        self.assertEqual(result, {"status": "blocked"})
        self.engine_factory.assert_not_called()

    def test_database_failure_maps_to_safe_status(self):
        with patch(
            "services.query_service.generate_sql",
            return_value={"sql": "SELECT id FROM departments", "explanation": "Read"},
        ), patch(
            "services.query_service.execute_read_only_query",
            side_effect=RuntimeError("private database details"),
        ):
            with self.assertLogs("root", level="ERROR"):
                result = process_question("question", self.engine_factory)
        self.assertEqual(result, {"status": "sql_error"})

    def test_success_passes_bound_parameters_to_executor(self):
        dataframe = pd.DataFrame({"name": ["Engineering"]})
        with patch(
            "services.query_service.generate_sql",
            return_value={
                "sql": "SELECT name FROM departments WHERE name = :name",
                "explanation": "Find a department.",
                "params": {"name": "Engineering"},
            },
        ), patch(
            "services.query_service.execute_read_only_query",
            return_value=dataframe,
        ) as execute:
            result = process_question("question", self.engine_factory)
        self.assertEqual(result["status"], "ok")
        self.assertIs(result["df"], dataframe)
        execute.assert_called_once_with(
            self.engine_factory.return_value,
            "SELECT name FROM departments WHERE name = :name",
            {"name": "Engineering"},
        )

    def test_execute_read_only_query_preserves_top_level_order_by_and_caps_limit(self):
        from unittest.mock import MagicMock
        from services.query_execution import execute_read_only_query

        executed_sqls: list[str] = []
        fake_res = MagicMock()
        fake_res.fetchall.return_value = [(1, "A", 9)]
        fake_res.keys.return_value = ["id", "name", "leave_count"]

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def begin(self):
                return self

            def exec_driver_sql(self, sql, _params=None):
                executed_sqls.append(str(sql))
                return fake_res

        fake_engine = MagicMock()
        fake_engine.connect.return_value = _FakeConn()

        execute_read_only_query(
            fake_engine,
            "SELECT e.id, e.name, COUNT(lr.id) AS leave_count FROM employees e JOIN leave_requests lr ON lr.employee_id = e.id GROUP BY e.id, e.name ORDER BY leave_count ASC",
            max_rows=1000,
        )
        final_sql = executed_sqls[-1]
        self.assertNotIn("_nl2sql_result", final_sql)
        self.assertIn("ORDER BY leave_count ASC", final_sql)
        self.assertIn("LIMIT 1000", final_sql)

        executed_sqls.clear()
        execute_read_only_query(
            fake_engine,
            "SELECT id, name FROM employees ORDER BY id ASC LIMIT 25",
            max_rows=1000,
        )
        self.assertIn("LIMIT 25", executed_sqls[-1])

    def test_execute_read_only_query_binds_named_params_via_sqlalchemy_text(self):
        from unittest.mock import MagicMock
        from sqlalchemy.sql.elements import TextClause
        from services.query_execution import execute_read_only_query

        executed_driver_sqls: list[str] = []
        executed_clauses: list[tuple[object, object]] = []
        fake_res = MagicMock()
        fake_res.fetchall.return_value = [("Engineering",)]
        fake_res.keys.return_value = ["name"]

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def begin(self):
                return self

            def exec_driver_sql(self, sql, _params=None):
                executed_driver_sqls.append(str(sql))
                return fake_res

            def execute(self, clause, params=None):
                executed_clauses.append((clause, params))
                return fake_res

        fake_engine = MagicMock()
        fake_engine.connect.return_value = _FakeConn()

        params = {"department_name": "Engineering"}
        df = execute_read_only_query(
            fake_engine,
            "SELECT name FROM departments WHERE name = :department_name",
            params,
        )
        self.assertEqual(list(df["name"]), ["Engineering"])
        self.assertEqual(len(executed_driver_sqls), 3)
        self.assertEqual(len(executed_clauses), 1)
        clause, passed_params = executed_clauses[0]
        self.assertIsInstance(clause, TextClause)
        self.assertIn(":department_name", str(clause))
        self.assertIn("department_name", clause._bindparams)
        self.assertEqual(passed_params, params)

    def test_execute_read_only_query_preserves_and_clamps_parameterized_limit(self):
        from unittest.mock import MagicMock
        from services.query_execution import execute_read_only_query

        executed_clauses: list[tuple[object, object]] = []
        fake_res = MagicMock()
        fake_res.fetchall.return_value = [(1,)]
        fake_res.keys.return_value = ["id"]

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def begin(self):
                return self

            def exec_driver_sql(self, _sql, _params=None):
                return fake_res

            def execute(self, clause, params=None):
                executed_clauses.append((clause, params))
                return fake_res

        fake_engine = MagicMock()
        fake_engine.connect.return_value = _FakeConn()

        # Value within max_rows is preserved as :row_limit.
        execute_read_only_query(
            fake_engine,
            "SELECT id FROM employees LIMIT :row_limit",
            {"row_limit": 25},
            max_rows=100,
        )
        clause, passed_params = executed_clauses[-1]
        self.assertIn("LIMIT :row_limit", str(clause))
        self.assertEqual(passed_params, {"row_limit": 25})

        # Value exceeding max_rows is clamped to max_rows without mutating caller dict.
        caller_params = {"row_limit": 500}
        execute_read_only_query(
            fake_engine,
            "SELECT id FROM employees LIMIT :row_limit",
            caller_params,
            max_rows=100,
        )
        clause, passed_params = executed_clauses[-1]
        self.assertIn("LIMIT :row_limit", str(clause))
        self.assertEqual(passed_params, {"row_limit": 100})
        self.assertEqual(caller_params, {"row_limit": 500})

        # Non-positive value falls back to LIMIT max_rows.
        execute_read_only_query(
            fake_engine,
            "SELECT id FROM employees LIMIT :row_limit",
            {"row_limit": 0},
            max_rows=100,
        )
        clause, _ = executed_clauses[-1]
        self.assertIn("LIMIT 100", str(clause))

    def test_execute_read_only_query_caps_limit_all_and_preserves_unbound_param(self):
        from unittest.mock import MagicMock
        from services.query_execution import execute_read_only_query

        executed_driver_sqls: list[str] = []
        fake_res = MagicMock()
        fake_res.fetchall.return_value = [(1,)]
        fake_res.keys.return_value = ["id"]

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def begin(self):
                return self

            def exec_driver_sql(self, sql, _params=None):
                executed_driver_sqls.append(str(sql))
                return fake_res

        fake_engine = MagicMock()
        fake_engine.connect.return_value = _FakeConn()

        execute_read_only_query(
            fake_engine,
            "SELECT id FROM employees LIMIT ALL",
            max_rows=100,
        )
        final_sql = executed_driver_sqls[-1]
        self.assertNotIn("LIMIT ALL", final_sql)
        self.assertIn("LIMIT 100", final_sql)

        # Unbound valid :name parameter is preserved as :name even when params is empty/None.
        execute_read_only_query(
            fake_engine,
            "SELECT id FROM employees LIMIT :row_limit",
            None,
            max_rows=100,
        )
        self.assertIn("LIMIT :row_limit", executed_driver_sqls[-1])
        self.assertNotIn("%(row_limit)s", executed_driver_sqls[-1])
        self.assertNotIn("LIMIT 100", executed_driver_sqls[-1])

    def test_generate_sql_for_target_and_ai_plan_allow_solo_byok(self):
        from services.ai_gateway import reset_ai_request_context, set_ai_request_context
        from services.sql_generation import generate_ai_plan, generate_sql_for_target

        tok = set_ai_request_context(tenant_id=None, user_id="solo-user-1", workspace_scope="solo")
        try:
            with patch("services.config.has_llm_api_key", return_value=False), patch(
                "services.ai_gateway.is_tenant_byok_active", return_value=False
            ), patch(
                "services.ai_key_service.get_decrypted_user_ai_key",
                return_value={"provider": "groq", "api_key": "gsk_solo_test"},
            ), patch(
                "backend.generate_sql_for_schema",
                return_value={"sql": "SELECT 1", "explanation": "ok"},
            ) as m_sql, patch(
                "backend.analyze_and_generate_queries",
                return_value={"mode": "queries", "language": "en", "items": [{"sub_question": "q", "sql": "SELECT 1", "explanation": "ok"}]},
            ) as m_plan:
                res_sql = generate_sql_for_target("q", schema_text="Table t (id)")
                res_plan = generate_ai_plan("q", schema_text="Table t (id)")
                self.assertEqual(res_sql["sql"], "SELECT 1")
                self.assertEqual(res_plan["mode"], "queries")
                m_sql.assert_called_once()
                m_plan.assert_called_once()
        finally:
            reset_ai_request_context(tok)

    def test_process_intelligent_question_accumulates_agent_steps_and_token_delta(self):
        from services.ai_gateway import get_ai_request_context, reset_ai_request_context, set_ai_request_context
        from services.query_service import process_intelligent_question

        plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {"sub_question": "q1", "sql": "SELECT id FROM departments", "explanation": "e1"},
                {"sub_question": "q2", "sql": "SELECT name FROM departments", "explanation": "e2"},
            ],
        }
        call_idx = {"n": 0}
        deltas = [120, 80]

        def _fake_agent(**_kwargs):
            idx = call_idx["n"]
            call_idx["n"] += 1
            ctx = get_ai_request_context()
            ctx["tokens_used"] = int(ctx.get("tokens_used") or 0) + deltas[idx]
            return {
                "status": "ok",
                "verdict": "ok",
                "sql": _kwargs["initial_sql"],
                "explanation": _kwargs["initial_explanation"],
                "steps": [f"step-{idx + 1}"],
                "attempts": 1,
                "tool_calls": 0,
                "duration_ms": 10,
            }

        df = pd.DataFrame({"x": [1]})
        tok = set_ai_request_context(tenant_id="t-1", user_id="u-1", workspace_scope="tenant")
        try:
            with patch("services.query_service.generate_ai_plan", return_value=plan), patch(
                "services.sql_agent.run_sql_agent_verification", side_effect=_fake_agent
            ), patch("services.sql_agent.record_agent_run") as m_record:
                out = process_intelligent_question(
                    "q1 and q2",
                    self.engine_factory,
                    schema_text="Table departments (id, name)",
                    allowed_tables=frozenset({"departments"}),
                    executor_fn=lambda _e, _s, _p, max_rows=10: df,
                    agent_config={"enabled": True},
                )
            self.assertEqual(out["status"], "ok")
            self.assertEqual(out["agent_steps"], ["step-1", "step-2"])
            self.assertEqual(m_record.call_count, 2)
            recorded_tokens = [c.kwargs["token_usage"] for c in m_record.call_args_list]
            self.assertEqual(recorded_tokens, [120, 80])
        finally:
            reset_ai_request_context(tok)

    def test_retry_reraises_billing_blocked_error(self):
        from services.billing_service import BillingBlockedError
        from services.query_service import process_intelligent_question

        plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {"sub_question": "q", "sql": "SELECT bad_col FROM departments", "explanation": "e"},
            ],
        }
        with patch("services.query_service.generate_ai_plan", return_value=plan), patch(
            "services.query_service.retry_sql_for_error",
            side_effect=BillingBlockedError("credits_exhausted", "No credits", status_code=402),
        ):
            with self.assertLogs("root", level="ERROR"):
                with self.assertRaises(BillingBlockedError):
                    process_intelligent_question(
                        "q",
                        self.engine_factory,
                        schema_text="Table departments (id, name)",
                        allowed_tables=frozenset({"departments"}),
                        executor_fn=Mock(side_effect=RuntimeError('column "bad_col" does not exist')),
                    )

    def test_agent_rewrite_and_retry_clear_stale_params(self):
        from services.query_service import process_intelligent_question

        df = pd.DataFrame({"id": [1]})
        seen_params: list[object] = []

        def _capture_exec(_e, _s, p, max_rows=10):
            seen_params.append(p)
            return df

        plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {
                    "sub_question": "q",
                    "sql": "SELECT id FROM departments WHERE name = :dept",
                    "explanation": "e",
                    "params": {"dept": "Sales"},
                }
            ],
        }
        agent_res = {
            "status": "repaired",
            "verdict": "incorrect",
            "sql": "SELECT id FROM departments LIMIT 5",
            "explanation": "rewritten",
            "steps": ["Checking SQL"],
            "attempts": 1,
            "tool_calls": 1,
            "duration_ms": 5,
        }
        with patch("services.query_service.generate_ai_plan", return_value=plan), patch(
            "services.sql_agent.run_sql_agent_verification", return_value=agent_res
        ):
            out = process_intelligent_question(
                "q",
                self.engine_factory,
                schema_text="Table departments (id, name)",
                allowed_tables=frozenset({"departments"}),
                executor_fn=_capture_exec,
                agent_config={"enabled": True},
            )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(seen_params, [None])

        retry_seen_params: list[object] = []

        def _fail_then_ok(_e, _s, p, max_rows=10):
            retry_seen_params.append(p)
            if len(retry_seen_params) == 1:
                raise RuntimeError('column "bad_col" does not exist')
            return df

        retry_plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {
                    "sub_question": "q",
                    "sql": "SELECT bad_col FROM departments WHERE name = :dept",
                    "explanation": "e",
                    "params": {"dept": "Sales"},
                }
            ],
        }
        with patch("services.query_service.generate_ai_plan", return_value=retry_plan), patch(
            "services.query_service.retry_sql_for_error",
            return_value={"sql": "SELECT id FROM departments LIMIT 5", "explanation": "fixed"},
        ):
            with self.assertLogs("root", level="ERROR"):
                out2 = process_intelligent_question(
                    "q",
                    self.engine_factory,
                    schema_text="Table departments (id, name)",
                    allowed_tables=frozenset({"departments"}),
                    executor_fn=_fail_then_ok,
                )
        self.assertEqual(out2["status"], "ok")
        self.assertEqual(retry_seen_params, [{"dept": "Sales"}, None])

    def test_multi_query_overall_status_prioritizes_blocked_when_no_ok(self):
        from services.query_service import process_intelligent_question

        plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {"sub_question": "q1", "sql": "SELECT id FROM departments", "explanation": "e1"},
                {"sub_question": "q2", "sql": "DELETE FROM departments", "explanation": "e2"},
            ],
        }
        with patch("services.query_service.generate_ai_plan", return_value=plan):
            with self.assertLogs("root", level="ERROR"):
                out = process_intelligent_question(
                    "q1 and q2",
                    self.engine_factory,
                    schema_text="Table departments (id, name)",
                    allowed_tables=frozenset({"departments"}),
                    executor_fn=Mock(side_effect=RuntimeError("db error")),
                )
        self.assertEqual(out["status"], "blocked")
        self.assertEqual([r["status"] for r in out["results"]], ["sql_error", "blocked"])

    def test_parse_intelligent_reply_raises_value_error_for_non_dict_query_item(self):
        import json
        from backend import parse_intelligent_reply

        raw = json.dumps({"needs_clarification": False, "language": "en", "queries": ["SELECT 1"]})
        with self.assertRaises(ValueError):
            parse_intelligent_reply(raw, original_question="q")

    def test_generate_ai_plan_preserves_fallback_params(self):
        from services.sql_generation import generate_ai_plan

        with patch("services.config.has_llm_api_key", return_value=False), patch(
            "services.sql_generation._has_active_byok", return_value=False
        ):
            plan = generate_ai_plan(
                "Find Engineering department",
                schema_text="Table departments (id, name)",
                fallback_generator=lambda _q: {
                    "sql": "SELECT id FROM departments WHERE name = :dept",
                    "explanation": "Finds department.",
                    "params": {"dept": "Engineering"},
                },
            )
        self.assertEqual(plan["mode"], "queries")
        self.assertEqual(plan["items"][0]["params"], {"dept": "Engineering"})

        # Without params in fallback result, key is omitted.
        with patch("services.config.has_llm_api_key", return_value=False), patch(
            "services.sql_generation._has_active_byok", return_value=False
        ):
            plan_no_params = generate_ai_plan(
                "List departments",
                schema_text="Table departments (id, name)",
                fallback_generator=lambda _q: {
                    "sql": "SELECT id FROM departments",
                    "explanation": "Lists departments.",
                },
            )
        self.assertNotIn("params", plan_no_params["items"][0])

    def test_execute_read_only_query_preserves_named_placeholders_when_params_empty_or_none(self):
        from unittest.mock import MagicMock
        from services.query_execution import execute_read_only_query

        executed_driver_sqls: list[str] = []
        fake_res = MagicMock()
        fake_res.fetchall.return_value = []
        fake_res.keys.return_value = ["name"]

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def begin(self):
                return self

            def exec_driver_sql(self, sql, _params=None):
                executed_driver_sqls.append(str(sql))
                return fake_res

        fake_engine = MagicMock()
        fake_engine.connect.return_value = _FakeConn()

        for params in (None, {}):
            with self.subTest(params=params):
                executed_driver_sqls.clear()
                execute_read_only_query(
                    fake_engine,
                    "SELECT name FROM departments WHERE name = :department_name",
                    params,
                )
                final_sql = executed_driver_sqls[-1]
                self.assertIn(":department_name", final_sql)
                self.assertNotIn("%(department_name)s", final_sql)

    def test_has_active_byok_checks_solo_scope_and_required_fields(self):
        from services.sql_generation import _has_active_byok

        with patch("services.ai_gateway.is_tenant_byok_active", return_value=False), patch(
            "services.ai_gateway.get_ai_request_context",
            return_value={"user_id": "u-1", "tenant_id": "", "workspace_scope": "public_demo"},
        ), patch("services.ai_key_service.get_decrypted_user_ai_key") as m_get_key:
            self.assertFalse(_has_active_byok())
            m_get_key.assert_not_called()

        with patch("services.ai_gateway.is_tenant_byok_active", return_value=False), patch(
            "services.ai_gateway.get_ai_request_context",
            return_value={"user_id": "u-1", "tenant_id": "", "workspace_scope": "solo"},
        ), patch(
            "services.ai_key_service.get_decrypted_user_ai_key",
            return_value={"api_key": "sk-test", "provider": ""},
        ):
            self.assertFalse(_has_active_byok())

        with patch("services.ai_gateway.is_tenant_byok_active", return_value=False), patch(
            "services.ai_gateway.get_ai_request_context",
            return_value={"user_id": "u-1", "tenant_id": "", "workspace_scope": "solo"},
        ), patch(
            "services.ai_key_service.get_decrypted_user_ai_key",
            return_value={"api_key": "", "provider": "groq"},
        ):
            self.assertFalse(_has_active_byok())

        with patch("services.ai_gateway.is_tenant_byok_active", return_value=False), patch(
            "services.ai_gateway.get_ai_request_context",
            return_value={"user_id": "u-1", "tenant_id": "", "workspace_scope": "solo"},
        ), patch(
            "services.ai_key_service.get_decrypted_user_ai_key",
            return_value={"api_key": "sk-test", "provider": "groq"},
        ):
            self.assertTrue(_has_active_byok())

    def test_execute_read_only_query_rejects_bool_and_non_int_timeout(self):
        from unittest.mock import MagicMock
        from services.query_execution import execute_read_only_query

        fake_engine = MagicMock()
        for bad_timeout in (True, False, 5.0, "5000", None):
            with self.subTest(statement_timeout_ms=bad_timeout):
                with self.assertRaises(ValueError):
                    execute_read_only_query(
                        fake_engine,
                        "SELECT id FROM departments",
                        statement_timeout_ms=bad_timeout,  # type: ignore[arg-type]
                    )
        fake_engine.connect.assert_not_called()

    def test_parse_reply_and_intelligent_reply_edge_cases(self):
        from backend import parse_intelligent_reply, parse_reply

        raw_single = (
            'Here is the query:\n'
            '{"answerable": true, "sql": "SELECT id FROM departments", "explanation": "Lists departments."}\n'
            'Note: replace {example} if needed.'
        )
        parsed = parse_reply(raw_single)
        self.assertEqual(parsed["sql"], "SELECT id FROM departments")
        self.assertEqual(parsed["explanation"], "Lists departments.")

        raw_queries_null_exp = (
            '{"needs_clarification": false, "language": "en", '
            '"queries": [{"sub_question": "q", "sql": "SELECT 1", "explanation": null}]}\n'
            'Trailing {example} text.'
        )
        plan = parse_intelligent_reply(raw_queries_null_exp, original_question="q")
        self.assertEqual(plan["mode"], "queries")
        self.assertEqual(plan["items"][0]["explanation"], "")

        raw_fallback_null_exp = (
            '{"sql": "SELECT 1", "explanation": null} Trailing {example}'
        )
        plan_fb = parse_intelligent_reply(raw_fallback_null_exp, original_question="q")
        self.assertEqual(plan_fb["mode"], "queries")
        self.assertEqual(plan_fb["items"][0]["explanation"], "")

        raw_non_list_opts = (
            '{"needs_clarification": true, "language": "en", '
            '"clarifying_question": "Which metric?", "options": "revenue"}\n'
            'Note: {example}'
        )
        clarify = parse_intelligent_reply(raw_non_list_opts, original_question="q")
        self.assertEqual(clarify["mode"], "clarify")
        self.assertEqual(clarify["options"], [])

    def test_execute_validated_target_sqlite_routing(self):
        from services.demo_db import DEMO_ALLOWED_TABLES, DEMO_MAX_ROWS
        from services.query_service import _execute_validated_target
        from services.sql_validation import SQLValidationError

        fake_engine = Mock()
        fake_df = pd.DataFrame({"id": [1]})

        # allowed_tables=None or DEMO_ALLOWED_TABLES -> execute_public_demo_query
        for tables in (None, DEMO_ALLOWED_TABLES):
            with self.subTest(allowed_tables=tables):
                with patch(
                    "services.query_service.execute_public_demo_query",
                    return_value=fake_df,
                ) as mock_demo, patch(
                    "services.dataset_service.execute_readonly_sqlite_query"
                ) as mock_ds:
                    res = _execute_validated_target(
                        engine=fake_engine,
                        sql="SELECT id FROM employees",
                        params={},
                        allowed_tables=tables,  # type: ignore[arg-type]
                        allowed_functions=None,
                        dialect="sqlite",
                        max_rows=500,
                    )
                self.assertIs(res, fake_df)
                mock_demo.assert_called_once_with(
                    fake_engine, "SELECT id FROM employees", {}, max_rows=DEMO_MAX_ROWS
                )
                mock_ds.assert_not_called()

        # Custom allowed_tables -> execute_readonly_sqlite_query with caller's allowed_tables
        custom_tables = frozenset({"sales"})
        with patch(
            "services.query_service.execute_public_demo_query"
        ) as mock_demo, patch(
            "services.dataset_service.execute_readonly_sqlite_query",
            return_value=fake_df,
        ) as mock_ds:
            res = _execute_validated_target(
                engine=fake_engine,
                sql="SELECT id FROM sales",
                params={"x": 1},
                allowed_tables=custom_tables,
                allowed_functions=None,
                dialect="sqlite",
                max_rows=250,
            )
        self.assertIs(res, fake_df)
        mock_demo.assert_not_called()
        mock_ds.assert_called_once_with(
            fake_engine,
            "SELECT id FROM sales",
            {"x": 1},
            allowed_tables=custom_tables,
            max_rows=250,
        )

        # Caller's allowed_functions are enforced before execute_readonly_sqlite_query
        with patch(
            "services.dataset_service.execute_readonly_sqlite_query"
        ) as mock_ds:
            with self.assertRaises(SQLValidationError):
                _execute_validated_target(
                    engine=fake_engine,
                    sql="SELECT COUNT(*) FROM sales",
                    params={},
                    allowed_tables=custom_tables,
                    allowed_functions=frozenset({"SUM"}),
                    dialect="sqlite",
                    max_rows=50,
                )
        mock_ds.assert_not_called()


if __name__ == "__main__":
    unittest.main()
