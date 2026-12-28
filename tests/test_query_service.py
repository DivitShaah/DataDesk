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


if __name__ == "__main__":
    unittest.main()
