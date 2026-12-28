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


if __name__ == "__main__":
    unittest.main()
