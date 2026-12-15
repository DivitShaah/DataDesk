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


if __name__ == "__main__":
    unittest.main()
