from contextlib import closing
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from services.demo_db import (
    DEMO_ALLOWED_TABLES,
    DEMO_DB_PATH,
    DEMO_MAX_ROWS,
    create_public_demo_engine,
    ensure_public_demo_db,
    execute_public_demo_query,
)
from services.query_service import process_demo_question
from services.sql_validation import SQLValidationError


class PublicDemoTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "public_demo_test.db"
        ensure_public_demo_db(self.db_path)
        self.engine = create_public_demo_engine(self.db_path)

    def tearDown(self):
        self.engine.dispose()
        self._tmpdir.cleanup()

    def test_demo_db_is_separate_from_company_db(self):
        self.assertNotEqual(DEMO_DB_PATH.name, "company.db")
        with closing(sqlite3.connect(self.db_path)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
        self.assertEqual(tables, set(DEMO_ALLOWED_TABLES))

    def test_valid_select_executes_against_three_tables(self):
        df = execute_public_demo_query(
            self.engine,
            "SELECT e.name, d.name AS department FROM employees e "
            "JOIN departments d ON d.id = e.department_id ORDER BY e.salary DESC LIMIT 3",
        )
        self.assertEqual(len(df), 3)
        self.assertEqual(list(df.columns), ["name", "department"])

    def test_company_and_saas_tables_are_rejected(self):
        for forbidden_table in ("salary_history", "purchase_orders", "user_profiles", "user_connections"):
            with self.subTest(table=forbidden_table):
                with self.assertRaises(SQLValidationError):
                    execute_public_demo_query(
                        self.engine,
                        f"SELECT * FROM {forbidden_table}",
                    )

    def test_writes_are_blocked_by_validator_and_sqlite_pragma(self):
        with self.assertRaises(SQLValidationError):
            execute_public_demo_query(self.engine, "DELETE FROM employees WHERE id = 1")

        # Even bypassing SQL validation, SQLite connection itself rejects writes.
        with self.engine.connect() as conn:
            with self.assertRaises(Exception):
                conn.exec_driver_sql("DELETE FROM employees WHERE id = 1")

    def test_demo_pipeline_handles_ok_blocked_sql_error_api_error_empty(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False), patch(
            "services.ai_gateway.check_platform_caps", return_value=None
        ), patch(
            "services.ai_gateway.get_model_pricing",
            return_value={"input_micros_per_1k": 100, "output_micros_per_1k": 200},
        ), patch(
            "services.ai_gateway.estimate_reservation_minor", return_value=10
        ):
            self.assertEqual(process_demo_question("  ", lambda: self.engine), {"status": "empty"})
            self.assertEqual(
                process_demo_question("delete an employee", lambda: self.engine)["status"],
                "blocked",
            )
            self.assertEqual(
                process_demo_question("show employee bonus", lambda: self.engine)["status"],
                "sql_error",
            )
            self.assertEqual(
                process_demo_question("offline test", lambda: self.engine),
                {"status": "api_error"},
            )
            ok_res = process_demo_question("Average salary in each department", lambda: self.engine)
            self.assertEqual(ok_res["status"], "ok")
            self.assertGreaterEqual(len(ok_res["df"]), 1)

    def test_max_row_limit_validation(self):
        with self.assertRaises(ValueError):
            execute_public_demo_query(
                self.engine,
                "SELECT * FROM employees",
                max_rows=DEMO_MAX_ROWS + 1,
            )

    def test_technology_customers_offline_fallback_filters_industry(self):
        from services.demo_db import DEMO_EXAMPLES, generate_public_demo_sql_fallback

        fallback = generate_public_demo_sql_fallback(DEMO_EXAMPLES[3])
        self.assertIn("WHERE industry = 'Technology'", fallback["sql"])
        df = execute_public_demo_query(self.engine, fallback["sql"])
        self.assertGreaterEqual(len(df), 1)
        self.assertTrue((df["industry"] == "Technology").all())
        values = list(df["annual_contract_value"])
        self.assertEqual(values, sorted(values, reverse=True))

    def test_low_generate_public_demo_sql_fallback_word_boundaries(self):
        from services.demo_db import generate_public_demo_sql_fallback

        for benign in ("Show dropdown customers", "Show updated employees", "backdrop report"):
            with self.subTest(question=benign):
                res = generate_public_demo_sql_fallback(benign)
                self.assertTrue(res["sql"].lstrip().upper().startswith("SELECT"))

        for unsafe in ("drop employees table", "please delete rows", "update salary"):
            with self.subTest(question=unsafe):
                res = generate_public_demo_sql_fallback(unsafe)
                self.assertTrue(res["sql"].lstrip().upper().startswith("DELETE"))

    def test_low_execute_public_demo_query_rejects_bool_max_rows_and_invalid_timeout(self):
        for bad_max_rows in (True, False):
            with self.subTest(max_rows=bad_max_rows):
                with self.assertRaises(ValueError):
                    execute_public_demo_query(
                        self.engine,
                        "SELECT * FROM employees",
                        max_rows=bad_max_rows,
                    )

        for bad_timeout in (0, -1, -0.5, float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(timeout_seconds=bad_timeout):
                with self.assertRaises(ValueError):
                    execute_public_demo_query(
                        self.engine,
                        "SELECT * FROM employees",
                        timeout_seconds=bad_timeout,
                    )


if __name__ == "__main__":
    unittest.main()
