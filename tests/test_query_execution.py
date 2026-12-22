import os
import unittest
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv
from sqlalchemy.exc import DBAPIError, ProgrammingError

from db import create_admin_database_engine, create_database_engine
from services.query_execution import execute_read_only_query
from services.sql_generation import generate_sql_demo
from services.sql_validation import SQLValidationError


ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
HAS_ADMIN_DATABASE_SETTINGS = all(
    os.environ.get(key)
    for key in ("user", "password", "host", "port", "dbname")
)
HAS_APP_DATABASE_SETTINGS = all(
    os.environ.get(key)
    for key in ("APP_DB_USER", "APP_DB_PASSWORD", "host", "port", "dbname")
)


@unittest.skipUnless(
    HAS_ADMIN_DATABASE_SETTINGS,
    "Supabase maintenance connection settings are not configured.",
)
class PostgreSQLQueryExecutionTests(unittest.TestCase):
    """Executor mechanics tests (timeout, cap, pooling); uses maintenance creds and does not prove runtime-role security."""

    @classmethod
    def setUpClass(cls):
        cls.engine = create_admin_database_engine()

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_four_example_queries_return_sensible_results(self):
        examples = (
            ("Show the top 5 employees with the highest salary", 5),
            ("Average salary in each department", 1),
            ("Which departments have no employees", 2),
            ("Employees hired in the last two years", 1),
        )
        for question, minimum_rows in examples:
            response = generate_sql_demo(question)
            with self.subTest(question=question):
                result = execute_read_only_query(
                    self.engine,
                    response["sql"],
                    response.get("params", {}),
                )
                self.assertIsInstance(result, pd.DataFrame)
                self.assertGreaterEqual(len(result), minimum_rows)

    def test_values_are_bound_and_results_are_capped(self):
        result = execute_read_only_query(
            self.engine,
            "SELECT name FROM departments WHERE name = :department_name",
            {"department_name": "Engineering"},
        )
        self.assertEqual(result["name"].tolist(), ["Engineering"])

        capped = execute_read_only_query(
            self.engine,
            "SELECT id FROM employees ORDER BY id",
            max_rows=3,
        )
        self.assertEqual(len(capped), 3)

    def test_timeout_is_enforced_and_connections_are_returned(self):
        checked_out_before = self.engine.pool.checkedout()
        recursive_query = (
            "WITH RECURSIVE sequence(n) AS ("
            "SELECT 1 UNION ALL SELECT n + 1 FROM sequence WHERE n < 1000000000"
            ") SELECT SUM(n) FROM sequence"
        )
        with self.assertRaises(DBAPIError):
            execute_read_only_query(
                self.engine,
                recursive_query,
                statement_timeout_ms=10,
            )
        self.assertEqual(self.engine.pool.checkedout(), checked_out_before)

    def test_database_errors_close_connections(self):
        checked_out_before = self.engine.pool.checkedout()
        with self.assertRaises(DBAPIError):
            execute_read_only_query(
                self.engine,
                "SELECT missing_column FROM departments",
            )
        self.assertEqual(self.engine.pool.checkedout(), checked_out_before)

    def test_read_only_transaction_mode_is_available(self):
        with self.engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                mode = connection.exec_driver_sql(
                    "SELECT current_setting('transaction_read_only')"
                ).scalar_one()
                self.assertEqual(mode, "on")

    def test_execution_revalidates_before_opening_a_connection(self):
        checked_out_before = self.engine.pool.checkedout()
        with self.assertRaises(SQLValidationError):
            execute_read_only_query(self.engine, "DELETE FROM departments")
        self.assertEqual(self.engine.pool.checkedout(), checked_out_before)


@unittest.skipUnless(
    HAS_APP_DATABASE_SETTINGS,
    "Restricted runtime app database settings (APP_DB_USER/APP_DB_PASSWORD) are not configured.",
)
class RestrictedAppRoleExecutionTests(unittest.TestCase):
    """Runtime-role security tests using create_database_engine() (nl2sql_app)."""

    @classmethod
    def setUpClass(cls):
        cls.engine = create_database_engine()

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_runtime_role_is_nl2sql_app_without_privileged_flags(self):
        with self.engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                row = connection.exec_driver_sql(
                    "SELECT current_user, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                ).mappings().one()
        self.assertEqual(row["current_user"], "nl2sql_app")
        self.assertFalse(row["rolsuper"])
        self.assertFalse(row["rolbypassrls"])
        self.assertFalse(row["rolcreatedb"])
        self.assertFalse(row["rolcreaterole"])

    def test_runtime_role_executes_four_example_queries(self):
        examples = (
            ("Show the top 5 employees with the highest salary", 5),
            ("Average salary in each department", 1),
            ("Which departments have no employees", 2),
            ("Employees hired in the last two years", 1),
        )
        for question, minimum_rows in examples:
            response = generate_sql_demo(question)
            with self.subTest(question=question):
                result = execute_read_only_query(
                    self.engine,
                    response["sql"],
                    response.get("params", {}),
                )
                self.assertIsInstance(result, pd.DataFrame)
                self.assertGreaterEqual(len(result), minimum_rows)

    def test_postgresql_role_rejects_writes_without_read_only_transaction(self):
        prohibited_statements = (
            "INSERT INTO public.departments (name, location) VALUES ('Probe', 'Test')",
            "UPDATE public.departments SET location = 'Test' WHERE id = 1",
            "DELETE FROM public.departments WHERE id = 1",
            "CREATE TABLE public.nl2sql_probe_table (id integer)",
        )
        for statement in prohibited_statements:
            with self.subTest(statement=statement):
                with self.assertRaises(ProgrammingError):
                    with self.engine.connect() as connection:
                        with connection.begin():
                            connection.exec_driver_sql(statement)

    def test_postgresql_role_denies_non_public_schemas(self):
        with self.assertRaises(ProgrammingError):
            with self.engine.connect() as connection:
                with connection.begin():
                    connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                    connection.exec_driver_sql("SELECT 1 FROM auth.users LIMIT 1")

    @unittest.skipUnless(
        os.getenv("RUN_DEMO_AUDIT_MUTATION_TESTS") == "1",
        "Skipped on shared project; set RUN_DEMO_AUDIT_MUTATION_TESTS=1 on the dedicated demo DB.",
    )
    def test_nl2sql_app_cannot_update_or_delete_audit_logs(self):
        statements = (
            "UPDATE public.auth_audit_logs SET detail = 'tamper' WHERE false",
            "DELETE FROM public.auth_audit_logs WHERE false",
            "TRUNCATE public.auth_audit_logs",
        )
        for statement in statements:
            with self.subTest(statement=statement):
                with self.assertRaises(ProgrammingError):
                    with self.engine.connect() as connection:
                        trans = connection.begin()
                        try:
                            connection.exec_driver_sql(statement)
                        finally:
                            trans.rollback()

    @unittest.skipUnless(
        os.getenv("RUN_DEMO_AUDIT_MUTATION_TESTS") == "1",
        "Skipped on shared project; set RUN_DEMO_AUDIT_MUTATION_TESTS=1 on the dedicated demo DB.",
    )
    def test_authenticated_role_cannot_update_delete_or_truncate_audit_logs(self):
        admin_engine = create_admin_database_engine()
        statements = (
            "UPDATE public.auth_audit_logs SET detail = 'tamper' WHERE false",
            "DELETE FROM public.auth_audit_logs WHERE false",
            "TRUNCATE public.auth_audit_logs",
        )
        for statement in statements:
            with self.subTest(statement=statement):
                with self.assertRaises(ProgrammingError):
                    with admin_engine.connect() as connection:
                        trans = connection.begin()
                        try:
                            connection.exec_driver_sql("SET LOCAL ROLE authenticated")
                            connection.exec_driver_sql(statement)
                        finally:
                            trans.rollback()


if __name__ == "__main__":
    unittest.main()
