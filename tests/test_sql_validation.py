import unittest

from services.sql_generation import generate_sql_demo
from services.sql_validation import (
    SQLValidationError,
    format_sql_for_display,
    is_read_only_select,
    parse_read_only_select,
)


EXAMPLE_QUESTIONS = (
    "Show the top 5 employees with the highest salary",
    "Average salary in each department",
    "Which departments have no employees",
    "Employees hired in the last two years",
)


class SQLValidationTests(unittest.TestCase):
    def test_existing_example_queries_are_valid(self):
        for question in EXAMPLE_QUESTIONS:
            with self.subTest(question=question):
                sql = generate_sql_demo(question)["sql"]
                self.assertIsNotNone(parse_read_only_select(sql))

    def test_rejects_modification_and_transaction_commands(self):
        statements = (
            "INSERT INTO employees (name) VALUES ('x')",
            "UPDATE employees SET salary = 0",
            "DELETE FROM employees",
            "DROP TABLE employees",
            "ALTER TABLE employees ADD COLUMN x integer",
            "TRUNCATE employees",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SET ROLE postgres",
            "GRANT SELECT ON employees TO public",
        )
        for sql in statements:
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql))

    def test_rejects_explicit_custom_operators(self):
        self.assertFalse(
            is_read_only_select("SELECT 1 OPERATOR(public.+) 2")
        )

    def test_rejects_multiple_statements_including_trailing_empty_statement(self):
        self.assertFalse(is_read_only_select("SELECT 1; SELECT 2"))
        self.assertFalse(is_read_only_select("SELECT 1;;"))
        self.assertTrue(is_read_only_select("SELECT 1;"))
        self.assertTrue(is_read_only_select("SELECT ';' /* ; */; -- ;"))

    def test_rejects_writes_hidden_in_ctes_and_select_side_effect_forms(self):
        statements = (
            "WITH changed AS (DELETE FROM employees RETURNING id) SELECT * FROM changed",
            "SELECT name INTO copied_employees FROM employees",
            "SELECT * FROM employees FOR UPDATE",
        )
        for sql in statements:
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql))

    def test_rejects_dangerous_or_unapproved_functions(self):
        statements = (
            "SELECT pg_sleep(1)",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT nextval('employees_id_seq')",
            "SELECT set_config('role', 'postgres', false)",
            "SELECT public.custom_function()",
            "SELECT pg_catalog.pg_sleep(1)",
        )
        for sql in statements:
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql))

    def test_rejects_unapproved_relations_but_accepts_ctes_and_public_tables(self):
        statements = (
            "SELECT * FROM pg_catalog.pg_authid",
            "SELECT * FROM information_schema.tables",
            "SELECT * FROM auth.users",
        )
        for sql in statements:
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql))

        self.assertTrue(
            is_read_only_select(
                "WITH recent AS (SELECT id FROM public.employees) "
                "SELECT id FROM recent"
            )
        )

    def test_accepts_bound_parameters_for_executor(self):
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = :department_name"
            )
        )

    def test_invalid_sql_raises_a_safe_validation_error(self):
        with self.assertRaises(SQLValidationError):
            parse_read_only_select("SELECT FROM")

    def test_rejects_disallowed_table_via_union_subquery_alias_quoted_and_comments(self):
        sales_only = frozenset({"sales"})
        bypass_attempts = (
            "SELECT id FROM sales UNION SELECT id FROM salary_history",
            "SELECT * FROM (SELECT amount FROM salary_history) AS s",
            "SELECT s.amount FROM salary_history AS s",
            'SELECT * FROM "salary_history"',
            'SELECT * FROM "public"."salary_history"',
            "SELECT id FROM sales /* ; */ ; DROP TABLE sales",
            "SELECT * FROM /* comment */ salary_history",
        )
        for sql in bypass_attempts:
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql, allowed_tables=sales_only))
        self.assertTrue(
            is_read_only_select(
                'SELECT s.id FROM "public"."sales" AS s',
                allowed_tables=sales_only,
            )
        )

    def test_accepts_date_trunc_and_to_char_monthly_revenue_queries(self):
        orders_tables = frozenset({"orders", "order_items"})
        sql = (
            "SELECT o.id, TO_CHAR(DATE_TRUNC('month', o.order_date), 'YYYY-MM') AS month, "
            "SUM(oi.quantity * oi.unit_price) AS revenue "
            "FROM orders o JOIN order_items oi ON oi.order_id = o.id "
            "WHERE LOWER(o.status) = LOWER('completed') "
            "GROUP BY o.id, DATE_TRUNC('month', o.order_date)"
        )
        self.assertTrue(is_read_only_select(sql, allowed_tables=orders_tables))
        with self.assertRaises(SQLValidationError):
            parse_read_only_select(" ")


    def test_format_sql_for_display_breaks_major_clauses(self):
        formatted = format_sql_for_display(
            "SELECT id, name, salary FROM employees WHERE department = 'Sales' ORDER BY salary DESC LIMIT 5;"
        )
        self.assertEqual(
            formatted,
            "SELECT id, name, salary\nFROM employees\nWHERE department = 'Sales'\nORDER BY salary DESC\nLIMIT 5;",
        )

    def test_databricks_three_part_qualified_tables_allowed_while_system_schemas_blocked(self):
        allowed = frozenset({"orders", "customers"})
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM `dev`.`stepright`.`orders`",
                allowed_tables=allowed,
                dialect="databricks",
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM stepright.orders",
                allowed_tables=allowed,
                dialect="databricks",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM information_schema.columns",
                allowed_tables=allowed,
                dialect="databricks",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM auth.orders",
                allowed_tables=allowed,
                dialect="postgres",
            )
        )

    def test_cross_dialect_safe_functions_allowed_while_dangerous_blocked(self):
        allowed = frozenset({"orders"})
        self.assertTrue(is_read_only_select("SELECT IFNULL(amount, 0), YEAR(order_date) FROM orders", allowed_tables=allowed, dialect="mysql"))
        self.assertTrue(is_read_only_select("SELECT NVL(amount, 0), DATEDIFF(day, order_date, CURRENT_DATE()) FROM orders", allowed_tables=allowed, dialect="databricks"))
        self.assertTrue(is_read_only_select("SELECT TOP 5 ISNULL(amount, 0), LEN(status) FROM orders", allowed_tables=allowed, dialect="tsql"))
        self.assertFalse(is_read_only_select("SELECT PG_SLEEP(5) FROM orders", allowed_tables=allowed, dialect="postgres"))

    def test_cte_lexical_scoping_blocks_outer_and_sibling_allowlist_bypass(self):
        departments_only = frozenset({"departments"})
        bypass_attempts = (
            "SELECT * FROM employees WHERE id IN (WITH employees AS (SELECT 1 AS id) SELECT id FROM employees)",
            "SELECT e.id FROM employees e JOIN (WITH employees AS (SELECT 1 AS id) SELECT id FROM employees) x ON e.id = x.id",
            "WITH employees AS (SELECT id FROM employees) SELECT id FROM employees",
            "WITH a AS (SELECT id FROM employees), employees AS (SELECT 1 AS id) SELECT id FROM employees",
            "(WITH employees AS (SELECT 1 AS id) SELECT id FROM employees) UNION SELECT id FROM employees",
            "WITH cte AS (SELECT id FROM departments) SELECT * FROM public.cte",
        )
        for sql in bypass_attempts:
            with self.subTest(sql=sql):
                self.assertFalse(
                    is_read_only_select(sql, allowed_tables=departments_only)
                )

        valid_ctes = (
            "WITH a AS (SELECT id FROM departments), b AS (SELECT id FROM a) SELECT id FROM b",
            "WITH a AS (SELECT id FROM departments) SELECT id FROM a UNION SELECT id FROM a",
            "WITH a AS (WITH b AS (SELECT id FROM departments) SELECT id FROM b) SELECT id FROM a",
            "WITH RECURSIVE nums AS (SELECT id FROM departments UNION ALL SELECT id + 1 FROM nums WHERE id < 5) SELECT id FROM nums",
        )
        for sql in valid_ctes:
            with self.subTest(sql=sql):
                self.assertTrue(
                    is_read_only_select(sql, allowed_tables=departments_only)
                )


if __name__ == "__main__":
    unittest.main()
