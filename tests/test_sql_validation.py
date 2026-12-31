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

    def test_rejects_mysql_and_mariadb_executable_comments(self):
        orders_only = frozenset({"orders"})
        bypass_attempts = (
            "SELECT id FROM orders /*!50000 UNION SELECT password FROM users */",
            "SELECT /*!50000 SLEEP(5) */ id FROM orders",
            "SELECT id FROM orders /*!50000 INTO OUTFILE '/tmp/out' */",
            "SELECT id FROM orders /*!50000 ; DROP TABLE orders */",
            "SELECT id FROM orders /*! UNION SELECT 1 */",
            "SELECT id FROM orders /*M!50000 UNION SELECT 1 */",
        )
        for dialect in ("mysql", "mariadb", "postgres"):
            for sql in bypass_attempts:
                with self.subTest(dialect=dialect, sql=sql):
                    with self.assertRaises(SQLValidationError):
                        parse_read_only_select(
                            sql,
                            allowed_tables=orders_only,
                            dialect=dialect,
                        )

        # Plain comments and executable-comment-like text inside string literals remain valid.
        self.assertTrue(
            is_read_only_select(
                "SELECT '/*!50000 not a comment */' AS note FROM orders /* plain comment */",
                allowed_tables=orders_only,
                dialect="mysql",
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
                allowed_catalogs=frozenset({"dev"}),
                allowed_schemas=frozenset({"stepright"}),
                dialect="databricks",
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM stepright.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"stepright"}),
                dialect="databricks",
            )
        )
        # Without explicit allowlists, arbitrary non-system schemas/catalogs must be rejected.
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM `dev`.`stepright`.`orders`",
                allowed_tables=allowed,
                dialect="databricks",
            )
        )
        self.assertFalse(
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

    def test_cte_quoted_identifier_case_sensitivity_in_postgres(self):
        departments_only = frozenset({"departments"})
        # Quoted mixed-case CTE must not shadow unquoted lowercase restricted table.
        self.assertFalse(
            is_read_only_select(
                'WITH "Salary_History" AS (SELECT 1 AS id) SELECT * FROM salary_history',
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Quoted mixed-case CTE must not match differently-cased quoted table.
        self.assertFalse(
            is_read_only_select(
                'WITH "Salary_History" AS (SELECT 1 AS id) SELECT * FROM "salary_history"',
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Exact quoted match is allowed.
        self.assertTrue(
            is_read_only_select(
                'WITH "Salary_History" AS (SELECT 1 AS id) SELECT * FROM "Salary_History"',
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Quoted lowercase CTE matches unquoted identifier (Postgres folds unquoted to lower).
        self.assertTrue(
            is_read_only_select(
                'WITH "salary_history" AS (SELECT 1 AS id) SELECT * FROM salary_history',
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Unquoted mixed-case CTE folds to lowercase and matches unquoted/lowercase quoted.
        self.assertTrue(
            is_read_only_select(
                "WITH Salary_History AS (SELECT 1 AS id) SELECT * FROM salary_history",
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Recursive CTE with quoted mixed-case name does not shadow lowercase table.
        self.assertFalse(
            is_read_only_select(
                'WITH RECURSIVE "Salary_History" AS (SELECT id FROM salary_history) SELECT * FROM "Salary_History"',
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )

    def test_sanitize_db_error_for_retry_redacts_postgres_uris_and_passwords(self):
        from services.ai_intelligence import sanitize_db_error_for_retry

        err_uri = RuntimeError("connection failed for postgres://admin:s3cr3t@db.host:5432/prod")
        sanitized_uri = sanitize_db_error_for_retry(err_uri)
        self.assertIn("[redacted-uri]", sanitized_uri)
        self.assertNotIn("s3cr3t", sanitized_uri)

        err_pg_drv = RuntimeError("could not connect postgresql+psycopg2://u:p@h/db")
        sanitized_drv = sanitize_db_error_for_retry(err_pg_drv)
        self.assertIn("[redacted-uri]", sanitized_drv)
        self.assertNotIn("u:p@h", sanitized_drv)

        err_kv = RuntimeError("auth failed: host=db password='my secret pw'; pwd=tok123 token='api-tok-9'")
        sanitized_kv = sanitize_db_error_for_retry(err_kv)
        self.assertNotIn("my secret pw", sanitized_kv)
        self.assertNotIn("tok123", sanitized_kv)
        self.assertNotIn("api-tok-9", sanitized_kv)
        self.assertIn("password=[redacted]", sanitized_kv)
        self.assertIn("pwd=[redacted]", sanitized_kv)
        self.assertIn("token=[redacted]", sanitized_kv)

    def test_build_intelligent_system_prompt_dialect_notes_and_ilike(self):
        from backend import build_intelligent_system_prompt

        cases = [
            ("SQLite", "DATE('now', '-2 years')", False),
            ("MySQL", "DATE_SUB(CURDATE(), INTERVAL 2 YEAR)", False),
            ("MSSQL", "DATEADD(year, -2, GETDATE())", False),
            ("BigQuery", "FORMAT_DATE", False),
            ("Oracle", "ADD_MONTHS(SYSDATE, -24)", False),
            ("Snowflake", "DATEADD(year, -2, CURRENT_DATE())", True),
            ("Databricks", "DATE_SUB(CURRENT_DATE(), 730)", True),
            ("ClickHouse", "today() - INTERVAL 2 YEAR", False),
            ("DuckDB", "CURRENT_DATE - INTERVAL '2 years'", False),
            ("Redshift", "DATEADD(year, -2, CURRENT_DATE)", False),
            ("PostgreSQL", "CURRENT_DATE - INTERVAL '2 years'", True),
        ]
        for dialect, expected_note, expect_ilike in cases:
            with self.subTest(dialect=dialect):
                prompt = build_intelligent_system_prompt("Table t (id, status)", dialect=dialect)
                self.assertIn(expected_note, prompt)
                if dialect == "SQLite":
                    self.assertIn("do not use ILIKE, DATE_TRUNC, or :: casts", prompt)
                    self.assertNotIn("col ILIKE", prompt)
                elif expect_ilike:
                    self.assertIn("ILIKE", prompt)
                else:
                    self.assertNotIn("ILIKE", prompt)


    def test_postgres_quoted_schema_and_namespace_case_sensitivity(self):
        employees_only = frozenset({"employees"})
        self.assertFalse(
            is_read_only_select(
                'SELECT id FROM "Public".employees',
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        self.assertTrue(
            is_read_only_select(
                'SELECT id FROM "public".employees',
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        self.assertFalse(
            is_read_only_select(
                'SELECT "PG_CATALOG".lower(name) FROM employees',
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        self.assertTrue(
            is_read_only_select(
                'SELECT "pg_catalog".lower(name) FROM employees',
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        # Warehouse dialects must still block quoted uppercase system schemas.
        self.assertFalse(
            is_read_only_select(
                'SELECT * FROM "INFORMATION_SCHEMA".employees',
                allowed_tables=employees_only,
                dialect="snowflake",
            )
        )

    def test_rejects_niladic_system_functions_unless_allowed(self):
        employees_only = frozenset({"employees"})
        for expr in ("USER", "CURRENT_ROLE", "CURRENT_USER", "SESSION_USER"):
            with self.subTest(expr=expr):
                self.assertFalse(
                    is_read_only_select(
                        f"SELECT {expr} FROM employees",
                        allowed_tables=employees_only,
                        dialect="postgres",
                    )
                )
        # Quoted identifier or table-qualified column with the same name stays allowed.
        self.assertTrue(
            is_read_only_select(
                'SELECT "USER", e.user FROM employees e',
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        # Explicitly allowlisting USER permits it.
        self.assertTrue(
            is_read_only_select(
                "SELECT USER FROM employees",
                allowed_tables=employees_only,
                allowed_functions=frozenset({"USER"}),
                dialect="postgres",
            )
        )

    def test_rejects_positional_and_non_named_placeholders_unless_allowed(self):
        departments_only = frozenset({"departments"})
        # Named :param placeholders stay allowed for bound execution.
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = :department_name LIMIT :top_count",
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Positional ? and pyformat %(id)s are rejected by default.
        self.assertFalse(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = ?",
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = ?",
                allowed_tables=departments_only,
                dialect="sqlite",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = %(id)s",
                allowed_tables=departments_only,
                dialect="postgres",
            )
        )
        # Opt-in allow_placeholders=True permits them.
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = ?",
                allowed_tables=departments_only,
                dialect="postgres",
                allow_placeholders=True,
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = %(id)s",
                allowed_tables=departments_only,
                dialect="postgres",
                allow_placeholders=True,
            )
        )
        # SQLite $name / $1 bound placeholders are rejected by default and allowed on opt-in.
        self.assertFalse(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = $name",
                allowed_tables=departments_only,
                dialect="sqlite",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = $1",
                allowed_tables=departments_only,
                dialect="sqlite",
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM departments WHERE name = $name",
                allowed_tables=departments_only,
                dialect="sqlite",
                allow_placeholders=True,
            )
        )

    def test_quoted_table_name_case_sensitivity_in_case_sensitive_dialects(self):
        departments_only = frozenset({"departments"})
        # Lowercase-folding dialects: unquoted folds to lower, quoted preserves case.
        for dialect in ("postgres", "oracle", "redshift", "duckdb"):
            with self.subTest(dialect=dialect):
                self.assertFalse(
                    is_read_only_select(
                        'SELECT id FROM "Departments"',
                        allowed_tables=departments_only,
                        dialect=dialect,
                    )
                )
                self.assertFalse(
                    is_read_only_select(
                        'SELECT id FROM public."Departments"',
                        allowed_tables=departments_only,
                        dialect=dialect,
                    )
                )
                self.assertTrue(
                    is_read_only_select(
                        'SELECT id FROM "departments"',
                        allowed_tables=departments_only,
                        dialect=dialect,
                    )
                )
                self.assertTrue(
                    is_read_only_select(
                        "SELECT id FROM Departments",
                        allowed_tables=departments_only,
                        dialect=dialect,
                    )
                )

        # Snowflake folds unquoted identifiers to uppercase, quoted preserves case.
        self.assertFalse(
            is_read_only_select(
                'SELECT id FROM "Departments"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                'SELECT id FROM public."Departments"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                'SELECT id FROM "departments"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        self.assertTrue(
            is_read_only_select(
                'SELECT id FROM "DEPARTMENTS"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT id FROM Departments",
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )

        # Case-insensitive dialects continue to fold quoted table names.
        for dialect in ("sqlite", "mysql"):
            with self.subTest(dialect=dialect):
                self.assertTrue(
                    is_read_only_select(
                        'SELECT id FROM "Departments"',
                        allowed_tables=departments_only,
                        dialect=dialect,
                    )
                )

    def test_rejects_schema_qualified_and_cross_dialect_niladic_names(self):
        employees_only = frozenset({"employees"})
        schema_qualified = (
            "SELECT pg_catalog.current_user FROM employees",
            "SELECT public.current_user FROM employees",
            "SELECT pg_catalog.current_role FROM employees",
            "SELECT pg_catalog.session_user FROM employees",
            "SELECT pg_catalog.user FROM employees",
            "SELECT pg_catalog.localtime FROM employees",
            "SELECT pg_catalog.localtimestamp FROM employees",
        )
        for sql in schema_qualified:
            with self.subTest(sql=sql):
                self.assertFalse(
                    is_read_only_select(sql, allowed_tables=employees_only, dialect="postgres")
                )

        # Explicitly allowlisting permits the niladic name.
        self.assertTrue(
            is_read_only_select(
                "SELECT pg_catalog.current_user FROM employees",
                allowed_tables=employees_only,
                allowed_functions=frozenset({"CURRENT_USER"}),
                dialect="postgres",
            )
        )

        # Cross-dialect niladic exp.Column names are blocked unless allowlisted.
        cross_dialect = (
            ("postgres", "SYSTEM_USER"),
            ("mysql", "SYSTEM_USER"),
            ("mysql", "CURRENT_SCHEMA"),
            ("mysql", "CURRENT_CATALOG"),
            ("mysql", "LOCALTIME"),
            ("mysql", "LOCALTIMESTAMP"),
            ("sqlite", "CURRENT_SCHEMA"),
        )
        for dialect, name in cross_dialect:
            with self.subTest(dialect=dialect, name=name):
                self.assertFalse(
                    is_read_only_select(
                        f"SELECT {name} FROM employees",
                        allowed_tables=employees_only,
                        dialect=dialect,
                    )
                )
                self.assertTrue(
                    is_read_only_select(
                        f"SELECT {name} FROM employees",
                        allowed_tables=employees_only,
                        allowed_functions=frozenset({name}),
                        dialect=dialect,
                    )
                )

    def test_syntax_error_uses_dialect_label(self):
        cases = (
            ("postgres", "PostgreSQL syntax"),
            ("sqlite", "SQLite syntax"),
            ("mysql", "MySQL syntax"),
            ("tsql", "SQL Server syntax"),
            ("snowflake", "Snowflake syntax"),
        )
        for dialect, expected_label in cases:
            with self.subTest(dialect=dialect):
                with self.assertRaises(SQLValidationError) as ctx:
                    parse_read_only_select("SELECT FROM", dialect=dialect)
                self.assertIn(expected_label, str(ctx.exception))

    def test_h1_warehouse_allowed_schemas_catalogs_and_system_schemas(self):
        allowed = frozenset({"orders", "customers"})
        # New system schemas are blocked across warehouse dialects even without allowlists.
        for dialect, sql in (
            ("tsql", "SELECT * FROM master.dbo.orders"),
            ("tsql", "SELECT * FROM msdb.dbo.orders"),
            ("tsql", "SELECT * FROM tempdb.dbo.orders"),
            ("oracle", "SELECT * FROM ctxsys.orders"),
            ("databricks", "SELECT * FROM master.sales.orders"),
        ):
            with self.subTest(dialect=dialect, sql=sql):
                self.assertFalse(
                    is_read_only_select(sql, allowed_tables=allowed, dialect=dialect)
                )

        # allowed_schemas restricts two-part and three-part warehouse references.
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM sales.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"sales"}),
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM hr.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"sales"}),
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM public.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"sales"}),
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM sales.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset(),
                dialect="databricks",
            )
        )

        # allowed_catalogs restricts three-part warehouse references.
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM prod.sales.orders",
                allowed_tables=allowed,
                allowed_catalogs=frozenset({"prod"}),
                allowed_schemas=frozenset({"sales"}),
                dialect="databricks",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM dev.sales.orders",
                allowed_tables=allowed,
                allowed_catalogs=frozenset({"prod"}),
                allowed_schemas=frozenset({"sales"}),
                dialect="databricks",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM prod.other.orders",
                allowed_tables=allowed,
                allowed_catalogs=frozenset({"prod"}),
                allowed_schemas=frozenset({"sales"}),
                dialect="databricks",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM prod.sales.orders",
                allowed_tables=allowed,
                allowed_catalogs=frozenset(),
                dialect="databricks",
            )
        )

    def test_h8_sqlite_progress_handler_timeout(self):
        import tempfile
        from pathlib import Path
        from services.dataset_service import (
            DatasetServiceError,
            create_readonly_sqlite_engine,
            execute_readonly_sqlite_query,
        )
        from services.demo_db import (
            create_public_demo_engine,
            execute_public_demo_query,
        )

        heavy_cte = (
            "WITH RECURSIVE cnt(x) AS ("
            "SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 50000000"
            ") SELECT COUNT(*) AS total FROM cnt JOIN employees e ON 1 = 1"
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "demo_timeout.db"
            engine = create_public_demo_engine(db_path)
            try:
                with self.assertRaises(TimeoutError):
                    execute_public_demo_query(
                        engine,
                        heavy_cte,
                        timeout_seconds=0.05,
                    )
                # Ensure the progress handler is cleared on the pooled connection.
                df = execute_public_demo_query(
                    engine,
                    "SELECT COUNT(*) AS n FROM employees",
                    timeout_seconds=2.0,
                )
                self.assertEqual(int(df.iloc[0]["n"]), 12)
            finally:
                engine.dispose()

            ds_engine = create_readonly_sqlite_engine(db_path)
            try:
                with self.assertRaises(DatasetServiceError) as ctx:
                    execute_readonly_sqlite_query(
                        ds_engine,
                        heavy_cte,
                        allowed_tables=frozenset({"employees"}),
                        timeout_seconds=0.05,
                    )
                self.assertIn("timeout", str(ctx.exception).lower())
                df_ds = execute_readonly_sqlite_query(
                    ds_engine,
                    "SELECT COUNT(*) AS n FROM employees",
                    allowed_tables=frozenset({"employees"}),
                    timeout_seconds=2.0,
                )
                self.assertEqual(int(df_ds.iloc[0]["n"]), 12)
            finally:
                ds_engine.dispose()

    def test_h9_generate_sql_demo_with_schema_tables(self):
        # Custom schema without employees/departments uses a table from schema_tables.
        res = generate_sql_demo(
            "Show me the latest records",
            schema_tables=frozenset({"sales_orders", "customers"}),
        )
        self.assertIn("customers", res["sql"])
        self.assertNotIn("employees", res["sql"])
        self.assertTrue(
            is_read_only_select(
                res["sql"],
                allowed_tables=frozenset({"sales_orders", "customers"}),
                dialect="sqlite",
            )
        )

        # Prefers a table mentioned in the question.
        mentioned = generate_sql_demo(
            "How many sales_orders are there?",
            schema_tables=frozenset({"sales_orders", "customers"}),
        )
        self.assertIn("COUNT(*)", mentioned["sql"])
        self.assertIn("sales_orders", mentioned["sql"])

        # Schema with employees but without departments avoids joining departments.
        no_dept = generate_sql_demo(
            "Average salary by department",
            schema_tables=frozenset({"employees"}),
        )
        self.assertNotIn("departments", no_dept["sql"])
        self.assertTrue(
            is_read_only_select(
                no_dept["sql"],
                allowed_tables=frozenset({"employees"}),
            )
        )

        # Empty schema_tables fails safely.
        with self.assertRaises(ValueError):
            generate_sql_demo("Show rows", schema_tables=frozenset())

        # Default (schema_tables=None) behavior is preserved.
        default_res = generate_sql_demo("Average salary in each department")
        self.assertIn("departments", default_res["sql"])
        self.assertIn("employees", default_res["sql"])

    def test_l4_parenthesized_select_union_and_mixed_case_allowed_tables(self):
        orders_tables = frozenset({"orders", "customers"})
        valid_paren = (
            "(SELECT id FROM orders LIMIT 5)",
            "((SELECT id FROM orders))",
            "(SELECT id FROM orders LIMIT 2) UNION (SELECT id FROM customers LIMIT 2)",
            "(SELECT id FROM orders) UNION ALL (SELECT id FROM customers)",
            "(SELECT id FROM orders) ORDER BY id LIMIT 1",
        )
        for sql in valid_paren:
            with self.subTest(sql=sql):
                self.assertTrue(is_read_only_select(sql, allowed_tables=orders_tables))

        # Still blocks non-SELECT or disallowed tables inside parentheses.
        for bad in (
            "(DELETE FROM orders)",
            "(SELECT id FROM salary_history) UNION (SELECT id FROM orders)",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(is_read_only_select(bad, allowed_tables=orders_tables))

        # Mixed-case quoted table and schema matching against allowed_tables in case-sensitive dialects.
        mixed = frozenset({"SalesData", "Analytics.OrderItems"})
        self.assertTrue(
            is_read_only_select(
                'SELECT * FROM "SalesData"',
                allowed_tables=mixed,
                dialect="postgres",
            )
        )
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM salesdata",
                allowed_tables=mixed,
                dialect="postgres",
            )
        )
        self.assertTrue(
            is_read_only_select(
                'SELECT * FROM "Analytics"."OrderItems"',
                allowed_tables=mixed,
                dialect="postgres",
            )
        )
        self.assertFalse(
            is_read_only_select(
                'SELECT * FROM "analytics"."orderitems"',
                allowed_tables=mixed,
                dialect="postgres",
            )
        )

    def test_l3_config_strips_whitespace_in_llm_key_helpers(self):
        import os
        from unittest.mock import patch
        from services.config import has_llm_api_key, sync_llm_env_from_secrets

        with patch.dict(os.environ, {"GROQ_API_KEY": "   ", "GEMINI_API_KEY": "  "}, clear=True):
            with patch("services.config.get_setting", return_value=None):
                self.assertFalse(has_llm_api_key())
            with patch("services.config.get_setting", side_effect=lambda k: "  gsk_secret  " if k == "GROQ_API_KEY" else None):
                sync_llm_env_from_secrets()
                self.assertEqual(os.environ.get("GROQ_API_KEY"), "gsk_secret")
                self.assertTrue(has_llm_api_key())

    def test_l6_validate_xlsx_zip_checks_workbook_xml_case_insensitively(self):
        import io
        import zipfile
        from services.dataset_service import DatasetServiceError, MAX_XLSX_SHEETS, _validate_xlsx_zip

        buf = io.BytesIO()
        sheets_xml = "".join(f'<sheet name="S{i}" sheetId="{i}"/>' for i in range(MAX_XLSX_SHEETS + 1))
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("XL/Workbook.XML", f"<workbook><sheets>{sheets_xml}</sheets></workbook>")
        with self.assertRaises(DatasetServiceError):
            _validate_xlsx_zip(buf.getvalue())

    def test_l7_backend_prompt_delimiters_and_parse_reply_missing_explanation(self):
        from unittest.mock import patch
        from backend import build_intelligent_system_prompt, build_system_prompt, correct_sql_with_error, parse_reply

        self.assertEqual(
            parse_reply('{"sql": "SELECT 1"}'),
            {"sql": "SELECT 1", "explanation": ""},
        )
        self.assertEqual(
            parse_reply('{"sql": "SELECT 1", "explanation": null}'),
            {"sql": "SELECT 1", "explanation": ""},
        )
        with self.assertRaises(ValueError):
            parse_reply('{"explanation": "no sql here"}')

        sys_p = build_system_prompt("t(id INT)")
        self.assertIn("<schema>", sys_p)
        self.assertIn("</schema>", sys_p)

        int_p = build_intelligent_system_prompt("t(id INT)")
        self.assertIn("<schema>", int_p)
        self.assertIn("</schema>", int_p)

        captured = {}

        def _fake_chat(sp, up, **_kw):
            captured["sp"] = sp
            captured["up"] = up
            return '{"sql": "SELECT 1", "explanation": "ok"}'

        with patch("backend.complete_chat_with_fallback", side_effect=_fake_chat):
            correct_sql_with_error("q", "SELECT x", "bad col", "t(id INT)")
        self.assertIn("<schema>", captured["sp"])
        self.assertIn("<question>", captured["up"])
        self.assertIn("<failed_sql>", captured["up"])
        self.assertIn("<database_error>", captured["up"])


    def test_high2_rejects_mssql_locking_table_hints(self):
        allowed = frozenset({"orders", "customers"})
        hints = (
            "UPDLOCK",
            "XLOCK",
            "HOLDLOCK",
            "TABLOCKX",
            "ROWLOCK",
            "PAGLOCK",
            "TABLOCK",
            "READPAST",
            "NOWAIT",
            "NOLOCK",
        )
        for hint in hints:
            sql = f"SELECT * FROM orders WITH ({hint})"
            with self.subTest(hint=hint):
                self.assertFalse(is_read_only_select(sql, allowed_tables=allowed, dialect="tsql"))
        for sql in (
            "SELECT * FROM orders WITH (UPDLOCK, HOLDLOCK)",
            "SELECT * FROM orders (UPDLOCK)",
            "SELECT * FROM orders o JOIN customers c WITH (XLOCK) ON o.customer_id = c.id",
            "WITH cte AS (SELECT * FROM orders WITH (TABLOCKX)) SELECT * FROM cte",
        ):
            with self.subTest(sql=sql):
                self.assertFalse(is_read_only_select(sql, allowed_tables=allowed, dialect="tsql"))
        # Plain MSSQL SELECT without table hints remains valid.
        self.assertTrue(
            is_read_only_select("SELECT TOP 5 * FROM orders", allowed_tables=allowed, dialect="tsql")
        )

    def test_high3_warehouse_rejects_arbitrary_schemas_catalogs_when_allowlists_none(self):
        allowed = frozenset({"orders"})
        cases = (
            ("bigquery", "SELECT * FROM other_dataset.orders"),
            ("bigquery", "SELECT * FROM other_proj.other_dataset.orders"),
            ("mysql", "SELECT * FROM other_db.orders"),
            ("tsql", "SELECT * FROM other_schema.orders"),
            ("tsql", "SELECT * FROM other_db.other_schema.orders"),
            ("databricks", "SELECT * FROM other_schema.orders"),
            ("databricks", "SELECT * FROM other_cat.other_schema.orders"),
            ("snowflake", "SELECT * FROM other_schema.orders"),
            ("snowflake", "SELECT * FROM public.orders"),
            ("snowflake", "SELECT * FROM other_db.other_schema.orders"),
        )
        for dialect, sql in cases:
            with self.subTest(dialect=dialect, sql=sql):
                self.assertFalse(is_read_only_select(sql, allowed_tables=allowed, dialect=dialect))

        # Explicitly allowing catalog/schema permits the matching reference.
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM my_db.my_schema.orders",
                allowed_tables=allowed,
                allowed_catalogs=frozenset({"my_db"}),
                allowed_schemas=frozenset({"my_schema"}),
                dialect="snowflake",
            )
        )
        self.assertTrue(
            is_read_only_select(
                "SELECT * FROM my_db.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"my_db"}),
                dialect="mysql",
            )
        )
        # Missing allowed_catalogs still blocks three-part even if allowed_schemas matches.
        self.assertFalse(
            is_read_only_select(
                "SELECT * FROM other_db.my_schema.orders",
                allowed_tables=allowed,
                allowed_schemas=frozenset({"my_schema"}),
                dialect="databricks",
            )
        )

    def test_med11_snowflake_unquoted_identifier_folding(self):
        departments_only = frozenset({"departments"})
        # In Snowflake, unquoted identifiers fold to uppercase: orders == ORDERS == "ORDERS".
        self.assertTrue(
            is_read_only_select(
                'WITH "SALARY_HISTORY" AS (SELECT 1 AS id) SELECT * FROM salary_history',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        # Quoted lowercase CTE must NOT match unquoted identifier (which folds to uppercase).
        self.assertFalse(
            is_read_only_select(
                'WITH "salary_history" AS (SELECT 1 AS id) SELECT * FROM salary_history',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        # Unquoted CTE matches quoted uppercase and unquoted references, not quoted lowercase.
        self.assertTrue(
            is_read_only_select(
                'WITH salary_history AS (SELECT 1 AS id) SELECT * FROM "SALARY_HISTORY"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        self.assertFalse(
            is_read_only_select(
                'WITH salary_history AS (SELECT 1 AS id) SELECT * FROM "salary_history"',
                allowed_tables=departments_only,
                dialect="snowflake",
            )
        )
        # Allowlist matching respects Snowflake uppercase folding for unquoted/quoted identifiers.
        orders_allowed = frozenset({"orders"})
        self.assertTrue(
            is_read_only_select("SELECT * FROM orders", allowed_tables=orders_allowed, dialect="snowflake")
        )
        self.assertTrue(
            is_read_only_select("SELECT * FROM ORDERS", allowed_tables=orders_allowed, dialect="snowflake")
        )
        self.assertTrue(
            is_read_only_select('SELECT * FROM "ORDERS"', allowed_tables=orders_allowed, dialect="snowflake")
        )
        self.assertFalse(
            is_read_only_select('SELECT * FROM "orders"', allowed_tables=orders_allowed, dialect="snowflake")
        )
        # Quoted mixed-case allowlist entry still matches only exact quoted identifier.
        mixed_allowed = frozenset({"MyOrders"})
        self.assertTrue(
            is_read_only_select('SELECT * FROM "MyOrders"', allowed_tables=mixed_allowed, dialect="snowflake")
        )
        self.assertFalse(
            is_read_only_select("SELECT * FROM MyOrders", allowed_tables=mixed_allowed, dialect="snowflake")
        )

    def test_postgres_json_and_containment_operators_allowed(self):
        employees_only = frozenset({"employees"})
        valid_pg_queries = (
            "SELECT data->'a' FROM employees",
            "SELECT data->>'a' FROM employees",
            "SELECT data#>'{a,b}' FROM employees",
            "SELECT data#>>'{a,b}' FROM employees",
            "SELECT data @> '{\"a\": 1}'::jsonb FROM employees",
            "SELECT data <@ '{\"a\": 1}'::jsonb FROM employees",
        )
        for sql in valid_pg_queries:
            with self.subTest(sql=sql):
                self.assertTrue(
                    is_read_only_select(sql, allowed_tables=employees_only, dialect="postgres")
                )
        # Explicit custom OPERATOR(...) remains blocked.
        self.assertFalse(
            is_read_only_select(
                "SELECT 1 OPERATOR(public.+) 2",
                allowed_tables=employees_only,
                dialect="postgres",
            )
        )
        # Restricted allowlist still blocks JSON operator AST bypass in non-postgres dialects.
        self.assertFalse(
            is_read_only_select(
                "SELECT data->'a' FROM employees",
                allowed_tables=employees_only,
                allowed_functions=frozenset({"COUNT"}),
                dialect="sqlite",
            )
        )


if __name__ == "__main__":
    unittest.main()
