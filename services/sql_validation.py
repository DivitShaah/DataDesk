"""PostgreSQL AST validation for generated read-only queries."""

import re

from sqlglot import ErrorLevel, exp, parse, tokenize
from sqlglot.errors import ParseError, TokenError
from sqlglot.tokens import TokenType


MAX_SQL_LENGTH = 10_000
ALLOWED_TABLES = frozenset(
    {
        "customers",
        "departments",
        "employee_location_history",
        "employee_projects",
        "employee_training",
        "employees",
        "leave_requests",
        "office_locations",
        "order_items",
        "orders",
        "performance_reviews",
        "products",
        "project_milestones",
        "projects",
        "purchase_order_items",
        "purchase_orders",
        "salary_history",
        "sales",
        "support_tickets",
        "training_courses",
        "vendor_invoices",
        "vendor_payments",
        "vendors",
    }
)
ALLOWED_FUNCTIONS = frozenset(
    {
        "ABS",
        "ADD_MONTHS",
        "AGE",
        "APPROX_COUNT_DISTINCT",
        "ARRAY_AGG",
        "AVG",
        "BTRIM",
        "CAST",
        "CEIL",
        "CEILING",
        "CHARINDEX",
        "CHAR_LENGTH",
        "CHARACTER_LENGTH",
        "COALESCE",
        "CONCAT",
        "CONCAT_WS",
        "CONTAINS",
        "CONVERT",
        "COS",
        "COUNT",
        "COUNT_IF",
        "CURDATE",
        "CURRENT_DATE",
        "CURRENT_TIME",
        "CURRENT_TIMESTAMP",
        "DATEADD",
        "DATEDIFF",
        "DATE_ADD",
        "DATE_FORMAT",
        "DATE_PART",
        "DATE_SUB",
        "DATE_TRUNC",
        "DAY",
        "DAYOFWEEK",
        "DAYOFYEAR",
        "DECODE",
        "DENSE_RANK",
        "ENDS_WITH",
        "EXP",
        "EXTRACT",
        "FIRST_VALUE",
        "FLOOR",
        "FORMAT_DATE",
        "FROM_UNIXTIME",
        "GETDATE",
        "GREATEST",
        "GROUP_CONCAT",
        "HOUR",
        "IF",
        "IFNULL",
        "IIF",
        "INITCAP",
        "INSTR",
        "ISNULL",
        "JSON_AGG",
        "LAG",
        "LAST_DAY",
        "LAST_VALUE",
        "LEAD",
        "LEAST",
        "LEFT",
        "LEN",
        "LENGTH",
        "LISTAGG",
        "LN",
        "LOCATE",
        "LOG",
        "LOG10",
        "LOWER",
        "LPAD",
        "LTRIM",
        "MAX",
        "MEDIAN",
        "MIN",
        "MINUTE",
        "MOD",
        "MONTH",
        "MONTHS_BETWEEN",
        "NOW",
        "NTILE",
        "NULLIF",
        "NVL",
        "NVL2",
        "PARSE_DATE",
        "PATINDEX",
        "PERCENTILE_CONT",
        "PERCENTILE_DISC",
        "PI",
        "POSITION",
        "POWER",
        "QUARTER",
        "RANK",
        "REGEXP_CONTAINS",
        "REGEXP_EXTRACT",
        "REGEXP_LIKE",
        "REGEXP_REPLACE",
        "REPLACE",
        "REVERSE",
        "RIGHT",
        "ROUND",
        "ROW_NUMBER",
        "RPAD",
        "RTRIM",
        "SAFE_CAST",
        "SAFE_DIVIDE",
        "SECOND",
        "SIGN",
        "SIN",
        "SPLIT",
        "SPLIT_PART",
        "SQRT",
        "STARTS_WITH",
        "STDDEV",
        "STDDEV_POP",
        "STDDEV_SAMP",
        "STR_TO_DATE",
        "STR_TO_TIME",
        "STRFTIME",
        "STRING_AGG",
        "STRPOS",
        "SUBSTR",
        "SUBSTRING",
        "SUM",
        "SYSDATE",
        "SYSTIMESTAMP",
        "TAN",
        "TIME_TO_STR",
        "TIMESTAMPADD",
        "TIMESTAMPDIFF",
        "TIMESTAMP_TRUNC",
        "TO_CHAR",
        "TO_DATE",
        "TO_NUMBER",
        "TO_TIMESTAMP",
        "TRIM",
        "TRUNC",
        "TRY_CAST",
        "TRY_TO_DATE",
        "TRY_TO_NUMBER",
        "TS_OR_DS_TO_DATE",
        "TS_OR_DS_TO_TIME",
        "TS_OR_DS_TO_TIMESTAMP",
        "UNIX_TIMESTAMP",
        "UPPER",
        "VAR_POP",
        "VAR_SAMP",
        "VARIANCE",
        "WEEK",
        "YEAR",
    }
)
_FORBIDDEN_EXPRESSIONS = (
    exp.DML,
    exp.DDL,
    exp.Command,
    exp.Into,
    exp.Lock,
    exp.Operator,
    exp.WithTableHint,
)
_POSTGRES_JSON_OPERATOR_NODES = (
    exp.JSONExtract,
    exp.JSONExtractScalar,
    exp.JSONBExtract,
    exp.JSONBExtractScalar,
    exp.ArrayContainsAll,
    exp.ArrayContainedBy,
)
_NILADIC_SYSTEM_FUNCTIONS = frozenset(
    {
        "USER",
        "CURRENT_ROLE",
        "CURRENT_USER",
        "SESSION_USER",
        "SYSTEM_USER",
        "CURRENT_SCHEMA",
        "CURRENT_CATALOG",
        "LOCALTIME",
        "LOCALTIMESTAMP",
    }
)


class SQLValidationError(ValueError):
    """Raised when SQL does not satisfy the application's read-only policy."""


DEFAULT_ALLOWED_FUNCTIONS = ALLOWED_FUNCTIONS


def _normalize_identifier(
    ident: exp.Expression | str | None,
    *,
    case_sensitive: bool = False,
    fold_upper: bool = False,
) -> str:
    """Normalize an identifier for comparison, preserving case for quoted identifiers."""
    if ident is None:
        return ""
    if isinstance(ident, exp.Identifier):
        name = ident.name
        if not name:
            return ""
        if case_sensitive and ident.quoted:
            return name
        return name.upper() if fold_upper else name.lower()
    text = str(ident)
    if not text:
        return ""
    return text.upper() if fold_upper else text.lower()


def _cte_alias_key(
    cte: exp.CTE,
    *,
    case_sensitive: bool = False,
    fold_upper: bool = False,
) -> str:
    """Return the normalized CTE name respecting quoted identifier case."""
    alias = cte.args.get("alias")
    ident = alias.this if isinstance(alias, exp.TableAlias) else alias
    if isinstance(ident, exp.Identifier):
        return _normalize_identifier(
            ident, case_sensitive=case_sensitive, fold_upper=fold_upper
        )
    if not cte.alias_or_name:
        return ""
    return cte.alias_or_name.upper() if fold_upper else cte.alias_or_name.lower()


def _iter_tables_with_cte_scope(
    node: exp.Expression,
    visible_ctes: frozenset[str] = frozenset(),
    *,
    case_sensitive: bool = False,
    fold_upper: bool = False,
):
    """Yield (table, visible_cte_names) respecting lexical WITH scoping."""
    with_node = node.args.get("with_")
    if isinstance(with_node, exp.With):
        is_recursive = bool(with_node.args.get("recursive"))
        ctes = list(with_node.expressions)
        scope_ctes = set(visible_ctes)
        if is_recursive:
            all_cte_names = {
                key
                for cte in ctes
                if (
                    key := _cte_alias_key(
                        cte, case_sensitive=case_sensitive, fold_upper=fold_upper
                    )
                )
            }
            for cte in ctes:
                if cte.this is not None:
                    yield from _iter_tables_with_cte_scope(
                        cte.this,
                        frozenset(scope_ctes | all_cte_names),
                        case_sensitive=case_sensitive,
                        fold_upper=fold_upper,
                    )
                if key := _cte_alias_key(
                    cte, case_sensitive=case_sensitive, fold_upper=fold_upper
                ):
                    scope_ctes.add(key)
        else:
            for cte in ctes:
                # Non-recursive CTEs cannot reference themselves or later siblings.
                if cte.this is not None:
                    yield from _iter_tables_with_cte_scope(
                        cte.this,
                        frozenset(scope_ctes),
                        case_sensitive=case_sensitive,
                        fold_upper=fold_upper,
                    )
                if key := _cte_alias_key(
                    cte, case_sensitive=case_sensitive, fold_upper=fold_upper
                ):
                    scope_ctes.add(key)
        body_ctes = frozenset(scope_ctes)
    else:
        body_ctes = visible_ctes

    if isinstance(node, exp.Table):
        yield node, body_ctes
        return

    for key, value in node.args.items():
        if key == "with_":
            continue
        if isinstance(value, exp.Expression):
            yield from _iter_tables_with_cte_scope(
                value, body_ctes, case_sensitive=case_sensitive, fold_upper=fold_upper
            )
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, exp.Expression):
                    yield from _iter_tables_with_cte_scope(
                        item,
                        body_ctes,
                        case_sensitive=case_sensitive,
                        fold_upper=fold_upper,
                    )


def parse_read_only_select(
    sql: str,
    *,
    allowed_tables: frozenset[str] | set[str] | None = None,
    allowed_functions: frozenset[str] | set[str] | None = None,
    allowed_schemas: frozenset[str] | set[str] | None = None,
    allowed_catalogs: frozenset[str] | set[str] | None = None,
    dialect: str = "postgres",
    allow_placeholders: bool = False,
) -> exp.Expression:
    """Parse and allow only one SELECT over approved tables and functions."""
    if not isinstance(sql, str) or not sql.strip():
        raise SQLValidationError("A SQL query is required.")
    if len(sql) > MAX_SQL_LENGTH:
        raise SQLValidationError("The SQL query exceeds the allowed length.")

    _DIALECT_MAP = {
        "sqlite": "sqlite",
        "postgres": "postgres",
        "postgresql": "postgres",
        "mysql": "mysql",
        "mariadb": "mysql",
        "tsql": "tsql",
        "mssql": "tsql",
        "oracle": "oracle",
        "snowflake": "snowflake",
        "bigquery": "bigquery",
        "redshift": "redshift",
        "databricks": "databricks",
        "clickhouse": "clickhouse",
        "duckdb": "duckdb",
    }
    sql_dialect = _DIALECT_MAP.get((dialect or "postgres").strip().lower(), "postgres")
    case_sensitive_ctes = sql_dialect in ("postgres", "redshift", "oracle", "snowflake", "duckdb")
    fold_upper = sql_dialect == "snowflake"
    raw_tables = ALLOWED_TABLES if allowed_tables is None else allowed_tables
    tables_allowlist = frozenset(
        (
            (name.strip().upper() if name.strip().islower() else name.strip())
            if fold_upper
            else (name.strip() if case_sensitive_ctes else name.strip().lower())
        )
        for name in raw_tables
        if name and name.strip()
    )
    if not tables_allowlist:
        raise SQLValidationError("No approved tables are available for querying.")
    functions_allowlist = (
        ALLOWED_FUNCTIONS
        if allowed_functions is None
        else frozenset(fn.upper() for fn in allowed_functions)
    )
    schemas_allowlist = (
        None
        if allowed_schemas is None
        else frozenset(s.lower() for s in allowed_schemas if s and s.strip())
    )
    catalogs_allowlist = (
        None
        if allowed_catalogs is None
        else frozenset(c.lower() for c in allowed_catalogs if c and c.strip())
    )
    _DIALECT_LABELS = {
        "sqlite": "SQLite",
        "postgres": "PostgreSQL",
        "mysql": "MySQL",
        "tsql": "SQL Server",
        "oracle": "Oracle",
        "snowflake": "Snowflake",
        "bigquery": "BigQuery",
        "redshift": "Redshift",
        "databricks": "Databricks",
        "clickhouse": "ClickHouse",
        "duckdb": "DuckDB",
    }
    _SYSTEM_SCHEMAS = frozenset({
        "pg_catalog",
        "pg_temp",
        "information_schema",
        "auth",
        "storage",
        "realtime",
        "supabase_functions",
        "vault",
        "mysql",
        "performance_schema",
        "sys",
        "system",
        "master",
        "msdb",
        "tempdb",
        "ctxsys",
    })
    try:
        tokens = tokenize(sql, read=sql_dialect)
        first_idx = 0
        while first_idx < len(tokens) and tokens[first_idx].token_type is TokenType.L_PAREN:
            first_idx += 1
        if first_idx >= len(tokens) or tokens[first_idx].token_type not in (TokenType.SELECT, TokenType.WITH):
            raise SQLValidationError("Only read-only SELECT queries are allowed.")
        # Block MySQL (/*!... */) and MariaDB (/*M!... */) executable comments that SQLGlot treats as plain comments.
        if any(
            comment.startswith(("!", "M!"))
            for token in tokens
            for comment in (token.comments or ())
        ):
            raise SQLValidationError("Executable SQL comments are not allowed.")
        if sum(token.token_type is TokenType.SEMICOLON for token in tokens) > 1:
            raise SQLValidationError("Exactly one SQL statement is allowed.")
        statements = parse(sql, read=sql_dialect, error_level=ErrorLevel.RAISE)
    except (ParseError, TokenError) as error:
        label = _DIALECT_LABELS.get(sql_dialect, sql_dialect.upper())
        raise SQLValidationError(f"The SQL query is not valid {label} syntax.") from error

    statements = [
        statement
        for statement in statements
        if statement is not None and not isinstance(statement, exp.Semicolon)
    ]
    if len(statements) != 1:
        raise SQLValidationError("Exactly one SQL statement is allowed.")

    query = statements[0]
    root = query
    while isinstance(root, exp.Subquery) and root.this is not None:
        root = root.this
    if not isinstance(root, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        raise SQLValidationError("Only read-only SELECT queries are allowed.")

    if any(isinstance(node, _FORBIDDEN_EXPRESSIONS) for node in query.walk()):
        raise SQLValidationError("The query contains a prohibited SQL operation.")

    for table, visible_ctes in _iter_tables_with_cte_scope(
        query, case_sensitive=case_sensitive_ctes, fold_upper=fold_upper
    ):
        name = _normalize_identifier(
            table.this, case_sensitive=case_sensitive_ctes, fold_upper=fold_upper
        )
        cte_lookup_name = name
        schema = _normalize_identifier(
            table.args.get("db"),
            case_sensitive=case_sensitive_ctes,
            fold_upper=fold_upper,
        )
        catalog = _normalize_identifier(
            table.args.get("catalog"),
            case_sensitive=case_sensitive_ctes,
            fold_upper=fold_upper,
        )
        if not name:
            raise SQLValidationError("Only approved public tables may be queried.")
        is_warehouse_dialect = sql_dialect not in ("postgres", "sqlite")
        if catalog:
            full_three = f"{catalog}.{schema}.{name}" if schema else f"{catalog}.{name}"
            if full_three in tables_allowlist:
                continue
            if (
                is_warehouse_dialect
                and catalog.lower() not in _SYSTEM_SCHEMAS
                and schema.lower() not in _SYSTEM_SCHEMAS
                and catalogs_allowlist is not None
                and catalog.lower() in catalogs_allowlist
                and (not schema or (schemas_allowlist is not None and schema.lower() in schemas_allowlist))
                and name in tables_allowlist
            ):
                continue
            raise SQLValidationError("Only approved public tables may be queried.")
        if not schema and cte_lookup_name in visible_ctes:
            continue
        qualified = f"{schema}.{name}" if schema else name
        if schema:
            if qualified in tables_allowlist:
                continue
            if (
                is_warehouse_dialect
                and schema.lower() not in _SYSTEM_SCHEMAS
                and schemas_allowlist is not None
                and schema.lower() in schemas_allowlist
                and name in tables_allowlist
            ):
                continue
            if (
                (schema.lower() if fold_upper else schema) == "public"
                and (
                    not is_warehouse_dialect
                    or (schemas_allowlist is not None and "public" in schemas_allowlist)
                )
                and name in tables_allowlist
            ):
                continue
            raise SQLValidationError("Only approved public tables may be queried.")
        if name not in tables_allowlist:
            raise SQLValidationError("Only approved public tables may be queried.")

    for function in query.find_all(exp.Func):
        if sql_dialect == "postgres" and isinstance(
            function, _POSTGRES_JSON_OPERATOR_NODES
        ):
            continue
        name = (
            function.name.upper()
            if isinstance(function, exp.Anonymous)
            else function.sql_name().upper()
        )
        if name not in functions_allowlist:
            raise SQLValidationError("The query uses a function that is not permitted.")

    for column in query.find_all(exp.Column):
        if isinstance(column.this, exp.Identifier) and not column.this.quoted:
            col_name = column.this.name.upper()
            if (
                col_name in _NILADIC_SYSTEM_FUNCTIONS
                and col_name not in functions_allowlist
            ):
                table_qualifier = column.args.get("table")
                qualifier_name = (
                    _normalize_identifier(table_qualifier, case_sensitive=False)
                    if table_qualifier is not None
                    else ""
                )
                if (
                    not qualifier_name
                    or qualifier_name == "public"
                    or qualifier_name in _SYSTEM_SCHEMAS
                ):
                    raise SQLValidationError("The query uses a function that is not permitted.")

    for node in query.find_all(exp.Dot):
        if isinstance(node.expression, exp.Func):
            namespace = _normalize_identifier(
                node.this, case_sensitive=case_sensitive_ctes
            )
            if sql_dialect != "postgres" or namespace != "pg_catalog":
                raise SQLValidationError("Qualified user-defined functions are not allowed.")

    if query.find(exp.Parameter):
        raise SQLValidationError("Dynamic SQL parameters are not allowed in query text.")

    if not allow_placeholders:
        for placeholder in query.find_all(exp.Placeholder):
            # Only allow named `:param` placeholders (parsed as str `this` without jdbc flag).
            if not (
                isinstance(placeholder.this, str)
                and placeholder.this
                and not placeholder.args.get("jdbc")
            ):
                raise SQLValidationError(
                    "Positional or non-named placeholders are not allowed in query text."
                )
        for column in query.find_all(exp.Column):
            # SQLite `$name` / `$1` bound placeholders parse as unquoted identifiers starting with `$`.
            if (
                not column.table
                and isinstance(column.this, exp.Identifier)
                and not column.this.quoted
                and column.this.name.startswith("$")
            ):
                raise SQLValidationError(
                    "Positional or non-named placeholders are not allowed in query text."
                )

    for select in query.find_all(exp.Select):
        if select.args.get("into") or select.args.get("locks"):
            raise SQLValidationError("SELECT INTO and row-locking queries are not allowed.")

    return query


def is_read_only_select(
    sql: str,
    *,
    allowed_tables: frozenset[str] | set[str] | None = None,
    allowed_functions: frozenset[str] | set[str] | None = None,
    allowed_schemas: frozenset[str] | set[str] | None = None,
    allowed_catalogs: frozenset[str] | set[str] | None = None,
    dialect: str = "postgres",
    allow_placeholders: bool = False,
) -> bool:
    """Compatibility predicate for callers that need a boolean validation result."""
    try:
        parse_read_only_select(
            sql,
            allowed_tables=allowed_tables,
            allowed_functions=allowed_functions,
            allowed_schemas=allowed_schemas,
            allowed_catalogs=allowed_catalogs,
            dialect=dialect,
            allow_placeholders=allow_placeholders,
        )
    except SQLValidationError:
        return False
    return True


_CLAUSE_BREAK_RE = re.compile(
    r"\s+(?=(?:FROM|LEFT\s+OUTER\s+JOIN|RIGHT\s+OUTER\s+JOIN|FULL\s+OUTER\s+JOIN|"
    r"LEFT\s+JOIN|RIGHT\s+JOIN|FULL\s+JOIN|INNER\s+JOIN|CROSS\s+JOIN|JOIN|"
    r"WHERE|GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|UNION(?:\s+ALL)?)\b)",
    re.IGNORECASE,
)


def format_sql_for_display(sql: str) -> str:
    """Format a SQL query so each major clause starts on its own line."""
    raw = (sql or "").strip()
    if not raw:
        return ""
    # Collapse internal runs of whitespace outside single-quoted literals.
    parts = re.split(r"('(?:''|[^'])*')", raw)
    normalized_parts = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            normalized_parts.append(part)
        else:
            collapsed = re.sub(r"\s+", " ", part)
            normalized_parts.append(_CLAUSE_BREAK_RE.sub("\n", collapsed))
    formatted = "".join(normalized_parts).strip()
    lines = [line.strip() for line in formatted.splitlines() if line.strip()]
    return "\n".join(lines)
