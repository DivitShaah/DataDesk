"""Execute validated PostgreSQL queries with bounded read-only transactions."""
import pandas as pd
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlglot import exp

from services.sql_validation import parse_read_only_select

MAX_RETURNED_ROWS = 1_000
STATEMENT_TIMEOUT_MS = 5_000
MAX_CONFIGURABLE_TIMEOUT_MS = 60_000


def execute_read_only_query(
    engine: Engine,
    sql: str,
    params: dict[str, object] | None = None,
    *,
    max_rows: int = MAX_RETURNED_ROWS,
    statement_timeout_ms: int = STATEMENT_TIMEOUT_MS,
    allowed_tables: frozenset[str] | set[str] | None = None,
    allowed_functions: frozenset[str] | set[str] | None = None,
) -> pd.DataFrame:
    """Validate, cap, and execute SQL within a read-only timed transaction."""
    if not 1 <= max_rows <= MAX_RETURNED_ROWS:
        raise ValueError(f"max_rows must be between 1 and {MAX_RETURNED_ROWS}.")
    if (
        isinstance(statement_timeout_ms, bool)
        or not isinstance(statement_timeout_ms, int)
        or not 1 <= statement_timeout_ms <= MAX_CONFIGURABLE_TIMEOUT_MS
    ):
        raise ValueError(
            f"statement_timeout_ms must be an integer between 1 and "
            f"{MAX_CONFIGURABLE_TIMEOUT_MS}."
        )

    query = parse_read_only_select(
        sql,
        allowed_tables=allowed_tables,
        allowed_functions=allowed_functions,
        dialect="postgres",
    )
    if isinstance(query, exp.Select):
        existing_limit = query.args.get("limit")
        keep_existing = False
        if isinstance(existing_limit, exp.Limit):
            limit_expr = existing_limit.expression
            if isinstance(limit_expr, exp.Literal):
                try:
                    keep_existing = 1 <= int(limit_expr.this) <= max_rows
                except (TypeError, ValueError):
                    keep_existing = False
            elif isinstance(limit_expr, exp.Placeholder) or (
                isinstance(limit_expr, exp.Var)
                and isinstance(limit_expr.this, str)
                and limit_expr.this.startswith(":")
            ):
                param_name = (
                    limit_expr.this.lstrip(":")
                    if isinstance(limit_expr.this, str)
                    else ""
                )
                if param_name and params and param_name in params:
                    try:
                        param_val = params[param_name]
                        if isinstance(param_val, bool):
                            keep_existing = False
                        else:
                            int_val = int(param_val)
                            if int_val > max_rows:
                                params = dict(params)
                                params[param_name] = max_rows
                                keep_existing = True
                            elif 1 <= int_val <= max_rows:
                                keep_existing = True
                    except (TypeError, ValueError):
                        keep_existing = False
                elif param_name:
                    keep_existing = True
        limited_query = query if keep_existing else query.limit(max_rows)
    else:
        limited_query = (
            exp.select("*")
            .from_(query.subquery("_nl2sql_result"))
            .limit(max_rows)
        )
    # Preserve :name syntax even when params is empty/None; sqlglot emits %(name)s for Postgres.
    limited_query = limited_query.transform(
        lambda node: exp.Var(this=f":{node.this}")
        if isinstance(node, exp.Placeholder)
        and isinstance(node.this, str)
        and node.this.isidentifier()
        else node
    )
    statement = limited_query.sql(dialect="postgres")

    with engine.connect() as connection:
        with connection.begin():
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            connection.exec_driver_sql(
                f"SET LOCAL statement_timeout = '{statement_timeout_ms}ms'"
            )
            connection.exec_driver_sql("SET LOCAL search_path = pg_catalog, public")
            if params:
                result = connection.execute(text(statement), params)
            else:
                result = connection.exec_driver_sql(statement)
            return pd.DataFrame(result.fetchall(), columns=result.keys())
