"""Coordinate SQL generation, validation, and database execution."""
import logging
from collections.abc import Callable

import pandas as pd
from sqlalchemy.engine import Engine

from services.demo_db import (
    DEMO_ALLOWED_FUNCTIONS,
    DEMO_ALLOWED_TABLES,
    DEMO_MAX_ROWS,
    DEMO_SCHEMA_TEXT,
    execute_public_demo_query,
    generate_public_demo_sql_fallback,
)
from services.query_execution import MAX_RETURNED_ROWS, execute_read_only_query
from services.sql_generation import generate_sql, generate_sql_for_target
from services.sql_validation import SQLValidationError, parse_read_only_select


def process_question(
    question: str,
    engine_factory: Callable[[], Engine],
) -> dict[str, object]:
    """Generate, validate, and run a question with safe user-facing statuses."""
    if not question.strip():
        return {"status": "empty"}

    try:
        response = generate_sql(question)
        sql = response["sql"]
        explanation = response["explanation"]
        params = response.get("params", {})
        if (
            not isinstance(sql, str)
            or not isinstance(explanation, str)
            or not isinstance(params, dict)
        ):
            raise ValueError("The SQL generator returned an invalid response.")
    except Exception:
        logging.exception("Could not generate SQL for the question.")
        return {"status": "api_error"}

    try:
        parse_read_only_select(sql)
    except SQLValidationError:
        return {"status": "blocked"}

    try:
        result: pd.DataFrame = execute_read_only_query(
            engine_factory(),
            sql,
            params,
        )
    except Exception:
        logging.exception("Could not run the generated SQL.")
        return {"status": "sql_error"}

    return {
        "status": "ok",
        "sql": sql,
        "explanation": explanation,
        "df": result,
    }


def process_demo_question(
    question: str,
    engine_factory: Callable[[], Engine],
) -> dict[str, object]:
    """Run a guest question strictly against the isolated 3-table SQLite demo DB."""
    if not question.strip():
        return {"status": "empty"}

    try:
        response = generate_sql_for_target(
            question,
            schema_text=DEMO_SCHEMA_TEXT,
            dialect="SQLite",
            fallback_generator=generate_public_demo_sql_fallback,
        )
        sql = response["sql"]
        explanation = response["explanation"]
        params = response.get("params", {})
        if (
            not isinstance(sql, str)
            or not isinstance(explanation, str)
            or not isinstance(params, dict)
        ):
            raise ValueError("The SQL generator returned an invalid response.")
    except Exception:
        logging.exception("Could not generate Public Demo SQL.")
        return {"status": "api_error"}

    try:
        parse_read_only_select(
            sql,
            allowed_tables=DEMO_ALLOWED_TABLES,
            allowed_functions=DEMO_ALLOWED_FUNCTIONS,
            dialect="sqlite",
        )
    except SQLValidationError:
        return {"status": "blocked", "sql": sql}

    try:
        result: pd.DataFrame = execute_public_demo_query(
            engine_factory(),
            sql,
            params,
            max_rows=DEMO_MAX_ROWS,
        )
    except Exception:
        logging.exception("Could not run the generated Public Demo SQL.")
        return {"status": "sql_error", "sql": sql}

    return {
        "status": "ok",
        "sql": sql,
        "explanation": explanation,
        "df": result,
    }


def process_custom_postgres_question(
    question: str,
    engine_factory: Callable[[], Engine],
    *,
    schema_text: str,
    allowed_tables: frozenset[str] | set[str],
    max_rows: int = MAX_RETURNED_ROWS,
) -> dict[str, object]:
    """Generate, validate, and execute read-only SQL for a customer PostgreSQL DB."""
    if not question.strip():
        return {"status": "empty"}
    if not allowed_tables:
        return {"status": "no_tables"}

    try:
        response = generate_sql_for_target(
            question,
            schema_text=schema_text,
            dialect="PostgreSQL",
            fallback_generator=None,
        )
        sql = response["sql"]
        explanation = response["explanation"]
        params = response.get("params", {})
        if (
            not isinstance(sql, str)
            or not isinstance(explanation, str)
            or not isinstance(params, dict)
        ):
            raise ValueError("The SQL generator returned an invalid response.")
    except Exception:
        logging.exception("Could not generate SQL for customer connection.")
        return {"status": "api_error"}

    try:
        parse_read_only_select(
            sql,
            allowed_tables=allowed_tables,
            dialect="postgres",
        )
    except SQLValidationError:
        return {"status": "blocked", "sql": sql}

    try:
        result: pd.DataFrame = execute_read_only_query(
            engine_factory(),
            sql,
            params,
            max_rows=max_rows,
            allowed_tables=allowed_tables,
        )
    except Exception:
        logging.exception("Could not run SQL against customer connection.")
        return {"status": "sql_error", "sql": sql}

    return {
        "status": "ok",
        "sql": sql,
        "explanation": explanation,
        "df": result,
    }
