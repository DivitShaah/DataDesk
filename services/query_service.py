"""Coordinate SQL generation, validation, and database execution."""
import logging
import re
from collections.abc import Callable

import pandas as pd
from sqlalchemy.engine import Engine

from services.ai_intelligence import (
    MAX_SQL_RETRIES,
    detect_language,
    is_retryable_sql_error,
    sanitize_db_error_for_retry,
    summarize_aggregates,
)

_DESTRUCTIVE_INTENT_RE = re.compile(
    r"\b(?:delete\s+(?:from|an?|the|all|rows?|records?|employees?|customers?|departments?)|"
    r"drop\s+(?:table|database|schema|view)|truncate\s+table|"
    r"insert\s+into|alter\s+table|update\s+\w+\s+set)\b",
    re.IGNORECASE,
)
from services.demo_db import (
    DEMO_ALLOWED_FUNCTIONS,
    DEMO_ALLOWED_TABLES,
    DEMO_MAX_ROWS,
    DEMO_SCHEMA_TEXT,
    execute_public_demo_query,
    generate_public_demo_sql_fallback,
)
from services.query_execution import MAX_RETURNED_ROWS, execute_read_only_query
from services.sql_generation import (
    generate_ai_plan,
    generate_sql,
    has_configured_llm,
    retry_sql_for_error,
)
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


def _execute_validated_target(
    *,
    engine: Engine,
    sql: str,
    params: dict[str, object],
    allowed_tables: frozenset[str] | set[str],
    allowed_functions: frozenset[str] | set[str] | None,
    dialect: str,
    max_rows: int,
) -> pd.DataFrame:
    if dialect.lower() == "sqlite":
        if allowed_tables is None or frozenset(allowed_tables) == DEMO_ALLOWED_TABLES:
            return execute_public_demo_query(
                engine,
                sql,
                params,
                max_rows=min(max_rows, DEMO_MAX_ROWS),
            )
        from services.dataset_service import execute_readonly_sqlite_query

        if allowed_functions is not None:
            parse_read_only_select(
                sql,
                allowed_tables=allowed_tables,
                allowed_functions=allowed_functions,
                dialect="sqlite",
            )
        return execute_readonly_sqlite_query(
            engine,
            sql,
            params,
            allowed_tables=frozenset(allowed_tables),
            max_rows=max_rows,
        )
    return execute_read_only_query(
        engine,
        sql,
        params,
        max_rows=max_rows,
        allowed_tables=allowed_tables,
        allowed_functions=allowed_functions,
    )


def process_intelligent_question(
    question: str,
    engine_factory: Callable[[], Engine],
    *,
    schema_text: str,
    allowed_tables: frozenset[str] | set[str],
    allowed_functions: frozenset[str] | set[str] | None = None,
    dialect: str = "PostgreSQL",
    max_rows: int = MAX_RETURNED_ROWS,
    fallback_generator=None,
    executor_fn: Callable[..., pd.DataFrame] | None = None,
    agent_config: dict[str, object] | None = None,
) -> dict[str, object]:
    """Run Block 2 pipeline: multilingual, clarify, multi-query, bounded retry + summary."""
    if not question.strip():
        return {"status": "empty"}
    if not allowed_tables:
        return {"status": "no_tables"}
    if _DESTRUCTIVE_INTENT_RE.search(question):
        return {"status": "blocked", "language": detect_language(question)}

    sql_dialect = "postgres" if dialect.lower() in ("postgresql", "postgres") else dialect.lower()

    try:
        plan = generate_ai_plan(
            question,
            schema_text=schema_text,
            dialect=dialect,
            fallback_generator=fallback_generator,
        )
    except Exception as exc:
        from services.billing_service import BillingBlockedError

        if isinstance(exc, BillingBlockedError):
            raise
        logging.exception("Could not generate SQL plan.")
        return {"status": "api_error"}

    language = str(plan.get("language", "en"))
    if plan.get("mode") == "clarify":
        return {
            "status": "clarify",
            "language": language,
            "clarifying_question": plan["clarifying_question"],
            "options": list(plan.get("options") or []),
        }

    items = list(plan.get("items") or [])
    if not items:
        return {"status": "api_error"}
    used_fallback = bool(plan.get("used_fallback"))

    results: list[dict[str, object]] = []
    collected_agent_steps: list[str] = []
    for item in items:
        sub_q = str(item.get("sub_question") or question)
        current_sql = str(item.get("sql") or "")
        current_explanation = str(item.get("explanation") or "")
        params: dict[str, object] | None = dict(item.get("params") or {})
        retries_used = 0
        final_status = "sql_error"
        df: pd.DataFrame | None = None
        summary = ""

        if agent_config and agent_config.get("enabled"):
            from services.ai_gateway import get_ai_request_context
            from services.sql_agent import record_agent_run, run_sql_agent_verification

            tokens_before = int((get_ai_request_context() or {}).get("tokens_used") or 0)
            try:
                agent_res = run_sql_agent_verification(
                    question=sub_q,
                    initial_sql=current_sql,
                    initial_explanation=current_explanation,
                    schema_text=schema_text,
                    allowed_tables=allowed_tables,
                    allowed_functions=allowed_functions,
                    dialect=dialect,
                    engine_factory=engine_factory,
                    agent_config=dict(agent_config),
                )
            except SQLValidationError:
                results.append(
                    {
                        "sub_question": sub_q,
                        "status": "blocked",
                        "sql": current_sql,
                        "explanation": current_explanation,
                        "summary": "",
                        "df": None,
                        "retries_used": 0,
                    }
                )
                continue

            collected_agent_steps.extend(list(agent_res.get("steps") or []))
            req_ctx = get_ai_request_context() or {}
            tokens_after = int(req_ctx.get("tokens_used") or 0)
            token_delta = max(0, tokens_after - tokens_before)
            if req_ctx.get("tenant_id"):
                record_agent_run(
                    question_id=str(req_ctx.get("question_id") or ""),
                    tenant_id=str(req_ctx["tenant_id"]),
                    user_id=req_ctx.get("user_id") or None,
                    status=str(agent_res.get("status") or "ok"),
                    verdict=str(agent_res.get("verdict") or "ok"),
                    attempts=int(agent_res.get("attempts") or 0),
                    tool_calls=int(agent_res.get("tool_calls") or 0),
                    token_usage=token_delta,
                    duration_ms=int(agent_res.get("duration_ms") or 0),
                )
            if agent_res.get("status") == "clarify":
                results.append(
                    {
                        "sub_question": sub_q,
                        "status": "clarify",
                        "sql": current_sql,
                        "explanation": current_explanation,
                        "summary": "",
                        "df": None,
                        "retries_used": 0,
                        "clarifying_question": str(agent_res.get("clarifying_question") or ""),
                        "options": list(agent_res.get("options") or []),
                    }
                )
                continue
            new_sql = str(agent_res.get("sql") or current_sql)
            if new_sql != current_sql:
                current_sql = new_sql
                # Avoid passing stale bound params from the initial SQL to a rewritten query.
                params = None
            current_explanation = str(agent_res.get("explanation") or current_explanation)

        for attempt in range(MAX_SQL_RETRIES + 1):
            try:
                parse_read_only_select(
                    current_sql,
                    allowed_tables=allowed_tables,
                    allowed_functions=allowed_functions,
                    dialect=sql_dialect,
                )
            except SQLValidationError:
                final_status = "blocked"
                break

            try:
                if executor_fn is not None:
                    df = executor_fn(
                        engine_factory(),
                        current_sql,
                        params,
                        max_rows=max_rows,
                    )
                else:
                    df = _execute_validated_target(
                        engine=engine_factory(),
                        sql=current_sql,
                        params=params,
                        allowed_tables=allowed_tables,
                        allowed_functions=allowed_functions,
                        dialect=sql_dialect,
                        max_rows=max_rows,
                    )
                final_status = "ok"
                summary = summarize_aggregates(sub_q, df, language=language)
                break
            except Exception as exc:
                logging.exception("Could not run generated SQL (attempt=%s).", attempt)
                if (
                    attempt < MAX_SQL_RETRIES
                    and not used_fallback
                    and has_configured_llm()
                    and is_retryable_sql_error(exc)
                ):
                    try:
                        repaired = retry_sql_for_error(
                            sub_q,
                            failed_sql=current_sql,
                            error_hint=sanitize_db_error_for_retry(exc),
                            schema_text=schema_text,
                            dialect=dialect,
                            language=language,
                        )
                        current_sql = str(repaired["sql"])
                        current_explanation = str(repaired["explanation"])
                        # Avoid passing stale bound params from the previous SQL to a rewritten query.
                        params = None
                        retries_used += 1
                        continue
                    except Exception as retry_exc:
                        from services.billing_service import BillingBlockedError

                        if isinstance(retry_exc, BillingBlockedError):
                            raise
                        logging.exception("Bounded SQL retry failed.")
                final_status = "sql_error"
                break

        results.append(
            {
                "sub_question": sub_q,
                "status": final_status,
                "sql": current_sql,
                "explanation": current_explanation,
                "summary": summary,
                "df": df,
                "retries_used": retries_used,
            }
        )

    ok_count = sum(1 for r in results if r["status"] == "ok")
    if len(results) == 1:
        single = results[0]
        if single["status"] == "ok":
            return {
                "status": "ok",
                "language": language,
                "sql": single["sql"],
                "explanation": single["explanation"],
                "summary": single["summary"],
                "df": single["df"],
                "retries_used": single["retries_used"],
                "results": results,
                **({"agent_steps": collected_agent_steps} if collected_agent_steps else {}),
            }
        if single["status"] == "clarify":
            return {
                "status": "clarify",
                "language": language,
                "clarifying_question": str(single.get("clarifying_question") or ""),
                "options": list(single.get("options") or []),
                "results": results,
                **({"agent_steps": collected_agent_steps} if collected_agent_steps else {}),
            }
        return {
            "status": single["status"],
            "language": language,
            "sql": single["sql"],
            "results": results,
            **({"agent_steps": collected_agent_steps} if collected_agent_steps else {}),
        }

    overall_status = (
        "ok"
        if ok_count == len(results)
        else (
            "partial"
            if ok_count > 0
            else (
                "blocked"
                if any(r["status"] == "blocked" for r in results)
                else results[0]["status"]
            )
        )
    )
    payload: dict[str, object] = {
        "status": overall_status,
        "language": language,
        "results": results,
        **({"agent_steps": collected_agent_steps} if collected_agent_steps else {}),
    }
    if overall_status == "clarify":
        first_clarify = next((r for r in results if r["status"] == "clarify"), {})
        payload["clarifying_question"] = str(first_clarify.get("clarifying_question") or "")
        payload["options"] = list(first_clarify.get("options") or [])
    return payload


def process_demo_question(
    question: str,
    engine_factory: Callable[[], Engine],
) -> dict[str, object]:
    """Run a guest question strictly against the isolated 3-table SQLite demo DB."""
    return process_intelligent_question(
        question,
        engine_factory,
        schema_text=DEMO_SCHEMA_TEXT,
        allowed_tables=DEMO_ALLOWED_TABLES,
        allowed_functions=DEMO_ALLOWED_FUNCTIONS,
        dialect="SQLite",
        max_rows=DEMO_MAX_ROWS,
        fallback_generator=generate_public_demo_sql_fallback,
    )


def process_custom_postgres_question(
    question: str,
    engine_factory: Callable[[], Engine],
    *,
    schema_text: str,
    allowed_tables: frozenset[str] | set[str],
    max_rows: int = MAX_RETURNED_ROWS,
) -> dict[str, object]:
    """Generate, validate, and execute read-only SQL for a customer PostgreSQL DB."""
    return process_intelligent_question(
        question,
        engine_factory,
        schema_text=schema_text,
        allowed_tables=allowed_tables,
        dialect="PostgreSQL",
        max_rows=max_rows,
        fallback_generator=None,
    )
