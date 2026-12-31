"""Generate SQL from questions using Groq or the local demo rules."""
from collections.abc import Iterable
import logging
import os
import re
from typing import TypedDict


class SQLResponse(TypedDict):
    sql: str
    explanation: str


class ParameterizedSQLResponse(SQLResponse, total=False):
    params: dict[str, object]


_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _quote_ident(name: str) -> str:
    if _SIMPLE_IDENT_RE.fullmatch(name):
        return name
    return '"' + name.replace('"', '""') + '"'


def generate_sql_demo(
    question: str,
    schema_tables: Iterable[str] | None = None,
) -> SQLResponse | ParameterizedSQLResponse:
    """Return a rule-based query when the Groq API is not configured."""
    q = question.strip().lower()

    if "offline" in q:
        raise ConnectionError("The SQL generation service is unavailable.")

    if schema_tables is not None:
        available = [str(t).strip() for t in schema_tables if t and str(t).strip()]
        if not available:
            raise ValueError("No approved tables are available for query generation.")
        available_lower = {t.lower() for t in available}
        has_employees = "employees" in available_lower
        has_departments = "departments" in available_lower

        if not has_employees:
            target = next(
                (t for t in sorted(available) if re.search(rf"\b{re.escape(t.lower())}\b", q)),
                sorted(available)[0],
            )
            quoted = _quote_ident(target)
            if "delete" in q:
                return {
                    "sql": f"DELETE FROM {quoted};",
                    "explanation": f"This query would delete rows from {target}.",
                }
            if re.search(r"\b(count|how many|number of)\b", q):
                return {
                    "sql": f"SELECT COUNT(*) AS row_count FROM {quoted};",
                    "explanation": f"The query counts the rows in {target}.",
                }
            return {
                "sql": f"SELECT * FROM {quoted} LIMIT 10;",
                "explanation": (
                    f"This question is not one the demo tool recognises for this schema. "
                    f"It returns up to ten rows from {target}."
                ),
            }
    else:
        has_departments = True

    if "delete" in q:
        return {
            "sql": "DELETE FROM employees WHERE salary < 70000;",
            "explanation": "This query would delete employees below the salary threshold.",
        }
    if "bonus" in q:
        return {
            "sql": "SELECT name, bonus FROM employees ORDER BY bonus DESC;",
            "explanation": "The query sorts employees by bonus, highest first.",
        }

    match = re.search(r"top (\d+)", q)
    if match:
        n = int(match.group(1))
        return {
            "sql": (
                "SELECT name, job_title, salary FROM employees "
                "ORDER BY salary DESC LIMIT :top_count;"
            ),
            "explanation": (
                "The query sorts employees by salary, highest first. "
                f"It returns the {n} highest-paid employees."
            ),
            "params": {"top_count": n},
        }

    if has_departments:
        for dept in ("engineering", "sales", "hr", "finance"):
            if re.search(rf"\b{dept}\b", q) and not re.search(
                r"average|avg|how many|count", q
            ):
                name = "HR" if dept == "hr" else dept.title()
                return {
                    "sql": (
                        "SELECT e.name, e.job_title, e.salary FROM employees e "
                        "JOIN departments d ON d.id = e.department_id "
                        "WHERE d.name = :department_name;"
                    ),
                    "explanation": (
                        f"The query finds the {name} department. "
                        "It lists the employees who belong to it."
                    ),
                    "params": {"department_name": name},
                }

        if re.search(r"no employees|without employees|empty department", q):
            return {
                "sql": (
                    "SELECT d.name AS department, d.location FROM departments d "
                    "LEFT JOIN employees e ON e.department_id = d.id "
                    "WHERE e.id IS NULL;"
                ),
                "explanation": (
                    "The query keeps departments without a matching employee. "
                    "It shows each department's name and location."
                ),
            }

        if re.search(r"how many|count|number of", q) and "department" in q:
            return {
                "sql": (
                    "SELECT d.name AS department, COUNT(e.id) AS employees "
                    "FROM departments d LEFT JOIN employees e ON e.department_id = d.id "
                    "GROUP BY d.name ORDER BY employees DESC;"
                ),
                "explanation": (
                    "The query counts the employees in each department. "
                    "Departments with none show 0."
                ),
            }

        if re.search(r"average|avg", q) and "salary" in q:
            return {
                "sql": (
                    "SELECT d.name AS department, ROUND(AVG(e.salary), 0) AS average_salary "
                    "FROM departments d JOIN employees e ON e.department_id = d.id "
                    "GROUP BY d.name ORDER BY average_salary DESC;"
                ),
                "explanation": (
                    "The query groups employees by department and calculates each average salary. "
                    "It lists departments from the highest average to the lowest."
                ),
            }

    if re.search(r"hired|joined|recent|new hire", q):
        return {
            "sql": (
                "SELECT name, job_title, hire_date FROM employees "
                "WHERE hire_date >= CURRENT_DATE - INTERVAL '2 years' "
                "ORDER BY hire_date DESC;"
            ),
            "explanation": (
                "The query filters employees hired within the last two years. "
                "It sorts those employees by hire date, newest first."
            ),
        }

    return {
        "sql": "SELECT name, job_title, salary, hire_date FROM employees LIMIT 10;",
        "explanation": (
            "This question is not one the tool recognises. "
            "It returns up to ten employees with their salary and hire date."
        ),
    }


def generate_sql(
    question: str,
) -> SQLResponse | ParameterizedSQLResponse:
    """Use Gemini/Groq when configured; otherwise preserve the local demo behavior."""
    from services.config import has_llm_api_key

    if has_llm_api_key():
        from backend import generate_sql as ask_model

        return ask_model(question)
    return generate_sql_demo(question)


def _has_active_byok() -> bool:
    """Return True when the active request context has a tenant or Solo BYOK key."""
    from services.ai_gateway import get_ai_request_context, is_tenant_byok_active

    if is_tenant_byok_active():
        return True
    req_ctx = get_ai_request_context() or {}
    uid = str(req_ctx.get("user_id") or "")
    scope = str(req_ctx.get("workspace_scope") or "")
    if uid and scope == "solo":
        from services.ai_key_service import get_decrypted_user_ai_key

        solo_key = get_decrypted_user_ai_key(uid)
        return bool(solo_key and solo_key.get("api_key") and solo_key.get("provider"))
    return False


def has_configured_llm() -> bool:
    """Return True when a platform LLM API key or active BYOK key is configured."""
    from services.config import has_llm_api_key

    return bool(has_llm_api_key() or _has_active_byok())


def generate_sql_for_target(
    question: str,
    *,
    schema_text: str,
    dialect: str = "PostgreSQL",
    fallback_generator=None,
) -> SQLResponse | ParameterizedSQLResponse:
    """Generate SQL for a custom schema (Public Demo or customer PostgreSQL)."""
    from services.config import has_llm_api_key

    if has_llm_api_key() or _has_active_byok():
        from backend import generate_sql_for_schema

        return generate_sql_for_schema(question, schema_text, dialect=dialect)

    if fallback_generator is not None:
        return fallback_generator(question)
    raise RuntimeError(
        "GEMINI_API_KEY or GROQ_API_KEY is required to generate SQL for custom database schemas."
    )


def generate_ai_plan(
    question: str,
    *,
    schema_text: str,
    dialect: str = "PostgreSQL",
    fallback_generator=None,
) -> dict:
    """Generate a Block 2 clarify or multi-query plan using Gemini/Groq or deterministic fallback."""
    from services.ai_intelligence import (
        detect_language,
        split_multi_questions_heuristic,
    )
    from services.billing_service import BillingBlockedError
    from services.config import has_llm_api_key

    language = detect_language(question)

    if has_llm_api_key() or _has_active_byok():
        from backend import analyze_and_generate_queries

        try:
            return analyze_and_generate_queries(
                question,
                schema_text,
                dialect=dialect,
                language=language,
            )
        except BillingBlockedError:
            raise
        except ValueError as exc:
            if "cannot be answered" in str(exc).lower():
                raise
            logging.exception("AI plan generation failed; falling back if available.")
            if fallback_generator is None:
                raise
        except Exception:
            logging.exception("AI plan generation failed; falling back if available.")
            if fallback_generator is None:
                raise

    if fallback_generator is None:
        raise RuntimeError(
            "GEMINI_API_KEY or GROQ_API_KEY is required to generate SQL for custom database schemas."
        )

    lowered = question.strip().lower()
    if any(
        phrase in lowered
        for phrase in ("top performers", "best employees", "show performance")
    ) and not any(word in lowered for word in ("salary", "sales", "review", "rating")):
        return {
            "mode": "clarify",
            "language": language,
            "clarifying_question": "What metric should define 'top performers'?",
            "options": [
                "Top performers by highest salary",
                "Top performers by average salary per department",
                "Show first 10 employees",
            ],
        }

    sub_questions = split_multi_questions_heuristic(question)
    items = []
    for sub_q in sub_questions:
        res = fallback_generator(sub_q)
        item = {
            "sub_question": sub_q,
            "sql": res["sql"],
            "explanation": res["explanation"],
        }
        if "params" in res and res["params"] is not None:
            item["params"] = res["params"]
        items.append(item)
    return {"mode": "queries", "language": language, "items": items, "used_fallback": True}


def retry_sql_for_error(
    question: str,
    *,
    failed_sql: str,
    error_hint: str,
    schema_text: str,
    dialect: str = "PostgreSQL",
    language: str = "en",
) -> SQLResponse | ParameterizedSQLResponse:
    """Attempt controlled SQL repair via the centralized AI Gateway when a retryable DB error occurs."""
    if not has_configured_llm():
        raise RuntimeError(
            "No LLM API key or BYOK key is configured for SQL retry."
        )

    from backend import correct_sql_with_error

    return correct_sql_with_error(
        question,
        failed_sql,
        error_hint,
        schema_text,
        dialect=dialect,
        language=language,
    )
