"""Intelligent SQL Planning & Verification Agent (OFF by default, per-tenant)."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable

import sqlglot
from sqlglot import exp

from services.ai_gateway import get_ai_request_context, invoke_ai_chat, set_ai_step
from services.auth_service import write_audit_log
from services.billing_service import BillingBlockedError
from services.sql_validation import SQLValidationError, parse_read_only_select
from services.supabase_client import create_service_client

VALID_VERDICTS = frozenset({"ok", "simplify", "incorrect", "ambiguous"})
DEFAULT_AGENT_SETTINGS: dict[str, Any] = {
    "enabled": False,
    "max_review_attempts": 2,
    "max_tool_calls": 6,
    "token_budget": 8000,
}


class AgentAccessError(PermissionError):
    """Raised when a non-admin attempts to modify tenant agent settings."""


class AgentValidationError(ValueError):
    """Raised on invalid tenant agent configuration values."""


def get_tenant_agent_settings(
    tenant_id: str | None,
    *,
    is_admin: bool = False,
    service_client_factory=None,
) -> dict[str, Any]:
    """Return per-tenant agent configuration (defaults to enabled=False)."""
    base = dict(DEFAULT_AGENT_SETTINGS)
    if not tenant_id:
        return {"enabled": False} if not is_admin else base
    try:
        svc = (service_client_factory or create_service_client)()
        res = (
            svc.table("tenant_agent_settings")
            .select("enabled,max_review_attempts,max_tool_calls,token_budget")
            .eq("tenant_id", tenant_id)
            .limit(1)
            .execute()
        )
        if res.data:
            row = res.data[0]
            base["enabled"] = bool(row.get("enabled", False))
            base["max_review_attempts"] = int(row.get("max_review_attempts", 2))
            base["max_tool_calls"] = int(row.get("max_tool_calls", 6))
            base["token_budget"] = int(row.get("token_budget", 8000))
    except Exception:
        pass
    if not is_admin:
        return {"enabled": base["enabled"]}
    return base


def _coerce_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("true", "1", "yes", "on"):
            return True
        if normalized in ("false", "0", "no", "off"):
            return False
    raise AgentValidationError("enabled must be a boolean.")


def update_tenant_agent_settings(
    tenant_id: str,
    *,
    user_id: str,
    user_email: str = "",
    role_name: str = "Company Admin",
    is_admin: bool,
    enabled: bool | None = None,
    max_review_attempts: int | None = None,
    max_tool_calls: int | None = None,
    token_budget: int | None = None,
    service_client_factory=None,
) -> dict[str, Any]:
    """Admin-only update of tenant_agent_settings with strict bounds and audit log."""
    if not is_admin:
        raise AgentAccessError("Only Company Admins can configure the SQL agent.")
    if not tenant_id:
        raise AgentValidationError("Tenant context is required.")

    current = get_tenant_agent_settings(
        tenant_id, is_admin=True, service_client_factory=service_client_factory
    )
    new_enabled = _coerce_bool(enabled) if enabled is not None else bool(current["enabled"])
    new_attempts = (
        int(max_review_attempts) if max_review_attempts is not None else int(current["max_review_attempts"])
    )
    new_tools = int(max_tool_calls) if max_tool_calls is not None else int(current["max_tool_calls"])
    new_budget = int(token_budget) if token_budget is not None else int(current["token_budget"])

    if not (0 <= new_attempts <= 2):
        raise AgentValidationError("max_review_attempts must be between 0 and 2.")
    if not (1 <= new_tools <= 6):
        raise AgentValidationError("max_tool_calls must be between 1 and 6.")
    if new_budget < 500:
        raise AgentValidationError("token_budget must be at least 500.")

    svc = (service_client_factory or create_service_client)()
    svc.table("tenant_agent_settings").upsert(
        {
            "tenant_id": tenant_id,
            "enabled": new_enabled,
            "max_review_attempts": new_attempts,
            "max_tool_calls": new_tools,
            "token_budget": new_budget,
        },
        on_conflict="tenant_id",
    ).execute()

    write_audit_log(
        event_type="agent_settings_updated",
        email=user_email,
        user_id=user_id,
        tenant_id=tenant_id,
        actor_role=role_name,
        status="ok",
        detail=f"enabled={new_enabled} max_attempts={new_attempts} max_tools={new_tools} budget={new_budget}",
        service_client_factory=service_client_factory or create_service_client,
    )
    return {
        "enabled": new_enabled,
        "max_review_attempts": new_attempts,
        "max_tool_calls": new_tools,
        "token_budget": new_budget,
    }


def record_agent_run(
    *,
    question_id: str,
    tenant_id: str,
    user_id: str | None,
    status: str,
    verdict: str,
    attempts: int,
    tool_calls: int,
    token_usage: int,
    duration_ms: int,
    service_client_factory=None,
) -> None:
    """Best-effort observability insert into agent_runs (never stores rows or secrets)."""
    try:
        svc = (service_client_factory or create_service_client)()
        svc.table("agent_runs").insert(
            {
                "question_id": question_id,
                "tenant_id": tenant_id,
                "user_id": user_id,
                "status": status,
                "verdict": verdict,
                "attempts": max(int(attempts), 0),
                "tool_calls": max(int(tool_calls), 0),
                "token_usage": max(int(token_usage), 0),
                "duration_ms": max(int(duration_ms), 0),
            }
        ).execute()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# RBAC-scoped Agent Tools (never return result rows, never run EXPLAIN ANALYZE)
# ---------------------------------------------------------------------------


def list_allowed_tables(allowed_tables: frozenset[str] | set[str]) -> list[str]:
    """Tool: return sorted permitted table names for the current role."""
    return sorted(str(t) for t in allowed_tables)


_DIALECT_ALIASES = {
    "postgresql": "postgres",
    "mariadb": "mysql",
    "mssql": "tsql",
}


def _normalize_sql_dialect(dialect: str | None) -> str:
    d = (dialect or "postgres").strip().lower()
    return _DIALECT_ALIASES.get(d, d)


def _extract_balanced_parens(text: str, open_idx: int) -> str | None:
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return None


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    item = "".join(buf).strip()
    if item:
        parts.append(item)
    return parts


def describe_table(
    table_name: str,
    schema_text: str,
    allowed_tables: frozenset[str] | set[str],
) -> dict[str, Any]:
    """Tool: return permitted table columns from schema_text; deny unpermitted tables."""
    clean = (table_name or "").strip().lower()
    allowed_lower = {str(t).strip().lower(): str(t) for t in allowed_tables}
    if clean not in allowed_lower:
        return {"error": f"Access denied: table '{table_name}' is not permitted for your role."}

    columns: list[str] = []
    for line in (schema_text or "").splitlines():
        stripped = line.strip()
        m = re.match(r"^\s*(?:Table\s+)?([A-Za-z0-9_.]+)\s*\(", stripped, re.IGNORECASE)
        if m:
            tbl = m.group(1).split(".")[-1].strip().lower()
            if tbl == clean:
                inner = _extract_balanced_parens(stripped, m.end() - 1)
                if inner is not None:
                    columns = _split_top_level_commas(inner)
                break
    return {"table": allowed_lower[clean], "columns": columns}


def analyze_sql_structure(
    sql: str,
    allowed_tables: frozenset[str] | set[str],
    *,
    allowed_functions: frozenset[str] | set[str] | None = None,
    dialect: str = "postgres",
) -> dict[str, Any]:
    """Tool: inspect SQL AST structure using SQLGlot."""
    sql_dialect = _normalize_sql_dialect(dialect)
    try:
        parse_read_only_select(
            sql,
            allowed_tables=allowed_tables,
            allowed_functions=allowed_functions,
            dialect=sql_dialect,
        )
        parsed = sqlglot.parse_one(sql, read=sql_dialect)
    except Exception as exc:
        return {"valid": False, "error": str(exc)}

    tables = sorted({t.name for t in parsed.find_all(exp.Table) if t.name})
    joins = list(parsed.find_all(exp.Join))
    ctes = list(parsed.find_all(exp.CTE))
    stars = list(parsed.find_all(exp.Star))
    selects = list(parsed.find_all(exp.Select))
    selected_cols = len(selects[0].expressions) if selects else 0
    return {
        "valid": True,
        "tables": tables,
        "joins_count": len(joins),
        "ctes_count": len(ctes),
        "has_select_star": len(stars) > 0,
        "selected_columns_count": selected_cols,
        "has_where": parsed.find(exp.Where) is not None,
        "has_group_by": parsed.find(exp.Group) is not None,
        "has_limit": parsed.find(exp.Limit) is not None,
    }


def _has_explain_or_analyze_keyword(sql: str, dialect: str) -> bool:
    """Detect unquoted EXPLAIN/ANALYZE tokens without matching literals or quoted identifiers."""
    text = sql or ""
    try:
        tokens = sqlglot.tokenize(text, read=dialect)
    except Exception:
        stripped = re.sub(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`", " ", text)
        return bool(re.search(r"\bEXPLAIN\b|\bANALYZE\b", stripped, re.IGNORECASE))
    ignored = {
        sqlglot.TokenType.STRING,
        sqlglot.TokenType.IDENTIFIER,
        sqlglot.TokenType.NATIONAL_STRING,
        sqlglot.TokenType.BYTE_STRING,
        sqlglot.TokenType.RAW_STRING,
        sqlglot.TokenType.HEREDOC_STRING,
    }
    for tok in tokens:
        if tok.token_type in ignored:
            continue
        if tok.text.upper() in ("EXPLAIN", "ANALYZE"):
            return True
    return False


def explain_query(
    sql: str,
    engine_factory: Callable[[], Any] | None,
    allowed_tables: frozenset[str] | set[str],
    *,
    allowed_functions: frozenset[str] | set[str] | None = None,
    dialect: str = "postgres",
) -> dict[str, Any]:
    """Tool: run read-only EXPLAIN (never EXPLAIN ANALYZE) and return plan text only."""
    if _has_explain_or_analyze_keyword(sql, dialect):
        return {"ok": False, "error": "EXPLAIN/ANALYZE keywords are not allowed in query text."}
    try:
        parse_read_only_select(
            sql,
            allowed_tables=allowed_tables,
            allowed_functions=allowed_functions,
            dialect=dialect,
        )
    except SQLValidationError as exc:
        return {"ok": False, "error": str(exc)}

    if engine_factory is None or dialect.lower() not in ("postgres", "postgresql"):
        return {"ok": True, "plan": "EXPLAIN skipped for non-PostgreSQL engine."}

    engine = engine_factory()
    if engine is None:
        return {"ok": True, "plan": "EXPLAIN skipped (no engine)."}

    try:
        with engine.connect() as conn:
            with conn.begin():
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                rows = conn.exec_driver_sql(f"EXPLAIN (FORMAT TEXT) {sql}").fetchall()
        plan_lines = [str(r[0]) for r in rows[:12]]
        return {"ok": True, "plan": "\n".join(plan_lines)}
    except Exception as exc:
        return {"ok": False, "error": exc.__class__.__name__}


# ---------------------------------------------------------------------------
# Complexity Gate & Planning / Verification Loop
# ---------------------------------------------------------------------------

_COMPLEX_CUES_RE = re.compile(
    r"\b(join|per|each|group|monthly|yearly|trend|top|compare|ratio|average|sum|total|count|cte|with|between|last|revenue|margin)\b",
    re.IGNORECASE,
)


def needs_agent_verification(question: str, structure: dict[str, Any]) -> bool:
    """Skip extra AI calls for simple, valid single-table SELECT queries."""
    if not structure.get("valid"):
        return True
    if structure.get("has_select_star"):
        return True
    if int(structure.get("joins_count") or 0) > 0 or int(structure.get("ctes_count") or 0) > 0:
        return True
    if int(structure.get("selected_columns_count") or 0) > 8:
        return True
    if _COMPLEX_CUES_RE.search(question or ""):
        return True
    return False


def _extract_json_obj(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        raise ValueError("Model reply did not contain a JSON object.")
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("Model reply did not contain a valid JSON object.")


def _review_sql_with_llm(
    *,
    question: str,
    schema_text: str,
    sql: str,
    structure: dict[str, Any],
    explain_info: dict[str, Any] | None,
    dialect: str,
) -> dict[str, Any]:
    prev = set_ai_step("review")
    try:
        sys_p = (
            f"You are a strict {dialect} SQL reviewer.\n"
            "Evaluate the candidate SQL against the question and permitted schema.\n"
            "Return JSON ONLY with keys: verdict ('ok'|'simplify'|'incorrect'|'ambiguous'), "
            "issue (short string), clarifying_question (string if ambiguous), options (list of strings if ambiguous).\n"
            "Use 'ok' when the SQL is accurate and reasonably minimal. Never invent tables or columns not in schema."
        )
        user_p = json.dumps(
            {
                "question": question,
                "permitted_schema": schema_text,
                "candidate_sql": sql,
                "structure": structure,
                "explain": explain_info or {},
            }
        )
        raw = invoke_ai_chat(sys_p, user_p, temperature=0.0, json_mode=True)
        parsed = _extract_json_obj(raw)
        verdict = str(parsed.get("verdict") or "ok").strip().lower()
        if verdict not in VALID_VERDICTS:
            verdict = "ok"
        parsed["verdict"] = verdict
        return parsed
    finally:
        set_ai_step(prev)


def _repair_sql_with_llm(
    *,
    question: str,
    schema_text: str,
    sql: str,
    verdict: str,
    issue: str,
    dialect: str,
) -> dict[str, Any]:
    prev = set_ai_step("repair")
    try:
        sys_p = (
            f"You are a {dialect} SQL engineer. Fix or simplify the candidate SQL based on the review issue.\n"
            "Use ONLY tables and columns in the permitted schema. Output read-only SELECT only (no SELECT *).\n"
            'Reply JSON ONLY: {"sql": "...", "explanation": "..."}'
        )
        user_p = json.dumps(
            {
                "question": question,
                "permitted_schema": schema_text,
                "candidate_sql": sql,
                "verdict": verdict,
                "issue": issue,
            }
        )
        raw = invoke_ai_chat(sys_p, user_p, temperature=0.0, json_mode=True)
        return _extract_json_obj(raw)
    finally:
        set_ai_step(prev)


def run_sql_agent_verification(
    *,
    question: str,
    initial_sql: str,
    initial_explanation: str,
    schema_text: str,
    allowed_tables: frozenset[str] | set[str],
    allowed_functions: frozenset[str] | set[str] | None = None,
    dialect: str = "PostgreSQL",
    engine_factory: Callable[[], Any] | None = None,
    agent_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify, optionally simplify/repair, and deterministically validate generated SQL."""
    t0 = time.monotonic()
    cfg = {**DEFAULT_AGENT_SETTINGS}
    for key, value in (agent_config or {}).items():
        if value is not None:
            cfg[key] = value
    max_attempts = min(max(int(cfg["max_review_attempts"]), 0), 2)
    max_tools = min(max(int(cfg["max_tool_calls"]), 1), 6)
    token_budget = max(int(cfg["token_budget"]), 500)

    sql_dialect = _normalize_sql_dialect(dialect)
    req_ctx = get_ai_request_context()
    if req_ctx is not None and req_ctx.get("token_budget") is None:
        req_ctx["token_budget"] = token_budget

    steps: list[str] = ["Generating SQL"]
    tool_calls = 0
    attempts = 0
    verdict = "skipped"
    final_status = "ok"
    current_sql = initial_sql
    current_explanation = initial_explanation

    # Tool 1: analyze_sql_structure
    structure = analyze_sql_structure(
        current_sql,
        allowed_tables,
        allowed_functions=allowed_functions,
        dialect=sql_dialect,
    )
    tool_calls += 1

    if not needs_agent_verification(question, structure) or max_attempts == 0:
        # Still run mandatory deterministic validation
        parse_read_only_select(
            current_sql,
            allowed_tables=allowed_tables,
            allowed_functions=allowed_functions,
            dialect=sql_dialect,
        )
        return {
            "status": "ok",
            "sql": current_sql,
            "explanation": current_explanation,
            "verdict": "skipped",
            "attempts": 0,
            "tool_calls": tool_calls,
            "steps": steps,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    steps.insert(0, "Planning")
    if tool_calls < max_tools:
        _ = list_allowed_tables(allowed_tables)
        tool_calls += 1

    explain_info: dict[str, Any] | None = None
    if structure.get("valid") and tool_calls < max_tools and sql_dialect == "postgres":
        explain_info = explain_query(
            current_sql,
            engine_factory,
            allowed_tables,
            allowed_functions=allowed_functions,
            dialect=sql_dialect,
        )
        tool_calls += 1

    steps.append("Checking SQL")
    for _ in range(max_attempts):
        if req_ctx is not None and int(req_ctx.get("tokens_used") or 0) >= token_budget:
            final_status = "budget_exceeded"
            break

        try:
            review = _review_sql_with_llm(
                question=question,
                schema_text=schema_text,
                sql=current_sql,
                structure=structure,
                explain_info=explain_info,
                dialect=dialect,
            )
        except BillingBlockedError as exc:
            if exc.code == "agent_token_budget":
                final_status = "budget_exceeded"
                break
            raise

        attempts += 1
        verdict = str(review.get("verdict") or "ok")

        if verdict == "ok":
            if final_status not in ("simplified", "repaired"):
                final_status = "ok"
            break

        if verdict == "ambiguous":
            return {
                "status": "clarify",
                "clarifying_question": str(review.get("clarifying_question") or "Could you clarify which tables or metrics you want?"),
                "options": list(review.get("options") or []),
                "verdict": "ambiguous",
                "attempts": attempts,
                "tool_calls": tool_calls,
                "steps": steps,
                "duration_ms": int((time.monotonic() - t0) * 1000),
            }

        # simplify or incorrect -> repair & re-validate deterministically
        if req_ctx is not None and int(req_ctx.get("tokens_used") or 0) >= token_budget:
            final_status = "budget_exceeded"
            break

        if "Improving SQL" not in steps:
            steps.append("Improving SQL")
        try:
            repaired = _repair_sql_with_llm(
                question=question,
                schema_text=schema_text,
                sql=current_sql,
                verdict=verdict,
                issue=str(review.get("issue") or ""),
                dialect=dialect,
            )
        except BillingBlockedError as exc:
            if exc.code == "agent_token_budget":
                final_status = "budget_exceeded"
                break
            raise

        cand_sql = str(repaired.get("sql") or "").strip()
        repair_accepted = False
        if cand_sql:
            try:
                parse_read_only_select(
                    cand_sql,
                    allowed_tables=allowed_tables,
                    allowed_functions=allowed_functions,
                    dialect=sql_dialect,
                )
                current_sql = cand_sql
                if repaired.get("explanation"):
                    current_explanation = str(repaired["explanation"])
                final_status = "simplified" if verdict == "simplify" else "repaired"
                repair_accepted = True
                explain_info = None
                if tool_calls < max_tools and sql_dialect == "postgres":
                    explain_info = explain_query(
                        current_sql,
                        engine_factory,
                        allowed_tables,
                        allowed_functions=allowed_functions,
                        dialect=sql_dialect,
                    )
                    tool_calls += 1
            except SQLValidationError:
                # Never replace with invalid SQL
                pass
        if not repair_accepted and verdict == "incorrect":
            final_status = "repair_rejected"

        if tool_calls < max_tools:
            structure = analyze_sql_structure(
                current_sql,
                allowed_tables,
                allowed_functions=allowed_functions,
                dialect=sql_dialect,
            )
            tool_calls += 1

    # Final mandatory deterministic SQLGlot validation
    parse_read_only_select(
        current_sql,
        allowed_tables=allowed_tables,
        allowed_functions=allowed_functions,
        dialect=sql_dialect,
    )
    return {
        "status": final_status,
        "sql": current_sql,
        "explanation": current_explanation,
        "verdict": verdict,
        "attempts": attempts,
        "tool_calls": tool_calls,
        "steps": steps,
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }
