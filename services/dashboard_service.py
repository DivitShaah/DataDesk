"""Multi-Dashboard Hub CRUD service scoped strictly by user_id / tenant_id."""
from __future__ import annotations

import uuid
from typing import Any

from sqlglot import ErrorLevel, exp, parse, tokenize
from sqlglot.errors import ParseError, TokenError
from sqlglot.tokens import TokenType

from services.sql_validation import MAX_SQL_LENGTH, _FORBIDDEN_EXPRESSIONS
from services.supabase_client import create_service_client

VALID_SOURCE_TYPES = frozenset({"connection", "dataset"})
VALID_VIZ_TYPES = frozenset({"kpi", "line", "bar", "table"})


class DashboardServiceError(ValueError):
    """Safe user-facing error for dashboard operations."""


def _validate_read_only_widget_sql(sql: str) -> str:
    """Reject non-SELECT, multi-statement, or forbidden SQL before pinning a widget."""
    clean_sql = str(sql or "").strip()
    if not clean_sql:
        raise DashboardServiceError("Widget SQL query is required.")
    if len(clean_sql) > MAX_SQL_LENGTH:
        raise DashboardServiceError("The SQL query exceeds the allowed length.")
    try:
        tokens = tokenize(clean_sql, read="postgres")
        first_idx = 0
        while first_idx < len(tokens) and tokens[first_idx].token_type is TokenType.L_PAREN:
            first_idx += 1
        if first_idx >= len(tokens) or tokens[first_idx].token_type not in (TokenType.SELECT, TokenType.WITH):
            raise DashboardServiceError("Only read-only SELECT queries are allowed.")
        if any(
            comment.startswith(("!", "M!"))
            for token in tokens
            for comment in (token.comments or ())
        ):
            raise DashboardServiceError("Executable SQL comments are not allowed.")
        if sum(token.token_type is TokenType.SEMICOLON for token in tokens) > 1:
            raise DashboardServiceError("Exactly one SQL statement is allowed.")
        statements = parse(clean_sql, read="postgres", error_level=ErrorLevel.RAISE)
    except (ParseError, TokenError) as exc:
        raise DashboardServiceError("The SQL query is not valid SQL syntax.") from exc

    statements = [
        statement
        for statement in statements
        if statement is not None and not isinstance(statement, exp.Semicolon)
    ]
    if len(statements) != 1:
        raise DashboardServiceError("Exactly one SQL statement is allowed.")
    query = statements[0]
    root = query
    while isinstance(root, exp.Subquery) and root.this is not None:
        root = root.this
    if not isinstance(root, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        raise DashboardServiceError("Only read-only SELECT queries are allowed.")
    if any(isinstance(node, _FORBIDDEN_EXPRESSIONS) for node in query.walk()):
        raise DashboardServiceError("The query contains a prohibited SQL operation.")
    return clean_sql


def _validate_uuid(value: str, label: str) -> str:
    raw = str(value or "").strip()
    try:
        return str(uuid.UUID(raw))
    except (ValueError, AttributeError, TypeError) as exc:
        raise DashboardServiceError(f"Invalid {label} format.") from exc


def _scope_query(query: Any, *, user_id: str, tenant_id: str | None) -> Any:
    if tenant_id:
        return query.eq("tenant_id", tenant_id)
    return query.eq("user_id", user_id).is_("tenant_id", "null")


def list_dashboards(
    *, user_id: str, tenant_id: str | None = None, include_sql: bool = True
) -> list[dict[str, Any]]:
    """Return all dashboards and their pinned widgets for the current Solo/Tenant scope."""
    svc = create_service_client()
    dash_q = _scope_query(
        svc.table("dashboards").select("id,name,tenant_id,user_id,created_at"),
        user_id=user_id,
        tenant_id=tenant_id,
    ).order("created_at", desc=False)
    dashboards = list((dash_q.execute().data) or [])
    if not dashboards:
        return []

    widget_cols = (
        "id,dashboard_id,title,source_type,source_id,saved_sql,viz_type,viz_config,position,created_at"
        if include_sql
        else "id,dashboard_id,title,source_type,source_id,viz_type,viz_config,position,created_at"
    )
    w_q = _scope_query(
        svc.table("dashboard_widgets").select(widget_cols),
        user_id=user_id,
        tenant_id=tenant_id,
    ).order("position", desc=False).order("created_at", desc=False)
    widgets = list((w_q.execute().data) or [])

    by_dash: dict[str, list[dict[str, Any]]] = {str(d["id"]): [] for d in dashboards}
    for w in widgets:
        did = str(w.get("dashboard_id") or "")
        if did in by_dash:
            by_dash[did].append(w)

    for d in dashboards:
        d["widgets"] = by_dash.get(str(d["id"]), [])
    return dashboards


def create_dashboard(*, user_id: str, tenant_id: str | None, name: str) -> dict[str, Any]:
    """Create a named dashboard in the current Solo/Tenant scope."""
    clean_name = " ".join(str(name or "").split())
    if not clean_name or len(clean_name) > 80:
        raise DashboardServiceError("Dashboard name must be between 1 and 80 characters.")
    svc = create_service_client()
    res = (
        svc.table("dashboards")
        .insert({"user_id": user_id, "tenant_id": tenant_id, "name": clean_name})
        .execute()
    )
    rows = list(res.data or [])
    if not rows:
        raise DashboardServiceError("Could not create dashboard.")
    row = dict(rows[0])
    row["widgets"] = []
    return row


def delete_dashboard(*, user_id: str, tenant_id: str | None, dashboard_id: str) -> None:
    """Delete a dashboard (and its cascaded widgets) if owned by the current scope."""
    clean_dashboard_id = _validate_uuid(dashboard_id, "dashboard_id")
    svc = create_service_client()
    q = _scope_query(
        svc.table("dashboards").delete().eq("id", clean_dashboard_id),
        user_id=user_id,
        tenant_id=tenant_id,
    )
    res = q.execute()
    if not (res.data or []):
        raise DashboardServiceError("Dashboard not found or access denied.")


def add_dashboard_widget(
    *,
    user_id: str,
    tenant_id: str | None,
    dashboard_id: str,
    title: str,
    source_type: str,
    source_id: str,
    saved_sql: str,
    viz_type: str = "table",
    viz_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pin a validated read-only SQL widget onto a dashboard."""
    clean_title = " ".join(str(title or "").split())
    if not clean_title or len(clean_title) > 100:
        raise DashboardServiceError("Widget title must be between 1 and 100 characters.")
    if source_type not in VALID_SOURCE_TYPES:
        raise DashboardServiceError("Invalid widget source type.")
    if not str(source_id or "").strip():
        raise DashboardServiceError("Widget source_id is required.")
    clean_sql = _validate_read_only_widget_sql(saved_sql)
    clean_viz = str(viz_type or "table").strip().lower()
    if clean_viz not in VALID_VIZ_TYPES:
        raise DashboardServiceError("Invalid visualization type.")

    clean_dashboard_id = _validate_uuid(dashboard_id, "dashboard_id")
    svc = create_service_client()
    dash_check = _scope_query(
        svc.table("dashboards").select("id").eq("id", clean_dashboard_id),
        user_id=user_id,
        tenant_id=tenant_id,
    ).execute()
    if not (dash_check.data or []):
        raise DashboardServiceError("Dashboard not found or access denied.")

    res = (
        svc.table("dashboard_widgets")
        .insert(
            {
                "dashboard_id": clean_dashboard_id,
                "user_id": user_id,
                "tenant_id": tenant_id,
                "title": clean_title,
                "source_type": source_type,
                "source_id": str(source_id).strip(),
                "saved_sql": clean_sql,
                "viz_type": clean_viz,
                "viz_config": dict(viz_config or {}),
            }
        )
        .execute()
    )
    rows = list(res.data or [])
    if not rows:
        raise DashboardServiceError("Could not pin widget to dashboard.")
    return dict(rows[0])


def get_dashboard_widget(*, user_id: str, tenant_id: str | None, widget_id: str) -> dict[str, Any]:
    """Fetch a single pinned widget scoped to the current Solo/Tenant workspace."""
    clean_widget_id = _validate_uuid(widget_id, "widget_id")
    svc = create_service_client()
    res = _scope_query(
        svc.table("dashboard_widgets").select(
            "id,dashboard_id,title,source_type,source_id,saved_sql,viz_type,viz_config,position,created_at"
        ).eq("id", clean_widget_id),
        user_id=user_id,
        tenant_id=tenant_id,
    ).execute()
    rows = list(res.data or [])
    if not rows:
        raise DashboardServiceError("Widget not found or access denied.")
    return dict(rows[0])


def delete_dashboard_widget(*, user_id: str, tenant_id: str | None, widget_id: str) -> None:
    """Remove a pinned widget from a dashboard."""
    clean_widget_id = _validate_uuid(widget_id, "widget_id")
    svc = create_service_client()
    res = _scope_query(
        svc.table("dashboard_widgets").delete().eq("id", clean_widget_id),
        user_id=user_id,
        tenant_id=tenant_id,
    ).execute()
    if not (res.data or []):
        raise DashboardServiceError("Widget not found or access denied.")
