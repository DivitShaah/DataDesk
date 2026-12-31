"""Starlette + Uvicorn web server delivering the custom HTML/CSS/JS frontend and DataDesk API."""

from __future__ import annotations

import asyncio
import base64
import datetime
import decimal
import ipaddress
import json
import logging
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from xml.sax.saxutils import escape

import pandas as pd
from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from backend import SCHEMA_TEXT
from db import create_database_engine
from services.admin_service import (
    AdminAuthenticationError,
    AdminAuthorizationError,
    admin_set_user_active,
    admin_set_user_role,
    get_admin_overview,
)
from services.auth_service import (
    AuthenticationError,
    AuthenticatedUser,
    exchange_oauth_code,
    get_oauth_flow,
    get_oauth_url,
    login,
    logout,
    record_query_log,
    request_password_reset,
    sign_up,
    verify_session,
    write_audit_log,
)
from services.config import (
    get_setting,
    is_supabase_admin_configured,
    is_supabase_auth_configured,
    sync_groq_env_from_secrets,
)
from services.connection_service import (
    ConnectionServiceError,
    delete_user_connection,
    format_schema_for_prompt,
    get_owned_connection_context,
    get_owned_connection_engine,
    list_user_connections,
    refresh_connection_schema,
    save_user_connection,
    test_postgres_connection,
    update_selected_tables,
)
from services.connectors import (
    CONNECTOR_BY_ID,
    CONNECTOR_CATALOG,
    DATASET_QUERY_LANGUAGES,
    POSTGRES_WIRE_PROVIDERS,
    ConnectorError,
    execute_connector_readonly_query,
    execute_mongodb_readonly,
    resolve_target_language,
    translate_query_to_language,
)
from services.dataset_service import (
    DatasetServiceError,
    delete_user_dataset,
    execute_readonly_sqlite_query,
    get_owned_dataset_context,
    import_url_dataset,
    list_user_datasets,
    upload_user_dataset,
)
from services.demo_db import DEMO_EXAMPLES, DEMO_MAX_ROWS, DEMO_SCHEMA, create_public_demo_engine
from services.export_service import (
    dataframe_to_excel_bytes,
    dataframe_to_pdf_bytes,
    recommend_chart_spec,
    sanitize_filename,
)
from services.query_execution import MAX_RETURNED_ROWS, execute_read_only_query
from services.query_service import (
    process_custom_postgres_question,
    process_demo_question,
    process_intelligent_question,
)
from services.security import SlidingWindowRateLimiter
from services.sql_generation import generate_sql_demo
from services.sql_validation import SQLValidationError
from services.dashboard_service import (
    DashboardServiceError,
    add_dashboard_widget,
    create_dashboard,
    delete_dashboard,
    delete_dashboard_widget,
    get_dashboard_widget,
    list_dashboards,
)
from services.sql_validation import ALLOWED_TABLES, format_sql_for_display
from services.supabase_client import SupabaseConfigError
from services.tenant_service import (
    TenantAccessError,
    TenantContext,
    TenantServiceError,
    complete_pending_tenant_onboarding,
    create_tenant_invite,
    create_tenant_role,
    create_tenant_with_admin,
    delete_tenant_role,
    filter_tables_for_role,
    get_role_source_permission_map,
    join_tenant_with_invite,
    list_tenant_overview,
    provision_company_member,
    resolve_user_tenant_context,
    save_pending_tenant_onboarding,
    set_role_source_permission,
    toggle_member_active,
    update_member_role,
    update_tenant_role,
    validate_pending_onboarding_request,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

load_dotenv(BASE_DIR / ".env")
sync_groq_env_from_secrets()

logger = logging.getLogger(__name__)
_DEMO_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)
_AUTH_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=25, window_seconds=60)
_EXPORT_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
_QUERY_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
_MUTATION_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)


async def _run_in_pool(func, /, *args, **kwargs):
    """Run blocking sync work in Starlette's threadpool, falling back to sync when no loop is running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return func(*args, **kwargs)
    return await run_in_threadpool(func, *args, **kwargs)


def _parse_trusted_proxy_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = (get_setting("TRUSTED_PROXY_IPS") or "").strip()
    if not raw:
        return ()
    nets = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid TRUSTED_PROXY_IPS entry: %r", token)
    return tuple(nets)


def _is_trusted_proxy(host: str) -> bool:
    nets = _parse_trusted_proxy_nets()
    if not nets or not host:
        return False
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    return any(ip in net for net in nets)


def _get_client_ip(request: Request) -> str:
    direct_host = (request.client.host if request.client else "").strip()
    if direct_host and _is_trusted_proxy(direct_host):
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
        forwarded = request.headers.get("x-forwarded-for", "").strip()
        if forwarded:
            # Walk rightmost-to-leftmost so clients cannot spoof entries left of trusted proxies.
            hops = [h.strip() for h in forwarded.split(",") if h.strip()]
            for hop in reversed(hops):
                if not _is_trusted_proxy(hop):
                    return hop
            if hops:
                return hops[0]
    return direct_host or "guest"


def _rate_limit_response(
    limiter: SlidingWindowRateLimiter,
    request: Request,
    *,
    scope: str = "",
) -> JSONResponse | None:
    key = f"{scope}:{_get_client_ip(request)}" if scope else _get_client_ip(request)
    allowed, retry_after = limiter.check_and_consume(key)
    if not allowed:
        return JSONResponse(
            {"error": f"Rate limit exceeded. Try again in {retry_after}s."},
            status_code=429,
            headers={"Retry-After": str(max(1, int(retry_after)))},
        )
    return None

COMPANY_EXAMPLES = [
    "Show the top 5 employees with the highest salary",
    "Average salary in each department",
    "Which departments have no employees",
    "Employees hired in the last two years",
]

COMPANY_SCHEMA_SUMMARY = {
    name: sorted(list(ALLOWED_TABLES))
    for name in ("tables",)
}


@lru_cache(maxsize=1)
def _get_demo_engine():
    return create_public_demo_engine()


@lru_cache(maxsize=1)
def _get_company_engine():
    return create_database_engine()


def _json_safe_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, float) and pd.isna(val):
        return None
    if hasattr(pd, "isna") and val is pd.NA:
        return None
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val)
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, (bytes, bytearray)):
        return val.decode("utf-8", errors="replace")
    return val


def _serialize_dataframe(df: pd.DataFrame | None) -> dict[str, Any]:
    if df is None:
        return {"columns": [], "rows": [], "row_count": 0}
    columns = [str(c) for c in df.columns]
    rows = [
        {col: _json_safe_value(val) for col, val in zip(columns, row)}
        for row in df.itertuples(index=False, name=None)
    ]
    return {"columns": columns, "rows": rows, "row_count": len(rows)}


def _effective_max_rows(tenant_ctx: TenantContext | None) -> int:
    """Enforce a 50-row cap for roles without export permission."""
    if tenant_ctx is not None and not tenant_ctx.can_export:
        return min(MAX_RETURNED_ROWS, 50)
    return MAX_RETURNED_ROWS


def _serialize_outcome(outcome: dict[str, Any], *, row_cap: int) -> dict[str, Any]:
    results = []
    for item in outcome.get("results") or []:
        df = item.get("df")
        table_payload = _serialize_dataframe(df)
        item_status = item.get("status", "ok")
        is_blocked = item_status == "blocked"
        results.append(
            {
                "sub_question": item.get("sub_question", ""),
                "status": item_status,
                "sql": "" if is_blocked else format_sql_for_display(item.get("sql", "")),
                "explanation": "This query was blocked by security or access policy." if is_blocked else item.get("explanation", ""),
                "summary": "" if is_blocked else item.get("summary", ""),
                "retries_used": int(item.get("retries_used") or 0),
                "truncated": table_payload["row_count"] >= row_cap,
                "row_cap": row_cap,
                "chart_spec": None if is_blocked else recommend_chart_spec(table_payload["columns"], table_payload["rows"]),
                **table_payload,
            }
        )

    top_df = outcome.get("df")
    top_table = _serialize_dataframe(top_df)
    top_status = outcome.get("status", "api_error")
    top_blocked = top_status == "blocked"
    return {
        "status": top_status,
        "language": outcome.get("language", "en"),
        "clarifying_question": outcome.get("clarifying_question", ""),
        "options": list(outcome.get("options") or []),
        "retry_after": outcome.get("retry_after"),
        "sql": "" if top_blocked else format_sql_for_display(outcome.get("sql", "")),
        "explanation": "This query was blocked by security or access policy." if top_blocked else outcome.get("explanation", ""),
        "summary": "" if top_blocked else outcome.get("summary", ""),
        "retries_used": int(outcome.get("retries_used") or 0),
        "truncated": top_table["row_count"] >= row_cap,
        "row_cap": row_cap,
        "chart_spec": None if top_blocked else recommend_chart_spec(top_table["columns"], top_table["rows"]),
        "results": results,
        **({"agent_steps": outcome["agent_steps"]} if outcome.get("agent_steps") else {}),
        **top_table,
    }


def _apply_target_language(
    serialized: dict[str, Any],
    *,
    provider: str | None,
    target_lang: dict[str, Any],
    question: str,
) -> dict[str, Any]:
    """Attach selected query language metadata and translate displayed query when non-native."""
    serialized["query_language"] = target_lang["id"]
    serialized["query_language_label"] = target_lang["label"]
    if serialized.get("status") not in ("ok", "partial") or target_lang.get("executable"):
        return serialized

    if serialized.get("sql"):
        serialized["native_sql"] = serialized["sql"]
        serialized["sql"] = translate_query_to_language(
            serialized["sql"],
            provider=provider,
            target_language=target_lang,
            question=question,
        )
    for item in serialized.get("results") or []:
        if item.get("sql"):
            item["native_sql"] = item["sql"]
            item["sql"] = translate_query_to_language(
                item["sql"],
                provider=provider,
                target_language=target_lang,
                question=item.get("sub_question") or question,
            )
        item["query_language"] = target_lang["id"]
        item["query_language_label"] = target_lang["label"]
    return serialized


def _extract_bearer_tokens(request: Request) -> tuple[str, str]:
    auth_header = request.headers.get("authorization", "")
    has_bearer = auth_header.lower().startswith("bearer ")
    access_token = auth_header[7:].strip() if has_bearer else ""
    if not has_bearer:
        access_token = (request.cookies.get("nl2sql_access_token") or "").strip()
    refresh_token = request.headers.get("x-refresh-token", "").strip()
    if not refresh_token and not has_bearer:
        refresh_token = (request.cookies.get("nl2sql_refresh_token") or "").strip()
    return access_token, refresh_token


def _is_https_request(request: Request | None) -> bool:
    if request is None:
        return False
    return (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").strip().lower() == "https"
    )


def _set_session_cookies(
    response: JSONResponse,
    user: AuthenticatedUser,
    request: Request | None = None,
    company_slug: str | None = None,
) -> JSONResponse:
    max_age = 60 * 60 * 24 * 7
    secure_cookie = _is_https_request(request)
    if user.access_token:
        response.set_cookie(
            "nl2sql_access_token",
            user.access_token,
            max_age=max_age,
            httponly=True,
            secure=secure_cookie,
            samesite="lax",
            path="/",
        )
    if user.refresh_token:
        response.set_cookie(
            "nl2sql_refresh_token",
            user.refresh_token,
            max_age=max_age,
            httponly=True,
            secure=secure_cookie,
            samesite="lax",
            path="/",
        )
    if company_slug:
        response.set_cookie(
            "nl2sql_company_slug",
            company_slug,
            max_age=max_age,
            httponly=True,
            secure=secure_cookie,
            samesite="lax",
            path="/",
        )
    else:
        response.delete_cookie("nl2sql_company_slug", path="/")
    return response


def _clear_session_cookies(response: JSONResponse) -> JSONResponse:
    response.delete_cookie("nl2sql_access_token", path="/")
    response.delete_cookie("nl2sql_refresh_token", path="/")
    response.delete_cookie("nl2sql_company_slug", path="/")
    return response


def _response_sets_auth_cookies(response: Response) -> bool:
    for key, value in response.raw_headers:
        if key.lower() == b"set-cookie" and (
            value.startswith(b"nl2sql_access_token=")
            or value.startswith(b"nl2sql_refresh_token=")
        ):
            return True
    return False


def _require_verified_user(request: Request) -> AuthenticatedUser:
    access_token, refresh_token = _extract_bearer_tokens(request)
    if not access_token:
        raise AuthenticationError("Authentication required. Please sign in.")
    user = verify_session(access_token, refresh_token=refresh_token)
    if (user.access_token and user.access_token != access_token) or (
        user.refresh_token and user.refresh_token != refresh_token
    ):
        request.state._refreshed_auth_user = user
    return user


def _resolve_tenant_ctx(user: AuthenticatedUser, request: Request) -> TenantContext | None:
    req_slug = (request.cookies.get("nl2sql_company_slug") or "").strip() or None
    return resolve_user_tenant_context(user.user_id, requested_company_slug=req_slug)


def _can_manage_sources(ctx: TenantContext | None) -> bool:
    return ctx is None or ctx.is_admin or ctx.can_manage_sources


def _user_payload(user: AuthenticatedUser, tenant_ctx: TenantContext | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "user_id": user.user_id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "email_verified": user.email_verified,
        "tenant": tenant_ctx.to_dict() if tenant_ctx is not None else None,
    }
    if user.role == "demo":
        payload["company_examples"] = COMPANY_EXAMPLES
        payload["company_tables"] = sorted(ALLOWED_TABLES)
    return payload


def _render_html_page(request: Request | None, filename: str, *, status_code: int = 200) -> HTMLResponse:
    html = (WEB_DIR / filename).read_text(encoding="utf-8")
    nonce = getattr(getattr(request, "state", None), "csp_nonce", "") if request is not None else ""
    if nonce:
        html = html.replace("<script>", f'<script nonce="{nonce}">')
    return HTMLResponse(html, status_code=status_code)


async def page_landing(request: Request) -> HTMLResponse:
    return _render_html_page(request, "index.html")


async def page_login(request: Request) -> HTMLResponse:
    return _render_html_page(request, "login.html")


async def page_reset_password(request: Request) -> HTMLResponse:
    if not (WEB_DIR / "reset_password.html").is_file():
        return _render_html_page(request, "404.html", status_code=404)
    return _render_html_page(request, "reset_password.html")


def _confirm_email_html(title: str, message: str, *, ok: bool, link_href: str = "/login", link_label: str = "Go to Sign In") -> str:
    box_style = (
        "background:rgba(60,180,120,.15);border:1px solid rgba(90,220,150,.4);color:#d6ffe7;"
        if ok
        else "background:rgba(190,55,45,.15);border:1px solid rgba(255,115,105,.45);color:#ffd5d1;"
    )
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>DataDesk — {escape(title)}</title>"
        "<style>html,body{background:#000;color:#fff;font-family:Inter,system-ui,sans-serif;margin:0;min-height:100vh;"
        "display:grid;place-items:center;padding:24px}"
        ".card{width:100%;max-width:440px;background:rgba(12,12,15,.92);border:1px solid rgba(255,255,255,.12);"
        "border-radius:16px;padding:28px;text-align:center}"
        f"h1{{font-size:24px;margin:0 0 12px}}.msg{{{box_style}border-radius:9px;padding:12px 14px;"
        "font-size:14px;line-height:1.45;margin-bottom:20px}"
        "a.btn{display:inline-flex;align-items:center;justify-content:center;height:42px;padding:0 20px;"
        "border-radius:8px;background:#f4f4f6;color:#111113;text-decoration:none;font-size:14px;font-weight:600}"
        "a.btn:hover{background:#fff}</style></head><body><main class=\"card\">"
        f"<h1>{escape(title)}</h1><div class=\"msg\">{escape(message)}</div>"
        f"<a class=\"btn\" href=\"{escape(link_href)}\">{escape(link_label)}</a></main></body></html>"
    )


async def page_confirm_email(request: Request) -> HTMLResponse:
    """Verify Supabase email confirmation token_hash links (type=signup/email)."""
    token_hash = (request.query_params.get("token_hash") or "").strip()
    otp_type = (request.query_params.get("type") or "signup").strip().lower()
    if otp_type not in ("signup", "email"):
        return HTMLResponse(
            _confirm_email_html(
                "Invalid link",
                "This email confirmation link type is not supported.",
                ok=False,
            ),
            status_code=400,
        )
    if not token_hash:
        return HTMLResponse(
            _confirm_email_html(
                "Invalid link",
                "Email confirmation link is invalid or missing.",
                ok=False,
            ),
            status_code=400,
        )

    def _verify():
        from services.supabase_client import create_anon_client

        anon = create_anon_client()
        return anon.auth.verify_otp({"token_hash": token_hash, "type": otp_type})

    try:
        otp_resp = await _run_in_pool(_verify)
    except SupabaseConfigError:
        return HTMLResponse(
            _confirm_email_html(
                "Verification unavailable",
                "Email verification is temporarily unavailable. Please try again later.",
                ok=False,
            ),
            status_code=503,
        )
    except Exception as exc:
        logger.warning("Email confirmation verify_otp failed: %s", exc.__class__.__name__)
        return HTMLResponse(
            _confirm_email_html(
                "Link expired or invalid",
                "This email confirmation link is invalid or has expired. Please sign in or request a new link.",
                ok=False,
            ),
            status_code=400,
        )

    user_obj = getattr(otp_resp, "user", None)
    if user_obj is None and isinstance(otp_resp, dict):
        user_obj = otp_resp.get("user")
    if not user_obj:
        return HTMLResponse(
            _confirm_email_html(
                "Link expired or invalid",
                "This email confirmation link is invalid or has expired.",
                ok=False,
            ),
            status_code=400,
        )
    return HTMLResponse(
        _confirm_email_html(
            "Email confirmed",
            "Your email address has been verified. You can now sign in to DataDesk.",
            ok=True,
            link_href="/login?mode=login",
            link_label="Sign In",
        ),
        status_code=200,
    )


async def page_workspace(request: Request) -> HTMLResponse:
    return _render_html_page(request, "workspace.html")


async def page_app(request: Request) -> HTMLResponse:
    return _render_html_page(request, "workspace.html")


async def page_privacy(request: Request) -> HTMLResponse:
    return _render_html_page(request, "privacy.html")


async def page_terms(request: Request) -> HTMLResponse:
    return _render_html_page(request, "terms.html")


async def page_cookies(request: Request) -> HTMLResponse:
    return _render_html_page(request, "cookies.html")


async def asset_mascot(_request: Request) -> FileResponse:
    return FileResponse(
        WEB_DIR / "assets" / "mascot.png",
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"},
    )


def _configured_app_base_url() -> str:
    """Return validated APP_BASE_URL without ever falling back to request Host headers."""
    configured = (get_setting("APP_BASE_URL") or "").strip().rstrip("/")
    if not configured:
        return ""
    parsed = urlparse(configured)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path.rstrip('/')}"


async def page_robots_txt(_request: Request) -> Response:
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /workspace",
        "Disallow: /app",
        "Disallow: /login",
        "Disallow: /reset-password",
        "Disallow: /api/",
    ]
    base = _configured_app_base_url()
    if base:
        lines.append(f"Sitemap: {base}/sitemap.xml")
    return Response("\n".join(lines) + "\n", media_type="text/plain; charset=utf-8")


async def page_sitemap_xml(_request: Request) -> Response:
    base = _configured_app_base_url()
    public_paths = ("/", "/privacy", "/terms", "/cookies")
    urls = [
        f"  <url><loc>{escape(base + path)}</loc></url>"
        for path in public_paths
        if base
    ]
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + ("\n".join(urls) + "\n" if urls else "")
        + "</urlset>\n"
    )
    return Response(body, media_type="application/xml; charset=utf-8")


async def page_not_found(request: Request, _exc: Exception) -> HTMLResponse | JSONResponse:
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "Not found."}, status_code=404)
    return _render_html_page(request, "404.html", status_code=404)


def _joined_result_sql(serialized: dict[str, Any]) -> str:
    top_sql = str(serialized.get("sql") or "").strip()
    if top_sql:
        return top_sql
    return "\n\n".join(
        str(r.get("sql") or "").strip()
        for r in (serialized.get("results") or [])
        if str(r.get("sql") or "").strip()
    )


async def _read_json_object(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return None, JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    if not isinstance(body, dict):
        return None, JSONResponse({"error": "JSON request body must be an object."}, status_code=400)
    return body, None


async def api_workspace_history(request: Request) -> JSONResponse:
    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

        if not is_supabase_admin_configured():
            return JSONResponse({"history": []})

        from services.supabase_client import create_service_client

        try:
            svc = create_service_client()
            query = (
                svc.table("query_logs")
                .select("id, workspace_type, status, row_count, question_preview, generated_sql, created_at")
            )
            if tenant_ctx is not None:
                query = query.eq("tenant_id", tenant_ctx.tenant_id)
                if not tenant_ctx.is_admin:
                    query = query.eq("user_id", user.user_id)
            else:
                query = query.eq("user_id", user.user_id)
            resp = query.order("created_at", desc=True).limit(30).execute()
            rows = getattr(resp, "data", None) or []
        except Exception as exc:
            logger.warning("Workspace history fetch failed: %s", exc.__class__.__name__)
            return JSONResponse({"error": "Could not load workspace history."}, status_code=503)
        return JSONResponse({"history": rows})

    return await _run_in_pool(_worker)


async def api_health(_request: Request) -> JSONResponse:
    from services.security import SecurityConfigError, _load_fernet

    try:
        _load_fernet()
        encryption_configured = True
    except SecurityConfigError:
        encryption_configured = False
    return JSONResponse(
        {
            "status": "ok",
            "auth_configured": is_supabase_auth_configured() and is_supabase_admin_configured(),
            "encryption_configured": encryption_configured,
            "demo_examples": DEMO_EXAMPLES,
            "demo_schema": DEMO_SCHEMA,
        }
    )


_MAX_EXPORT_ROWS = 200


def _check_export_permission(request: Request) -> JSONResponse | None:
    access_token, refresh_token = _extract_bearer_tokens(request)
    has_company_slug = bool((request.cookies.get("nl2sql_company_slug") or "").strip())
    if not access_token and not refresh_token and not has_company_slug:
        return None
    try:
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if tenant_ctx is not None and not tenant_ctx.can_export:
        return JSONResponse({"error": "Your department role does not allow exporting data."}, status_code=403)
    return None


def _manual_sql_log_task(
    *,
    workspace_type: str,
    status: str,
    raw_sql: str,
    row_count: int = 0,
    error_code: str = "",
    user: AuthenticatedUser,
    tenant_ctx: TenantContext | None = None,
    connection_id: str | None = None,
    source_label: str = "",
) -> BackgroundTask:
    event_type = "query_blocked" if status == "blocked" else "query_allowed"
    audit_status = "success" if status == "ok" else "failure"
    detail = f"{source_label} manual_sql status={status} rows={row_count}".strip()
    if error_code:
        detail = f"{detail} error={error_code}"
    tenant_id = tenant_ctx.tenant_id if tenant_ctx else None

    def _log() -> None:
        record_query_log(
            workspace_type=workspace_type,
            status=status,
            question="[manual SQL]",
            generated_sql=raw_sql,
            row_count=row_count,
            error_code=error_code,
            user_id=user.user_id,
            connection_id=connection_id,
            tenant_id=tenant_id,
        )
        write_audit_log(
            event_type=event_type,
            email=user.email,
            user_id=user.user_id,
            tenant_id=tenant_id,
            actor_role=user.role,
            status=audit_status,
            detail=detail,
        )

    return BackgroundTask(_log)


def _is_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    msg = str(exc).lower()
    return "timed out" in msg or "timeout" in msg


async def api_export_excel(request: Request) -> Response:
    limited = _rate_limit_response(_EXPORT_RATE_LIMITER, request, scope="excel")
    if limited is not None:
        return limited
    denied = await _run_in_pool(_check_export_permission, request)
    if denied is not None:
        return denied
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "JSON request body must be an object."}, status_code=400)
    raw_columns = body.get("columns")
    if raw_columns is None:
        raw_columns = []
    if not isinstance(raw_columns, list):
        return JSONResponse({"error": "columns must be a list."}, status_code=400)
    raw_rows = body.get("rows")
    if raw_rows is None:
        raw_rows = []
    if not isinstance(raw_rows, list):
        return JSONResponse({"error": "rows must be a list."}, status_code=400)
    columns = [str(c) for c in raw_columns][:50]
    truncated = len(raw_rows) > _MAX_EXPORT_ROWS
    rows = [r for r in raw_rows[:_MAX_EXPORT_ROWS] if isinstance(r, dict)]
    sql_text = str(body.get("sql") or "")[:4000]
    filename = sanitize_filename(str(body.get("filename") or "nl2sql_result")) + ".xlsx"
    try:
        xlsx_bytes = await _run_in_pool(dataframe_to_excel_bytes, columns, rows, sql_text=sql_text)
    except Exception as exc:
        logger.warning("Excel export failed: %s", exc.__class__.__name__)
        return JSONResponse({"error": "Could not generate Excel export."}, status_code=400)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if truncated:
        headers["X-Export-Truncated"] = "true"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers=headers,
    )


async def api_export_pdf(request: Request) -> Response:
    limited = _rate_limit_response(_EXPORT_RATE_LIMITER, request, scope="pdf")
    if limited is not None:
        return limited
    denied = await _run_in_pool(_check_export_permission, request)
    if denied is not None:
        return denied
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "JSON request body must be an object."}, status_code=400)
    raw_columns = body.get("columns")
    if raw_columns is None:
        raw_columns = []
    if not isinstance(raw_columns, list):
        return JSONResponse({"error": "columns must be a list."}, status_code=400)
    raw_rows = body.get("rows")
    if raw_rows is None:
        raw_rows = []
    if not isinstance(raw_rows, list):
        return JSONResponse({"error": "rows must be a list."}, status_code=400)
    columns = [str(c) for c in raw_columns][:50]
    truncated = len(raw_rows) > _MAX_EXPORT_ROWS
    rows = [r for r in raw_rows[:_MAX_EXPORT_ROWS] if isinstance(r, dict)]
    sql_text = str(body.get("sql") or "")[:4000]
    query_label = str(body.get("query_label") or "SQL Query")[:80]
    raw_chart = str(body.get("chart_image") or "")
    filename = sanitize_filename(str(body.get("filename") or "nl2sql_report")) + ".pdf"

    def _build_pdf():
        chart_png_bytes: bytes | None = None
        if raw_chart.startswith("data:image/png;base64,") and len(raw_chart) <= 2_000_000:
            try:
                decoded = base64.b64decode(raw_chart.split(",", 1)[1], validate=True)
                if decoded.startswith(b"\x89PNG\r\n\x1a\n"):
                    chart_png_bytes = decoded
            except Exception:
                chart_png_bytes = None
        return dataframe_to_pdf_bytes(
            columns,
            rows,
            sql_text=sql_text,
            query_label=query_label,
            chart_png_bytes=chart_png_bytes,
        )

    try:
        pdf_bytes = await _run_in_pool(_build_pdf)
    except Exception as exc:
        logger.warning("PDF export failed: %s", exc.__class__.__name__)
        return JSONResponse({"error": "Could not generate PDF export."}, status_code=400)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if truncated:
        headers["X-Export-Truncated"] = "true"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers=headers,
    )


async def api_demo_query(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_DEMO_RATE_LIMITER, request, scope="demo")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    question = str(body.get("question") or "")

    def _worker():
        from services.ai_gateway import reset_ai_request_context, set_ai_request_context
        from services.billing_service import BillingBlockedError

        ai_token = set_ai_request_context(workspace_scope="public_demo")
        try:
            outcome = process_demo_question(question, _get_demo_engine)
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=exc.status_code)
        finally:
            reset_ai_request_context(ai_token)
        serialized = _serialize_outcome(outcome, row_cap=DEMO_MAX_ROWS)

        bg_task = None
        if serialized["status"] not in ("empty", "clarify") and is_supabase_admin_configured():
            total_rows = (
                sum(r["row_count"] for r in serialized["results"])
                if serialized["results"]
                else serialized["row_count"]
            )
            log_status = "ok" if serialized["status"] == "partial" else serialized["status"]
            bg_task = BackgroundTask(
                record_query_log,
                workspace_type="public_demo",
                status=log_status,
                question=question,
                generated_sql=_joined_result_sql(serialized),
                row_count=total_rows,
                error_code=log_status if log_status != "ok" else "",
            )
        return JSONResponse(serialized, background=bg_task)

    return await _run_in_pool(_worker)


_LOCAL_DEV_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _public_base_url(request: Request) -> str:
    configured = _configured_app_base_url()
    if configured:
        return configured
    # Without APP_BASE_URL, only allow loopback dev hosts so spoofed Host headers cannot poison auth links.
    parsed = urlparse(str(request.base_url))
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme in ("http", "https") and host in _LOCAL_DEV_HOSTS and not parsed.username and not parsed.password:
        port_part = f":{parsed.port}" if parsed.port else ""
        formatted_host = f"[{host}]" if ":" in host else host
        return f"{scheme}://{formatted_host}{port_part}"
    raise ValueError("APP_BASE_URL must be configured for non-local requests.")


async def api_auth_signup(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="signup")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    if str(body.get("website") or "").strip():
        return JSONResponse({"error": "Invalid form submission."}, status_code=400)
    if body.get("accepted_terms") is not True:
        return JSONResponse(
            {"error": "You must accept the Terms & Conditions, Privacy Policy, and Cookie Policy to create an account."},
            status_code=400,
        )
    signup_mode = str(body.get("signup_mode") or "").strip().lower()
    company_name = str(body.get("company_name") or "").strip()
    company_slug = str(body.get("company_slug") or "").strip()
    invite_code = str(body.get("invite_code") or "").strip()
    try:
        redirect_url = _public_base_url(request) + "/login"
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    def _worker():
        try:
            pending_plan = validate_pending_onboarding_request(
                signup_mode=signup_mode,
                email=str(body.get("email") or ""),
                company_name=company_name,
                company_slug=company_slug,
                invite_code=invite_code,
            )
            res = sign_up(
                str(body.get("email") or ""),
                str(body.get("password") or ""),
                full_name=str(body.get("full_name") or ""),
                email_redirect_to=redirect_url,
            )
            user = res.get("user")
            tenant_ctx: TenantContext | None = None
            onboarding_pending_recovery = False
            onboarding_warning = ""
            if user is not None:
                try:
                    if signup_mode == "join_company" or invite_code:
                        tenant_ctx = join_tenant_with_invite(
                            user_id=user.user_id,
                            email=user.email,
                            company_slug=company_slug,
                            invite_code=invite_code,
                        )
                    elif signup_mode == "create_company" or company_name:
                        tenant_ctx = create_tenant_with_admin(
                            user_id=user.user_id,
                            company_name=company_name or (user.full_name + "'s Workspace" if user.full_name else "My Workspace"),
                            company_slug=company_slug,
                        )
                except TenantServiceError as tenant_exc:
                    # Auth account already exists with an active session; set cookies so the user isn't stranded.
                    msg = (
                        f"Your account was created and you are signed in, but company setup failed: {tenant_exc} "
                        "You can create or join your company from Workspace."
                    )
                    resp = JSONResponse(
                        {
                            "error": msg,
                            "warning": msg,
                            "account_created": True,
                            "onboarding_pending_recovery": True,
                            "user": _user_payload(user, None),
                        },
                        status_code=400,
                    )
                    return _set_session_cookies(resp, user, request, company_slug=None)
            elif pending_plan is not None and res.get("user_id"):
                try:
                    save_pending_tenant_onboarding(
                        user_id=str(res["user_id"]),
                        email=str(res.get("email") or ""),
                        mode=pending_plan["mode"],
                        company_name=pending_plan["company_name"],
                        company_slug=pending_plan["company_slug"],
                        invite_code=pending_plan["invite_code"],
                    )
                except Exception as save_exc:
                    logger.warning("Could not persist pending onboarding for user_id=%s: %s", res["user_id"], save_exc.__class__.__name__)
                    onboarding_pending_recovery = True
                    onboarding_warning = (
                        "Your account was created, but company setup could not be saved automatically. "
                        "After verifying your email and signing in, create or join your company from Workspace."
                    )
            payload = {
                "requires_email_verification": bool(res.get("requires_email_verification")),
                "email": res.get("email"),
                "user": _user_payload(user, tenant_ctx) if user is not None else None,
            }
            if onboarding_pending_recovery:
                payload["onboarding_pending_recovery"] = True
                payload["warning"] = onboarding_warning
            resp = JSONResponse(payload)
            return (
                _set_session_cookies(resp, user, request, company_slug=tenant_ctx.tenant_slug if tenant_ctx else None)
                if user is not None
                else resp
            )
        except (AuthenticationError, SupabaseConfigError, TenantServiceError, TenantAccessError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_login(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="login")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    if str(body.get("website") or "").strip():
        return JSONResponse({"error": "Invalid form submission."}, status_code=400)
    requested_company = str(body.get("company_slug") or "").strip() or None

    def _worker():
        try:
            user = login(str(body.get("email") or ""), str(body.get("password") or ""))
            onboarding_res = complete_pending_tenant_onboarding(
                user_id=user.user_id,
                email=user.email,
                email_verified=user.email_verified,
            )
            tenant_ctx = resolve_user_tenant_context(user.user_id, requested_company_slug=requested_company)
            out: dict[str, Any] = {"user": _user_payload(user, tenant_ctx)}
            if onboarding_res.get("status") == "recovery_required":
                out["onboarding_recovery_required"] = True
                out["onboarding_warning"] = onboarding_res.get("reason", "")
            return _set_session_cookies(
                JSONResponse(out),
                user,
                request,
                company_slug=tenant_ctx.tenant_slug if tenant_ctx else None,
            )
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    return await _run_in_pool(_worker)


async def api_auth_logout(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="logout")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            logout(user)
        except AuthenticationError:
            pass
        return _clear_session_cookies(JSONResponse({"status": "ok"}))

    return await _run_in_pool(_worker)


async def api_auth_reset(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="reset")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    if str(body.get("website") or "").strip():
        return JSONResponse({"error": "Invalid form submission."}, status_code=400)
    try:
        reset_redirect = _public_base_url(request) + "/login"
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    def _worker():
        try:
            request_password_reset(str(body.get("email") or ""), redirect_to=reset_redirect)
            return JSONResponse(
                {"message": "If an account exists for that email, a password reset link was sent."}
            )
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_reset_confirm(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="reset_confirm")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    token_hash = str(body.get("token_hash") or "").strip()
    new_password = str(body.get("new_password") or "")

    def _worker():
        from services.auth_service import complete_password_reset_with_token_hash

        try:
            user = complete_password_reset_with_token_hash(
                token_hash=token_hash,
                new_password=new_password,
            )
            tenant_ctx = resolve_user_tenant_context(user.user_id)
            resp = JSONResponse({"status": "ok", "user": _user_payload(user, tenant_ctx)})
            return _set_session_cookies(
                resp,
                user,
                request,
                company_slug=tenant_ctx.tenant_slug if tenant_ctx else None,
            )
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_update_password(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="update_password")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    current_password = str(body.get("current_password") or "")
    new_password = str(body.get("new_password") or "")

    def _worker():
        from services.auth_service import update_user_password
        try:
            update_user_password(
                user,
                new_password=new_password,
                current_password=current_password,
            )
            return JSONResponse({"status": "ok"})
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_delete_account(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="delete_account")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    confirmation = str(body.get("confirmation") or "")
    current_password = str(body.get("current_password") or "")

    def _worker():
        from services.auth_service import delete_user_account
        try:
            delete_user_account(
                user,
                confirmation=confirmation,
                current_password=current_password,
            )
            return _clear_session_cookies(JSONResponse({"status": "ok"}))
        except (AuthenticationError, SupabaseConfigError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_me(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="me")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            onboarding_res = complete_pending_tenant_onboarding(
                user_id=user.user_id,
                email=user.email,
                email_verified=user.email_verified,
            )
            tenant_ctx = _resolve_tenant_ctx(user, request)
            out: dict[str, Any] = {"user": _user_payload(user, tenant_ctx)}
            if onboarding_res.get("status") == "recovery_required":
                out["onboarding_recovery_required"] = True
                out["onboarding_warning"] = onboarding_res.get("reason", "")
            return _set_session_cookies(
                JSONResponse(out),
                user,
                request,
                company_slug=tenant_ctx.tenant_slug if tenant_ctx else None,
            )
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    return await _run_in_pool(_worker)


async def api_auth_session(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="session")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    access_token = str(body.get("access_token") or "").strip()
    refresh_token = str(body.get("refresh_token") or "").strip()

    def _worker():
        try:
            user = verify_session(access_token, refresh_token=refresh_token)
            onboarding_res = complete_pending_tenant_onboarding(
                user_id=user.user_id,
                email=user.email,
                email_verified=user.email_verified,
            )
            tenant_ctx = resolve_user_tenant_context(user.user_id)
            out: dict[str, Any] = {"user": _user_payload(user, tenant_ctx)}
            if onboarding_res.get("status") == "recovery_required":
                out["onboarding_recovery_required"] = True
                out["onboarding_warning"] = onboarding_res.get("reason", "")
            return _set_session_cookies(
                JSONResponse(out),
                user,
                request,
                company_slug=tenant_ctx.tenant_slug if tenant_ctx else None,
            )
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    return await _run_in_pool(_worker)


async def api_auth_oauth_start(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="oauth_start")
    if limited is not None:
        return limited
    provider = request.path_params["provider"]
    try:
        redirect_to = _public_base_url(request) + "/login"
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    def _worker():
        try:
            url, code_verifier = get_oauth_flow(provider, redirect_to=redirect_to)
            resp = JSONResponse({"url": url})
            if code_verifier:
                resp.set_cookie(
                    "nl2sql_pkce_verifier",
                    code_verifier,
                    max_age=600,
                    httponly=True,
                    secure=_is_https_request(request),
                    samesite="lax",
                    path="/",
                )
            else:
                # Clear any stale PKCE verifier cookie so an older flow cannot be reused.
                resp.delete_cookie("nl2sql_pkce_verifier", path="/")
            return resp
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_auth_oauth_exchange(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_AUTH_RATE_LIMITER, request, scope="oauth_exchange")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    code = str(body.get("code") or "").strip()
    code_verifier = (request.cookies.get("nl2sql_pkce_verifier") or "").strip()

    def _worker():
        try:
            user = exchange_oauth_code(code, code_verifier=code_verifier)
            onboarding_res = complete_pending_tenant_onboarding(
                user_id=user.user_id,
                email=user.email,
                email_verified=user.email_verified,
            )
            tenant_ctx = resolve_user_tenant_context(user.user_id)
            out: dict[str, Any] = {"user": _user_payload(user, tenant_ctx)}
            if onboarding_res.get("status") == "recovery_required":
                out["onboarding_recovery_required"] = True
                out["onboarding_warning"] = onboarding_res.get("reason", "")
            resp = _set_session_cookies(
                JSONResponse(out),
                user,
                request,
                company_slug=tenant_ctx.tenant_slug if tenant_ctx else None,
            )
            resp.delete_cookie("nl2sql_pkce_verifier", path="/")
            return resp
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

    return await _run_in_pool(_worker)


async def api_presentation_query(request: Request) -> JSONResponse:
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)

    if user.role != "demo":
        return JSONResponse(
            {"error": "Presentation Demo workspace requires a demo account."},
            status_code=403,
        )

    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="pres")
    if limited is not None:
        return limited

    body, err = await _read_json_object(request)
    if err is not None:
        return err
    question = str(body.get("question") or "")

    def _worker():
        from services.ai_gateway import reset_ai_request_context, set_ai_request_context
        from services.billing_service import BillingBlockedError

        ai_token = set_ai_request_context(user_id=user.user_id, workspace_scope="solo")
        try:
            outcome = process_intelligent_question(
                question,
                _get_company_engine,
                schema_text=SCHEMA_TEXT,
                allowed_tables=ALLOWED_TABLES,
                dialect="PostgreSQL",
                max_rows=MAX_RETURNED_ROWS,
                fallback_generator=generate_sql_demo,
            )
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=exc.status_code)
        finally:
            reset_ai_request_context(ai_token)
        serialized = _serialize_outcome(outcome, row_cap=MAX_RETURNED_ROWS)
        bg_task = None
        if serialized["status"] not in ("empty", "clarify"):
            total_rows = (
                sum(r["row_count"] for r in serialized["results"])
                if serialized["results"]
                else serialized["row_count"]
            )
            log_status = "ok" if serialized["status"] == "partial" else serialized["status"]
            bg_task = BackgroundTask(
                record_query_log,
                workspace_type="presentation_demo",
                status=log_status,
                question=question,
                generated_sql=_joined_result_sql(serialized),
                row_count=total_rows,
                error_code=log_status if log_status != "ok" else "",
                user_id=user.user_id,
            )
        return JSONResponse(serialized, background=bg_task)

    return await _run_in_pool(_worker)


async def api_presentation_execute_sql(request: Request) -> JSONResponse:
    """Execute user-edited read-only SQL against the presentation demo DB (zero AI tokens)."""
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if user.role != "demo":
        return JSONResponse(
            {"error": "Presentation Demo workspace requires a demo account."},
            status_code=403,
        )
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="pres_sql")
    if limited is not None:
        return limited
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_sql = str(body.get("sql") or "").strip()
    if not raw_sql:
        return JSONResponse({"error": "SQL query is required."}, status_code=400)

    def _worker():
        try:
            df = execute_read_only_query(
                _get_company_engine(),
                raw_sql,
                allowed_tables=ALLOWED_TABLES,
                max_rows=MAX_RETURNED_ROWS,
            )
        except SQLValidationError as exc:
            bg_task = _manual_sql_log_task(
                workspace_type="presentation_demo",
                status="blocked",
                raw_sql=raw_sql,
                error_code="sql_validation",
                user=user,
                source_label="Presentation",
            )
            return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
        except Exception as exc:
            is_to = _is_timeout_error(exc)
            logger.warning("Presentation manual SQL failed: %s", exc.__class__.__name__)
            bg_task = _manual_sql_log_task(
                workspace_type="presentation_demo",
                status="error",
                raw_sql=raw_sql,
                error_code="timeout" if is_to else exc.__class__.__name__,
                user=user,
                source_label="Presentation",
            )
            return JSONResponse(
                {"error": "Query execution failed. Check column/table names and syntax."},
                status_code=400,
                background=bg_task,
            )
        table = _serialize_dataframe(df)
        bg_task = _manual_sql_log_task(
            workspace_type="presentation_demo",
            status="ok",
            raw_sql=raw_sql,
            row_count=table["row_count"],
            user=user,
            source_label="Presentation",
        )
        return JSONResponse(
            {
                "status": "ok",
                "sql": raw_sql,
                "truncated": table["row_count"] >= MAX_RETURNED_ROWS,
                "row_cap": MAX_RETURNED_ROWS,
                "query_language_label": "PostgreSQL",
                **table,
            },
            background=bg_task,
        )

    return await _run_in_pool(_worker)


async def api_connectors_catalog(_request: Request) -> JSONResponse:
    return JSONResponse({"connectors": CONNECTOR_CATALOG, "dataset_languages": DATASET_QUERY_LANGUAGES})


async def api_connections_list(request: Request) -> JSONResponse:
    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)

        tenant_id = tenant_ctx.tenant_id if tenant_ctx else None
        conns = list_user_connections(user.user_id, tenant_id=tenant_id)
        perm_map = (
            get_role_source_permission_map(tenant_ctx.role_id)
            if (tenant_ctx and not _can_manage_sources(tenant_ctx))
            else None
        )
        out = []
        for c in conns:
            base_tables = c.selected_tables or list((c.cached_schema or {}).keys())
            has_access, role_tables = filter_tables_for_role(
                tenant_ctx,
                source_type="connection",
                source_id=c.id,
                source_tables=base_tables,
                perm_map=perm_map,
            )
            if not has_access:
                continue
            is_restricted = bool(tenant_ctx and not _can_manage_sources(tenant_ctx))
            out.append(
                {
                    "id": c.id,
                    "name": c.name,
                    "provider": c.provider,
                    "host": c.host,
                    "port": c.port,
                    "dbname": c.dbname,
                    "db_user": c.db_user,
                    "sslmode": c.sslmode,
                    "selected_tables": role_tables if is_restricted else c.selected_tables,
                    "cached_schema": (
                        {t: cols for t, cols in (c.cached_schema or {}).items() if t in role_tables}
                        if is_restricted
                        else c.cached_schema
                    ),
                    "last_status": c.last_status,
                    "last_tested_at": c.last_tested_at,
                }
            )
        return JSONResponse({"connections": out})

    return await _run_in_pool(_worker)


async def api_connections_test(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="conn_test")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        _user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if not _can_manage_sources(tenant_ctx):
        return JSONResponse({"error": "Only Company Admins can test or add data sources."}, status_code=403)

    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_port = body.get("port")
    if raw_port is None or raw_port == "":
        port_val = 0
    elif isinstance(raw_port, bool):
        return JSONResponse({"error": "port must be a valid integer."}, status_code=400)
    elif isinstance(raw_port, int):
        port_val = raw_port
    elif isinstance(raw_port, str):
        try:
            port_val = int(raw_port.strip())
        except ValueError:
            return JSONResponse({"error": "port must be a valid integer."}, status_code=400)
    else:
        return JSONResponse({"error": "port must be a valid integer."}, status_code=400)
    if port_val < 0 or port_val > 65535:
        return JSONResponse({"error": "port must be between 0 and 65535."}, status_code=400)
    extra = {k: body.get(k) for k in ("warehouse", "schema_name", "role", "http_path", "account_id") if body.get(k)}

    def _worker():
        try:
            test_postgres_connection(
                provider=str(body.get("provider") or "postgresql"),
                host=str(body.get("host") or ""),
                port=port_val,
                dbname=str(body.get("dbname") or ""),
                db_user=str(body.get("db_user") or ""),
                password=str(body.get("password") or ""),
                sslmode=str(body.get("sslmode") or "require"),
                extra=extra,
            )
            return JSONResponse({"status": "ok", "message": "Connection test passed."})
        except (ConnectionServiceError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_connections_create(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="conn_create")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if not _can_manage_sources(tenant_ctx):
        return JSONResponse({"error": "Only Company Admins can add data sources."}, status_code=403)

    body, err = await _read_json_object(request)
    if err is not None:
        return err
    extra = {k: body.get(k) for k in ("warehouse", "schema_name", "role", "http_path", "account_id") if body.get(k)}

    def _worker():
        try:
            summary = save_user_connection(
                user_id=user.user_id,
                user_email=user.email,
                name=str(body.get("name") or ""),
                provider=str(body.get("provider") or "postgresql"),
                host=str(body.get("host") or ""),
                port=int(body.get("port") or 0),
                dbname=str(body.get("dbname") or ""),
                db_user=str(body.get("db_user") or ""),
                password=str(body.get("password") or ""),
                sslmode=str(body.get("sslmode") or "require"),
                extra=extra,
                discover_schema=True,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
            return JSONResponse(
                {
                    "connection": {
                        "id": summary.id,
                        "name": summary.name,
                        "provider": summary.provider,
                        "host": summary.host,
                        "port": summary.port,
                        "dbname": summary.dbname,
                        "db_user": summary.db_user,
                        "sslmode": summary.sslmode,
                        "selected_tables": summary.selected_tables,
                        "cached_schema": summary.cached_schema,
                        "last_status": summary.last_status,
                    }
                },
                status_code=201,
            )
        except ConnectionServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except Exception as exc:
            logger.exception("Unexpected error saving database connection")
            return JSONResponse({"error": f"Could not save database connection ({exc.__class__.__name__})."}, status_code=400)

    return await _run_in_pool(_worker)


async def api_connections_update_tables(request: Request) -> JSONResponse:
    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if not _can_manage_sources(tenant_ctx):
        return JSONResponse({"error": "Only Company Admins can update permitted tables."}, status_code=403)

    conn_id = request.path_params["conn_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_tables = body.get("selected_tables")
    if raw_tables is None:
        tables: list[Any] = []
    elif not isinstance(raw_tables, list):
        return JSONResponse({"error": "selected_tables must be a list."}, status_code=400)
    else:
        tables = raw_tables

    def _worker():
        try:
            update_selected_tables(
                user_id=user.user_id,
                connection_id=conn_id,
                selected_tables=tables,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
            return JSONResponse({"status": "ok"})
        except ConnectionServiceError as exc:
            status = 404 if "not found" in str(exc).lower() else 400
            return JSONResponse({"error": str(exc)}, status_code=status)

    return await _run_in_pool(_worker)


async def api_connections_refresh(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="conn_refresh")
    if limited is not None:
        return limited
    conn_id = request.path_params["conn_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if not _can_manage_sources(tenant_ctx):
            return JSONResponse({"error": "Only Company Admins can refresh schemas."}, status_code=403)

        try:
            summary = refresh_connection_schema(
                user_id=user.user_id,
                user_email=user.email,
                connection_id=conn_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
            return JSONResponse(
                {
                    "selected_tables": summary.selected_tables,
                    "cached_schema": summary.cached_schema,
                    "last_status": summary.last_status,
                }
            )
        except ConnectionServiceError as exc:
            status = 404 if "not found" in str(exc).lower() else 400
            return JSONResponse({"error": str(exc)}, status_code=status)

    return await _run_in_pool(_worker)


async def api_connections_delete(request: Request) -> JSONResponse:
    conn_id = request.path_params["conn_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if not _can_manage_sources(tenant_ctx):
            return JSONResponse({"error": "Only Company Admins can delete data sources."}, status_code=403)

        try:
            delete_user_connection(
                user_id=user.user_id,
                user_email=user.email,
                connection_id=conn_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
            return JSONResponse({"status": "ok"})
        except ConnectionServiceError as exc:
            status = 404 if "not found" in str(exc).lower() else 400
            return JSONResponse({"error": str(exc)}, status_code=status)

    return await _run_in_pool(_worker)


def _qualify_databricks_sql(sql_text: str, *, catalog: str, schema_name: str) -> str:
    """Qualify bare Databricks table names with `catalog`.`schema`.`table` for SQL Editor portability."""
    if not sql_text or not catalog or not schema_name:
        return sql_text
    try:
        from sqlglot import exp, parse_one

        ast = parse_one(sql_text, read="databricks")
        cte_names = {c.alias_or_name.lower() for c in ast.find_all(exp.CTE) if c.alias_or_name}
        for tbl in ast.find_all(exp.Table):
            if tbl.name and not tbl.catalog and (tbl.db or tbl.name.lower() not in cte_names):
                if not tbl.db:
                    tbl.set("db", exp.to_identifier(schema_name))
                tbl.set("catalog", exp.to_identifier(catalog))
        return ast.sql(dialect="databricks")
    except Exception:
        return sql_text


def _outcome_gave_answer(ser: dict[str, Any]) -> bool:
    """Return True only when a query produced an actual result or empty-result answer."""
    st = ser.get("status")
    if st in ("ok", "empty"):
        return True
    if st == "partial":
        return any((r.get("status") in ("ok", "empty")) for r in (ser.get("results") or []))
    return False


async def api_connections_query(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="conn_query")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if tenant_ctx is not None and not tenant_ctx.can_query:
        await _run_in_pool(
            write_audit_log,
            event_type="query_blocked",
            email=user.email,
            user_id=user.user_id,
            tenant_id=tenant_ctx.tenant_id,
            actor_role=user.role,
            status="failure",
            detail="Role lacks query permission",
        )
        return JSONResponse({"error": "No access. Contact your admin."}, status_code=403)

    conn_id = request.path_params["conn_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    question = str(body.get("question") or "")
    requested_lang = str(body.get("target_language") or "")

    def _worker():
        try:
            summary, engine, secret, extra = get_owned_connection_context(
                user_id=user.user_id,
                connection_id=conn_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
        except ConnectionServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

        try:
            target_lang = resolve_target_language(summary.provider, requested_lang)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        base_permitted = summary.selected_tables or list(summary.cached_schema.keys())
        has_access, permitted = filter_tables_for_role(
            tenant_ctx,
            source_type="connection",
            source_id=summary.id,
            source_tables=base_permitted,
        )
        if not has_access or not permitted:
            write_audit_log(
                event_type="query_blocked",
                email=user.email,
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                actor_role=user.role,
                status="failure",
                detail=f"Role '{tenant_ctx.role_name if tenant_ctx else ''}' denied connection {summary.id}",
            )
            return JSONResponse(
                {"error": "Access denied: your department role does not have permission for this database."},
                status_code=403,
            )
        meta = CONNECTOR_BY_ID.get(summary.provider) or {}
        dialect = str(meta.get("dialect") or "postgres")
        schema_prompt = format_schema_for_prompt(
            summary.cached_schema,
            permitted,
            provider=summary.provider,
            dialect=dialect,
        )

        from services.ai_gateway import (
            commit_deferred_trial_unit,
            reset_ai_request_context,
            set_ai_request_context,
        )
        from services.billing_service import BillingBlockedError
        from services.sql_agent import get_tenant_agent_settings

        agent_cfg = (
            get_tenant_agent_settings(tenant_ctx.tenant_id, is_admin=True)
            if tenant_ctx is not None
            else {"enabled": False}
        )
        effective_max_rows = _effective_max_rows(tenant_ctx)
        ai_token = set_ai_request_context(
            tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            user_id=user.user_id,
            workspace_scope="tenant" if tenant_ctx else "solo",
            token_budget=int(agent_cfg.get("token_budget") or 8000) if agent_cfg.get("enabled") else None,
            defer_trial_unit=True,
        )
        try:
            if summary.provider in POSTGRES_WIRE_PROVIDERS and engine is not None:
                outcome = process_intelligent_question(
                    question,
                    lambda: engine,
                    schema_text=schema_prompt,
                    allowed_tables=frozenset(permitted),
                    dialect=dialect,
                    max_rows=effective_max_rows,
                    agent_config=agent_cfg,
                )
            elif summary.provider == "mongodb":
                from services.ai_gateway import invoke_ai_chat
                from services.ai_intelligence import compute_aggregate_summary_stats, _offline_aggregate_summary
                try:
                    sys_p = (
                        "You translate natural-language questions into read-only MongoDB JSON queries.\n"
                        f"{schema_prompt}\n"
                        'Reply with JSON only: {"collection": "...", "filter": {}, "limit": 50, "explanation": "..."}'
                        ' or {"collection": "...", "pipeline": [...], "explanation": "..."}. Never use $out or $merge.'
                    )
                    raw = invoke_ai_chat(sys_p, question, temperature=0.0)
                    import re as _re

                    m_json = _re.search(r"\{.*\}", raw, _re.DOTALL)
                    spec = json.loads(m_json.group(0) if m_json else raw)
                    df = execute_mongodb_readonly(
                        host=summary.host, port=summary.port, dbname=summary.dbname,
                        db_user=summary.db_user, password=secret, query_json=json.dumps(spec),
                        allowed_collections=frozenset(permitted), max_rows=effective_max_rows,
                    )
                    outcome = {
                        "status": "ok",
                        "language": "en",
                        "sql": json.dumps({k: v for k, v in spec.items() if k != "explanation"}, indent=2),
                        "explanation": str(spec.get("explanation") or "Read-only MongoDB query executed."),
                        "summary": _offline_aggregate_summary(compute_aggregate_summary_stats(df), "en"),
                        "df": df,
                    }
                except BillingBlockedError:
                    raise
                except Exception as exc:
                    logger.warning("MongoDB query failed: %s", exc.__class__.__name__)
                    outcome = {"status": "sql_error", "language": "en"}
            else:
                allowed_frozenset = frozenset(permitted)
                outcome = process_intelligent_question(
                    question,
                    lambda: None,
                    schema_text=schema_prompt,
                    allowed_tables=allowed_frozenset,
                    dialect=dialect,
                    executor_fn=lambda _eng, sql_q, _params, max_rows=effective_max_rows: execute_connector_readonly_query(
                        provider=summary.provider,
                        host=summary.host,
                        port=summary.port,
                        dbname=summary.dbname,
                        db_user=summary.db_user,
                        password=secret,
                        sslmode=summary.sslmode,
                        extra=extra,
                        sql=sql_q,
                        allowed_tables=allowed_frozenset,
                        max_rows=max_rows,
                    ),
                    max_rows=effective_max_rows,
                    agent_config=agent_cfg,
                )
            serialized = _apply_target_language(
                _serialize_outcome(outcome, row_cap=effective_max_rows),
                provider=summary.provider,
                target_lang=target_lang,
                question=question,
            )
            if summary.provider == "databricks":
                cat_name = summary.dbname or "hive_metastore"
                sch_name = str(extra.get("schema_name") or "default")
                if serialized.get("sql"):
                    serialized["sql"] = _qualify_databricks_sql(serialized["sql"], catalog=cat_name, schema_name=sch_name)
                for sub in (serialized.get("results") or []):
                    if sub.get("sql"):
                        sub["sql"] = _qualify_databricks_sql(sub["sql"], catalog=cat_name, schema_name=sch_name)
            if _outcome_gave_answer(serialized):
                commit_deferred_trial_unit()
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=exc.status_code)
        finally:
            reset_ai_request_context(ai_token)
        bg_task = None
        if serialized["status"] not in ("empty", "clarify"):
            total_rows = (
                sum(r["row_count"] for r in serialized["results"])
                if serialized["results"]
                else serialized["row_count"]
            )
            log_status = "ok" if serialized["status"] == "partial" else serialized["status"]
            def _log_conn_query() -> None:
                record_query_log(
                    workspace_type="customer_postgres",
                    status=log_status,
                    question=question,
                    generated_sql=_joined_result_sql(serialized),
                    row_count=total_rows,
                    error_code=log_status if log_status != "ok" else "",
                    user_id=user.user_id,
                    connection_id=summary.id,
                    tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                )
                write_audit_log(
                    event_type="query_blocked" if log_status == "blocked" else "query_allowed",
                    email=user.email,
                    user_id=user.user_id,
                    tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                    actor_role=user.role,
                    status="failure" if log_status == "blocked" else "success",
                    detail=f"Connection {summary.id} status={log_status} rows={total_rows}",
                )
            bg_task = BackgroundTask(_log_conn_query)
        return JSONResponse(serialized, background=bg_task)

    return await _run_in_pool(_worker)


def _execute_connection_manual_sql(
    summary: Any,
    engine: Any,
    secret: str,
    extra: dict[str, Any],
    raw_sql: str,
    permitted: list[str],
    *,
    max_rows: int = MAX_RETURNED_ROWS,
) -> tuple[dict[str, Any], str]:
    """Validate and execute user-edited read-only SQL/Mongo query on a connection."""
    allowed_frozenset = frozenset(permitted)
    meta = CONNECTOR_BY_ID.get(summary.provider) or {}
    label = str(meta.get("label") or meta.get("dialect") or "SQL")
    if summary.provider in POSTGRES_WIRE_PROVIDERS and engine is not None:
        df = execute_read_only_query(
            engine,
            raw_sql,
            allowed_tables=allowed_frozenset,
            max_rows=max_rows,
        )
    elif summary.provider == "mongodb":
        df = execute_mongodb_readonly(
            host=summary.host,
            port=summary.port,
            dbname=summary.dbname,
            db_user=summary.db_user,
            password=secret,
            query_json=raw_sql,
            allowed_collections=allowed_frozenset,
            max_rows=max_rows,
        )
        label = "MongoDB"
    else:
        df = execute_connector_readonly_query(
            provider=summary.provider,
            host=summary.host,
            port=summary.port,
            dbname=summary.dbname,
            db_user=summary.db_user,
            password=secret,
            sslmode=summary.sslmode,
            extra=extra,
            sql=raw_sql,
            allowed_tables=allowed_frozenset,
            max_rows=max_rows,
        )
    table = _serialize_dataframe(df)
    return {
        "status": "ok",
        "sql": raw_sql,
        "truncated": table["row_count"] >= max_rows,
        "row_cap": max_rows,
        "query_language_label": label,
        **table,
    }, label


async def api_connections_execute_sql(request: Request) -> JSONResponse:
    """Execute user-edited read-only SQL on a permitted connection without AI tokens."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="conn_sql")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if tenant_ctx is not None and not tenant_ctx.can_query:
        return JSONResponse({"error": "No access. Contact your admin."}, status_code=403)
    conn_id = request.path_params["conn_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_sql = str(body.get("sql") or "").strip()
    if not raw_sql:
        return JSONResponse({"error": "SQL query is required."}, status_code=400)

    def _worker():
        try:
            summary, engine, secret, extra = get_owned_connection_context(
                user_id=user.user_id,
                connection_id=conn_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            )
        except ConnectionServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        base_permitted = summary.selected_tables or list(summary.cached_schema.keys())
        has_access, permitted = filter_tables_for_role(
            tenant_ctx,
            source_type="connection",
            source_id=summary.id,
            source_tables=base_permitted,
        )
        if not has_access or not permitted:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="rbac_denied",
                user=user,
                tenant_ctx=tenant_ctx,
                connection_id=summary.id,
                source_label=f"Connection {summary.id}",
            )
            return JSONResponse(
                {"error": "Access denied: your department role does not have permission for this database."},
                status_code=403,
                background=bg_task,
            )
        try:
            payload, _label = _execute_connection_manual_sql(
                summary,
                engine,
                secret,
                extra,
                raw_sql,
                permitted,
                max_rows=_effective_max_rows(tenant_ctx),
            )
        except SQLValidationError as exc:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="sql_validation",
                user=user,
                tenant_ctx=tenant_ctx,
                connection_id=summary.id,
                source_label=f"Connection {summary.id}",
            )
            return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
        except ConnectorError as exc:
            is_to = _is_timeout_error(exc)
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="error",
                raw_sql=raw_sql,
                error_code="timeout" if is_to else exc.__class__.__name__,
                user=user,
                tenant_ctx=tenant_ctx,
                connection_id=summary.id,
                source_label=f"Connection {summary.id}",
            )
            return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
        except Exception as exc:
            is_to = _is_timeout_error(exc)
            logger.warning("Connection manual SQL failed (%s): %s", summary.provider, exc.__class__.__name__)
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="error",
                raw_sql=raw_sql,
                error_code="timeout" if is_to else exc.__class__.__name__,
                user=user,
                tenant_ctx=tenant_ctx,
                connection_id=summary.id,
                source_label=f"Connection {summary.id}",
            )
            return JSONResponse(
                {"error": "Query execution failed. Check column/table names and syntax."},
                status_code=400,
                background=bg_task,
            )
        bg_task = _manual_sql_log_task(
            workspace_type="customer_postgres",
            status="ok",
            raw_sql=raw_sql,
            row_count=payload.get("row_count", 0),
            user=user,
            tenant_ctx=tenant_ctx,
            connection_id=summary.id,
            source_label=f"Connection {summary.id}",
        )
        return JSONResponse(payload, background=bg_task)

    return await _run_in_pool(_worker)


async def api_datasets_list(request: Request) -> JSONResponse:
    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
        all_ds = list_user_datasets(owner_key)
        if tenant_ctx and not _can_manage_sources(tenant_ctx):
            perm_map = get_role_source_permission_map(tenant_ctx.role_id)
            filtered_ds = []
            for ds in all_ds:
                ok, role_tables = filter_tables_for_role(
                    tenant_ctx,
                    source_type="dataset",
                    source_id=ds["id"],
                    source_tables=ds.get("tables") or [],
                    perm_map=perm_map,
                )
                if ok:
                    ds_copy = dict(ds)
                    ds_copy["tables"] = role_tables
                    if isinstance(ds.get("cached_schema"), dict):
                        ds_copy["cached_schema"] = {t: cols for t, cols in ds["cached_schema"].items() if t in role_tables}
                    filtered_ds.append(ds_copy)
            return JSONResponse({"datasets": filtered_ds})
        return JSONResponse({"datasets": all_ds})

    return await _run_in_pool(_worker)


async def api_datasets_upload(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="ds_upload")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if not _can_manage_sources(tenant_ctx):
        return JSONResponse({"error": "Only Company Admins can upload datasets."}, status_code=403)
    owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    filename = str(body.get("filename") or "")
    dataset_name = str(body.get("name") or "")
    raw_b64 = str(body.get("content_base64") or "")
    if "," in raw_b64 and raw_b64.startswith("data:"):
        raw_b64 = raw_b64.split(",", 1)[1]

    def _worker():
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
            record = upload_user_dataset(owner_key, filename, raw_bytes, dataset_name=dataset_name)
            return JSONResponse({"dataset": record})
        except DatasetServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except Exception:
            return JSONResponse({"error": "Invalid uploaded file payload."}, status_code=400)

    return await _run_in_pool(_worker)


async def api_datasets_import_url(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="ds_url")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if not _can_manage_sources(tenant_ctx):
        return JSONResponse({"error": "Only Company Admins can import datasets."}, status_code=403)
    owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            record = import_url_dataset(
                owner_key,
                str(body.get("url") or ""),
                dataset_name=str(body.get("name") or ""),
            )
            return JSONResponse({"dataset": record})
        except DatasetServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_datasets_delete(request: Request) -> JSONResponse:
    dataset_id = request.path_params["dataset_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if not _can_manage_sources(tenant_ctx):
            return JSONResponse({"error": "Only Company Admins can delete datasets."}, status_code=403)
        owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
        deleted = delete_user_dataset(owner_key, dataset_id)
        return JSONResponse({"deleted": deleted}, status_code=200 if deleted else 404)

    return await _run_in_pool(_worker)


async def api_datasets_query(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="ds_query")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if tenant_ctx is not None and not tenant_ctx.can_query:
        await _run_in_pool(
            write_audit_log,
            event_type="query_blocked",
            email=user.email,
            user_id=user.user_id,
            tenant_id=tenant_ctx.tenant_id,
            actor_role=user.role,
            status="failure",
            detail="Role lacks query permission",
        )
        return JSONResponse({"error": "No access. Contact your admin."}, status_code=403)
    owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
    dataset_id = request.path_params["dataset_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    question = str(body.get("question") or "")
    requested_lang = str(body.get("target_language") or "")

    def _worker():
        try:
            target_lang = resolve_target_language("dataset", requested_lang)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        try:
            _ef, _sp, base_tables = get_owned_dataset_context(owner_key, dataset_id)
        except DatasetServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

        has_access, role_tables = filter_tables_for_role(
            tenant_ctx,
            source_type="dataset",
            source_id=dataset_id,
            source_tables=sorted(base_tables),
        )
        if not has_access or not role_tables:
            write_audit_log(
                event_type="query_blocked",
                email=user.email,
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                actor_role=user.role,
                status="failure",
                detail=f"Role '{tenant_ctx.role_name if tenant_ctx else ''}' denied dataset {dataset_id}",
            )
            return JSONResponse(
                {"error": "Access denied: your department role does not have permission for this dataset."},
                status_code=403,
            )
        engine_factory, schema_prompt, allowed_tables = get_owned_dataset_context(
            owner_key,
            dataset_id,
            allowed_tables_filter=set(role_tables),
        )

        allowed_frozenset = frozenset(allowed_tables)
        from services.ai_gateway import (
            commit_deferred_trial_unit,
            reset_ai_request_context,
            set_ai_request_context,
        )
        from services.billing_service import BillingBlockedError
        from services.sql_agent import get_tenant_agent_settings

        agent_cfg = (
            get_tenant_agent_settings(tenant_ctx.tenant_id, is_admin=True)
            if tenant_ctx is not None
            else {"enabled": False}
        )
        effective_max_rows = _effective_max_rows(tenant_ctx)
        ai_token = set_ai_request_context(
            tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
            user_id=user.user_id,
            workspace_scope="tenant" if tenant_ctx else "solo",
            token_budget=int(agent_cfg.get("token_budget") or 8000) if agent_cfg.get("enabled") else None,
            defer_trial_unit=True,
        )
        try:
            outcome = process_intelligent_question(
                question,
                engine_factory=engine_factory,
                schema_text=schema_prompt,
                allowed_tables=allowed_frozenset,
                dialect="sqlite",
                fallback_generator=lambda q: generate_sql_demo(q, schema_tables=allowed_frozenset),
                executor_fn=lambda eng, sql, params, max_rows=effective_max_rows: execute_readonly_sqlite_query(
                    eng, sql, params, allowed_tables=allowed_frozenset, max_rows=max_rows
                ),
                max_rows=effective_max_rows,
                agent_config=agent_cfg,
            )
            serialized = _apply_target_language(
                _serialize_outcome(outcome, row_cap=effective_max_rows),
                provider="dataset",
                target_lang=target_lang,
                question=question,
            )
            if _outcome_gave_answer(serialized):
                commit_deferred_trial_unit()
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=exc.status_code)
        finally:
            reset_ai_request_context(ai_token)
        bg_task = None
        if serialized["status"] not in ("empty", "clarify"):
            total_rows = (
                sum(r["row_count"] for r in serialized["results"])
                if serialized["results"]
                else serialized["row_count"]
            )
            log_status = "ok" if serialized["status"] == "partial" else serialized["status"]
            def _log_ds_query() -> None:
                record_query_log(
                    workspace_type="customer_postgres",
                    status=log_status,
                    question=question,
                    generated_sql=_joined_result_sql(serialized),
                    row_count=total_rows,
                    error_code=log_status if log_status != "ok" else "",
                    user_id=user.user_id,
                    connection_id=None,
                    tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                )
                write_audit_log(
                    event_type="query_blocked" if log_status == "blocked" else "query_allowed",
                    email=user.email,
                    user_id=user.user_id,
                    tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                    actor_role=user.role,
                    status="failure" if log_status == "blocked" else "success",
                    detail=f"Dataset {dataset_id} status={log_status} rows={total_rows}",
                )
            bg_task = BackgroundTask(_log_ds_query)
        return JSONResponse(serialized, background=bg_task)

    return await _run_in_pool(_worker)


def _execute_dataset_manual_sql(
    engine_factory: Any,
    raw_sql: str,
    role_tables: list[str],
    *,
    max_rows: int = MAX_RETURNED_ROWS,
) -> dict[str, Any]:
    """Validate and execute user-edited read-only SQLite SQL on an uploaded dataset."""
    allowed_frozenset = frozenset(role_tables)
    df = execute_readonly_sqlite_query(
        engine_factory(),
        raw_sql,
        None,
        allowed_tables=allowed_frozenset,
        max_rows=max_rows,
    )
    table = _serialize_dataframe(df)
    return {
        "status": "ok",
        "sql": raw_sql,
        "truncated": table["row_count"] >= max_rows,
        "row_cap": max_rows,
        "query_language_label": "SQLite",
        **table,
    }


async def api_datasets_execute_sql(request: Request) -> JSONResponse:
    """Execute user-edited read-only SQL on a permitted uploaded dataset without AI tokens."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="ds_sql")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if tenant_ctx is not None and not tenant_ctx.can_query:
        return JSONResponse({"error": "No access. Contact your admin."}, status_code=403)
    owner_key = tenant_ctx.tenant_id if tenant_ctx else user.user_id
    dataset_id = request.path_params["dataset_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_sql = str(body.get("sql") or "").strip()
    if not raw_sql:
        return JSONResponse({"error": "SQL query is required."}, status_code=400)

    def _worker():
        try:
            _ef, _sp, base_tables = get_owned_dataset_context(owner_key, dataset_id)
        except DatasetServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        has_access, role_tables = filter_tables_for_role(
            tenant_ctx,
            source_type="dataset",
            source_id=dataset_id,
            source_tables=sorted(base_tables),
        )
        if not has_access or not role_tables:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="rbac_denied",
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Dataset {dataset_id}",
            )
            return JSONResponse(
                {"error": "Access denied: your department role does not have permission for this dataset."},
                status_code=403,
                background=bg_task,
            )
        engine_factory, _sp2, _allowed = get_owned_dataset_context(
            owner_key,
            dataset_id,
            allowed_tables_filter=set(role_tables),
        )
        try:
            payload = _execute_dataset_manual_sql(
                engine_factory,
                raw_sql,
                role_tables,
                max_rows=_effective_max_rows(tenant_ctx),
            )
        except SQLValidationError as exc:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="sql_validation",
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Dataset {dataset_id}",
            )
            return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
        except Exception as exc:
            is_to = _is_timeout_error(exc)
            logger.warning("Dataset manual SQL failed: %s", exc.__class__.__name__)
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="error",
                raw_sql=raw_sql,
                error_code="timeout" if is_to else exc.__class__.__name__,
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Dataset {dataset_id}",
            )
            return JSONResponse(
                {"error": "Query execution failed. Check column/table names and syntax."},
                status_code=400,
                background=bg_task,
            )
        bg_task = _manual_sql_log_task(
            workspace_type="customer_postgres",
            status="ok",
            raw_sql=raw_sql,
            row_count=payload.get("row_count", 0),
            user=user,
            tenant_ctx=tenant_ctx,
            source_label=f"Dataset {dataset_id}",
        )
        return JSONResponse(payload, background=bg_task)

    return await _run_in_pool(_worker)


def _require_dashboard_editor(tenant_ctx: TenantContext | None) -> JSONResponse | None:
    """In company workspaces, only Company Admins can create/delete dashboards or widgets."""
    if tenant_ctx is not None and not tenant_ctx.is_admin:
        return JSONResponse({"error": "Company Admin privileges required to modify dashboards."}, status_code=403)
    return None


def _dashboard_error_status(exc: DashboardServiceError) -> int:
    return 404 if "not found" in str(exc).lower() else 400


async def api_dashboards_list(request: Request) -> JSONResponse:
    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        include_sql = tenant_ctx is None or tenant_ctx.can_query
        try:
            dashboards = list_dashboards(
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                include_sql=include_sql,
            )
        except Exception as exc:
            logger.warning("List dashboards failed: %s", exc.__class__.__name__)
            return JSONResponse(
                {"error": "Dashboards unavailable. Please try again later."},
                status_code=503,
            )
        if not include_sql:
            dashboards = [
                {
                    **d,
                    "widgets": [
                        {k: v for k, v in w.items() if k != "saved_sql"}
                        for w in (d.get("widgets") or [])
                    ],
                }
                for d in dashboards
            ]
        return JSONResponse({"dashboards": dashboards})

    return await _run_in_pool(_worker)


async def api_dashboards_create(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="dash_create")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    denied = _require_dashboard_editor(tenant_ctx)
    if denied is not None:
        return denied
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            dash = create_dashboard(
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                name=str(body.get("name") or ""),
            )
        except DashboardServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"dashboard": dash}, status_code=201)

    return await _run_in_pool(_worker)


async def api_dashboards_delete(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="dash_del")
    if limited is not None:
        return limited
    dashboard_id = request.path_params["dashboard_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        denied = _require_dashboard_editor(tenant_ctx)
        if denied is not None:
            return denied
        try:
            delete_dashboard(
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                dashboard_id=dashboard_id,
            )
        except DashboardServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=_dashboard_error_status(exc))
        return JSONResponse({"status": "ok"})

    return await _run_in_pool(_worker)


async def api_dashboards_add_widget(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="dash_add_w")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        tenant_ctx = _resolve_tenant_ctx(user, request)
        return user, tenant_ctx

    try:
        user, tenant_ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    denied = _require_dashboard_editor(tenant_ctx)
    if denied is not None:
        return denied
    dashboard_id = request.path_params["dashboard_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        source_type = str(body.get("source_type") or "").strip()
        source_id = str(body.get("source_id") or "").strip()
        tenant_id = tenant_ctx.tenant_id if tenant_ctx else None
        if source_type == "connection":
            if not source_id:
                return JSONResponse({"error": "Widget source_id is required."}, status_code=400)
            try:
                summary, _engine, _secret, _extra = get_owned_connection_context(
                    user_id=user.user_id,
                    connection_id=source_id,
                    tenant_id=tenant_id,
                )
            except ConnectionServiceError as exc:
                return JSONResponse({"error": str(exc)}, status_code=404)
            base_permitted = summary.selected_tables or list(summary.cached_schema.keys())
            has_access, permitted = filter_tables_for_role(
                tenant_ctx,
                source_type="connection",
                source_id=summary.id,
                source_tables=base_permitted,
            )
            if not has_access or not permitted:
                return JSONResponse({"error": "Access denied for your role on this data source."}, status_code=403)
        elif source_type == "dataset":
            if not source_id:
                return JSONResponse({"error": "Widget source_id is required."}, status_code=400)
            owner_key = tenant_id if tenant_id else user.user_id
            try:
                _ef, _sp, base_tables = get_owned_dataset_context(owner_key, source_id)
            except DatasetServiceError as exc:
                return JSONResponse({"error": str(exc)}, status_code=404)
            has_access, role_tables = filter_tables_for_role(
                tenant_ctx,
                source_type="dataset",
                source_id=source_id,
                source_tables=sorted(base_tables),
            )
            if not has_access or not role_tables:
                return JSONResponse({"error": "Access denied for your role on this dataset."}, status_code=403)
        try:
            widget = add_dashboard_widget(
                user_id=user.user_id,
                tenant_id=tenant_id,
                dashboard_id=dashboard_id,
                title=str(body.get("title") or ""),
                source_type=source_type,
                source_id=source_id,
                saved_sql=str(body.get("saved_sql") or ""),
                viz_type=str(body.get("viz_type") or "table"),
                viz_config=body.get("viz_config") if isinstance(body.get("viz_config"), dict) else {},
            )
        except (DashboardServiceError, SQLValidationError) as exc:
            status_code = _dashboard_error_status(exc) if isinstance(exc, DashboardServiceError) else 400
            return JSONResponse({"error": str(exc)}, status_code=status_code)
        return JSONResponse({"widget": widget}, status_code=201)

    return await _run_in_pool(_worker)


async def api_dashboards_delete_widget(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="dash_del_w")
    if limited is not None:
        return limited
    widget_id = request.path_params["widget_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        denied = _require_dashboard_editor(tenant_ctx)
        if denied is not None:
            return denied
        try:
            delete_dashboard_widget(
                user_id=user.user_id,
                tenant_id=tenant_ctx.tenant_id if tenant_ctx else None,
                widget_id=widget_id,
            )
        except DashboardServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=_dashboard_error_status(exc))
        return JSONResponse({"status": "ok"})

    return await _run_in_pool(_worker)


async def api_dashboards_refresh_widget(request: Request) -> JSONResponse:
    """Re-run a pinned widget's saved SQL for the current viewer with full RBAC + AST (0 AI tokens)."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="dash_refresh")
    if limited is not None:
        return limited
    widget_id = request.path_params["widget_id"]

    def _worker():
        try:
            user = _require_verified_user(request)
            tenant_ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if tenant_ctx is not None and not tenant_ctx.can_query:
            return JSONResponse({"error": "No access. Contact your admin."}, status_code=403)
        tenant_id = tenant_ctx.tenant_id if tenant_ctx else None
        try:
            widget = get_dashboard_widget(
                user_id=user.user_id,
                tenant_id=tenant_id,
                widget_id=widget_id,
            )
        except DashboardServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

        source_type = widget["source_type"]
        source_id = widget["source_id"]
        raw_sql = widget["saved_sql"]

        if source_type == "connection":
            try:
                summary, engine, secret, extra = get_owned_connection_context(
                    user_id=user.user_id,
                    connection_id=source_id,
                    tenant_id=tenant_id,
                )
            except ConnectionServiceError as exc:
                return JSONResponse({"error": str(exc)}, status_code=404)
            base_permitted = summary.selected_tables or list(summary.cached_schema.keys())
            has_access, permitted = filter_tables_for_role(
                tenant_ctx,
                source_type="connection",
                source_id=summary.id,
                source_tables=base_permitted,
            )
            if not has_access or not permitted:
                bg_task = _manual_sql_log_task(
                    workspace_type="customer_postgres",
                    status="blocked",
                    raw_sql=raw_sql,
                    error_code="rbac_denied",
                    user=user,
                    tenant_ctx=tenant_ctx,
                    connection_id=source_id,
                    source_label=f"Widget {widget_id}",
                )
                return JSONResponse(
                    {"error": "Access denied for your role on this data source."},
                    status_code=403,
                    background=bg_task,
                )
            try:
                payload, _label = _execute_connection_manual_sql(
                    summary,
                    engine,
                    secret,
                    extra,
                    raw_sql,
                    permitted,
                    max_rows=_effective_max_rows(tenant_ctx),
                )
            except (SQLValidationError, ConnectorError) as exc:
                is_sql_err = isinstance(exc, SQLValidationError)
                bg_task = _manual_sql_log_task(
                    workspace_type="customer_postgres",
                    status="blocked" if is_sql_err else "error",
                    raw_sql=raw_sql,
                    error_code="sql_validation" if is_sql_err else exc.__class__.__name__,
                    user=user,
                    tenant_ctx=tenant_ctx,
                    connection_id=source_id,
                    source_label=f"Widget {widget_id}",
                )
                return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
            except Exception as exc:
                is_to = _is_timeout_error(exc)
                logger.warning("Dashboard widget refresh failed (%s): %s", summary.provider, exc.__class__.__name__)
                bg_task = _manual_sql_log_task(
                    workspace_type="customer_postgres",
                    status="error",
                    raw_sql=raw_sql,
                    error_code="timeout" if is_to else exc.__class__.__name__,
                    user=user,
                    tenant_ctx=tenant_ctx,
                    connection_id=source_id,
                    source_label=f"Widget {widget_id}",
                )
                return JSONResponse({"error": "Widget query failed."}, status_code=400, background=bg_task)
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="ok",
                raw_sql=raw_sql,
                row_count=payload.get("row_count", 0),
                user=user,
                tenant_ctx=tenant_ctx,
                connection_id=source_id,
                source_label=f"Widget {widget_id}",
            )
            return JSONResponse(payload, background=bg_task)

        owner_key = tenant_id if tenant_id else user.user_id
        try:
            _ef, _sp, base_tables = get_owned_dataset_context(owner_key, source_id)
        except DatasetServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        has_access, role_tables = filter_tables_for_role(
            tenant_ctx,
            source_type="dataset",
            source_id=source_id,
            source_tables=sorted(base_tables),
        )
        if not has_access or not role_tables:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="rbac_denied",
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Widget {widget_id}",
            )
            return JSONResponse(
                {"error": "Access denied for your role on this dataset."},
                status_code=403,
                background=bg_task,
            )
        engine_factory, _sp2, _allowed = get_owned_dataset_context(
            owner_key,
            source_id,
            allowed_tables_filter=set(role_tables),
        )
        try:
            payload = _execute_dataset_manual_sql(
                engine_factory,
                raw_sql,
                role_tables,
                max_rows=_effective_max_rows(tenant_ctx),
            )
        except SQLValidationError as exc:
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="blocked",
                raw_sql=raw_sql,
                error_code="sql_validation",
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Widget {widget_id}",
            )
            return JSONResponse({"error": str(exc)}, status_code=400, background=bg_task)
        except Exception as exc:
            is_to = _is_timeout_error(exc)
            logger.warning("Dashboard dataset widget refresh failed: %s", exc.__class__.__name__)
            bg_task = _manual_sql_log_task(
                workspace_type="customer_postgres",
                status="error",
                raw_sql=raw_sql,
                error_code="timeout" if is_to else exc.__class__.__name__,
                user=user,
                tenant_ctx=tenant_ctx,
                source_label=f"Widget {widget_id}",
            )
            return JSONResponse({"error": "Widget query failed."}, status_code=400, background=bg_task)
        bg_task = _manual_sql_log_task(
            workspace_type="customer_postgres",
            status="ok",
            raw_sql=raw_sql,
            row_count=payload.get("row_count", 0),
            user=user,
            tenant_ctx=tenant_ctx,
            source_label=f"Widget {widget_id}",
        )
        return JSONResponse(payload, background=bg_task)

    return await _run_in_pool(_worker)


def _require_tenant_admin(request: Request) -> tuple[AuthenticatedUser, TenantContext]:
    user = _require_verified_user(request)
    ctx = _resolve_tenant_ctx(user, request)
    if ctx is None or not ctx.is_admin:
        raise TenantAccessError("Company Admin privileges required.")
    return user, ctx


async def api_tenant_create(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_create")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            ctx = create_tenant_with_admin(
                user_id=user.user_id,
                company_name=str(body.get("company_name") or ""),
                company_slug=str(body.get("company_slug") or ""),
            )
            return _set_session_cookies(
                JSONResponse({"tenant": ctx.to_dict()}, status_code=201),
                user,
                request,
                company_slug=ctx.tenant_slug,
            )
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_join(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_join")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            ctx = join_tenant_with_invite(
                user_id=user.user_id,
                email=user.email,
                company_slug=str(body.get("company_slug") or ""),
                invite_code=str(body.get("invite_code") or ""),
            )
            return _set_session_cookies(
                JSONResponse({"tenant": ctx.to_dict()}),
                user,
                request,
                company_slug=ctx.tenant_slug,
            )
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_overview(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_overview")
    if limited is not None:
        return limited

    def _worker():
        try:
            user, ctx = _require_tenant_admin(request)
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except TenantAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        overview = list_tenant_overview(ctx.tenant_id)
        conns = list_user_connections(user.user_id, tenant_id=ctx.tenant_id)
        datasets = list_user_datasets(ctx.tenant_id)
        overview["tenant"] = ctx.to_dict()
        overview["sources"] = [
            {
                "source_type": "connection",
                "source_id": c.id,
                "name": f"{c.name} ({c.provider})",
                "tables": c.selected_tables or list((c.cached_schema or {}).keys()),
            }
            for c in conns
        ] + [
            {
                "source_type": "dataset",
                "source_id": d["id"],
                "name": f"{d['name']} ({str(d.get('source_type') or 'file').upper()})",
                "tables": d.get("tables") or [],
            }
            for d in datasets
        ]
        return JSONResponse(overview)

    return await _run_in_pool(_worker)


async def api_tenant_role_create(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_role_create")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            role = create_tenant_role(
                tenant_id=ctx.tenant_id,
                name=str(body.get("name") or ""),
                description=str(body.get("description") or ""),
                can_manage_sources=bool(body.get("can_manage_sources", False)),
                can_query=bool(body.get("can_query", True)),
                can_export=bool(body.get("can_export", True)),
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"role": role}, status_code=201)
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_role_update(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_role_update")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    role_id = request.path_params["role_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            role = update_tenant_role(
                tenant_id=ctx.tenant_id,
                role_id=role_id,
                name=str(body["name"]) if "name" in body else None,
                description=str(body["description"]) if "description" in body else None,
                can_manage_sources=bool(body["can_manage_sources"]) if "can_manage_sources" in body else None,
                can_query=bool(body["can_query"]) if "can_query" in body else None,
                can_export=bool(body["can_export"]) if "can_export" in body else None,
                is_admin=bool(body["is_admin"]) if "is_admin" in body else None,
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"role": role})
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_role_delete(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_role_delete")
    if limited is not None:
        return limited
    role_id = request.path_params["role_id"]

    def _worker():
        try:
            user, ctx = _require_tenant_admin(request)
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except TenantAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        try:
            delete_tenant_role(
                tenant_id=ctx.tenant_id,
                role_id=role_id,
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"status": "ok"})
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_permission_set(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_permission_set")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            row = set_role_source_permission(
                tenant_id=ctx.tenant_id,
                role_id=str(body.get("role_id") or ""),
                source_type=str(body.get("source_type") or ""),
                source_id=str(body.get("source_id") or ""),
                allow_all_tables=bool(body.get("allow_all_tables", False)),
                allowed_tables=list(body.get("allowed_tables") or []),
                grant_access=bool(body.get("grant_access", True)),
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"permission": row})
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_invite_create(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_invite")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            inv = create_tenant_invite(
                tenant_id=ctx.tenant_id,
                role_id=str(body.get("role_id") or ""),
                created_by=user.user_id,
                email=str(body.get("email") or ""),
                actor_email=user.email,
            )
            return JSONResponse({"invite": inv}, status_code=201)
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_member_provision(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_member_provision")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            member = provision_company_member(
                tenant_id=ctx.tenant_id,
                role_id=str(body.get("role_id") or ""),
                email=str(body.get("email") or ""),
                full_name=str(body.get("full_name") or ""),
                password=str(body.get("password") or ""),
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"member": member}, status_code=201)
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_member_role(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_member_role")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    target_user_id = request.path_params["user_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            update_member_role(
                tenant_id=ctx.tenant_id,
                target_user_id=target_user_id,
                role_id=str(body.get("role_id") or ""),
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"status": "ok"})
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_member_active(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_member_active")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    target_user_id = request.path_params["user_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    raw_active = body.get("is_active")
    if not isinstance(raw_active, bool):
        return JSONResponse({"error": "is_active must be a boolean."}, status_code=400)

    def _worker():
        try:
            toggle_member_active(
                tenant_id=ctx.tenant_id,
                target_user_id=target_user_id,
                is_active=raw_active,
                actor_user_id=user.user_id,
                actor_email=user.email,
            )
            return JSONResponse({"status": "ok"})
        except TenantServiceError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_agent_get(request: Request) -> JSONResponse:
    """Return SQL agent configuration (full for Company Admin, enabled flag for members)."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_agent_get")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        from services.sql_agent import get_tenant_agent_settings

        return JSONResponse(
            get_tenant_agent_settings(
                ctx.tenant_id if ctx else None,
                is_admin=bool(ctx and ctx.is_admin),
            )
        )

    return await _run_in_pool(_worker)


async def api_tenant_agent_update(request: Request) -> JSONResponse:
    """Admin-only update of tenant SQL Planning & Verification Agent settings."""
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_agent_update")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON request body."}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "JSON request body must be an object."}, status_code=400)

    def _worker():
        from services.sql_agent import (
            AgentAccessError,
            AgentValidationError,
            update_tenant_agent_settings,
        )

        try:
            settings = update_tenant_agent_settings(
                ctx.tenant_id,
                user_id=user.user_id,
                user_email=user.email,
                role_name=ctx.role_name,
                is_admin=ctx.is_admin,
                enabled=body.get("enabled"),
                max_review_attempts=body.get("max_review_attempts"),
                max_tool_calls=body.get("max_tool_calls"),
                token_budget=body.get("token_budget"),
            )
            return JSONResponse(settings)
        except AgentAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (AgentValidationError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_billing_get(request: Request) -> JSONResponse:
    """Return billing summary (full for Company Admin, safe quota line for members/solo)."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_billing_get")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        from services.billing_service import BillingBlockedError, get_tenant_billing_summary

        try:
            return JSONResponse(
                get_tenant_billing_summary(
                    ctx.tenant_id if ctx else None,
                    user_id=user.user_id,
                    is_admin=bool(ctx and ctx.is_admin),
                )
            )
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=503)

    return await _run_in_pool(_worker)


async def api_tenant_billing_update(request: Request) -> JSONResponse:
    """Admin-only update of billing_mode, monthly_spend_limit_minor, and fallback toggle."""
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_billing_update")
    if limited is not None:
        return limited
    try:
        user, ctx = await _run_in_pool(_require_tenant_admin, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except TenantAccessError as exc:
        return JSONResponse({"error": str(exc)}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        from services.billing_service import (
            BillingAccessError,
            BillingBlockedError,
            BillingValidationError,
            update_tenant_billing_settings,
        )

        try:
            limit_arg = body["monthly_spend_limit_minor"] if "monthly_spend_limit_minor" in body else ...
            summary = update_tenant_billing_settings(
                ctx.tenant_id,
                user_id=user.user_id,
                user_email=user.email,
                role_name=ctx.role_name,
                is_admin=ctx.is_admin,
                billing_mode=body.get("billing_mode"),
                monthly_spend_limit_minor=limit_arg,
                allow_platform_fallback=body.get("allow_platform_fallback"),
            )
            return JSONResponse(summary)
        except BillingBlockedError as exc:
            return JSONResponse({"error": exc.safe_message, "code": exc.code}, status_code=503)
        except BillingAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (BillingValidationError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_ai_status(request: Request) -> JSONResponse:
    """Non-secret active AI mode/provider status for any authenticated workspace member."""
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_ai_status")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        from services.ai_key_service import get_tenant_ai_display_status

        return JSONResponse(get_tenant_ai_display_status(ctx.tenant_id if ctx else None))

    return await _run_in_pool(_worker)


async def api_tenant_ai_providers(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_ai_providers")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if ctx is not None and not ctx.is_admin:
            return JSONResponse({"error": "Only Company Admins can manage tenant AI provider keys."}, status_code=403)
        from services.ai_providers import list_supported_providers

        return JSONResponse({"providers": list_supported_providers()})

    return await _run_in_pool(_worker)


async def api_tenant_ai_key_get(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="tenant_ai_key_get")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if ctx is not None and not ctx.is_admin:
            return JSONResponse({"error": "Only Company Admins can manage tenant AI provider keys."}, status_code=403)
        from services.ai_key_service import (
            AIKeyAccessError,
            AIKeyValidationError,
            get_tenant_ai_key_status,
            get_user_ai_key_status,
        )

        try:
            if ctx is not None:
                status = get_tenant_ai_key_status(ctx.tenant_id, is_admin=ctx.is_admin)
            else:
                status = get_user_ai_key_status(user.user_id)
            return JSONResponse(status)
        except AIKeyAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except AIKeyValidationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_tenant_ai_key_set(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_ai_key_set")
    if limited is not None:
        return limited

    def _auth():
        user = _require_verified_user(request)
        ctx = _resolve_tenant_ctx(user, request)
        return user, ctx

    try:
        user, ctx = await _run_in_pool(_auth)
    except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    if ctx is not None and not ctx.is_admin:
        return JSONResponse({"error": "Only Company Admins can manage tenant AI provider keys."}, status_code=403)
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        from services.ai_key_crypto import AIKeyCryptoError
        from services.ai_key_service import (
            AIKeyAccessError,
            AIKeyValidationError,
            set_tenant_ai_key,
            set_user_ai_key,
        )

        try:
            if ctx is not None:
                status = set_tenant_ai_key(
                    ctx.tenant_id,
                    user_id=user.user_id,
                    user_email=user.email,
                    role_name=ctx.role_name,
                    is_admin=ctx.is_admin,
                    provider=str(body.get("provider") or ""),
                    api_key=str(body.get("api_key") or ""),
                    model_override=str(body.get("model_override") or ""),
                    base_url=str(body.get("base_url") or ""),
                )
            else:
                status = set_user_ai_key(
                    user.user_id,
                    user_email=user.email,
                    provider=str(body.get("provider") or ""),
                    api_key=str(body.get("api_key") or ""),
                    model_override=str(body.get("model_override") or ""),
                    base_url=str(body.get("base_url") or ""),
                )
            return JSONResponse(status)
        except AIKeyAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (AIKeyValidationError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except AIKeyCryptoError as exc:
            return JSONResponse({"error": str(exc)}, status_code=500)

    return await _run_in_pool(_worker)


async def api_tenant_ai_key_delete(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="tenant_ai_key_delete")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
            ctx = _resolve_tenant_ctx(user, request)
        except (AuthenticationError, SupabaseConfigError, TenantAccessError, TenantServiceError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        if ctx is not None and not ctx.is_admin:
            return JSONResponse({"error": "Only Company Admins can manage tenant AI provider keys."}, status_code=403)
        from services.ai_key_service import (
            AIKeyAccessError,
            AIKeyValidationError,
            delete_tenant_ai_key,
            delete_user_ai_key,
        )

        try:
            if ctx is not None:
                status = delete_tenant_ai_key(
                    ctx.tenant_id,
                    user_id=user.user_id,
                    user_email=user.email,
                    role_name=ctx.role_name,
                    is_admin=ctx.is_admin,
                )
            else:
                status = delete_user_ai_key(
                    user.user_id,
                    user_email=user.email,
                )
            return JSONResponse(status)
        except AIKeyAccessError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except AIKeyValidationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_admin_overview(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_QUERY_RATE_LIMITER, request, scope="admin_overview")
    if limited is not None:
        return limited

    def _worker():
        try:
            user = _require_verified_user(request)
        except (AuthenticationError, SupabaseConfigError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        try:
            overview = get_admin_overview(user.access_token, refresh_token=user.refresh_token)
            return JSONResponse(
                {
                    "metrics": overview["metrics"],
                    "users": overview["users"],
                    "connections": overview["connections"],
                    "audit_logs": overview["audit_logs"],
                    "query_logs": overview["query_logs"],
                }
            )
        except AdminAuthenticationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except AdminAuthorizationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except Exception as exc:
            logger.exception("Admin overview error")
            return JSONResponse({"error": "Could not load admin overview."}, status_code=500)

    return await _run_in_pool(_worker)


async def api_admin_user_active(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="admin_user_active")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    target_id = request.path_params["user_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err
    if "is_active" not in body or not isinstance(body["is_active"], bool):
        return JSONResponse({"error": "is_active must be an explicit boolean."}, status_code=400)

    def _worker():
        try:
            admin_set_user_active(user.access_token, target_id, body["is_active"], refresh_token=user.refresh_token)
            return JSONResponse({"status": "ok"})
        except AdminAuthenticationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except AdminAuthorizationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


async def api_admin_user_role(request: Request) -> JSONResponse:
    limited = _rate_limit_response(_MUTATION_RATE_LIMITER, request, scope="admin_user_role")
    if limited is not None:
        return limited
    try:
        user = await _run_in_pool(_require_verified_user, request)
    except (AuthenticationError, SupabaseConfigError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    target_id = request.path_params["user_id"]
    body, err = await _read_json_object(request)
    if err is not None:
        return err

    def _worker():
        try:
            admin_set_user_role(user.access_token, target_id, str(body.get("role") or ""), refresh_token=user.refresh_token)
            return JSONResponse({"status": "ok"})
        except AdminAuthenticationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except AdminAuthorizationError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    return await _run_in_pool(_worker)


routes = [
    Route("/", page_landing, methods=["GET"]),
    Route("/login", page_login, methods=["GET"]),
    Route("/reset-password", page_reset_password, methods=["GET"]),
    Route("/confirm-email", page_confirm_email, methods=["GET"]),
    Route("/workspace", page_workspace, methods=["GET"]),
    Route("/app", page_app, methods=["GET"]),
    Route("/privacy", page_privacy, methods=["GET"]),
    Route("/terms", page_terms, methods=["GET"]),
    Route("/cookies", page_cookies, methods=["GET"]),
    Route("/robots.txt", page_robots_txt, methods=["GET"]),
    Route("/sitemap.xml", page_sitemap_xml, methods=["GET"]),
    Route("/assets/mascot.png", asset_mascot, methods=["GET"]),
    Route("/api/health", api_health, methods=["GET"]),
    Route("/api/export/excel", api_export_excel, methods=["POST"]),
    Route("/api/export/pdf", api_export_pdf, methods=["POST"]),
    Route("/api/demo/query", api_demo_query, methods=["POST"]),
    Route("/api/auth/signup", api_auth_signup, methods=["POST"]),
    Route("/api/auth/login", api_auth_login, methods=["POST"]),
    Route("/api/auth/logout", api_auth_logout, methods=["POST"]),
    Route("/api/auth/reset-password", api_auth_reset, methods=["POST"]),
    Route("/api/auth/reset-password/confirm", api_auth_reset_confirm, methods=["POST"]),
    Route("/api/auth/update-password", api_auth_update_password, methods=["POST"]),
    Route("/api/auth/account", api_auth_delete_account, methods=["DELETE"]),
    Route("/api/auth/me", api_auth_me, methods=["GET"]),
    Route("/api/auth/session", api_auth_session, methods=["POST"]),
    Route("/api/auth/oauth/exchange", api_auth_oauth_exchange, methods=["POST"]),
    Route("/api/auth/oauth/{provider}", api_auth_oauth_start, methods=["GET"]),
    Route("/api/workspace/history", api_workspace_history, methods=["GET"]),
    Route("/api/workspace/presentation/query", api_presentation_query, methods=["POST"]),
    Route("/api/workspace/presentation/execute-sql", api_presentation_execute_sql, methods=["POST"]),
    Route("/api/connectors", api_connectors_catalog, methods=["GET"]),
    Route("/api/connections", api_connections_list, methods=["GET"]),
    Route("/api/connections/test", api_connections_test, methods=["POST"]),
    Route("/api/connections", api_connections_create, methods=["POST"]),
    Route("/api/connections/{conn_id}/tables", api_connections_update_tables, methods=["PUT"]),
    Route("/api/connections/{conn_id}/refresh", api_connections_refresh, methods=["POST"]),
    Route("/api/connections/{conn_id}", api_connections_delete, methods=["DELETE"]),
    Route("/api/connections/{conn_id}/query", api_connections_query, methods=["POST"]),
    Route("/api/connections/{conn_id}/execute-sql", api_connections_execute_sql, methods=["POST"]),
    Route("/api/datasets", api_datasets_list, methods=["GET"]),
    Route("/api/datasets/upload", api_datasets_upload, methods=["POST"]),
    Route("/api/datasets/import-url", api_datasets_import_url, methods=["POST"]),
    Route("/api/datasets/{dataset_id}", api_datasets_delete, methods=["DELETE"]),
    Route("/api/datasets/{dataset_id}/query", api_datasets_query, methods=["POST"]),
    Route("/api/datasets/{dataset_id}/execute-sql", api_datasets_execute_sql, methods=["POST"]),
    Route("/api/dashboards", api_dashboards_list, methods=["GET"]),
    Route("/api/dashboards", api_dashboards_create, methods=["POST"]),
    Route("/api/dashboards/{dashboard_id}", api_dashboards_delete, methods=["DELETE"]),
    Route("/api/dashboards/{dashboard_id}/widgets", api_dashboards_add_widget, methods=["POST"]),
    Route("/api/dashboards/widgets/{widget_id}", api_dashboards_delete_widget, methods=["DELETE"]),
    Route("/api/dashboards/widgets/{widget_id}/refresh", api_dashboards_refresh_widget, methods=["POST"]),
    Route("/api/tenant/create", api_tenant_create, methods=["POST"]),
    Route("/api/tenant/join", api_tenant_join, methods=["POST"]),
    Route("/api/tenant/overview", api_tenant_overview, methods=["GET"]),
    Route("/api/tenant/roles", api_tenant_role_create, methods=["POST"]),
    Route("/api/tenant/roles/{role_id}", api_tenant_role_update, methods=["PUT", "PATCH"]),
    Route("/api/tenant/roles/{role_id}", api_tenant_role_delete, methods=["DELETE"]),
    Route("/api/tenant/permissions", api_tenant_permission_set, methods=["PUT"]),
    Route("/api/tenant/invites", api_tenant_invite_create, methods=["POST"]),
    Route("/api/tenant/members", api_tenant_member_provision, methods=["POST"]),
    Route("/api/tenant/members/{user_id}/role", api_tenant_member_role, methods=["POST"]),
    Route("/api/tenant/members/{user_id}/active", api_tenant_member_active, methods=["POST"]),
    Route("/api/tenant/agent", api_tenant_agent_get, methods=["GET"]),
    Route("/api/tenant/agent", api_tenant_agent_update, methods=["PUT"]),
    Route("/api/tenant/billing", api_tenant_billing_get, methods=["GET"]),
    Route("/api/tenant/billing", api_tenant_billing_update, methods=["PUT"]),
    Route("/api/tenant/ai-status", api_tenant_ai_status, methods=["GET"]),
    Route("/api/tenant/ai-providers", api_tenant_ai_providers, methods=["GET"]),
    Route("/api/tenant/ai-key", api_tenant_ai_key_get, methods=["GET"]),
    Route("/api/tenant/ai-key", api_tenant_ai_key_set, methods=["POST"]),
    Route("/api/tenant/ai-key", api_tenant_ai_key_delete, methods=["DELETE"]),
    Route("/api/admin/overview", api_admin_overview, methods=["GET"]),
    Route("/api/admin/users/{user_id}/active", api_admin_user_active, methods=["POST"]),
    Route("/api/admin/users/{user_id}/role", api_admin_user_role, methods=["POST"]),
]

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_csrf_origin_valid(request: Request) -> bool:
    """Verify Origin/Referer matches the target host on state-changing API requests."""
    if request.method not in _STATE_CHANGING_METHODS:
        return True
    if not request.url.path.startswith("/api/"):
        return True

    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()
    candidate = origin or referer
    if not candidate:
        if request.cookies.get("nl2sql_access_token"):
            # Cookie-authenticated state changes without Origin/Referer must include X-Requested-With.
            return (request.headers.get("x-requested-with") or "").strip().lower() == "fetch"
        return True

    parsed = urlparse(candidate)
    candidate_scheme = (parsed.scheme or "").lower()
    candidate_host = (parsed.netloc or "").lower()
    if not candidate_scheme or not candidate_host:
        return False

    app_base = (get_setting("APP_BASE_URL") or "").strip()
    app_parsed = urlparse(app_base) if app_base else None
    app_scheme = (app_parsed.scheme or "").lower() if app_parsed else ""
    app_host = (app_parsed.netloc or "").lower() if app_parsed else ""

    trusted_hosts = {
        (request.headers.get("host") or "").strip().lower(),
        (request.url.netloc or "").strip().lower(),
        app_host,
    }
    trusted_hosts.discard("")

    # Only honor X-Forwarded-Host when it matches an already-trusted host.
    xfh = (request.headers.get("x-forwarded-host") or "").split(",", 1)[0].strip().lower()
    if xfh and xfh in trusted_hosts:
        trusted_hosts.add(xfh)

    expected_scheme = "https" if _is_https_request(request) else (request.url.scheme or "").strip().lower()
    expected_origins = {(expected_scheme, host) for host in trusted_hosts if expected_scheme}
    if app_scheme and app_host:
        expected_origins.add((app_scheme, app_host))

    return (candidate_scheme, candidate_host) in expected_origins


def _apply_security_headers(response: Response, request: Request, csp_nonce: str) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{csp_nonce}'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "media-src 'self' https://d8j0ntlcm91z4.cloudfront.net; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'",
    )
    if _is_https_request(request):
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        import secrets as _secrets

        csp_nonce = _secrets.token_urlsafe(16)
        request.state.csp_nonce = csp_nonce
        if not _is_csrf_origin_valid(request):
            return _apply_security_headers(
                JSONResponse(
                    {"error": "Cross-origin request blocked by CSRF protection."},
                    status_code=403,
                ),
                request,
                csp_nonce,
            )
        if request.method in _STATE_CHANGING_METHODS and request.url.path.startswith("/api/"):
            # Avoid buffering up to 22 MB for unauthenticated dataset upload requests.
            if request.url.path == "/api/datasets/upload":
                access_token, _ = _extract_bearer_tokens(request)
                if not access_token:
                    return _apply_security_headers(
                        JSONResponse({"error": "Authentication required. Please sign in."}, status_code=401),
                        request,
                        csp_nonce,
                    )
                max_bytes = 22 * 1024 * 1024
            elif request.url.path == "/api/export/pdf":
                max_bytes = 2 * 1024 * 1024
            else:
                max_bytes = 512 * 1024
            raw_len = (request.headers.get("content-length") or "").strip()
            if raw_len.isdigit() and int(raw_len) > max_bytes:
                return _apply_security_headers(
                    JSONResponse({"error": "Request payload too large."}, status_code=413),
                    request,
                    csp_nonce,
                )
            # Enforce size limit on chunked streams too (no Content-Length header).
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_bytes:
                    return _apply_security_headers(
                        JSONResponse({"error": "Request payload too large."}, status_code=413),
                        request,
                        csp_nonce,
                    )
                chunks.append(chunk)
            request._body = b"".join(chunks)
        response = await call_next(request)
        refreshed_user = getattr(request.state, "_refreshed_auth_user", None)
        # Skip if the route already set or cleared auth cookies (e.g. /api/auth/me, logout, tenant switch).
        if refreshed_user is not None and not _response_sets_auth_cookies(response):
            existing_slug = (request.cookies.get("nl2sql_company_slug") or "").strip() or None
            _set_session_cookies(response, refreshed_user, request, company_slug=existing_slug)
        return _apply_security_headers(response, request, csp_nonce)


async def server_error_handler(request: Request, exc: Exception) -> Response:
    logger.exception("Unhandled server error on %s", request.url.path)
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": "An internal error occurred."}, status_code=500)
    return HTMLResponse("<h1>500 — Internal Server Error</h1>", status_code=500)


app = Starlette(routes=routes, exception_handlers={404: page_not_found, 500: server_error_handler})
app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(SecurityHeadersMiddleware)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
