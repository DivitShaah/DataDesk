"""Block 2 UI – Authenticated User Workspace & Presentation Demo."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import streamlit as st
from sqlalchemy.engine import Engine

from services.auth_service import (
    AuthenticatedUser,
    AuthenticationError,
    login,
    logout,
    record_query_log,
    request_password_reset,
    sign_up,
)
from services.config import get_setting, is_supabase_admin_configured, is_supabase_auth_configured
from services.connection_service import (
    ConnectionServiceError,
    ConnectionSummary,
    delete_user_connection,
    format_schema_for_prompt,
    get_owned_connection_engine,
    list_user_connections,
    refresh_connection_schema,
    save_user_connection,
    test_postgres_connection,
    update_selected_tables,
)
from backend import SCHEMA_TEXT
from services.query_execution import MAX_RETURNED_ROWS
from services.query_service import (
    process_custom_postgres_question,
    process_intelligent_question,
)
from services.sql_generation import generate_sql_demo
from services.sql_validation import ALLOWED_TABLES
from services.supabase_client import SupabaseConfigError
from ui.shared import render_outcome, section_heading, show_error


def _set_workspace_example(state_key: str, text: str) -> None:
    st.session_state[state_key] = text


def _render_auth_gate() -> None:
    """Render Login, Sign Up, and Reset Password tabs."""
    if not is_supabase_auth_configured() or not is_supabase_admin_configured():
        show_error(
            "Authentication requires Supabase configuration.",
            "Add SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, and DB_CREDENTIAL_KEY to .env or Streamlit secrets, and apply migrations/002_saas_auth_and_connections.sql.",
        )
        return

    login_tab, signup_tab, reset_tab = st.tabs(["Login", "Sign Up", "Reset Password"])

    with login_tab:
        with st.form("login_form", clear_on_submit=False):
            email = st.text_input("Email", placeholder="you@company.com")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", type="primary")
        if submitted:
            try:
                user = login(email, password)
                st.session_state["auth_access_token"] = user.access_token
                st.session_state["auth_refresh_token"] = user.refresh_token
                st.rerun()
            except (AuthenticationError, SupabaseConfigError) as exc:
                show_error("Sign in failed.", str(exc))

    with signup_tab:
        with st.form("signup_form", clear_on_submit=True):
            full_name = st.text_input("Full Name")
            email = st.text_input("Email", placeholder="you@company.com")
            password = st.text_input("Password (minimum 8 characters)", type="password")
            confirm = st.text_input("Confirm Password", type="password")
            submitted = st.form_submit_button("Create Account", type="primary")
        if submitted:
            if password != confirm:
                show_error("Passwords do not match.", "Enter the same password twice.")
            else:
                try:
                    res = sign_up(email, password, full_name=full_name)
                    if res["user"] is not None:
                        st.session_state["auth_access_token"] = res["user"].access_token
                        st.session_state["auth_refresh_token"] = res["user"].refresh_token
                        st.success("Account created and signed in.")
                        st.rerun()
                    else:
                        st.success(
                            "Account created. Check your inbox to verify your email before logging in."
                        )
                except (AuthenticationError, SupabaseConfigError) as exc:
                    show_error("Sign up failed.", str(exc))

    with reset_tab:
        with st.form("reset_form", clear_on_submit=True):
            email = st.text_input("Registered Email", placeholder="you@company.com")
            submitted = st.form_submit_button("Send Password Reset Email")
        if submitted:
            try:
                request_password_reset(email)
                st.success("If an account exists for that email, a password reset link was sent.")
            except (AuthenticationError, SupabaseConfigError) as exc:
                show_error("Password reset failed.", str(exc))


def _render_presentation_demo_workspace(
    *,
    verified_user: AuthenticatedUser,
    company_examples: list[str],
    company_schema: dict[str, dict[str, str]],
    company_engine_factory: Callable[[], Engine],
) -> None:
    """Dedicated 23-table Supabase read-only workspace strictly for role='demo'."""
    st.session_state.setdefault("pres_question", "")
    st.session_state.setdefault("pres_outcome", None)

    st.markdown(
        '<span class="badge-pill">Presentation Demo • 23-Table Company Dataset (nl2sql_app Read-Only)</span>',
        unsafe_allow_html=True,
    )
    st.write(
        "Ask natural-language questions against the 23-table, 1.52M-row synthetic company Supabase database "
        "using the restricted read-only `nl2sql_app` role."
    )
    st.divider()
    st.text_area("Your question", key="pres_question")
    st.markdown('<p class="muted">Or start from an example:</p>', unsafe_allow_html=True)

    with st.container(key="examples"):
        cols = st.columns(len(company_examples), gap="small")
        for idx, example in enumerate(company_examples):
            with cols[idx]:
                st.button(
                    example,
                    key=f"pres_example_{idx}",
                    on_click=_set_workspace_example,
                    args=("pres_question", example),
                    use_container_width=True,
                )

    with st.container(key="generate"):
        if st.button("Generate SQL", key="pres_generate_btn", type="primary"):
            with st.spinner("Generating query"):
                outcome = process_intelligent_question(
                    st.session_state["pres_question"],
                    company_engine_factory,
                    schema_text=SCHEMA_TEXT,
                    allowed_tables=ALLOWED_TABLES,
                    dialect="PostgreSQL",
                    max_rows=MAX_RETURNED_ROWS,
                    fallback_generator=generate_sql_demo,
                )
            st.session_state["pres_outcome"] = outcome
            if outcome.get("status") not in ("empty", "clarify"):
                results = outcome.get("results") or []
                total_rows = (
                    sum(len(r["df"]) for r in results if r.get("df") is not None)
                    if results
                    else (len(outcome["df"]) if outcome.get("df") is not None else 0)
                )
                log_status = (
                    "ok"
                    if outcome.get("status") == "partial"
                    else str(outcome.get("status", "api_error"))
                )
                record_query_log(
                    workspace_type="presentation_demo",
                    status=log_status,
                    question=str(st.session_state["pres_question"]),
                    generated_sql=str(outcome.get("sql", "")),
                    row_count=total_rows,
                    error_code=log_status if log_status != "ok" else "",
                    user_id=verified_user.user_id,
                )

    chosen_pres_clarify = render_outcome(
        st.session_state["pres_outcome"],
        row_cap=MAX_RETURNED_ROWS,
        clarify_key_prefix="pres_clarify",
    )
    if chosen_pres_clarify:
        st.session_state["pres_question"] = chosen_pres_clarify
        st.session_state["pres_outcome"] = process_intelligent_question(
            chosen_pres_clarify,
            company_engine_factory,
            schema_text=SCHEMA_TEXT,
            allowed_tables=ALLOWED_TABLES,
            dialect="PostgreSQL",
            max_rows=MAX_RETURNED_ROWS,
            fallback_generator=generate_sql_demo,
        )
        st.rerun()

    st.divider()
    with st.expander("Database tables (23 Tables)", expanded=False):
        for table_name, columns in company_schema.items():
            section_heading(table_name)
            for col_name, desc in columns.items():
                st.markdown(f"- **{col_name}**: {desc}")


def _render_customer_connections_manager(
    verified_user: AuthenticatedUser,
    connections: list[ConnectionSummary],
) -> None:
    """Render customer PostgreSQL / Supabase connection form and saved list."""
    if not get_setting("DB_CREDENTIAL_KEY"):
        show_error(
            "Server encryption key missing.",
            "Set DB_CREDENTIAL_KEY (a Fernet base64 key) in .env or Streamlit secrets before saving connections.",
        )

    st.subheader("Connect PostgreSQL or Supabase Database")
    st.caption(
        "Use a least-privilege read-only database user (SELECT privileges only). "
        "Private/loopback hosts are blocked, and passwords are encrypted with Fernet before storage."
    )

    with st.form("add_connection_form", clear_on_submit=True):
        col1, col2 = st.columns(2)
        with col1:
            conn_name = st.text_input("Connection Name", placeholder="Analytics Postgres")
            provider = st.selectbox("Provider", ["postgresql", "supabase"])
            host = st.text_input("Host", placeholder="db.example.com")
            port = st.number_input("Port", min_value=1, max_value=65535, value=5432, step=1)
        with col2:
            dbname = st.text_input("Database Name", value="postgres")
            db_user = st.text_input("Read-Only Username", placeholder="readonly_user")
            password = st.text_input("Password", type="password")
            sslmode = st.selectbox("SSL Mode", ["require", "verify-ca", "verify-full"])

        action_col1, action_col2 = st.columns(2)
        with action_col1:
            test_clicked = st.form_submit_button("Test Connection")
        with action_col2:
            save_clicked = st.form_submit_button("Save & Discover Schema", type="primary")

    if test_clicked:
        try:
            test_postgres_connection(
                host=host,
                port=int(port),
                dbname=dbname,
                db_user=db_user,
                password=password,
                sslmode=sslmode,
            )
            st.success("Connection test passed (`SELECT 1` succeeded in read-only mode).")
        except Exception as exc:
            show_error("Connection test failed.", str(exc))

    if save_clicked:
        try:
            summary = save_user_connection(
                user_id=verified_user.user_id,
                user_email=verified_user.email,
                name=conn_name,
                provider=provider,
                host=host,
                port=int(port),
                dbname=dbname,
                db_user=db_user,
                password=password,
                sslmode=sslmode,
                discover_schema=True,
            )
            st.success(
                f"Saved '{summary.name}' and discovered {len(summary.cached_schema)} public tables."
            )
            st.rerun()
        except Exception as exc:
            show_error("Could not save connection.", str(exc))

    st.divider()
    section_heading("Your Saved Connections")
    if not connections:
        st.info("No saved databases yet. Add a PostgreSQL or Supabase database above.")
        return

    for conn in connections:
        with st.expander(
            f"{conn.name} ({conn.provider}) — {conn.dbname} [{conn.last_status}]",
            expanded=False,
        ):
            st.write(f"**Host:** `{conn.host}:{conn.port}` | **User:** `{conn.db_user}` | **SSL:** `{conn.sslmode}`")
            available_tables = list(conn.cached_schema.keys())
            if available_tables:
                chosen = st.multiselect(
                    "Permitted Tables for DataDesk",
                    options=available_tables,
                    default=[t for t in conn.selected_tables if t in available_tables],
                    key=f"tables_pick_{conn.id}",
                )
                btn_c1, btn_c2, btn_c3 = st.columns(3)
                with btn_c1:
                    if st.button("Save Table Selection", key=f"save_tables_{conn.id}"):
                        update_selected_tables(
                            user_id=verified_user.user_id,
                            connection_id=conn.id,
                            selected_tables=chosen,
                        )
                        st.success("Permitted tables updated.")
                        st.rerun()
                with btn_c2:
                    if st.button("Refresh Schema", key=f"refresh_conn_{conn.id}"):
                        try:
                            refresh_connection_schema(
                                user_id=verified_user.user_id,
                                user_email=verified_user.email,
                                connection_id=conn.id,
                            )
                            st.success("Schema refreshed.")
                            st.rerun()
                        except ConnectionServiceError as exc:
                            show_error("Refresh failed.", str(exc))
                with btn_c3:
                    if st.button("Delete Connection", key=f"del_conn_{conn.id}"):
                        delete_user_connection(
                            user_id=verified_user.user_id,
                            user_email=verified_user.email,
                            connection_id=conn.id,
                        )
                        st.success("Connection removed.")
                        st.rerun()


def _render_customer_query_workspace(verified_user: AuthenticatedUser) -> None:
    """Render authenticated customer workspace (connections + DataDesk query runner)."""
    st.session_state.setdefault("cust_question", "")
    st.session_state.setdefault("cust_outcome", None)

    connections = list_user_connections(verified_user.user_id)
    query_tab, conn_tab = st.tabs(["Query Database", f"My Connections ({len(connections)})"])

    with conn_tab:
        _render_customer_connections_manager(verified_user, connections)

    with query_tab:
        if not connections:
            st.info(
                "Add a PostgreSQL or Supabase connection in the **My Connections** tab to start querying your own data."
            )
            return

        conn_map = {f"{c.name} ({c.dbname})": c for c in connections}
        selected_label = st.selectbox("Target Database", options=list(conn_map.keys()))
        active_conn = conn_map[selected_label]
        permitted_tables = active_conn.selected_tables or list(active_conn.cached_schema.keys())

        st.caption(
            f"Connected as `{active_conn.db_user}` | Permitted tables: {len(permitted_tables)} | SSL: `{active_conn.sslmode}`"
        )
        st.text_area("Ask a question about your database", key="cust_question")

        with st.container(key="generate"):
            if st.button("Generate SQL", key="cust_generate_btn", type="primary"):
                schema_prompt = format_schema_for_prompt(
                    active_conn.cached_schema,
                    permitted_tables,
                )

                def _tenant_engine_factory():
                    _, engine = get_owned_connection_engine(
                        user_id=verified_user.user_id,
                        connection_id=active_conn.id,
                    )
                    return engine

                with st.spinner("Generating query"):
                    outcome = process_custom_postgres_question(
                        st.session_state["cust_question"],
                        _tenant_engine_factory,
                        schema_text=schema_prompt,
                        allowed_tables=frozenset(permitted_tables),
                        max_rows=MAX_RETURNED_ROWS,
                    )
                st.session_state["cust_outcome"] = outcome
                if outcome.get("status") not in ("empty", "clarify"):
                    results = outcome.get("results") or []
                    total_rows = (
                        sum(len(r["df"]) for r in results if r.get("df") is not None)
                        if results
                        else (len(outcome["df"]) if outcome.get("df") is not None else 0)
                    )
                    log_status = (
                        "ok"
                        if outcome.get("status") == "partial"
                        else str(outcome.get("status", "api_error"))
                    )
                    record_query_log(
                        workspace_type="customer_postgres",
                        status=log_status,
                        question=str(st.session_state["cust_question"]),
                        generated_sql=str(outcome.get("sql", "")),
                        row_count=total_rows,
                        error_code=log_status if log_status != "ok" else "",
                        user_id=verified_user.user_id,
                        connection_id=active_conn.id,
                    )

        chosen_cust_clarify = render_outcome(
            st.session_state["cust_outcome"],
            row_cap=MAX_RETURNED_ROWS,
            clarify_key_prefix="cust_clarify",
        )
        if chosen_cust_clarify:
            st.session_state["cust_question"] = chosen_cust_clarify
            schema_prompt = format_schema_for_prompt(
                active_conn.cached_schema,
                permitted_tables,
            )

            def _tenant_engine_factory_rerun():
                _, engine = get_owned_connection_engine(
                    user_id=verified_user.user_id,
                    connection_id=active_conn.id,
                )
                return engine

            st.session_state["cust_outcome"] = process_custom_postgres_question(
                chosen_cust_clarify,
                _tenant_engine_factory_rerun,
                schema_text=schema_prompt,
                allowed_tables=frozenset(permitted_tables),
                max_rows=MAX_RETURNED_ROWS,
            )
            st.rerun()

        st.divider()
        with st.expander("Permitted Schema Reference", expanded=False):
            for tbl in permitted_tables:
                section_heading(tbl)
                for col in active_conn.cached_schema.get(tbl, []):
                    st.markdown(f"- **{col['column']}** (`{col['type']}`)")


def render_workspace_block(
    *,
    verified_user: AuthenticatedUser | None,
    company_examples: list[str],
    company_schema: dict[str, dict[str, str]],
    company_engine_factory: Callable[[], Engine],
) -> None:
    """Render Block 2 (Auth Gate + Presentation Demo or Customer Postgres Workspace)."""
    if verified_user is None:
        _render_auth_gate()
        return

    header_col1, header_col2 = st.columns([4, 1])
    with header_col1:
        st.caption(
            f"Signed in as **{verified_user.email}** (`{verified_user.role}`)"
        )
    with header_col2:
        if st.button("Sign Out", key="workspace_sign_out"):
            logout(verified_user)
            st.session_state.pop("auth_access_token", None)
            st.session_state.pop("auth_refresh_token", None)
            st.session_state.pop("pres_outcome", None)
            st.session_state.pop("cust_outcome", None)
            st.rerun()

    if verified_user.role == "demo":
        _render_presentation_demo_workspace(
            verified_user=verified_user,
            company_examples=company_examples,
            company_schema=company_schema,
            company_engine_factory=company_engine_factory,
        )
    else:
        _render_customer_query_workspace(verified_user)
