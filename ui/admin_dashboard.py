"""Block 3 UI – Server-Verified Administrator Dashboard."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from services.admin_service import (
    AdminAuthorizationError,
    admin_set_user_active,
    admin_set_user_role,
    get_admin_overview,
)
from services.auth_service import AuthenticatedUser
from ui.shared import show_error, show_table


def render_admin_dashboard_block(verified_user: AuthenticatedUser | None) -> None:
    """Render Admin Dashboard after strict server-side role == 'admin' verification."""
    if verified_user is None or verified_user.role != "admin":
        show_error(
            "Administrator access denied.",
            "This area requires a server-verified administrator account.",
        )
        return

    try:
        overview = get_admin_overview(verified_user.access_token)
    except AdminAuthorizationError as exc:
        show_error("Authorization failed.", str(exc))
        return
    except Exception:
        show_error(
            "Could not load administrator metrics.",
            "Verify Supabase configuration and migrations/002_saas_auth_and_connections.sql.",
        )
        return

    metrics = overview["metrics"]
    st.markdown(
        '<span class="badge-pill">Admin Dashboard • Server-Verified RBAC</span>',
        unsafe_allow_html=True,
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Users", metrics["total_users"])
    m2.metric("Active Users", metrics["active_users"])
    m3.metric("Saved DBs", metrics["connected_databases"])
    m4.metric("Healthy DBs", metrics["healthy_databases"])

    m5, m6, m7, m8 = st.columns(4)
    m5.metric("Demo Accounts", metrics["demo_accounts"])
    m6.metric("Admin Accounts", metrics["admin_accounts"])
    m7.metric("Logged Queries", metrics["total_queries_logged"])
    m8.metric("Blocked / Failed", metrics["failed_or_blocked_queries"])

    users_tab, audit_tab, conns_tab, queries_tab = st.tabs(
        ["Users & Roles", "Auth & Admin Logs", "Connections", "Query Logs"]
    )

    with users_tab:
        users = overview["users"]
        if not users:
            st.info("No registered users found yet.")
        else:
            show_table(pd.DataFrame(users))
            st.divider()
            st.subheader("Manage Account Status or Role")
            user_labels = {
                f"{u['email']} (role={u['role']}, active={u['is_active']})": u
                for u in users
            }
            chosen_label = st.selectbox("Select Account", options=list(user_labels.keys()))
            target_user = user_labels[chosen_label]

            c1, c2 = st.columns(2)
            with c1:
                new_role = st.selectbox(
                    "Assign Role",
                    options=["user", "demo", "admin"],
                    index=["user", "demo", "admin"].index(target_user["role"]),
                    key=f"adm_role_{target_user['id']}",
                )
                if st.button("Update Role", key=f"adm_btn_role_{target_user['id']}"):
                    try:
                        admin_set_user_role(
                            verified_user.access_token,
                            str(target_user["id"]),
                            new_role,
                        )
                        st.success("Role updated.")
                        st.rerun()
                    except Exception as exc:
                        show_error("Could not update role.", str(exc))
            with c2:
                next_active = not bool(target_user["is_active"])
                btn_label = "Activate Account" if next_active else "Deactivate Account"
                if st.button(btn_label, key=f"adm_btn_active_{target_user['id']}"):
                    try:
                        admin_set_user_active(
                            verified_user.access_token,
                            str(target_user["id"]),
                            next_active,
                        )
                        st.success("Account status updated.")
                        st.rerun()
                    except Exception as exc:
                        show_error("Could not update account status.", str(exc))

    with audit_tab:
        logs = overview["audit_logs"]
        if not logs:
            st.info("No audit log events recorded yet.")
        else:
            df_audit = pd.DataFrame(logs)
            event_filter = st.multiselect(
                "Filter by Event Type",
                options=sorted(df_audit["event_type"].dropna().unique().tolist()),
                default=[],
            )
            if event_filter:
                df_audit = df_audit[df_audit["event_type"].isin(event_filter)]
            show_table(df_audit)

    with conns_tab:
        conns = overview["connections"]
        if not conns:
            st.info("No user database connections configured yet.")
        else:
            show_table(pd.DataFrame(conns))

    with queries_tab:
        queries = overview["query_logs"]
        if not queries:
            st.info("No query logs recorded yet.")
        else:
            df_q = pd.DataFrame(queries)
            status_filter = st.multiselect(
                "Filter by Status",
                options=sorted(df_q["status"].dropna().unique().tolist()),
                default=[],
            )
            if status_filter:
                df_q = df_q[df_q["status"].isin(status_filter)]
            show_table(df_q)
