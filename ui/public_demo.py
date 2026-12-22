"""Block 1 UI – Public Guest Demo using an isolated 3-table SQLite sandbox."""

from __future__ import annotations

import streamlit as st

from services.auth_service import record_query_log
from services.demo_db import (
    DEMO_EXAMPLES,
    DEMO_MAX_ROWS,
    DEMO_SCHEMA,
    create_public_demo_engine,
)
from services.query_service import process_demo_question
from services.security import SlidingWindowRateLimiter
from ui.shared import render_outcome, section_heading


@st.cache_resource
def _get_public_demo_engine():
    return create_public_demo_engine()


def _get_session_rate_limiter() -> SlidingWindowRateLimiter:
    limiter = st.session_state.get("demo_rate_limiter")
    if limiter is None:
        limiter = SlidingWindowRateLimiter(max_requests=15, window_seconds=60)
        st.session_state["demo_rate_limiter"] = limiter
    return limiter


def _set_demo_example(text: str) -> None:
    st.session_state["demo_question"] = text


def render_public_demo_block(*, user_id: str | None = None) -> None:
    """Render the unauthenticated Public Demo landing page and sandbox."""
    st.session_state.setdefault("demo_question", "")
    st.session_state.setdefault("demo_outcome", None)

    st.markdown(
        '<span class="badge-pill">Public Sandbox • 3 Sample Tables • No Registration Required</span>',
        unsafe_allow_html=True,
    )
    st.write(
        "Try turning plain-language questions into validated, read-only SQL queries. "
        "This Public Demo runs strictly inside an isolated 3-table sample SQLite database "
        "(`departments`, `employees`, `customers`). To connect your own PostgreSQL or Supabase "
        "database—or view the 23-table Presentation Demo—switch to **User Workspace**."
    )

    with st.expander("How DataDesk works", expanded=False):
        st.markdown(
            "1. **Natural Language Understanding**: Your question and the permitted schema are sent to Groq (or the local rule demo offline).\n"
            "2. **AST Security Validation**: SQLGlot parses the SQL into an abstract syntax tree and allows only one `SELECT` over approved tables.\n"
            "3. **Isolated Execution**: Queries run in strict read-only mode (`PRAGMA query_only = ON`) with a 200-row result limit."
        )

    st.divider()
    st.text_area("Ask a question about the 3 sample tables", key="demo_question")
    st.markdown('<p class="muted">Or start from an example:</p>', unsafe_allow_html=True)

    with st.container(key="examples"):
        cols = st.columns(len(DEMO_EXAMPLES), gap="small")
        for idx, example in enumerate(DEMO_EXAMPLES):
            with cols[idx]:
                st.button(
                    example,
                    key=f"demo_example_{idx}",
                    on_click=_set_demo_example,
                    args=(example,),
                    use_container_width=True,
                )

    with st.container(key="generate"):
        if st.button("Generate SQL", key="demo_generate_btn", type="primary"):
            limiter = _get_session_rate_limiter()
            allowed, retry_after = limiter.check_and_consume("guest_session")
            if not allowed:
                st.session_state["demo_outcome"] = {
                    "status": "rate_limited",
                    "retry_after": retry_after,
                }
            else:
                with st.spinner("Generating query"):
                    outcome = process_demo_question(
                        st.session_state["demo_question"],
                        _get_public_demo_engine,
                    )
                st.session_state["demo_outcome"] = outcome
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
                        workspace_type="public_demo",
                        status=log_status,
                        question=str(st.session_state["demo_question"]),
                        generated_sql=str(outcome.get("sql", "")),
                        row_count=total_rows,
                        error_code=log_status if log_status != "ok" else "",
                        user_id=user_id,
                    )

    chosen_clarify = render_outcome(
        st.session_state["demo_outcome"],
        row_cap=DEMO_MAX_ROWS,
        clarify_key_prefix="demo_clarify",
    )
    if chosen_clarify:
        st.session_state["demo_question"] = chosen_clarify
        st.session_state["demo_outcome"] = process_demo_question(
            chosen_clarify,
            _get_public_demo_engine,
        )
        st.rerun()

    st.divider()
    with st.expander("Sample Database Schema (3 Tables)", expanded=False):
        for table_name, columns in DEMO_SCHEMA.items():
            section_heading(table_name)
            for col_name, desc in columns:
                st.markdown(f"- **{col_name}**: {desc}")
