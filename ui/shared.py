"""Shared styling, SQL formatting, and result rendering helpers."""

from __future__ import annotations

import html
import re
from typing import Any

import streamlit as st

CUSTOM_CSS = """<style>
.block-container,
[data-testid="stMainBlockContainer"] {
max-width: 900px !important;
padding-top: 1.5rem;
padding-bottom: 2.5rem;
}
.block-container [data-testid="stVerticalBlock"] {
gap: 0.75rem;
}
body,
.stApp {
color: #1B1B1B;
font-size: 16px;
line-height: 1.6;
}
#MainMenu,
footer,
.stAppDeployButton {
visibility: hidden;
}
[data-testid="stHeader"] {
background: transparent;
}
h1 {
font-size: 1.75rem;
font-weight: 600;
}
.section-heading {
font-size: 0.9375rem;
font-weight: 500;
margin: 0;
}
.muted {
color: #6B6B66;
margin: 0;
}
hr {
border: none !important;
border-top: 1px solid #DAD8D0 !important;
margin: 0.75rem 0 !important;
}
[data-testid="stTextArea"] label {
font-size: 0.9375rem;
font-weight: 500;
}
[data-testid="stTextArea"] textarea,
[data-testid="stTextArea"] [data-baseweb="textarea"],
[data-testid="stTextArea"] [data-baseweb="base-input"] {
background: #FFFFFF;
border-radius: 4px;
}
.st-key-examples button {
background: transparent;
border: none;
box-shadow: none;
padding: 0;
justify-content: flex-start;
height: 100%;
align-items: flex-start;
}
.st-key-examples button p {
color: #1F5C4D;
text-decoration: underline;
text-underline-offset: 3px;
text-align: left;
line-height: 1.35;
margin: 0;
}
.st-key-examples button:hover {
background: transparent;
}
.st-key-examples button:hover p {
text-decoration-thickness: 2px;
}
.st-key-examples button:focus-visible {
outline: 2px solid #1F5C4D;
outline-offset: 2px;
}
.st-key-generate button {
background: #1F5C4D;
border: 1px solid #1F5C4D;
border-radius: 4px;
box-shadow: none;
padding: 0.5rem 1.25rem;
}
.st-key-generate button p {
color: #FFFFFF;
font-weight: 500;
}
.st-key-generate button:hover {
background: #184A3E;
border-color: #184A3E;
}
[data-testid="stSpinner"] svg,
[data-testid="stSpinner"] i {
display: none;
}
[data-testid="stCode"] {
background: #EFEDE6;
border-left: 3px solid #1F5C4D;
border-radius: 0 4px 4px 0;
box-shadow: none;
padding: 0.85rem 1rem;
}
[data-testid="stCode"] pre,
[data-testid="stCode"] code {
background: transparent;
font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
font-size: 0.9rem;
line-height: 1.55;
white-space: pre-wrap !important;
overflow-wrap: anywhere;
word-break: normal;
}
.msg-error {
border-left: 3px solid #A63D2F;
padding-left: 0.9rem;
}
.msg-title {
color: #A63D2F;
font-weight: 500;
}
.msg-hint {
color: #6B6B66;
font-size: 0.9rem;
}
.badge-pill {
display: inline-block;
background: #EFEDE6;
border: 1px solid #DAD8D0;
border-radius: 999px;
padding: 0.15rem 0.65rem;
font-size: 0.8rem;
color: #1F5C4D;
font-weight: 500;
}
[data-testid="stCaptionContainer"],
small {
color: #6B6B66;
}
[data-testid="stExpander"] details {
background: transparent;
border: 1px solid #DAD8D0;
border-radius: 4px;
}
</style>"""


def section_heading(text: str) -> None:
    """Display a small heading with the app's shared heading style."""
    st.markdown(
        f'<p class="section-heading">{html.escape(text)}</p>',
        unsafe_allow_html=True,
    )


def show_error(title: str, hint: str) -> None:
    """Display an escaped inline error and a smaller hint."""
    st.markdown(
        '<div class="msg-error">'
        f'<div class="msg-title">{html.escape(title)}</div>'
        f'<div class="msg-hint">{html.escape(hint)}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def format_sql(sql: str) -> str:
    """Put SQL clauses and top-level select expressions on separate lines."""
    tokens = re.compile(
        r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`|\[(?:[^\]])*\]"
        r"|--[^\r\n]*|/\*[\s\S]*?\*/"
        r"|\b(?:LEFT\s+OUTER\s+JOIN|RIGHT\s+OUTER\s+JOIN|FULL\s+OUTER\s+JOIN|"
        r"LEFT\s+JOIN|RIGHT\s+JOIN|FULL\s+JOIN|INNER\s+JOIN|CROSS\s+JOIN|"
        r"GROUP\s+BY|ORDER\s+BY|UNION\s+ALL|SELECT|FROM|JOIN|ON|WHERE|"
        r"HAVING|LIMIT|OFFSET|UNION|AND|OR)\b|[(),;]",
        re.IGNORECASE,
    )
    clauses = {
        "FROM",
        "LEFT JOIN",
        "RIGHT JOIN",
        "FULL JOIN",
        "LEFT OUTER JOIN",
        "RIGHT OUTER JOIN",
        "FULL OUTER JOIN",
        "INNER JOIN",
        "CROSS JOIN",
        "JOIN",
        "ON",
        "WHERE",
        "GROUP BY",
        "HAVING",
        "ORDER BY",
        "LIMIT",
        "OFFSET",
        "UNION",
        "UNION ALL",
        "AND",
        "OR",
        "SELECT",
    }

    parts: list[str] = []
    depth = 0
    position = 0

    def append_gap(gap: str) -> None:
        normalized_gap = re.sub(r"\s+", " ", gap)
        if not normalized_gap:
            return
        if not parts:
            parts.append(normalized_gap.lstrip())
        elif parts[-1].endswith((" ", "\n")):
            parts.append(normalized_gap.lstrip())
        elif parts[-1] == "(":
            parts.append(normalized_gap.strip())
        elif normalized_gap.strip():
            parts.append(" " + normalized_gap.strip())
        else:
            parts.append(" ")

    for match in tokens.finditer(sql):
        token = match.group()
        keyword = token.upper()
        gap = sql[position:match.start()]
        if depth == 0 and keyword in clauses:
            append_gap(gap)
            if keyword == "SELECT" and not "".join(parts).strip():
                parts.append("SELECT ")
            else:
                current = "".join(parts).rstrip()
                parts = [current] if current else []
                if parts:
                    parts.append("\n")
                if keyword in {"ON", "AND", "OR"}:
                    parts.append("    ")
                parts.append(keyword + " ")
        elif token == "," and depth == 0:
            append_gap(gap.rstrip())
            parts.extend([",\n    "])
        elif token == ")":
            append_gap(gap.rstrip())
            parts.append(token)
            depth = max(0, depth - 1)
        else:
            append_gap(gap)
            parts.append(token)
            if token == "(":
                depth += 1
        position = match.end()

    append_gap(sql[position:])
    return "".join(parts).strip()


def show_table(df: Any) -> None:
    """Show a table across Streamlit versions with either dataframe width API."""
    try:
        st.dataframe(df, width="stretch", hide_index=True)
    except Exception:
        st.dataframe(df, use_container_width=True, hide_index=True)


def _render_single_result_block(
    item: dict[str, Any],
    *,
    row_cap: int,
    heading_prefix: str | None = None,
) -> None:
    if heading_prefix:
        section_heading(heading_prefix)

    status = item.get("status", "ok")
    if status != "ok":
        show_error(
            "Sub-query could not be completed."
            if status != "blocked"
            else "Sub-query blocked by read-only policy.",
            "Try rephrasing this part of your question.",
        )
        return

    retries_used = int(item.get("retries_used") or 0)
    if retries_used > 0:
        st.caption(
            f"SQL was auto-corrected and revalidated after {retries_used} "
            f"retr{'y' if retries_used == 1 else 'ies'}."
        )

    summary = str(item.get("summary") or "").strip()
    if summary:
        section_heading("AI Summary")
        st.info(summary)

    section_heading("SQL")
    st.code(format_sql(str(item["sql"])), language="sql")

    explanation = str(item.get("explanation") or "").strip()
    if explanation:
        section_heading("How it works")
        st.write(explanation)

    section_heading("Results")
    df = item["df"]
    rows = len(df)
    st.caption(f"{rows} row{'' if rows == 1 else 's'} returned")
    if rows >= row_cap:
        st.info(f"Results are capped at the safety limit of {row_cap} rows.")
    show_table(df)


def render_outcome(
    outcome: dict[str, Any] | None,
    *,
    row_cap: int = 1000,
    clarify_key_prefix: str = "clarify",
) -> str | None:
    """Render SQL, explanations, multi-query results, or clarification choices.

    Returns a selected clarification option string if the user clicked one.
    """
    if not outcome:
        return None

    status = outcome.get("status")
    if status == "clarify":
        st.divider()
        section_heading("Clarification Needed")
        st.info(str(outcome.get("clarifying_question") or "Please clarify your request."))
        options = list(outcome.get("options") or [])
        if options:
            st.caption("Choose an option below to run it directly, or refine your question above:")
            cols = st.columns(min(len(options), 3))
            for idx, option in enumerate(options):
                with cols[idx % len(cols)]:
                    if st.button(str(option), key=f"{clarify_key_prefix}_{idx}", use_container_width=True):
                        return str(option)
        return None

    if status in ("ok", "partial"):
        lang = str(outcome.get("language") or "en")
        if lang != "en":
            from services.ai_intelligence import language_display_name

            st.caption(f"Detected language: **{language_display_name(lang)}**")

        results = list(outcome.get("results") or [])
        if len(results) > 1:
            st.divider()
            st.caption(f"Processed {len(results)} independent questions")
            for idx, item in enumerate(results, start=1):
                st.divider()
                _render_single_result_block(
                    item,
                    row_cap=row_cap,
                    heading_prefix=f"Question {idx}: {item.get('sub_question', '')}",
                )
            return None

        target = results[0] if results else outcome
        st.divider()
        _render_single_result_block(target, row_cap=row_cap)
        return None

    error_messages = {
        "empty": (
            "Enter a question first.",
            "Type one above, or pick an example.",
        ),
        "blocked": (
            "Only read-only SELECT queries are allowed.",
            "Rephrase the question so it asks to view data, not change it.",
        ),
        "sql_error": (
            "The query could not be run on the database.",
            "Try rewording the question and refer to the permitted schema tables.",
        ),
        "api_error": (
            "The query could not be generated.",
            "Verify your question or Groq API configuration and try again.",
        ),
        "no_tables": (
            "No permitted tables selected.",
            "Select at least one discovered table in your connection settings first.",
        ),
        "rate_limited": (
            "Public Demo rate limit reached.",
            f"Please wait {outcome.get('retry_after', 60)} seconds or sign in to User Workspace.",
        ),
    }
    title, hint = error_messages.get(
        str(status),
        ("Request could not be completed.", "Please try again."),
    )
    show_error(title, hint)
    return None
