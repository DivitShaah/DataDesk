"""Block 2 AI intelligence helpers: language detection, bounded SQL retry classification, and aggregate-only summaries."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

import pandas as pd

from services.config import sync_groq_env_from_secrets
from services.sql_validation import SQLValidationError

logger = logging.getLogger(__name__)

MAX_SUB_QUERIES = 4
MAX_SQL_RETRIES = 2

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_MARATHI_MARKERS = frozenset(
    {
        "आहे",
        "आहेत",
        "किती",
        "मध्ये",
        "कोणत्या",
        "दाखवा",
        "सांगा",
        "यादी",
    }
)
_HINGLISH_MARKERS = frozenset(
    {
        "kitne",
        "kitna",
        "kitni",
        "dikhao",
        "dikha",
        "batao",
        "bata",
        "kaun",
        "kisme",
        "sabse",
        "zyada",
        "jyada",
        "kam",
        "ke",
        "ki",
        "ka",
        "mein",
        "me",
        "aur",
        "kya",
        "dakhva",
        "sanga",
        "koni",
        "ahe",
        "aahe",
        "pagar",
        "karmachari",
    }
)

_NON_RETRYABLE_PATTERNS = (
    "permission denied",
    "insufficientprivilege",
    "must be owner",
    "statement timeout",
    "canceling statement",
    "querycanceled",
    "timed out",
    "timeout",
    "interrupted",
    "deadline",
    "read-only transaction",
    "readonlysqltransaction",
    "could not connect",
    "connection refused",
    "password authentication failed",
)

_RETRYABLE_PATTERNS = (
    "does not exist",
    "no such column",
    "no such table",
    "undefinedcolumn",
    "undefinedtable",
    "groupingerror",
    "must appear in the group by",
    "syntax error",
    "datatype mismatch",
    "operator does not exist",
    "ambiguous",
)


def detect_language(question: str) -> str:
    """Detect user input language among 'en', 'hi', 'mr', and 'hinglish'."""
    text = (question or "").strip()
    if not text:
        return "en"

    if _DEVANAGARI_RE.search(text):
        dev_words = set(re.findall(r"[\u0900-\u097F]+", text))
        if dev_words & _MARATHI_MARKERS:
            return "mr"
        return "hi"

    words = set(re.findall(r"[a-z]+", text.lower()))
    if len(words & _HINGLISH_MARKERS) >= 2:
        return "hinglish"
    if words & {"dikhao", "batao", "kitne", "kitna", "sabse", "dakhva", "sanga"}:
        return "hinglish"

    return "en"


def language_display_name(code: str) -> str:
    """Return human-readable language label for prompts and UI."""
    return {
        "en": "English",
        "hi": "Hindi (Devanagari)",
        "mr": "Marathi (Devanagari)",
        "hinglish": "Hinglish (Romanized Hindi/Marathi)",
    }.get(code, "English")


def split_multi_questions_heuristic(question: str) -> list[str]:
    """Split obvious multi-question prompts for offline/demo fallback mode."""
    cleaned = (question or "").strip()
    if not cleaned:
        return []

    # Split on explicit question marks, newlines, semicolons, Hinglish/Marathi
    # conjunctions, or English 'and' followed by a new query starter.
    parts = re.split(
        r"(?<=\?)\s+|\n+|\s*;\s*|\s+\b(?:and also|also|aur|ani)\b\s+"
        r"|\s+\band\b\s+(?=(?:average|avg|how many|count|show|list|which|top|find|get|who|what)\b)",
        cleaned,
        flags=re.IGNORECASE,
    )
    results = [p.strip(" \t\r\n;") for p in parts if p and p.strip(" \t\r\n;")]
    return results[:MAX_SUB_QUERIES] or [cleaned]


def is_retryable_sql_error(error: Exception) -> bool:
    """Return True only when an execution error is a correctable SQL/schema mistake."""
    if isinstance(error, (SQLValidationError, TimeoutError)):
        return False

    msg = str(error).lower()
    if any(pattern in msg for pattern in _NON_RETRYABLE_PATTERNS):
        return False
    return any(pattern in msg for pattern in _RETRYABLE_PATTERNS)


def sanitize_db_error_for_retry(error: Exception) -> str:
    """Extract a short, credential-free SQL error hint for bounded LLM retry."""
    raw = str(error).splitlines()[0] if str(error) else error.__class__.__name__
    redacted = re.sub(
        r"\b[a-z][a-z0-9+.\-]*://(?:[^\r\n]*@)?[^\s'\"<>]+",
        "[redacted-uri]",
        raw,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        r"""(?i)\b(password|passwd|pwd)\s*=\s*(?:'(?:''|\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[^\s;]+)""",
        r"\1=[redacted]",
        redacted,
    )
    return redacted[:240]


def compute_aggregate_summary_stats(df: pd.DataFrame) -> dict[str, Any]:
    """Compute strictly aggregate, non-PII summary statistics from a result DataFrame.

    SECURITY / PRIVACY INVARIANT:
    Never includes raw row values, names, emails, or text samples so PII is
    never transmitted to Groq for summarization.
    """
    row_count = int(len(df))
    columns = [str(col) for col in df.columns]
    numeric_aggregates: dict[str, dict[str, float]] = {}
    categorical_cardinality: dict[str, int] = {}

    if row_count > 0:
        for col in df.columns:
            col_name = str(col)
            series = df[col]
            if pd.api.types.is_numeric_dtype(series) and not pd.api.types.is_bool_dtype(series):
                non_null = series.dropna()
                if len(non_null) > 0:
                    numeric_aggregates[col_name] = {
                        "min": round(float(non_null.min()), 2),
                        "max": round(float(non_null.max()), 2),
                        "avg": round(float(non_null.mean()), 2),
                        "sum": round(float(non_null.sum()), 2),
                    }
            else:
                categorical_cardinality[col_name] = int(series.nunique(dropna=True))

    return {
        "row_count": row_count,
        "column_names": columns,
        "numeric_aggregates": numeric_aggregates,
        "categorical_distinct_counts": categorical_cardinality,
    }


def _offline_aggregate_summary(stats: dict[str, Any], language: str) -> str:
    """Build a deterministic 2-sentence aggregate summary without external API calls."""
    rows = stats["row_count"]
    cols = stats["column_names"]
    num_aggs = stats["numeric_aggregates"]

    if rows == 0:
        return {
            "hi": "इस प्रश्न के लिए कोई मिलान रिकॉर्ड नहीं मिला। कृपया फ़िल्टर या मानदंड बदलकर पुनः प्रयास करें।",
            "mr": "या प्रश्नासाठी कोणतीही जुळणारी नोंद सापडली नाही. कृपया अटी बदलून पुन्हा प्रयत्न करा.",
            "hinglish": "Is sawaal ke liye koi matching record nahi mila. Kripya filter badal kar dobara try karein.",
        }.get(
            language,
            "The query returned 0 matching rows. Try broadening the filter or checking the selected tables.",
        )

    non_id_aggs = {
        k: v
        for k, v in num_aggs.items()
        if k.strip().lower() != "id" and not k.strip().lower().endswith("_id")
    }
    chosen_aggs = non_id_aggs or ({} if all(k.strip().lower() == "id" or k.strip().lower().endswith("_id") for k in num_aggs) else num_aggs)

    first_metric_text = ""
    if chosen_aggs:
        first_col, vals = next(iter(chosen_aggs.items()))
        if rows == 1 or vals["min"] == vals["max"]:
            first_metric_text = f" `{first_col}` is {vals['avg']}."
        else:
            first_metric_text = (
                f" `{first_col}` spans {vals['min']} to {vals['max']} "
                f"(average {vals['avg']})."
            )

    if language == "hi":
        return (
            f"क्वेरी ने {len(cols)} कॉलम के साथ {rows} रिकॉर्ड लौटाए हैं।"
            + (
                f" `{next(iter(chosen_aggs))}` का मान {next(iter(chosen_aggs.values()))['avg']} है।"
                if chosen_aggs and (rows == 1 or next(iter(chosen_aggs.values()))["min"] == next(iter(chosen_aggs.values()))["max"])
                else (
                    f" `{next(iter(chosen_aggs))}` का मान {next(iter(chosen_aggs.values()))['min']} से "
                    f"{next(iter(chosen_aggs.values()))['max']} (औसत {next(iter(chosen_aggs.values()))['avg']}) के बीच है।"
                    if chosen_aggs
                    else " परिणाम तालिका में पूरा विवरण देखें।"
                )
            )
        )
    if language == "mr":
        return (
            f"क्वेरीने {len(cols)} कॉलमसह {rows} नोंदी परत केल्या आहेत."
            + (
                f" `{next(iter(chosen_aggs))}` चे मूल्य {next(iter(chosen_aggs.values()))['avg']} आहे."
                if chosen_aggs and (rows == 1 or next(iter(chosen_aggs.values()))["min"] == next(iter(chosen_aggs.values()))["max"])
                else (
                    f" `{next(iter(chosen_aggs))}` चे मूल्य {next(iter(chosen_aggs.values()))['min']} ते "
                    f"{next(iter(chosen_aggs.values()))['max']} (सरासरी {next(iter(chosen_aggs.values()))['avg']}) दरम्यान आहे."
                    if chosen_aggs
                    else " संपूर्ण तपशील खालील तक्त्यात पहा."
                )
            )
        )
    if language == "hinglish":
        return (
            f"Query ne {len(cols)} columns ke saath {rows} row{'s' if rows != 1 else ''} return kiye hain."
            + (
                f" `{next(iter(chosen_aggs))}` ki value {next(iter(chosen_aggs.values()))['avg']} hai."
                if chosen_aggs and (rows == 1 or next(iter(chosen_aggs.values()))["min"] == next(iter(chosen_aggs.values()))["max"])
                else (
                    f" `{next(iter(chosen_aggs))}` ki value {next(iter(chosen_aggs.values()))['min']} se "
                    f"{next(iter(chosen_aggs.values()))['max']} (average {next(iter(chosen_aggs.values()))['avg']}) tak hai."
                    if chosen_aggs
                    else " Neeche table mein details dekhein."
                )
            )
        )

    return (
        f"The query returned {rows} row{'' if rows == 1 else 's'} across {len(cols)} column{'' if len(cols) == 1 else 's'}."
        + (
            first_metric_text
            if first_metric_text
            else " Use the table below to inspect the returned records."
        )
    )


def summarize_aggregates(
    question: str,
    df: pd.DataFrame,
    *,
    language: str = "en",
    groq_client_factory: Callable[[], Any] | None = None,
) -> str:
    """Generate a concise 2-sentence summary using aggregate statistics only."""
    stats = compute_aggregate_summary_stats(df)
    if groq_client_factory is None:
        # Return instant deterministic aggregate summary to avoid a second 1-2s LLM round-trip.
        return _offline_aggregate_summary(stats, language)

    lang_label = language_display_name(language)
    sys_prompt = "You summarize database query outcomes concisely using only provided aggregate statistics."
    prompt = (
        f"Write strictly 2 short sentences in {lang_label} summarizing these query result "
        "aggregates for a non-technical user. Do not mention SQL or invent numbers.\n\n"
        f"Question: {question}\n"
        f"Aggregate stats (no raw rows): {stats}"
    )

    try:
        if groq_client_factory is not None:
            client = groq_client_factory()
            completion = client.chat.completions.create(
                model="llama-3.1-8b-instant",
                temperature=0,
                messages=[
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": prompt},
                ],
            )
            text = (completion.choices[0].message.content or "").strip()
        else:
            from backend import complete_chat_with_fallback

            text = complete_chat_with_fallback(
                sys_prompt,
                prompt,
                temperature=0.0,
                json_mode=False,
                groq_model="llama-3.1-8b-instant",
            )
        if text:
            return text
    except Exception:
        logger.warning("Aggregate summarization fell back to deterministic template.")

    return _offline_aggregate_summary(stats, language)
