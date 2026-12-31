"""Block 2 AI intelligence helpers: language detection, bounded SQL retry classification, and aggregate-only summaries."""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Callable
from decimal import Decimal
from typing import Any

import pandas as pd

from services.config import sync_groq_env_from_secrets
from services.sql_validation import SQLValidationError

logger = logging.getLogger(__name__)

MAX_SUB_QUERIES = 4
MAX_SQL_RETRIES = 2

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_MARATHI_MARKERS = (
    "आहे",
    "आहेत",
    "किती",
    "मध्ये",
    "कोण",
    "कोणत्या",
    "दाखवा",
    "दाखव",
    "सांगा",
    "पगार",
    "यादी",
)
# Unambiguous single-token Romanized Hindi/Marathi markers.
_STRONG_HINGLISH_MARKERS = frozenset(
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
        "mein",
        "aur",
        "hai",
        "dakhva",
        "sanga",
        "koni",
        "ahe",
        "aahe",
        "pagar",
        "karmachari",
    }
)
# Exclude English "me" so phrases like "show me kam" or "show me ki" stay English.
_HINGLISH_MARKERS = _STRONG_HINGLISH_MARKERS | frozenset(
    {
        "kam",
        "ke",
        "ki",
        "ka",
    }
)

_NON_RETRYABLE_PATTERNS = (
    "permission denied",
    "insufficientprivilege",
    "must be owner",
    "statement timeout",
    "lock timeout",
    "query timeout",
    "timed out",
    "timeout",
    "canceling statement",
    "querycanceled",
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
        for marker in _MARATHI_MARKERS:
            if marker in text:
                return "mr"
        return "hi"

    words = set(re.findall(r"[a-z]+", text.lower()))
    if words & _STRONG_HINGLISH_MARKERS or "kya" in words:
        return "hinglish"
    if len(words & _HINGLISH_MARKERS) >= 2:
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


def _mask_quoted_segments(text: str) -> str:
    """Replace characters inside single/double quotes with 'x' preserving length."""
    chars = list(text)
    quote: str | None = None
    i = 0
    n = len(chars)
    while i < n:
        ch = chars[i]
        if quote is None:
            if ch == '"':
                quote = ch
            elif ch == "'" and not (i > 0 and chars[i - 1].isalnum()):
                # Ignore intra-word apostrophes like "what's" or "employee's".
                quote = ch
        else:
            if ch == "\\" and i + 1 < n:
                chars[i] = "x"
                chars[i + 1] = "x"
                i += 2
                continue
            if ch == quote:
                if i + 1 < n and chars[i + 1] == quote:
                    chars[i] = "x"
                    chars[i + 1] = "x"
                    i += 2
                    continue
                quote = None
            else:
                chars[i] = "x"
        i += 1
    return "".join(chars)


_HARD_SPLIT_RE = re.compile(r"(?<=\?)\s+|\n+|\s*;\s*")
_VERB_STARTER_RE = re.compile(
    r"^(?:show|list|find|get|count|calculate|tell|dikhao|dikha|batao|bata|dakhva|sanga)\b",
    re.IGNORECASE,
)
_CLAUSE_STARTER_RE = re.compile(
    r"^(?:average|avg|how many|which|top|who|what|where|when|total|sum|"
    r"kitne|kitna|kitni|kaun|kisme|kya|sabse|koni|kiti|kontya)\b",
    re.IGNORECASE,
)
_CONJ_SPLIT_RE = re.compile(
    r"\s+\band\s+also\b\s+|,\s*\balso\b\s+|\s+\b(?:and|aur|ani)\b\s+",
    re.IGNORECASE,
)


def _should_split_conjunction(left: str, right: str, delim: str) -> bool:
    """Only split conjunctions when both sides look like separate query clauses."""
    left_words = re.findall(r"\w+", left)
    right_words = re.findall(r"\w+", right)
    if len(left_words) < 2 or len(right_words) < 2:
        return False
    delim_norm = delim.strip().lower()
    if delim_norm in {"and also", ", also"}:
        return True
    if _VERB_STARTER_RE.match(right):
        return True
    if delim_norm in {"aur", "ani"}:
        return bool(_CLAUSE_STARTER_RE.match(right))
    return (
        len(left_words) >= 3
        and len(right_words) >= 3
        and bool(_CLAUSE_STARTER_RE.match(right))
    )


def split_multi_questions_heuristic(question: str) -> list[str]:
    """Split obvious multi-question prompts for offline/demo fallback mode."""
    cleaned = (question or "").strip()
    if not cleaned:
        return []

    # First pass: split on explicit unquoted delimiters (?, newline, ;).
    masked = _mask_quoted_segments(cleaned)
    coarse_parts: list[str] = []
    start = 0
    for match in _HARD_SPLIT_RE.finditer(masked):
        piece = cleaned[start : match.start()].strip(" \t\r\n;")
        if piece:
            coarse_parts.append(piece)
        start = match.end()
    tail = cleaned[start:].strip(" \t\r\n;")
    if tail:
        coarse_parts.append(tail)

    # Second pass: split unquoted conjunctions only when separating distinct clauses.
    results: list[str] = []
    for part in coarse_parts:
        part_masked = _mask_quoted_segments(part)
        seg_start = 0
        for match in _CONJ_SPLIT_RE.finditer(part_masked):
            left = part[seg_start : match.start()].strip()
            right = part[match.end() :].strip()
            if _should_split_conjunction(left, right, match.group(0)):
                results.append(left)
                seg_start = match.end()
        rem = part[seg_start:].strip(" \t\r\n;")
        if rem:
            results.append(rem)

    return results[:MAX_SUB_QUERIES] or [cleaned]


def is_retryable_sql_error(error: Exception) -> bool:
    """Return True only when an execution error is a correctable SQL/schema mistake."""
    if isinstance(error, SQLValidationError):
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
        seen_names: dict[str, int] = {}
        for idx, col in enumerate(df.columns):
            base_name = str(col)
            count = seen_names.get(base_name, 0) + 1
            seen_names[base_name] = count
            col_name = base_name if count == 1 else f"{base_name}_{count}"
            series = df.iloc[:, idx]
            non_null = series.dropna()
            is_decimal_col = (
                len(non_null) > 0
                and series.dtype == object
                and non_null.map(lambda v: isinstance(v, Decimal)).all()
            )
            if (
                (
                    pd.api.types.is_numeric_dtype(series)
                    and not pd.api.types.is_bool_dtype(series)
                    and not pd.api.types.is_complex_dtype(series)
                )
                or is_decimal_col
            ):
                if len(non_null) > 0:
                    numeric_series = (
                        pd.to_numeric(non_null, errors="coerce").dropna()
                        if is_decimal_col
                        else non_null
                    )
                    # Filter inf/-inf/nan and complex values so JSON output stays compliant.
                    finite_values: list[float] = []
                    for val in numeric_series:
                        if isinstance(val, complex):
                            continue
                        try:
                            fval = float(val)
                        except (TypeError, ValueError, OverflowError):
                            continue
                        if math.isfinite(fval):
                            finite_values.append(fval)
                    if finite_values:
                        raw_stats = {
                            "min": round(float(min(finite_values)), 2),
                            "max": round(float(max(finite_values)), 2),
                            "avg": round(float(sum(finite_values) / len(finite_values)), 2),
                            "sum": round(float(sum(finite_values)), 2),
                        }
                        if all(math.isfinite(v) for v in raw_stats.values()):
                            numeric_aggregates[col_name] = raw_stats
            else:
                try:
                    categorical_cardinality[col_name] = int(series.nunique(dropna=True))
                except TypeError:
                    # Handle unhashable values (e.g. dict/list from JSON/JSONB/arrays/MongoDB).
                    def _canonical_key(val: Any) -> str:
                        try:
                            return json.dumps(val, sort_keys=True, default=str)
                        except TypeError:
                            if isinstance(val, dict):
                                normalized = sorted(
                                    (f"{type(k).__name__}:{k}", _canonical_key(v))
                                    for k, v in val.items()
                                )
                                return json.dumps(normalized)
                            if isinstance(val, (list, tuple)):
                                return json.dumps([_canonical_key(x) for x in val])
                            return repr(val)

                    categorical_cardinality[col_name] = len({_canonical_key(v) for v in non_null})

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

    first_metric_text = ""
    if num_aggs:
        first_col, vals = next(iter(num_aggs.items()))
        first_metric_text = (
            f" For `{first_col}`, values range from {vals['min']} to {vals['max']} "
            f"(average {vals['avg']})."
        )

    if language == "hi":
        return (
            f"क्वेरी ने {len(cols)} कॉलम के साथ {rows} रिकॉर्ड लौटाए हैं।"
            + (
                f" `{next(iter(num_aggs))}` का मान {next(iter(num_aggs.values()))['min']} से "
                f"{next(iter(num_aggs.values()))['max']} (औसत {next(iter(num_aggs.values()))['avg']}) के बीच है।"
                if num_aggs
                else " परिणामों का सारांश केवल कुल सांख्यिकी पर आधारित है।"
            )
        )
    if language == "mr":
        return (
            f"क्वेरीने {len(cols)} कॉलमसह {rows} नोंदी परत केल्या आहेत."
            + (
                f" `{next(iter(num_aggs))}` चे मूल्य {next(iter(num_aggs.values()))['min']} ते "
                f"{next(iter(num_aggs.values()))['max']} (सरासरी {next(iter(num_aggs.values()))['avg']}) दरम्यान आहे."
                if num_aggs
                else " हा सारांश केवळ एकत्रित आकडेवारीवर आधारित आहे."
            )
        )
    if language == "hinglish":
        return (
            f"Query ne {len(cols)} columns ke saath {rows} rows return kiye hain."
            + (
                f" `{next(iter(num_aggs))}` ki value {next(iter(num_aggs.values()))['min']} se "
                f"{next(iter(num_aggs.values()))['max']} (average {next(iter(num_aggs.values()))['avg']}) tak hai."
                if num_aggs
                else " Yeh summary sirf aggregate statistics par based hai."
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
