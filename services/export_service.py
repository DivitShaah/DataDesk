"""Safe CSV/Excel export helpers and automatic chart recommendations (Block 3)."""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_TIME_COL_RE = re.compile(r"(date|month|year|week|day|time|quarter|period)", re.IGNORECASE)
_ID_COL_RE = re.compile(r"(^id$|_id$)", re.IGNORECASE)


def sanitize_export_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in string cell values."""
    if value is None:
        return ""
    if isinstance(value, (int, float, bool)):
        return value
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def sanitize_filename(name: str, default: str = "nl2sql_result") -> str:
    """Return a safe alphanumeric/underscore filename stem."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", (name or "").strip()).strip("_")
    return (cleaned or default)[:64]


def dataframe_to_csv_bytes(columns: list[str], rows: list[dict[str, Any]]) -> bytes:
    """Serialize columns and rows to UTF-8 BOM CSV with formula escaping."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow([sanitize_export_cell(col) for col in columns])
    for row in rows:
        writer.writerow([sanitize_export_cell(row.get(col)) for col in columns])
    return buf.getvalue().encode("utf-8-sig")


def dataframe_to_excel_bytes(
    columns: list[str],
    rows: list[dict[str, Any]],
    sheet_name: str = "Results",
    sql_text: str = "",
) -> bytes:
    """Serialize query results to an in-memory .xlsx workbook with formula protection."""
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name[:31] or "Results"

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="18181B", end_color="18181B", fill_type="solid")

    safe_cols = [str(sanitize_export_cell(c)) for c in columns]
    if safe_cols:
        ws.append(safe_cols)
        for col_idx in range(1, len(safe_cols) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = header_font
            cell.fill = header_fill
        ws.freeze_panes = "A2"

    for row in rows:
        ws.append([sanitize_export_cell(row.get(col)) for col in columns])

    for col_idx, col_name in enumerate(safe_cols, start=1):
        col_letter = ws.cell(row=1, column=col_idx).column_letter
        max_len = len(col_name)
        for row_idx in range(2, len(rows) + 2):
            val_str = str(ws.cell(row=row_idx, column=col_idx).value or "")
            if len(val_str) > max_len:
                max_len = len(val_str)
        ws.column_dimensions[col_letter].width = min(max(max_len + 4, 12), 48)

    if sql_text.strip():
        meta_ws = wb.create_sheet(title="Query")
        meta_ws.append(["Field", "Value"])
        meta_ws.cell(row=1, column=1).font = header_font
        meta_ws.cell(row=1, column=2).font = header_font
        meta_ws.cell(row=1, column=1).fill = header_fill
        meta_ws.cell(row=1, column=2).fill = header_fill
        meta_ws.append(["Generated SQL", sanitize_export_cell(sql_text.strip())])
        meta_ws.append(["Exported At (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")])
        meta_ws.append(["Rows Exported", len(rows)])
        meta_ws.column_dimensions["A"].width = 22
        meta_ws.column_dimensions["B"].width = 80

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def recommend_chart_spec(columns: list[str], rows: list[dict[str, Any]]) -> dict[str, str] | None:
    """Recommend a bar or line chart when result shape is suitable for visualization."""
    if not columns or len(columns) < 2 or not rows or len(rows) < 2 or len(rows) > 25:
        return None

    first = rows[0]
    label_col = next((c for c in columns if isinstance(first.get(c), str)), None)
    value_col = next(
        (
            c
            for c in columns
            if isinstance(first.get(c), (int, float))
            and not isinstance(first.get(c), bool)
            and not _ID_COL_RE.search(c)
        ),
        None,
    )
    if not label_col or not value_col:
        return None

    chart_type = "line" if _TIME_COL_RE.search(label_col) else "bar"
    return {
        "chart_type": chart_type,
        "label_col": label_col,
        "value_col": value_col,
    }
