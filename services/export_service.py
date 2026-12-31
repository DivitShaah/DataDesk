"""Safe CSV/Excel export helpers and automatic chart recommendations (Block 3)."""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
# Strip ASCII/C1 control chars plus Unicode whitespace/format/invisible chars before formula detection.
_LEADING_INVISIBLE_CHARS = (
    " "
    + "".join(chr(c) for c in range(0x00, 0x20))
    + "\x7f"
    + "".join(chr(c) for c in range(0x80, 0xA0))
    + "\u00a0\u00ad"
    + "".join(chr(c) for c in range(0x2000, 0x2010))
    + "".join(chr(c) for c in range(0x2028, 0x2030))
    + "".join(chr(c) for c in range(0x205F, 0x2070))
    + "\u3000\ufeff"
)
_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_INVALID_SHEET_CHARS_RE = re.compile(r"[\\/*?:\[\]]")
_TIME_COL_RE = re.compile(r"(date|month|year|week|day|time|quarter|period)", re.IGNORECASE)
_ID_COL_RE = re.compile(r"(^id$|_id$)", re.IGNORECASE)


def _excel_safe_cell(value: Any) -> Any:
    """Strip illegal XML control chars and neutralize formula injection for Excel cells."""
    if value is None or isinstance(value, (int, float, bool)):
        return sanitize_export_cell(value)
    return sanitize_export_cell(_ILLEGAL_XML_RE.sub("", str(value)))


def sanitize_export_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in string cell values."""
    if value is None:
        return ""
    if isinstance(value, (int, float, bool)):
        return value
    text = str(value)
    stripped = text.lstrip(_LEADING_INVISIBLE_CHARS)
    if text and (text[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES)):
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
    clean_sheet = _INVALID_SHEET_CHARS_RE.sub("_", _ILLEGAL_XML_RE.sub("", sheet_name or "")).strip(" \t\r\n'")
    ws.title = clean_sheet[:31].strip(" \t\r\n'") or "Results"

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="18181B", end_color="18181B", fill_type="solid")

    safe_cols = [str(_excel_safe_cell(c)) for c in columns]
    if safe_cols:
        ws.append(safe_cols)
        for col_idx in range(1, len(safe_cols) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = header_font
            cell.fill = header_fill
        ws.freeze_panes = "A2"

    for row in rows:
        ws.append([_excel_safe_cell(row.get(col)) for col in columns])

    for col_idx, col_name in enumerate(safe_cols, start=1):
        col_letter = ws.cell(row=1, column=col_idx).column_letter
        max_len = len(col_name)
        for row_idx in range(2, len(rows) + 2):
            val_str = str(ws.cell(row=row_idx, column=col_idx).value or "")
            if len(val_str) > max_len:
                max_len = len(val_str)
        ws.column_dimensions[col_letter].width = min(max(max_len + 4, 12), 48)

    if sql_text.strip():
        meta_title = "Query"
        existing_lower = {name.lower() for name in wb.sheetnames}
        if meta_title.lower() in existing_lower:
            idx = 2
            while f"Query ({idx})".lower() in existing_lower:
                idx += 1
            meta_title = f"Query ({idx})"
        meta_ws = wb.create_sheet(title=meta_title)
        meta_ws.append(["Field", "Value"])
        meta_ws.cell(row=1, column=1).font = header_font
        meta_ws.cell(row=1, column=2).font = header_font
        meta_ws.cell(row=1, column=1).fill = header_fill
        meta_ws.cell(row=1, column=2).fill = header_fill
        meta_ws.append(["Generated SQL", _excel_safe_cell(sql_text.strip())])
        meta_ws.append(["Exported At (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")])
        meta_ws.append(["Rows Exported", len(rows)])
        meta_ws.column_dimensions["A"].width = 22
        meta_ws.column_dimensions["B"].width = 80

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


_PDF_UNICODE_MAP = str.maketrans({
    "₹": "Rs.",
    "€": "EUR",
    "£": "GBP",
    "¥": "JPY",
    "—": "--",
    "–": "-",
    "…": "...",
    "•": "-",
    "‘": "'",
    "’": "'",
    "“": '"',
    "”": '"',
})


def _pdf_safe(value: Any) -> str:
    """Convert any cell/SQL value into a Latin-1 safe string for core PDF fonts."""
    text = "" if value is None else str(value)
    return text.translate(_PDF_UNICODE_MAP).encode("latin-1", "replace").decode("latin-1")


_PDF_MAX_CELL_LINES = 8


def _pdf_cell_text(value: Any, max_len: int, max_lines: int = _PDF_MAX_CELL_LINES) -> str:
    """Format and truncate a cell string so tall/wide cells stay within one PDF page height."""
    text = _pdf_safe(value).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True
    text = "\n".join(lines)
    if len(text) > max_len:
        return text[: max(1, max_len - 3)] + "..."
    if truncated:
        if len(text) + 3 > max_len:
            return text[: max(1, max_len - 3)] + "..."
        return text + "..."
    return text


def dataframe_to_pdf_bytes(
    columns: list[str],
    rows: list[dict[str, Any]],
    sql_text: str = "",
    query_label: str = "SQL Query",
    chart_png_bytes: bytes | None = None,
) -> bytes:
    """Render the generated query, output table, and optional chart image into a downloadable PDF."""
    from fpdf import FPDF
    from fpdf.fonts import FontFace

    orientation = "L" if len(columns) > 4 else "P"
    pdf = FPDF(orientation=orientation, unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.add_page()

    # 1. Generated Query
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(24, 24, 27)
    pdf.cell(0, 7, _pdf_safe(query_label or "SQL Query"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_fill_color(244, 244, 245)
    pdf.set_draw_color(212, 212, 216)
    pdf.set_font("Courier", "", 9)
    pdf.set_text_color(24, 24, 27)
    sql_body = _pdf_safe((sql_text or "").strip() or "SELECT 1;")
    pdf.multi_cell(0, 5, sql_body, border=1, fill=True)
    pdf.ln(5)

    # 2. Output Table
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(24, 24, 27)
    pdf.cell(0, 7, "Output Table", new_x="LMARGIN", new_y="NEXT")

    if not columns:
        pdf.set_font("Helvetica", "", 9.5)
        pdf.cell(0, 6, "No rows returned.")
        return bytes(pdf.output())

    headings_style = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(24, 24, 27))
    num_cols = len(columns)
    max_cell_chars = max(16, min(200, 1200 // max(1, num_cols)))
    table_font_size = 6.5 if num_cols > 20 else 8.5
    table_line_height = 4.5 if num_cols > 15 else 6
    pdf.set_font("Helvetica", "", table_font_size)
    pdf.set_fill_color(255, 255, 255)
    pdf.set_text_color(24, 24, 27)
    pdf.set_draw_color(228, 228, 231)

    with pdf.table(
        borders_layout="HORIZONTAL_LINES",
        cell_fill_color=(248, 248, 250),
        cell_fill_mode="ROWS",
        headings_style=headings_style,
        line_height=table_line_height,
        text_align="LEFT",
        width=int(pdf.epw),
    ) as table:
        hdr = table.row()
        for col in columns:
            hdr.cell(_pdf_cell_text(col, max_cell_chars))

        for row_dict in rows:
            trow = table.row()
            for col in columns:
                trow.cell(_pdf_cell_text(row_dict.get(col), max_cell_chars))

    if chart_png_bytes and chart_png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        pdf.ln(6)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(24, 24, 27)
        pdf.cell(0, 7, "Visual Analysis", new_x="LMARGIN", new_y="NEXT")
        try:
            pdf.image(io.BytesIO(chart_png_bytes), w=min(pdf.epw, 175))
        except Exception as exc:
            raise ValueError("Invalid or corrupt chart PNG image.") from exc

    return bytes(pdf.output())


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
