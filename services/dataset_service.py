"""Tenant-isolated CSV, Excel (.xlsx), and SQLite dataset uploads and read-only querying."""

from __future__ import annotations

import io
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pandas as pd
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine

from services.demo_db import DEMO_ALLOWED_FUNCTIONS
from services.sql_validation import parse_read_only_select

BASE_DIR = Path(__file__).resolve().parent.parent
USER_DATASETS_DIR = BASE_DIR / "data" / "user_datasets"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_IMPORT_ROWS = 50_000
ALLOWED_EXTENSIONS = {".csv", ".xlsx", ".db", ".sqlite", ".json", ".ndjson", ".parquet"}


class DatasetServiceError(RuntimeError):
    """Raised when dataset upload, lookup, or validation fails safely."""


def _safe_user_dir(user_id: str) -> Path:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (user_id or "").strip())
    if not cleaned:
        raise DatasetServiceError("Invalid user identity.")
    path = USER_DATASETS_DIR / cleaned
    path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_dataset_id(dataset_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (dataset_id or "").strip())
    if not cleaned:
        raise DatasetServiceError("Invalid dataset identifier.")
    return cleaned


def _sanitize_identifier(name: str, fallback: str = "col") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", (name or "").strip().lower()).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"{fallback}_{cleaned}" if cleaned else fallback
    return cleaned[:60]


def _dedupe_names(names: list[str], fallback: str = "col") -> list[str]:
    seen: dict[str, int] = {}
    out: list[str] = []
    for raw in names:
        base = _sanitize_identifier(str(raw), fallback=fallback)
        count = seen.get(base, 0) + 1
        seen[base] = count
        out.append(base if count == 1 else f"{base}_{count}")
    return out


def _meta_path(user_id: str) -> Path:
    return _safe_user_dir(user_id) / "datasets.json"


def _load_meta(user_id: str) -> list[dict[str, Any]]:
    path = _meta_path(user_id)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_meta(user_id: str, items: list[dict[str, Any]]) -> None:
    _meta_path(user_id).write_text(json.dumps(items, indent=2), encoding="utf-8")


def _introspect_sqlite(db_path: Path) -> dict[str, list[dict[str, str]]]:
    schema: dict[str, list[dict[str, str]]] = {}
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        for tbl in tables:
            safe_tbl = tbl.replace('"', '""')
            cols = cur.execute(f'PRAGMA table_info("{safe_tbl}")').fetchall()
            schema[tbl] = [
                {"column_name": str(c[1]), "data_type": str(c[2] or "TEXT")}
                for c in cols
            ]
    finally:
        conn.close()
    return schema


def format_sqlite_schema_for_prompt(schema: dict[str, list[dict[str, str]]]) -> str:
    lines = ["SQLite database schema:"]
    for table, cols in sorted(schema.items()):
        col_defs = ", ".join(f"{c['column_name']} {c['data_type']}" for c in cols)
        lines.append(f"- {table}({col_defs})")
    return "\n".join(lines)


def upload_user_dataset(
    user_id: str,
    filename: str,
    raw_bytes: bytes,
    dataset_name: str = "",
) -> dict[str, Any]:
    """Import a CSV, Excel (.xlsx), or SQLite (.db/.sqlite) file into a private per-user SQLite DB."""
    if not raw_bytes:
        raise DatasetServiceError("Uploaded file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise DatasetServiceError("File exceeds the 15 MB upload limit.")

    orig_name = Path(filename or "dataset").name
    ext = Path(orig_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise DatasetServiceError("Unsupported file type. Upload a .csv, .xlsx, .db, or .sqlite file.")

    user_dir = _safe_user_dir(user_id)
    dataset_id = uuid.uuid4().hex[:16]
    db_path = user_dir / f"{dataset_id}.db"
    stem = Path(orig_name).stem
    display_name = (dataset_name or stem or "Uploaded Dataset").strip()[:80]

    try:
        if ext == ".csv":
            if b"\x00" in raw_bytes:
                raise DatasetServiceError("Invalid CSV file content.")
            df = pd.read_csv(io.BytesIO(raw_bytes), nrows=MAX_IMPORT_ROWS)
            if df.empty and len(df.columns) == 0:
                raise DatasetServiceError("CSV file contains no columns.")
            df.columns = _dedupe_names([str(c) for c in df.columns], fallback="col")
            table_name = _sanitize_identifier(stem, fallback="uploaded_table")
            conn = sqlite3.connect(str(db_path))
            try:
                df.to_sql(table_name, conn, if_exists="replace", index=False)
                conn.commit()
            finally:
                conn.close()

        elif ext == ".xlsx":
            if raw_bytes[:4] not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                raise DatasetServiceError("Invalid Excel (.xlsx) file signature.")
            sheets = pd.read_excel(io.BytesIO(raw_bytes), sheet_name=None, nrows=MAX_IMPORT_ROWS, engine="openpyxl")
            if not sheets:
                raise DatasetServiceError("Excel workbook contains no sheets.")
            sheet_names = _dedupe_names(list(sheets.keys()), fallback="sheet")
            wrote_any = False
            conn = sqlite3.connect(str(db_path))
            try:
                for raw_sheet, safe_tbl in zip(sheets.keys(), sheet_names):
                    df = sheets[raw_sheet]
                    if len(df.columns) == 0:
                        continue
                    df.columns = _dedupe_names([str(c) for c in df.columns], fallback="col")
                    df.to_sql(safe_tbl, conn, if_exists="replace", index=False)
                    wrote_any = True
                conn.commit()
            finally:
                conn.close()
            if not wrote_any:
                raise DatasetServiceError("Excel workbook sheets contain no columns.")

        elif ext in (".json", ".ndjson"):
            if b"\x00" in raw_bytes:
                raise DatasetServiceError("Invalid JSON file content.")
            df = pd.read_json(io.BytesIO(raw_bytes), lines=(ext == ".ndjson"))
            if len(df) > MAX_IMPORT_ROWS:
                df = df.head(MAX_IMPORT_ROWS)
            if df.empty and len(df.columns) == 0:
                raise DatasetServiceError("JSON file contains no columns.")
            for col in df.columns:
                if df[col].apply(lambda v: isinstance(v, (dict, list))).any():
                    df[col] = df[col].apply(lambda v: json.dumps(v) if isinstance(v, (dict, list)) else v)
            df.columns = _dedupe_names([str(c) for c in df.columns], fallback="col")
            table_name = _sanitize_identifier(stem, fallback="json_table")
            conn = sqlite3.connect(str(db_path))
            try:
                df.to_sql(table_name, conn, if_exists="replace", index=False)
                conn.commit()
            finally:
                conn.close()

        elif ext == ".parquet":
            if len(raw_bytes) < 8 or raw_bytes[:4] != b"PAR1" or raw_bytes[-4:] != b"PAR1":
                raise DatasetServiceError("Invalid Parquet file signature.")
            import duckdb
            import tempfile

            with tempfile.NamedTemporaryFile(suffix=".parquet", delete=True) as tmp_pq:
                tmp_pq.write(raw_bytes)
                tmp_pq.flush()
                dcon = duckdb.connect(":memory:")
                try:
                    df = dcon.execute(f"SELECT * FROM read_parquet(?) LIMIT {MAX_IMPORT_ROWS}", [tmp_pq.name]).fetchdf()
                finally:
                    dcon.close()
            if len(df.columns) == 0:
                raise DatasetServiceError("Parquet file contains no columns.")
            df.columns = _dedupe_names([str(c) for c in df.columns], fallback="col")
            table_name = _sanitize_identifier(stem, fallback="parquet_table")
            conn = sqlite3.connect(str(db_path))
            try:
                df.to_sql(table_name, conn, if_exists="replace", index=False)
                conn.commit()
            finally:
                conn.close()

        else:
            if not raw_bytes.startswith(b"SQLite format 3\x00"):
                raise DatasetServiceError("Invalid SQLite file header.")
            db_path.write_bytes(raw_bytes)

        schema = _introspect_sqlite(db_path)
        if not schema:
            raise DatasetServiceError("No queryable tables found in the uploaded file.")
    except DatasetServiceError:
        db_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        db_path.unlink(missing_ok=True)
        raise DatasetServiceError(f"Could not import {orig_name}: {exc}") from exc

    record = {
        "id": dataset_id,
        "name": display_name,
        "source_type": ext.lstrip("."),
        "original_filename": orig_name,
        "tables": sorted(schema.keys()),
        "cached_schema": schema,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    items = _load_meta(user_id)
    items.insert(0, record)
    _save_meta(user_id, items)
    return record


def list_user_datasets(user_id: str) -> list[dict[str, Any]]:
    return _load_meta(user_id)


def delete_user_dataset(user_id: str, dataset_id: str) -> bool:
    safe_id = _safe_dataset_id(dataset_id)
    items = _load_meta(user_id)
    remaining = [item for item in items if item.get("id") != safe_id]
    if len(remaining) == len(items):
        return False
    _save_meta(user_id, remaining)
    (_safe_user_dir(user_id) / f"{safe_id}.db").unlink(missing_ok=True)
    return True


def create_readonly_sqlite_engine(db_path: Path) -> Engine:
    resolved = db_path.resolve()
    engine = create_engine(
        f"sqlite+pysqlite:///file:{resolved.as_posix()}?mode=ro&uri=true",
        connect_args={"uri": True, "check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _enforce_ro(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA query_only = ON;")
        cur.close()

    return engine


def execute_readonly_sqlite_query(
    engine: Engine,
    sql: str,
    params: dict[str, Any] | None = None,
    *,
    allowed_tables: frozenset[str],
    max_rows: int = 100,
) -> pd.DataFrame:
    """Validate and execute a single SELECT against a user's uploaded SQLite dataset."""
    ast = parse_read_only_select(
        sql,
        allowed_tables=allowed_tables,
        allowed_functions=DEMO_ALLOWED_FUNCTIONS,
        dialect="sqlite",
    )
    normalized_sql = ast.sql(dialect="sqlite")
    wrapped_sql = f"SELECT * FROM ({normalized_sql}) AS dataset_result LIMIT {int(max_rows)}"

    with engine.connect() as conn:
        result = conn.exec_driver_sql(wrapped_sql, dict(params) if params else {})
        rows = result.fetchall()
        columns = list(result.keys())
        return pd.DataFrame(rows, columns=columns)


def get_owned_dataset_context(
    user_id: str,
    dataset_id: str,
    *,
    allowed_tables_filter: set[str] | None = None,
) -> tuple[Callable[[], Engine], str, set[str]]:
    safe_id = _safe_dataset_id(dataset_id)
    items = _load_meta(user_id)
    record = next((item for item in items if item.get("id") == safe_id), None)
    if record is None:
        raise DatasetServiceError("Dataset not found or access denied.")

    db_path = _safe_user_dir(user_id) / f"{safe_id}.db"
    if not db_path.exists():
        raise DatasetServiceError("Dataset file is missing on disk.")

    schema = record.get("cached_schema") or _introspect_sqlite(db_path)
    if allowed_tables_filter is not None:
        schema = {t: cols for t, cols in schema.items() if t in allowed_tables_filter}
    schema_text = format_sqlite_schema_for_prompt(schema)
    allowed_tables = set(schema.keys())

    def _engine_factory() -> Engine:
        return create_readonly_sqlite_engine(db_path)

    return _engine_factory, schema_text, allowed_tables


def import_url_dataset(
    user_id: str,
    url: str,
    dataset_name: str = "",
) -> dict[str, Any]:
    """Download a public Google Sheet or remote CSV URL (SSRF-checked) into a private SQLite DB."""
    import urllib.parse
    import urllib.request
    from services.security import SSRFValidationError, validate_remote_host_ssrf

    cleaned_url = (url or "").strip()
    parsed = urllib.parse.urlparse(cleaned_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise DatasetServiceError("Enter a valid https:// Google Sheets or CSV URL.")

    try:
        validate_remote_host_ssrf(parsed.hostname)
    except SSRFValidationError as exc:
        raise DatasetServiceError(str(exc)) from exc

    # Convert standard Google Sheets link -> CSV export link automatically
    sheet_match = re.match(r"^/spreadsheets/d/([A-Za-z0-9_-]+)", parsed.path or "")
    if parsed.hostname == "docs.google.com" and sheet_match:
        sheet_id = sheet_match.group(1)
        cleaned_url = f"https://docs.google.com/spreadsheets/d/{sheet_id}/export?format=csv"

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise DatasetServiceError("Redirects are not allowed for remote dataset imports.")

    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(cleaned_url, headers={"User-Agent": "DataDesk/1.0"})
    try:
        with opener.open(req, timeout=15) as resp:
            raw_bytes = resp.read(MAX_UPLOAD_BYTES + 1)
    except DatasetServiceError:
        raise
    except Exception as exc:
        raise DatasetServiceError(f"Could not fetch URL: {exc}") from exc

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise DatasetServiceError("Remote CSV exceeds the 15 MB import limit.")

    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", (dataset_name or parsed.path.split("/")[-1] or "sheet_data")).strip("_") or "sheet_data"
    return upload_user_dataset(user_id, f"{stem}.csv", raw_bytes, dataset_name=dataset_name or stem)
