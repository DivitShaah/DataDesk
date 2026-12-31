"""Tenant-isolated CSV, Excel (.xlsx), and SQLite dataset uploads and read-only querying."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import pandas as pd
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError

from services.demo_db import DEMO_ALLOWED_FUNCTIONS
from services.sql_validation import parse_read_only_select

BASE_DIR = Path(__file__).resolve().parent.parent
USER_DATASETS_DIR = BASE_DIR / "data" / "user_datasets"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_IMPORT_ROWS = 50_000
MAX_XLSX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_XLSX_SHEETS = 20
MAX_PARQUET_COLUMNS = 200
MAX_PARQUET_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MB
MAX_PARQUET_MEMORY_MB = 256
DATASET_QUERY_TIMEOUT_SECONDS = 5.0
ALLOWED_EXTENSIONS = {".csv", ".xlsx", ".db", ".sqlite", ".json", ".ndjson", ".parquet"}

_META_LOCK = threading.RLock()
_XLSX_WORKSHEET_RE = re.compile(r"^xl/worksheets/[^/]+\.xml$", re.IGNORECASE)
_XLSX_SHEET_TAG_RE = re.compile(rb"<(?:[A-Za-z0-9_]+:)?sheet\b")


class DatasetServiceError(RuntimeError):
    """Raised when dataset upload, lookup, or validation fails safely."""


def _safe_user_dir(user_id: str) -> Path:
    raw = (user_id or "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", raw)
    if not cleaned:
        raise DatasetServiceError("Invalid user identity.")
    # Hash any ID outside [a-z0-9-] so uppercase variants cannot collide on case-insensitive filesystems
    # and synthetic "_<hash>" suffixes cannot collide with literal IDs.
    if not re.fullmatch(r"[a-z0-9-]+", raw):
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        dirname = f"{cleaned[:40]}_{digest}"
    else:
        dirname = raw
    path = USER_DATASETS_DIR / dirname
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
    used: set[str] = set()
    next_idx: dict[str, int] = {}
    out: list[str] = []
    for raw in names:
        base = _sanitize_identifier(str(raw), fallback=fallback)
        if base not in used:
            candidate = base
        else:
            count = next_idx.get(base, 2)
            while f"{base}_{count}" in used:
                count += 1
            candidate = f"{base}_{count}"
            next_idx[base] = count + 1
        used.add(candidate)
        out.append(candidate)
    return out


def _meta_path(user_id: str) -> Path:
    return _safe_user_dir(user_id) / "datasets.json"


def _load_meta(user_id: str) -> list[dict[str, Any]]:
    path = _meta_path(user_id)
    with _META_LOCK:
        if not path.exists():
            return []
        raw = path.read_text(encoding="utf-8")
        if not raw.strip():
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DatasetServiceError(
                "Dataset metadata index is corrupted; refusing to overwrite existing metadata."
            ) from exc
        if not isinstance(data, list):
            raise DatasetServiceError(
                "Dataset metadata index has an unexpected format; refusing to overwrite existing metadata."
            )
        return data


def _save_meta(user_id: str, items: list[dict[str, Any]]) -> None:
    path = _meta_path(user_id)
    payload = json.dumps(items, indent=2)
    with _META_LOCK:
        fd, tmp_name = tempfile.mkstemp(prefix=".datasets_", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise


def _validate_xlsx_zip(raw_bytes: bytes) -> None:
    """Reject zip-bomb or excessive-sheet .xlsx uploads before openpyxl parses them."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            infos = zf.infolist()
            total_uncompressed = sum(max(0, info.file_size) for info in infos)
            if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise DatasetServiceError(
                    f"Excel workbook exceeds the {MAX_XLSX_UNCOMPRESSED_BYTES // (1024 * 1024)} MB uncompressed limit."
                )
            worksheet_count = sum(1 for info in infos if _XLSX_WORKSHEET_RE.match(info.filename))
            max_wb_xml_bytes = 5 * 1024 * 1024
            for wb_info in infos:
                if wb_info.filename.lower() != "xl/workbook.xml":
                    continue
                if wb_info.file_size > max_wb_xml_bytes:
                    raise DatasetServiceError(
                        "Excel workbook metadata exceeds the 5 MB limit."
                    )
                with zf.open(wb_info) as wb_fh:
                    wb_xml = wb_fh.read(max_wb_xml_bytes + 1)
                if len(wb_xml) > max_wb_xml_bytes:
                    raise DatasetServiceError(
                        "Excel workbook metadata exceeds the 5 MB limit."
                    )
                worksheet_count = max(worksheet_count, len(_XLSX_SHEET_TAG_RE.findall(wb_xml)))
            if worksheet_count > MAX_XLSX_SHEETS:
                raise DatasetServiceError(
                    f"Excel workbook exceeds the maximum allowed sheet count ({MAX_XLSX_SHEETS})."
                )
    except zipfile.BadZipFile as exc:
        raise DatasetServiceError("Invalid or corrupted Excel (.xlsx) archive.") from exc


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
        supported = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise DatasetServiceError(f"Unsupported file type. Upload a supported file ({supported}).")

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
            _validate_xlsx_zip(raw_bytes)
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

            with tempfile.NamedTemporaryFile(suffix=".parquet", delete=True) as tmp_pq:
                tmp_pq.write(raw_bytes)
                tmp_pq.flush()
                dcon = duckdb.connect(":memory:")
                try:
                    dcon.execute(f"SET memory_limit = '{MAX_PARQUET_MEMORY_MB}MB'")
                    desc = dcon.execute("DESCRIBE SELECT * FROM read_parquet(?)", [tmp_pq.name]).fetchall()
                    if len(desc) == 0:
                        raise DatasetServiceError("Parquet file contains no columns.")
                    if len(desc) > MAX_PARQUET_COLUMNS:
                        raise DatasetServiceError(
                            f"Parquet file exceeds the maximum allowed column count ({MAX_PARQUET_COLUMNS})."
                        )
                    uncompressed_row = dcon.execute(
                        "SELECT COALESCE(SUM(total_uncompressed_size), 0) FROM parquet_metadata(?)",
                        [tmp_pq.name],
                    ).fetchone()
                    total_uncompressed = int(uncompressed_row[0] or 0) if uncompressed_row else 0
                    if total_uncompressed > MAX_PARQUET_UNCOMPRESSED_BYTES:
                        raise DatasetServiceError(
                            f"Parquet file exceeds the {MAX_PARQUET_UNCOMPRESSED_BYTES // (1024 * 1024)} MB uncompressed limit."
                        )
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
        raise DatasetServiceError(f"Could not import {orig_name}. Verify the file format and try again.") from exc

    record = {
        "id": dataset_id,
        "name": display_name,
        "source_type": ext.lstrip("."),
        "original_filename": orig_name,
        "tables": sorted(schema.keys()),
        "cached_schema": schema,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        with _META_LOCK:
            items = _load_meta(user_id)
            items.insert(0, record)
            _save_meta(user_id, items)
    except Exception:
        db_path.unlink(missing_ok=True)
        raise
    return record


def list_user_datasets(user_id: str) -> list[dict[str, Any]]:
    return _load_meta(user_id)


def delete_user_dataset(user_id: str, dataset_id: str) -> bool:
    safe_id = _safe_dataset_id(dataset_id)
    with _META_LOCK:
        items = _load_meta(user_id)
        remaining = [item for item in items if item.get("id") != safe_id]
        if len(remaining) == len(items):
            return False
        db_path = _safe_user_dir(user_id) / f"{safe_id}.db"
        try:
            db_path.unlink(missing_ok=True)
        except OSError as exc:
            raise DatasetServiceError(
                "Could not delete dataset file because it is in use or inaccessible."
            ) from exc
        _save_meta(user_id, remaining)
    return True


def create_readonly_sqlite_engine(db_path: Path) -> Engine:
    resolved = db_path.resolve()
    encoded_path = quote(resolved.as_posix(), safe="/:")
    uri = f"file:{encoded_path}?mode=ro"
    engine = create_engine(
        "sqlite+pysqlite:///",
        creator=lambda: sqlite3.connect(uri, uri=True, check_same_thread=False),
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
    timeout_seconds: float | None = None,
) -> pd.DataFrame:
    """Validate and execute a single SELECT against a user's uploaded SQLite dataset."""
    limit = int(max_rows)
    if limit <= 0:
        raise ValueError("max_rows must be a positive integer.")
    ast = parse_read_only_select(
        sql,
        allowed_tables=allowed_tables,
        allowed_functions=DEMO_ALLOWED_FUNCTIONS,
        dialect="sqlite",
    )
    normalized_sql = ast.sql(dialect="sqlite")
    wrapped_sql = f"SELECT * FROM ({normalized_sql}) AS dataset_result LIMIT {limit}"

    deadline_seconds = (
        DATASET_QUERY_TIMEOUT_SECONDS
        if timeout_seconds is None
        else float(timeout_seconds)
    )
    deadline = time.monotonic() + deadline_seconds

    def _check_deadline() -> int:
        return 1 if time.monotonic() >= deadline else 0

    with engine.connect() as conn:
        raw_conn = getattr(conn.connection, "driver_connection", None) or getattr(
            conn.connection, "dbapi_connection", None
        )
        has_progress_handler = callable(getattr(raw_conn, "set_progress_handler", None))
        if has_progress_handler:
            raw_conn.set_progress_handler(_check_deadline, 1000)
        try:
            result = conn.exec_driver_sql(wrapped_sql, dict(params) if params else {})
            rows = result.fetchall()
            columns = list(result.keys())
            return pd.DataFrame(rows, columns=columns)
        except OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise DatasetServiceError(
                    f"Query exceeded the {deadline_seconds:.1f}s execution timeout."
                ) from exc
            raise
        finally:
            if has_progress_handler:
                raw_conn.set_progress_handler(None, 0)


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
    """Download a public Google Sheet or remote CSV URL (DNS-pinned SSRF-checked) into a private SQLite DB."""
    import urllib.parse
    from services.ai_providers import ProviderCallError, pinned_https_get_bytes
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

    try:
        raw_bytes = pinned_https_get_bytes(
            cleaned_url,
            max_bytes=MAX_UPLOAD_BYTES,
            timeout_seconds=15.0,
            user_agent="DataDesk/1.0",
            max_redirects=3,
        )
    except ProviderCallError as exc:
        raise DatasetServiceError(exc.safe_message) from exc
    except Exception as exc:
        raise DatasetServiceError("Could not fetch the remote URL. Verify the link is reachable and try again.") from exc

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise DatasetServiceError("Remote CSV exceeds the 15 MB import limit.")

    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", (dataset_name or parsed.path.split("/")[-1] or "sheet_data")).strip("_") or "sheet_data"
    return upload_user_dataset(user_id, f"{stem}.csv", raw_bytes, dataset_name=dataset_name or stem)
