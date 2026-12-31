"""Customer PostgreSQL / Supabase connection management, schema discovery, and tenant engine isolation."""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Engine

from services.auth_service import write_audit_log
from services.connectors import (
    CONNECTOR_BY_ID,
    POSTGRES_WIRE_PROVIDERS,
    REMOTE_PROVIDERS,
    discover_connector_schema,
    pack_connector_secret,
    test_connector_connection,
    unpack_connector_secret,
)
from services.security import (
    SSRFValidationError,
    decrypt_secret,
    encrypt_secret,
    mask_host,
    validate_remote_host_ssrf,
)
from services.supabase_client import create_service_client

ALLOWED_PROVIDERS = REMOTE_PROVIDERS
ALLOWED_SSLMODES = frozenset({"require", "verify-ca", "verify-full", "prefer"})
_PREFER_SSLMODE_PROVIDERS = frozenset(
    pid
    for pid, meta in CONNECTOR_BY_ID.items()
    if any(
        f.get("key") == "sslmode" and "prefer" in (f.get("options") or ())
        for f in (meta.get("fields") or ())
    )
)
MAX_TABLES_IN_PROMPT = 40
MAX_COLUMNS_PER_TABLE_IN_PROMPT = 30
_MONGO_ATLAS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.mongodb\.net$"
)

logger = logging.getLogger(__name__)

# Tenant-isolated SQLAlchemy engine registry keyed strictly by
# (user_id, connection_id, config_digest) so pooled sessions can never cross tenants
# or retain stale credentials.
_ENGINE_CACHE: dict[tuple[str, str, str], Engine] = {}
_ENGINE_LOCK = threading.Lock()


class ConnectionServiceError(Exception):
    """Safe user-facing connection error (never contains credentials)."""


def _raise_safe_db_save_error(exc: Exception, *, name: str, provider: str) -> None:
    """Translate PostgREST/DB errors into clear, safe user-facing messages."""
    code = str(getattr(exc, "code", "") or "")
    msg = str(getattr(exc, "message", "") or str(exc) or "")
    lower = msg.lower()
    if code == "23505" or "duplicate key" in lower:
        raise ConnectionServiceError(
            f"A connection named '{name}' already exists. Choose a different Connection Name."
        ) from exc
    if code == "23514" or "check constraint" in lower:
        raise ConnectionServiceError(
            f"Provider '{provider}' or SSL mode is not permitted by the database schema."
        ) from exc
    if code in ("42P01", "PGRST205") or "does not exist" in lower:
        raise ConnectionServiceError(
            "Saved connections table is not initialized in Supabase."
        ) from exc
    suffix = f" (code: {code})" if code else f" ({exc.__class__.__name__})"
    raise ConnectionServiceError(
        f"Could not save '{name}' ({provider}) due to a database error{suffix}."
    ) from exc


@dataclass(frozen=True)
class ConnectionSummary:
    """Public metadata for a user's saved database connection (never holds passwords)."""

    id: str
    user_id: str
    name: str
    provider: str
    host: str
    port: int
    dbname: str
    db_user: str
    sslmode: str
    selected_tables: list[str]
    cached_schema: dict[str, list[dict[str, str]]]
    last_status: str
    last_tested_at: str | None


def validate_connection_inputs(
    *,
    name: str,
    provider: str,
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    sslmode: str = "require",
) -> dict[str, Any]:
    """Validate and normalize customer database connection fields and run SSRF check."""
    cleaned_name = (name or "").strip()
    if not cleaned_name or len(cleaned_name) > 80:
        raise ConnectionServiceError("Connection name must be 1 to 80 characters.")

    cleaned_provider = (provider or "postgresql").strip().lower()
    if cleaned_provider not in ALLOWED_PROVIDERS:
        raise ConnectionServiceError(f"Unsupported provider: {cleaned_provider}")

    meta = CONNECTOR_BY_ID.get(cleaned_provider) or {}
    default_port = int(meta.get("default_port") or 5432)

    cleaned_host = (host or "").strip()
    if cleaned_provider == "bigquery" and not cleaned_host:
        cleaned_host = "bigquery.googleapis.com"
    elif cleaned_provider == "duckdb" and not cleaned_host:
        cleaned_host = "api.motherduck.com"
    elif cleaned_provider == "cloudflare_d1" and not cleaned_host:
        cleaned_host = "api.cloudflare.com"

    # SSRF validation for network hostnames (skip account-ID / SRV-only cloud providers)
    if cleaned_provider not in ("snowflake", "bigquery", "duckdb", "cloudflare_d1"):
        host_to_check = cleaned_host
        if "://" in host_to_check:
            import urllib.parse as _up

            host_to_check = (_up.urlparse(host_to_check).hostname or "").strip()
        if not host_to_check:
            raise ConnectionServiceError("Database host is required.")
        is_mongo_atlas_srv = (
            cleaned_provider == "mongodb"
            and host_to_check.lower().endswith(".mongodb.net")
        )
        if is_mongo_atlas_srv:
            # Validate hostname syntax before skipping A/AAAA SSRF lookup for SRV-only Atlas hosts.
            if (
                any(ch.isspace() for ch in host_to_check)
                or any(ch in host_to_check for ch in ("/", "\\", "@", "?", "#"))
                or not _MONGO_ATLAS_HOST_RE.match(host_to_check.lower())
            ):
                raise ConnectionServiceError("Enter a valid MongoDB Atlas .mongodb.net hostname.")
        else:
            try:
                validate_remote_host_ssrf(host_to_check)
            except SSRFValidationError as exc:
                raise ConnectionServiceError(str(exc)) from exc
        cleaned_host = host_to_check
    elif not cleaned_host:
        raise ConnectionServiceError("Host / Account identifier is required.")

    if isinstance(port, bool):
        raise ConnectionServiceError("Port must be a number between 1 and 65535.")
    try:
        port_int = int(port) if port not in (None, "", 0) else default_port
    except (TypeError, ValueError) as exc:
        raise ConnectionServiceError("Port must be a number between 1 and 65535.") from exc
    if not 1 <= port_int <= 65535:
        raise ConnectionServiceError("Port must be between 1 and 65535.")

    cleaned_dbname = (dbname or "").strip()
    if not cleaned_dbname or len(cleaned_dbname) > 120:
        raise ConnectionServiceError("Database / Project name is required.")

    cleaned_user = (db_user or "").strip()
    if not cleaned_user and cleaned_provider in ("bigquery", "databricks", "duckdb", "turso", "cloudflare_d1"):
        cleaned_user = "-"
    if not cleaned_user or len(cleaned_user) > 120:
        raise ConnectionServiceError("Database username is required.")

    cleaned_ssl = (sslmode or "require").strip().lower()
    if cleaned_ssl not in ALLOWED_SSLMODES:
        raise ConnectionServiceError(
            "SSL mode must be one of: require, verify-ca, verify-full, prefer."
        )
    if cleaned_ssl == "prefer" and cleaned_provider not in _PREFER_SSLMODE_PROVIDERS:
        raise ConnectionServiceError(
            f"SSL mode 'prefer' is not supported for provider '{cleaned_provider}'."
        )

    return {
        "name": cleaned_name,
        "provider": cleaned_provider,
        "host": cleaned_host,
        "port": port_int,
        "dbname": cleaned_dbname,
        "db_user": cleaned_user,
        "sslmode": cleaned_ssl,
    }


def build_customer_postgres_engine(
    *,
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    password: str,
    sslmode: str = "require",
    connect_timeout: int = 10,
) -> Engine:
    """Create an isolated PostgreSQL SQLAlchemy engine after validating SSRF rules."""
    resolved_ips = validate_remote_host_ssrf(host)
    normalized_sslmode = (sslmode or "").strip().lower()
    if normalized_sslmode not in (ALLOWED_SSLMODES - {"prefer"}):
        raise ConnectionServiceError("Invalid SSL mode.")

    url = URL.create(
        "postgresql+psycopg2",
        username=db_user,
        password=password,
        host=host,
        port=int(port),
        database=dbname,
    )
    connect_args: dict[str, Any] = {
        "connect_timeout": connect_timeout,
        "sslmode": normalized_sslmode,
    }
    if resolved_ips:
        # Pin validated public IP to prevent DNS-rebinding TOCTOU while keeping host for TLS SNI.
        connect_args["hostaddr"] = resolved_ips[0]
    return create_engine(
        url,
        pool_size=2,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


def get_tenant_engine(
    *,
    user_id: str,
    connection_id: str,
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    encrypted_password: str,
    sslmode: str = "require",
    encryption_key: str | None = None,
) -> Engine:
    """Return a cached SQLAlchemy engine strictly isolated by (user_id, connection_id, config_digest)."""
    raw_secret = decrypt_secret(
        encrypted_password, encryption_key=encryption_key
    )
    plaintext_password, _ = unpack_connector_secret(raw_secret)
    digest_source = (
        f"{user_id}|{connection_id}|{host}|{port}|{dbname}|{db_user}|{sslmode}|{encrypted_password}"
    )
    digest = hashlib.sha256(digest_source.encode("utf-8")).hexdigest()[:24]
    cache_key = (user_id, connection_id, digest)

    stale_engines: list[Engine] = []
    with _ENGINE_LOCK:
        # Evict any older config versions for the same (user_id, connection_id).
        stale_keys = [
            key
            for key in _ENGINE_CACHE
            if key[0] == user_id and key[1] == connection_id and key != cache_key
        ]
        for stale in stale_keys:
            stale_engines.append(_ENGINE_CACHE.pop(stale))
        cached_engine = _ENGINE_CACHE.get(cache_key)

    for old_engine in stale_engines:
        old_engine.dispose()
    if cached_engine is not None:
        return cached_engine

    # Build engine (including DNS SSRF check) outside _ENGINE_LOCK.
    try:
        new_engine = build_customer_postgres_engine(
            host=host,
            port=port,
            dbname=dbname,
            db_user=db_user,
            password=plaintext_password,
            sslmode=sslmode,
        )
    except SSRFValidationError as exc:
        raise ConnectionServiceError(str(exc)) from exc
    stale_after: list[Engine] = []
    duplicate_engine: Engine | None = None
    with _ENGINE_LOCK:
        stale_keys = [
            key
            for key in _ENGINE_CACHE
            if key[0] == user_id and key[1] == connection_id and key != cache_key
        ]
        for stale in stale_keys:
            stale_after.append(_ENGINE_CACHE.pop(stale))
        existing = _ENGINE_CACHE.get(cache_key)
        if existing is not None:
            result_engine = existing
            duplicate_engine = new_engine
        else:
            _ENGINE_CACHE[cache_key] = new_engine
            result_engine = new_engine

    for old_engine in stale_after:
        old_engine.dispose()
    if duplicate_engine is not None:
        duplicate_engine.dispose()
    return result_engine


def dispose_tenant_engines(user_id: str, connection_id: str | None = None) -> int:
    """Dispose cached engines for a user (or specific connection)."""
    disposed = 0
    with _ENGINE_LOCK:
        targets = [
            key
            for key in _ENGINE_CACHE
            if key[0] == user_id and (connection_id is None or key[1] == connection_id)
        ]
        for key in targets:
            engine = _ENGINE_CACHE.pop(key)
            engine.dispose()
            disposed += 1
    return disposed


def test_postgres_connection(
    *,
    provider: str = "postgresql",
    host: str = "",
    port: int = 5432,
    dbname: str = "",
    db_user: str = "",
    password: str = "",
    sslmode: str = "require",
    extra: dict[str, Any] | None = None,
) -> None:
    """Verify live read-only connectivity (`SELECT 1` or ping) for any remote provider."""
    validated = validate_connection_inputs(
        name="connection-test",
        provider=provider,
        host=host,
        port=port,
        dbname=dbname,
        db_user=db_user,
        sslmode=sslmode,
    )
    if validated["provider"] not in POSTGRES_WIRE_PROVIDERS:
        try:
            test_connector_connection(
                provider=validated["provider"],
                host=validated["host"],
                port=validated["port"],
                dbname=validated["dbname"],
                db_user=validated["db_user"],
                password=password,
                sslmode=validated["sslmode"],
                extra=extra,
            )
            return
        except ConnectionServiceError:
            raise
        except Exception as exc:
            logger.warning("Connector test failed (%s): %s", validated["provider"], exc.__class__.__name__)
            raise ConnectionServiceError(
                f"Could not connect to {validated['provider']}. Verify host, credentials, and network access."
            ) from exc

    try:
        engine = build_customer_postgres_engine(
            host=validated["host"],
            port=validated["port"],
            dbname=validated["dbname"],
            db_user=validated["db_user"],
            password=password,
            sslmode=validated["sslmode"],
        )
    except SSRFValidationError as exc:
        raise ConnectionServiceError(str(exc)) from exc
    try:
        with engine.connect() as conn:
            with conn.begin():
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql("SET LOCAL statement_timeout = '5000ms'")
                conn.exec_driver_sql("SELECT 1")
    except Exception as exc:
        logger.warning(
            "Connection test failed for host=%s: %s",
            mask_host(host),
            exc.__class__.__name__,
        )
        raise ConnectionServiceError(
            "Could not connect to the database. Check host, port, SSL mode, database name, and read-only user credentials."
        ) from exc
    finally:
        engine.dispose()


def discover_public_schema(engine: Engine) -> dict[str, list[dict[str, str]]]:
    """Inspect readable tables and columns in PostgreSQL `public` schema."""
    sql_tables = """
        SELECT c.table_name, c.column_name, c.data_type, c.is_nullable
        FROM information_schema.columns c
        JOIN information_schema.tables t
          ON t.table_schema = c.table_schema
         AND t.table_name = c.table_name
        WHERE c.table_schema = 'public'
          AND t.table_type IN ('BASE TABLE', 'VIEW')
        ORDER BY c.table_name, c.ordinal_position
    """
    schema: dict[str, list[dict[str, str]]] = {}
    with engine.connect() as conn:
        with conn.begin():
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            conn.exec_driver_sql("SET LOCAL statement_timeout = '5000ms'")
            rows = conn.exec_driver_sql(sql_tables).fetchall()

    for table_name, column_name, data_type, is_nullable in rows:
        schema.setdefault(str(table_name), []).append(
            {
                "column": str(column_name),
                "type": str(data_type),
                "nullable": str(is_nullable),
            }
        )
    return schema


def format_schema_for_prompt(
    schema: dict[str, list[dict[str, str]]],
    selected_tables: list[str] | None = None,
    provider: str | None = None,
    dialect: str | None = None,
) -> str:
    """Format permitted tables and columns concisely for the LLM prompt."""
    tables = (
        [t for t in selected_tables if t in schema]
        if selected_tables is not None
        else list(schema.keys())
    )
    if provider and provider not in POSTGRES_WIRE_PROVIDERS:
        meta = CONNECTOR_BY_ID.get(provider) or {}
        label = str(meta.get("name") or dialect or provider)
        header = f"{label} tables and columns available to query:"
    elif dialect and dialect.lower() not in ("postgres", "postgresql"):
        header = f"{dialect} tables and columns available to query:"
    else:
        header = "PostgreSQL public schema tables and columns available to query:"
    lines = [header]
    for table_name in tables[:MAX_TABLES_IN_PROMPT]:
        cols = schema.get(table_name, [])[:MAX_COLUMNS_PER_TABLE_IN_PROMPT]
        col_desc = ", ".join(f"{col['column']} ({col['type']})" for col in cols)
        lines.append(f"- {table_name}: {col_desc}")
    return "\n".join(lines)


def _apply_scope_filter(query: Any, *, user_id: str, tenant_id: str | None) -> Any:
    """Scope a user_connections query to a tenant workspace or strictly solo (tenant_id IS NULL)."""
    if tenant_id:
        return query.eq("tenant_id", tenant_id)
    return query.eq("user_id", user_id).is_("tenant_id", "null")


def _row_to_summary(row: dict[str, Any]) -> ConnectionSummary:
    return ConnectionSummary(
        id=str(row["id"]),
        user_id=str(row["user_id"]),
        name=str(row["name"]),
        provider=str(row.get("provider", "postgresql")),
        host=str(row["host"]),
        port=int(row["port"]),
        dbname=str(row["dbname"]),
        db_user=str(row["db_user"]),
        sslmode=str(row.get("sslmode", "require")),
        selected_tables=list(row.get("selected_tables") or []),
        cached_schema=dict(row.get("cached_schema") or {}),
        last_status=str(row.get("last_status", "untested")),
        last_tested_at=row.get("last_tested_at"),
    )


def list_user_connections(
    user_id: str,
    *,
    tenant_id: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> list[ConnectionSummary]:
    """List saved connections owned strictly by `tenant_id` (or `user_id` if no tenant)."""
    client = service_client_factory()
    query = (
        client.table("user_connections")
        .select(
            "id, user_id, name, provider, host, port, dbname, db_user, sslmode, "
            "selected_tables, cached_schema, last_status, last_tested_at"
        )
    )
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    response = query.order("created_at", desc=True).execute()
    rows = getattr(response, "data", None) or []
    return [_row_to_summary(row) for row in rows]


def save_user_connection(
    *,
    user_id: str,
    user_email: str,
    name: str,
    provider: str,
    host: str = "",
    port: int = 0,
    dbname: str = "",
    db_user: str = "",
    password: str = "",
    sslmode: str = "require",
    extra: dict[str, Any] | None = None,
    discover_schema: bool = True,
    tenant_id: str | None = None,
    encryption_key: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> ConnectionSummary:
    """Validate, encrypt credentials, test connectivity, discover schema, and save connection."""
    validated = validate_connection_inputs(
        name=name,
        provider=provider,
        host=host,
        port=port,
        dbname=dbname,
        db_user=db_user,
        sslmode=sslmode,
    )
    if not password or not str(password).strip():
        raise ConnectionServiceError("Database password or API token is required.")

    packed_secret = pack_connector_secret(password, extra)
    encrypted = encrypt_secret(packed_secret, encryption_key=encryption_key)

    schema_map: dict[str, list[dict[str, str]]] = {}
    selected: list[str] = []
    status = "untested"
    tested_at: str | None = None

    if discover_schema:
        if validated["provider"] in POSTGRES_WIRE_PROVIDERS:
            try:
                engine = build_customer_postgres_engine(
                    host=validated["host"],
                    port=validated["port"],
                    dbname=validated["dbname"],
                    db_user=validated["db_user"],
                    password=password,
                    sslmode=validated["sslmode"],
                )
            except SSRFValidationError as exc:
                raise ConnectionServiceError(str(exc)) from exc
            try:
                schema_map = discover_public_schema(engine)
                selected = list(schema_map.keys())[:MAX_TABLES_IN_PROMPT]
                status = "ok"
                tested_at = datetime.now(timezone.utc).isoformat()
            except Exception as exc:
                logger.warning(
                    "Schema discovery failed during save for user_id=%s host=%s: %s",
                    user_id,
                    mask_host(validated["host"]),
                    exc.__class__.__name__,
                )
                raise ConnectionServiceError(
                    "Could not connect or inspect schema on that database. Verify credentials and SSL settings."
                ) from exc
            finally:
                engine.dispose()
        else:
            try:
                schema_map = discover_connector_schema(
                    provider=validated["provider"],
                    host=validated["host"],
                    port=validated["port"],
                    dbname=validated["dbname"],
                    db_user=validated["db_user"],
                    password=password,
                    sslmode=validated["sslmode"],
                    extra=extra,
                )
                selected = list(schema_map.keys())[:MAX_TABLES_IN_PROMPT]
                status = "ok"
                tested_at = datetime.now(timezone.utc).isoformat()
            except Exception as exc:
                logger.warning(
                    "Schema discovery failed (%s) for user_id=%s: %s",
                    validated["provider"],
                    user_id,
                    exc.__class__.__name__,
                )
                raise ConnectionServiceError(
                    f"Could not connect or inspect schema on {validated['provider']}. Verify credentials and access."
                ) from exc

    payload = {
        "user_id": user_id,
        **({"tenant_id": tenant_id} if tenant_id else {}),
        **validated,
        "encrypted_password": encrypted,
        "selected_tables": selected,
        "cached_schema": schema_map,
        "last_status": status,
        "last_tested_at": tested_at,
    }
    client = service_client_factory()
    existing_rows: list[dict[str, Any]] = []
    try:
        dup_query = client.table("user_connections").select("id,tenant_id,user_id")
        dup_query = _apply_scope_filter(dup_query, user_id=user_id, tenant_id=tenant_id)
        existing_res = dup_query.eq("name", validated["name"]).limit(1).execute()
        existing_rows = getattr(existing_res, "data", None) or []
    except AttributeError:
        existing_rows = []

    if existing_rows:
        existing = existing_rows[0]
        if (existing.get("tenant_id") or None) != (tenant_id or None):
            raise ConnectionServiceError(
                f"A connection named '{validated['name']}' already exists in another workspace. Choose a different Connection Name."
            )
        conn_id = str(existing["id"])
        # Preserve the original creator's user_id when another tenant admin updates the connection.
        update_payload = dict(payload)
        if existing.get("user_id"):
            update_payload["user_id"] = existing["user_id"]
        else:
            update_payload.pop("user_id", None)
        try:
            update_query = client.table("user_connections").update(update_payload).eq("id", conn_id)
            update_query = _apply_scope_filter(update_query, user_id=user_id, tenant_id=tenant_id)
            response = update_query.execute()
        except Exception as exc:
            logger.warning("Failed updating connection %s (%s): %s", conn_id, validated["provider"], exc.__class__.__name__)
            _raise_safe_db_save_error(exc, name=validated["name"], provider=validated["provider"])
        rows = getattr(response, "data", None) or []
        if not rows:
            raise ConnectionServiceError("Could not update database connection.")
        dispose_tenant_engines(tenant_id or user_id, connection_id=conn_id)
        write_audit_log(
            event_type="connection_updated",
            email=user_email,
            user_id=user_id,
            tenant_id=tenant_id,
            actor_role="user",
            status="success",
            detail=f"Updated connection '{validated['name']}' ({mask_host(validated['host'])})",
            service_client_factory=service_client_factory,
        )
        return _row_to_summary(rows[0])

    try:
        response = client.table("user_connections").insert(payload).execute()
    except Exception as exc:
        logger.warning("Failed inserting connection (%s): %s", validated["provider"], exc.__class__.__name__)
        _raise_safe_db_save_error(exc, name=validated["name"], provider=validated["provider"])
    rows = getattr(response, "data", None) or []
    if not rows:
        raise ConnectionServiceError("Could not save database connection.")

    write_audit_log(
        event_type="connection_added",
        email=user_email,
        user_id=user_id,
        tenant_id=tenant_id,
        actor_role="user",
        status="success",
        detail=f"Added connection '{validated['name']}' ({mask_host(validated['host'])})",
        service_client_factory=service_client_factory,
    )
    return _row_to_summary(rows[0])


def update_selected_tables(
    *,
    user_id: str,
    connection_id: str,
    selected_tables: list[str],
    tenant_id: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Update the permitted subset of tables for an owned connection."""
    cleaned = [t.strip() for t in selected_tables if isinstance(t, str) and t.strip()]
    client = service_client_factory()
    query = client.table("user_connections").update({"selected_tables": cleaned}).eq("id", connection_id)
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    query.execute()


def refresh_connection_schema(
    *,
    user_id: str,
    user_email: str,
    connection_id: str,
    tenant_id: str | None = None,
    encryption_key: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> ConnectionSummary:
    """Re-test and refresh public schema metadata strictly for `tenant_id` (or `user_id`)'s connection."""
    client = service_client_factory()
    query = client.table("user_connections").select("*").eq("id", connection_id)
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    response = query.limit(1).execute()
    rows = getattr(response, "data", None) or []
    if not rows:
        raise ConnectionServiceError("Database connection not found.")

    row = rows[0]
    provider = str(row.get("provider") or "postgresql").lower()
    scope_owner = tenant_id or user_id
    try:
        if provider in POSTGRES_WIRE_PROVIDERS:
            engine = get_tenant_engine(
                user_id=scope_owner,
                connection_id=str(row["id"]),
                host=str(row["host"]),
                port=int(row["port"]),
                dbname=str(row["dbname"]),
                db_user=str(row["db_user"]),
                encrypted_password=str(row["encrypted_password"]),
                sslmode=str(row.get("sslmode", "require")),
                encryption_key=encryption_key,
            )
            schema_map = discover_public_schema(engine)
        else:
            raw_secret = decrypt_secret(str(row["encrypted_password"]), encryption_key=encryption_key)
            secret, extra = unpack_connector_secret(raw_secret)
            schema_map = discover_connector_schema(
                provider=provider,
                host=str(row["host"]),
                port=int(row["port"]),
                dbname=str(row["dbname"]),
                db_user=str(row["db_user"]),
                password=secret,
                sslmode=str(row.get("sslmode", "require")),
                extra=extra,
            )
        raw_selected = row.get("selected_tables")
        if raw_selected is None:
            selected = list(schema_map.keys())[:MAX_TABLES_IN_PROMPT]
        else:
            selected = [t for t in raw_selected if t in schema_map]
        now_iso = datetime.now(timezone.utc).isoformat()
        update_query = (
            client.table("user_connections")
            .update(
                {
                    "cached_schema": schema_map,
                    "selected_tables": selected,
                    "last_status": "ok",
                    "last_tested_at": now_iso,
                }
            )
            .eq("id", connection_id)
        )
        update_query = _apply_scope_filter(update_query, user_id=user_id, tenant_id=tenant_id)
        updated = update_query.execute()
        updated_rows = getattr(updated, "data", None) or []
    except Exception as exc:
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            err_query = (
                client.table("user_connections")
                .update({"last_status": "error", "last_tested_at": now_iso})
                .eq("id", connection_id)
            )
            err_query = _apply_scope_filter(err_query, user_id=user_id, tenant_id=tenant_id)
            err_query.execute()
        except Exception as err_exc:
            logger.warning(
                "Failed updating error status for connection %s: %s",
                connection_id,
                err_exc.__class__.__name__,
            )
        try:
            write_audit_log(
                event_type="connection_tested",
                email=user_email,
                user_id=user_id,
                tenant_id=tenant_id,
                actor_role="user",
                status="failure",
                detail=f"Schema refresh failed for '{row['name']}'",
                service_client_factory=service_client_factory,
            )
        except Exception as audit_exc:
            logger.warning(
                "Failed writing failure audit log for connection %s: %s",
                connection_id,
                audit_exc.__class__.__name__,
            )
        raise ConnectionServiceError(
            "Connection health check failed. Verify credentials and network reachability."
        ) from exc

    # Audit outside try/except so an audit outage never overwrites last_status='ok'.
    try:
        write_audit_log(
            event_type="connection_tested",
            email=user_email,
            user_id=user_id,
            tenant_id=tenant_id,
            actor_role="user",
            status="success",
            detail=f"Refreshed schema for '{row['name']}' ({len(schema_map)} tables)",
            service_client_factory=service_client_factory,
        )
    except Exception as audit_exc:
        logger.warning(
            "Failed writing connection_tested audit log for %s: %s",
            connection_id,
            audit_exc.__class__.__name__,
        )
    return _row_to_summary(updated_rows[0] if updated_rows else {**row, "cached_schema": schema_map, "selected_tables": selected, "last_status": "ok", "last_tested_at": now_iso})


def get_owned_connection_engine(
    *,
    user_id: str,
    connection_id: str,
    tenant_id: str | None = None,
    encryption_key: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> tuple[ConnectionSummary, Engine]:
    """Fetch a connection owned strictly by `tenant_id` (or `user_id`) and return its isolated Engine."""
    client = service_client_factory()
    query = client.table("user_connections").select("*").eq("id", connection_id)
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    response = query.limit(1).execute()
    rows = getattr(response, "data", None) or []
    if not rows:
        raise ConnectionServiceError(
            "Database connection not found or access denied."
        )
    row = rows[0]
    scope_owner = tenant_id or user_id
    engine = get_tenant_engine(
        user_id=scope_owner,
        connection_id=str(row["id"]),
        host=str(row["host"]),
        port=int(row["port"]),
        dbname=str(row["dbname"]),
        db_user=str(row["db_user"]),
        encrypted_password=str(row["encrypted_password"]),
        sslmode=str(row.get("sslmode", "require")),
        encryption_key=encryption_key,
    )
    return _row_to_summary(row), engine


def get_owned_connection_context(
    *,
    user_id: str,
    connection_id: str,
    tenant_id: str | None = None,
    encryption_key: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> tuple[ConnectionSummary, Engine | None, str, dict[str, Any]]:
    """Fetch any owned connection (Postgres-wire or non-Postgres connector) for querying."""
    client = service_client_factory()
    query = client.table("user_connections").select("*").eq("id", connection_id)
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    response = query.limit(1).execute()
    rows = getattr(response, "data", None) or []
    if not rows:
        raise ConnectionServiceError("Database connection not found or access denied.")
    row = rows[0]
    summary = _row_to_summary(row)
    scope_owner = tenant_id or user_id
    if summary.provider in POSTGRES_WIRE_PROVIDERS:
        engine = get_tenant_engine(
            user_id=scope_owner,
            connection_id=summary.id,
            host=summary.host,
            port=summary.port,
            dbname=summary.dbname,
            db_user=summary.db_user,
            encrypted_password=str(row["encrypted_password"]),
            sslmode=summary.sslmode,
            encryption_key=encryption_key,
        )
        return summary, engine, "", {}
    raw_secret = decrypt_secret(str(row["encrypted_password"]), encryption_key=encryption_key)
    secret, extra = unpack_connector_secret(raw_secret)
    return summary, None, secret, extra


def delete_user_connection(
    *,
    user_id: str,
    user_email: str,
    connection_id: str,
    tenant_id: str | None = None,
    service_client_factory: Callable[[], Any] = create_service_client,
) -> None:
    """Delete a saved connection strictly owned by `tenant_id` (or `user_id`) and dispose pooled engines."""
    client = service_client_factory()
    query = client.table("user_connections").delete().eq("id", connection_id)
    query = _apply_scope_filter(query, user_id=user_id, tenant_id=tenant_id)
    response = query.execute()
    rows = getattr(response, "data", None) or []
    if not rows:
        raise ConnectionServiceError("Database connection not found or access denied.")
    dispose_tenant_engines(tenant_id or user_id, connection_id)
    write_audit_log(
        event_type="connection_deleted",
        email=user_email,
        user_id=user_id,
        tenant_id=tenant_id,
        actor_role="user",
        status="info",
        detail=f"Deleted connection id={connection_id}",
        service_client_factory=service_client_factory,
    )
