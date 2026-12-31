"""Unified 19-connector catalog, dialect mapping, schema discovery, and read-only execution."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import pandas as pd

from services.security import SSRFValidationError, validate_remote_host_ssrf
from services.sql_validation import parse_read_only_select

logger = logging.getLogger(__name__)

# Complete 19-connector catalog driving both backend validation and the dynamic UI.
CONNECTOR_CATALOG: list[dict[str, Any]] = [
    {
        "id": "postgresql",
        "name": "PostgreSQL",
        "category": "relational",
        "kind": "remote",
        "dialect": "postgres",
        "subtitle": "Standard PostgreSQL over TLS",
        "default_port": 5432,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Analytics DB"},
            {"key": "host", "label": "Host", "type": "text", "required": True, "placeholder": "db.example.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 5432},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "default": "postgres"},
            {"key": "db_user", "label": "Read-Only Username", "type": "text", "required": True, "placeholder": "readonly_user"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "SSL Mode", "type": "select", "options": ["require", "verify-ca", "verify-full"], "default": "require"},
        ],
    },
    {
        "id": "supabase",
        "name": "Supabase",
        "category": "relational",
        "kind": "remote",
        "dialect": "postgres",
        "subtitle": "Managed Postgres via Session Pooler",
        "default_port": 5432,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Supabase Prod"},
            {"key": "host", "label": "Pooler Host", "type": "text", "required": True, "placeholder": "aws-0-ap-south-1.pooler.supabase.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 5432},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "default": "postgres"},
            {"key": "db_user", "label": "Pooler Username", "type": "text", "required": True, "placeholder": "postgres.<project-ref>"},
            {"key": "password", "label": "Database Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "SSL Mode", "type": "select", "options": ["require", "verify-ca", "verify-full"], "default": "require"},
        ],
    },
    {
        "id": "neon",
        "name": "Neon",
        "category": "relational",
        "kind": "remote",
        "dialect": "postgres",
        "subtitle": "Serverless Cloud PostgreSQL",
        "default_port": 5432,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Neon Analytics"},
            {"key": "host", "label": "Endpoint Host", "type": "text", "required": True, "placeholder": "ep-cool-darkness-123.us-east-2.aws.neon.tech"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 5432},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "default": "neondb"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "neondb_owner"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "SSL Mode", "type": "select", "options": ["require", "verify-full"], "default": "require"},
        ],
    },
    {
        "id": "mysql",
        "name": "MySQL",
        "category": "relational",
        "kind": "remote",
        "dialect": "mysql",
        "subtitle": "MySQL 8.x / AWS RDS / PlanetScale",
        "default_port": 3306,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "MySQL Prod"},
            {"key": "host", "label": "Host", "type": "text", "required": True, "placeholder": "mysql.example.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 3306},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "placeholder": "app_db"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "readonly"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "TLS Mode", "type": "select", "options": ["require", "prefer"], "default": "require"},
        ],
    },
    {
        "id": "mariadb",
        "name": "MariaDB",
        "category": "relational",
        "kind": "remote",
        "dialect": "mysql",
        "subtitle": "MariaDB Server & SkySQL",
        "default_port": 3306,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "MariaDB Reporting"},
            {"key": "host", "label": "Host", "type": "text", "required": True, "placeholder": "mariadb.example.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 3306},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "placeholder": "reporting"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "reader"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "TLS Mode", "type": "select", "options": ["require", "prefer"], "default": "require"},
        ],
    },
    {
        "id": "mssql",
        "name": "SQL Server",
        "category": "relational",
        "kind": "remote",
        "dialect": "tsql",
        "subtitle": "Microsoft SQL Server & Azure SQL",
        "default_port": 1433,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Azure SQL"},
            {"key": "host", "label": "Server Host", "type": "text", "required": True, "placeholder": "myserver.database.windows.net"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 1433},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "placeholder": "SalesDW"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "sqlreader"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "Encrypt", "type": "select", "options": ["require", "verify-full"], "default": "require"},
        ],
    },
    {
        "id": "oracle",
        "name": "Oracle Database",
        "category": "relational",
        "kind": "remote",
        "dialect": "oracle",
        "subtitle": "Oracle Autonomous / Thin Mode",
        "default_port": 1521,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Oracle ERP"},
            {"key": "host", "label": "Host", "type": "text", "required": True, "placeholder": "ora.example.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 1521},
            {"key": "dbname", "label": "Service Name", "type": "text", "required": True, "placeholder": "ORCLPDB1"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "READ_USER"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
        ],
    },
    {
        "id": "snowflake",
        "name": "Snowflake",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "snowflake",
        "subtitle": "Cloud Data Warehouse (SQL API / SDK)",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Snowflake Prod"},
            {"key": "host", "label": "Account Identifier", "type": "text", "required": True, "placeholder": "myorg-account123"},
            {"key": "warehouse", "label": "Warehouse", "type": "text", "required": True, "placeholder": "COMPUTE_WH"},
            {"key": "dbname", "label": "Database", "type": "text", "required": True, "placeholder": "ANALYTICS"},
            {"key": "schema_name", "label": "Schema", "type": "text", "required": True, "default": "PUBLIC"},
            {"key": "role", "label": "Role (optional)", "type": "text", "required": False, "placeholder": "ANALYST"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "svc_nl2sql"},
            {"key": "password", "label": "Password / PAT", "type": "password", "required": True},
        ],
    },
    {
        "id": "bigquery",
        "name": "Google BigQuery",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "bigquery",
        "subtitle": "GCP Serverless Warehouse (REST API)",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "BigQuery Prod"},
            {"key": "dbname", "label": "GCP Project ID", "type": "text", "required": True, "placeholder": "my-gcp-project-123"},
            {"key": "schema_name", "label": "Dataset ID (optional)", "type": "text", "required": False, "placeholder": "analytics"},
            {"key": "password", "label": "Service Account JSON", "type": "textarea", "required": True, "placeholder": "{\"type\":\"service_account\", ...}"},
        ],
    },
    {
        "id": "redshift",
        "name": "Amazon Redshift",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "redshift",
        "subtitle": "AWS Redshift Cluster / Serverless",
        "default_port": 5439,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Redshift DW"},
            {"key": "host", "label": "Cluster / Workgroup Host", "type": "text", "required": True, "placeholder": "wg.123.us-east-1.redshift-serverless.amazonaws.com"},
            {"key": "port", "label": "Port", "type": "number", "required": True, "default": 5439},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "default": "dev"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "awsuser"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
            {"key": "sslmode", "label": "SSL Mode", "type": "select", "options": ["require", "verify-ca"], "default": "require"},
        ],
    },
    {
        "id": "databricks",
        "name": "Databricks SQL",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "databricks",
        "subtitle": "Lakehouse SQL Warehouse (REST API)",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Databricks Lakehouse"},
            {"key": "host", "label": "Server Hostname", "type": "text", "required": True, "placeholder": "adb-123456.azuredatabricks.net"},
            {"key": "http_path", "label": "HTTP Path", "type": "text", "required": True, "placeholder": "/sql/1.0/warehouses/abc123"},
            {"key": "dbname", "label": "Catalog", "type": "text", "required": True, "default": "hive_metastore"},
            {"key": "schema_name", "label": "Schema", "type": "text", "required": True, "default": "default"},
            {"key": "password", "label": "Personal Access Token", "type": "password", "required": True},
        ],
    },
    {
        "id": "clickhouse",
        "name": "ClickHouse",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "clickhouse",
        "subtitle": "Real-Time Analytical DB (HTTPS)",
        "default_port": 8443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "ClickHouse Events"},
            {"key": "host", "label": "Host", "type": "text", "required": True, "placeholder": "xyz.us-east-1.aws.clickhouse.cloud"},
            {"key": "port", "label": "HTTPS Port", "type": "number", "required": True, "default": 8443},
            {"key": "dbname", "label": "Database", "type": "text", "required": True, "default": "default"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "default": "default"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
        ],
    },
    {
        "id": "duckdb",
        "name": "DuckDB / MotherDuck",
        "category": "warehouse",
        "kind": "remote",
        "dialect": "duckdb",
        "subtitle": "MotherDuck Cloud Analytical SQL",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "MotherDuck"},
            {"key": "dbname", "label": "MotherDuck Database", "type": "text", "required": True, "default": "my_db"},
            {"key": "password", "label": "MotherDuck Service Token", "type": "password", "required": True},
        ],
    },
    {
        "id": "turso",
        "name": "Turso (libSQL)",
        "category": "edge",
        "kind": "remote",
        "dialect": "sqlite",
        "subtitle": "Edge SQLite over libSQL HTTPS",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Turso Edge DB"},
            {"key": "host", "label": "Database URL", "type": "text", "required": True, "placeholder": "libsql://mydb-org.turso.io"},
            {"key": "password", "label": "Auth Token", "type": "password", "required": True},
        ],
    },
    {
        "id": "cloudflare_d1",
        "name": "Cloudflare D1",
        "category": "edge",
        "kind": "remote",
        "dialect": "sqlite",
        "subtitle": "Serverless Edge SQLite (REST API)",
        "default_port": 443,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Cloudflare D1"},
            {"key": "account_id", "label": "Account ID", "type": "text", "required": True, "placeholder": "32-char Cloudflare Account ID"},
            {"key": "dbname", "label": "Database ID (UUID)", "type": "text", "required": True, "placeholder": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
            {"key": "password", "label": "API Token", "type": "password", "required": True},
        ],
    },
    {
        "id": "csv_excel_sqlite",
        "name": "CSV / Excel / SQLite",
        "category": "files",
        "kind": "upload",
        "dialect": "sqlite",
        "subtitle": "Upload .csv, .xlsx, .db, or .sqlite",
        "accept": ".csv,.xlsx,.db,.sqlite",
    },
    {
        "id": "json_parquet",
        "name": "JSON / NDJSON / Parquet",
        "category": "files",
        "kind": "upload",
        "dialect": "sqlite",
        "subtitle": "Upload .json, .ndjson, or .parquet",
        "accept": ".json,.ndjson,.parquet",
    },
    {
        "id": "gsheets_url",
        "name": "Google Sheets / CSV URL",
        "category": "files",
        "kind": "url_import",
        "dialect": "sqlite",
        "subtitle": "Import public Google Sheet or CSV link",
    },
    {
        "id": "mongodb",
        "name": "MongoDB / Atlas",
        "category": "nosql",
        "kind": "remote",
        "dialect": "mongodb",
        "subtitle": "Document DB (Read-Only MQL Pipelines)",
        "default_port": 27017,
        "fields": [
            {"key": "name", "label": "Connection Name", "type": "text", "required": True, "placeholder": "Mongo Atlas"},
            {"key": "host", "label": "Host or Atlas SRV Host", "type": "text", "required": True, "placeholder": "cluster0.abcde.mongodb.net"},
            {"key": "port", "label": "Port (ignored for .mongodb.net SRV)", "type": "number", "required": True, "default": 27017},
            {"key": "dbname", "label": "Database Name", "type": "text", "required": True, "placeholder": "sample_analytics"},
            {"key": "db_user", "label": "Username", "type": "text", "required": True, "placeholder": "readonly"},
            {"key": "password", "label": "Password", "type": "password", "required": True},
        ],
    },
]

CONNECTOR_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in CONNECTOR_CATALOG}
REMOTE_PROVIDERS = frozenset(c["id"] for c in CONNECTOR_CATALOG if c["kind"] == "remote")
POSTGRES_WIRE_PROVIDERS = frozenset({"postgresql", "supabase", "neon", "redshift"})

DATASET_QUERY_LANGUAGES: list[dict[str, Any]] = [
    {"id": "sqlite", "label": "SQLite SQL", "executable": True},
    {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
    {"id": "pandas", "label": "Python (Pandas)", "executable": False},
    {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
]

_PROVIDER_QUERY_LANGUAGES: dict[str, list[dict[str, Any]]] = {
    "postgresql": [
        {"id": "postgres", "label": "PostgreSQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
        {"id": "prisma", "label": "Prisma (TypeScript)", "executable": False},
    ],
    "supabase": [
        {"id": "postgres", "label": "Supabase PostgreSQL", "executable": True},
        {"id": "supabase_js", "label": "Supabase JS", "executable": False},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
        {"id": "prisma", "label": "Prisma (TypeScript)", "executable": False},
    ],
    "neon": [
        {"id": "postgres", "label": "Neon PostgreSQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
        {"id": "prisma", "label": "Prisma (TypeScript)", "executable": False},
    ],
    "mysql": [
        {"id": "mysql", "label": "MySQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
        {"id": "prisma", "label": "Prisma (TypeScript)", "executable": False},
    ],
    "mariadb": [
        {"id": "mysql", "label": "MariaDB SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
    ],
    "mssql": [
        {"id": "tsql", "label": "T-SQL (SQL Server)", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
    ],
    "oracle": [
        {"id": "oracle", "label": "Oracle SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
    ],
    "snowflake": [
        {"id": "snowflake", "label": "Snowflake SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "pandas", "label": "Python (Snowpark / Pandas)", "executable": False},
    ],
    "bigquery": [
        {"id": "bigquery", "label": "BigQuery Standard SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "pandas", "label": "Python (BigQuery / Pandas)", "executable": False},
    ],
    "redshift": [
        {"id": "redshift", "label": "Redshift SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "sqlalchemy", "label": "SQLAlchemy (Python)", "executable": False},
    ],
    "databricks": [
        {"id": "databricks", "label": "Databricks Spark SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "pandas", "label": "PySpark / Pandas", "executable": False},
    ],
    "clickhouse": [
        {"id": "clickhouse", "label": "ClickHouse SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "pandas", "label": "Python (ClickHouse / Pandas)", "executable": False},
    ],
    "duckdb": [
        {"id": "duckdb", "label": "DuckDB SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "pandas", "label": "Python (DuckDB / Pandas)", "executable": False},
    ],
    "turso": [
        {"id": "sqlite", "label": "LibSQL / SQLite", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "drizzle", "label": "Drizzle ORM (TypeScript)", "executable": False},
    ],
    "cloudflare_d1": [
        {"id": "sqlite", "label": "Cloudflare D1 SQL", "executable": True},
        {"id": "ansi_sql", "label": "ANSI SQL", "executable": False},
        {"id": "drizzle", "label": "Drizzle ORM (TypeScript)", "executable": False},
    ],
    "csv_excel_sqlite": DATASET_QUERY_LANGUAGES,
    "json_parquet": DATASET_QUERY_LANGUAGES,
    "gsheets_url": DATASET_QUERY_LANGUAGES,
    "mongodb": [
        {"id": "mongodb_mql", "label": "MongoDB JSON (MQL)", "executable": True},
        {"id": "mongosh", "label": "MongoDB Shell (mongosh)", "executable": False},
        {"id": "pymongo", "label": "PyMongo (Python)", "executable": False},
        {"id": "sql_equiv", "label": "SQL Equivalent", "executable": False},
    ],
}

for _conn_entry in CONNECTOR_CATALOG:
    _conn_entry["query_languages"] = _PROVIDER_QUERY_LANGUAGES.get(
        _conn_entry["id"],
        [{"id": str(_conn_entry.get("dialect") or "sql"), "label": f"{_conn_entry['name']} SQL", "executable": True}],
    )


def get_connector_query_languages(provider: str | None) -> list[dict[str, Any]]:
    """Return allowed output query languages for a connector provider (or dataset)."""
    if not provider or provider in ("csv", "excel", "xlsx", "sqlite", "dataset"):
        return list(DATASET_QUERY_LANGUAGES)
    return list(_PROVIDER_QUERY_LANGUAGES.get(provider, DATASET_QUERY_LANGUAGES))


def resolve_target_language(provider: str | None, requested_id: str | None) -> dict[str, Any]:
    """Validate and resolve a requested output language against the source's allowed list."""
    options = get_connector_query_languages(provider)
    req = (requested_id or "").strip().lower()
    if not req:
        return options[0]
    for opt in options:
        if opt["id"].lower() == req:
            return opt
    raise ValueError(f"Unsupported query language '{requested_id}' for source '{provider or 'dataset'}'.")


def _deterministic_language_fallback(native_query: str, target_id: str, provider: str | None) -> str:
    """Offline fallback translation when LLM is unavailable."""
    q = (native_query or "").strip()
    if target_id == "ansi_sql":
        try:
            import sqlglot
            src_dialect = (CONNECTOR_BY_ID.get(provider or "", {}).get("dialect") or "postgres")
            if src_dialect not in ("mongodb",):
                return sqlglot.transpile(q, read=src_dialect, write="ansi", pretty=True)[0]
        except Exception:
            pass
        return q
    if target_id == "sqlalchemy":
        return f'from sqlalchemy import text\n\nstmt = text("""\n{q}\n""")\nwith engine.connect() as conn:\n    rows = conn.execute(stmt).mappings().all()'
    if target_id == "pandas":
        return f'import pandas as pd\n\ndf = pd.read_sql_query("""\n{q}\n""", engine)'
    if target_id == "prisma":
        return f'const rows = await prisma.$queryRawUnsafe(`\n{q}\n`);'
    if target_id == "drizzle":
        return f'import {{ sql }} from "drizzle-orm";\nconst rows = await db.all(sql`\n{q}\n`);'
    if target_id == "supabase_js":
        return f'// Execute via Supabase RPC or PostgREST equivalent for:\n// {q.replace(chr(10), " ")}'
    if target_id in ("mongosh", "pymongo") and provider == "mongodb":
        try:
            spec = json.loads(q)
            coll = spec.get("collection", "collection")
            if "pipeline" in spec:
                pipe = json.dumps(spec["pipeline"], indent=2)
                if target_id == "mongosh":
                    return f"db.{coll}.aggregate({pipe})"
                return f'results = list(db["{coll}"].aggregate({pipe}))'
            flt = json.dumps(spec.get("filter", {}))
            lim = int(spec.get("limit", 50))
            if target_id == "mongosh":
                return f"db.{coll}.find({flt}).limit({lim})"
            return f'results = list(db["{coll}"].find({flt}).limit({lim}))'
        except Exception:
            return q
    return q


def translate_query_to_language(
    native_query: str,
    *,
    provider: str | None,
    target_language: dict[str, Any],
    question: str = "",
) -> str:
    """Translate an executed native query into the user's chosen target language."""
    if not native_query or target_language.get("executable"):
        return native_query
    target_id = str(target_language.get("id") or "")
    target_label = str(target_language.get("label") or target_id)
    try:
        from backend import complete_chat_with_fallback
        prompt = (
            f"Convert the following read-only query (from {provider or 'sqlite'}) into clean, idiomatic {target_label}.\n"
            f"Original question: {question}\n"
            f"Original query:\n{native_query}\n\n"
            f"Return ONLY the {target_label} code without markdown fences or explanations."
        )
        converted = complete_chat_with_fallback(
            "You are an expert database query translator. Output only the requested language code, no markdown fences.",
            prompt,
            temperature=0.0,
        ).strip()
        converted = re.sub(r"^```[a-zA-Z0-9_-]*\s*|\s*```$", "", converted).strip()
        if converted:
            return converted
    except Exception:
        pass
    return _deterministic_language_fallback(native_query, target_id, provider)

_PACKED_PREFIX = '{"__nl2sql_v2":'


def pack_connector_secret(password: str, extra: dict[str, Any] | None = None) -> str:
    """Pack password/token + provider-specific extra fields into one encrypted string."""
    clean_extra = {k: v for k, v in (extra or {}).items() if v not in (None, "")}
    if not clean_extra:
        return password
    return json.dumps({"__nl2sql_v2": 1, "secret": password, "extra": clean_extra}, separators=(",", ":"))


def unpack_connector_secret(raw: str) -> tuple[str, dict[str, Any]]:
    """Unpack a legacy plain password or v2 JSON secret envelope."""
    if raw and raw.startswith(_PACKED_PREFIX):
        try:
            obj = json.loads(raw)
            if (
                isinstance(obj, dict)
                and set(obj.keys()) == {"__nl2sql_v2", "secret", "extra"}
                and obj.get("__nl2sql_v2") == 1
                and not isinstance(obj.get("__nl2sql_v2"), bool)
                and isinstance(obj.get("secret"), str)
                and isinstance(obj.get("extra"), dict)
            ):
                return obj["secret"], dict(obj["extra"])
        except Exception:
            pass
    return raw, {}


def _extract_hostname(raw_host: str) -> str:
    text = (raw_host or "").strip()
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        return (parsed.hostname or "").strip()
    return text


def _ssrf_check_host(host: str) -> list[str]:
    clean = _extract_hostname(host)
    return validate_remote_host_ssrf(clean)


def _default_cafile() -> str:
    """Return a system or certifi CA bundle path for TLS certificate verification."""
    import os

    default_path = ssl.get_default_verify_paths().cafile
    if default_path and os.path.isfile(default_path):
        return default_path
    try:
        import certifi

        ca_path = certifi.where()
        if ca_path and os.path.isfile(ca_path):
            return ca_path
    except Exception:
        pass
    raise RuntimeError("No CA certificate bundle available for TLS verification.")


def _bracket_ipv6_host(host: str) -> str:
    """Wrap bare IPv6 literals in brackets for URL/URI authority components."""
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        try:
            if ipaddress.ip_address(host).version == 6:
                return f"[{host}]"
        except ValueError:
            pass
    return host


def _mysql_connect(host: str, port: int, dbname: str, db_user: str, password: str, sslmode: str):
    import pymysql

    clean_host = _extract_hostname(host)
    _ssrf_check_host(clean_host)
    mode = (sslmode or "require").strip().lower()
    ssl_ctx: ssl.SSLContext | None = None
    if mode in ("require", "verify-ca", "verify-full"):
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = mode != "verify-ca"
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode not in ("prefer", "preferred"):
        raise ConnectorError(f"Unsupported SSL mode: '{sslmode}'.")
    return pymysql.connect(
        host=clean_host,
        port=int(port),
        user=db_user,
        password=password,
        database=dbname,
        connect_timeout=8,
        read_timeout=10,
        write_timeout=10,
        ssl=ssl_ctx,
        cursorclass=pymysql.cursors.Cursor,
    )


def _mssql_connect(
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    password: str,
    sslmode: str = "require",
):
    import pytds

    clean_host = _extract_hostname(host)
    _ssrf_check_host(clean_host)
    mode = (sslmode or "require").strip().lower()
    cafile: str | None = None
    validate_host = False
    if mode in ("require", "verify-ca", "verify-full"):
        cafile = _default_cafile()
        validate_host = mode != "verify-ca"
    else:
        raise ConnectorError(f"Unsupported SSL mode: '{sslmode}'.")
    return pytds.connect(
        server=clean_host,
        port=int(port),
        database=dbname,
        user=db_user,
        password=password,
        timeout=10,
        login_timeout=10,
        cafile=cafile,
        validate_host=validate_host,
    )


def _oracle_connect(host: str, port: int, service_name: str, db_user: str, password: str):
    import oracledb

    resolved = _ssrf_check_host(host)
    target_host = resolved[0] if resolved else host
    dsn = oracledb.makedsn(target_host, int(port), service_name=service_name)
    return oracledb.connect(user=db_user, password=password, dsn=dsn)


class ConnectorError(ValueError):
    """Sanitized error raised by remote database connectors."""


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to a pre-validated IP to prevent DNS rebinding."""

    def __init__(self, original_host: str, *, pinned_ip: str, port: int = 80, timeout: float = 12.0) -> None:
        super().__init__(original_host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)


def _pinned_http_post_json(
    url: str,
    *,
    body: bytes,
    headers: dict[str, str],
    timeout: float = 12.0,
) -> dict[str, Any]:
    """POST JSON via a DNS-pinned public IP and reject all HTTP 3xx redirects."""
    from services.ai_providers import _PinnedHTTPSConnection

    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ConnectorError("Unsupported connector URL scheme.")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ConnectorError("Connector hostname is required.")
    validated_ips = _ssrf_check_host(host)
    if not validated_ips:
        raise ConnectorError("Connector hostname resolved to no permitted addresses.")

    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    req_headers = {"Host": parsed.netloc, **headers, "Connection": "close"}
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None

    last_err: Exception | None = None
    for pinned_ip in validated_ips:
        if scheme == "https":
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=timeout,
                context=ssl_ctx,
            )
        else:
            conn = _PinnedHTTPConnection(host, pinned_ip=pinned_ip, port=port, timeout=timeout)
        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status in (301, 302, 303, 307, 308):
                raise ConnectorError("HTTP redirects are not permitted on connector endpoints.")
            raw = resp.read()
            if status < 200 or status >= 300:
                raise ConnectorError(f"Connector endpoint returned HTTP {status}.")
            try:
                parsed_json = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ConnectorError("Connector endpoint returned invalid JSON.") from exc
            if not isinstance(parsed_json, dict):
                raise ConnectorError("Connector endpoint returned non-object JSON.")
            return parsed_json
        except ConnectorError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_err = exc
        finally:
            conn.close()
    raise ConnectorError("Could not reach connector endpoint.") from last_err


def _clickhouse_query(
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    password: str,
    sql: str,
    sslmode: str = "require",
) -> tuple[list[str], list[dict[str, Any]]]:
    mode = (sslmode or "require").strip().lower()
    if mode in ("disable", "allow"):
        scheme = "http" if int(port) in (80, 8123) else "https"
    else:
        scheme = "https"
    qs = urllib.parse.urlencode({"database": dbname, "default_format": "JSON"})
    clean_host = _extract_hostname(host)
    url_host = _bracket_ipv6_host(clean_host)
    url = f"{scheme}://{url_host}:{int(port)}/?{qs}"
    auth = base64.b64encode(f"{db_user}:{password}".encode("utf-8")).decode("ascii")
    payload = _pinned_http_post_json(
        url,
        body=sql.encode("utf-8"),
        headers={"Authorization": f"Basic {auth}", "Content-Type": "text/plain"},
        timeout=12,
    )
    cols = [str(m["name"]) for m in payload.get("meta", [])]
    rows = list(payload.get("data", []))
    return cols, rows


def _turso_query(db_url: str, auth_token: str, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
    host = _extract_hostname(db_url)
    if not host:
        raise ConnectorError("Turso database URL hostname is required.")
    https_url = f"https://{_bracket_ipv6_host(host)}/v2/pipeline"
    body = json.dumps({"requests": [{"type": "execute", "stmt": {"sql": sql}}, {"type": "close"}]}).encode("utf-8")
    payload = _pinned_http_post_json(
        https_url,
        body=body,
        headers={"Authorization": f"Bearer {auth_token}", "Content-Type": "application/json"},
        timeout=12,
    )
    raw_results = payload.get("results")
    if raw_results is None:
        results: list[Any] = []
    elif isinstance(raw_results, list):
        results = raw_results
    else:
        raise ConnectorError("Turso returned a malformed results payload.")
    first_raw = results[0] if results else {}
    if first_raw is not None and not isinstance(first_raw, dict):
        raise ConnectorError("Turso returned a malformed result entry.")
    first = first_raw if isinstance(first_raw, dict) else {}
    if first.get("type") == "error":
        raw_err = first.get("error")
        if isinstance(raw_err, dict):
            err_msg = str(raw_err.get("message") or "Turso query failed.")
        elif raw_err:
            err_msg = str(raw_err)
        else:
            err_msg = "Turso query failed."
        raise ConnectorError(f"Turso query failed: {err_msg[:220]}")
    raw_response = first.get("response")
    if raw_response is not None and not isinstance(raw_response, dict):
        raise ConnectorError("Turso returned a malformed response payload.")
    res_raw = (raw_response or {}).get("result")
    if res_raw is not None and not isinstance(res_raw, dict):
        raise ConnectorError("Turso returned a malformed result payload.")
    res_item = res_raw or {}
    raw_cols = res_item.get("cols")
    if raw_cols is not None and not isinstance(raw_cols, list):
        raise ConnectorError("Turso returned malformed columns metadata.")
    cols = [
        str(c.get("name") or "") if isinstance(c, dict) else str(c)
        for c in (raw_cols or [])
    ]
    raw_rows = res_item.get("rows")
    if raw_rows is not None and not isinstance(raw_rows, list):
        raise ConnectorError("Turso returned malformed rows payload.")
    out_rows: list[dict[str, Any]] = []
    for raw_r in (raw_rows or []):
        if not isinstance(raw_r, (list, tuple)):
            raise ConnectorError("Turso returned a malformed row entry.")
        row_dict: dict[str, Any] = {}
        for idx, col in enumerate(cols):
            cell = raw_r[idx] if idx < len(raw_r) else {}
            row_dict[col] = cell.get("value") if isinstance(cell, dict) else cell
        out_rows.append(row_dict)
    return cols, out_rows


def _cloudflare_d1_query(account_id: str, db_id: str, api_token: str, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
    clean_acct = re.sub(r"[^A-Za-z0-9_-]", "", account_id or "")
    clean_db = re.sub(r"[^A-Za-z0-9_-]", "", db_id or "")
    if not clean_acct or not clean_db:
        raise ValueError("Cloudflare Account ID and Database ID are required.")
    url = f"https://api.cloudflare.com/client/v4/accounts/{clean_acct}/d1/database/{clean_db}/query"
    payload = _pinned_http_post_json(
        url,
        body=json.dumps({"sql": sql}).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"},
        timeout=12,
    )
    if payload.get("success") is False or payload.get("errors"):
        raw_errors = payload.get("errors")
        if raw_errors is None:
            err_msg = "Cloudflare D1 query failed."
        elif isinstance(raw_errors, list) and raw_errors:
            first_err = raw_errors[0]
            if isinstance(first_err, dict):
                err_msg = str(first_err.get("message") or "Cloudflare D1 query failed.")
            elif first_err:
                err_msg = str(first_err)
            else:
                err_msg = "Cloudflare D1 query failed."
        else:
            err_msg = str(raw_errors)
        raise ConnectorError(f"Cloudflare D1 query failed: {err_msg[:220]}")
    raw_results = payload.get("result")
    if raw_results is not None and not isinstance(raw_results, list):
        raise ConnectorError("Cloudflare D1 returned a malformed result payload.")
    first = (
        raw_results[0]
        if isinstance(raw_results, list) and raw_results and isinstance(raw_results[0], dict)
        else {}
    )
    if first.get("success") is False:
        raise ConnectorError("Cloudflare D1 query did not succeed.")
    raw_rows = first.get("results")
    if raw_rows is not None and not isinstance(raw_rows, list):
        raise ConnectorError("Cloudflare D1 returned malformed rows payload.")
    rows = list(raw_rows or [])
    cols = list(rows[0].keys()) if rows and isinstance(rows[0], dict) else []
    return cols, rows


def _databricks_query(host: str, http_path: str, token: str, catalog: str, schema_name: str, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
    clean_host = _extract_hostname(host)
    wh_id = (http_path or "").strip().rstrip("/").split("/")[-1]
    if not wh_id:
        raise ValueError("Databricks HTTP Path must end with the SQL Warehouse ID.")
    url = f"https://{_bracket_ipv6_host(clean_host)}/api/2.0/sql/statements"
    body = {
        "statement": sql,
        "warehouse_id": wh_id,
        "catalog": catalog or "hive_metastore",
        "schema": schema_name or "default",
        "wait_timeout": "20s",
    }
    payload = _pinned_http_post_json(
        url,
        body=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        timeout=25,
    )
    raw_status = payload.get("status")
    if raw_status is not None and not isinstance(raw_status, dict):
        raise ConnectorError("Databricks returned a malformed status payload.")
    st_obj = raw_status or {}
    st_state = str(st_obj.get("state") or "").upper()
    if st_state in ("FAILED", "CANCELED", "CLOSED"):
        raw_err = st_obj.get("error")
        if isinstance(raw_err, dict):
            err_msg = str(raw_err.get("message") or f"Databricks statement {st_state.lower()}.")
        elif raw_err:
            err_msg = str(raw_err)
        else:
            err_msg = f"Databricks statement {st_state.lower()}."
        raise ConnectorError(err_msg[:220])
    if st_state in ("PENDING", "RUNNING"):
        raise ConnectorError(f"Databricks statement timed out in {st_state} state.")
    raw_manifest = payload.get("manifest")
    if raw_manifest is not None and not isinstance(raw_manifest, dict):
        raise ConnectorError("Databricks returned a malformed manifest payload.")
    manifest = raw_manifest or {}
    raw_schema = manifest.get("schema")
    if raw_schema is not None and not isinstance(raw_schema, dict):
        raise ConnectorError("Databricks returned a malformed schema payload.")
    raw_columns = (raw_schema or {}).get("columns")
    if raw_columns is not None and not isinstance(raw_columns, list):
        raise ConnectorError("Databricks returned malformed columns metadata.")
    cols = [
        str(c.get("name") or "") if isinstance(c, dict) else str(c)
        for c in (raw_columns or [])
    ]
    raw_result = payload.get("result")
    if raw_result is not None and not isinstance(raw_result, dict):
        raise ConnectorError("Databricks returned a malformed result payload.")
    raw_data_array = (raw_result or {}).get("data_array")
    if raw_data_array is not None and not isinstance(raw_data_array, list):
        raise ConnectorError("Databricks returned malformed data_array payload.")
    rows = []
    for r in (raw_data_array or []):
        if not isinstance(r, (list, tuple)):
            raise ConnectorError("Databricks returned a malformed row entry.")
        rows.append(dict(zip(cols, r)))
    return cols, rows


def _bigquery_access_token(sa_json_str: str) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    sa = json.loads(sa_json_str)
    client_email = sa["client_email"]
    private_key_pem = sa["private_key"].encode("utf-8")
    now = int(time.time())
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=")
    claims = base64.urlsafe_b64encode(
        json.dumps(
            {
                "iss": client_email,
                "scope": "https://www.googleapis.com/auth/bigquery.readonly",
                "aud": "https://oauth2.googleapis.com/token",
                "iat": now,
                "exp": now + 3600,
            }
        ).encode()
    ).rstrip(b"=")
    signing_input = hdr + b"." + claims
    priv_key = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = base64.urlsafe_b64encode(priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())).rstrip(b"=")
    assertion = (signing_input + b"." + sig).decode("ascii")
    form = urllib.parse.urlencode(
        {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}
    ).encode("utf-8")
    req = urllib.request.Request("https://oauth2.googleapis.com/token", data=form, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return str(json.loads(resp.read().decode("utf-8"))["access_token"])


def _bigquery_rest_get(token: str, url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8"))
def _bigquery_query(project_id: str, sa_json_str: str, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
    raw_proj = str(project_id or "")
    if ".." in raw_proj or "/" in raw_proj or "\\" in raw_proj:
        raise ConnectorError("Invalid BigQuery project ID.")
    clean_proj = re.sub(r"[^A-Za-z0-9_-]", "", raw_proj)
    if not clean_proj:
        raise ConnectorError("Invalid BigQuery project ID.")
    token = _bigquery_access_token(sa_json_str)
    url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{clean_proj}/queries"
    body = json.dumps({"query": sql, "useLegacySql": False, "timeoutMs": 15000}).encode("utf-8")
    payload = _pinned_http_post_json(
        url,
        body=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        timeout=20,
    )
    if payload.get("errors"):
        raw_errors = payload.get("errors")
        if isinstance(raw_errors, list) and raw_errors:
            first_err = raw_errors[0]
            if isinstance(first_err, dict):
                err_msg = str(first_err.get("message") or "BigQuery query failed.")
            elif first_err:
                err_msg = str(first_err)
            else:
                err_msg = "BigQuery query failed."
        else:
            err_msg = str(raw_errors)
        raise ConnectorError(f"BigQuery query failed: {err_msg[:220]}")
    if payload.get("jobComplete") is False:
        raise ConnectorError("BigQuery query did not complete before timeout.")
    raw_schema = payload.get("schema")
    if raw_schema is not None and not isinstance(raw_schema, dict):
        raise ConnectorError("BigQuery returned a malformed schema payload.")
    raw_fields = (raw_schema or {}).get("fields")
    if raw_fields is not None and not isinstance(raw_fields, list):
        raise ConnectorError("BigQuery returned malformed schema fields.")
    cols = [
        str(f.get("name") or "") if isinstance(f, dict) else str(f)
        for f in (raw_fields or [])
    ]
    raw_rows = payload.get("rows")
    if raw_rows is not None and not isinstance(raw_rows, list):
        raise ConnectorError("BigQuery returned malformed rows payload.")
    out_rows: list[dict[str, Any]] = []
    for r in (raw_rows or []):
        if not isinstance(r, dict):
            raise ConnectorError("BigQuery returned a malformed row entry.")
        raw_f = r.get("f")
        if raw_f is not None and not isinstance(raw_f, list):
            raise ConnectorError("BigQuery returned malformed row fields.")
        vals = [c.get("v") if isinstance(c, dict) else c for c in (raw_f or [])]
        out_rows.append(dict(zip(cols, vals)))
    return cols, out_rows


def _snowflake_connect(account: str, user: str, password: str, warehouse: str, database: str, schema_name: str, role: str):
    try:
        import snowflake.connector
    except ImportError as exc:
        raise RuntimeError(
            "Snowflake driver (snowflake-connector-python) is not installed on this server."
        ) from exc
    kwargs: dict[str, Any] = {
        "account": account,
        "user": user,
        "password": password,
        "warehouse": warehouse,
        "database": database,
        "schema": schema_name or "PUBLIC",
        "login_timeout": 10,
    }
    if role:
        kwargs["role"] = role
    return snowflake.connector.connect(**kwargs)


def _mongo_client(host: str, port: int, db_user: str, password: str):
    import pymongo

    clean_host = _extract_hostname(host)
    resolved = _ssrf_check_host(clean_host)
    if clean_host.lower().endswith(".mongodb.net"):
        uri = f"mongodb+srv://{urllib.parse.quote_plus(db_user)}:{urllib.parse.quote_plus(password)}@{clean_host}/?retryWrites=true&w=majority"
    else:
        target = resolved[0] if resolved else clean_host
        url_host = _bracket_ipv6_host(target)
        uri = f"mongodb://{urllib.parse.quote_plus(db_user)}:{urllib.parse.quote_plus(password)}@{url_host}:{int(port)}/"
    return pymongo.MongoClient(uri, serverSelectionTimeoutMS=8000, connectTimeoutMS=8000)


def test_connector_connection(
    *,
    provider: str,
    host: str = "",
    port: int = 0,
    dbname: str = "",
    db_user: str = "",
    password: str = "",
    sslmode: str = "require",
    extra: dict[str, Any] | None = None,
) -> None:
    """Validate inputs + SSRF rules and execute a minimal read-only connectivity check."""
    extra = extra or {}
    if provider in ("mysql", "mariadb"):
        conn = _mysql_connect(host, port or 3306, dbname, db_user, password, sslmode)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        finally:
            conn.close()
    elif provider == "mssql":
        conn = _mssql_connect(host, port or 1433, dbname, db_user, password, sslmode)
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
        finally:
            conn.close()
    elif provider == "oracle":
        conn = _oracle_connect(host, port or 1521, dbname, db_user, password)
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1 FROM DUAL")
            cur.fetchone()
        finally:
            conn.close()
    elif provider == "clickhouse":
        _clickhouse_query(host, port or 8443, dbname or "default", db_user or "default", password, "SELECT 1", sslmode=sslmode)
    elif provider == "turso":
        _turso_query(host, password, "SELECT 1")
    elif provider == "cloudflare_d1":
        _cloudflare_d1_query(str(extra.get("account_id") or ""), dbname, password, "SELECT 1")
    elif provider == "databricks":
        _databricks_query(host, str(extra.get("http_path") or ""), password, dbname or "hive_metastore", str(extra.get("schema_name") or "default"), "SELECT 1")
    elif provider == "bigquery":
        _bigquery_query(dbname, password, "SELECT 1")
    elif provider == "duckdb":
        import duckdb

        conn = duckdb.connect(f"md:{urllib.parse.quote_plus(dbname)}?motherduck_token={urllib.parse.quote_plus(password)}")
        try:
            conn.execute("SELECT 1").fetchall()
        finally:
            conn.close()
    elif provider == "snowflake":
        conn = _snowflake_connect(host, db_user, password, str(extra.get("warehouse") or ""), dbname, str(extra.get("schema_name") or "PUBLIC"), str(extra.get("role") or ""))
        try:
            conn.cursor().execute("SELECT 1").fetchone()
        finally:
            conn.close()
    elif provider == "mongodb":
        client = _mongo_client(host, port or 27017, db_user, password)
        try:
            client.admin.command("ping")
        finally:
            client.close()
    else:
        raise ValueError(f"Unsupported connector provider: {provider}")


def _escape_sql_literal(value: str) -> str:
    """Escape backslashes and single quotes for SQL string literals."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def discover_connector_schema(
    *,
    provider: str,
    host: str = "",
    port: int = 0,
    dbname: str = "",
    db_user: str = "",
    password: str = "",
    sslmode: str = "require",
    extra: dict[str, Any] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Introspect tables/collections and columns for non-Postgres connectors."""
    extra = extra or {}
    schema: dict[str, list[dict[str, str]]] = {}

    if provider in ("mysql", "mariadb"):
        conn = _mysql_connect(host, port or 3306, dbname, db_user, password, sslmode)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                    "WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME, ORDINAL_POSITION",
                    (dbname,),
                )
                for tbl, col, dt in cur.fetchall():
                    schema.setdefault(str(tbl), []).append({"column": str(col), "type": str(dt)})
        finally:
            conn.close()

    elif provider == "mssql":
        conn = _mssql_connect(host, port or 1433, dbname, db_user, password, sslmode)
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                "WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA') "
                "ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION"
            )
            for sch, tbl, col, dt in cur.fetchall():
                schema.setdefault(f"{sch}.{tbl}", []).append({"column": str(col), "type": str(dt)})
        finally:
            conn.close()

    elif provider == "oracle":
        conn = _oracle_connect(host, port or 1521, dbname, db_user, password)
        try:
            cur = conn.cursor()
            cur.execute("SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM USER_TAB_COLUMNS ORDER BY TABLE_NAME, COLUMN_ID")
            for tbl, col, dt in cur.fetchall():
                schema.setdefault(str(tbl), []).append({"column": str(col), "type": str(dt)})
        finally:
            conn.close()

    elif provider == "clickhouse":
        _cols, rows = _clickhouse_query(
            host, port or 8443, dbname or "default", db_user or "default", password,
            f"SELECT table, name, type FROM system.columns WHERE database = '{_escape_sql_literal(dbname or 'default')}' ORDER BY table, position",
            sslmode=sslmode,
        )
        for r in rows:
            schema.setdefault(str(r["table"]), []).append({"column": str(r["name"]), "type": str(r["type"])})

    elif provider == "turso":
        _, tbl_rows = _turso_query(host, password, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        for tr in tbl_rows:
            tname = str(tr.get("name") or "")
            if not tname:
                continue
            safe_tbl = tname.replace('"', '""')
            _, col_rows = _turso_query(host, password, f'PRAGMA table_info("{safe_tbl}")')
            schema[tname] = [{"column": str(c.get("name") or ""), "type": str(c.get("type") or "TEXT")} for c in col_rows]

    elif provider == "cloudflare_d1":
        acct = str(extra.get("account_id") or "")
        _, tbl_rows = _cloudflare_d1_query(acct, dbname, password, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        for tr in tbl_rows:
            tname = str(tr.get("name") or "")
            if not tname:
                continue
            safe_tbl = tname.replace('"', '""')
            _, col_rows = _cloudflare_d1_query(acct, dbname, password, f'PRAGMA table_info("{safe_tbl}")')
            schema[tname] = [{"column": str(c.get("name") or ""), "type": str(c.get("type") or "TEXT")} for c in col_rows]

    elif provider == "databricks":
        cat = str(dbname or "hive_metastore").replace("`", "").strip()
        sch = str(extra.get("schema_name") or "default").replace("`", "").strip()
        http_path = str(extra.get("http_path") or "")
        fallback_needed = False
        try:
            _, rows = _databricks_query(
                host, http_path, password, cat, sch,
                f"SELECT table_name, column_name, data_type FROM `{cat}`.information_schema.columns WHERE LOWER(table_schema) = LOWER('{_escape_sql_literal(sch)}') ORDER BY table_name, ordinal_position",
            )
            for r in rows:
                schema.setdefault(str(r["table_name"]), []).append({"column": str(r["column_name"]), "type": str(r["data_type"])})
        except SSRFValidationError:
            raise
        except ConnectorError as exc:
            msg_lower = str(exc).lower()
            if any(
                marker in msg_lower
                for marker in (
                    "http 401",
                    "http 403",
                    "redirect",
                    "permitted",
                    "unauthorized",
                    "forbidden",
                    "unauthenticated",
                    "invalid token",
                    "could not reach",
                    "ssrf",
                    "scheme",
                    "hostname",
                )
            ):
                raise
            fallback_needed = True
        except Exception:
            fallback_needed = True
        if fallback_needed:
            _, tbl_rows = _databricks_query(
                host, http_path, password, cat, sch,
                f"SHOW TABLES IN `{cat}`.`{sch}`",
            )
            for tr in tbl_rows[:40]:
                tname = str(tr.get("tableName") or tr.get("table_name") or "").replace("`", "").strip()
                if not tname or str(tr.get("isTemporary", "")).lower() == "true":
                    continue
                _, col_rows = _databricks_query(
                    host, http_path, password, cat, sch,
                    f"DESCRIBE TABLE `{cat}`.`{sch}`.`{tname}`",
                )
                for cr in col_rows:
                    cname = str(cr.get("col_name") or cr.get("column_name") or "").strip()
                    if not cname or cname.startswith("#"):
                        break
                    schema.setdefault(tname, []).append({"column": cname, "type": str(cr.get("data_type") or "STRING")})

    elif provider == "bigquery":
        raw_proj = str(dbname or "")
        if ".." in raw_proj or "/" in raw_proj or "\\" in raw_proj:
            raise ConnectorError("Invalid BigQuery project ID.")
        clean_proj = re.sub(r"[^A-Za-z0-9_-]", "", raw_proj)
        if not clean_proj:
            raise ConnectorError("Invalid BigQuery project ID.")
        token = _bigquery_access_token(password)
        ds_filter = str(extra.get("schema_name") or "").strip()
        if ds_filter:
            if ".." in ds_filter or "/" in ds_filter or "\\" in ds_filter:
                raise ConnectorError("Invalid BigQuery dataset ID.")
            ds_names = [ds_filter]
        else:
            ds_payload = _bigquery_rest_get(token, f"https://bigquery.googleapis.com/bigquery/v2/projects/{clean_proj}/datasets?maxResults=25")
            ds_names = [str((d.get("datasetReference") or {}).get("datasetId") or "") for d in ds_payload.get("datasets", [])]
        for dname in ds_names:
            if not dname:
                continue
            if ".." in dname or "/" in dname or "\\" in dname:
                raise ConnectorError("Invalid BigQuery dataset ID.")
            quoted_dname = urllib.parse.quote(dname, safe="")
            tbls_payload = _bigquery_rest_get(token, f"https://bigquery.googleapis.com/bigquery/v2/projects/{clean_proj}/datasets/{quoted_dname}/tables?maxResults=50")
            for t in tbls_payload.get("tables", []):
                tid = str((t.get("tableReference") or {}).get("tableId") or "")
                if not tid:
                    continue
                if ".." in tid or "/" in tid or "\\" in tid:
                    raise ConnectorError("Invalid BigQuery table ID.")
                quoted_tid = urllib.parse.quote(tid, safe="")
                tmeta = _bigquery_rest_get(token, f"https://bigquery.googleapis.com/bigquery/v2/projects/{clean_proj}/datasets/{quoted_dname}/tables/{quoted_tid}")
                fields = (tmeta.get("schema") or {}).get("fields", [])
                schema[f"{dname}.{tid}"] = [{"column": str(f.get("name") or ""), "type": str(f.get("type") or "STRING")} for f in fields]

    elif provider == "duckdb":
        import duckdb

        conn = duckdb.connect(f"md:{urllib.parse.quote_plus(dbname)}?motherduck_token={urllib.parse.quote_plus(password)}")
        try:
            for tbl, col, dt in conn.execute(
                "SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_schema = 'main' ORDER BY table_name, ordinal_position"
            ).fetchall():
                schema.setdefault(str(tbl), []).append({"column": str(col), "type": str(dt)})
        finally:
            conn.close()

    elif provider == "snowflake":
        conn = _snowflake_connect(host, db_user, password, str(extra.get("warehouse") or ""), dbname, str(extra.get("schema_name") or "PUBLIC"), str(extra.get("role") or ""))
        try:
            cur = conn.cursor()
            sch = str(extra.get("schema_name") or "PUBLIC").upper()
            cur.execute(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME, ORDINAL_POSITION",
                (sch,),
            )
            for tbl, col, dt in cur.fetchall():
                schema.setdefault(str(tbl), []).append({"column": str(col), "type": str(dt)})
        finally:
            conn.close()

    elif provider == "mongodb":
        client = _mongo_client(host, port or 27017, db_user, password)
        try:
            db = client[dbname]
            for coll_name in sorted(db.list_collection_names()):
                sample = db[coll_name].find_one() or {}
                schema[coll_name] = [{"column": str(k), "type": type(v).__name__} for k, v in sample.items()] or [{"column": "_id", "type": "ObjectId"}]
        finally:
            client.close()

    return schema


def _apply_max_rows_limit(ast: Any, max_rows: int) -> Any:
    """Apply max_rows only when there is no limit or the existing literal limit exceeds max_rows."""
    cap = max(1, int(max_rows))
    if not hasattr(ast, "limit"):
        return ast
    args = getattr(ast, "args", {}) if hasattr(ast, "args") else {}
    existing = args.get("limit")
    offset = args.get("offset")
    has_offset_by = bool(offset and offset.args.get("expressions"))
    if existing is not None:
        # Enforce cap if PERCENT, WITH TIES, or ClickHouse LIMIT [offset,] n BY col is used.
        limit_opts = existing.args.get("limit_options")
        has_modifiers = bool(
            (limit_opts and (limit_opts.args.get("percent") or limit_opts.args.get("with_ties")))
            or existing.args.get("expressions")
            or has_offset_by
        )
        if not has_modifiers:
            # sqlglot uses Limit.expression for LIMIT/TOP and Fetch.count for FETCH FIRST.
            limit_node = existing.args.get("expression") or existing.args.get("count")
            if limit_node is not None and getattr(limit_node, "is_number", False):
                try:
                    if int(limit_node.this) <= cap:
                        return ast
                except (TypeError, ValueError):
                    pass
    if has_offset_by:
        offset.set("expressions", None)
    result = ast.limit(cap)
    result_limit = getattr(result, "args", {}).get("limit") if hasattr(result, "args") else None
    if result_limit is not None and result_limit.args.get("expressions"):
        result_limit.set("expressions", None)
    return result


def execute_connector_readonly_query(
    *,
    provider: str,
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    password: str,
    sslmode: str,
    extra: dict[str, Any],
    sql: str,
    allowed_tables: frozenset[str],
    max_rows: int = 1000,
) -> pd.DataFrame:
    """Validate and execute a single read-only SELECT query on any non-Postgres SQL connector."""
    meta = CONNECTOR_BY_ID.get(provider) or {}
    dialect = str(meta.get("dialect") or "postgres")

    if provider == "mongodb":
        return execute_mongodb_readonly(
            host=host, port=port, dbname=dbname, db_user=db_user, password=password,
            query_json=sql, allowed_collections=allowed_tables, max_rows=max_rows,
        )

    allowed_schemas: frozenset[str] | None = None
    allowed_catalogs: frozenset[str] | None = None
    if provider == "databricks":
        cat = str(dbname or "").replace("`", "").strip()
        sch = str(extra.get("schema_name") or "").replace("`", "").strip()
        if cat:
            allowed_catalogs = frozenset({cat})
        if sch:
            allowed_schemas = frozenset({sch})
    elif provider == "snowflake":
        sch = str(extra.get("schema_name") or "PUBLIC").strip()
        if dbname and str(dbname).strip():
            allowed_catalogs = frozenset({str(dbname).strip()})
        if sch:
            allowed_schemas = frozenset({sch})
    elif provider == "bigquery":
        if dbname and str(dbname).strip():
            allowed_catalogs = frozenset({str(dbname).strip()})
        ds = str(extra.get("schema_name") or "").strip()
        if ds:
            allowed_schemas = frozenset({ds})
    elif provider in ("mysql", "mariadb", "clickhouse"):
        if dbname and str(dbname).strip():
            allowed_schemas = frozenset({str(dbname).strip()})
    elif provider == "mssql":
        if dbname and str(dbname).strip():
            allowed_catalogs = frozenset({str(dbname).strip()})
        sch = str(extra.get("schema_name") or "").strip()
        if sch:
            allowed_schemas = frozenset({sch})

    ast = parse_read_only_select(
        sql,
        allowed_tables=allowed_tables,
        allowed_schemas=allowed_schemas,
        allowed_catalogs=allowed_catalogs,
        dialect=dialect,
    )
    limited_ast = _apply_max_rows_limit(ast, int(max_rows))
    wrapped_sql = limited_ast.sql(dialect=dialect)

    if provider in ("mysql", "mariadb"):
        conn = _mysql_connect(host, port or 3306, dbname, db_user, password, sslmode)
        try:
            with conn.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
                cur.execute(wrapped_sql)
                cols = [d[0] for d in cur.description] if cur.description else []
                return pd.DataFrame(cur.fetchall(), columns=cols)
        finally:
            conn.close()

    if provider == "mssql":
        conn = _mssql_connect(host, port or 1433, dbname, db_user, password, sslmode)
        try:
            cur = conn.cursor()
            cur.execute(wrapped_sql)
            cols = [d[0] for d in cur.description] if cur.description else []
            return pd.DataFrame(cur.fetchall(), columns=cols)
        finally:
            conn.close()

    if provider == "oracle":
        conn = _oracle_connect(host, port or 1521, dbname, db_user, password)
        try:
            cur = conn.cursor()
            cur.execute(wrapped_sql)
            cols = [d[0] for d in cur.description] if cur.description else []
            return pd.DataFrame(cur.fetchall(), columns=cols)
        finally:
            conn.close()

    if provider == "clickhouse":
        cols, rows = _clickhouse_query(host, port or 8443, dbname or "default", db_user or "default", password, wrapped_sql, sslmode=sslmode)
        return pd.DataFrame(rows, columns=cols)

    if provider == "turso":
        cols, rows = _turso_query(host, password, wrapped_sql)
        return pd.DataFrame(rows, columns=cols)

    if provider == "cloudflare_d1":
        cols, rows = _cloudflare_d1_query(str(extra.get("account_id") or ""), dbname, password, wrapped_sql)
        return pd.DataFrame(rows, columns=cols)

    if provider == "databricks":
        cols, rows = _databricks_query(host, str(extra.get("http_path") or ""), password, dbname or "hive_metastore", str(extra.get("schema_name") or "default"), wrapped_sql)
        return pd.DataFrame(rows, columns=cols)

    if provider == "bigquery":
        cols, rows = _bigquery_query(dbname, password, wrapped_sql)
        return pd.DataFrame(rows, columns=cols)

    if provider == "duckdb":
        import duckdb

        conn = duckdb.connect(f"md:{urllib.parse.quote_plus(dbname)}?motherduck_token={urllib.parse.quote_plus(password)}", read_only=True)
        try:
            rel = conn.execute(wrapped_sql)
            cols = [d[0] for d in rel.description] if rel.description else []
            return pd.DataFrame(rel.fetchall(), columns=cols)
        finally:
            conn.close()

    if provider == "snowflake":
        conn = _snowflake_connect(host, db_user, password, str(extra.get("warehouse") or ""), dbname, str(extra.get("schema_name") or "PUBLIC"), str(extra.get("role") or ""))
        try:
            cur = conn.cursor()
            cur.execute(wrapped_sql)
            cols = [d[0] for d in cur.description] if cur.description else []
            return pd.DataFrame(cur.fetchall(), columns=cols)
        finally:
            conn.close()

    raise ValueError(f"Unsupported connector provider: {provider}")


_BLOCKED_MONGO_STAGES = frozenset({"$out", "$merge", "$lookup", "$unionWith", "$graphLookup"})
_BLOCKED_MONGO_OPERATORS = frozenset({"$where", "$function", "$accumulator"})


def _validate_mongo_expr(node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _BLOCKED_MONGO_STAGES:
                raise ValueError(f"Aggregation stage '{key}' is blocked.")
            if key in _BLOCKED_MONGO_OPERATORS:
                raise ValueError(f"JavaScript operator '{key}' is blocked.")
            _validate_mongo_expr(value)
    elif isinstance(node, list):
        for item in node:
            _validate_mongo_expr(item)


def execute_mongodb_readonly(
    *,
    host: str,
    port: int,
    dbname: str,
    db_user: str,
    password: str,
    query_json: str,
    allowed_collections: frozenset[str],
    max_rows: int = 200,
) -> pd.DataFrame:
    """Execute a read-only MongoDB find or aggregation pipeline safely."""
    try:
        spec = json.loads(query_json)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ConnectorError("MongoDB query must be valid JSON.") from exc
    if not isinstance(spec, dict):
        raise ConnectorError("MongoDB query must be a JSON object.")
    coll = str(spec.get("collection") or "")
    if coll not in allowed_collections:
        raise ValueError(f"Collection '{coll}' is not permitted.")

    cap = max(1, int(max_rows))
    raw_limit = spec.get("limit")
    if raw_limit is None:
        limit = cap
    else:
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            raise ConnectorError("MongoDB query 'limit' must be an integer.")
        limit = max(1, min(raw_limit, cap))

    if "pipeline" in spec and spec["pipeline"] is not None and not isinstance(spec["pipeline"], list):
        raise ConnectorError("MongoDB query 'pipeline' must be a JSON array.")
    use_pipeline = "pipeline" in spec and isinstance(spec["pipeline"], list)
    if use_pipeline:
        if not all(isinstance(stage, dict) for stage in spec["pipeline"]):
            raise ConnectorError("MongoDB aggregation pipeline stages must be JSON objects.")
        _validate_mongo_expr(spec["pipeline"])
    else:
        filt = spec.get("filter") if isinstance(spec.get("filter"), dict) else {}
        proj = spec.get("projection") if isinstance(spec.get("projection"), dict) else None
        _validate_mongo_expr(filt)
        if proj is not None:
            _validate_mongo_expr(proj)

    client = _mongo_client(host, port or 27017, db_user, password)
    try:
        db = client[dbname]
        if use_pipeline:
            pipeline = list(spec["pipeline"]) + [{"$limit": limit}]
            docs = list(db[coll].aggregate(pipeline))
        else:
            docs = list(db[coll].find(filt, proj).limit(limit))
        for d in docs:
            if "_id" in d:
                d["_id"] = str(d["_id"])
        return pd.DataFrame(docs)
    finally:
        client.close()
