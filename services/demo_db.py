"""Isolated 3-table SQLite database strictly for the Public Guest Demo (Block 1).

SECURITY INVARIANT:
- This module NEVER reads company.db and NEVER connects to Supabase PostgreSQL.
- It manages only a tiny deterministic synthetic SQLite sample containing three
  tables (`departments`, `employees`, `customers`) for unauthenticated visitors.
"""

from __future__ import annotations

from contextlib import closing
import math
import re
import sqlite3
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pandas as pd
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError

from services.sql_validation import (
    DEFAULT_ALLOWED_FUNCTIONS,
    SQLValidationError,
    parse_read_only_select,
)

DEMO_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "public_demo.db"

DEMO_ALLOWED_TABLES = frozenset({"departments", "employees", "customers"})
DEMO_ALLOWED_FUNCTIONS = DEFAULT_ALLOWED_FUNCTIONS | frozenset(
    {"DATE", "JULIANDAY", "STRFTIME"}
)

DEMO_MAX_ROWS = 200
DEMO_TIMEOUT_SECONDS = 3.0
_DEMO_UNSAFE_WRITE_RE = re.compile(r"\b(?:delete|drop|update)\b")

DEMO_EXAMPLES: list[str] = [
    "Show the top 5 employees with the highest salary",
    "Average salary in each department",
    "Which departments have no employees",
    "Customers in Technology ordered by account value",
]

DEMO_SCHEMA: dict[str, list[tuple[str, str]]] = {
    "departments": [
        ("id", "Unique department ID"),
        ("name", "Department name (Engineering, Sales, HR, Finance, Support)"),
        ("location", "Office city"),
    ],
    "employees": [
        ("id", "Unique employee ID"),
        ("name", "Full name"),
        ("department_id", "Matches departments.id"),
        ("job_title", "Role title"),
        ("salary", "Annual compensation in USD"),
        ("hire_date", "Hire date (YYYY-MM-DD)"),
    ],
    "customers": [
        ("id", "Unique customer ID"),
        ("name", "Customer company name"),
        ("industry", "Industry sector"),
        ("city", "City"),
        ("annual_contract_value", "Synthetic annual contract amount in USD"),
    ],
}

DEMO_SCHEMA_TEXT = """
SQLite tables available in the Public Demo sandbox (strictly 3 sample tables):
- departments(id, name, location)
- employees(id, name, department_id, job_title, salary, hire_date)
- customers(id, name, industry, city, annual_contract_value)

Relationships:
- employees.department_id -> departments.id

Notes:
- Generate valid SQLite SELECT syntax only (use DATE('now', '-2 years') or strftime('%Y', ...) for dates, never PostgreSQL-only syntax like ILIKE or DATE_TRUNC).
- Return one read-only SELECT statement over departments, employees, or customers only.
""".strip()

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS departments (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    location TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS employees (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    department_id INTEGER NOT NULL REFERENCES departments(id),
    job_title TEXT NOT NULL,
    salary INTEGER NOT NULL,
    hire_date TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    industry TEXT NOT NULL,
    city TEXT NOT NULL,
    annual_contract_value INTEGER NOT NULL
);
"""

_SEED_DEPARTMENTS = [
    (1, "Engineering", "Bengaluru"),
    (2, "Sales", "Mumbai"),
    (3, "HR", "Pune"),
    (4, "Finance", "Delhi"),
    (5, "Support", "Hyderabad"),
]

_SEED_EMPLOYEES = [
    (1, "Aarav Mehta", 1, "Principal Engineer", 165000, "2023-03-15"),
    (2, "Priya Nair", 1, "Staff Data Engineer", 152000, "2024-06-01"),
    (3, "Rohan Kulkarni", 1, "Backend Developer", 118000, "2025-02-10"),
    (4, "Sneha Iyer", 2, "Enterprise Account Executive", 142000, "2024-01-20"),
    (5, "Vikram Joshi", 2, "Regional Sales Lead", 131000, "2025-05-12"),
    (6, "Ananya Deshmukh", 2, "Sales Representative", 94000, "2025-09-01"),
    (7, "Kabir Sharma", 3, "People Operations Lead", 104000, "2023-11-05"),
    (8, "Meera Krishnan", 3, "Talent Specialist", 88000, "2025-07-18"),
    (9, "Devansh Patel", 4, "Senior Financial Analyst", 126000, "2024-04-08"),
    (10, "Neha Verma", 4, "Controller", 138000, "2022-08-22"),
    (11, "Siddharth Rao", 1, "ML Platform Engineer", 149000, "2026-01-14"),
    (12, "Ishita Bansal", 2, "Solutions Consultant", 112000, "2026-03-02"),
]

_SEED_CUSTOMERS = [
    (1, "Apex Cloud Systems", "Technology", "Bengaluru", 240000),
    (2, "Meridian Retail Group", "Retail", "Mumbai", 185000),
    (3, "Vanguard FinTech", "Finance", "Delhi", 310000),
    (4, "Helios Logistics", "Logistics", "Chennai", 145000),
    (5, "Nimbus HealthTech", "Healthcare", "Hyderabad", 215000),
    (6, "Orbit AI Labs", "Technology", "Pune", 275000),
    (7, "Crestline Manufacturing", "Manufacturing", "Ahmedabad", 160000),
    (8, "Pulse Media Works", "Media", "Mumbai", 125000),
]


def ensure_public_demo_db(db_path: Path | None = None) -> Path:
    """Create and seed the isolated 3-table SQLite demo database if absent."""
    target = Path(db_path) if db_path is not None else DEMO_DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target)) as conn:
        with conn:
            conn.executescript(_SCHEMA_SQL)
            conn.executemany(
                "INSERT OR IGNORE INTO departments (id, name, location) VALUES (?, ?, ?)",
                _SEED_DEPARTMENTS,
            )
            conn.executemany(
                "INSERT OR IGNORE INTO employees (id, name, department_id, job_title, salary, hire_date) VALUES (?, ?, ?, ?, ?, ?)",
                _SEED_EMPLOYEES,
            )
            conn.executemany(
                "INSERT OR IGNORE INTO customers (id, name, industry, city, annual_contract_value) VALUES (?, ?, ?, ?, ?)",
                _SEED_CUSTOMERS,
            )
    return target


def create_public_demo_engine(db_path: Path | None = None) -> Engine:
    """Create a strictly read-only SQLite engine against the 3-table demo DB."""
    target = ensure_public_demo_db(db_path)
    encoded_path = quote(target.resolve().as_posix(), safe="/:")
    uri = f"file:{encoded_path}?mode=ro"
    engine = create_engine(
        "sqlite:///",
        creator=lambda: sqlite3.connect(
            uri,
            uri=True,
            timeout=DEMO_TIMEOUT_SECONDS,
            check_same_thread=False,
        ),
        pool_pre_ping=True,
    )

    @event.listens_for(engine, "connect")
    def _set_read_only_pragma(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA query_only = ON;")
        finally:
            cursor.close()

    return engine


def generate_public_demo_sql_fallback(question: str) -> dict[str, Any]:
    """Rule-based SQLite generator used in Public Demo when GROQ_API_KEY is absent."""
    cleaned = question.strip().lower()

    if "offline" in cleaned:
        raise ConnectionError("Demo mode offline error simulation.")
    if _DEMO_UNSAFE_WRITE_RE.search(cleaned):
        return {
            "sql": "DELETE FROM employees WHERE id = 1",
            "explanation": "Simulated unsafe write query to demonstrate SQL blocking.",
        }
    if "bonus" in cleaned:
        return {
            "sql": "SELECT name, bonus FROM employees",
            "explanation": "Simulated unknown column query to demonstrate safe error handling.",
        }
    if "customer" in cleaned or "contract" in cleaned or "technology" in cleaned:
        if "technology" in cleaned:
            return {
                "sql": (
                    "SELECT name AS customer, industry, city, annual_contract_value\n"
                    "FROM customers\n"
                    "WHERE industry = 'Technology'\n"
                    "ORDER BY annual_contract_value DESC"
                ),
                "explanation": "Lists Technology customers ordered from highest annual contract value to lowest.",
            }
        return {
            "sql": (
                "SELECT name AS customer, industry, city, annual_contract_value\n"
                "FROM customers\n"
                "ORDER BY annual_contract_value DESC"
            ),
            "explanation": "Lists sample customers ordered from highest annual contract value to lowest.",
        }
    if "no employees" in cleaned or "without employees" in cleaned:
        return {
            "sql": (
                "SELECT d.name AS department, d.location\n"
                "FROM departments d\n"
                "LEFT JOIN employees e ON e.department_id = d.id\n"
                "WHERE e.id IS NULL\n"
                "ORDER BY d.name"
            ),
            "explanation": "Finds departments that currently have zero assigned employees.",
        }
    if ("average" in cleaned or "avg" in cleaned) and "salary" in cleaned:
        return {
            "sql": (
                "SELECT d.name AS department, ROUND(AVG(e.salary), 2) AS average_salary, "
                "COUNT(e.id) AS employee_count\n"
                "FROM departments d\n"
                "JOIN employees e ON e.department_id = d.id\n"
                "GROUP BY d.id, d.name\n"
                "ORDER BY average_salary DESC"
            ),
            "explanation": "Computes the average salary and headcount for each department.",
        }
    if "top" in cleaned and "salary" in cleaned:
        return {
            "sql": (
                "SELECT e.name, d.name AS department, e.job_title, e.salary\n"
                "FROM employees e\n"
                "JOIN departments d ON d.id = e.department_id\n"
                "ORDER BY e.salary DESC\n"
                "LIMIT 5"
            ),
            "explanation": "Shows the top 5 highest-paid employees alongside their department and role.",
        }

    return {
        "sql": (
            "SELECT e.name, d.name AS department, e.job_title, e.salary, e.hire_date\n"
            "FROM employees e\n"
            "JOIN departments d ON d.id = e.department_id\n"
            "ORDER BY e.id\n"
            "LIMIT 10"
        ),
        "explanation": "Shows the first 10 employees from the isolated Public Demo dataset.",
    }


def execute_public_demo_query(
    engine: Engine,
    sql: str,
    params: Mapping[str, Any] | None = None,
    *,
    max_rows: int = DEMO_MAX_ROWS,
    timeout_seconds: float | None = None,
) -> pd.DataFrame:
    """Validate and execute a single SELECT against the isolated 3-table demo DB."""
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows <= 0 or max_rows > DEMO_MAX_ROWS:
        raise ValueError(f"max_rows must be between 1 and {DEMO_MAX_ROWS}.")

    ast = parse_read_only_select(
        sql,
        allowed_tables=DEMO_ALLOWED_TABLES,
        allowed_functions=DEMO_ALLOWED_FUNCTIONS,
        dialect="sqlite",
    )
    normalized_sql = ast.sql(dialect="sqlite")
    wrapped_sql = f"SELECT * FROM ({normalized_sql}) AS demo_result LIMIT {max_rows}"

    if timeout_seconds is None:
        deadline_seconds = DEMO_TIMEOUT_SECONDS
    else:
        if isinstance(timeout_seconds, bool):
            raise ValueError("timeout_seconds must be a positive finite number.")
        deadline_seconds = float(timeout_seconds)
        if not math.isfinite(deadline_seconds) or deadline_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive finite number.")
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
                raise TimeoutError(
                    f"Demo query exceeded the {deadline_seconds:.1f}s execution timeout."
                ) from exc
            raise
        finally:
            if has_progress_handler:
                raw_conn.set_progress_handler(None, 0)
