"""Milestone 0: Database identity separation & privilege verification tests.

Verifies that:
1. The query-path role (`nl2sql_app`) is separate from the management identity
   (`service_role` via Supabase service client / `postgres` admin scripts).
2. Using a real authenticated connection as `nl2sql_app`, the role has no
   `SUPERUSER`, `BYPASSRLS`, `CREATEDB`, or `CREATEROLE` flags.
3. `nl2sql_app` cannot switch/escalate to privileged roles (`postgres`,
   `service_role`, `authenticated`, `anon`) or alter its own privileges.
4. `nl2sql_app` cannot SELECT from any platform table in `public`.
"""
import os
import unittest
from unittest.mock import patch

from sqlalchemy.exc import ProgrammingError

from db import create_database_engine
from services.supabase_client import create_service_client


class DatabaseIdentitySeparationUnitTests(unittest.TestCase):
    """Offline checks ensuring query-path and management identities never conflate."""

    def test_query_engine_rejects_management_or_privileged_roles(self):
        for forbidden_user in (
            "postgres",
            "postgres.demo_ref",
            "service_role",
            "authenticated",
            "anon",
        ):
            with self.subTest(forbidden_user=forbidden_user):
                with patch.dict(
                    os.environ,
                    {
                        "APP_DB_USER": forbidden_user,
                        "APP_DB_PASSWORD": "dummy",
                        "host": "localhost",
                        "port": "5432",
                        "dbname": "postgres",
                    },
                    clear=True,
                ):
                    with self.assertRaisesRegex(RuntimeError, "restricted nl2sql_app"):
                        create_database_engine()

    def test_service_client_uses_service_role_key_not_db_app_user(self):
        with patch.dict(
            os.environ,
            {
                "SUPABASE_URL": "https://example.supabase.co",
                "SUPABASE_ANON_KEY": "anon-key-only",
            },
            clear=True,
        ):
            with self.assertRaisesRegex(RuntimeError, "SUPABASE_SERVICE_ROLE_KEY"):
                create_service_client()


class LiveQueryPathIdentityTests(unittest.TestCase):
    """Live PostgreSQL verification of the restricted query-path role (`nl2sql_app`)."""

    @classmethod
    def setUpClass(cls):
        cls.engine = create_database_engine()

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_query_path_role_has_no_privileged_attributes(self):
        with self.engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                row = connection.exec_driver_sql(
                    "SELECT current_user, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                ).mappings().one()
        self.assertEqual(row["current_user"], "nl2sql_app")
        self.assertFalse(row["rolsuper"])
        self.assertFalse(row["rolbypassrls"])
        self.assertFalse(row["rolcreatedb"])
        self.assertFalse(row["rolcreaterole"])

    def test_query_path_role_cannot_escalate_or_switch_roles(self):
        privileged_roles = ("postgres", "service_role", "authenticated", "anon")
        with self.engine.connect() as connection:
            for role in privileged_roles:
                with self.subTest(role=role):
                    trans = connection.begin()
                    try:
                        is_member = connection.exec_driver_sql(
                            f"SELECT pg_has_role(current_user, '{role}', 'MEMBER')"
                        ).scalar_one()
                        self.assertFalse(is_member, f"nl2sql_app must not be a member of {role}")
                        with self.assertRaises(ProgrammingError):
                            connection.exec_driver_sql(f"SET ROLE {role}")
                    finally:
                        trans.rollback()

    def test_query_path_role_cannot_alter_own_privileges(self):
        escalation_attempts = (
            "ALTER ROLE nl2sql_app WITH BYPASSRLS",
            "ALTER ROLE nl2sql_app WITH SUPERUSER",
            "GRANT SELECT ON public.tenants TO nl2sql_app",
        )
        with self.engine.connect() as connection:
            for stmt in escalation_attempts:
                with self.subTest(stmt=stmt):
                    trans = connection.begin()
                    try:
                        with self.assertRaises(ProgrammingError):
                            connection.exec_driver_sql(stmt)
                    finally:
                        trans.rollback()

    def test_query_path_role_cannot_read_platform_tables(self):
        platform_tables = (
            "tenants",
            "tenant_roles",
            "tenant_memberships",
            "role_source_permissions",
            "tenant_invites",
            "user_connections",
            "user_profiles",
            "query_logs",
            "auth_audit_logs",
        )
        with self.engine.connect() as connection:
            for table in platform_tables:
                with self.subTest(table=table):
                    trans = connection.begin()
                    try:
                        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                        with self.assertRaises(ProgrammingError):
                            connection.exec_driver_sql(
                                f"SELECT 1 FROM public.{table} LIMIT 1"
                            )
                    finally:
                        trans.rollback()


if __name__ == "__main__":
    unittest.main()
