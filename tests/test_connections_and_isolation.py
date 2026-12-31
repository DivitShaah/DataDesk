import socket
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from sqlalchemy import create_engine

from services.connection_service import (
    ConnectionServiceError,
    delete_user_connection,
    dispose_tenant_engines,
    format_schema_for_prompt,
    get_owned_connection_engine,
    get_tenant_engine,
    list_user_connections,
    refresh_connection_schema,
    save_user_connection,
)
from services.query_service import process_custom_postgres_question


class _FakeConnTable:
    def __init__(self, rows: list[dict]):
        self._rows = rows
        self._op = None
        self._payload = None
        self._filters: list[tuple[str, object]] = []

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self):
        self._op = "delete"
        return self

    def eq(self, col, val):
        self._filters.append(("eq", col, val))
        return self

    def is_(self, col, val):
        self._filters.append(("is", col, val))
        return self

    def _matches(self, row: dict) -> bool:
        for op, col, val in self._filters:
            if op == "is":
                if str(val).lower() == "null":
                    if row.get(col) is not None:
                        return False
                elif row.get(col) is not val:
                    return False
            else:
                if row.get(col) != val:
                    return False
        return True

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, *_args):
        return self

    def execute(self):
        if self._op == "insert":
            row = {"id": f"conn-{len(self._rows) + 1}", **self._payload}
            self._rows.append(row)
            return SimpleNamespace(data=[row])
        if self._op == "update":
            updated = []
            for r in self._rows:
                if self._matches(r):
                    r.update(self._payload)
                    updated.append(dict(r))
            return SimpleNamespace(data=updated)
        if self._op == "delete":
            deleted = []
            remaining = []
            for r in self._rows:
                if self._matches(r):
                    deleted.append(dict(r))
                else:
                    remaining.append(r)
            self._rows[:] = remaining
            return SimpleNamespace(data=deleted)
        matched = [r for r in self._rows if self._matches(r)]
        return SimpleNamespace(data=matched)


class _FakeSvcClient:
    def __init__(self):
        self.connections: list[dict] = []
        self.audits: list[dict] = []

    def table(self, name: str):
        if name == "user_connections":
            return _FakeConnTable(self.connections)
        if name == "auth_audit_logs":
            return _FakeConnTable(self.audits)
        raise AssertionError(f"Unexpected table {name}")


class ConnectionsAndIsolationTests(unittest.TestCase):
    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("utf-8")
        self.svc = _FakeSvcClient()
        self.public_resolver = lambda *_a, **_kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ]

    def tearDown(self):
        dispose_tenant_engines("user-a")
        dispose_tenant_engines("user-b")

    def test_save_encrypts_password_and_isolates_between_users(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary_a = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="User A DB",
                provider="postgresql",
                host="db.customer-a.example",
                port=5432,
                dbname="sales_db",
                db_user="ro_user",
                password="super-secret-password-A",
                sslmode="require",
                discover_schema=False,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

        stored = self.svc.connections[0]
        self.assertNotEqual(stored["encrypted_password"], "super-secret-password-A")
        self.assertNotIn("super-secret-password-A", str(summary_a))

        # User A sees own connection; User B sees none.
        self.assertEqual(
            len(list_user_connections("user-a", service_client_factory=lambda: self.svc)),
            1,
        )
        self.assertEqual(
            len(list_user_connections("user-b", service_client_factory=lambda: self.svc)),
            0,
        )

        # User B cannot open User A's connection engine even knowing its UUID.
        with self.assertRaisesRegex(ConnectionServiceError, "access denied"):
            get_owned_connection_engine(
                user_id="user-b",
                connection_id=summary_a.id,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

    def test_tenant_engines_never_reuse_across_users_and_dispose_on_delete(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary_a = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Conn A",
                provider="supabase",
                host="db.a.example",
                port=5432,
                dbname="postgres",
                db_user="ro_a",
                password="pw-a",
                discover_schema=False,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
            _, eng_a = get_owned_connection_engine(
                user_id="user-a",
                connection_id=summary_a.id,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
            # Same user+config returns cached engine; distinct tenant/config never shares it.
            _, eng_a_same = get_owned_connection_engine(
                user_id="user-a",
                connection_id=summary_a.id,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
            eng_other = get_tenant_engine(
                user_id="user-b",
                connection_id=summary_a.id,
                host="db.a.example",
                port=5432,
                dbname="postgres",
                db_user="ro_a",
                encrypted_password=self.svc.connections[0]["encrypted_password"],
                encryption_key=self.fernet_key,
            )
            self.assertIs(eng_a, eng_a_same)
            self.assertIsNot(eng_a, eng_other)

        delete_user_connection(
            user_id="user-a",
            user_email="a@example.com",
            connection_id=summary_a.id,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(len(self.svc.connections), 0)

    def test_multi_admin_tenant_refresh_and_save_dispose_use_tenant_scope(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary = save_user_connection(
                user_id="admin-a",
                user_email="admin-a@example.com",
                name="Shared Tenant DB",
                provider="postgresql",
                host="db.tenant.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw-1",
                discover_schema=False,
                tenant_id="tenant-t",
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

            # Admin B refreshes Admin A's tenant connection: engine key and UPDATE filter must use tenant_id.
            with patch("services.connection_service.get_tenant_engine") as mock_get_eng, \
                 patch("services.connection_service.discover_public_schema", return_value={"orders": [{"column": "id", "type": "int", "nullable": "NO"}]}):
                refreshed = refresh_connection_schema(
                    user_id="admin-b",
                    user_email="admin-b@example.com",
                    connection_id=summary.id,
                    tenant_id="tenant-t",
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: self.svc,
                )
            self.assertEqual(mock_get_eng.call_args.kwargs["user_id"], "tenant-t")
            self.assertEqual(refreshed.last_status, "ok")
            self.assertEqual(self.svc.connections[0]["last_status"], "ok")
            self.assertIn("orders", self.svc.connections[0]["cached_schema"])

            # Failure path also persists last_status="error" under tenant_id.
            with patch("services.connection_service.get_tenant_engine"), \
                 patch("services.connection_service.discover_public_schema", side_effect=RuntimeError("boom")):
                with self.assertRaises(ConnectionServiceError):
                    refresh_connection_schema(
                        user_id="admin-b",
                        user_email="admin-b@example.com",
                        connection_id=summary.id,
                        tenant_id="tenant-t",
                        encryption_key=self.fernet_key,
                        service_client_factory=lambda: self.svc,
                    )
            self.assertEqual(self.svc.connections[0]["last_status"], "error")

            # Updating existing connection in a tenant workspace disposes by tenant_id.
            with patch("services.connection_service.dispose_tenant_engines") as mock_dispose:
                save_user_connection(
                    user_id="admin-a",
                    user_email="admin-a@example.com",
                    name="Shared Tenant DB",
                    provider="postgresql",
                    host="db.tenant.example",
                    port=5432,
                    dbname="analytics",
                    db_user="ro_user",
                    password="pw-2",
                    discover_schema=False,
                    tenant_id="tenant-t",
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: self.svc,
                )
            mock_dispose.assert_called_once_with("tenant-t", connection_id=summary.id)

            delete_user_connection(
                user_id="admin-b",
                user_email="admin-b@example.com",
                connection_id=summary.id,
                tenant_id="tenant-t",
                service_client_factory=lambda: self.svc,
            )

        # Every tenant connection audit event must carry tenant_id.
        audit_events = [(a["event_type"], a["status"], a.get("tenant_id")) for a in self.svc.audits]
        self.assertEqual(
            audit_events,
            [
                ("connection_added", "success", "tenant-t"),
                ("connection_tested", "success", "tenant-t"),
                ("connection_tested", "failure", "tenant-t"),
                ("connection_updated", "success", "tenant-t"),
                ("connection_deleted", "info", "tenant-t"),
            ],
        )

    def test_custom_postgres_pipeline_validates_against_selected_tables_only(self):
        schema_dict = {
            "invoices": [{"column": "id", "type": "integer", "nullable": "NO"}],
            "secrets": [{"column": "token", "type": "text", "nullable": "NO"}],
        }
        prompt_text = format_schema_for_prompt(schema_dict, selected_tables=["invoices"])
        self.assertIn("invoices", prompt_text)
        self.assertNotIn("secrets", prompt_text)

        dummy_engine = create_engine("sqlite:///:memory:")
        try:
            with patch(
                "services.query_service.generate_ai_plan",
                return_value={
                    "mode": "queries",
                    "language": "en",
                    "items": [
                        {
                            "sub_question": "show secret tokens",
                            "sql": "SELECT token FROM secrets",
                            "explanation": "Read",
                        }
                    ],
                },
            ):
                blocked = process_custom_postgres_question(
                    "show secret tokens",
                    lambda: dummy_engine,
                    schema_text=prompt_text,
                    allowed_tables={"invoices"},
                )
            self.assertEqual(blocked["status"], "blocked")
        finally:
            dummy_engine.dispose()

    def test_tenant_engine_unpacks_v2_secret_envelope(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Conn With Extra",
                provider="postgresql",
                host="db.extra.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="plain-db-password",
                extra={"schema_name": "sales"},
                discover_schema=False,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

        with patch(
            "services.connection_service.build_customer_postgres_engine",
            return_value=MagicMock(),
        ) as mock_build:
            get_owned_connection_engine(
                user_id="user-a",
                connection_id=summary.id,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

        self.assertEqual(mock_build.call_args.kwargs["password"], "plain-db-password")

    def test_format_schema_for_prompt_uses_provider_or_dialect_label(self):
        schema_dict = {
            "orders": [{"column": "id", "type": "int"}],
        }
        default_text = format_schema_for_prompt(schema_dict)
        self.assertTrue(default_text.startswith("PostgreSQL public schema tables and columns available to query:"))

        pg_text = format_schema_for_prompt(schema_dict, provider="supabase")
        self.assertTrue(pg_text.startswith("PostgreSQL public schema tables and columns available to query:"))

        mysql_text = format_schema_for_prompt(schema_dict, provider="mysql")
        self.assertTrue(mysql_text.startswith("MySQL tables and columns available to query:"))
        self.assertNotIn("PostgreSQL", mysql_text)

        dialect_text = format_schema_for_prompt(schema_dict, dialect="clickhouse")
        self.assertTrue(dialect_text.startswith("clickhouse tables and columns available to query:"))
        self.assertNotIn("PostgreSQL", dialect_text)

    def test_two_admins_same_tenant_update_existing_name_instead_of_duplicating(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            first = save_user_connection(
                user_id="admin-a",
                user_email="admin-a@example.com",
                name="Shared Analytics",
                provider="postgresql",
                host="db.tenant.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw-1",
                discover_schema=False,
                tenant_id="tenant-t",
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
            second = save_user_connection(
                user_id="admin-b",
                user_email="admin-b@example.com",
                name="Shared Analytics",
                provider="postgresql",
                host="db.tenant.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw-2",
                discover_schema=False,
                tenant_id="tenant-t",
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(first.id, second.id)
        self.assertEqual(len(self.svc.connections), 1)
        self.assertEqual(self.svc.connections[0]["user_id"], "admin-a")
        self.assertEqual(self.svc.audits[-1]["event_type"], "connection_updated")

    def test_delete_user_connection_raises_when_missing_or_unowned_without_dispose_or_audit(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary_a = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Conn A",
                provider="postgresql",
                host="db.a.example",
                port=5432,
                dbname="postgres",
                db_user="ro_a",
                password="pw-a",
                discover_schema=False,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

        with patch("services.connection_service.dispose_tenant_engines") as mock_dispose:
            with self.assertRaisesRegex(ConnectionServiceError, "not found or access denied"):
                delete_user_connection(
                    user_id="user-b",
                    user_email="b@example.com",
                    connection_id=summary_a.id,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ConnectionServiceError, "not found or access denied"):
                delete_user_connection(
                    user_id="user-a",
                    user_email="a@example.com",
                    connection_id="nonexistent-id",
                    service_client_factory=lambda: self.svc,
                )
            mock_dispose.assert_not_called()

        self.assertEqual(len(self.svc.connections), 1)
        self.assertFalse(any(a["event_type"] == "connection_deleted" for a in self.svc.audits))

    def test_med16_solo_scope_excludes_tenant_scoped_rows(self):
        from services.connection_service import (
            get_owned_connection_context,
            update_selected_tables,
        )

        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            tenant_conn = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Shared Workspace DB",
                provider="postgresql",
                host="db.tenant.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw-tenant",
                discover_schema=False,
                tenant_id="tenant-t",
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

            # Solo list must not return the tenant-scoped row.
            self.assertEqual(
                list_user_connections("user-a", tenant_id=None, service_client_factory=lambda: self.svc),
                [],
            )

            # Solo update_selected_tables must not mutate the tenant-scoped row.
            update_selected_tables(
                user_id="user-a",
                connection_id=tenant_conn.id,
                selected_tables=["hacked_table"],
                tenant_id=None,
                service_client_factory=lambda: self.svc,
            )
            self.assertEqual(self.svc.connections[0]["selected_tables"], [])

            # Solo refresh, get_engine, get_context, and delete must all deny access.
            with self.assertRaises(ConnectionServiceError):
                refresh_connection_schema(
                    user_id="user-a",
                    user_email="a@example.com",
                    connection_id=tenant_conn.id,
                    tenant_id=None,
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(ConnectionServiceError):
                get_owned_connection_engine(
                    user_id="user-a",
                    connection_id=tenant_conn.id,
                    tenant_id=None,
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(ConnectionServiceError):
                get_owned_connection_context(
                    user_id="user-a",
                    connection_id=tenant_conn.id,
                    tenant_id=None,
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(ConnectionServiceError):
                delete_user_connection(
                    user_id="user-a",
                    user_email="a@example.com",
                    connection_id=tenant_conn.id,
                    tenant_id=None,
                    service_client_factory=lambda: self.svc,
                )

            # Solo save with the same name inserts a separate solo row instead of overwriting tenant row.
            solo_conn = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Shared Workspace DB",
                provider="postgresql",
                host="db.solo.example",
                port=5432,
                dbname="personal",
                db_user="ro_solo",
                password="pw-solo",
                discover_schema=False,
                tenant_id=None,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )
            self.assertNotEqual(solo_conn.id, tenant_conn.id)
            self.assertEqual(len(self.svc.connections), 2)
            self.assertEqual(self.svc.connections[0]["tenant_id"], "tenant-t")
            self.assertEqual(self.svc.connections[0]["host"], "db.tenant.example")
            self.assertIsNone(self.svc.connections[1].get("tenant_id"))

    def test_med17_refresh_schema_guards_error_update_and_audit_log(self):
        with patch(
            "services.security.socket.getaddrinfo",
            side_effect=self.public_resolver,
        ):
            summary = save_user_connection(
                user_id="user-a",
                user_email="a@example.com",
                name="Flaky DB",
                provider="postgresql",
                host="db.flaky.example",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw-1",
                discover_schema=False,
                encryption_key=self.fernet_key,
                service_client_factory=lambda: self.svc,
            )

        orig_table = self.svc.table

        class _FailingUpdateTable(_FakeConnTable):
            def execute(self):
                if self._op == "update":
                    raise RuntimeError("db outage during error status update")
                return super().execute()

        class _FailingUpdateSvc:
            def table(self, name: str):
                if name == "user_connections":
                    return _FailingUpdateTable(self_svc.connections)
                return orig_table(name)

        self_svc = self.svc
        with patch("services.connection_service.get_tenant_engine"), \
             patch("services.connection_service.discover_public_schema", side_effect=RuntimeError("conn lost")), \
             patch("services.connection_service.write_audit_log", side_effect=RuntimeError("audit outage")):
            with self.assertRaisesRegex(ConnectionServiceError, "Connection health check failed"):
                refresh_connection_schema(
                    user_id="user-a",
                    user_email="a@example.com",
                    connection_id=summary.id,
                    encryption_key=self.fernet_key,
                    service_client_factory=lambda: _FailingUpdateSvc(),
                )

    def test_low_validate_connection_inputs_rejects_bool_port(self):
        from services.connection_service import validate_connection_inputs

        with patch("services.security.socket.getaddrinfo", side_effect=self.public_resolver):
            for bad_port in (True, False):
                with self.subTest(port=bad_port):
                    with self.assertRaisesRegex(ConnectionServiceError, "Port must be"):
                        validate_connection_inputs(
                            name="BoolPort",
                            provider="postgresql",
                            host="db.example.com",
                            port=bad_port,
                            dbname="analytics",
                            db_user="ro_user",
                        )

    def test_low_save_user_connection_rejects_whitespace_password(self):
        with patch("services.security.socket.getaddrinfo", side_effect=self.public_resolver):
            for bad_pw in ("", "   ", "\t\n"):
                with self.subTest(password=repr(bad_pw)):
                    with self.assertRaisesRegex(ConnectionServiceError, "password"):
                        save_user_connection(
                            user_id="user-a",
                            user_email="a@example.com",
                            name="WS PW",
                            provider="postgresql",
                            host="db.example.com",
                            port=5432,
                            dbname="analytics",
                            db_user="ro_user",
                            password=bad_pw,
                            discover_schema=False,
                            encryption_key=self.fernet_key,
                            service_client_factory=lambda: self.svc,
                        )

    def test_low_build_customer_postgres_engine_normalizes_sslmode(self):
        from services.connection_service import build_customer_postgres_engine

        with patch("services.security.socket.getaddrinfo", side_effect=self.public_resolver), \
             patch("services.connection_service.create_engine", return_value=MagicMock()) as mock_create:
            build_customer_postgres_engine(
                host="db.example.com",
                port=5432,
                dbname="analytics",
                db_user="ro_user",
                password="pw",
                sslmode="  VERIFY-FULL  ",
            )
        self.assertEqual(mock_create.call_args.kwargs["connect_args"]["sslmode"], "verify-full")

    def test_low_ssrf_errors_wrapped_as_connection_service_error(self):
        from services.connection_service import test_postgres_connection
        from services.security import SSRFValidationError, encrypt_secret

        enc_pw = encrypt_secret("pw", encryption_key=self.fernet_key)
        with patch(
            "services.connection_service.build_customer_postgres_engine",
            side_effect=SSRFValidationError("Blocked private IP"),
        ):
            with self.assertRaisesRegex(ConnectionServiceError, "Blocked private IP"):
                get_tenant_engine(
                    user_id="user-a",
                    connection_id="conn-ssrf",
                    host="db.example.com",
                    port=5432,
                    dbname="analytics",
                    db_user="ro_user",
                    encrypted_password=enc_pw,
                    encryption_key=self.fernet_key,
                )
            with patch("services.security.socket.getaddrinfo", side_effect=self.public_resolver):
                with self.assertRaisesRegex(ConnectionServiceError, "Blocked private IP"):
                    test_postgres_connection(
                        provider="postgresql",
                        host="db.example.com",
                        port=5432,
                        dbname="analytics",
                        db_user="ro_user",
                        password="pw",
                    )
                with self.assertRaisesRegex(ConnectionServiceError, "Blocked private IP"):
                    save_user_connection(
                        user_id="user-a",
                        user_email="a@example.com",
                        name="SSRF Save",
                        provider="postgresql",
                        host="db.example.com",
                        port=5432,
                        dbname="analytics",
                        db_user="ro_user",
                        password="pw",
                        discover_schema=True,
                        encryption_key=self.fernet_key,
                        service_client_factory=lambda: self.svc,
                    )

    def test_low_unpack_connector_secret_requires_valid_v2_envelope(self):
        from services.connectors import pack_connector_secret, unpack_connector_secret

        packed = pack_connector_secret("real-pw", {"schema_name": "sales"})
        self.assertEqual(unpack_connector_secret(packed), ("real-pw", {"schema_name": "sales"}))

        literal_cases = [
            '{"__nl2sql_v2":1}',
            '{"__nl2sql_v2":1,"secret":"x"}',
            '{"__nl2sql_v2":1,"secret":"x","extra":{},"other":2}',
            '{"__nl2sql_v2":2,"secret":"x","extra":{}}',
            '{"__nl2sql_v2":true,"secret":"x","extra":{}}',
            '{"__nl2sql_v2":1,"secret":123,"extra":{}}',
            '{"__nl2sql_v2":1,"secret":"x","extra":[]}',
            '{"__nl2sql_v2":not-json',
        ]
        for raw in literal_cases:
            with self.subTest(raw=raw):
                self.assertEqual(unpack_connector_secret(raw), (raw, {}))


if __name__ == "__main__":
    unittest.main()
