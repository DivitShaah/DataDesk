import unittest
from types import SimpleNamespace
from unittest.mock import patch

from services.admin_service import (
    AdminAuthorizationError,
    admin_set_user_active,
    admin_set_user_role,
    get_admin_overview,
)
from services.auth_service import AuthenticatedUser


class _FakeTableQuery:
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

    def eq(self, col, val):
        self._filters.append((col, val))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, *_args):
        return self

    def execute(self):
        if self._op == "insert":
            self._rows.append(self._payload)
            return SimpleNamespace(data=[self._payload])
        if self._op == "update":
            for r in self._rows:
                if all(r.get(k) == v for k, v in self._filters):
                    r.update(self._payload)
            return SimpleNamespace(data=self._rows)
        return SimpleNamespace(data=list(self._rows))


class _FakeAdminSvc:
    def __init__(self):
        self.tables = {
            "user_profiles": [
                {
                    "id": "admin-1",
                    "email": "admin@example.com",
                    "full_name": "Admin",
                    "role": "admin",
                    "is_active": True,
                    "created_at": "2026-12-15T00:00:00Z",
                    "last_login_at": "2026-12-15T01:00:00Z",
                },
                {
                    "id": "user-1",
                    "email": "user@example.com",
                    "full_name": "User",
                    "role": "user",
                    "is_active": True,
                    "created_at": "2026-12-15T00:00:00Z",
                    "last_login_at": None,
                },
            ],
            "user_connections": [
                {
                    "id": "c-1",
                    "user_id": "user-1",
                    "name": "Prod",
                    "provider": "postgresql",
                    "host": "db.secretcustomer.com",
                    "port": 5432,
                    "sslmode": "require",
                    "last_status": "ok",
                    "last_tested_at": "2026-12-15T00:30:00Z",
                    "created_at": "2026-12-15T00:20:00Z",
                }
            ],
            "auth_audit_logs": [
                {
                    "id": 1,
                    "user_id": "user-1",
                    "email": "user@example.com",
                    "event_type": "login_success",
                    "actor_role": "user",
                    "status": "success",
                    "detail": "ok",
                    "created_at": "2026-12-15T00:10:00Z",
                }
            ],
            "query_logs": [
                {
                    "id": 1,
                    "user_id": "user-1",
                    "workspace_type": "customer_postgres",
                    "status": "blocked",
                    "row_count": 0,
                    "error_code": "blocked",
                    "question_preview": "delete everything",
                    "generated_sql": "DELETE FROM users",
                    "created_at": "2026-12-15T00:15:00Z",
                }
            ],
        }

    def table(self, name: str):
        return _FakeTableQuery(self.tables[name])


class AdminServiceTests(unittest.TestCase):
    def setUp(self):
        self.svc = _FakeAdminSvc()
        self.admin_user = AuthenticatedUser(
            user_id="admin-1",
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="admin-tok",
            refresh_token="",
        )
        self.normal_user = AuthenticatedUser(
            user_id="user-1",
            email="user@example.com",
            full_name="User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="user-tok",
            refresh_token="",
        )

    def test_ordinary_user_cannot_access_admin_overview_or_mutate_roles(self):
        with patch("services.admin_service.verify_session", return_value=self.normal_user):
            with self.assertRaises(AdminAuthorizationError):
                get_admin_overview("user-tok", service_client_factory=lambda: self.svc)
            with self.assertRaises(AdminAuthorizationError):
                admin_set_user_role(
                    "user-tok",
                    "user-1",
                    "admin",
                    service_client_factory=lambda: self.svc,
                )

    def test_admin_overview_masks_hosts_and_reports_metrics(self):
        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            overview = get_admin_overview(
                "admin-tok",
                anon_client_factory=lambda: None,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(overview["metrics"]["total_users"], 2)
        self.assertEqual(overview["metrics"]["failed_or_blocked_queries"], 1)
        conn_row = overview["connections"][0]
        self.assertNotIn("secretcustomer", conn_row["host_masked"])
        self.assertNotIn("encrypted_password", conn_row)

    def test_admin_self_lockout_and_role_updates_are_enforced_and_audited(self):
        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            with self.assertRaisesRegex(ValueError, "own"):
                admin_set_user_active(
                    "admin-tok",
                    "admin-1",
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ValueError, "own"):
                admin_set_user_role(
                    "admin-tok",
                    "admin-1",
                    "user",
                    service_client_factory=lambda: self.svc,
                )

            admin_set_user_role(
                "admin-tok",
                "user-1",
                "demo",
                service_client_factory=lambda: self.svc,
            )
            admin_set_user_active(
                "admin-tok",
                "user-1",
                False,
                service_client_factory=lambda: self.svc,
            )

        target = next(u for u in self.svc.tables["user_profiles"] if u["id"] == "user-1")
        self.assertEqual(target["role"], "demo")
        self.assertFalse(target["is_active"])
        event_types = [e["event_type"] for e in self.svc.tables["auth_audit_logs"]]
        self.assertIn("admin_role_updated", event_types)
        self.assertIn("admin_status_updated", event_types)


if __name__ == "__main__":
    unittest.main()
