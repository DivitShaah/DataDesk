import unittest
from types import SimpleNamespace
from unittest.mock import patch

from services.admin_service import (
    AdminAuthorizationError,
    AdminServiceError,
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
        self._in_filters: list[tuple[str, set[object]]] = []
        self._limit: int | None = None
        self._count: str | None = None
        self._head: bool = False

    def select(self, *_args, count=None, head=False):
        self._op = "select"
        self._count = count
        self._head = bool(head)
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

    def in_(self, col, vals):
        self._in_filters.append((col, set(vals)))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, n):
        self._limit = int(n)
        return self

    def _match(self):
        return [
            r
            for r in self._rows
            if all(r.get(k) == v for k, v in self._filters)
            and all(r.get(k) in vals for k, vals in self._in_filters)
        ]

    def execute(self):
        if self._op == "insert":
            self._rows.append(self._payload)
            return SimpleNamespace(data=[self._payload], count=1)
        if self._op == "update":
            updated = []
            for r in self._rows:
                if all(r.get(k) == v for k, v in self._filters):
                    r.update(self._payload)
                    updated.append(r)
            return SimpleNamespace(data=updated, count=len(updated))
        matched = self._match()
        exact_count = len(matched) if self._count == "exact" else None
        if self._head:
            return SimpleNamespace(data=[], count=exact_count)
        if self._limit is not None:
            matched = matched[: self._limit]
        return SimpleNamespace(data=matched, count=exact_count)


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

    def test_admin_updates_evict_sessions_and_reject_missing_user(self):
        with patch("services.admin_service.verify_session", return_value=self.admin_user), patch(
            "services.admin_service.evict_user_sessions"
        ) as mock_evict:
            initial_audits = len(self.svc.tables["auth_audit_logs"])
            with self.assertRaises(AdminServiceError):
                admin_set_user_active(
                    "admin-tok",
                    "missing-id",
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(AdminServiceError):
                admin_set_user_role(
                    "admin-tok",
                    "missing-id",
                    "admin",
                    service_client_factory=lambda: self.svc,
                )
            mock_evict.assert_not_called()
            self.assertEqual(len(self.svc.tables["auth_audit_logs"]), initial_audits)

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
            self.assertEqual(mock_evict.call_count, 2)
            mock_evict.assert_any_call("user-1")

    def test_admin_overview_uses_exact_counts_beyond_200_limit(self):
        self.svc.tables["user_profiles"] = [
            {
                "id": f"u-{i}",
                "email": f"u{i}@example.com",
                "full_name": f"User {i}",
                "role": "demo" if i < 15 else ("admin" if i < 20 else "user"),
                "is_active": i < 210,
                "created_at": "2026-12-15T00:00:00Z",
                "last_login_at": None,
            }
            for i in range(250)
        ]
        self.svc.tables["user_connections"] = [
            {
                "id": f"c-{i}",
                "user_id": "u-0",
                "name": f"DB {i}",
                "provider": "postgresql",
                "host": "db.secret.com",
                "port": 5432,
                "sslmode": "require",
                "last_status": "ok" if i < 180 else "error",
                "last_tested_at": None,
                "created_at": "2026-12-15T00:00:00Z",
            }
            for i in range(210)
        ]
        self.svc.tables["query_logs"] = [
            {
                "id": i,
                "user_id": "u-0",
                "workspace_type": "customer_postgres",
                "status": "blocked" if i < 120 else "ok",
                "row_count": 0,
                "error_code": "",
                "question_preview": "q",
                "generated_sql": "SELECT 1",
                "created_at": "2026-12-15T00:00:00Z",
            }
            for i in range(230)
        ]
        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            overview = get_admin_overview(
                "admin-tok",
                anon_client_factory=lambda: None,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(len(overview["users"]), 200)
        self.assertEqual(len(overview["connections"]), 200)
        self.assertEqual(len(overview["query_logs"]), 200)
        self.assertEqual(overview["metrics"]["total_users"], 250)
        self.assertEqual(overview["metrics"]["active_users"], 210)
        self.assertEqual(overview["metrics"]["demo_accounts"], 15)
        self.assertEqual(overview["metrics"]["admin_accounts"], 5)
        self.assertEqual(overview["metrics"]["connected_databases"], 210)
        self.assertEqual(overview["metrics"]["healthy_databases"], 180)
        self.assertEqual(overview["metrics"]["total_queries_logged"], 230)
        self.assertEqual(overview["metrics"]["failed_or_blocked_queries"], 120)

    def test_require_verified_admin_distinguishes_401_from_403_and_passes_refresh_token(self):
        from services.admin_service import AdminAuthenticationError, require_verified_admin

        with self.assertRaises(AdminAuthenticationError):
            require_verified_admin("", service_client_factory=lambda: self.svc)

        with patch("services.admin_service.verify_session", side_effect=RuntimeError("expired jwt")) as mock_vs:
            with self.assertRaises(AdminAuthenticationError):
                require_verified_admin(
                    "expired-tok",
                    refresh_token="ref-123",
                    service_client_factory=lambda: self.svc,
                )
            self.assertEqual(mock_vs.call_args.kwargs.get("refresh_token"), "ref-123")

        with patch("services.admin_service.verify_session", return_value=self.normal_user):
            with self.assertRaises(AdminAuthorizationError) as ctx:
                require_verified_admin(
                    "user-tok",
                    refresh_token="ref-user",
                    service_client_factory=lambda: self.svc,
                )
            self.assertNotIsInstance(ctx.exception, AdminAuthenticationError)

    def test_require_verified_admin_refreshes_when_access_token_missing(self):
        from unittest.mock import MagicMock

        from services.admin_service import AdminAuthenticationError, require_verified_admin

        fake_anon = MagicMock()
        fake_anon.auth.refresh_session.return_value = SimpleNamespace(
            session=SimpleNamespace(
                access_token="fresh-admin-tok",
                refresh_token="fresh-ref-tok",
            )
        )
        with patch("services.admin_service.verify_session", return_value=self.admin_user) as mock_vs:
            actor = require_verified_admin(
                "",
                refresh_token="old-ref-tok",
                anon_client_factory=lambda: fake_anon,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(actor.user_id, "admin-1")
        fake_anon.auth.refresh_session.assert_called_once_with("old-ref-tok")
        self.assertEqual(mock_vs.call_args.args[0], "fresh-admin-tok")
        self.assertEqual(mock_vs.call_args.kwargs.get("refresh_token"), "fresh-ref-tok")

        fake_anon.auth.refresh_session.return_value = SimpleNamespace(session=None)
        with self.assertRaises(AdminAuthenticationError):
            require_verified_admin(
                "   ",
                refresh_token="bad-ref-tok",
                anon_client_factory=lambda: fake_anon,
                service_client_factory=lambda: self.svc,
            )

    def test_admin_set_user_role_checks_auth_before_validating_role(self):
        from services.admin_service import AdminAuthenticationError

        with self.assertRaises(AdminAuthenticationError):
            admin_set_user_role(
                "",
                "user-1",
                "not-a-valid-role",
                service_client_factory=lambda: self.svc,
            )

        with patch("services.admin_service.verify_session", return_value=self.normal_user):
            with self.assertRaises(AdminAuthorizationError) as ctx:
                admin_set_user_role(
                    "user-tok",
                    "user-1",
                    "not-a-valid-role",
                    service_client_factory=lambda: self.svc,
                )
            self.assertNotIsInstance(ctx.exception, AdminAuthenticationError)

        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            with self.assertRaisesRegex(ValueError, "Role must be one of"):
                admin_set_user_role(
                    "admin-tok",
                    "user-1",
                    "not-a-valid-role",
                    service_client_factory=lambda: self.svc,
                )


if __name__ == "__main__":
    unittest.main()
