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
from services.dashboard_service import (
    DashboardServiceError,
    add_dashboard_widget,
    delete_dashboard,
    delete_dashboard_widget,
    get_dashboard_widget,
)

ADMIN_UUID = "11111111-1111-1111-1111-111111111111"
USER_UUID = "22222222-2222-2222-2222-222222222222"
MISSING_UUID = "99999999-9999-9999-9999-999999999999"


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
                    "id": ADMIN_UUID,
                    "email": "admin@example.com",
                    "full_name": "Admin",
                    "role": "admin",
                    "is_active": True,
                    "created_at": "2026-12-15T00:00:00Z",
                    "last_login_at": "2026-12-15T01:00:00Z",
                },
                {
                    "id": USER_UUID,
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
                    "user_id": USER_UUID,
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
                    "user_id": USER_UUID,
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
                    "user_id": USER_UUID,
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
            user_id=ADMIN_UUID,
            email="admin@example.com",
            full_name="Admin",
            role="admin",
            is_active=True,
            email_verified=True,
            access_token="admin-tok",
            refresh_token="",
        )
        self.normal_user = AuthenticatedUser(
            user_id=USER_UUID,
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
                    USER_UUID,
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
                    ADMIN_UUID,
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ValueError, "own"):
                admin_set_user_role(
                    "admin-tok",
                    ADMIN_UUID,
                    "user",
                    service_client_factory=lambda: self.svc,
                )

            admin_set_user_role(
                "admin-tok",
                USER_UUID,
                "demo",
                service_client_factory=lambda: self.svc,
            )
            admin_set_user_active(
                "admin-tok",
                USER_UUID,
                False,
                service_client_factory=lambda: self.svc,
            )

        target = next(u for u in self.svc.tables["user_profiles"] if u["id"] == USER_UUID)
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
                    MISSING_UUID,
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(AdminServiceError):
                admin_set_user_role(
                    "admin-tok",
                    MISSING_UUID,
                    "admin",
                    service_client_factory=lambda: self.svc,
                )
            mock_evict.assert_not_called()
            self.assertEqual(len(self.svc.tables["auth_audit_logs"]), initial_audits)

            admin_set_user_role(
                "admin-tok",
                USER_UUID,
                "demo",
                service_client_factory=lambda: self.svc,
            )
            admin_set_user_active(
                "admin-tok",
                USER_UUID,
                False,
                service_client_factory=lambda: self.svc,
            )
            self.assertEqual(mock_evict.call_count, 2)
            mock_evict.assert_any_call(USER_UUID)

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
        self.assertEqual(actor.user_id, ADMIN_UUID)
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
                USER_UUID,
                "not-a-valid-role",
                service_client_factory=lambda: self.svc,
            )

        with patch("services.admin_service.verify_session", return_value=self.normal_user):
            with self.assertRaises(AdminAuthorizationError) as ctx:
                admin_set_user_role(
                    "user-tok",
                    USER_UUID,
                    "not-a-valid-role",
                    service_client_factory=lambda: self.svc,
                )
            self.assertNotIsInstance(ctx.exception, AdminAuthenticationError)

        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            with self.assertRaisesRegex(ValueError, "Role must be one of"):
                admin_set_user_role(
                    "admin-tok",
                    USER_UUID,
                    "not-a-valid-role",
                    service_client_factory=lambda: self.svc,
                )

    def test_admin_rejects_invalid_uuid_target_and_canonicalizes_case_and_whitespace(self):
        mixed_admin = f"  {ADMIN_UUID.upper()}  "
        mixed_user = f"  {USER_UUID.upper()}  "
        with patch("services.admin_service.verify_session", return_value=self.admin_user), patch(
            "services.admin_service.evict_user_sessions"
        ) as mock_evict:
            with self.assertRaisesRegex(ValueError, "Invalid target_user_id"):
                admin_set_user_active(
                    "admin-tok",
                    "not-a-uuid",
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ValueError, "Invalid target_user_id"):
                admin_set_user_role(
                    "admin-tok",
                    "not-a-uuid",
                    "demo",
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ValueError, "own"):
                admin_set_user_active(
                    "admin-tok",
                    mixed_admin,
                    False,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaisesRegex(ValueError, "own"):
                admin_set_user_role(
                    "admin-tok",
                    mixed_admin,
                    "user",
                    service_client_factory=lambda: self.svc,
                )
            mock_evict.assert_not_called()

            admin_set_user_role(
                "admin-tok",
                mixed_user,
                "demo",
                service_client_factory=lambda: self.svc,
            )
            admin_set_user_active(
                "admin-tok",
                mixed_user,
                False,
                service_client_factory=lambda: self.svc,
            )
            self.assertEqual(mock_evict.call_count, 2)
            for call in mock_evict.call_args_list:
                self.assertEqual(call.args[0], USER_UUID)

    def test_admin_overview_redacts_secrets_in_audit_and_query_logs(self):
        fake_key = "sk-proj-1234567890abcdef1234"
        fake_groq = "gsk_1234567890abcdef1234"
        self.svc.tables["auth_audit_logs"].append(
            {
                "id": 2,
                "user_id": USER_UUID,
                "email": "user@example.com",
                "event_type": "error",
                "actor_role": "user",
                "status": "error",
                "detail": f"Upstream failed with key {fake_key}",
                "created_at": "2026-12-15T00:11:00Z",
            }
        )
        self.svc.tables["query_logs"].append(
            {
                "id": 2,
                "user_id": USER_UUID,
                "workspace_type": "customer_postgres",
                "status": "api_error",
                "row_count": 0,
                "error_code": "api_error",
                "question_preview": f"use {fake_groq}",
                "generated_sql": f"SELECT '{fake_key}' AS token",
                "created_at": "2026-12-15T00:16:00Z",
            }
        )
        self.svc.tables["query_logs"].append(
            {
                "id": 3,
                "user_id": USER_UUID,
                "workspace_type": "customer_postgres",
                "status": "ok",
                "row_count": 1,
                "error_code": None,
                "question_preview": None,
                "generated_sql": None,
                "created_at": "2026-12-15T00:17:00Z",
            }
        )
        with patch("services.admin_service.verify_session", return_value=self.admin_user):
            overview = get_admin_overview(
                "admin-tok",
                anon_client_factory=lambda: None,
                service_client_factory=lambda: self.svc,
            )
        audit_row = next(a for a in overview["audit_logs"] if a["id"] == 2)
        self.assertNotIn(fake_key, audit_row["detail"])
        self.assertIn("[REDACTED_API_KEY]", audit_row["detail"])

        query_row = next(q for q in overview["query_logs"] if q["id"] == 2)
        self.assertNotIn(fake_groq, query_row["question_preview"])
        self.assertIn("[REDACTED_API_KEY]", query_row["question_preview"])
        self.assertNotIn(fake_key, query_row["generated_sql"])
        self.assertIn("[REDACTED_API_KEY]", query_row["generated_sql"])

        null_row = next(q for q in overview["query_logs"] if q["id"] == 3)
        self.assertIsNone(null_row["question_preview"])
        self.assertIsNone(null_row["generated_sql"])

    def test_dashboard_service_rejects_invalid_uuids_before_querying(self):
        with patch("services.dashboard_service.create_service_client") as mock_svc:
            with self.assertRaisesRegex(DashboardServiceError, "Invalid dashboard_id"):
                delete_dashboard(user_id=USER_UUID, tenant_id=None, dashboard_id="not-a-uuid")
            with self.assertRaisesRegex(DashboardServiceError, "Invalid dashboard_id"):
                add_dashboard_widget(
                    user_id=USER_UUID,
                    tenant_id=None,
                    dashboard_id="not-a-uuid",
                    title="KPI",
                    source_type="connection",
                    source_id="src-1",
                    saved_sql="SELECT 1",
                )
            with self.assertRaisesRegex(DashboardServiceError, "Invalid widget_id"):
                get_dashboard_widget(user_id=USER_UUID, tenant_id=None, widget_id="not-a-uuid")
            with self.assertRaisesRegex(DashboardServiceError, "Invalid widget_id"):
                delete_dashboard_widget(user_id=USER_UUID, tenant_id=None, widget_id="not-a-uuid")
            mock_svc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
