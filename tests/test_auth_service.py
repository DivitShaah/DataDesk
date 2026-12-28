import unittest
from types import SimpleNamespace

from unittest.mock import patch

from services.auth_service import (
    AuthenticationError,
    _SESSION_CACHE,
    _SESSION_USER_KEYS,
    _session_cache_key,
    evict_user_sessions,
    login,
    logout,
    record_query_log,
    request_password_reset,
    sign_up,
    verify_session,
)


class _FakeTableQuery:
    def __init__(self, storage: list[dict], table_name: str):
        self._storage = storage
        self._table_name = table_name
        self._op = None
        self._payload = None
        self._filters: list[tuple[str, object]] = []
        self._limit = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = dict(payload)
        return self

    def upsert(self, payload):
        self._op = "upsert"
        self._payload = dict(payload)
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = dict(payload)
        return self

    def eq(self, col, val):
        self._filters.append((col, val))
        return self

    def limit(self, n):
        self._limit = n
        return self

    def execute(self):
        if self._op == "insert":
            self._storage.append(self._payload)
            return SimpleNamespace(data=[self._payload])
        if self._op == "upsert":
            for idx, existing in enumerate(self._storage):
                if existing.get("id") == self._payload.get("id"):
                    self._storage[idx] = {**existing, **self._payload}
                    return SimpleNamespace(data=[self._storage[idx]])
            self._storage.append(self._payload)
            return SimpleNamespace(data=[self._payload])
        if self._op == "update":
            updated = []
            for row in self._storage:
                if all(row.get(k) == v for k, v in self._filters):
                    row.update(self._payload)
                    updated.append(row)
            return SimpleNamespace(data=updated)
        if self._op == "select":
            matched = [
                row
                for row in self._storage
                if all(row.get(k) == v for k, v in self._filters)
            ]
            if self._limit is not None:
                matched = matched[: self._limit]
            return SimpleNamespace(data=matched)
        return SimpleNamespace(data=[])


class _FakeServiceClient:
    def __init__(self):
        self.tables: dict[str, list[dict]] = {
            "user_profiles": [],
            "auth_audit_logs": [],
            "query_logs": [],
        }

    def table(self, name: str):
        return _FakeTableQuery(self.tables.setdefault(name, []), name)


class _FakeAuth:
    def __init__(self):
        self.sign_out_calls = 0
        self.reset_emails: list[str] = []
        self.users_by_token: dict[str, SimpleNamespace] = {}
        self.next_refresh_session = None
        self.login_error = None
        self.signup_session = None

    def sign_up(self, payload):
        email = payload["email"]
        user = SimpleNamespace(
            id="uid-new-1",
            email=email,
            user_metadata=payload.get("options", {}).get("data", {}),
            email_confirmed_at=None,
        )
        return SimpleNamespace(user=user, session=self.signup_session)

    def sign_in_with_password(self, payload):
        if self.login_error is not None:
            raise self.login_error
        token = "access-123"
        user = SimpleNamespace(
            id="uid-1",
            email=payload["email"],
            user_metadata={"full_name": "Divit Demo"},
            email_confirmed_at="2026-12-15T00:00:00Z",
        )
        self.users_by_token[token] = user
        return SimpleNamespace(
            user=user,
            session=SimpleNamespace(access_token=token, refresh_token="refresh-123"),
        )

    def get_user(self, access_token: str):
        user = self.users_by_token.get(access_token)
        if user is None:
            raise RuntimeError("Invalid or expired JWT")
        return SimpleNamespace(user=user)

    def refresh_session(self, refresh_token: str):
        if refresh_token != "refresh-123" or self.next_refresh_session is None:
            raise RuntimeError("Refresh failed")
        return SimpleNamespace(session=self.next_refresh_session)

    def sign_out(self):
        self.sign_out_calls += 1

    def reset_password_for_email(self, email: str, _options: dict):
        self.reset_emails.append(email)


class AuthServiceTests(unittest.TestCase):
    def setUp(self):
        self.svc = _FakeServiceClient()
        self.auth = _FakeAuth()
        self.anon = SimpleNamespace(auth=self.auth)

    def test_signup_forces_standard_user_role_and_logs_audit(self):
        res = sign_up(
            "User@Example.COM",
            "StrongPass123",
            full_name="Alice",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertTrue(res["requires_email_verification"])
        self.assertEqual(self.svc.tables["user_profiles"][0]["role"], "user")
        self.assertEqual(
            self.svc.tables["auth_audit_logs"][0]["event_type"],
            "signup_requested",
        )

    def test_login_success_and_logout_audit_trail(self):
        self.svc.tables["user_profiles"].append(
            {
                "id": "uid-1",
                "email": "demo@example.com",
                "full_name": "Demo Account",
                "role": "demo",
                "is_active": True,
            }
        )
        user = login(
            "demo@example.com",
            "correct-pass",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(user.role, "demo")
        self.assertIsNotNone(self.svc.tables["user_profiles"][0].get("last_login_at"))
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "login_success")

        logout(
            user,
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(self.auth.sign_out_calls, 1)
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "logout")

    def test_invalid_credentials_and_inactive_user_are_blocked_and_logged(self):
        self.auth.login_error = RuntimeError("Invalid credentials")
        with self.assertRaises(AuthenticationError):
            login(
                "user@example.com",
                "wrong",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "login_failed")

        self.auth.login_error = None
        self.svc.tables["user_profiles"].append(
            {
                "id": "uid-1",
                "email": "disabled@example.com",
                "full_name": "Disabled User",
                "role": "user",
                "is_active": False,
            }
        )
        with self.assertRaisesRegex(AuthenticationError, "disabled"):
            login(
                "disabled@example.com",
                "correct",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

    def test_verify_session_refreshes_expired_access_token(self):
        self.svc.tables["user_profiles"].append(
            {
                "id": "uid-1",
                "email": "user@example.com",
                "full_name": "Alice",
                "role": "user",
                "is_active": True,
            }
        )
        refreshed_user = SimpleNamespace(
            id="uid-1",
            email="user@example.com",
            user_metadata={"full_name": "Alice"},
            email_confirmed_at="2026-12-15T00:00:00Z",
        )
        self.auth.users_by_token["new-access"] = refreshed_user
        self.auth.next_refresh_session = SimpleNamespace(
            access_token="new-access",
            refresh_token="refresh-456",
        )

        verified = verify_session(
            "expired-access",
            refresh_token="refresh-123",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(verified.access_token, "new-access")
        self.assertEqual(verified.refresh_token, "refresh-456")

    def test_password_reset_and_query_log_do_not_leak_rows(self):
        request_password_reset(
            "alice@example.com",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(self.auth.reset_emails, ["alice@example.com"])
        self.assertEqual(
            self.svc.tables["auth_audit_logs"][-1]["event_type"],
            "password_reset_requested",
        )

        record_query_log(
            workspace_type="public_demo",
            status="ok",
            question="Show top 5 employees",
            generated_sql="SELECT name FROM employees LIMIT 5",
            row_count=5,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(len(self.svc.tables["query_logs"]), 1)
        self.assertNotIn("rows", self.svc.tables["query_logs"][0])

    def test_session_cache_keys_refreshed_token_and_evicts_by_user(self):
        _SESSION_CACHE.clear()
        _SESSION_USER_KEYS.clear()
        self.addCleanup(_SESSION_CACHE.clear)
        self.addCleanup(_SESSION_USER_KEYS.clear)

        self.svc.tables["user_profiles"].extend(
            [
                {
                    "id": "uid-1",
                    "email": "user1@example.com",
                    "full_name": "User One",
                    "role": "user",
                    "is_active": True,
                },
                {
                    "id": "uid-2",
                    "email": "user2@example.com",
                    "full_name": "User Two",
                    "role": "user",
                    "is_active": True,
                },
            ]
        )
        user1 = SimpleNamespace(
            id="uid-1",
            email="user1@example.com",
            user_metadata={"full_name": "User One"},
            email_confirmed_at="2026-12-15T00:00:00Z",
        )
        user2 = SimpleNamespace(
            id="uid-2",
            email="user2@example.com",
            user_metadata={"full_name": "User Two"},
            email_confirmed_at="2026-12-15T00:00:00Z",
        )
        self.auth.users_by_token["new-access-1"] = user1
        self.auth.users_by_token["user2-access"] = user2
        self.auth.next_refresh_session = SimpleNamespace(
            access_token="new-access-1",
            refresh_token="refresh-456",
        )

        def _fake_get_setting(name: str):
            return {
                "SUPABASE_URL": "https://example.supabase.co",
                "SUPABASE_ANON_KEY": "anon-key",
                "SUPABASE_SERVICE_ROLE_KEY": "service-key",
            }.get(name, "")

        def _fake_create_client(_url: str, key: str):
            return self.anon if key == "anon-key" else self.svc

        with patch("services.supabase_client.get_setting", side_effect=_fake_get_setting), patch(
            "supabase.create_client", side_effect=_fake_create_client
        ):
            verified = verify_session("expired-access-1", refresh_token="refresh-123")
            self.assertEqual(verified.access_token, "new-access-1")
            self.assertNotIn(_session_cache_key("expired-access-1"), _SESSION_CACHE)
            self.assertIn(_session_cache_key("new-access-1"), _SESSION_CACHE)

            # Second user cached independently
            verify_session("user2-access")
            self.assertIn(_session_cache_key("user2-access"), _SESSION_CACHE)

            # Evicting uid-1 clears only uid-1 sessions
            evict_user_sessions("uid-1")
            self.assertNotIn(_session_cache_key("new-access-1"), _SESSION_CACHE)
            self.assertNotIn("uid-1", _SESSION_USER_KEYS)
            self.assertIn(_session_cache_key("user2-access"), _SESSION_CACHE)

            # Logout clears remaining user2 entry cleanly
            u2_verified = verify_session("user2-access")
            logout(u2_verified)
            self.assertNotIn(_session_cache_key("user2-access"), _SESSION_CACHE)
            self.assertNotIn("uid-2", _SESSION_USER_KEYS)


if __name__ == "__main__":
    unittest.main()
