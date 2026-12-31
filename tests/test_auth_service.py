from datetime import datetime, timedelta, timezone
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from unittest.mock import patch

from services.auth_service import (
    AuthenticatedUser,
    AuthenticationError,
    _SESSION_CACHE,
    _SESSION_USER_KEYS,
    _normalize_email,
    _session_cache_key,
    complete_password_reset_with_token_hash,
    delete_user_account,
    evict_user_sessions,
    login,
    logout,
    record_query_log,
    request_password_reset,
    sign_up,
    update_user_password,
    verify_session,
)
from services.tenant_service import (
    TenantServiceError,
    toggle_member_active,
    update_member_role,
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
        # L2: logout() revokes via /auth/v1/logout?scope=local rather than a stateless client sign_out()
        self.assertEqual(self.auth.sign_out_calls, 0)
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

    def test_h4_signup_empty_identities_returns_generic_verification_without_enumerating(self):
        existing_user = SimpleNamespace(
            id="uid-existing",
            email="existing@example.com",
            identities=[],
            user_metadata={},
            email_confirmed_at="2026-12-01T00:00:00Z",
        )
        self.auth.sign_up = lambda _payload: SimpleNamespace(user=existing_user, session=None)

        res = sign_up(
            "Existing@Example.COM",
            "StrongPass123",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertTrue(res["requires_email_verification"])
        self.assertIsNone(res["user"])
        self.assertEqual(res["user_id"], "")
        self.assertEqual(res["email"], "existing@example.com")
        self.assertEqual(self.svc.tables["user_profiles"], [])
        self.assertEqual(self.svc.tables["auth_audit_logs"], [])

    def test_h5_complete_password_reset_with_token_hash(self):
        updated_passwords: list[tuple[str, str]] = []
        self.svc.auth = SimpleNamespace(
            admin=SimpleNamespace(
                update_user_by_id=lambda uid, attrs: updated_passwords.append((uid, attrs["password"]))
            )
        )
        recovery_user = SimpleNamespace(
            id="uid-rec",
            email="rec@example.com",
            user_metadata={"full_name": "Rec User"},
            email_confirmed_at="2026-12-15T00:00:00Z",
        )
        self.svc.tables["user_profiles"].append(
            {
                "id": "uid-rec",
                "email": "rec@example.com",
                "full_name": "Rec User",
                "role": "user",
                "is_active": True,
            }
        )
        self.auth.users_by_token["rec-access"] = recovery_user
        self.auth.verify_otp = lambda params: SimpleNamespace(
            user=recovery_user,
            session=SimpleNamespace(access_token="rec-access", refresh_token="rec-refresh"),
        ) if params == {"token_hash": "valid-hash", "type": "recovery"} else (_ for _ in ()).throw(RuntimeError("bad"))

        with self.assertRaises(AuthenticationError):
            complete_password_reset_with_token_hash(
                "invalid-hash",
                "NewStrongPass1",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

        with self.assertRaises(AuthenticationError):
            complete_password_reset_with_token_hash(
                "valid-hash",
                "short",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

        user = complete_password_reset_with_token_hash(
            "valid-hash",
            "NewStrongPass1",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(user.user_id, "uid-rec")
        self.assertEqual(updated_passwords, [("uid-rec", "NewStrongPass1")])
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "password_reset_completed")

    def test_h5_update_user_password_requires_current_password_or_recent_google_only(self):
        updated_passwords: list[tuple[str, str]] = []
        self.svc.auth = SimpleNamespace(
            admin=SimpleNamespace(
                update_user_by_id=lambda uid, attrs: updated_passwords.append((uid, attrs["password"]))
            )
        )
        user = AuthenticatedUser(
            user_id="uid-1",
            email="user@example.com",
            full_name="Alice",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-1",
            refresh_token="ref-1",
        )

        # 1. Valid current_password succeeds
        update_user_password(
            user,
            "NewStrongPass1",
            current_password="old-password",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(updated_passwords[-1], ("uid-1", "NewStrongPass1"))
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "password_updated")

        # 2. Wrong current_password fails
        self.auth.login_error = RuntimeError("invalid password")
        with self.assertRaisesRegex(AuthenticationError, "incorrect"):
            update_user_password(
                user,
                "AnotherPass1",
                current_password="wrong-password",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )
        self.auth.login_error = None

        # 3. No current_password with recent Google-only sign-in succeeds
        now_iso = datetime.now(timezone.utc).isoformat()
        self.auth.users_by_token["tok-1"] = SimpleNamespace(
            id="uid-1",
            email="user@example.com",
            identities=[{"provider": "google"}],
            last_sign_in_at=now_iso,
        )
        update_user_password(
            user,
            "GoogleSetPass1",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(updated_passwords[-1], ("uid-1", "GoogleSetPass1"))

        # 4. Stale Google sign-in (>10m) fails
        stale_iso = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        self.auth.users_by_token["tok-1"] = SimpleNamespace(
            id="uid-1",
            email="user@example.com",
            identities=[{"provider": "google"}],
            last_sign_in_at=stale_iso,
        )
        with self.assertRaisesRegex(AuthenticationError, "current password"):
            update_user_password(
                user,
                "ShouldFailPass1",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

        # 5. User with email+google identities cannot bypass current_password
        self.auth.users_by_token["tok-1"] = SimpleNamespace(
            id="uid-1",
            email="user@example.com",
            identities=[{"provider": "google"}, {"provider": "email"}],
            last_sign_in_at=now_iso,
        )
        with self.assertRaisesRegex(AuthenticationError, "current password"):
            update_user_password(
                user,
                "ShouldFailPass2",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

    def test_h5_delete_user_account_guards_confirmation_reauth_and_last_admin(self):
        deleted_ids: list[str] = []
        self.svc.auth = SimpleNamespace(
            admin=SimpleNamespace(delete_user=lambda uid: deleted_ids.append(uid))
        )
        user = AuthenticatedUser(
            user_id="uid-1",
            email="admin@example.com",
            full_name="Admin One",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-admin",
            refresh_token="ref-admin",
        )

        # Missing/wrong confirmation
        with self.assertRaisesRegex(AuthenticationError, "DELETE"):
            delete_user_account(
                user,
                "delete",
                current_password="pw",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )

        # Last active admin blocked
        self.svc.tables["tenant_memberships"] = [
            {
                "tenant_id": "t-1",
                "user_id": "uid-1",
                "role_id": "r-admin",
                "is_active": True,
                "tenant_roles": {"is_admin": True},
            }
        ]
        with self.assertRaisesRegex(AuthenticationError, "last active Company Admin"):
            delete_user_account(
                user,
                "DELETE",
                current_password="pw",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: self.svc,
            )
        self.assertEqual(deleted_ids, [])

        # Add a second active admin -> deletion now succeeds
        self.svc.tables["tenant_memberships"].append(
            {
                "tenant_id": "t-1",
                "user_id": "uid-2",
                "role_id": "r-admin",
                "is_active": True,
                "tenant_roles": {"is_admin": True},
            }
        )
        delete_user_account(
            user,
            "DELETE",
            current_password="pw",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: self.svc,
        )
        self.assertEqual(deleted_ids, ["uid-1"])
        self.assertEqual(self.svc.tables["auth_audit_logs"][-1]["event_type"], "account_deleted")

    def test_h6_delete_user_account_audit_log_omits_fk_user_id_and_skips_on_failure(self):
        auth_users = {"uid-1"}
        fk_errors: list[str] = []

        class _FkEnforcingTableQuery(_FakeTableQuery):
            def execute(self):
                if self._op == "insert" and self._table_name == "auth_audit_logs":
                    uid = self._payload.get("user_id")
                    if uid is not None and uid not in auth_users:
                        fk_errors.append(str(uid))
                        raise RuntimeError("violates foreign key constraint auth_audit_logs_user_id_fkey")
                return super().execute()

        class _FkServiceClient(_FakeServiceClient):
            def table(self, name: str):
                return _FkEnforcingTableQuery(self.tables.setdefault(name, []), name)

        fk_svc = _FkServiceClient()
        user = AuthenticatedUser(
            user_id="uid-1",
            email="delete-me@example.com",
            full_name="Delete Me",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-del",
            refresh_token="ref-del",
        )

        # 1. If delete_user fails, no account_deleted audit log is written.
        def _fail_delete(_uid: str):
            raise RuntimeError("supabase admin error")

        fk_svc.auth = SimpleNamespace(admin=SimpleNamespace(delete_user=_fail_delete))
        with self.assertRaisesRegex(AuthenticationError, "Could not delete your account"):
            delete_user_account(
                user,
                "DELETE",
                current_password="pw",
                anon_client_factory=lambda: self.anon,
                service_client_factory=lambda: fk_svc,
            )
        self.assertEqual(fk_svc.tables["auth_audit_logs"], [])
        self.assertIn("uid-1", auth_users)

        # 2. On success, row is removed from auth_users before audit insert; user_id=None avoids FK error.
        fk_svc.auth = SimpleNamespace(admin=SimpleNamespace(delete_user=lambda uid: auth_users.discard(uid)))
        delete_user_account(
            user,
            "DELETE",
            current_password="pw",
            anon_client_factory=lambda: self.anon,
            service_client_factory=lambda: fk_svc,
        )
        self.assertNotIn("uid-1", auth_users)
        self.assertEqual(fk_errors, [])
        self.assertEqual(len(fk_svc.tables["auth_audit_logs"]), 1)
        audit_row = fk_svc.tables["auth_audit_logs"][0]
        self.assertEqual(audit_row["event_type"], "account_deleted")
        self.assertIsNone(audit_row["user_id"])
        self.assertEqual(audit_row["email"], "delete-me@example.com")
        self.assertEqual(audit_row["status"], "success")
        self.assertIn("deleted_user_id=uid-1", audit_row["detail"])

    def test_h7_concurrent_admin_demote_and_deactivate_never_leaves_zero_admins(self):
        lock = threading.Lock()
        roles = {
            "r-admin": {"id": "r-admin", "tenant_id": "t-race", "is_admin": True},
            "r-sales": {"id": "r-sales", "tenant_id": "t-race", "is_admin": False},
        }
        memberships = [
            {"tenant_id": "t-race", "user_id": "admin-a", "role_id": "r-admin", "is_active": True},
            {"tenant_id": "t-race", "user_id": "admin-b", "role_id": "r-admin", "is_active": True},
        ]

        class _RaceQuery:
            def __init__(self, table: str):
                self._table = table
                self._op = "select"
                self._payload = None
                self._filters: list[tuple[str, object]] = []

            def select(self, *_args):
                self._op = "select"
                return self

            def update(self, payload):
                self._op = "update"
                self._payload = dict(payload)
                return self

            def eq(self, col, val):
                self._filters.append((col, val))
                return self

            def limit(self, _n):
                return self

            def execute(self):
                with lock:
                    if self._table == "tenant_roles":
                        rows = [
                            dict(r)
                            for r in roles.values()
                            if all(r.get(k) == v for k, v in self._filters)
                        ]
                        return SimpleNamespace(data=rows)
                    if self._table == "tenant_memberships":
                        if self._op == "update":
                            updated = []
                            for m in memberships:
                                if all(m.get(k) == v for k, v in self._filters):
                                    m.update(self._payload)
                                    updated.append(dict(m))
                            return SimpleNamespace(data=updated)
                        out = []
                        for m in memberships:
                            if all(m.get(k) == v for k, v in self._filters):
                                rec = dict(m)
                                rec["tenant_roles"] = {"is_admin": roles[m["role_id"]]["is_admin"]}
                                out.append(rec)
                        return SimpleNamespace(data=out)
                    return SimpleNamespace(data=[])

        race_client = SimpleNamespace(table=lambda name: _RaceQuery(name))

        def _demote(actor: str, target: str) -> str:
            try:
                update_member_role(
                    tenant_id="t-race",
                    target_user_id=target,
                    role_id="r-sales",
                    actor_user_id=actor,
                )
                return "ok"
            except TenantServiceError:
                return "blocked"

        with (
            patch("services.tenant_service.create_service_client", return_value=race_client),
            patch("services.tenant_service._audit_rbac_event"),
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_demote, "admin-a", "admin-b")
                f2 = pool.submit(_demote, "admin-b", "admin-a")
                results = sorted([f1.result(), f2.result()])
        self.assertEqual(results, ["blocked", "ok"])
        active_admins = [m for m in memberships if m["is_active"] and roles[m["role_id"]]["is_admin"]]
        self.assertGreaterEqual(len(active_admins), 1)

        # Reset both admins active and test concurrent toggle_member_active
        for m in memberships:
            m["role_id"] = "r-admin"
            m["is_active"] = True

        def _deactivate(actor: str, target: str) -> str:
            try:
                toggle_member_active(
                    tenant_id="t-race",
                    target_user_id=target,
                    is_active=False,
                    actor_user_id=actor,
                )
                return "ok"
            except TenantServiceError:
                return "blocked"

        with (
            patch("services.tenant_service.create_service_client", return_value=race_client),
            patch("services.tenant_service._audit_rbac_event"),
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_deactivate, "admin-a", "admin-b")
                f2 = pool.submit(_deactivate, "admin-b", "admin-a")
                results = sorted([f1.result(), f2.result()])
        self.assertEqual(results, ["blocked", "ok"])
        active_admins = [m for m in memberships if m["is_active"] and roles[m["role_id"]]["is_admin"]]
        self.assertGreaterEqual(len(active_admins), 1)

        # Simulate cross-process race (bypass in-process lock): compensating rollback prevents 0 admins
        import contextlib

        for m in memberships:
            m["role_id"] = "r-admin"
            m["is_active"] = True
        barrier = threading.Barrier(2)
        orig_ensure = __import__("services.tenant_service", fromlist=["_ensure_not_last_active_admin"])._ensure_not_last_active_admin

        def _racy_ensure(client, *, tenant_id, target_user_id):
            orig_ensure(client, tenant_id=tenant_id, target_user_id=target_user_id)
            barrier.wait(timeout=2)

        with (
            patch("services.tenant_service.create_service_client", return_value=race_client),
            patch("services.tenant_service._audit_rbac_event"),
            patch("services.tenant_service._get_tenant_admin_lock", side_effect=lambda _t: contextlib.nullcontext()),
            patch("services.tenant_service._ensure_not_last_active_admin", side_effect=_racy_ensure),
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_deactivate, "admin-a", "admin-b")
                f2 = pool.submit(_deactivate, "admin-b", "admin-a")
                r_xproc = sorted([f1.result(), f2.result()])
        self.assertIn("blocked", r_xproc)
        active_admins = [m for m in memberships if m["is_active"] and roles[m["role_id"]]["is_admin"]]
        self.assertGreaterEqual(len(active_admins), 1)

    def test_complete_password_reset_blocks_disabled_account_before_password_update(self):
        update_calls = []

        class _FakeAdmin:
            def update_user_by_id(self, uid, attrs):
                update_calls.append((uid, attrs))

        class _FakeAnonAuth:
            def verify_otp(self, _payload):
                return SimpleNamespace(
                    session=SimpleNamespace(access_token="acc-1", refresh_token="ref-1"),
                    user=SimpleNamespace(id="uid-disabled", email="disabled@example.com"),
                )

        svc = _FakeServiceClient()
        svc.tables["user_profiles"].append(
            {
                "id": "uid-disabled",
                "email": "disabled@example.com",
                "full_name": "Disabled",
                "role": "user",
                "is_active": False,
            }
        )
        svc.auth = SimpleNamespace(admin=_FakeAdmin())
        anon = SimpleNamespace(auth=_FakeAnonAuth())

        with self.assertRaisesRegex(AuthenticationError, "disabled"):
            complete_password_reset_with_token_hash(
                "tok-hash-1",
                "NewStrongPass123",
                anon_client_factory=lambda: anon,
                service_client_factory=lambda: svc,
            )
        self.assertEqual(update_calls, [])

    def test_concurrent_delete_user_account_prevents_zero_active_admins(self):
        lock = threading.Lock()
        memberships = [
            {"tenant_id": "t-del", "user_id": "admin-a", "role_id": "r-admin", "is_active": True},
            {"tenant_id": "t-del", "user_id": "admin-b", "role_id": "r-admin", "is_active": True},
        ]

        class _DeleteRaceQuery:
            def __init__(self, table_name):
                self._table_name = table_name
                self._filters = []

            def select(self, *_args):
                return self

            def eq(self, col, val):
                self._filters.append((col, val))
                return self

            def insert(self, payload):
                return self

            def execute(self):
                if self._table_name != "tenant_memberships":
                    return SimpleNamespace(data=[])
                with lock:
                    out = []
                    for m in memberships:
                        if all(m.get(k) == v for k, v in self._filters):
                            row = dict(m)
                            row["tenant_roles"] = {"is_admin": row["role_id"] == "r-admin"}
                            out.append(row)
                    return SimpleNamespace(data=out)

        class _DeleteRaceAdmin:
            def delete_user(self, uid):
                with lock:
                    for m in memberships:
                        if m["user_id"] == uid:
                            m["is_active"] = False

        class _DeleteRaceClient:
            def __init__(self):
                self.auth = SimpleNamespace(admin=_DeleteRaceAdmin())

            def table(self, name):
                return _DeleteRaceQuery(name)

        client = _DeleteRaceClient()
        user_a = AuthenticatedUser(
            user_id="admin-a",
            email="a@example.com",
            full_name="Admin A",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-a",
            refresh_token="ref-a",
        )
        user_b = AuthenticatedUser(
            user_id="admin-b",
            email="b@example.com",
            full_name="Admin B",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-b",
            refresh_token="ref-b",
        )

        def _delete(u):
            try:
                delete_user_account(
                    u,
                    "DELETE",
                    "CurrentPass123",
                    anon_client_factory=lambda: self.anon,
                    service_client_factory=lambda: client,
                )
                return "deleted"
            except AuthenticationError:
                return "blocked"

        with (
            patch("services.auth_service._verify_reauth"),
            patch("services.auth_service.write_audit_log"),
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_delete, user_a)
                f2 = pool.submit(_delete, user_b)
                results = sorted([f1.result(), f2.result()])

        self.assertEqual(results, ["blocked", "deleted"])
        active_admins = [m for m in memberships if m["is_active"] and m["role_id"] == "r-admin"]
        self.assertEqual(len(active_admins), 1)

    def test_rejects_whitespace_only_passwords(self):
        user = AuthenticatedUser(
            user_id="uid-1",
            email="user@example.com",
            full_name="Alice",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-1",
            refresh_token="ref-1",
        )
        for bad_pw in ("        ", "\t\n      "):
            with self.assertRaises(AuthenticationError):
                sign_up(
                    "user@example.com",
                    bad_pw,
                    anon_client_factory=lambda: self.anon,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(AuthenticationError):
                update_user_password(
                    user,
                    bad_pw,
                    current_password="old-password",
                    anon_client_factory=lambda: self.anon,
                    service_client_factory=lambda: self.svc,
                )
            with self.assertRaises(AuthenticationError):
                complete_password_reset_with_token_hash(
                    "valid-hash",
                    bad_pw,
                    anon_client_factory=lambda: self.anon,
                    service_client_factory=lambda: self.svc,
                )

    def test_normalize_email_rejects_malformed_and_accepts_valid(self):
        for bad_email in (
            "",
            "   ",
            "plain",
            "a b@example.com",
            "a@b c.com",
            "a@b@example.com",
            "@example.com",
            "a@.",
            "a@.b",
            "a@b.",
            "a@b..c",
            "a@domain",
        ):
            with self.assertRaises(AuthenticationError, msg=f"Should reject {bad_email!r}"):
                _normalize_email(bad_email)

        self.assertEqual(_normalize_email("  User@Example.COM "), "user@example.com")
        self.assertEqual(
            _normalize_email("first.last+tag@sub.example.co.uk"),
            "first.last+tag@sub.example.co.uk",
        )
        self.assertEqual(_normalize_email("user@tenant-a.example"), "user@tenant-a.example")


if __name__ == "__main__":
    unittest.main()
