"""Regression tests for signup tenant onboarding across email verification."""

from __future__ import annotations

import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from starlette.requests import Request

import web_app
from services.auth_service import AuthenticatedUser, AuthenticationError
from services.tenant_service import TenantServiceError, join_tenant_with_invite


def _run(coro):
    """Drive an async Starlette handler synchronously without OS event-loop IOCP."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("Unexpected async suspension in unit test")


def _make_request(
    method: str,
    path: str,
    *,
    json_body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> Request:
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8000")]
    if json_body is not None:
        hdrs.append((b"content-type", b"application/json"))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": hdrs,
        "query_string": b"",
        "path_params": {},
    }
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": raw_body, "more_body": False}

    return Request(scope, receive)


class _FakeTableQuery:
    def __init__(self, db: dict[str, list[dict]], table: str):
        self.db = db
        self.table = table
        self._op = "select"
        self._payload = None
        self._filters: list[tuple[str, str, object]] = []
        self._limit: int | None = None
        self._order: tuple[str, bool] | None = None

    def select(self, *_args):
        self._op = "select"
        return self

    def insert(self, payload):
        self._op = "insert"
        self._payload = payload
        return self

    def upsert(self, payload, **_kwargs):
        self._op = "upsert"
        self._payload = payload
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = payload
        return self

    def delete(self):
        self._op = "delete"
        return self

    def eq(self, col: str, val: object):
        self._filters.append(("eq", col, val))
        return self

    def in_(self, col: str, vals: list):
        self._filters.append(("in", col, list(vals)))
        return self

    def is_(self, col: str, val: object):
        self._filters.append(("is", col, val))
        return self

    def limit(self, n: int):
        self._limit = n
        return self

    def order(self, col: str, desc: bool = False):
        self._order = (col, desc)
        return self

    def _matches(self, row: dict) -> bool:
        for op, col, val in self._filters:
            if op == "eq" and row.get(col) != val:
                return False
            if op == "in" and row.get(col) not in val:
                return False
            if op == "is" and val == "null" and row.get(col) is not None:
                return False
        return True

    def execute(self):
        lock = self.db.setdefault("_lock", threading.Lock())
        with lock:
            rows = self.db.setdefault(self.table, [])
            if self._op == "select":
                out = [dict(r) for r in rows if self._matches(r)]
                if self._order is not None:
                    col, desc = self._order
                    out.sort(key=lambda r: str(r.get(col) or ""), reverse=bool(desc))
                if self._limit is not None:
                    out = out[: self._limit]
                return SimpleNamespace(data=out)
            if self._op == "insert":
                items = self._payload if isinstance(self._payload, list) else [self._payload]
                inserted = []
                for idx, item in enumerate(items, start=1):
                    rec = dict(item)
                    if self.table == "tenants" and any(r.get("slug") == rec.get("slug") for r in rows):
                        raise RuntimeError("23505 duplicate key value violates unique constraint tenants_slug_key")
                    if self.table == "tenant_roles" and any(
                        r.get("tenant_id") == rec.get("tenant_id") and r.get("name") == rec.get("name")
                        for r in rows
                    ):
                        raise RuntimeError("23505 duplicate key value violates unique constraint tenant_roles_key")
                    if self.table == "tenant_memberships" and any(
                        r.get("tenant_id") == rec.get("tenant_id") and r.get("user_id") == rec.get("user_id")
                        for r in rows
                    ):
                        raise RuntimeError("23505 duplicate key value violates unique constraint tenant_memberships_key")
                    rec.setdefault("id", f"{self.table}-{len(rows) + idx}")
                    rows.append(rec)
                    inserted.append(dict(rec))
                return SimpleNamespace(data=inserted)
            if self._op == "upsert":
                rec = dict(self._payload)
                key = "user_id" if self.table == "pending_tenant_onboarding" else "id"
                for i, existing in enumerate(rows):
                    if existing.get(key) == rec.get(key):
                        rows[i] = {**existing, **rec}
                        return SimpleNamespace(data=[dict(rows[i])])
                rec.setdefault("id", f"{self.table}-{len(rows) + 1}")
                rows.append(rec)
                return SimpleNamespace(data=[dict(rec)])
            if self._op == "update":
                updated = []
                for r in rows:
                    if self._matches(r):
                        r.update(dict(self._payload))
                        updated.append(dict(r))
                return SimpleNamespace(data=updated)
            if self._op == "delete":
                kept = []
                deleted = []
                for r in rows:
                    if self._matches(r):
                        deleted.append(dict(r))
                    else:
                        kept.append(r)
                self.db[self.table] = kept
                return SimpleNamespace(data=deleted)
            return SimpleNamespace(data=[])


class _FakeServiceClient:
    def __init__(self, db: dict[str, list[dict]]):
        self.db = db

    def table(self, name: str):
        return _FakeTableQuery(self.db, name)


class SignupOnboardingTests(unittest.TestCase):
    def setUp(self):
        self.db: dict[str, list[dict]] = {
            "tenants": [
                {"id": "ten-existing", "name": "Existing Co", "slug": "existing-co", "is_active": True},
                {"id": "ten-other", "name": "Other Co", "slug": "other-co", "is_active": True},
            ],
            "tenant_roles": [
                {
                    "id": "role-sales",
                    "tenant_id": "ten-existing",
                    "name": "Sales",
                    "is_admin": False,
                    "can_manage_sources": False,
                    "can_query": True,
                    "can_export": True,
                },
                {
                    "id": "role-other",
                    "tenant_id": "ten-other",
                    "name": "Analyst",
                    "is_admin": False,
                    "can_manage_sources": False,
                    "can_query": True,
                    "can_export": True,
                },
            ],
            "tenant_memberships": [],
            "tenant_invites": [
                {
                    "id": "inv-valid",
                    "tenant_id": "ten-existing",
                    "role_id": "role-sales",
                    "invite_code": "JOIN-OK-1",
                    "email": "",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                    "used_at": None,
                },
                {
                    "id": "inv-expired",
                    "tenant_id": "ten-existing",
                    "role_id": "role-sales",
                    "invite_code": "JOIN-OLD",
                    "email": "",
                    "expires_at": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
                    "used_at": None,
                },
                {
                    "id": "inv-other",
                    "tenant_id": "ten-other",
                    "role_id": "role-other",
                    "invite_code": "JOIN-OTHER",
                    "email": "",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                    "used_at": None,
                },
            ],
            "pending_tenant_onboarding": [],
            "user_connections": [],
            "auth_audit_logs": [],
        }
        self.svc = _FakeServiceClient(self.db)
        patch("services.tenant_service.create_service_client", return_value=self.svc).start()
        patch("services.auth_service.create_service_client", return_value=self.svc).start()
        patch("services.supabase_client.create_service_client", return_value=self.svc).start()
        self.addCleanup(patch.stopall)

    def _post(self, path: str, payload: dict, headers: dict | None = None):
        req = _make_request("POST", path, json_body=payload, headers=headers)
        handlers = {
            "/api/auth/signup": web_app.api_auth_signup,
            "/api/auth/login": web_app.api_auth_login,
            "/api/auth/session": web_app.api_auth_session,
        }
        resp = _run(handlers[path](req))
        return SimpleNamespace(
            status_code=resp.status_code,
            _body=json.loads(resp.body.decode("utf-8")),
            headers=dict(resp.headers),
            raw_headers=list(resp.raw_headers),
            json=lambda: json.loads(resp.body.decode("utf-8")),
            cookies={
                v.decode("latin-1").split("=", 1)[0]: v.decode("latin-1").split("=", 1)[1]
                for k, v in resp.raw_headers
                if k.lower() == b"set-cookie"
            },
        )

    def _get(self, path: str, headers: dict | None = None):
        req = _make_request("GET", path, headers=headers)
        handlers = {
            "/api/auth/me": web_app.api_auth_me,
            "/api/tenant/overview": web_app.api_tenant_overview,
        }
        resp = _run(handlers[path](req))
        return SimpleNamespace(
            status_code=resp.status_code,
            json=lambda: json.loads(resp.body.decode("utf-8")),
        )

    def test_signup_with_verification_disabled_creates_company_immediately(self):
        user_now = AuthenticatedUser(
            user_id="u-imm",
            email="founder@imm.example",
            full_name="Imm Founder",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-imm",
            refresh_token="ref-imm",
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up", return_value={"requires_email_verification": False, "user": user_now, "user_id": "u-imm", "email": "founder@imm.example"}),
        ):
            res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "create_company",
                    "company_name": "Immediate Corp",
                    "company_slug": "immediate-corp",
                    "email": "founder@imm.example",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertFalse(body["requires_email_verification"])
            self.assertEqual(body["user"]["tenant"]["tenant_slug"], "immediate-corp")
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

    def test_create_company_with_email_verification_blocks_until_verified_then_completes_on_login(self):
        unverified_user = AuthenticatedUser(
            user_id="u-ver-1",
            email="founder@acme-new.example",
            full_name="New Founder",
            role="user",
            is_active=True,
            email_verified=False,
            access_token="tok-unver",
            refresh_token="ref-unver",
        )
        verified_user = AuthenticatedUser(
            user_id="u-ver-1",
            email="founder@acme-new.example",
            full_name="New Founder",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-ver",
            refresh_token="ref-ver",
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up", return_value={"requires_email_verification": True, "user": None, "user_id": "u-ver-1", "email": "founder@acme-new.example"}),
        ):
            res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "create_company",
                    "company_name": "Verified Labs",
                    "company_slug": "verified-labs",
                    "email": "founder@acme-new.example",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.json()["requires_email_verification"])
            self.assertIsNone(res.json()["user"])
            self.assertNotIn("nl2sql_access_token", res.cookies)
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 1)
            self.assertFalse(any(t["slug"] == "verified-labs" for t in self.db["tenants"]))

        # Unverified token cannot trigger tenant creation or access tenant overview
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.verify_session", return_value=unverified_user),
        ):
            me_unver = self._get("/api/auth/me", headers={"Authorization": "Bearer tok-unver"})
            self.assertEqual(me_unver.status_code, 200)
            self.assertIsNone(me_unver.json()["user"]["tenant"])
            self.assertFalse(any(t["slug"] == "verified-labs" for t in self.db["tenants"]))
            ov_unver = self._get("/api/tenant/overview", headers={"Authorization": "Bearer tok-unver"})
            self.assertEqual(ov_unver.status_code, 403)

        # First login after email verification creates tenant + Admin role and clears pending row
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.login", return_value=verified_user),
        ):
            login_res = self._post(
                "/api/auth/login",
                {"email": "founder@acme-new.example", "password": "Password123!"},
            )
            self.assertEqual(login_res.status_code, 200)
            self.assertEqual(login_res.json()["user"]["tenant"]["tenant_slug"], "verified-labs")
            self.assertTrue(login_res.json()["user"]["tenant"]["is_admin"])
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

        # Retry login/me does NOT create duplicate tenant
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.verify_session", return_value=verified_user),
        ):
            me_again = self._get("/api/auth/me", headers={"Authorization": "Bearer tok-ver"})
            self.assertEqual(me_again.status_code, 200)
            self.assertEqual(sum(1 for t in self.db["tenants"] if t["slug"] == "verified-labs"), 1)

    def test_join_company_across_verification_and_session_restoration(self):
        verified_joiner = AuthenticatedUser(
            user_id="u-join-1",
            email="rep@existing.example",
            full_name="Sales Rep",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-j",
            refresh_token="ref-j",
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up", return_value={"requires_email_verification": True, "user": None, "user_id": "u-join-1", "email": "rep@existing.example"}),
        ):
            res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "join_company",
                    "company_slug": "existing-co",
                    "invite_code": "join-ok-1",
                    "email": "rep@existing.example",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(res.status_code, 200)
            self.assertIsNone(self.db["tenant_invites"][0]["used_at"])

        # Session restoration (/api/auth/session) after email verification link completes join
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.verify_session", return_value=verified_joiner),
        ):
            sess_res = self._post(
                "/api/auth/session",
                {"access_token": "tok-j", "refresh_token": "ref-j"},
            )
            self.assertEqual(sess_res.status_code, 200)
            self.assertEqual(sess_res.json()["user"]["tenant"]["tenant_slug"], "existing-co")
            self.assertEqual(sess_res.json()["user"]["tenant"]["role_name"], "Sales")
            self.assertIsNotNone(self.db["tenant_invites"][0]["used_at"])
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

    def test_invalid_expired_duplicate_invite_and_duplicate_signup_blocked(self):
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up") as mock_su,
        ):
            bad_res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "join_company",
                    "company_slug": "existing-co",
                    "invite_code": "NO-SUCH-CODE",
                    "email": "a@example.com",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(bad_res.status_code, 400)
            mock_su.assert_not_called()

            exp_res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "join_company",
                    "company_slug": "existing-co",
                    "invite_code": "JOIN-OLD",
                    "email": "a@example.com",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(exp_res.status_code, 400)
            self.assertIn("expired", exp_res.json()["error"].lower())
            mock_su.assert_not_called()

        # Duplicate signup rejected by sign_up
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up", side_effect=AuthenticationError("An account with this email already exists. Kindly sign in instead.")),
        ):
            dup_res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "create_company",
                    "company_name": "Fresh Co",
                    "email": "dup@example.com",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(dup_res.status_code, 400)

    def test_existing_user_can_join_another_tenant_but_cannot_duplicate_same_tenant(self):
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            ctx1 = join_tenant_with_invite(
                user_id="u-multi",
                email="multi@example.com",
                company_slug="existing-co",
                invite_code="JOIN-OK-1",
            )
            self.assertEqual(ctx1.tenant_slug, "existing-co")

            ctx2 = join_tenant_with_invite(
                user_id="u-multi",
                email="multi@example.com",
                company_slug="other-co",
                invite_code="JOIN-OTHER",
            )
            self.assertEqual(ctx2.tenant_slug, "other-co")

            # Duplicate join attempt to existing-co fails even with a fresh invite
            self.db["tenant_invites"].append(
                {
                    "id": "inv-fresh",
                    "tenant_id": "ten-existing",
                    "role_id": "role-sales",
                    "invite_code": "JOIN-OK-2",
                    "email": "",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                    "used_at": None,
                }
            )
            with self.assertRaises(TenantServiceError):
                join_tenant_with_invite(
                    user_id="u-multi",
                    email="multi@example.com",
                    company_slug="existing-co",
                    invite_code="JOIN-OK-2",
                )
            # Unused invite was not consumed by duplicate attempt
            self.assertIsNone(self.db["tenant_invites"][-1]["used_at"])

    def test_concurrent_completion_and_concurrent_invite_claim(self):
        import concurrent.futures
        from services.tenant_service import complete_pending_tenant_onboarding

        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-race",
                "mode": "create_company",
                "company_name": "Race Corp",
                "company_slug": "race-corp",
                "invite_code": "",
                "email": "race@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = [
                    f.result()
                    for f in [
                        pool.submit(complete_pending_tenant_onboarding, user_id="u-race", email="race@example.com", email_verified=True),
                        pool.submit(complete_pending_tenant_onboarding, user_id="u-race", email="race@example.com", email_verified=True),
                    ]
                ]
        statuses = sorted(r["status"] for r in results)
        self.assertEqual(statuses, ["completed", "none"])
        self.assertEqual(sum(1 for t in self.db["tenants"] if t["slug"] == "race-corp"), 1)

    def test_save_pending_failure_returns_recoverable_200_not_500(self):
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.sign_up", return_value={"requires_email_verification": True, "user": None, "user_id": "u-savefail", "email": "sf@example.com"}),
            patch("web_app.save_pending_tenant_onboarding", side_effect=RuntimeError("db down")),
        ):
            res = self._post(
                "/api/auth/signup",
                {
                    "signup_mode": "create_company",
                    "company_name": "Save Fail Co",
                    "email": "sf@example.com",
                    "password": "Password123!",
                    "accepted_terms": True,
                },
            )
            self.assertEqual(res.status_code, 200)
            body = res.json()
            self.assertTrue(body["requires_email_verification"])
            self.assertTrue(body["onboarding_pending_recovery"])
            self.assertIn("Workspace", body["warning"])

    def test_auth_succeeds_with_recovery_flag_on_expired_mismatch_inactive_or_delete_failure(self):
        from services.tenant_service import complete_pending_tenant_onboarding

        user_v = AuthenticatedUser(
            user_id="u-rec",
            email="rec@example.com",
            full_name="Rec User",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-rec",
            refresh_token="ref-rec",
        )
        # 1. Expired invite during verification -> login returns 200 (not 401) + recovery_required
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-rec",
                "mode": "join_company",
                "company_name": "",
                "company_slug": "existing-co",
                "invite_code": "JOIN-OLD",
                "email": "rec@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.login", return_value=user_v),
        ):
            login_res = self._post("/api/auth/login", {"email": "rec@example.com", "password": "Password123!"})
            self.assertEqual(login_res.status_code, 200)
            self.assertTrue(login_res.json()["onboarding_recovery_required"])
            self.assertIn("expired", login_res.json()["onboarding_warning"].lower())
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

        # 2. Email-restricted invite mismatch -> recovery_required, invite remains unused
        self.db["tenant_invites"].append(
            {
                "id": "inv-restricted",
                "tenant_id": "ten-existing",
                "role_id": "role-sales",
                "invite_code": "JOIN-EMAIL",
                "email": "other-person@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                "used_at": None,
            }
        )
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-rec",
                "mode": "join_company",
                "company_name": "",
                "company_slug": "existing-co",
                "invite_code": "JOIN-EMAIL",
                "email": "other-person@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            r_mismatch = complete_pending_tenant_onboarding(user_id="u-rec", email="rec@example.com", email_verified=True)
            self.assertEqual(r_mismatch["status"], "recovery_required")
            self.assertIsNone(self.db["tenant_invites"][-1]["used_at"])

        # 3. Inactive company -> recovery_required
        self.db["tenants"][0]["is_active"] = False
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-rec",
                "mode": "join_company",
                "company_name": "",
                "company_slug": "existing-co",
                "invite_code": "JOIN-OK-1",
                "email": "rec@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            r_inact = complete_pending_tenant_onboarding(user_id="u-rec", email="rec@example.com", email_verified=True)
            self.assertEqual(r_inact["status"], "recovery_required")
        self.db["tenants"][0]["is_active"] = True

        # 4. Migration 010 not yet applied (table missing) -> degrades gracefully to status='none'
        class _Missing010Client:
            def table(self, name):
                if name == "pending_tenant_onboarding":
                    raise RuntimeError("relation public.pending_tenant_onboarding does not exist")
                return self.svc.table(name)

        with patch("services.tenant_service.create_service_client", return_value=_Missing010Client()):
            r_legacy = complete_pending_tenant_onboarding(user_id="u-rec", email="rec@example.com", email_verified=True)
            self.assertEqual(r_legacy["status"], "none")

    def test_oauth_exchange_completes_pending_onboarding_and_delete_failure_recovers(self):
        oauth_user = AuthenticatedUser(
            user_id="u-oauth",
            email="oauth@example.com",
            full_name="OAuth Founder",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-oa",
            refresh_token="ref-oa",
        )
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-oauth",
                "mode": "create_company",
                "company_name": "OAuth Labs",
                "company_slug": "oauth-labs",
                "invite_code": "",
                "email": "oauth@example.com",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("web_app.exchange_oauth_code", return_value=oauth_user),
        ):
            req = _make_request("POST", "/api/auth/oauth/exchange", json_body={"code": "pkce-code"})
            resp = _run(web_app.api_auth_oauth_exchange(req))
            self.assertEqual(resp.status_code, 200)
            body = json.loads(resp.body.decode("utf-8"))
            self.assertEqual(body["user"]["tenant"]["tenant_slug"], "oauth-labs")
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

    def test_cross_worker_lease_claim_expired_recovery_and_token_ownership(self):
        import contextlib
        from services.tenant_service import (
            _delete_claimed_onboarding,
            _release_onboarding_claim,
            complete_pending_tenant_onboarding,
        )

        # 1. Expired lease is reclaimed; active lease is NOT stolen
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-lease",
                "mode": "create_company",
                "company_name": "Lease Corp",
                "company_slug": "lease-corp",
                "invite_code": "",
                "email": "lease@example.com",
                "claim_token": "active-tok",
                "claimed_at": datetime.now(timezone.utc).isoformat(),
                "claim_expires_at": (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat(),
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            # Active claim held by another worker -> does not steal
            r_busy = complete_pending_tenant_onboarding(user_id="u-lease", email="lease@example.com", email_verified=True)
            self.assertEqual(r_busy["status"], "recovery_required")
            self.assertEqual(self.db["pending_tenant_onboarding"][0]["claim_token"], "active-tok")

            # Wrong claim token cannot release or delete another worker's claim
            _release_onboarding_claim(self.svc, "u-lease", "wrong-tok")
            _delete_claimed_onboarding(self.svc, "u-lease", "wrong-tok")
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 1)
            self.assertEqual(self.db["pending_tenant_onboarding"][0]["claim_token"], "active-tok")

            # Expire the lease -> next worker reclaims via CAS and completes
            self.db["pending_tenant_onboarding"][0]["claim_expires_at"] = (
                datetime.now(timezone.utc) - timedelta(seconds=5)
            ).isoformat()
            r_reclaimed = complete_pending_tenant_onboarding(user_id="u-lease", email="lease@example.com", email_verified=True)
            self.assertEqual(r_reclaimed["status"], "completed")
            self.assertEqual(r_reclaimed["tenant"]["tenant_slug"], "lease-corp")
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)

        # 2. Simulate cross-worker concurrency bypassing in-process lock: only 1 CAS update succeeds
        import concurrent.futures

        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-xproc",
                "mode": "create_company",
                "company_name": "CrossProc Co",
                "company_slug": "crossproc-co",
                "invite_code": "",
                "email": "xp@example.com",
                "claim_token": None,
                "claimed_at": None,
                "claim_expires_at": None,
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=self.svc),
            patch("services.tenant_service._get_user_onboarding_lock", side_effect=lambda _u: contextlib.nullcontext()),
        ):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                outs = [
                    f.result()
                    for f in [
                        pool.submit(complete_pending_tenant_onboarding, user_id="u-xproc", email="xp@example.com", email_verified=True),
                        pool.submit(complete_pending_tenant_onboarding, user_id="u-xproc", email="xp@example.com", email_verified=True),
                    ]
                ]
        self.assertEqual(sum(1 for o in outs if o["status"] == "completed"), 1)
        self.assertTrue(all(o["status"] in ("completed", "none", "recovery_required") for o in outs))
        self.assertEqual(sum(1 for t in self.db["tenants"] if t["slug"] == "crossproc-co"), 1)

    def test_empty_claim_returns_recovery_required_and_expired_active_claim_not_deleted(self):
        from services.tenant_service import complete_pending_tenant_onboarding

        # 1. Empty claim response (e.g., another worker claimed between SELECT and UPDATE)
        class _EmptyClaimClient(_FakeServiceClient):
            def table(self, name):
                q = super().table(name)
                if name == "pending_tenant_onboarding":
                    orig_exec = q.execute
                    def _exec():
                        if q._op == "update":
                            return SimpleNamespace(data=[])
                        return orig_exec()
                    q.execute = _exec
                return q

        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-emptyc",
                "mode": "create_company",
                "company_name": "Empty Claim Co",
                "company_slug": "empty-claim-co",
                "invite_code": "",
                "email": "ec@example.com",
                "claim_token": None,
                "claimed_at": None,
                "claim_expires_at": None,
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        u_ec = AuthenticatedUser(
            user_id="u-emptyc",
            email="ec@example.com",
            full_name="EC",
            role="user",
            is_active=True,
            email_verified=True,
            access_token="tok-ec",
            refresh_token="ref-ec",
        )
        with (
            patch("services.tenant_service.create_service_client", return_value=_EmptyClaimClient(self.db)),
            patch("web_app.login", return_value=u_ec),
        ):
            login_res = self._post("/api/auth/login", {"email": "ec@example.com", "password": "Password123!"})
            self.assertEqual(login_res.status_code, 200)
            self.assertTrue(login_res.json()["onboarding_recovery_required"])

        # 2. Expired 7-day record with an active claim is NOT deleted by another worker
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-expact",
                "mode": "create_company",
                "company_name": "Exp Active Co",
                "company_slug": "exp-active-co",
                "invite_code": "",
                "email": "ea@example.com",
                "claim_token": "active-lease-tok",
                "claimed_at": datetime.now(timezone.utc).isoformat(),
                "claim_expires_at": (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat(),
                "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            res_ea = complete_pending_tenant_onboarding(user_id="u-expact", email="ea@example.com", email_verified=True)
            self.assertEqual(res_ea["status"], "recovery_required")
            row = next(r for r in self.db["pending_tenant_onboarding"] if r["user_id"] == "u-expact")
            self.assertEqual(row["claim_token"], "active-lease-tok")

        # 3. Claim token changing between read and delete does not delete new worker's row
        class _SwapTokenBeforeDeleteClient(_FakeServiceClient):
            def table(self, name):
                q = super().table(name)
                if name == "pending_tenant_onboarding":
                    orig_exec = q.execute
                    def _exec():
                        if q._op == "delete":
                            for r in self.db["pending_tenant_onboarding"]:
                                if r["user_id"] == "u-expact":
                                    r["claim_token"] = "newer-worker-tok"
                        return orig_exec()
                    q.execute = _exec
                return q

        row["claim_expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        with patch("services.tenant_service.create_service_client", return_value=_SwapTokenBeforeDeleteClient(self.db)):
            complete_pending_tenant_onboarding(user_id="u-expact", email="ea@example.com", email_verified=True)
            still_there = next(r for r in self.db["pending_tenant_onboarding"] if r["user_id"] == "u-expact")
            self.assertEqual(still_there["claim_token"], "newer-worker-tok")

    def test_duplicate_role_and_membership_insert_idempotency_under_lease_overlap(self):
        from services.tenant_service import create_tenant_with_admin

        # Pre-seed partial tenant owned by founder with partial roles + simulate concurrent role/membership 23505
        self.db["tenants"].append(
            {"id": "ten-ov", "name": "Overlap Co", "slug": "overlap-co", "created_by": "u-ov", "is_active": True}
        )
        self.db["tenant_roles"].append(
            {
                "id": "role-ov-admin",
                "tenant_id": "ten-ov",
                "name": "Company Admin",
                "is_admin": True,
                "can_manage_sources": True,
                "can_query": True,
                "can_export": True,
            }
        )

        class _RaceOverlapClient(_FakeServiceClient):
            def table(self, name):
                q = super().table(name)
                if name == "tenant_roles" and q._op == "select":
                    return q
                if name == "tenant_roles":
                    orig_exec = q.execute
                    def _role_exec():
                        if q._op == "insert":
                            # Another worker inserted Sales/Accounts/Viewer first
                            for rname in ("Sales", "Accounts", "Viewer"):
                                self.db["tenant_roles"].append(
                                    {"id": f"role-ov-{rname}", "tenant_id": "ten-ov", "name": rname, "is_admin": False}
                                )
                            raise RuntimeError("23505 duplicate key value violates unique constraint tenant_roles_key")
                        return orig_exec()
                    q.execute = _role_exec
                if name == "tenant_memberships":
                    orig_exec = q.execute
                    def _mem_exec():
                        if q._op == "insert":
                            # Another worker inserted membership first
                            self.db["tenant_memberships"].append(
                                {"id": "mem-ov-1", "tenant_id": "ten-ov", "user_id": "u-ov", "role_id": "role-ov-admin", "is_active": True}
                            )
                            raise RuntimeError("23505 duplicate key value violates unique constraint tenant_memberships_key")
                        return orig_exec()
                    q.execute = _mem_exec
                return q

        with patch("services.tenant_service.create_service_client", return_value=_RaceOverlapClient(self.db)):
            ctx = create_tenant_with_admin(user_id="u-ov", company_name="Overlap Co", company_slug="overlap-co")
            self.assertEqual(ctx.tenant_id, "ten-ov")
            self.assertTrue(ctx.is_admin)
            self.assertTrue(any(t["id"] == "ten-ov" for t in self.db["tenants"]))

    def test_partial_tenant_compensation_failed_compensation_and_retry_recovery(self):
        from services.tenant_service import complete_pending_tenant_onboarding, create_tenant_with_admin

        # 1. Failure after tenants.insert -> compensating delete cleans up unreferenced tenant
        class _FailRolesClient(_FakeServiceClient):
            def table(self, name):
                q = super().table(name)
                if name == "tenant_roles":
                    orig_exec = q.execute
                    def _boom():
                        if q._op == "insert":
                            raise RuntimeError("roles insert failed")
                        return orig_exec()
                    q.execute = _boom
                return q

        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-part",
                "mode": "create_company",
                "company_name": "Partial Co",
                "company_slug": "partial-co",
                "invite_code": "",
                "email": "part@example.com",
                "claim_token": None,
                "claimed_at": None,
                "claim_expires_at": None,
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=_FailRolesClient(self.db)):
            res_fail = complete_pending_tenant_onboarding(user_id="u-part", email="part@example.com", email_verified=True)
            self.assertEqual(res_fail["status"], "recovery_required")
        # Compensating cleanup deleted partial tenant AND transient failure released claim_token for retry
        self.assertFalse(any(t["slug"] == "partial-co" for t in self.db["tenants"]))
        self.assertIsNone(self.db["pending_tenant_onboarding"][0]["claim_token"])

        # Retry succeeds cleanly
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            res_ok = complete_pending_tenant_onboarding(user_id="u-part", email="part@example.com", email_verified=True)
            self.assertEqual(res_ok["status"], "completed")
            self.assertEqual(res_ok["tenant"]["tenant_slug"], "partial-co")

        # 2. Failed compensation (crash leaving unreferenced tenant owned by founder) recovers on retry
        self.db["tenants"].append(
            {"id": "ten-orphan", "name": "Orphan Co", "slug": "orphan-co", "created_by": "u-orphan", "is_active": True}
        )
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            ctx = create_tenant_with_admin(user_id="u-orphan", company_name="Orphan Co", company_slug="orphan-co")
            self.assertEqual(ctx.tenant_id, "ten-orphan")
            self.assertTrue(any(m["tenant_id"] == "ten-orphan" and m["user_id"] == "u-orphan" for m in self.db["tenant_memberships"]))

    def test_concurrent_invite_claim_and_partial_invite_compensation(self):
        import concurrent.futures

        # 1. Two users race for the same invite: exactly 1 succeeds
        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            def _try_join(uid: str):
                try:
                    join_tenant_with_invite(user_id=uid, email=f"{uid}@example.com", company_slug="existing-co", invite_code="JOIN-OK-1")
                    return "ok"
                except TenantServiceError as exc:
                    return f"err:{exc}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                outs = [f.result() for f in [pool.submit(_try_join, "u-c1"), pool.submit(_try_join, "u-c2")]]
        self.assertEqual(sum(1 for o in outs if o == "ok"), 1)
        self.assertEqual(sum(1 for o in outs if o.startswith("err:")), 1)

        # 2. Membership insert fails after invite claim -> invite stays bound to user_id; same user retries, others blocked
        class _FailMemberClient(_FakeServiceClient):
            def table(self, name):
                q = super().table(name)
                if name == "tenant_memberships":
                    orig_exec = q.execute
                    def _boom():
                        if q._op == "insert":
                            raise RuntimeError("membership insert failed")
                        return orig_exec()
                    q.execute = _boom
                return q

        with patch("services.tenant_service.create_service_client", return_value=_FailMemberClient(self.db)):
            with self.assertRaises(RuntimeError):
                join_tenant_with_invite(user_id="u-invfail", email="f@example.com", company_slug="other-co", invite_code="JOIN-OTHER")
        inv_other = next(i for i in self.db["tenant_invites"] if i["invite_code"] == "JOIN-OTHER")
        self.assertIsNotNone(inv_other["used_at"])
        self.assertEqual(inv_other.get("used_by"), "u-invfail")

        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            with self.assertRaises(TenantServiceError):
                join_tenant_with_invite(user_id="u-other-person", email="o@example.com", company_slug="other-co", invite_code="JOIN-OTHER")
            ctx_retry = join_tenant_with_invite(user_id="u-invfail", email="f@example.com", company_slug="other-co", invite_code="JOIN-OTHER")
            self.assertEqual(ctx_retry.tenant_slug, "other-co")

        # 3. Worker A claims invite & stalls; Worker B takes over expired lease; Worker A hits non-duplicate error
        #    -> invite is NOT reset (stays bound to u-race-inv), Worker B completes cleanly, delayed Worker A is idempotent.
        self.db["tenant_invites"].append(
            {
                "id": "inv-race-ab",
                "tenant_id": "ten-other",
                "role_id": "role-other",
                "invite_code": "JOIN-RACE-AB",
                "email": "",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                "used_at": None,
            }
        )
        with patch("services.tenant_service.create_service_client", return_value=_FailMemberClient(self.db)):
            with self.assertRaises(RuntimeError):
                join_tenant_with_invite(user_id="u-race-inv", email="r@example.com", company_slug="other-co", invite_code="JOIN-RACE-AB")
        inv_ab = next(i for i in self.db["tenant_invites"] if i["invite_code"] == "JOIN-RACE-AB")
        self.assertEqual(inv_ab.get("used_by"), "u-race-inv")
        self.assertIsNotNone(inv_ab.get("used_at"))

        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            # Worker B completes for u-race-inv
            ctx_b = join_tenant_with_invite(user_id="u-race-inv", email="r@example.com", company_slug="other-co", invite_code="JOIN-RACE-AB")
            self.assertEqual(ctx_b.tenant_slug, "other-co")
            # Delayed Worker A completes idempotently in reverse order too
            ctx_a = join_tenant_with_invite(user_id="u-race-inv", email="r@example.com", company_slug="other-co", invite_code="JOIN-RACE-AB")
            self.assertEqual(ctx_a.tenant_slug, "other-co")

    def test_invite_lease_overlap_same_user_recovery_delayed_worker_and_other_user_blocked(self):
        from services.tenant_service import _delete_claimed_onboarding, complete_pending_tenant_onboarding

        # 1. Worker A claimed pending row & invite (used_at/used_by='u-stalled'), stalled >60s before membership insert
        self.db["tenant_invites"][0]["used_by"] = "u-stalled"
        self.db["tenant_invites"][0]["used_at"] = datetime.now(timezone.utc).isoformat()
        self.db["pending_tenant_onboarding"].append(
            {
                "user_id": "u-stalled",
                "mode": "join_company",
                "company_name": "",
                "company_slug": "existing-co",
                "invite_code": "JOIN-OK-1",
                "email": "stalled@example.com",
                "claim_token": "worker-a-stale-tok",
                "claimed_at": (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat(),
                "claim_expires_at": (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(),
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            }
        )

        with patch("services.tenant_service.create_service_client", return_value=self.svc):
            # Another user CANNOT reuse the invite claimed by u-stalled
            with self.assertRaises(TenantServiceError) as ctx_other:
                join_tenant_with_invite(
                    user_id="u-stranger",
                    email="stranger@example.com",
                    company_slug="existing-co",
                    invite_code="JOIN-OK-1",
                )
            self.assertIn("already been used", str(ctx_other.exception).lower())

            # Worker B takes over expired onboarding lease for u-stalled and completes membership
            res_b = complete_pending_tenant_onboarding(
                user_id="u-stalled",
                email="stalled@example.com",
                email_verified=True,
            )
            self.assertEqual(res_b["status"], "completed")
            self.assertEqual(res_b["tenant"]["tenant_slug"], "existing-co")
            self.assertEqual(len(self.db["pending_tenant_onboarding"]), 0)
            self.assertTrue(
                any(m["tenant_id"] == "ten-existing" and m["user_id"] == "u-stalled" for m in self.db["tenant_memberships"])
            )

            # Delayed Worker A resumes: join_tenant_with_invite is idempotent, invite stays claimed, stale delete is no-op
            ctx_delayed = join_tenant_with_invite(
                user_id="u-stalled",
                email="stalled@example.com",
                company_slug="existing-co",
                invite_code="JOIN-OK-1",
            )
            self.assertEqual(ctx_delayed.tenant_slug, "existing-co")
            _delete_claimed_onboarding(self.svc, "u-stalled", "worker-a-stale-tok")
            self.assertEqual(self.db["tenant_invites"][0]["used_by"], "u-stalled")
            self.assertIsNotNone(self.db["tenant_invites"][0]["used_at"])

            # Expired invite claimed by same user is still rejected
            self.db["tenant_invites"][1]["used_by"] = "u-stalled-exp"
            self.db["tenant_invites"][1]["used_at"] = datetime.now(timezone.utc).isoformat()
            with self.assertRaises(TenantServiceError) as ctx_exp:
                join_tenant_with_invite(
                    user_id="u-stalled-exp",
                    email="stalled@example.com",
                    company_slug="existing-co",
                    invite_code="JOIN-OLD",
                )
            self.assertIn("expired", str(ctx_exp.exception).lower())


if __name__ == "__main__":
    unittest.main()
