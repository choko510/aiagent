"""Unit tests for PR #227: RBAC Scope, must_change_password gate, self-service account & admin user management."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from aiagent_api.user_routes import _clean_display_name, build_user_management_router
from aiagent_core import migrate
from aiagent_core.commands import Scope
from aiagent_core.password_auth import hash_password
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_schema_version_and_migration_0004_structure() -> None:
    assert migrate.APP_SCHEMA_VERSION >= 4
    up_sql = (REPO_ROOT / "backend" / "migrations" / "0004_user_management.up.sql").read_text(encoding="utf-8")
    down_sql = (REPO_ROOT / "backend" / "migrations" / "0004_user_management.down.sql").read_text(encoding="utf-8")

    for expected in (
        "display_name",
        "must_change_password",
        "GRANT SELECT (must_change_password) ON agent.user_password_credentials TO aiagent_ops",
        "CREATE OR REPLACE FUNCTION agent._assert_active_tenant_admin",
        "CREATE FUNCTION agent.resolve_api_token",
        "CREATE FUNCTION agent.resolve_web_session",
        "CREATE FUNCTION agent.lookup_password_credential",
        "CREATE FUNCTION agent.get_user_account_profile",
        "CREATE FUNCTION agent.update_user_display_name",
        "CREATE FUNCTION agent.change_user_password",
        "CREATE FUNCTION agent.list_user_web_sessions",
        "CREATE FUNCTION agent.revoke_user_web_session_by_id",
        "CREATE FUNCTION agent.admin_list_tenant_users",
        "CREATE FUNCTION agent.admin_create_tenant_user",
        "CREATE FUNCTION agent.admin_update_tenant_user",
        "CREATE FUNCTION agent.admin_reset_user_password",
        "CREATE FUNCTION agent.ops_reset_user_password",
        "LAST_ADMIN",
        "GLOBALLY_DISABLED",
        "TO aiagent_api",
    ):
        assert expected in up_sql, f"missing in 0004 up: {expected}"

    # ops_reset_user_password must NEVER be granted to aiagent_api
    assert "GRANT EXECUTE ON FUNCTION agent.ops_reset_user_password" not in up_sql

    # admin_update_tenant_user must NEVER modify global agent.users.disabled_at
    update_fn = up_sql.split("CREATE FUNCTION agent.admin_update_tenant_user")[1].split(
        "CREATE FUNCTION agent.admin_reset_user_password"
    )[0]
    assert "UPDATE agent.users" in update_fn
    users_update_stmt = update_fn.split("UPDATE agent.users")[1].split(";")[0]
    assert "disabled_at" not in users_update_stmt

    assert "DROP FUNCTION IF EXISTS agent.ops_reset_user_password" in down_sql
    assert "DROP FUNCTION IF EXISTS agent.admin_reset_user_password" in down_sql
    assert "DROP COLUMN IF EXISTS must_change_password" in down_sql
    assert "DROP COLUMN IF EXISTS display_name" in down_sql
    # down.sql resolve_api_token retains u.disabled_at IS NULL safety check
    down_api_tok = down_sql.split("CREATE FUNCTION agent.resolve_api_token")[1]
    assert "u.disabled_at IS NULL" in down_api_tok


def test_scope_role_code_and_must_change_password_defaults() -> None:
    s_default = Scope("t1", "u1", "w1")
    assert s_default.role_code == "member"
    assert s_default.is_admin is False
    assert s_default.must_change_password is False

    s_admin = Scope("t1", "u1", "w1", "admin", True)
    assert s_admin.is_admin is True
    assert s_admin.must_change_password is True

    s_admin_upper = Scope("t1", "u1", "w1", "ADMIN")
    assert s_admin_upper.is_admin is True


def test_clean_display_name_rejects_control_and_bidi_chars() -> None:
    assert _clean_display_name("  Alice Tanaka  ") == "Alice Tanaka"
    assert _clean_display_name("   ") is None
    assert _clean_display_name(None) is None

    for bad in ("Alice\x00Bob", "Line1\nLine2", "Spoof\u202eadmin", "a" * 81):
        try:
            _clean_display_name(bad)
            raise AssertionError(f"Expected HTTPException for {bad!r}")
        except HTTPException as exc:
            assert exc.status_code == 400
            assert exc.detail["error"] == "INVALID_DISPLAY_NAME"


class _FakeUniqueViolation(psycopg.errors.UniqueViolation):
    class _Diag:
        constraint_name = "user_password_credentials_username_norm_idx"

    @property
    def diag(self) -> Any:  # type: ignore[override]
        return self._Diag()


class _FakeUserDb:
    def __init__(self) -> None:
        self.tenant_id = str(uuid.uuid4())
        self.admin_id = str(uuid.uuid4())
        self.member_id = str(uuid.uuid4())
        self.admin_ws = str(uuid.uuid4())
        self.member_ws = str(uuid.uuid4())
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
        self.admin_pw_hash = hash_password("AdminPass123!")
        self.member_pw_hash = hash_password("MemberPass123!")
        self.failed_attempts: dict[str, int] = {}
        self.locked_users: set[str] = set()
        self.globally_disabled_users: set[str] = set()
        self.revoked_api_tokens_for: list[str] = []
        self.users: dict[str, dict[str, Any]] = {
            self.admin_id: {
                "tenant_id": self.tenant_id,
                "user_id": self.admin_id,
                "workspace_id": self.admin_ws,
                "role_code": "admin",
                "username": "admin",
                "display_name": "Initial Admin",
                "password_hash": self.admin_pw_hash,
                "has_password": True,
                "must_change_password": False,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            },
            self.member_id: {
                "tenant_id": self.tenant_id,
                "user_id": self.member_id,
                "workspace_id": self.member_ws,
                "role_code": "member",
                "username": "alice",
                "display_name": "Alice",
                "password_hash": self.member_pw_hash,
                "has_password": True,
                "must_change_password": False,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            },
        }
        self.sess_1 = str(uuid.uuid4())
        self.sess_2 = str(uuid.uuid4())
        self.sessions: list[dict[str, Any]] = [
            {"session_id": self.sess_1, "user_id": self.admin_id, "created_at": self.now, "expires_at": self.now},
            {"session_id": self.sess_2, "user_id": self.admin_id, "created_at": self.now, "expires_at": self.now},
        ]

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "get_user_account_profile" in sql:
            u = self.users.get(params[1])
            return dict(u) if u else None
        if "update_user_display_name" in sql:
            u = self.users.get(params[1])
            if u:
                u["display_name"] = params[2]
                return {"display_name": params[2]}
            return {"display_name": None}
        if "get_own_password_hash" in sql:
            uid = params[1]
            u = self.users.get(uid)
            if not u:
                return None
            locked = uid in self.locked_users
            return {
                "password_hash": u["password_hash"],
                "is_locked": locked,
                "retry_after_seconds": 300 if locked else 0,
            }
        if "record_password_login_failure" in sql:
            uid = params[1]
            max_att = int(params[2])
            self.failed_attempts[uid] = self.failed_attempts.get(uid, 0) + 1
            if self.failed_attempts[uid] >= max_att:
                self.locked_users.add(uid)
                return {"failed_attempts": self.failed_attempts[uid], "is_locked": True, "retry_after_seconds": 300}
            return {"failed_attempts": self.failed_attempts[uid], "is_locked": False, "retry_after_seconds": 0}
        if "change_user_password" in sql:
            uid, new_hash, keep_sid = params[1], params[2], params[3]
            u = self.users.get(uid)
            if not u:
                return {"revoked_count": -1}
            u["password_hash"] = new_hash
            u["must_change_password"] = False
            self.failed_attempts[uid] = 0
            self.locked_users.discard(uid)
            before = len([s for s in self.sessions if s["user_id"] == uid])
            self.sessions = [s for s in self.sessions if s["user_id"] != uid or s["session_id"] == keep_sid]
            after = len([s for s in self.sessions if s["user_id"] == uid])
            return {"revoked_count": before - after}
        if "revoke_user_web_session_by_id" in sql:
            uid, sid = params[1], params[2]
            before = len(self.sessions)
            self.sessions = [s for s in self.sessions if not (s["user_id"] == uid and s["session_id"] == sid)]
            return {"revoked": len(self.sessions) < before}
        if "admin_create_tenant_user" in sql:
            tid, _actor_uid, uid, ws, uname, dname, role, pw_hash, must_chg = params
            if any(u["username"].lower() == uname.lower() for u in self.users.values()):
                raise _FakeUniqueViolation("duplicate key value violates unique constraint")
            rec = {
                "tenant_id": tid,
                "user_id": uid,
                "workspace_id": ws,
                "role_code": role,
                "username": uname,
                "display_name": dname,
                "password_hash": pw_hash,
                "has_password": True,
                "must_change_password": must_chg,
                "disabled": False,
                "disabled_at": None,
                "locked_until": None,
                "created_at": self.now,
            }
            self.users[uid] = rec
            return dict(rec)
        if "admin_update_tenant_user" in sql:
            _tid, _actor_uid, target_uid, role_code, dname, set_dname, disabled = params
            u = self.users.get(target_uid)
            if not u:
                return {"status": "NOT_FOUND", "role_code": None, "disabled": None, "display_name": None}
            if target_uid in self.globally_disabled_users and disabled is False:
                return {
                    "status": "GLOBALLY_DISABLED",
                    "role_code": u["role_code"],
                    "disabled": True,
                    "display_name": u["display_name"],
                }
            new_role = role_code or u["role_code"]
            new_disabled = u["disabled"] if disabled is None else disabled
            if u["role_code"] == "admin" and not u["disabled"] and (new_role != "admin" or new_disabled):
                other_admins = [
                    x
                    for x in self.users.values()
                    if x["user_id"] != target_uid and x["role_code"] == "admin" and not x["disabled"]
                ]
                if not other_admins:
                    return {
                        "status": "LAST_ADMIN",
                        "role_code": u["role_code"],
                        "disabled": u["disabled"],
                        "display_name": u["display_name"],
                    }
            u["role_code"] = new_role
            u["disabled"] = new_disabled
            if set_dname:
                u["display_name"] = dname
            return {
                "status": "OK",
                "role_code": u["role_code"],
                "disabled": u["disabled"],
                "display_name": u["display_name"],
            }
        if "admin_reset_user_password" in sql:
            _tid, _actor_uid, target_uid, pw_hash, must_chg, revoke_api = params
            u = self.users.get(target_uid)
            if not u:
                return {"ok": False}
            u["password_hash"] = pw_hash
            u["must_change_password"] = must_chg
            if revoke_api:
                self.revoked_api_tokens_for.append(target_uid)
            return {"ok": True}
        raise AssertionError(f"unexpected SQL one(): {sql}")

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        if "list_user_web_sessions" in sql:
            return [dict(s) for s in self.sessions if s["user_id"] == params[1]]
        if "admin_list_tenant_users" in sql:
            _tid, _actor_uid, limit, offset = params
            all_u = [dict(u) for u in self.users.values()]
            return all_u[offset : offset + limit]
        raise AssertionError(f"unexpected SQL all(): {sql}")


def _make_client(
    db: _FakeUserDb,
    current_scope: dict[str, Scope],
    rate_limiter: Any = None,
) -> TestClient:
    app = FastAPI()
    allowed = {
        ("GET", "/v1/auth/session"),
        ("DELETE", "/v1/auth/session"),
        ("GET", "/v1/account/me"),
        ("POST", "/v1/account/password"),
    }

    async def scope_dep(request: Request) -> Scope:
        s = current_scope["s"]
        if s.must_change_password and (request.method.upper(), request.url.path) not in allowed:
            raise HTTPException(
                status_code=403,
                detail={"error": "PASSWORD_CHANGE_REQUIRED"},
                headers={"Cache-Control": "no-store"},
            )
        return s

    async def admin_dep(request: Request) -> Scope:
        s = await scope_dep(request)
        if not s.is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return s

    async def run_kdf(fn: Any, *args: Any) -> Any:
        return fn(*args)

    app.include_router(build_user_management_router(lambda: db, scope_dep, admin_dep, run_kdf, rate_limiter))
    return TestClient(app)


def test_account_and_admin_user_lifecycle_and_no_store_headers() -> None:
    db = _FakeUserDb()
    state = {"s": Scope(db.tenant_id, db.admin_id, db.admin_ws, "admin")}
    client = _make_client(db, state)

    # Profile read & update (all carry Cache-Control: no-store)
    me = client.get("/v1/account/me")
    assert me.status_code == 200
    assert me.headers.get("cache-control") == "no-store"
    assert me.json()["isAdmin"] is True
    assert "passwordHash" not in me.json()

    upd = client.patch("/v1/account/profile", json={"displayName": "Owner"})
    assert upd.status_code == 200
    assert upd.headers.get("cache-control") == "no-store"
    assert upd.json()["displayName"] == "Owner"

    # Control characters rejected
    bad_name = client.patch("/v1/account/profile", json={"displayName": "Bad\u202eName"})
    assert bad_name.status_code == 400
    assert bad_name.json()["detail"]["error"] == "INVALID_DISPLAY_NAME"

    # Sessions listing & revocation
    sess_list = client.get("/v1/account/sessions")
    assert sess_list.status_code == 200
    assert sess_list.headers.get("cache-control") == "no-store"
    assert len(sess_list.json()["sessions"]) == 2
    assert client.delete("/v1/account/sessions/not-a-uuid").status_code == 400
    assert client.delete(f"/v1/account/sessions/{db.sess_2}").status_code == 200
    assert client.delete(f"/v1/account/sessions/{db.sess_2}").status_code == 404

    # Password change: wrong current rejected, valid succeeds
    bad_pw = client.post(
        "/v1/account/password",
        json={"currentPassword": "wrong-password", "newPassword": "NewStrongPassword9!"},
    )
    assert bad_pw.status_code == 401
    ok_pw = client.post(
        "/v1/account/password",
        json={"currentPassword": "AdminPass123!", "newPassword": "NewStrongPassword9!"},
    )
    assert ok_pw.status_code == 200
    assert ok_pw.headers.get("cache-control") == "no-store"
    assert ok_pw.json()["ok"] is True

    # Admin user listing with pagination
    listed = client.get("/v1/admin/users?limit=1&offset=0")
    assert listed.status_code == 200
    assert listed.headers.get("cache-control") == "no-store"
    assert len(listed.json()["users"]) == 1

    # Admin create user returns temporaryPassword with Cache-Control: no-store
    created = client.post(
        "/v1/admin/users",
        json={"username": "bob", "displayName": "Bob", "roleCode": "member"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    body = created.json()
    assert body["username"] == "bob"
    assert body["mustChangePassword"] is True
    assert len(body["temporaryPassword"]) >= 16
    bob_id = body["userId"]

    # Duplicate username returns 409 via UniqueViolation constraint check
    dup = client.post("/v1/admin/users", json={"username": "BOB", "roleCode": "member"})
    assert dup.status_code == 409
    assert dup.json()["detail"]["error"] == "USERNAME_ALREADY_EXISTS"

    # Last active admin protection (demote & disable)
    demote_last = client.patch(f"/v1/admin/users/{db.admin_id}", json={"roleCode": "member"})
    assert demote_last.status_code == 409
    assert demote_last.json()["detail"]["error"] == "LAST_ADMIN_CANNOT_BE_REMOVED"
    disable_last = client.patch(f"/v1/admin/users/{db.admin_id}", json={"disabled": True})
    assert disable_last.status_code == 409

    # Globally disabled user cannot be re-enabled by tenant admin
    db.globally_disabled_users.add(bob_id)
    reenable_global = client.patch(f"/v1/admin/users/{bob_id}", json={"disabled": False})
    assert reenable_global.status_code == 409
    assert reenable_global.json()["detail"]["error"] == "USER_GLOBALLY_DISABLED"

    # Admin password reset returns Cache-Control: no-store and revokes API tokens
    reset = client.post(f"/v1/admin/users/{bob_id}/reset-password", json={"mustChangePassword": True})
    assert reset.status_code == 200
    assert reset.headers.get("cache-control") == "no-store"
    assert len(reset.json()["temporaryPassword"]) >= 16
    assert bob_id in db.revoked_api_tokens_for

    # Non-admin member is blocked from all /v1/admin/* routes with 403 ADMIN_REQUIRED
    state["s"] = Scope(db.tenant_id, db.member_id, db.member_ws, "member")
    for method, path, payload in (
        ("get", "/v1/admin/users", None),
        ("post", "/v1/admin/users", {"username": "eve", "roleCode": "member"}),
        ("patch", f"/v1/admin/users/{bob_id}", {"roleCode": "admin"}),
        ("post", f"/v1/admin/users/{bob_id}/reset-password", {}),
    ):
        resp = getattr(client, method)(path, json=payload) if payload is not None else getattr(client, method)(path)
        assert resp.status_code == 403
        assert resp.json()["detail"]["error"] == "ADMIN_REQUIRED"


def test_must_change_password_enforcement_and_lockout() -> None:
    db = _FakeUserDb()
    state = {"s": Scope(db.tenant_id, db.member_id, db.member_ws, "member", must_change_password=True)}
    client = _make_client(db, state)

    # Blocked on non-allowlisted endpoints
    assert client.patch("/v1/account/profile", json={"displayName": "X"}).status_code == 403
    assert client.get("/v1/account/sessions").status_code == 403

    # Allowed on /v1/account/me and /v1/account/password
    assert client.get("/v1/account/me").status_code == 200

    # 5 wrong current passwords trigger DB lockout (429 ACCOUNT_LOCKED)
    for i in range(4):
        r = client.post(
            "/v1/account/password",
            json={"currentPassword": f"wrong-{i}", "newPassword": "FreshPassword99!"},
        )
        assert r.status_code == 401
    r5 = client.post(
        "/v1/account/password",
        json={"currentPassword": "wrong-4", "newPassword": "FreshPassword99!"},
    )
    assert r5.status_code == 429
    assert r5.json()["detail"]["error"] == "ACCOUNT_LOCKED"

    # Subsequent attempt while locked immediately returns 429 without KDF
    r6 = client.post(
        "/v1/account/password",
        json={"currentPassword": "MemberPass123!", "newPassword": "FreshPassword99!"},
    )
    assert r6.status_code == 429
