"""Tests for Web UI initial setup and username/password authentication."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_core import password_auth


def test_username_and_password_validation() -> None:
    assert password_auth.validate_username("  admin_01  ") == "admin_01"
    assert password_auth.validate_username("user.name-1") == "user.name-1"

    for bad_user in ("", "a", "user name", "user@example.com", "日本語", "x" * 65, "admin\nuser", 123):
        with pytest.raises(password_auth.PasswordValidationError) as exc:
            password_auth.validate_username(bad_user)
        assert exc.value.code == "INVALID_USERNAME"

    assert password_auth.validate_password("correct horse battery") == "correct horse battery"
    for bad_pw in ("", "1234567", "        ", "x" * 129, None):
        with pytest.raises(password_auth.PasswordValidationError) as exc:
            password_auth.validate_password(bad_pw)
        assert exc.value.code == "INVALID_PASSWORD"


def test_scrypt_hash_and_verify_roundtrip() -> None:
    h1 = password_auth.hash_password("S3curePassphrase!")
    h2 = password_auth.hash_password("S3curePassphrase!")
    assert h1.startswith("scrypt$16384$8$2$")
    assert h1 != h2  # distinct random salts
    assert password_auth.verify_password("S3curePassphrase!", h1) is True
    assert password_auth.verify_password("S3curePassphrase!", h2) is True
    assert password_auth.verify_password("wrong-password", h1) is False
    assert password_auth.verify_password("S3curePassphrase!", "invalid$hash") is False
    assert password_auth.verify_password("anything", password_auth.DUMMY_PASSWORD_HASH) is False


def _make_fake_db(state: dict[str, Any]) -> Any:
    class FakeDB:
        def close(self) -> None:
            return None

        def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
            now_utc = datetime.now(UTC)
            if "agent.web_auth_setup_status()" in sql:
                return {
                    "needs_setup": len(state["tenants"]) == 0,
                    "password_auth_enabled": len(state["creds"]) > 0,
                }
            if "agent.complete_initial_web_setup(" in sql:
                if state["tenants"]:
                    return None
                t_id, u_id, w_id, username, pw_hash, sess_id, sess_sha, csrf_tok, ttl_s = params
                state["tenants"].append(t_id)
                state["creds"][username.lower()] = {
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "username": username,
                    "password_hash": pw_hash,
                    "failed_attempts": 0,
                    "locked_until": None,
                }
                exp = now_utc + timedelta(seconds=int(ttl_s))
                row = {
                    "session_id": sess_id,
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "csrf_token": csrf_tok,
                    "expires_at": exp,
                }
                state["sessions"][sess_sha] = row
                return row
            if "agent.lookup_password_credential(" in sql:
                found = state["creds"].get(str(params[0]).strip().lower())
                if not isinstance(found, dict):
                    return None
                locked_until = found.get("locked_until")
                if isinstance(locked_until, datetime) and locked_until > now_utc:
                    is_locked = True
                    retry_after = max(1, int((locked_until - now_utc).total_seconds()))
                else:
                    is_locked = False
                    retry_after = 0
                return {**found, "is_locked": is_locked, "retry_after_seconds": retry_after}
            if "agent.record_password_login_failure(" in sql:
                t_id, u_id, max_attempts, lock_secs = params
                for cred in state["creds"].values():
                    if cred["tenant_id"] == t_id and cred["user_id"] == u_id:
                        locked_until = cred.get("locked_until")
                        if isinstance(locked_until, datetime) and locked_until > now_utc:
                            retry_after = max(1, int((locked_until - now_utc).total_seconds()))
                            return {
                                "failed_attempts": cred["failed_attempts"],
                                "locked_until": locked_until,
                                "is_locked": True,
                                "retry_after_seconds": retry_after,
                            }
                        if isinstance(locked_until, datetime) and locked_until <= now_utc:
                            cred["failed_attempts"] = 1
                        else:
                            cred["failed_attempts"] += 1
                        if cred["failed_attempts"] >= int(max_attempts):
                            cred["locked_until"] = now_utc + timedelta(seconds=int(lock_secs))
                        else:
                            cred["locked_until"] = None
                        is_locked = cred["locked_until"] is not None
                        return {
                            "failed_attempts": cred["failed_attempts"],
                            "locked_until": cred["locked_until"],
                            "is_locked": is_locked,
                            "retry_after_seconds": int(lock_secs) if is_locked else 0,
                        }
                return None
            if "agent.create_web_session_for_password_user(" in sql:
                t_id, u_id, w_id, sess_id, sess_sha, csrf_tok, ttl_s = params
                for cred in state["creds"].values():
                    if cred["tenant_id"] == t_id and cred["user_id"] == u_id:
                        locked_until = cred.get("locked_until")
                        if isinstance(locked_until, datetime) and locked_until > now_utc:
                            return None
                        cred["failed_attempts"] = 0
                        cred["locked_until"] = None
                exp = now_utc + timedelta(seconds=int(ttl_s))
                row = {
                    "session_id": sess_id,
                    "tenant_id": t_id,
                    "user_id": u_id,
                    "workspace_id": w_id,
                    "csrf_token": csrf_tok,
                    "expires_at": exp,
                }
                state["sessions"][sess_sha] = row
                return row
            if "agent.resolve_web_session(" in sql:
                sess = state["sessions"].get(str(params[0]))
                return sess if isinstance(sess, dict) else None
            return None

    return FakeDB()


def test_web_setup_and_password_login_api_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.app import create_app
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    state: dict[str, Any] = {"tenants": [], "creds": {}, "sessions": {}}
    app = create_app(db=_make_fake_db(state))
    with TestClient(app) as client:
        # 1. Initially needsSetup=True, passwordAuthEnabled=False + Cache-Control: no-store
        r0 = client.get("/v1/auth/setup-status")
        assert r0.status_code == 200
        assert r0.headers.get("cache-control") == "no-store"
        assert r0.json() == {"schemaVersion": "1.0", "needsSetup": True, "passwordAuthEnabled": False}

        # 2. Invalid password rejected (422)
        r_bad = client.post("/v1/auth/setup", json={"username": "admin", "password": "short"})
        assert r_bad.status_code == 422

        # 3. Valid initial setup creates admin + HttpOnly SameSite=lax session cookie + no-store
        r_setup = client.post("/v1/auth/setup", json={"username": "admin", "password": "super-secret-password"})
        assert r_setup.status_code == 201
        assert r_setup.headers.get("cache-control") == "no-store"
        set_cookie = r_setup.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie
        body = r_setup.json()
        assert body["authenticated"] is True
        assert body["username"] == "admin"
        assert body["csrfToken"]

        # Session cookie works on GET /v1/auth/session
        r_sess = client.get("/v1/auth/session")
        assert r_sess.status_code == 200
        assert r_sess.json()["authenticated"] is True

        # 4. Second setup attempt is rejected with 409 ALREADY_INITIALIZED
        r_dup = client.post("/v1/auth/setup", json={"username": "admin2", "password": "another-secret-password"})
        assert r_dup.status_code == 409
        assert r_dup.json()["detail"]["error"] == "ALREADY_INITIALIZED"

        # 5. setup-status now reports needsSetup=False, passwordAuthEnabled=True
        r1 = client.get("/v1/auth/setup-status")
        assert r1.status_code == 200
        assert r1.json() == {"schemaVersion": "1.0", "needsSetup": False, "passwordAuthEnabled": True}

        # 6. Username/password login succeeds (case-insensitive username)
        client.cookies.clear()
        r_login = client.post(
            "/v1/auth/password-login", json={"username": "Admin", "password": "super-secret-password"}
        )
        assert r_login.status_code == 201
        assert r_login.headers.get("cache-control") == "no-store"
        assert r_login.json()["authenticated"] is True

        # 7. Nonexistent user always returns 401 (does not lock out)
        for i in range(6):
            r_miss = client.post("/v1/auth/password-login", json={"username": "nobody", "password": f"pw-{i}"})
            assert r_miss.status_code == 401

        # 8. Wrong password returns 401 and locks out on 5th failure (429 + Retry-After)
        for i in range(4):
            r_fail = client.post("/v1/auth/password-login", json={"username": "admin", "password": f"wrong-pass-{i}"})
            assert r_fail.status_code == 401
        r_lock = client.post("/v1/auth/password-login", json={"username": "admin", "password": "wrong-pass-5"})
        assert r_lock.status_code == 429
        assert r_lock.json()["detail"]["error"] == "ACCOUNT_LOCKED"
        assert int(r_lock.headers["retry-after"]) >= 1
        assert r_lock.headers.get("cache-control") == "no-store"

        # 9. Even with correct password, locked account stays rejected with 429
        r_still_locked = client.post(
            "/v1/auth/password-login", json={"username": "admin", "password": "super-secret-password"}
        )
        assert r_still_locked.status_code == 429


def test_web_password_auth_negative_guards_and_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.app import create_app
    from fastapi.testclient import TestClient

    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    state: dict[str, Any] = {"tenants": [], "creds": {}, "sessions": {}}
    app = create_app(db=_make_fake_db(state))
    with TestClient(app) as client:
        # Cross-origin rejected with 403 CSRF_ORIGIN_MISMATCH
        r_csrf = client.post(
            "/v1/auth/setup",
            json={"username": "admin", "password": "super-secret-password"},
            headers={"Origin": "https://evil.example"},
        )
        assert r_csrf.status_code == 403
        assert r_csrf.json()["detail"]["error"] == "CSRF_ORIGIN_MISMATCH"

        # Non-JSON Content-Type rejected with 415
        r_ctype = client.post(
            "/v1/auth/password-login",
            content="username=admin&password=secret",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert r_ctype.status_code == 415

        # Oversized body rejected with 413
        r_big = client.post(
            "/v1/auth/password-login",
            content="{" + " " * 4200 + "}",
            headers={"Content-Type": "application/json"},
        )
        assert r_big.status_code == 413

        # Invalid JSON rejected with 422
        r_json = client.post(
            "/v1/auth/password-login",
            content="{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert r_json.status_code == 422

        # Invalid TTL rejected with 422
        r_ttl = client.post(
            "/v1/auth/setup",
            json={"username": "admin", "password": "super-secret-password", "ttlSeconds": 5},
        )
        assert r_ttl.status_code == 422

        # Per-IP rate limit triggers 429 RATE_LIMITED
        got_rate_limited = False
        for _ in range(25):
            r = client.post("/v1/auth/password-login", json={"username": "x", "password": ""})
            if r.status_code == 429:
                assert r.json()["detail"]["error"] == "RATE_LIMITED"
                assert int(r.headers["retry-after"]) >= 1
                got_rate_limited = True
                break
        assert got_rate_limited is True
