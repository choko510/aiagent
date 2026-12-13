"""CAMP-B R11 real PostgreSQL 15 integration tests: Learned Browser Actions sanitization, re-authorization, and replay authority."""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest
from aiagent_browser.learned_actions import (
    DomFingerprint,
    LearnedBrowserActionEngine,
    RecipeError,
    RecordedBrowserStep,
    RunSessionFence,
    sanitize_run_to_learned_action_candidate,
    verify_replay_authority,
)
from aiagent_browser.service import BrowserSessionService
from aiagent_core import admin, migrate
from aiagent_core.db import connect

pytestmark = pytest.mark.pg

PG = os.environ.get("AIAGENT_TEST_PG_URL")


def _with_db(url: str, dbname: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/" + dbname, p.query, p.fragment))


@pytest.fixture(scope="module")
def pg_db_url() -> Iterator[str]:
    if not PG:
        pytest.skip("AIAGENT_TEST_PG_URL not set")
    dbname = f"aiagent_camp_b_r11_{secrets.token_hex(4)}"
    with connect(PG) as c:
        c.execute(f'CREATE DATABASE "{dbname}"')
    owner_url = _with_db(PG, dbname)
    migrate.up(owner_url)
    try:
        yield owner_url
    finally:
        with connect(PG) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


def test_r11_sanitize_run_strips_credentials_and_enforces_readonly_default() -> None:
    fp = DomFingerprint("https://portal.example", "/dashboard", "dom-hash-1", "aria-hash-1", ("test_id:metrics",))

    # Unverified browser runs must be rejected
    with pytest.raises(RecipeError, match="verified"):
        sanitize_run_to_learned_action_candidate(
            tenant_id="t1",
            owner_id="u1",
            workspace_id="w1",
            origin="https://portal.example",
            intent="read_metrics",
            fingerprint=fp,
            steps=[{"action": "navigate", "selector": "https://portal.example/dashboard"}],
            verified_run=False,
        )

    # Login inputs, passwords, cookies, bearer headers, query tokens, and sensitive DOM fields are stripped
    raw_run_steps: list[dict[str, Any]] = [
        {
            "step_id": "s-login",
            "action": "login",
            "selector": "#login-form",
            "params": {"password": "SuperSecretPassword123!"},
        },
        {
            "step_id": "s-pw-dom",
            "action": "fill",
            "selector": "#opaque-field-99",
            "dom_attributes": {"type": "password", "autocomplete": "current-password"},
            "params": {"value": "MySecretPass"},
        },
        {
            "step_id": "s-csrf-hidden",
            "action": "fill",
            "selector": "#field-x",
            "dom_attributes": {"type": "hidden", "name": "csrf_token"},
            "params": {"value": "csrf-xyz"},
        },
        {
            "step_id": "s-nav",
            "action": "navigate",
            "selector": "https://portal.example/dashboard?access_token=tok_secret_999&tab=overview",
            "headers": {
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload12345.sig12345",
                "Cookie": "sessionid=abc123def456",
                "Accept": "text/html",
            },
            "cookies": [{"name": "sessionid", "value": "abc123def456"}],
            "params": {
                "url": "https://portal.example/dashboard?token=secret123",
                "auth_token": "sk-secret1234567890",
                "tab": "overview",
            },
        },
        {
            "step_id": "s-extract",
            "action": "extract",
            "selector": "[data-testid='metrics']",
            "params": {"fields": ["revenue", "orders"]},
        },
    ]

    candidate = sanitize_run_to_learned_action_candidate(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        origin="https://portal.example",
        intent="read_metrics",
        fingerprint=fp,
        steps=raw_run_steps,
        verified_run=True,
    )

    assert candidate.requires_reauthorization is True
    assert len(candidate.steps) == 2
    assert [s.action for s in candidate.steps] == ["navigate", "extract"]
    serialized = str(candidate.to_dict())
    for forbidden_secret in (
        "SuperSecretPassword123!",
        "MySecretPass",
        "csrf-xyz",
        "tok_secret_999",
        "eyJhbGciOiJIUzI1NiJ9",
        "abc123def456",
        "sk-secret1234567890",
        "secret123",
    ):
        assert forbidden_secret not in serialized

    # Default read-only allowlist rejects state-mutating actions like click/fill/purchase
    with pytest.raises(RecipeError, match="forbidden"):
        sanitize_run_to_learned_action_candidate(
            tenant_id="t1",
            owner_id="u1",
            workspace_id="w1",
            origin="https://portal.example",
            intent="mutate_filter",
            fingerprint=fp,
            steps=[{"action": "click", "selector": "#apply-btn"}],
            verified_run=True,
        )


@pytest.mark.asyncio
async def test_r11_verify_replay_authority_and_real_pg_persistence(pg_db_url: str) -> None:
    with connect(pg_db_url) as conn:
        prov = admin.provision_tenant(pg_db_url)
        tenant_id = str(prov["tenantId"])
        owner_id = str(prov["userId"])
        workspace_id = str(prov["workspaceId"])
        other_ws = str(secrets.token_hex(16))

        fp = DomFingerprint("https://shop.example", "/catalog", "dom-fp-v1", "aria-fp-v1", ("test_id:price",))
        candidate = sanitize_run_to_learned_action_candidate(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            origin="https://shop.example",
            intent="extract_catalog_prices",
            fingerprint=fp,
            steps=[
                {"step_id": "s1", "action": "navigate", "selector": "https://shop.example/catalog"},
                {"step_id": "s2", "action": "extract", "selector": "[data-testid='price']"},
            ],
            verified_run=True,
        )

        # Persist into real PostgreSQL 15 agent.learned_browser_actions and reload after simulated restart
        svc1 = BrowserSessionService.__new__(BrowserSessionService)
        svc1._learned_actions = LearnedBrowserActionEngine()
        action_id = svc1.save_learned_action_pg(
            conn,
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            workspace_id=workspace_id,
            origin=candidate.origin,
            action_name=candidate.intent,
            dom_fingerprint=candidate.dom_fingerprint,
            steps=[s.to_dict() for s in candidate.steps],
            preconditions=candidate.preconditions,
            postconditions=candidate.postconditions,
            aria_fingerprint=candidate.aria_fingerprint,
            landmarks=candidate.landmarks,
        )

        svc2 = BrowserSessionService.__new__(BrowserSessionService)
        svc2._learned_actions = LearnedBrowserActionEngine()
        loaded = svc2.load_learned_actions_pg(
            conn,
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            workspace_id=workspace_id,
            origin="https://shop.example",
            action_name="extract_catalog_prices",
        )
        assert len(loaded) == 1
        rec = loaded[0]
        assert rec.action_id == action_id
        assert rec.requires_reauthorization is True

        auth_calls: list[str] = []

        async def _allow_step(f: RunSessionFence, st: RecordedBrowserStep) -> bool:
            auth_calls.append(st.step_id)
            return True

        async def _deny_step(f: RunSessionFence, st: RecordedBrowserStep) -> bool:
            return False

        good_fence = RunSessionFence(
            run_id="run-1",
            session_id="sess-1",
            tenant_id=tenant_id,
            owner_id=owner_id,
            active=True,
            workspace_id=workspace_id,
        )

        # 1. Valid authority check passes and invokes per-step ToolGateway re-auth for every step
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=workspace_id,
            current_origin="https://shop.example",
            authorize_step=_allow_step,
        )
        assert ok is True
        assert reason == "authorized"
        assert details["stepsAuthorized"] == 2
        assert auth_calls == ["s1", "s2"]

        # 2. Inactive fence denied
        inactive_fence = RunSessionFence(
            run_id="run-1",
            session_id="sess-1",
            tenant_id=tenant_id,
            owner_id=owner_id,
            active=False,
            workspace_id=workspace_id,
        )
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=inactive_fence,
            current_workspace_id=workspace_id,
            current_origin="https://shop.example",
            authorize_step=_allow_step,
        )
        assert ok is False and reason == "REPLAY_AUTHORIZATION_DENIED"

        # 3. Wrong workspace denied
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=other_ws,
            current_origin="https://shop.example",
            authorize_step=_allow_step,
        )
        assert ok is False and details["denialReason"] == "workspace_mismatch"

        # 4. Wrong origin denied
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=workspace_id,
            current_origin="https://evil.example",
            authorize_step=_allow_step,
        )
        assert ok is False and details["denialReason"] == "origin_mismatch"

        # 5. Revoked action denied
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=workspace_id,
            current_origin="https://shop.example",
            authorize_step=_allow_step,
            revoked_action_ids={rec.action_id},
        )
        assert ok is False and details["denialReason"] == "action_revoked_or_inactive"

        # 6. Per-step ToolGateway denial blocks replay
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=workspace_id,
            current_origin="https://shop.example",
            authorize_step=_deny_step,
        )
        assert ok is False and details["denialReason"] == "step_authorization_denied"

        # 7. Expired action denied
        rec.expires_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        ok, reason, details = await verify_replay_authority(
            record=rec,
            fence=good_fence,
            current_workspace_id=workspace_id,
            current_origin="https://shop.example",
            authorize_step=_allow_step,
        )
        assert ok is False and details["denialReason"] == "action_expired"
        rec.expires_at = None

        # 8. Engine replay_action also rejects workspace mismatch on RunSessionFence
        eng = LearnedBrowserActionEngine()
        eng.register_record(rec)
        bad_ws_fence = RunSessionFence(
            run_id="run-2",
            session_id="sess-2",
            tenant_id=tenant_id,
            owner_id=owner_id,
            active=True,
            workspace_id=other_ws,
        )

        async def _exec(f: RunSessionFence, st: RecordedBrowserStep) -> dict[str, Any]:
            return {"ok": True}

        res = await eng.replay_action(
            action_id=rec.action_id,
            fence=bad_ws_fence,
            live_fingerprint=fp,
            authorize_step=_allow_step,
            execute_step=_exec,
        )
        assert res.status == "denied"
        assert res.reason == "REPLAY_AUTHORIZATION_DENIED"
