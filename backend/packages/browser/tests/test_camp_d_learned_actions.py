"""CAMP-D R11 (Learned Browser Actions) tests: real Playwright Chromium + local HTTP fixture server.

Covers SPEC-GAP-0036, LBA-001..014, SC-13:
  1. Recording real action sequences with secret/PII sanitization & FORBIDDEN_REPLAY_ACTIONS enforcement
  2. Persistence & simulated service restart recovery (new service/engine instance reading persisted rows)
  3. Validated replay with live re-authorization & postcondition verification
  4. Mandatory pre-replay re-authorization & approval denial (past success NEVER grants current auth)
  5. DOM mutation (v1 -> v2) drift detection & safe zero-blind-click fallback
  6. Postcondition failure detection & fallback
  7. PG audit-gap closure (`save_learned_action_pg` / `load_learned_actions_pg` / `replay_learned_action_pg`)
  8. `BrowserSessionExecutor` product wiring (record, restart reload, replay, drift fallback)
"""

from __future__ import annotations

import http.server
import json
import os
import threading
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from aiagent_browser.contracts import (
    Authority,
    BrowserError,
    BrowserNetworkPolicy,
    BrowserTarget,
    FixtureResponse,
)
from aiagent_browser.learned_actions import (
    FORBIDDEN_REPLAY_ACTIONS,
    ActionPostcondition,
    ActionPreconditions,
    LearnedBrowserActionEngine,
    RecipeError,
    RecordedBrowserStep,
    compute_structural_dom_fingerprint,
)
from aiagent_browser.service import BrowserSessionService
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_domain import uuid7

_CHROMIUM_BIN = (
    os.environ.get("AIAGENT_CHROMIUM_EXECUTABLE")
    or os.environ.get("AIAGENT_BROWSER_CHROMIUM_EXECUTABLE")
    or ("/usr/bin/chromium" if Path("/usr/bin/chromium").is_file() else None)
)


# ---------------------------------------------------------------------------
# Local HTTP Fixture Server with mutable v1 / v2 DOM
# ---------------------------------------------------------------------------


class _WorkbenchState:
    def __init__(self) -> None:
        self.dom_version: str = "v1"


class _LearnedFixtureHandler(http.server.BaseHTTPRequestHandler):
    state: _WorkbenchState

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/workbench":
            if self.state.dom_version == "v1":
                html = """<!doctype html>
<html>
<head><title>Catalog Workbench v1</title></head>
<body>
  <h1>Catalog Workbench</h1>
  <div id="controls">
    <label for="filter-input">Query</label>
    <input id="filter-input" name="query" type="text" data-testid="filter-input" />
    <label for="category-select">Category</label>
    <select id="category-select" name="category" data-testid="category-select">
      <option value="all">All</option>
      <option value="pro">Pro</option>
      <option value="starter">Starter</option>
    </select>
    <button id="apply-btn" type="button" data-testid="apply-btn"
      onclick="window.__clicks=(window.__clicks||0)+1;
               document.getElementById('result-status').textContent='APPLIED:'
                 +document.getElementById('filter-input').value+':'
                 +document.getElementById('category-select').value;
               document.getElementById('click-count').textContent='CLICKS:'+window.__clicks;">
      Apply Filter
    </button>
  </div>
  <p id="result-status">IDLE</p>
  <p id="click-count">CLICKS:0</p>
</body>
</html>"""
            else:
                # v2 mutated DOM: category select removed, button renamed & moved
                html = """<!doctype html>
<html>
<head><title>Catalog Workbench v2 Redesigned</title></head>
<body>
  <h1>Catalog Workbench v2</h1>
  <section id="v2-toolbar">
    <input id="search-v2" name="q" type="search" data-testid="search-v2" />
    <button id="apply-v2" type="button" data-testid="apply-v2"
      onclick="window.__clicks=(window.__clicks||0)+1;
               document.getElementById('click-count').textContent='CLICKS:'+window.__clicks;">
      Run Search v2
    </button>
  </section>
  <p id="result-status">V2_IDLE</p>
  <p id="click-count">CLICKS:0</p>
</body>
</html>"""
            self._send_html(200, html)
            return

        if path == "/commit":
            html = """<!doctype html>
<html>
<head><title>Checkout Approval Fixture</title></head>
<body>
  <h1>Checkout</h1>
  <button id="buy-btn" type="button" data-testid="confirm-purchase"
    onclick="document.getElementById('commit-status').textContent='PURCHASE_COMMITTED';">
    Confirm Purchase
  </button>
  <p id="commit-status">PENDING_APPROVAL</p>
</body>
</html>"""
            self._send_html(200, html)
            return

        self._send_html(404, "<html><body>Not Found</body></html>")


@pytest.fixture(scope="module")
def fixture_server() -> Iterator[tuple[str, _WorkbenchState]]:
    state = _WorkbenchState()

    class _BoundHandler(_LearnedFixtureHandler):
        pass

    _BoundHandler.state = state
    server = http.server.ThreadingHTTPServer(("127.0.0.3", 0), _BoundHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.3:{port}", state
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# In-memory PG-compatible store emulating agent.learned_browser_actions
# ---------------------------------------------------------------------------


class _FakePgCursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeLearnedActionsPgConn:
    """Emulates the canonical agent.learned_browser_actions PG table for restart-recovery tests."""

    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self.rows: list[dict[str, Any]] = rows if rows is not None else []

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakePgCursor:
        norm = " ".join(sql.split()).upper()
        if norm.startswith("SELECT COALESCE(COUNT(*), 0)"):
            tenant_id, owner_id, workspace_id, origin, action_name = params
            cnt = sum(
                1
                for r in self.rows
                if r["tenant_id"] == tenant_id
                and r["owner_user_id"] == owner_id
                and r["workspace_id"] == workspace_id
                and r["origin"] == origin
                and r["action_name"] == action_name
            )
            return _FakePgCursor([{"cnt": cnt}])

        if norm.startswith("INSERT INTO AGENT.LEARNED_BROWSER_ACTIONS"):
            tenant_id, action_id, owner_id, workspace_id, origin, action_name, dom_fp, steps_json, expires_at = params
            now = datetime.now(UTC).isoformat()
            self.rows.append(
                {
                    "id": action_id,
                    "tenant_id": tenant_id,
                    "owner_user_id": owner_id,
                    "workspace_id": workspace_id,
                    "origin": origin,
                    "action_name": action_name,
                    "dom_fingerprint": dom_fp,
                    "steps_json": json.loads(steps_json) if isinstance(steps_json, str) else steps_json,
                    "active": True,
                    "expires_at": expires_at,
                    "created_at": now,
                    "updated_at": now,
                }
            )
            return _FakePgCursor([])

        if norm.startswith("SELECT ID::TEXT AS ID") and "FROM AGENT.LEARNED_BROWSER_ACTIONS" in norm:
            # Filter by tenant_id, owner_user_id, workspace_id, and optional origin/action_name
            tenant_id, owner_id, workspace_id = params[0], params[1], params[2]
            idx = 3
            origin_filter = None
            action_filter = None
            if "AND ORIGIN = %S" in norm:
                origin_filter = params[idx]
                idx += 1
            if "AND ACTION_NAME = %S" in norm:
                action_filter = params[idx]
                idx += 1
            only_active = "ACTIVE = TRUE" in norm
            matched: list[dict[str, Any]] = []
            for r in reversed(self.rows):
                if r["tenant_id"] == tenant_id and r["owner_user_id"] == owner_id and r["workspace_id"] == workspace_id:
                    if only_active and not r["active"]:
                        continue
                    if origin_filter is not None and r["origin"] != origin_filter:
                        continue
                    if action_filter is not None and r["action_name"] != action_filter:
                        continue
                    expired = False
                    if r["expires_at"]:
                        exp_dt = datetime.fromisoformat(str(r["expires_at"]).replace("Z", "+00:00"))
                        expired = exp_dt <= datetime.now(UTC)
                    matched.append({**r, "expired": expired})
            if "LIMIT 1" in norm:
                matched = matched[:1]
            return _FakePgCursor(matched)

        raise AssertionError(f"Unexpected SQL in fake PG conn: {sql}")


class _FakeDb:
    def __init__(self, conn: _FakeLearnedActionsPgConn) -> None:
        self.conn = conn

    @contextmanager
    def tx(self) -> Iterator[_FakeLearnedActionsPgConn]:
        yield self.conn


# ---------------------------------------------------------------------------
# Test Ports for BrowserSessionService
# ---------------------------------------------------------------------------


class _ToggleAuthorityPort:
    def __init__(self, *, allowed: bool = True) -> None:
        self.allowed = allowed
        self.calls: list[str] = []

    async def authorize(self, authority: Authority, operation: str, session_id: str | None) -> None:
        self.calls.append(operation)
        if not self.allowed:
            raise BrowserError("AUTH_DENIED")


class _ToggleFencePort:
    def __init__(self, *, valid: bool = True) -> None:
        self.valid = valid
        self.registered: dict[str, Authority] = {}

    async def register(self, session_id: str, authority: Authority) -> None:
        self.registered[session_id] = authority

    async def check(self, session_id: str, authority: Authority, mode: str = "AGENT") -> None:
        del mode
        if not self.valid:
            raise BrowserError("FENCE_STALE")
        reg = self.registered.get(session_id)
        if reg is None or reg.lease_epoch != authority.lease_epoch:
            raise BrowserError("FENCE_STALE")

    async def advance(self, session_id: str, current: Authority, replacement: Authority, mode: str) -> None:
        self.registered[session_id] = replacement

    async def revoke(self, session_id: str, authority: Authority) -> None:
        self.registered.pop(session_id, None)


class _ToggleGatePort:
    def __init__(self, *, allowed: bool = True) -> None:
        self.allowed = allowed

    async def permit(self, authority: Authority, url: str) -> None:
        if not self.allowed:
            raise BrowserError("EGRESS_DENIED")


class _ToggleApprovalPort:
    def __init__(self, *, approved: bool = False) -> None:
        self.approved = approved
        self.calls: list[tuple[str, str]] = []

    async def approve(self, authority: Authority, session_id: str, target: BrowserTarget) -> None:
        self.calls.append((session_id, target.selector))
        if not self.approved:
            raise BrowserError("APPROVAL_REQUIRED")


class _HttpFixtureFetchPort:
    """Fetches real HTML from the local HTTP fixture server."""

    @staticmethod
    def _sync_get(url: str) -> FixtureResponse:
        import urllib.request

        with urllib.request.urlopen(url, timeout=5.0) as resp:  # noqa: S310
            html = resp.read().decode("utf-8", "replace")
            return FixtureResponse(status=int(resp.status), html=html)

    async def fetch(self, url: str) -> FixtureResponse:
        import asyncio

        return await asyncio.to_thread(self._sync_get, url)


class _NoopRedactor:
    def redact(self, text: str) -> str:
        return text


def _make_authority(
    *, lease_epoch: str = "1", owner_user_id: str = "11111111-1111-7111-8111-111111111111"
) -> Authority:
    return Authority(
        tenant_id="00000000-0000-7000-8000-000000000001",
        owner_user_id=owner_user_id,
        task_id="22222222-2222-7222-8222-222222222222",
        run_id="33333333-3333-7333-8333-333333333333",
        goal_revision="1",
        lease_epoch=lease_epoch,
    )


def _make_service(
    worker: PlaywrightBrowserWorker,
    *,
    authority_port: _ToggleAuthorityPort | None = None,
    fence_port: _ToggleFencePort | None = None,
    gate_port: _ToggleGatePort | None = None,
    approval_port: _ToggleApprovalPort | None = None,
    engine: LearnedBrowserActionEngine | None = None,
) -> BrowserSessionService:
    return BrowserSessionService(
        worker=worker,
        authority=authority_port or _ToggleAuthorityPort(),
        fence=fence_port or _ToggleFencePort(),
        fixture_gate=gate_port or _ToggleGatePort(),
        fixture=_HttpFixtureFetchPort(),
        redactor=_NoopRedactor(),
        new_id=uuid7,
        allowed_fixture_hosts=frozenset({"alpha.test"}),
        allowed_web_hosts=frozenset({"127.0.0.3"}),
        allow_https=False,
        allow_http_web=True,
        approval=approval_port,
        learned_actions=engine,
    )


def _make_live_policy(base_url: str) -> BrowserNetworkPolicy:
    return BrowserNetworkPolicy(
        js_policy="allowlist",
        js_allowed_origins=frozenset({base_url}),
        allowed_hosts=frozenset({"127.0.0.3"}),
        allow_https=False,
        allow_http=True,
        allow_private_addrs=frozenset({"127.0.0.3"}),
        allow_subresources=True,
    )


# ---------------------------------------------------------------------------
# 1. Unit Tests: Sanitization, FORBIDDEN_REPLAY_ACTIONS, Versioning, Audit Gap
# ---------------------------------------------------------------------------


def test_r11_sanitization_and_forbidden_replay_actions() -> None:
    engine = LearnedBrowserActionEngine()
    fp = compute_structural_dom_fingerprint(
        origin="https://shop.example",
        url_path="/catalog",
        elements=[{"tag": "input", "testId": "q", "inputType": "text"}, {"tag": "button", "testId": "go"}],
    )

    # All FORBIDDEN_REPLAY_ACTIONS are rejected by default
    for forbidden in ("purchase", "checkout", "submit", "delete", "login", "payment", "send"):
        assert forbidden in FORBIDDEN_REPLAY_ACTIONS
        with pytest.raises(RecipeError, match="forbidden"):
            engine.record_action(
                tenant_id="t1",
                owner_id="u1",
                origin="https://shop.example",
                intent=f"try_{forbidden}",
                fingerprint=fp,
                steps=[RecordedBrowserStep("s1", forbidden, "#btn", "browser.act")],
            )

    # Password / OTP / card selectors are strictly rejected
    with pytest.raises(RecipeError, match="sensitive input selector"):
        engine.record_action(
            tenant_id="t1",
            owner_id="u1",
            origin="https://shop.example",
            intent="bad_pw",
            fingerprint=fp,
            steps=[RecordedBrowserStep("s1", "fill", 'input[type="password"]', "browser.act", {"value": "hunter2"})],
        )

    # Secrets, cookies, auth tokens, and PII are stripped/redacted from recorded params
    rec_v1 = engine.record_action(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        origin="https://shop.example",
        intent="filter_catalog",
        fingerprint=fp,
        steps=[
            RecordedBrowserStep(
                step_id="s1",
                action="fill",
                selector="q",
                kind="test_id",
                required_capability="browser.act",
                params={
                    "value": "widgets user@example.com Bearer secret_tok_1234567890",
                    "password": "super-secret-password",
                    "cookie": "sessionid=abc123",
                    "authorization": "Bearer xyz",
                    "api_key": "sk-1234567890abcdef123456",
                },
            )
        ],
    )
    assert rec_v1.version == 1
    step_params = rec_v1.steps[0].params
    assert "password" not in step_params
    assert "cookie" not in step_params
    assert "authorization" not in step_params
    assert "api_key" not in step_params
    assert "user@example.com" not in step_params["value"]
    assert "secret_tok_1234567890" not in step_params["value"]
    assert "[REDACTED]" in step_params["value"]

    # Re-recording increments version monotonically
    rec_v2 = engine.record_action(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        origin="https://shop.example",
        intent="filter_catalog",
        fingerprint=fp,
        steps=[RecordedBrowserStep("s1", "click", "go", "browser.act", kind="test_id")],
    )
    assert rec_v2.version == 2


def test_r11_pg_audit_gap_closure_and_restart_persistence() -> None:
    conn = _FakeLearnedActionsPgConn()
    svc_before = BrowserSessionService.__new__(BrowserSessionService)
    tid = "00000000-0000-7000-8000-000000000001"
    uid = "11111111-1111-7111-8111-111111111111"
    wid = "44444444-4444-7444-8444-444444444444"

    # save_learned_action_pg now rejects FORBIDDEN_REPLAY_ACTIONS by default
    with pytest.raises(RecipeError, match="forbidden"):
        svc_before.save_learned_action_pg(
            conn,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            origin="https://shop.example",
            action_name="buy_now",
            dom_fingerprint="fp-1",
            steps=[{"op": "purchase", "selector": "#buy"}],
        )

    # Approval-gated external_commit action saved explicitly still CANNOT replay without live approval
    svc_before.save_learned_action_pg(
        conn,
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        origin="https://shop.example",
        action_name="commit_order",
        dom_fingerprint="fp-commit",
        steps=[{"op": "submit", "selector": "#confirm-order"}],
        allow_approval_gated=True,
    )

    # Simulate service restart with a brand-new service instance
    svc_after = BrowserSessionService.__new__(BrowserSessionService)
    denied = svc_after.replay_learned_action_pg(
        conn,
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        origin="https://shop.example",
        action_name="commit_order",
        current_dom_fingerprint="fp-commit",
        approval_granted=False,
    )
    assert denied["status"] == "REPLAY_AUTHORIZATION_DENIED"
    assert denied["steps"] == []

    # Per-step Gateway authorize_step denial also blocks replay cleanly
    svc_before.save_learned_action_pg(
        conn,
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        origin="https://shop.example",
        action_name="filter_items",
        dom_fingerprint="fp-filter",
        steps=[{"op": "click", "selector": "#filter-btn", "params": {"password": "leak", "token": "tok"}}],
    )
    # Verify persisted row stripped secrets
    saved_row = conn.rows[-1]
    assert "password" not in json.dumps(saved_row["steps_json"])
    assert "tok" not in json.dumps(saved_row["steps_json"])

    gw_denied = svc_after.replay_learned_action_pg(
        conn,
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        origin="https://shop.example",
        action_name="filter_items",
        current_dom_fingerprint="fp-filter",
        authorize_step=lambda _st: False,
    )
    assert gw_denied["status"] == "REPLAY_AUTHORIZATION_DENIED"

    # Postcondition failure triggers POSTCONDITION_FAILED + fallbackRequired
    post_fail = svc_after.replay_learned_action_pg(
        conn,
        tenant_id=tid,
        owner_user_id=uid,
        workspace_id=wid,
        origin="https://shop.example",
        action_name="filter_items",
        current_dom_fingerprint="fp-filter",
        authorize_step=lambda _st: True,
        execute_step=lambda st: {"executed": st.action},
        postcondition_check=lambda _outs: False,
    )
    assert post_fail["status"] == "POSTCONDITION_FAILED"
    assert post_fail["fallbackRequired"] is True


# ---------------------------------------------------------------------------
# 2. Real Playwright Chromium E2E: Record -> Restart -> Replay -> Auth Deny -> Drift Fallback
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r11_real_chromium_record_restart_replay_auth_deny_and_dom_drift(
    fixture_server: tuple[str, _WorkbenchState],
) -> None:
    if not _CHROMIUM_BIN:
        pytest.skip("Chromium executable not available")

    base_url, srv_state = fixture_server
    srv_state.dom_version = "v1"
    pg_conn = _FakeLearnedActionsPgConn()
    wid = "44444444-4444-7444-8444-444444444444"
    policy = _make_live_policy(base_url)

    worker = PlaywrightBrowserWorker(executable_path=_CHROMIUM_BIN)
    try:
        # ---- STEP 1: Record a real action sequence on v1 DOM (with secret sanitization) ----
        auth_v1 = _make_authority(lease_epoch="1")
        svc1 = _make_service(worker)
        sess1 = await svc1.create(auth_v1)
        # Re-start worker context with JS allowlisted for our local fixture server so onclick runs
        await worker.close(sess1.session_id)
        await worker.start(sess1.session_id, allow_js=True, network_policy=policy)
        await worker.navigate_live(sess1.session_id, f"{base_url}/workbench", wait_until="load")
        svc1._entries[sess1.session_id].current_url = f"{base_url}/workbench"

        fp_v1 = await svc1.compute_live_dom_fingerprint(sess1.session_id, auth_v1)
        assert len(fp_v1.dom_hash) == 64
        assert "test_id:filter-input" in fp_v1.landmarks
        assert "test_id:category-select" in fp_v1.landmarks
        assert "test_id:apply-btn" in fp_v1.landmarks

        recorded_steps: list[dict[str, Any]] = [
            {
                "step_id": "s1",
                "action": "fill",
                "kind": "test_id",
                "selector": "filter-input",
                "params": {
                    "value": "widgets",
                    "allowLiteralValue": True,
                    "password": "MUST_NOT_BE_PERSISTED",
                    "cookie": "sid=SECRET_COOKIE",
                    "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
                },
            },
            {
                "step_id": "s2",
                "action": "select",
                "kind": "test_id",
                "selector": "category-select",
                "params": {"value": "pro"},
            },
            {
                "step_id": "s3",
                "action": "click",
                "kind": "test_id",
                "selector": "apply-btn",
            },
        ]
        action_id = svc1.save_learned_action_pg(
            pg_conn,
            tenant_id=auth_v1.tenant_id,
            owner_user_id=auth_v1.owner_user_id,
            workspace_id=wid,
            origin=fp_v1.origin,
            action_name="apply_catalog_filter",
            dom_fingerprint=fp_v1.dom_hash,
            aria_fingerprint=fp_v1.aria_hash,
            landmarks=fp_v1.landmarks,
            steps=recorded_steps,
            preconditions=ActionPreconditions(
                origin=fp_v1.origin,
                url_path_pattern="/workbench",
                required_landmarks=("test_id:filter-input", "test_id:category-select", "test_id:apply-btn"),
            ),
            postconditions=ActionPostcondition(
                required_text_substrings=("APPLIED:widgets:pro",),
                forbidden_text_substrings=("V2_IDLE",),
            ),
        )
        assert action_id
        # Verify persisted DB payload has zero leaked secrets
        persisted_blob = json.dumps(pg_conn.rows[-1])
        assert "MUST_NOT_BE_PERSISTED" not in persisted_blob
        assert "SECRET_COOKIE" not in persisted_blob
        assert "eyJhbGciOiJIUzI1NiJ9" not in persisted_blob
        await svc1.close(sess1.session_id, auth_v1)

        # ---- STEP 2: Simulate service restart -> new service & engine read persisted record ----
        auth_port2 = _ToggleAuthorityPort(allowed=True)
        fence_port2 = _ToggleFencePort(valid=True)
        gate_port2 = _ToggleGatePort(allowed=True)
        svc2 = _make_service(
            worker,
            authority_port=auth_port2,
            fence_port=fence_port2,
            gate_port=gate_port2,
            engine=LearnedBrowserActionEngine(),  # fresh empty engine after restart
        )
        loaded = svc2.load_learned_actions_pg(
            pg_conn,
            tenant_id=auth_v1.tenant_id,
            owner_user_id=auth_v1.owner_user_id,
            workspace_id=wid,
            origin=fp_v1.origin,
            action_name="apply_catalog_filter",
        )
        assert len(loaded) == 1
        persisted_record = loaded[0]
        assert persisted_record.action_id == action_id
        assert persisted_record.version == 1

        # ---- STEP 3: Replay with valid current authorization -> succeeds & verifies postcondition ----
        auth_v2 = _make_authority(lease_epoch="2")
        sess2 = await svc2.create(auth_v2)
        await worker.close(sess2.session_id)
        await worker.start(sess2.session_id, allow_js=True, network_policy=policy)
        await worker.navigate_live(sess2.session_id, f"{base_url}/workbench", wait_until="load")
        svc2._entries[sess2.session_id].current_url = f"{base_url}/workbench"

        ok_result = await svc2.replay_learned_action(sess2.session_id, auth_v2, record=persisted_record)
        assert ok_result.status == "replayed"
        assert ok_result.reason == "replayed_ok"
        assert ok_result.steps_executed == 3
        assert ok_result.postcondition_verified is True
        assert ok_result.fallback_recommended is False
        obs_after = await svc2.observe(sess2.session_id, auth_v2)
        assert "APPLIED:widgets:pro" in obs_after.text
        assert "CLICKS:1" in obs_after.text

        # ---- STEP 4: Replay when current authorization / fence / egress / takeover is denied -> REJECTED ----
        # 4a. AuthorityPort revoked
        auth_port2.allowed = False
        denied_auth = await svc2.replay_learned_action(sess2.session_id, auth_v2, record=persisted_record)
        assert denied_auth.status == "denied"
        assert denied_auth.reason == "REPLAY_AUTHORIZATION_DENIED"
        assert denied_auth.steps_executed == 0
        auth_port2.allowed = True

        # 4b. Fence lease epoch stale
        fence_port2.valid = False
        denied_fence = await svc2.replay_learned_action(sess2.session_id, auth_v2, record=persisted_record)
        assert denied_fence.status == "denied"
        assert denied_fence.reason == "REPLAY_AUTHORIZATION_DENIED"
        assert denied_fence.steps_executed == 0
        fence_port2.valid = True

        # 4c. Sentinel / Egress origin policy revoked
        gate_port2.allowed = False
        denied_egress = await svc2.replay_learned_action(sess2.session_id, auth_v2, record=persisted_record)
        assert denied_egress.status == "denied"
        assert denied_egress.reason == "REPLAY_AUTHORIZATION_DENIED"
        assert denied_egress.steps_executed == 0
        gate_port2.allowed = True

        # Verify click count is STILL 1 (zero clicks happened during denied replays!)
        obs_still = await svc2.observe(sess2.session_id, auth_v2)
        assert "CLICKS:1" in obs_still.text

        # ---- STEP 5: Mutate fixture DOM to v2 -> drift detected -> safe fallback with ZERO blind clicks ----
        srv_state.dom_version = "v2"
        await worker.navigate_live(sess2.session_id, f"{base_url}/workbench", wait_until="load")
        svc2._entries[sess2.session_id].current_url = f"{base_url}/workbench"

        drift_result = await svc2.replay_learned_action(sess2.session_id, auth_v2, record=persisted_record)
        assert drift_result.status == "fallback_required"
        assert drift_result.reason == "dom_drift_detected"
        assert drift_result.fallback_recommended is True
        assert drift_result.steps_executed == 0
        assert drift_result.postcondition_verified is False

        # Confirm zero blind clicks executed on v2 page
        obs_v2 = await svc2.observe(sess2.session_id, auth_v2)
        assert "V2_IDLE" in obs_v2.text
        assert "CLICKS:0" in obs_v2.text

        await svc2.close(sess2.session_id, auth_v2)
    finally:
        srv_state.dom_version = "v1"
        await worker.shutdown()


@pytest.mark.asyncio
async def test_r11_real_chromium_approval_gated_external_commit_and_postcondition_failure(
    fixture_server: tuple[str, _WorkbenchState],
) -> None:
    if not _CHROMIUM_BIN:
        pytest.skip("Chromium executable not available")

    base_url, srv_state = fixture_server
    srv_state.dom_version = "v1"
    policy = _make_live_policy(base_url)
    worker = PlaywrightBrowserWorker(executable_path=_CHROMIUM_BIN)
    approval_port = _ToggleApprovalPort(approved=False)

    try:
        auth = _make_authority(lease_epoch="1")
        svc = _make_service(worker, approval_port=approval_port)
        sess = await svc.create(auth)
        await worker.close(sess.session_id)
        await worker.start(sess.session_id, allow_js=True, network_policy=policy)
        await worker.navigate_live(sess.session_id, f"{base_url}/commit", wait_until="load")
        svc._entries[sess.session_id].current_url = f"{base_url}/commit"

        fp_commit = await svc.compute_live_dom_fingerprint(sess.session_id, auth)
        rec_commit = svc.learned_actions.record_action(
            tenant_id=auth.tenant_id,
            owner_id=auth.owner_user_id,
            origin=fp_commit.origin,
            intent="confirm_purchase_flow",
            fingerprint=fp_commit,
            steps=[
                RecordedBrowserStep(
                    step_id="buy-1",
                    action="click",
                    kind="test_id",
                    selector="confirm-purchase",
                    role_name="Confirm Purchase",
                    required_capability="browser.commit",
                )
            ],
            postconditions=ActionPostcondition(required_text_substrings=("PURCHASE_COMMITTED",)),
            allow_approval_gated=True,
        )
        assert rec_commit.side_effect_class == "external_commit"
        assert rec_commit.requires_approval is True

        # Without fresh live approval -> REPLAY_AUTHORIZATION_DENIED (zero execution!)
        denied = await svc.replay_learned_action(sess.session_id, auth, record=rec_commit)
        assert denied.status == "denied"
        assert denied.reason == "REPLAY_AUTHORIZATION_DENIED"
        assert denied.steps_executed == 0
        obs_pending = await svc.observe(sess.session_id, auth)
        assert "PENDING_APPROVAL" in obs_pending.text

        # With fresh live approval -> succeeds and verifies postcondition
        approval_port.approved = True
        approved = await svc.replay_learned_action(sess.session_id, auth, record=rec_commit)
        assert approved.status == "replayed"
        assert approved.steps_executed == 1
        assert approved.postcondition_verified is True
        obs_committed = await svc.observe(sess.session_id, auth)
        assert "PURCHASE_COMMITTED" in obs_committed.text

        # Postcondition failure test: expected substring never appears -> fallback_required
        rec_bad_post = svc.learned_actions.record_action(
            tenant_id=auth.tenant_id,
            owner_id=auth.owner_user_id,
            origin=fp_commit.origin,
            intent="bad_postcondition_flow",
            fingerprint=fp_commit,
            steps=[RecordedBrowserStep("obs-1", "observe", "", "browser.read")],
            postconditions=ActionPostcondition(required_text_substrings=("IMPOSSIBLE_POSTCONDITION_TOKEN",)),
        )
        post_fail = await svc.replay_learned_action(sess.session_id, auth, record=rec_bad_post)
        assert post_fail.status == "fallback_required"
        assert post_fail.reason == "postcondition_failed"
        assert post_fail.postcondition_verified is False
        assert post_fail.fallback_recommended is True

        await svc.close(sess.session_id, auth)
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_r11_browser_session_executor_wiring_end_to_end(
    fixture_server: tuple[str, _WorkbenchState],
) -> None:
    """Verify BrowserSessionExecutor wires record, restart reload, live replay, and drift fallback."""
    if not _CHROMIUM_BIN:
        pytest.skip("Chromium executable not available")

    from aiagent_gateways.browser_executor import BrowserSessionExecutor

    base_url, srv_state = fixture_server
    srv_state.dom_version = "v1"
    pg_conn = _FakeLearnedActionsPgConn()
    fake_db = _FakeDb(pg_conn)
    wid = "44444444-4444-7444-8444-444444444444"
    policy = _make_live_policy(base_url)

    worker = PlaywrightBrowserWorker(executable_path=_CHROMIUM_BIN)
    exec1 = BrowserSessionExecutor(
        fake_db,  # type: ignore[arg-type]
        allowed_web_hosts=frozenset({"127.0.0.3"}),
        allow_https=False,
        allow_http_web=True,
        allow_private_addrs=frozenset({"127.0.0.3"}),
        worker=worker,
        network_policy=policy,
    )
    # Replace DB-backed authority/fence/persist with deterministic test ports for local Chromium verification
    auth_port = _ToggleAuthorityPort(allowed=True)
    fence_port = _ToggleFencePort(valid=True)
    exec1._service._authority = auth_port
    exec1._service._fence = fence_port
    exec1._fence = fence_port  # type: ignore[assignment]

    async def _noop_sync(_sid: str, _auth: Authority) -> None:
        return None

    async def _noop_persist(_sid: str, _auth: Authority, _txt: str, _trunc: bool) -> None:
        return None

    exec1._sync_takeover_resume_if_needed = _noop_sync  # type: ignore[method-assign,assignment]
    exec1._persist_session_state = _noop_persist  # type: ignore[method-assign,assignment]

    try:
        auth = _make_authority(lease_epoch="1")
        sess = await exec1._on_persistent_loop(exec1._service.create(auth))

        async def _load_workbench(sid: str) -> None:
            await worker.close(sid)
            await worker.start(sid, allow_js=True, network_policy=policy)
            await worker.navigate_live(sid, f"{base_url}/workbench", wait_until="load")
            exec1._service._entries[sid].current_url = f"{base_url}/workbench"

        await exec1._on_persistent_loop(_load_workbench(sess.session_id))

        # Record via BrowserSessionExecutor
        rec = await exec1.record_learned_action(
            sess.session_id,
            auth,
            workspace_id=wid,
            intent="executor_filter",
            steps=[
                {
                    "action": "fill",
                    "kind": "test_id",
                    "selector": "filter-input",
                    "params": {"value": "gadgets", "allowLiteralValue": True},
                },
                {"action": "select", "kind": "test_id", "selector": "category-select", "params": {"value": "starter"}},
                {"action": "click", "kind": "test_id", "selector": "apply-btn"},
            ],
            postconditions=ActionPostcondition(required_text_substrings=("APPLIED:gadgets:starter",)),
            persist_pg=True,
        )
        assert rec.version == 1
        assert len(pg_conn.rows) == 1

        # Reload from PG on fresh engine state (simulating restart) and replay via BrowserSessionExecutor
        exec1._service._learned_actions = LearnedBrowserActionEngine()
        reloaded = exec1.load_learned_actions(
            tenant_id=auth.tenant_id,
            owner_user_id=auth.owner_user_id,
            workspace_id=wid,
            origin=rec.origin,
            action_name="executor_filter",
        )
        assert len(reloaded) == 1

        rep = await exec1.replay_learned_action(
            sess.session_id,
            auth,
            workspace_id=wid,
            intent="executor_filter",
            load_from_pg=True,
        )
        assert rep.status == "replayed"
        assert rep.steps_executed == 3
        assert rep.postcondition_verified is True

        # Mutate to v2 -> executor detects drift and returns safe fallback_required
        srv_state.dom_version = "v2"
        await exec1._on_persistent_loop(_load_workbench(sess.session_id))
        drift = await exec1.replay_learned_action(
            sess.session_id,
            auth,
            workspace_id=wid,
            intent="executor_filter",
            load_from_pg=True,
        )
        assert drift.status == "fallback_required"
        assert drift.reason == "dom_drift_detected"
        assert drift.steps_executed == 0
        assert drift.fallback_recommended is True
    finally:
        srv_state.dom_version = "v1"
        exec1.close()


def test_r14_learned_actions_security_hardening() -> None:
    """R14 remediation: camelCase/underscore sensitive selectors, default fill redaction, fail-closed malformed expires_at."""
    import asyncio

    from aiagent_browser.learned_actions import DomFingerprint, RunSessionFence, is_sensitive_selector

    for sel in ("#user_password", "#userPassword", "input[name=api_key]", "#cardNumber", "#otpCode"):
        assert is_sensitive_selector(sel), f"expected sensitive selector: {sel}"

    engine = LearnedBrowserActionEngine()
    fp = DomFingerprint(
        origin="https://shop.example",
        url_pattern="/search",
        dom_hash="h1",
        aria_hash="a1",
        landmarks=(),
    )
    with pytest.raises(RecipeError, match="sensitive input selector"):
        engine.record_action(
            tenant_id="t1",
            owner_id="u1",
            origin="https://shop.example",
            intent="bad_camel_pw",
            fingerprint=fp,
            steps=[RecordedBrowserStep("s1", "fill", "#userPassword", "browser.act", {"value": "secret"})],
        )

    # Default fill step without allowLiteralValue redacts plaintext value before persistence
    rec = engine.record_action(
        tenant_id="t1",
        owner_id="u1",
        origin="https://shop.example",
        intent="default_fill_redacted",
        fingerprint=fp,
        steps=[RecordedBrowserStep("s1", "fill", "#search-box", "browser.act", {"value": "my-private-note"})],
    )
    assert rec.steps[0].to_dict()["params"]["value"] == "[REDACTED]"

    # Malformed expires_at fails closed
    rec.expires_at = "not-an-iso-timestamp"
    fence = RunSessionFence(tenant_id="t1", owner_id="u1", run_id="r1", session_id="s1", lease_epoch="1", active=True)

    async def _run() -> Any:
        return await engine.replay_action(
            action_id=rec.action_id,
            fence=fence,
            live_fingerprint=fp,
            authorize_step=lambda _f, _s: asyncio.sleep(0, result=True),
            execute_step=lambda _s: asyncio.sleep(0),
        )

    res = asyncio.run(_run())
    assert res.status == "fallback_required"
    assert res.reason == "recipe_expiry_invalid"
