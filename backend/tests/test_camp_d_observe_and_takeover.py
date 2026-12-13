"""CAMP-D Wave D3 tests for R9 (Browser Live Observation) and R10 (Human Takeover & Login Handoff)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiagent_api.browser_observe_routes import (
    BrowserObserveHub,
    ObserveAdmissionSnapshot,
    build_browser_observe_router,
)
from aiagent_browser import (
    FrameProducerConfig,
    LiveObservationManager,
    PrivacyGate,
    PrivacyInspection,
    RawCaptureResult,
    State,
    TabSummary,
    browser_live_observe_availability_decision,
    safe_origin_of,
)
from aiagent_browser.live_observe import evaluate_browser_live_observe_production_gates
from aiagent_browser.takeover_controller import (
    CAPSOLVER_POLICY_REASON,
    TakeoverError,
    TakeoverHandoffManager,
    TakeoverInputEvent,
    classify_challenge_route,
    evaluate_capsolver_policy,
    scrub_takeover_audit_payload,
)
from aiagent_domain import uuid7
from fastapi import FastAPI
from fastapi.testclient import TestClient


class _MinimalWorker:
    """In-memory volatile worker with zero disk persistence and zero CDP exposure."""

    def __init__(self) -> None:
        self.tabs: dict[str, dict[str, dict[str, Any]]] = {}
        self.active_tab: dict[str, str] = {}

    async def start(self, session_id: str, *, url: str = "https://app.example.com/dashboard") -> None:
        self.tabs[session_id] = {
            "tab-1": {
                "url": url,
                "title": "Dashboard",
                "page_generation": 1,
                "frame_count": 1,
            }
        }
        self.active_tab[session_id] = "tab-1"

    async def list_tabs(self, session_id: str) -> list[TabSummary]:
        act = self.active_tab[session_id]
        return [
            TabSummary(
                tab_id=tid,
                title=t["title"],
                safe_origin=safe_origin_of(t["url"]),
                active=(tid == act),
                page_generation=t["page_generation"],
            )
            for tid, t in self.tabs[session_id].items()
        ]

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary:
        self.active_tab[session_id] = tab_id
        t = self.tabs[session_id][tab_id]
        t["page_generation"] += 1
        return TabSummary(
            tab_id=tab_id,
            title=t["title"],
            safe_origin=safe_origin_of(t["url"]),
            active=True,
            page_generation=t["page_generation"],
        )

    async def inspect_privacy(self, session_id: str, tab_id: str | None = None) -> PrivacyInspection:
        tid = tab_id or self.active_tab[session_id]
        t = self.tabs[session_id][tid]
        sig = hashlib.sha256(f"{t['url']}|{t['page_generation']}".encode()).hexdigest()
        return PrivacyInspection(
            allowed=True,
            reason=None,
            tab_id=tid,
            page_generation=t["page_generation"],
            frame_count=t["frame_count"],
            dom_signature=sig,
            safe_origin=safe_origin_of(t["url"]),
            url=t["url"],
        )

    async def capture_frame(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format: str = "jpeg",
        quality: int = 70,
        max_width: int = 1280,
        max_height: int = 720,
        max_bytes: int = 512 * 1024,
        skip_if_busy: bool = True,
    ) -> RawCaptureResult | None:
        del image_format, quality, max_bytes, skip_if_busy
        tid = tab_id or self.active_tab[session_id]
        t = self.tabs[session_id][tid]
        return RawCaptureResult(
            data=b"\xff\xd8\xff\xe0VOLATILE-FRAME",
            width=min(640, max_width),
            height=min(360, max_height),
            mime_type="image/jpeg",
            tab_id=tid,
            page_generation=t["page_generation"],
        )


def _valid_prod_env() -> dict[str, str]:
    return {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED": "1",
        "AIAGENT_BROWSER_SANDBOX_ENFORCED": "1",
        "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:3128",
        "AIAGENT_API_TOOL_GATEWAY_RPC_KEY": "ab" * 32,
        "AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS": "https://app.example.com",
    }


# ---------------------------------------------------------------------------
# R9: Production Gates & Live Observation
# ---------------------------------------------------------------------------


def test_r9_production_gates_fail_closed_on_missing_or_weak_prereqs(tmp_path: Path) -> None:
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env={})
    assert not allowed
    assert reason == "BROWSER_LIVE_OBSERVE_DISABLED"
    assert set(unmet) == {
        "live_observe_enabled",
        "egress_proxy_configured",
        "tool_gateway_rpc_key_valid",
        "allowed_origins_configured",
    }

    # Sandbox explicitly disabled -> fail closed even if all other gates are present
    env = _valid_prod_env()
    env["AIAGENT_BROWSER_SANDBOX_ENFORCED"] = "false"
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env=env)
    assert not allowed
    assert reason == "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED"
    assert unmet == ("browser_sandbox_enforced",)

    # Missing egress proxy -> fail closed
    env = _valid_prod_env()
    env.pop("AIAGENT_EGRESS_PROXY")
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env=env)
    assert not allowed
    assert unmet == ("egress_proxy_configured",)

    # Short / non-hex RPC key -> fail closed
    env = _valid_prod_env()
    env["AIAGENT_API_TOOL_GATEWAY_RPC_KEY"] = "deadbeef"
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env=env)
    assert not allowed
    assert unmet == ("tool_gateway_rpc_key_valid",)

    # Wildcard '*' allowed origins -> fail closed
    env = _valid_prod_env()
    env["AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS"] = "*"
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env=env)
    assert not allowed
    assert unmet == ("allowed_origins_configured",)

    # *_FILE RPC key + explicit session origin policy -> allowed
    key_file = tmp_path / "rpc.key"
    key_file.write_text("cd" * 32 + "\n", encoding="utf-8")
    env = _valid_prod_env()
    env.pop("AIAGENT_API_TOOL_GATEWAY_RPC_KEY")
    env["AIAGENT_API_TOOL_GATEWAY_RPC_KEY_FILE"] = str(key_file)
    env.pop("AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS")
    env["AIAGENT_BROWSER_LIVE_OBSERVE_ORIGIN_POLICY"] = "session_origin"
    allowed, reason, unmet = evaluate_browser_live_observe_production_gates(env=env)
    assert allowed
    assert reason == "OK"
    assert unmet == ()


def test_r9_availability_decision_delegates_to_production_gates() -> None:
    # Unsatisfied production env -> fail closed
    ok, reason = browser_live_observe_availability_decision(
        profile="production",
        env={"AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED": "1"},
    )
    assert not ok
    assert reason == "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED"

    # Satisfied production env -> allowed
    ok, reason = browser_live_observe_availability_decision(
        profile="production",
        env=_valid_prod_env(),
    )
    assert ok
    assert reason == "OK"


@pytest.mark.asyncio
async def test_r9_production_router_fails_closed_then_allows_when_gates_satisfied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sid = uuid7()
    worker = _MinimalWorker()
    await worker.start(sid)
    gate = PrivacyGate(allowed_origins=frozenset({"https://app.example.com"}))
    mgr = LiveObservationManager(worker=worker, privacy_gate=gate, config=FrameProducerConfig(max_queue_size=2))
    mgr.attach_session(sid, state=State.ACTIVE, mode="AGENT")

    snap = ObserveAdmissionSnapshot(
        tenant_id="t-1",
        owner_user_id="u-1",
        workspace_id="ws-1",
        task_id=uuid7(),
        run_id=uuid7(),
        session_id=sid,
        state="ACTIVE",
        mode="AGENT",
        session_generation=1,
        lease_epoch="1",
        restore_incarnation="inc-1",
        current_incarnation="inc-1",
        lease_alive=True,
        task_active=True,
        scope_active=True,
    )

    async def _lookup(tenant_id: str, owner_user_id: str, session_id: str) -> ObserveAdmissionSnapshot | None:
        if (tenant_id, owner_user_id, session_id) == ("t-1", "u-1", sid):
            return snap
        return None

    hub = BrowserObserveHub(manager=mgr, admission_lookup=_lookup, require_ws_origin=True)
    app = FastAPI()
    app.include_router(
        build_browser_observe_router(
            get_db=lambda: None,
            scope_dep=lambda: SimpleNamespace(tenant_id="t-1", user_id="u-1", workspace_id="ws-1"),
            hub=hub,
            profile="production",
        )
    )

    # Clear production gates -> must return 503
    for var in (
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED",
        "AIAGENT_BROWSER_SANDBOX_ENFORCED",
        "AIAGENT_EGRESS_PROXY",
        "AIAGENT_API_TOOL_GATEWAY_RPC_KEY",
        "AIAGENT_API_TOOL_RPC_KEY",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ORIGIN_POLICY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", "1")

    with TestClient(app) as client:
        assert client.get(f"/v1/browser/sessions/{sid}/live-observation").status_code == 503

        # Satisfy all concrete production isolation + RPC + egress + origin gates
        for k, v in _valid_prod_env().items():
            monkeypatch.setenv(k, v)

        r_status = client.get(f"/v1/browser/sessions/{sid}/live-observation")
        assert r_status.status_code == 200
        body = r_status.json()
        assert body["observationAvailable"] is True
        assert body["observeOnly"] is True

        r_create = client.post(f"/v1/browser/sessions/{sid}/observations", json={})
        assert r_create.status_code == 201
        created = r_create.json()
        assert created["observeOnly"] is True
        assert created["wsPath"].endswith("/frames")

    await mgr.shutdown()


# ---------------------------------------------------------------------------
# R10: One-time Handoff Tickets, Exclusive Lease, Input Forwarding, Masking
# ---------------------------------------------------------------------------


def test_r10_one_time_ticket_lifecycle_replay_expiry_revocation_and_cross_tenant() -> None:
    now = [1_700_000_000.0]
    mgr = TakeoverHandoffManager(default_ticket_ttl_s=120, max_ticket_ttl_s=300, clock=lambda: now[0])
    sid = uuid7()

    # Invalid TTL > 300s rejected
    with pytest.raises(TakeoverError) as exc_ttl:
        mgr.issue_ticket(tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid, ttl_seconds=301)
    assert exc_ttl.value.code == "INVALID_TICKET_TTL"

    rec, raw_ticket = mgr.issue_ticket(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        session_id=sid,
        reason="NEEDS_LOGIN",
    )
    assert len(raw_ticket) >= 32
    assert rec.ticket_hash == hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()
    # Plaintext ticket must NEVER appear in record projection or audit log
    assert raw_ticket not in str(rec.to_safe_dict())
    assert raw_ticket not in str(mgr.audit_log(sid))

    # Cross-tenant / cross-owner / cross-workspace / cross-session rejected
    for bad_t, bad_u, bad_w, bad_s in (
        ("t2", "u1", "w1", sid),
        ("t1", "u2", "w1", sid),
        ("t1", "u1", "w2", sid),
        ("t1", "u1", "w1", uuid7()),
    ):
        with pytest.raises(TakeoverError) as exc_owner:
            mgr.redeem_ticket(
                raw_ticket=raw_ticket,
                tenant_id=bad_t,
                owner_id=bad_u,
                workspace_id=bad_w,
                session_id=bad_s,
            )
        assert exc_owner.value.code == "TICKET_OWNER_MISMATCH"

    # Valid redemption acquires exclusive lease and pauses Agent
    lease = mgr.redeem_ticket(raw_ticket=raw_ticket, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert lease.agent_paused is True
    assert mgr.is_agent_paused(sid) is True

    # Agent action blocked while takeover lease is active
    with pytest.raises(TakeoverError) as exc_agent:
        mgr.assert_agent_allowed(sid)
    assert exc_agent.value.code == "AGENT_PAUSED_FOR_TAKEOVER"

    # Replay of same ticket rejected
    with pytest.raises(TakeoverError) as exc_replay:
        mgr.redeem_ticket(raw_ticket=raw_ticket, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert exc_replay.value.code == "TICKET_REPLAYED"

    # Concurrent takeover attempt with a second fresh ticket denied while lease is held
    _, raw_ticket_2 = mgr.issue_ticket(tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    with pytest.raises(TakeoverError) as exc_conc:
        mgr.redeem_ticket(raw_ticket=raw_ticket_2, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert exc_conc.value.code == "CONCURRENT_TAKEOVER_DENIED"

    # Explicit ticket revocation
    rec_rev, raw_rev = mgr.issue_ticket(tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert mgr.revoke_ticket(rec_rev.ticket_id, reason="USER_CANCELLED") is True
    with pytest.raises(TakeoverError) as exc_rev:
        mgr.redeem_ticket(raw_ticket=raw_rev, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert exc_rev.value.code == "TICKET_REVOKED"

    # Ticket expiration
    _, raw_exp = mgr.issue_ticket(tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid, ttl_seconds=30)
    now[0] += 31.0
    with pytest.raises(TakeoverError) as exc_exp:
        mgr.redeem_ticket(raw_ticket=raw_exp, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    assert exc_exp.value.code == "TICKET_EXPIRED"


def test_r10_human_input_forwarding_credential_masking_and_handback() -> None:
    mgr = TakeoverHandoffManager(max_inputs_per_lease=10)
    sid = uuid7()
    _, raw_ticket = mgr.issue_ticket(tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)
    lease = mgr.redeem_ticket(raw_ticket=raw_ticket, tenant_id="t1", owner_id="u1", workspace_id="w1", session_id=sid)

    received: list[TakeoverInputEvent] = []

    def _sink(target_sid: str, evt: TakeoverInputEvent) -> None:
        assert target_sid == sid
        received.append(evt)

    secret_pw = "MyUltraSecretPassword!2026"
    secret_cookie = "sessionid=secret_cookie_value_999"
    events = [
        TakeoverInputEvent(kind="navigate", url="https://idp.example.com/login?token=secret123"),
        TakeoverInputEvent(kind="click", x=120.0, y=240.0, selector="#password"),
        TakeoverInputEvent(kind="type", selector="#password", text=secret_pw, sensitive=True),
        TakeoverInputEvent(kind="key", key="Enter"),
        TakeoverInputEvent(kind="scroll", delta_y=200),
        TakeoverInputEvent(kind="submit", selector="form#login"),
    ]
    for ev in events:
        res = mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id="t1",
            owner_id="u1",
            workspace_id="w1",
            session_id=sid,
            event=ev,
            sink=_sink,
        )
        assert res["accepted"] is True
        assert secret_pw not in str(res)

    assert len(received) == 6
    # Verify forbidden javascript: navigation is blocked
    with pytest.raises(TakeoverError) as exc_scheme:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id="t1",
            owner_id="u1",
            workspace_id="w1",
            session_id=sid,
            event=TakeoverInputEvent(kind="navigate", url="javascript:alert(1)"),
        )
    assert exc_scheme.value.code == "FORBIDDEN_NAVIGATION_SCHEME"

    # Audit log must never leak password, query token, or raw ticket
    audit_dump = str(mgr.audit_log(sid))
    assert secret_pw not in audit_dump
    assert "secret123" not in audit_dump
    assert raw_ticket not in audit_dump

    # Scrub helper redacts credentials/cookies
    scrubbed = scrub_takeover_audit_payload(
        {"password": secret_pw, "cookie": secret_cookie, "note": "Bearer tok_abc123", "safe": "ok"}
    )
    assert scrubbed["password"] == "[REDACTED]"
    assert scrubbed["cookie"] == "[REDACTED]"
    assert scrubbed["note"] == "[REDACTED]"
    assert scrubbed["safe"] == "ok"

    # Handback releases exclusive lease and resumes Agent
    hb = mgr.handback(
        lease_id=lease.lease_id,
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        session_id=sid,
        storage_state_attached=True,
    )
    assert hb["agentPaused"] is False
    assert hb["mode"] == "AGENT"
    assert hb["storageStateAttached"] is True
    assert mgr.is_agent_paused(sid) is False
    mgr.assert_agent_allowed(sid)  # Must not raise


def test_r10_capsolver_fail_closed_and_challenge_routing() -> None:
    allowed, reason = evaluate_capsolver_policy(origin="https://example.com", challenge_kind="captcha")
    assert allowed is False
    assert reason == CAPSOLVER_POLICY_REASON == "CAPSOLVER_DISABLED_BY_POLICY"

    captcha_route = classify_challenge_route("captcha", origin="https://example.com")
    assert captcha_route.route == "HUMAN_TAKEOVER"
    assert captcha_route.takeover_reason == "CAPTCHA_CHALLENGE"
    assert captcha_route.capsolver_allowed is False
    assert captcha_route.capsolver_reason == CAPSOLVER_POLICY_REASON

    login_route = classify_challenge_route("login")
    assert login_route.route == "HUMAN_TAKEOVER"
    assert login_route.takeover_reason == "NEEDS_LOGIN"
    assert login_route.capsolver_allowed is False

    otp_route = classify_challenge_route("two_factor")
    assert otp_route.route == "HUMAN_TAKEOVER"
    assert otp_route.takeover_reason == "NEEDS_LOGIN"
    assert otp_route.capsolver_allowed is False


def test_r10_http_takeover_ticket_redeem_input_handback_routes() -> None:
    sid = uuid7()
    caller = {"tenant_id": "t-1", "user_id": "u-1", "workspace_id": "ws-1"}
    forwarded: list[TakeoverInputEvent] = []

    snap = ObserveAdmissionSnapshot(
        tenant_id="t-1",
        owner_user_id="u-1",
        workspace_id="ws-1",
        task_id=uuid7(),
        run_id=uuid7(),
        session_id=sid,
        state="NEEDS_LOGIN",
        mode="AGENT",
        session_generation=1,
        lease_epoch="1",
        restore_incarnation="inc-1",
        current_incarnation="inc-1",
        lease_alive=True,
        task_active=True,
        scope_active=True,
    )

    async def _lookup(tenant_id: str, owner_user_id: str, session_id: str) -> ObserveAdmissionSnapshot | None:
        if (tenant_id, owner_user_id, session_id) == ("t-1", "u-1", sid):
            return snap
        return None

    hub = BrowserObserveHub(
        admission_lookup=_lookup,
        takeover_input_sink=lambda _sid, ev: forwarded.append(ev),
    )
    app = FastAPI()
    app.include_router(
        build_browser_observe_router(
            get_db=lambda: None,
            scope_dep=lambda: SimpleNamespace(**caller),
            hub=hub,
            profile="development",
        )
    )

    with TestClient(app) as client:
        # 1. Issue one-time ticket
        r_tk = client.post(
            f"/v1/browser/sessions/{sid}/takeover/ticket",
            json={"reason": "CAPTCHA_CHALLENGE", "ttlSeconds": 120},
        )
        assert r_tk.status_code == 201
        assert "no-store" in r_tk.headers.get("cache-control", "")
        tk_data = r_tk.json()
        raw_ticket = tk_data["ticket"]
        assert tk_data["capsolverPolicy"] == CAPSOLVER_POLICY_REASON

        # 2. Cross-tenant redeem rejected fail-closed (404 hides session existence across tenants)
        caller["tenant_id"] = "t-other"
        r_bad = client.post(
            f"/v1/browser/sessions/{sid}/takeover/redeem",
            json={"ticket": raw_ticket},
        )
        assert r_bad.status_code == 404
        caller["tenant_id"] = "t-1"

        # 3. Legitimate owner redeems ticket -> exclusive lease
        r_redeem = client.post(
            f"/v1/browser/sessions/{sid}/takeover/redeem",
            json={"ticket": raw_ticket},
        )
        assert r_redeem.status_code == 200
        lease_id = r_redeem.json()["leaseId"]
        assert r_redeem.json()["agentPaused"] is True
        assert r_redeem.json()["mode"] == "HUMAN"

        # 4. Replay rejected (409 TICKET_REPLAYED)
        r_replay = client.post(
            f"/v1/browser/sessions/{sid}/takeover/redeem",
            json={"ticket": raw_ticket},
        )
        assert r_replay.status_code == 409
        assert r_replay.json()["detail"]["error"] == "TICKET_REPLAYED"

        # 5. Forward human input with password masking
        pw = "TopSecret#Login99"
        r_in = client.post(
            f"/v1/browser/sessions/{sid}/takeover/input",
            json={"leaseId": lease_id, "kind": "type", "selector": "#pw", "text": pw, "sensitive": True},
        )
        assert r_in.status_code == 200
        assert r_in.json()["masked"] is True
        assert pw not in r_in.text
        assert len(forwarded) == 1

        # 6. Status endpoint shows CapSolver disabled & agent paused
        r_st = client.get(f"/v1/browser/sessions/{sid}/takeover/status")
        assert r_st.status_code == 200
        assert r_st.json()["agentPaused"] is True
        assert r_st.json()["capsolverEnabled"] is False
        assert r_st.json()["capsolverPolicy"] == CAPSOLVER_POLICY_REASON

        # 7. Handback resumes Agent
        r_hb = client.post(
            f"/v1/browser/sessions/{sid}/takeover/handback",
            json={"leaseId": lease_id, "storageStateAttached": True},
        )
        assert r_hb.status_code == 200
        assert r_hb.json()["agentPaused"] is False
        assert r_hb.json()["mode"] == "AGENT"
        assert r_hb.json()["storageStateAttached"] is True


def test_r14_takeover_fail_closed_sink_and_key_redaction() -> None:
    """R14 remediation: fail-closed 503 when takeover_input_sink is None, and single-char key redaction in audit."""
    from aiagent_browser.takeover_controller import TakeoverError, TakeoverHandoffManager, TakeoverInputEvent

    # Single-char keys are always redacted in audit dict; control keys remain visible
    ev_char = TakeoverInputEvent(kind="key", key="a", sensitive=False)
    assert ev_char.to_safe_audit_dict()["key"] == "[REDACTED]"
    ev_ctrl = TakeoverInputEvent(kind="key", key="Enter", sensitive=False)
    assert ev_ctrl.to_safe_audit_dict()["key"] == "Enter"

    mgr = TakeoverHandoffManager()
    _rec, raw_tk = mgr.issue_ticket(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        session_id="s1",
        reason="NEEDS_LOGIN",
    )
    lease = mgr.redeem_ticket(
        raw_ticket=raw_tk,
        tenant_id="t1",
        owner_id="u1",
        workspace_id="w1",
        session_id="s1",
    )
    with pytest.raises(TakeoverError) as exc_info:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id="t1",
            owner_id="u1",
            workspace_id="w1",
            session_id="s1",
            event=TakeoverInputEvent(kind="click", x=10, y=20),
            sink=None,
        )
    assert exc_info.value.code == "TAKEOVER_INPUT_SINK_UNAVAILABLE"
