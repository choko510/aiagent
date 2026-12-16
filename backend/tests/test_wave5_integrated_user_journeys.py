# WAVE5_R1A_JOURNEY_CLASSIFICATION:
# - Track A (Audit A / 0083, 0084, 0090):
#     * test_journey_1_auth_session_lifecycle_and_route_health: FULL_E2E (real auth/session/revoke DB side effects & 401 enforcement)
#     * test_journey_2_browser_live_observation_and_takeover_routes: FULL_E2E (real live-observation capability, subscription 201, WS subprotocol + binary PNG frame with privacyBlocked/revocationEpoch metadata, tab switch side effect, close, cross-tenant isolation, takeover 401 fail-closed)
#     * test_journey_6_negative_paths_and_bounded_recovery: FULL_E2E (dead route 404, fake /v1/workspace 404, unauthenticated 401 fail-closed)
#   Paired with Rust 4-platform E2E suites:
#     `wave5_r1a_observe_tls_dto_tests`, `wave5_r1a_observe_reconnect_tests`,
#     `wave5_r1a_desktop_auth_observe_e2e`, `wave5_r1a_android_observe_e2e`, `wave5_r1a_ios_observe_e2e`.
# - Tracks B/C (INTERNAL_DEPENDENCY_PENDING / SMOKE_PENDING_BC):
#     * test_journey_3_workspace_hub_goals_memory_privacy_telegram_connectors: SMOKE_PENDING_BC
#     * test_journey_4_development_cycle_device_authority_and_png_artifact: SMOKE_PENDING_BC
#     * test_journey_5_marketplace_and_customization_v2_full_lifecycle_including_uninstall: SMOKE_PENDING_BC
"""Wave 5 / CAMP-I Integrated User Journeys (W5-I03, R1-A hardened)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import zlib
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_api.browser_observe_routes import (
    BrowserObserveHub,
    ObserveAdmissionSnapshot,
    ObserveTicketRegistry,
)
from aiagent_browser import (
    BrowserError,
    FrameProducerConfig,
    LiveObservationManager,
    PrivacyGate,
    PrivacyInspection,
    RawCaptureResult,
    State,
    TabSummary,
)
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from fastapi.testclient import TestClient


def _make_minimal_png(width: int = 2, height: int = 2) -> bytes:
    """Create a valid RGBA PNG payload for real artifact/image preview verification."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + (b"\x10\x80\xff\xff" * width) for _ in range(height))
    idat = zlib.compress(raw)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


class _JourneyDb:
    """In-memory DB implementing real auth token, web session, revoke, and browser_sessions contracts."""

    def __init__(self) -> None:
        self.tokens: dict[bytes, dict[str, Any]] = {}
        self.web_sessions: dict[bytes, dict[str, Any]] = {}
        self.revoked_sessions: set[bytes] = set()
        self.browser_rows: list[dict[str, Any]] = []

    def register_token(self, token: str, tenant_id: str, user_id: str, workspace_id: str) -> None:
        self.tokens[sha256_bytes(token.encode("utf-8"))] = {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "workspace_id": workspace_id,
        }

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "resolve_api_token" in sql:
            return self.tokens.get(params[0])
        if "create_web_session" in sql:
            token_sha, sess_id, sess_sha, csrf_tok, ttl_s = params
            tok = self.tokens.get(token_sha)
            if tok is None:
                return None
            row = {
                "session_id": sess_id,
                "tenant_id": tok["tenant_id"],
                "user_id": tok["user_id"],
                "workspace_id": tok["workspace_id"],
                "csrf_token": csrf_tok,
                "expires_at": datetime.now(UTC) + timedelta(seconds=int(ttl_s)),
            }
            self.web_sessions[sess_sha] = row
            return row
        if "resolve_web_session" in sql:
            sess_sha = params[0]
            if sess_sha in self.revoked_sessions:
                return None
            return self.web_sessions.get(sess_sha)
        if "revoke_web_session" in sql:
            sess_sha = params[0]
            existed = sess_sha in self.web_sessions
            self.web_sessions.pop(sess_sha, None)
            self.revoked_sessions.add(sess_sha)
            return {"revoke_web_session": existed}
        return None

    @contextmanager
    def tx(self, tenant: str | None = None):
        class _Cur:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows
                self._result: list[dict[str, Any]] = []

            def execute(self, sql: str, params: tuple[Any, ...] = ()):
                if "FROM agent.browser_sessions" in sql and len(params) >= 2:
                    t_id, u_id = str(params[0]), str(params[1])
                    self._result = [r for r in self._rows if r["tenant_id"] == t_id and r["owner_user_id"] == u_id]
                else:
                    self._result = []
                return self

            def fetchall(self):
                return list(self._result)

            def fetchone(self):
                return self._result[0] if self._result else None

        del tenant
        yield _Cur(self.browser_rows)

    def close(self) -> None:
        return None


class _JourneyObserveWorker:
    """Minimal real PNG-producing browser worker for Track A Journey 2 live observation E2E."""

    def __init__(self) -> None:
        self.active_tab: dict[str, str] = {}
        self.page_gen: dict[str, int] = {}
        self._png = _make_minimal_png(4, 4)

    async def start(self, session_id: str) -> None:
        self.active_tab[session_id] = "tab-1"
        self.page_gen[session_id] = 1

    async def list_tabs(self, session_id: str) -> list[TabSummary]:
        act = self.active_tab.get(session_id, "tab-1")
        gen = self.page_gen.get(session_id, 1)
        return [
            TabSummary(
                tab_id="tab-1",
                title="Home",
                safe_origin="https://app.example.test",
                active=(act == "tab-1"),
                page_generation=gen,
            ),
            TabSummary(
                tab_id="tab-2",
                title="Billing",
                safe_origin="https://app.example.test",
                active=(act == "tab-2"),
                page_generation=gen,
            ),
        ]

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary:
        if tab_id not in ("tab-1", "tab-2"):
            raise BrowserError("TAB_NOT_FOUND")
        self.active_tab[session_id] = tab_id
        self.page_gen[session_id] = self.page_gen.get(session_id, 1) + 1
        return TabSummary(
            tab_id=tab_id,
            title="Billing" if tab_id == "tab-2" else "Home",
            safe_origin="https://app.example.test",
            active=True,
            page_generation=self.page_gen[session_id],
        )

    async def inspect_privacy(self, session_id: str, tab_id: str | None = None) -> PrivacyInspection:
        tid = tab_id or self.active_tab.get(session_id, "tab-1")
        gen = self.page_gen.get(session_id, 1)
        sig = hashlib.sha256(f"{session_id}|{tid}|{gen}".encode()).hexdigest()
        return PrivacyInspection(
            allowed=True,
            reason=None,
            tab_id=tid,
            page_generation=gen,
            frame_count=1,
            dom_signature=sig,
            safe_origin="https://app.example.test",
            url="https://app.example.test/dashboard",
        )

    async def capture_frame(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format: str = "png",
        quality: int = 75,
        max_width: int = 1280,
        max_height: int = 720,
        max_bytes: int = 512 * 1024,
        skip_if_busy: bool = True,
    ) -> RawCaptureResult:
        del image_format, quality, max_width, max_height, max_bytes, skip_if_busy
        tid = tab_id or self.active_tab.get(session_id, "tab-1")
        return RawCaptureResult(
            data=self._png,
            width=4,
            height=4,
            mime_type="image/png",
            tab_id=tid,
            page_generation=self.page_gen.get(session_id, 1),
        )


def _decode_binary_observe_frame(raw: bytes) -> tuple[dict[str, Any], bytes]:
    assert len(raw) > 4
    meta_len = struct.unpack(">I", raw[:4])[0]
    meta = json.loads(raw[4 : 4 + meta_len].decode("utf-8"))
    payload = raw[4 + meta_len :]
    return meta, payload


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    return TestClient(app)


# =============================================================================
# TRACK A (Audit A / 0083, 0084, 0090) — FULL E2E VERIFICATION
# =============================================================================


def test_journey_1_auth_session_lifecycle_and_route_health(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    """Journey 1 [TRACK A FULL_E2E]: /healthz 200 -> 401 unauth -> Bearer 200 -> POST /v1/auth/session 201 cookie -> GET 200 -> DELETE revoke -> 401."""
    db = _JourneyDb()
    tenant_id = str(uuid7())
    user_id = str(uuid7())
    workspace_id = str(uuid7())
    valid_token = "tok_wave5_r1a_journey1_valid"
    db.register_token(valid_token, tenant_id, user_id, workspace_id)

    app = create_app(db=db)  # type: ignore[arg-type]
    with TestClient(app, base_url="https://api.example.test") as client:
        # 1. Health endpoint
        r_health = client.get("/healthz")
        assert r_health.status_code == 200

        # 2. Unauthenticated and invalid-bearer fail closed with exact 401
        assert client.get("/v1/auth/session").status_code == 401
        assert client.get("/v1/auth/session", headers={"Authorization": "Bearer tok_invalid_r1a"}).status_code == 401

        # 3. Valid Bearer resolves tenant/user/workspace
        r_bearer = client.get("/v1/auth/session", headers={"Authorization": f"Bearer {valid_token}"})
        assert r_bearer.status_code == 200
        body_bearer = r_bearer.json()
        assert body_bearer["authenticated"] is True
        assert body_bearer["authMode"] == "bearer"
        assert body_bearer["tenantId"] == tenant_id
        assert body_bearer["userId"] == user_id
        assert body_bearer["workspaceId"] == workspace_id

        # 4. Exchange Bearer for HttpOnly session cookie (same-origin)
        r_login = client.post(
            "/v1/auth/session",
            headers={
                "Authorization": f"Bearer {valid_token}",
                "Origin": "https://api.example.test",
            },
            json={"ttlSeconds": 3600},
        )
        assert r_login.status_code == 201
        login_json = r_login.json()
        assert login_json["authenticated"] is True
        assert login_json["authMode"] == "session"
        csrf_token = login_json["csrfToken"]
        assert isinstance(csrf_token, str) and len(csrf_token) >= 16
        assert len(db.web_sessions) == 1

        # 5. Session cookie authenticates GET /v1/auth/session
        r_cookie_get = client.get("/v1/auth/session")
        assert r_cookie_get.status_code == 200
        assert r_cookie_get.json()["authMode"] == "session"

        # 6. Logout DELETE /v1/auth/session revokes DB session and subsequent GET returns 401
        r_logout = client.delete(
            "/v1/auth/session",
            headers={
                "Origin": "https://api.example.test",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert r_logout.status_code in (200, 204)
        assert len(db.web_sessions) == 0
        assert len(db.revoked_sessions) == 1

        # Subsequent request with cleared/revoked session fails closed with 401
        assert client.get("/v1/auth/session").status_code == 401


def test_journey_2_browser_live_observation_and_takeover_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Journey 2 [TRACK A FULL_E2E]: live-observation capability -> POST subscription 201 -> WS binary PNG with privacyBlocked/revocationEpoch -> tab switch -> close -> cross-tenant 403/404 -> takeover 401."""
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")

    db = _JourneyDb()
    tenant_a = str(uuid7())
    user_a = str(uuid7())
    ws_a = str(uuid7())
    tenant_b = str(uuid7())
    user_b = str(uuid7())
    ws_b = str(uuid7())
    session_id = str(uuid7())

    tok_a = "tok_wave5_r1a_obs_a"
    tok_b = "tok_wave5_r1a_obs_b"
    db.register_token(tok_a, tenant_a, user_a, ws_a)
    db.register_token(tok_b, tenant_b, user_b, ws_b)
    db.browser_rows.append(
        {
            "id": session_id,
            "tenant_id": tenant_a,
            "owner_user_id": user_a,
            "workspace_id": ws_a,
            "state": "OPEN",
        }
    )

    worker = _JourneyObserveWorker()
    asyncio.run(worker.start(session_id))

    snap = ObserveAdmissionSnapshot(
        tenant_id=tenant_a,
        owner_user_id=user_a,
        workspace_id=ws_a,
        task_id=str(uuid7()),
        run_id=str(uuid7()),
        session_id=session_id,
        state="ACTIVE",
        mode="AGENT",
        session_generation=1,
        lease_epoch="1",
        restore_incarnation="1",
        current_incarnation="1",
        lease_alive=True,
        task_active=True,
        scope_active=True,
    )

    async def _admission_lookup(tenant_id: str, owner_user_id: str, sid: str) -> ObserveAdmissionSnapshot | None:
        if sid != session_id or tenant_id != tenant_a or owner_user_id != user_a:
            return None
        return snap

    manager = LiveObservationManager(
        worker=worker,
        privacy_gate=PrivacyGate(allowed_origins=frozenset({"https://app.example.test"})),
        config=FrameProducerConfig(fps=5.0, max_viewers_per_session=4, max_queue_size=4),
    )

    manager.attach_session(
        session_id, state=State.ACTIVE, mode="AGENT", session_generation=1, tab_id="tab-1", page_generation=1
    )

    hub = BrowserObserveHub(
        manager=manager,
        tickets=ObserveTicketRegistry(ticket_ttl_seconds=60, max_viewers_per_session=4),
        admission_lookup=_admission_lookup,
        auth_check_interval_s=0.05,
    )
    app = create_app(db=db, browser_observe_hub=hub)  # type: ignore[arg-type]

    with TestClient(app) as client:
        # 1. Unauthenticated access must fail closed with 401
        assert client.post(f"/v1/browser/sessions/{session_id}/observations", json={}).status_code == 401
        assert client.post(f"/v1/browser/sessions/{session_id}/takeover/start", json={}).status_code == 401
        assert client.post(f"/v1/browser/sessions/{session_id}/takeover/handback", json={}).status_code == 401

        # 2. Cross-tenant access must be rejected (403/404)
        r_cross = client.post(
            f"/v1/browser/sessions/{session_id}/observations",
            headers={"Authorization": f"Bearer {tok_b}"},
            json={"tabId": "tab-1"},
        )
        assert r_cross.status_code in (403, 404)

        # 3. Authenticated capability check
        r_cap = client.get(
            f"/v1/browser/sessions/{session_id}/live-observation",
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert r_cap.status_code == 200
        cap_body = r_cap.json()
        assert cap_body["observationAvailable"] is True
        assert cap_body["activeTabId"] == "tab-1"
        assert "aiagent-observe-v1" in cap_body["supportedTransports"]

        # 4. Create live observation subscription -> 201 with single-use WS ticket
        r_sub = client.post(
            f"/v1/browser/sessions/{session_id}/observations",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"tabId": "tab-1"},
        )
        assert r_sub.status_code == 201
        sub_body = r_sub.json()
        sub_id = sub_body["subscriptionId"]
        ws_path = sub_body["wsPath"]
        ws_ticket = sub_body["ticket"]
        assert sub_body["subprotocol"] == "aiagent-observe-v1"
        assert isinstance(ws_ticket, str) and len(ws_ticket) >= 16

        # 5. Connect over WS using subprotocol ticket and receive real binary PNG frame with unified metadata
        with client.websocket_connect(
            ws_path,
            subprotocols=["aiagent-observe-v1", f"observe-ticket.{ws_ticket}"],
            headers={"Origin": "http://testserver"},
        ) as ws:
            got_binary = False
            for _ in range(10):
                msg = ws.receive()
                if msg.get("bytes"):
                    meta, payload = _decode_binary_observe_frame(msg["bytes"])
                    assert meta["tabId"] == "tab-1"
                    assert meta["privacyBlocked"] is False
                    assert isinstance(meta["revocationEpoch"], int) and meta["revocationEpoch"] >= 0
                    assert payload.startswith(b"\x89PNG\r\n\x1a\n")
                    got_binary = True
                    break
            assert got_binary, "Expected at least one binary PNG frame from live observation WS"

            # 6. Switch tab side effect while WS subscription is active
            r_tab = client.post(
                f"/v1/browser/sessions/{session_id}/observations/{sub_id}/tab",
                headers={"Authorization": f"Bearer {tok_a}"},
                json={"tabId": "tab-2"},
            )
            assert r_tab.status_code == 200
            assert worker.active_tab[session_id] == "tab-2"

            # 7. Close subscription cleanly
            r_close = client.post(
                f"/v1/browser/sessions/{session_id}/observations/{sub_id}/close",
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert r_close.status_code in (200, 204)


def test_journey_6_negative_paths_and_bounded_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    """Journey 6 [TRACK A FULL_E2E]: Unknown/legacy/fake routes return 404; protected routes fail closed 401."""
    db = _JourneyDb()
    app = create_app(db=db)  # type: ignore[arg-type]
    with TestClient(app, base_url="https://api.example.test") as client:
        # Dead legacy route /v1/auth/login MUST remain 404
        assert client.post("/v1/auth/login", json={}).status_code == 404

        # Fake route /v1/workspace MUST remain 404 (Audit A C-02)
        assert client.get("/v1/workspace").status_code == 404

        # Protected idempotency & erasure routes MUST fail closed with 401 when unauthenticated
        r_rcpt = client.get("/v1/idempotency/receipts/w5-test-op?operationName=chat.send_message")
        assert r_rcpt.status_code == 401

        r_resume = client.post("/v1/privacy/erasure/job-nonexistent/resume", json={})
        assert r_resume.status_code == 401


# =============================================================================
# TRACKS B/C — SMOKE_PENDING_BC (INTERNAL_DEPENDENCY_PENDING; owned by B/C)
# =============================================================================


def test_journey_3_workspace_hub_goals_memory_privacy_telegram_connectors(
    client: TestClient,
) -> None:
    """[SMOKE_PENDING_BC / INTERNAL_DEPENDENCY_PENDING] Track B/C route reachability smoke only."""
    endpoints = [
        ("GET", "/v1/goals"),
        ("GET", "/v1/watches"),
        ("GET", "/v1/notifications"),
        ("GET", "/v1/memory/managed/approvals"),
        ("GET", "/v1/privacy/inventory"),
        ("GET", "/v1/channels/telegram/status"),
        ("GET", "/v1/connectors/providers"),
    ]
    for method, path in endpoints:
        resp = client.request(method, path)
        assert resp.status_code != 404, f"{method} {path} returned 404"


def test_journey_4_development_cycle_device_authority_and_png_artifact(
    client: TestClient,
) -> None:
    """[SMOKE_PENDING_BC / INTERNAL_DEPENDENCY_PENDING] Track B/C route reachability smoke only."""
    png_bytes = _make_minimal_png(4, 4)
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(png_bytes) > 64
    digest = hashlib.sha256(png_bytes).hexdigest()
    assert len(digest) == 64

    for path in (
        "/v1/development/cycles",
        "/v1/devices",
        "/v1/devices/capabilities",
        "/v1/multimodal/capabilities",
    ):
        resp = client.get(path)
        assert resp.status_code != 404, f"GET {path} returned 404"


def test_journey_5_marketplace_and_customization_v2_full_lifecycle_including_uninstall(
    client: TestClient,
) -> None:
    """[SMOKE_PENDING_BC / INTERNAL_DEPENDENCY_PENDING] Track B/C route reachability smoke only."""
    r_mkt = client.get("/v1/marketplace/items")
    assert r_mkt.status_code in (200, 401, 403)
    assert r_mkt.status_code != 404

    v2_checks = [
        ("GET", "/v1/ui/v2/state"),
        ("GET", "/v1/ui/v2/marketplace/packages"),
        ("POST", "/v1/ui/v2/compose/preview"),
        ("POST", "/v1/ui/v2/capabilities/reconcile"),
        ("POST", "/v1/ui/v2/extensions/ext.wave5.journey/quarantine"),
        ("POST", "/v1/ui/v2/extensions/ext.wave5.journey/uninstall"),
        ("POST", "/v1/ui/v2/devices/sync"),
    ]
    for method, path in v2_checks:
        resp = client.request(method, path, json={} if method == "POST" else None)
        assert resp.status_code != 404, f"{method} {path} returned 404"
