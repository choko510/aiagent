"""Wave 4 Browser Live Observation, ResourceGovernor idle cleanup, and Device Capabilities/Revoke tests (BD-T01/T02/T04/BD-05)."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import secrets
import socketserver
import struct
import threading
from contextlib import contextmanager
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_api.browser_observe_routes import (
    BrowserObserveHub,
    ObserveAdmissionSnapshot,
    build_default_observe_hub,
)
from aiagent_api.device_routes import build_device_router
from aiagent_browser import BrowserError, PlaywrightBrowserWorker, State
from aiagent_core import resources
from aiagent_core.rpc import parse_keys
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.servers import _browser_idle_cleanup_loop, build_tool_server
from aiagent_gateways.tool_gateway import ToolGateway
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect


class _FakeObserveDb:
    """In-memory DB stub supporting API token auth and browser session listing."""

    def __init__(self) -> None:
        self.tokens: dict[bytes, dict[str, Any]] = {}
        self.web_sessions: dict[bytes, dict[str, Any]] = {}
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
        if "resolve_web_session" in sql:
            return self.web_sessions.get(params[0])
        return None

    @contextmanager
    def tx(self, tenant: str | None = None) -> Any:
        del tenant

        class _Cur:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows
                self._result: list[dict[str, Any]] = []

            def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _Cur:
                if "FROM agent.browser_sessions" in sql and len(params) >= 2:
                    t_id, u_id = str(params[0]), str(params[1])
                    self._result = [r for r in self._rows if r["tenant_id"] == t_id and r["owner_user_id"] == u_id]
                else:
                    self._result = []
                return self

            def fetchall(self) -> list[dict[str, Any]]:
                return list(self._result)

            def fetchone(self) -> dict[str, Any] | None:
                return self._result[0] if self._result else None

        yield _Cur(self.browser_rows)

    def close(self) -> None:
        return None


def _decode_binary_frame(payload: bytes) -> tuple[dict[str, Any], bytes]:
    (meta_len,) = struct.unpack(">I", payload[:4])
    meta = json.loads(payload[4 : 4 + meta_len].decode("utf-8"))
    return meta, payload[4 + meta_len :]


def _recv_next_frame(ws: Any, max_msgs: int = 12) -> tuple[dict[str, Any], bytes]:
    for _ in range(max_msgs):
        msg = ws.receive()
        if msg.get("bytes"):
            return _decode_binary_frame(msg["bytes"])
        if msg.get("text"):
            ev = json.loads(msg["text"])
            if ev.get("state") in ("ENDED", "DISCONNECTED"):
                raise AssertionError(f"Unexpected terminal WS status: {ev}")
    raise AssertionError("Did not receive binary frame within max_msgs")


def _start_rpc_server_thread(srv: Any) -> tuple[asyncio.AbstractEventLoop, threading.Thread, int]:
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    port_holder: dict[str, int] = {}

    def _run() -> None:
        asyncio.set_event_loop(loop)

        async def _boot() -> None:
            await srv.start()
            port_holder["port"] = int(srv.port)
            ready.set()

        loop.run_until_complete(_boot())
        loop.run_forever()
        loop.run_until_complete(srv.close())
        loop.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    assert ready.wait(timeout=5.0)
    return loop, t, port_holder["port"]


def _stop_rpc_server_thread(loop: asyncio.AbstractEventLoop, t: threading.Thread) -> None:
    loop.call_soon_threadsafe(loop.stop)
    t.join(timeout=5.0)


@pytest.mark.skipif(
    os.name != "nt"
    and os.environ.get("AIAGENT_REQUIRE_BROWSER") != "1"
    and os.environ.get("AIAGENT_REQUIRE_CHROMIUM") != "1",
    reason="Chromium check",
)
def test_w4_bd_t01_t02_chromium_observe_tab_privacy_takeover_and_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/login":
                body = b"<form><input type='password' name='pw' /></form>"
            elif self.path == "/tab2":
                body = b"<h1>Tab Two</h1><div style='height:900px;background:#065f46;color:#fff'>Tab 2</div>"
            else:
                body = b"<h1>Tab One</h1><div style='height:900px;background:#1e3a8a;color:#fff'>Catalog</div>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class _ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    http_srv = _ReusableTCPServer(("127.0.0.1", 0), _Handler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS", f"http://127.0.0.1:{http_port}")

    t1, u1, u2, w1, task1, run1, sid1 = uuid7(), uuid7(), uuid7(), uuid7(), uuid7(), uuid7(), uuid7()
    db = _FakeObserveDb()
    tok1, tok2 = "tok-bd-owner1", "tok-bd-owner2"
    db.register_token(tok1, t1, u1, w1)
    db.register_token(tok2, t1, u2, w1)
    hdr1 = {"Authorization": f"Bearer {tok1}"}
    hdr2 = {"Authorization": f"Bearer {tok2}"}

    pw_worker = PlaywrightBrowserWorker()
    executor = BrowserSessionExecutor(db, worker=pw_worker)  # type: ignore[arg-type]
    assert executor.live_observer is not None
    mgr = executor.live_observer

    try:
        try:
            asyncio.run(executor._on_persistent_loop(pw_worker.start(sid1)))
        except BrowserError as exc:
            if (
                exc.code == "BROWSER_START_BLOCKED"
                and os.environ.get("AIAGENT_REQUIRE_BROWSER") != "1"
                and os.environ.get("AIAGENT_REQUIRE_CHROMIUM") != "1"
            ):
                pytest.skip("Playwright Chromium prerequisites unavailable")
            raise

        asyncio.run(
            executor._on_persistent_loop(
                pw_worker.render(
                    sid1,
                    "<h1>Tab One</h1><div style='height:900px;background:#1e3a8a;color:#fff'>Catalog</div>",
                    origin_url=f"http://127.0.0.1:{http_port}/tab1",
                )
            )
        )

        async def _attach_tab1() -> None:
            mgr.attach_session(
                sid1, state=State.ACTIVE, mode="AGENT", session_generation=1, tab_id="tab-1", page_generation=1
            )

        asyncio.run(executor._on_persistent_loop(_attach_tab1()))

        gw = ToolGateway(db, {"browser_fixture": executor})  # type: ignore[arg-type]
        api_key_hex = secrets.token_hex(32)
        tool_srv = build_tool_server(parse_keys(f"api={api_key_hex}"), "tcp:127.0.0.1:0", gw)
        srv_loop, srv_thread, rpc_port = _start_rpc_server_thread(tool_srv)
        try:
            monkeypatch.setenv("AIAGENT_TOOL_GATEWAY_ENDPOINT", f"tcp:127.0.0.1:{rpc_port}")
            monkeypatch.setenv("AIAGENT_API_TOOL_RPC_KEY", api_key_hex)

            snap_state = {"mode": "AGENT"}

            async def lookup(tenant_id: str, owner_user_id: str, session_id: str) -> ObserveAdmissionSnapshot | None:
                if tenant_id != t1 or owner_user_id != u1 or session_id != sid1:
                    return None
                return ObserveAdmissionSnapshot(
                    tenant_id=t1,
                    owner_user_id=u1,
                    workspace_id=w1,
                    task_id=task1,
                    run_id=run1,
                    session_id=sid1,
                    state="ACTIVE",
                    mode=snap_state["mode"],
                    session_generation=1,
                    lease_epoch="1",
                    restore_incarnation="1",
                    current_incarnation="1",
                    lease_alive=True,
                    task_active=True,
                    scope_active=True,
                )

            hub = build_default_observe_hub(profile="development")
            hub.admission_lookup = lookup
            app = create_app(db=db, browser_observe_hub=hub)  # type: ignore[arg-type]

            with TestClient(app) as client:
                # 1. Cross-owner ticket request MUST fail closed
                cross = client.post(f"/v1/browser/sessions/{sid1}/observations", headers=hdr2, json={"fps": 2.0})
                assert cross.status_code in (403, 404)

                # 2. Mint ticket & connect WS -> receives CONNECTING + JPEG ALLOW frame, rejects input, rejects ticket replay
                c1 = client.post(f"/v1/browser/sessions/{sid1}/observations", headers=hdr1, json={"fps": 4.0})
                assert c1.status_code == 201
                tkt1 = c1.json()["ticket"]
                ws_path1 = c1.json()["wsPath"]

                with client.websocket_connect(
                    ws_path1,
                    subprotocols=["aiagent-observe-v1", f"observe-ticket.{tkt1}"],
                ) as ws:
                    st0 = ws.receive_json()
                    assert st0["state"] == "CONNECTING"
                    meta, img = _recv_next_frame(ws)
                    assert meta["privacyState"] == "ALLOW"
                    assert meta["tabId"] == "tab-1"
                    assert img[:2] == b"\xff\xd8"

                    # Single-use ticket replay MUST fail
                    with pytest.raises(WebSocketDisconnect):
                        with client.websocket_connect(
                            ws_path1,
                            subprotocols=["aiagent-observe-v1", f"observe-ticket.{tkt1}"],
                        ):
                            pass

                    # 3. Tab switch wipes previous frame & advances tab/page
                    async def _switch_tab() -> None:
                        mgr.update_session_state(sid1, tab_id="tab-2", page_generation=2)
                        await pw_worker.render(
                            sid1,
                            "<h1>Tab Two</h1><div style='height:900px;background:#065f46;color:#fff'>Tab 2</div>",
                            origin_url=f"http://127.0.0.1:{http_port}/tab2",
                        )

                    asyncio.run(executor._on_persistent_loop(_switch_tab()))

                    saw_wipe = False
                    for _ in range(12):
                        msg = ws.receive()
                        if "text" in msg and msg["text"]:
                            ev = json.loads(msg["text"])
                            if ev.get("type") == "status" and ev.get("wipeFrame") is True:
                                saw_wipe = True
                                break
                        elif "bytes" in msg and msg["bytes"]:
                            m2, _ = _decode_binary_frame(msg["bytes"])
                            if m2.get("tabId") == "tab-2":
                                saw_wipe = True
                                break
                    assert saw_wipe

                    # 4. Sensitive page -> PrivacyGate blocks and wipes frame
                    async def _render_login() -> None:
                        await pw_worker.render(
                            sid1,
                            "<form><input type='password' name='pw' /></form>",
                            origin_url=f"http://127.0.0.1:{http_port}/login",
                        )

                    asyncio.run(executor._on_persistent_loop(_render_login()))

                    saw_privacy_block = False
                    for _ in range(15):
                        msg = ws.receive()
                        if "text" in msg and msg["text"]:
                            ev = json.loads(msg["text"])
                            if ev.get("state") == "PRIVACY_BLOCKED" and ev.get("wipeFrame") is True:
                                saw_privacy_block = True
                                break
                    assert saw_privacy_block

                    # Observe-only WS MUST forbid browser control inputs and terminate with 1008 INPUT_FORBIDDEN
                    ws.send_json({"kind": "CLICK", "x": 10, "y": 10})
                    err_msg: dict[str, object] | None = None
                    for _ in range(15):
                        msg = ws.receive()
                        if "text" in msg and msg["text"]:
                            ev = json.loads(msg["text"])
                            if ev.get("type") == "error":
                                err_msg = ev
                                break
                    assert err_msg is not None
                    assert err_msg["type"] == "error"
                    assert err_msg["code"] == "INPUT_FORBIDDEN"

                # 5. Human Takeover stops Agent observation & resumes cleanly afterward
                snap_state["mode"] = "HUMAN_TAKEOVER"
                asyncio.run(
                    executor.observe_revoke(
                        sid1,
                        tenant_id=t1,
                        owner_user_id=u1,
                        reason="HUMAN_TAKEOVER",
                    )
                )
                blocked_during_takeover = client.post(
                    f"/v1/browser/sessions/{sid1}/observations", headers=hdr1, json={"fps": 2.0}
                )
                assert blocked_during_takeover.status_code == 409
                assert blocked_during_takeover.json()["detail"]["error"] == "OBSERVATION_ADMISSION_CONFLICT"
                assert "HUMAN_TAKEOVER_ACTIVE" in json.dumps(blocked_during_takeover.json())

                # Resume AGENT mode & render safe page -> new observation works again
                snap_state["mode"] = "AGENT"

                async def _resume_safe() -> None:
                    await pw_worker.render(
                        sid1,
                        "<h1>Resumed</h1>",
                        origin_url=f"http://127.0.0.1:{http_port}/tab1",
                    )
                    mgr.attach_session(
                        sid1,
                        state=State.ACTIVE,
                        mode="AGENT",
                        session_generation=1,
                        tab_id="tab-1",
                        page_generation=3,
                    )

                asyncio.run(executor._on_persistent_loop(_resume_safe()))
                c2 = client.post(f"/v1/browser/sessions/{sid1}/observations", headers=hdr1, json={"fps": 2.0})
                assert c2.status_code == 201
                with client.websocket_connect(
                    c2.json()["wsPath"],
                    subprotocols=["aiagent-observe-v1", f"observe-ticket.{c2.json()['ticket']}"],
                ) as ws2:
                    assert ws2.receive_json()["state"] == "CONNECTING"
                    m3, img3 = _recv_next_frame(ws2)
                    assert m3["privacyState"] == "ALLOW"
                    assert img3[:2] == b"\xff\xd8"
        finally:
            _stop_rpc_server_thread(srv_loop, srv_thread)
    finally:
        executor.close()
        http_srv.shutdown()
        http_srv.server_close()


def test_w4_bd_t04_slow_consumer_missing_session_and_idle_chromium_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")

    # 1. Slow consumer WebSocket timeout closes with 1008 SLOW_CONSUMER
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS", "https://example.com")
    db_slow = _FakeObserveDb()
    t_s, u_s, w_s, task_s, run_s, sid_s = uuid7(), uuid7(), uuid7(), uuid7(), uuid7(), uuid7()
    db_slow.register_token("tok-slow", t_s, u_s, w_s)
    pw_slow = PlaywrightBrowserWorker()
    exec_slow = BrowserSessionExecutor(db_slow, worker=pw_slow)  # type: ignore[arg-type]
    try:
        try:
            asyncio.run(exec_slow._on_persistent_loop(pw_slow.start(sid_s)))
        except BrowserError as exc:
            if (
                exc.code == "BROWSER_START_BLOCKED"
                and os.environ.get("AIAGENT_REQUIRE_BROWSER") != "1"
                and os.environ.get("AIAGENT_REQUIRE_CHROMIUM") != "1"
            ):
                pytest.skip("Playwright Chromium prerequisites unavailable")
            raise
        asyncio.run(
            exec_slow._on_persistent_loop(pw_slow.render(sid_s, "<h1>Slow</h1>", origin_url="https://example.com/"))
        )
        assert exec_slow.live_observer is not None
        exec_slow.live_observer.attach_session(
            sid_s, state=State.ACTIVE, mode="AGENT", session_generation=1, tab_id="tab-1", page_generation=1
        )

        async def _slow_lookup(tenant_id: str, owner_user_id: str, session_id: str) -> ObserveAdmissionSnapshot | None:
            if tenant_id != t_s or owner_user_id != u_s or session_id != sid_s:
                return None
            return ObserveAdmissionSnapshot(
                tenant_id=t_s,
                owner_user_id=u_s,
                workspace_id=w_s,
                task_id=task_s,
                run_id=run_s,
                session_id=sid_s,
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

        hub_slow = BrowserObserveHub(
            manager=exec_slow.live_observer,
            admission_lookup=_slow_lookup,
            ws_send_timeout_s=0.1,
        )
        app_slow = create_app(db=db_slow, browser_observe_hub=hub_slow)  # type: ignore[arg-type]
        from starlette.websockets import WebSocket as StarletteWebSocket

        async def _laggy_send_bytes(self: StarletteWebSocket, data: bytes) -> None:
            del self, data
            await asyncio.sleep(0.35)

        monkeypatch.setattr(StarletteWebSocket, "send_bytes", _laggy_send_bytes)
        with TestClient(app_slow) as c_slow:
            resp_s = c_slow.post(
                f"/v1/browser/sessions/{sid_s}/observations",
                headers={"Authorization": "Bearer tok-slow"},
                json={"fps": 4.0},
            )
            assert resp_s.status_code == 201
            saw_slow_close = False
            with c_slow.websocket_connect(
                resp_s.json()["wsPath"],
                subprotocols=["aiagent-observe-v1", f"observe-ticket.{resp_s.json()['ticket']}"],
            ) as ws_s:
                for _ in range(10):
                    msg = ws_s.receive()
                    if msg.get("type") == "websocket.close":
                        assert msg.get("code") == 1008
                        saw_slow_close = True
                        break
                    if msg.get("text"):
                        ev = json.loads(msg["text"])
                        if ev.get("reason") == "SLOW_CONSUMER":
                            assert ev.get("wipeFrame") is True
                            saw_slow_close = True
                            break
            assert saw_slow_close
    finally:
        exec_slow.close()
    monkeypatch.undo()
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", "1")

    # 2. Real Chromium idle cleanup after cancel() + SOFT_PRESSURE _browser_idle_cleanup_loop
    db = _FakeObserveDb()
    pw_worker = PlaywrightBrowserWorker()
    executor = BrowserSessionExecutor(db, worker=pw_worker)  # type: ignore[arg-type]
    sid = uuid7()
    try:
        try:
            asyncio.run(executor._on_persistent_loop(pw_worker.start(sid)))
        except BrowserError as exc:
            if (
                exc.code == "BROWSER_START_BLOCKED"
                and os.environ.get("AIAGENT_REQUIRE_BROWSER") != "1"
                and os.environ.get("AIAGENT_REQUIRE_CHROMIUM") != "1"
            ):
                pytest.skip("Playwright Chromium prerequisites unavailable")
            raise
        assert pw_worker._browser is not None

        # Active session present -> shutdown_if_idle MUST refuse
        from aiagent_browser.service import _Entry

        executor._service._entries[sid] = _Entry(scope=("t1", "u1", "task1"), state=State.ACTIVE)
        shut_active = asyncio.run(executor.shutdown_if_idle(max_idle_s=0.0))
        assert shut_active is False
        assert pw_worker._browser is not None

        # Closed session (left in service._entries after cancel) -> shutdown_if_idle MUST clean Chromium
        asyncio.run(executor._on_persistent_loop(pw_worker.close(sid)))
        executor._service._entries[sid].state = State.CLOSED
        st_missing = asyncio.run(executor.observe_status(sid, tenant_id="t1", owner_user_id="u1"))
        assert st_missing["reason"] == "BROWSER_WORKER_SESSION_MISSING"

        shut_idle = asyncio.run(executor.shutdown_if_idle(max_idle_s=0.0))
        assert shut_idle is True
        assert pw_worker._browser is None

        # Restart session, close again with CLOSED entry, and verify _browser_idle_cleanup_loop reclaims under SOFT_PRESSURE
        sid2 = uuid7()
        asyncio.run(executor._on_persistent_loop(pw_worker.start(sid2)))
        assert pw_worker._browser is not None
        executor._service._entries[sid2] = _Entry(scope=("t1", "u1", "task1"), state=State.CLOSED)
        asyncio.run(executor._on_persistent_loop(pw_worker.close(sid2)))

        gov = resources.ResourceGovernor(resources.RESOURCE_PROFILES["development-core-2g"])
        monkeypatch.setattr(
            gov,
            "current_decision",
            lambda *_a, **_kw: type("_D", (), {"pressure_level": "SOFT_PRESSURE"})(),
        )
        gw = ToolGateway(db, {"browser_fixture": executor})  # type: ignore[arg-type]

        async def _run_cleanup_once() -> None:
            stopping = asyncio.Event()
            task = asyncio.create_task(_browser_idle_cleanup_loop(gw, gov, stopping, poll_interval_s=0.02))
            for _ in range(50):
                if pw_worker._browser is None:
                    break
                await asyncio.sleep(0.02)
            stopping.set()
            await task

        asyncio.run(_run_cleanup_once())
        assert pw_worker._browser is None
    finally:
        executor.close()


def test_w4_bd_05_device_capabilities_state_alignment_and_disconnect_rpc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_device_executor_and_routes import OWNER_A, TENANT_A, _FakeDeviceDb

    db = _FakeDeviceDb()

    class _CapFakeApiDb(_FakeDeviceDb):
        def __init__(self, inner: _FakeDeviceDb) -> None:
            super().__init__()
            self.__dict__ = inner.__dict__
            self.tokens: dict[bytes, dict[str, Any]] = {
                sha256_bytes(b"tok-dev"): {"tenant_id": TENANT_A, "user_id": OWNER_A, "workspace_id": "ws-1"}
            }

        def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
            if "resolve_api_token" in sql:
                return self.tokens.get(params[0])
            return None

    api_db = _CapFakeApiDb(db)
    app = FastAPI()

    async def _require_scope() -> Any:
        return type(
            "_Scope", (), {"tenant_id": TENANT_A, "owner_user_id": OWNER_A, "user_id": OWNER_A, "workspace_id": "ws-1"}
        )()

    app.include_router(build_device_router(lambda: api_db, _require_scope))
    hdr = {"Authorization": "Bearer tok-dev"}

    with TestClient(app) as client:
        # 1. Flag OFF -> DISABLED
        monkeypatch.setenv("AIAGENT_PROFILE", "development")
        monkeypatch.delenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", raising=False)
        monkeypatch.delenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", raising=False)
        monkeypatch.delenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", raising=False)
        monkeypatch.delenv("AIAGENT_API_DEVICE_RPC_KEY", raising=False)
        r_off = client.get("/v1/devices/capabilities", headers=hdr)
        assert r_off.status_code == 200
        assert r_off.json()["state"] == "DISABLED"
        assert r_off.json()["enabled"] is False

        # 2. Flag ON + unwired -> UNWIRED
        monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
        r_unwired = client.get("/v1/devices/capabilities", headers=hdr)
        assert r_unwired.status_code == 200
        assert r_unwired.json()["state"] == "UNWIRED"
        assert r_unwired.json()["enabled"] is False

        # 3. Flag ON + wired in development -> READY_DEV
        monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:9999")
        monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", "ab" * 32)
        monkeypatch.setenv("AIAGENT_API_DEVICE_RPC_KEY", "ab" * 32)
        r_ready = client.get("/v1/devices/capabilities", headers=hdr)
        assert r_ready.status_code == 200
        assert r_ready.json()["state"] == "READY_DEV"
        assert r_ready.json()["enabled"] is True

        # 4. Production -> DISABLED even if flag on & wired
        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        r_prod = client.get("/v1/devices/capabilities", headers=hdr)
        assert r_prod.status_code == 200
        assert r_prod.json()["state"] == "DISABLED"
        assert r_prod.json()["productionReady"] is False

        # 5. Emergency stop invokes best-effort gateway device.disconnect RPC
        monkeypatch.setenv("AIAGENT_PROFILE", "development")
        dev_id = uuid7()
        db.devices[f"{TENANT_A}:{OWNER_A}:{dev_id}"] = {
            "id": dev_id,
            "device_id": dev_id,
            "tenant_id": TENANT_A,
            "owner_user_id": OWNER_A,
            "workspace_id": "ws-1",
            "identity_id": uuid7(),
            "display_name": "dev-1",
            "origin": "https://localhost",
            "device_claim_epoch": 1,
            "connection_generation": 1,
            "revocation_generation": 0,
            "online": True,
            "paused": False,
            "stopped": False,
            "emergency_stopped": False,
            "revoked": False,
            "last_seen_at": None,
            "created_at": "2026-01-01T00:00:00Z",
        }
        rpc_calls: list[tuple[str, dict[str, Any]]] = []

        class _FakeRpcClient:
            def __init__(self, endpoint: str, caller: str, key: bytes, **_kw: Any) -> None:
                del endpoint, caller, key

            async def call(self, method: str, body: dict[str, Any]) -> dict[str, Any]:
                rpc_calls.append((method, body))
                return {"disconnected": True}

        monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:9999")
        monkeypatch.setenv("AIAGENT_API_DEVICE_RPC_KEY", "ab" * 32)
        monkeypatch.setattr("aiagent_core.rpc.RpcClient", _FakeRpcClient)
        stop_res = client.post(f"/v1/devices/{dev_id}/emergency-stop", headers=hdr)
        assert stop_res.status_code == 200
        assert rpc_calls == [
            (
                "device.disconnect",
                {
                    "tenantId": TENANT_A,
                    "ownerUserId": OWNER_A,
                    "deviceId": dev_id,
                    "reason": "EMERGENCY_STOP",
                },
            )
        ]
