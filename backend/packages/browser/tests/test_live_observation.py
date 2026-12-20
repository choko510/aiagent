"""Unit & integration tests for Browser Live Observation producer, dual-stage Privacy Gate, and worker isolation."""

from __future__ import annotations

import hashlib
import http.server
import os
import socketserver
import threading
from dataclasses import replace

import pytest
from aiagent_browser import (
    Authority,
    BrowserError,
    BrowserSessionService,
    BrowserTarget,
    FixtureResponse,
    FrameProducerConfig,
    LiveObservationManager,
    PlaywrightBrowserWorker,
    PrivacyGate,
    PrivacyInspection,
    RawCaptureResult,
    State,
    TabSummary,
    safe_origin_of,
)
from test_sessions import MockAuth, MockFence, MockFixtures, MockGate, MockRedactor


class FakeLiveWorker:
    """In-memory worker simulating multi-tab DOM, scroll, privacy changes, and bounded JPEG bytes."""

    def __init__(self) -> None:
        self.sessions: dict[str, dict[str, dict]] = {}
        self.active_tab: dict[str, str] = {}
        self.next_tab: dict[str, int] = {}
        self.busy = False
        self.crashed = False
        self.inspect_raises = False
        self.mutate_during_capture: dict[str, str] = {}
        self.oversized_frame = False
        self.capture_calls = 0

    async def start(self, session_id: str) -> None:
        self.crashed = False
        self.sessions[session_id] = {
            "tab-1": {
                "url": "fixture://alpha.test/",
                "html": "<h1>alpha</h1>",
                "title": "Alpha",
                "page_generation": 1,
                "scroll_y": 0,
                "frame_count": 1,
            }
        }
        self.active_tab[session_id] = "tab-1"
        self.next_tab[session_id] = 2

    async def render(self, session_id: str, html: str, *, origin_url: str | None = None, status: int = 200) -> str:
        del status
        if self.crashed:
            raise BrowserError("BROWSER_CRASHED")
        tid = self.active_tab[session_id]
        tab = self.sessions[session_id][tid]
        tab["html"] = html
        if origin_url is not None:
            tab["url"] = origin_url
        tab["page_generation"] += 1
        if "type='password'" in html or 'type="password"' in html or "data-auth-wall" in html:
            return "NEEDS_LOGIN"
        return "OK"

    async def set_tab_url(self, session_id: str, url: str | None, *, tab_id: str | None = None) -> None:
        tid = tab_id or self.active_tab[session_id]
        self.sessions[session_id][tid]["url"] = url

    async def observe(self, session_id: str) -> str:
        if self.crashed:
            raise BrowserError("BROWSER_CRASHED")
        tid = self.active_tab[session_id]
        return str(self.sessions[session_id][tid]["html"])

    async def click(self, session_id: str, target: BrowserTarget, *, timeout_ms: int = 5000) -> str:
        del target, timeout_ms
        if self.crashed:
            raise BrowserError("BROWSER_CRASHED")
        return "OK"

    async def submit(self, session_id: str, target: BrowserTarget, inputs=(), *, timeout_ms: int = 5000) -> str:
        del session_id, target, inputs, timeout_ms
        return "OK"

    async def close(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)
        self.active_tab.pop(session_id, None)

    async def open_tab(
        self, session_id: str, *, html: str = "<h1>tab2</h1>", url: str = "fixture://alpha.test/tab2"
    ) -> TabSummary:
        seq = self.next_tab[session_id]
        self.next_tab[session_id] += 1
        tid = f"tab-{seq}"
        self.sessions[session_id][tid] = {
            "url": url,
            "html": html,
            "title": f"Tab {seq}",
            "page_generation": 1,
            "scroll_y": 0,
            "frame_count": 1,
        }
        return TabSummary(
            tab_id=tid, title=f"Tab {seq}", safe_origin=safe_origin_of(url), active=False, page_generation=1
        )

    async def list_tabs(self, session_id: str) -> list[TabSummary]:
        if session_id not in self.sessions:
            raise BrowserError("BROWSER_CRASHED")
        act = self.active_tab[session_id]
        return [
            TabSummary(
                tab_id=tid,
                title=t["title"],
                safe_origin=safe_origin_of(t["url"]),
                active=(tid == act),
                page_generation=t["page_generation"],
            )
            for tid, t in self.sessions[session_id].items()
        ]

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary:
        if session_id not in self.sessions:
            raise BrowserError("BROWSER_CRASHED")
        if tab_id not in self.sessions[session_id]:
            raise BrowserError("TAB_NOT_FOUND")
        self.active_tab[session_id] = tab_id
        t = self.sessions[session_id][tab_id]
        t["page_generation"] += 1
        return TabSummary(
            tab_id=tab_id,
            title=t["title"],
            safe_origin=safe_origin_of(t["url"]),
            active=True,
            page_generation=t["page_generation"],
        )

    async def scroll(self, session_id: str, *, delta_y: int = 300, tab_id: str | None = None) -> None:
        tid = tab_id or self.active_tab[session_id]
        self.sessions[session_id][tid]["scroll_y"] += delta_y

    async def inspect_privacy(self, session_id: str, tab_id: str | None = None) -> PrivacyInspection:
        if self.crashed or session_id not in self.sessions:
            raise BrowserError("BROWSER_CRASHED")
        if self.inspect_raises:
            raise RuntimeError("inspector crashed")
        tid = tab_id or self.active_tab[session_id]
        t = self.sessions[session_id].get(tid)
        if t is None:
            raise BrowserError("TAB_NOT_FOUND")
        html = str(t["html"]).lower()
        reason = None
        if "type='password'" in html or 'type="password"' in html:
            reason = "PASSWORD_FIELD"
        elif "one-time-code" in html or "otp" in html:
            reason = "OTP_FIELD"
        elif "autocomplete='cc-" in html or 'autocomplete="cc-' in html:
            reason = "PAYMENT_FIELD"
        elif "data-captcha='true'" in html or 'data-captcha="true"' in html or "g-recaptcha" in html:
            reason = "CAPTCHA"
        elif "data-auth-wall" in html or "data-sensitive" in html:
            reason = "AUTH_WALL"
        elif "<canvas" in html or "<video" in html:
            reason = "UNINSPECTABLE_MEDIA"
        elif "cross-origin-iframe" in html:
            reason = "CROSS_ORIGIN_IFRAME"
        elif "type='file'" in html or 'type="file"' in html:
            reason = "FILE_INPUT"

        sig_raw = f"{t['url']}|{t['scroll_y']}|{len(html)}|{t['page_generation']}|{reason}"
        sig = hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()
        return PrivacyInspection(
            allowed=(reason is None),
            reason=reason,
            tab_id=tid,
            page_generation=t["page_generation"],
            frame_count=int(t["frame_count"]),
            dom_signature=sig,
            safe_origin=safe_origin_of(t["url"]),
            url=t["url"],
        )

    async def capture_frame(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format="jpeg",
        quality=70,
        max_width=1280,
        max_height=720,
        max_bytes=512 * 1024,
        skip_if_busy=True,
    ) -> RawCaptureResult | None:
        del image_format, quality
        if self.crashed or session_id not in self.sessions:
            raise BrowserError("BROWSER_CRASHED")
        if skip_if_busy and self.busy:
            return None
        tid = tab_id or self.active_tab[session_id]
        t = self.sessions[session_id][tid]
        self.capture_calls += 1
        if self.oversized_frame:
            raise BrowserError("FRAME_TOO_LARGE")
        payload = f"JPEG:{tid}:{t['scroll_y']}:{self.capture_calls}".encode()
        if len(payload) > max_bytes:
            raise BrowserError("FRAME_TOO_LARGE")
        if tid in self.mutate_during_capture:
            # Simulate a sensitive DOM mutation happening mid-capture before Stage 2 pre-publish check!
            t["html"] = self.mutate_during_capture.pop(tid)
        return RawCaptureResult(
            data=payload,
            width=min(1280, max_width),
            height=min(720, max_height),
            mime_type="image/jpeg",
            tab_id=tid,
            page_generation=t["page_generation"],
        )


def _auth(task_id: str = "task-1", lease_epoch: str = "1") -> Authority:
    return Authority(
        tenant_id="tenant-1",
        owner_user_id="owner-1",
        task_id=task_id,
        run_id="run-1",
        goal_revision="1",
        lease_epoch=lease_epoch,
        worker_ref="w-1",
    )


def test_privacy_gate_allowlist_and_sensitive_urls() -> None:
    assert safe_origin_of("https://user:pass@example.com/path?tok=1") is None
    assert safe_origin_of("javascript:alert(1)") is None
    assert safe_origin_of("http://127.0.0.1:8080/dashboard?token=abc") == "http://127.0.0.1:8080"
    assert safe_origin_of("fixture://alpha.test/checkout?x=1") == "fixture://alpha.test"

    # Default empty allowlist denies everything
    closed_gate = PrivacyGate()
    assert closed_gate.evaluate_url("fixture://alpha.test/ok", state=State.ACTIVE, mode="AGENT") == (
        False,
        "ORIGIN_NOT_ALLOWLISTED",
    )

    # Wildcard "*" is ignored/rejected
    wildcard_gate = PrivacyGate(allowed_origins=frozenset({"*"}))
    assert wildcard_gate.allowed_origins == frozenset()
    assert wildcard_gate.evaluate_url("https://evil.test/a", state=State.ACTIVE, mode="AGENT") == (
        False,
        "ORIGIN_NOT_ALLOWLISTED",
    )

    gate = PrivacyGate(allowed_origins=frozenset({"fixture://*", "http://127.0.0.1:*", "https://safe.test"}))
    assert gate.evaluate_url("https://safe.test/catalog", state=State.ACTIVE, mode="AGENT") == (True, None)
    assert gate.evaluate_url("https://safe.test/login", state=State.ACTIVE, mode="AGENT") == (False, "SENSITIVE_URL")
    assert gate.evaluate_url("https://safe.test/auth/otp", state=State.ACTIVE, mode="AGENT") == (False, "SENSITIVE_URL")
    assert gate.evaluate_url("https://safe.test/checkout", state=State.ACTIVE, mode="AGENT") == (False, "SENSITIVE_URL")
    assert gate.evaluate_url("about:blank", state=State.ACTIVE, mode="AGENT") == (False, "INDETERMINATE")
    assert gate.evaluate_url("https://safe.test/catalog", state=State.ACTIVE, mode="HUMAN") == (
        False,
        "SESSION_NOT_AGENT",
    )
    assert gate.evaluate_url("https://safe.test/catalog", state=State.PAUSED, mode="AGENT") == (
        False,
        "SESSION_NOT_AGENT",
    )


@pytest.mark.asyncio
async def test_dual_stage_privacy_gate_pre_capture_and_pre_publish_purge() -> None:
    worker = FakeLiveWorker()
    gate = PrivacyGate(allowed_origins=frozenset({"fixture://*"}))
    mgr = LiveObservationManager(worker=worker, privacy_gate=gate, config=FrameProducerConfig(fps=2.0))
    sid = "01940000-0000-7000-8000-000000000001"
    await worker.start(sid)
    mgr.attach_session(sid, state=State.ACTIVE, mode="AGENT", session_generation=1, tab_id="tab-1", page_generation=1)
    sub = mgr.subscribe(sid, "sub-1")
    try:
        # 1. Safe page produces frame and hides raw bytes in repr
        evt1 = await mgr.capture_once(sid)
        assert evt1 is not None and evt1.kind == "frame" and evt1.frame is not None
        assert evt1.frame.frame_seq == 1
        assert "JPEG:tab-1" not in repr(evt1.frame)
        popped1 = await mgr.pop_event("sub-1", wait_seconds=0.1)
        assert popped1 is not None and popped1.kind == "frame"

        # 2. Pre-capture blocks sensitive DOM types & wipes cache/queue
        for sensitive_html, expected_reason in [
            ("<input type='password'>", "PASSWORD_FIELD"),
            ("<input autocomplete='one-time-code'>", "OTP_FIELD"),
            ("<input autocomplete='cc-number'>", "PAYMENT_FIELD"),
            ("<div data-captcha='true'></div>", "CAPTCHA"),
            ("<canvas width='100' height='100'></canvas>", "UNINSPECTABLE_MEDIA"),
            ("<video src='a.mp4'></video>", "UNINSPECTABLE_MEDIA"),
            ("<input type='file'>", "FILE_INPUT"),
            ("<div data-auth-wall='true'></div>", "AUTH_WALL"),
            ("<iframe class='cross-origin-iframe'></iframe>", "CROSS_ORIGIN_IFRAME"),
        ]:
            # First push a safe frame into queue so we prove block purges queued frames
            await worker.render(sid, "<h1>Safe</h1>")
            mgr.update_session_state(sid, page_generation=worker.sessions[sid]["tab-1"]["page_generation"])
            safe_evt = await mgr.capture_once(sid)
            assert safe_evt is not None and safe_evt.kind == "frame"
            assert any(item.kind == "frame" for item in sub.queue)

            await worker.render(sid, sensitive_html)
            mgr.update_session_state(sid, page_generation=worker.sessions[sid]["tab-1"]["page_generation"])
            blk_evt = await mgr.capture_once(sid)
            assert blk_evt is not None and blk_evt.kind == "status"
            assert blk_evt.state == "PRIVACY_BLOCKED"
            assert blk_evt.reason == expected_reason
            assert blk_evt.wipe_frame is True
            assert blk_evt.frame is None
            # Queued frame must be purged; only the PRIVACY_BLOCKED status remains
            assert all(item.kind != "frame" for item in sub.queue)
            sub.queue.clear()

        # 3. Indeterminate inspector error fails closed to PRIVACY_BLOCKED
        await worker.render(sid, "<h1>Safe again</h1>")
        mgr.update_session_state(sid, page_generation=worker.sessions[sid]["tab-1"]["page_generation"])
        worker.inspect_raises = True
        indet = await mgr.capture_once(sid)
        assert indet is not None and indet.state == "PRIVACY_BLOCKED" and indet.reason == "INDETERMINATE"
        worker.inspect_raises = False

        # 4. Pre-publish Stage 2 detects mid-capture DOM mutation to password page & drops bytes
        await worker.render(sid, "<h1>Before Capture</h1>")
        mgr.update_session_state(sid, page_generation=worker.sessions[sid]["tab-1"]["page_generation"])
        worker.mutate_during_capture["tab-1"] = "<input type='password' value='s3cr3t'>"
        stage2 = await mgr.capture_once(sid)
        assert stage2 is not None and stage2.kind == "status"
        assert stage2.state == "PRIVACY_BLOCKED"
        assert stage2.frame is None
        assert mgr.audit_snapshot(sid)["privacyState"] == "PRIVACY_BLOCKED"
    finally:
        await mgr.shutdown()


@pytest.mark.asyncio
async def test_tab_switch_clears_cached_frame_and_isolates_sessions() -> None:
    worker = FakeLiveWorker()
    gate = PrivacyGate(allowed_origins=frozenset({"fixture://*"}))
    mgr = LiveObservationManager(worker=worker, privacy_gate=gate)
    sid_a = "01940000-0000-7000-8000-00000000000a"
    sid_b = "01940000-0000-7000-8000-00000000000b"
    await worker.start(sid_a)
    await worker.start(sid_b)
    tab2 = await worker.open_tab(sid_a, html="<h1>Tab 2 Safe</h1>", url="fixture://alpha.test/tab2")
    mgr.attach_session(sid_a)
    mgr.attach_session(sid_b)
    sub_a = mgr.subscribe(sid_a, "sub-a")
    try:
        evt1 = await mgr.capture_once(sid_a)
        assert evt1 is not None and evt1.kind == "frame" and evt1.tab_id == "tab-1"
        assert len(sub_a.queue) == 1

        # Switch tab -> old frame purged from queue and last_frame cleared
        selected = await mgr.select_tab(sid_a, tab2.tab_id)
        assert selected.tab_id == tab2.tab_id
        assert all(item.kind != "frame" for item in sub_a.queue)
        assert sub_a.queue[-1].wipe_frame is True

        # New capture comes from tab-2 only
        sub_a.queue.clear()
        evt2 = await mgr.capture_once(sid_a)
        assert evt2 is not None and evt2.kind == "frame" and evt2.tab_id == tab2.tab_id

        # Session B cannot select Session A's tab-2
        with pytest.raises(BrowserError, match="TAB_NOT_FOUND"):
            await mgr.select_tab(sid_b, tab2.tab_id)
    finally:
        await mgr.shutdown()


@pytest.mark.asyncio
async def test_non_blocking_agent_priority_and_bounded_slow_viewer_queue() -> None:
    worker = FakeLiveWorker()
    gate = PrivacyGate(allowed_origins=frozenset({"fixture://*"}))
    cfg = FrameProducerConfig(fps=5.0, max_queue_size=2, max_viewers_per_session=2)
    mgr = LiveObservationManager(worker=worker, privacy_gate=gate, config=cfg)
    sid = "01940000-0000-7000-8000-000000000002"
    await worker.start(sid)
    mgr.attach_session(sid)
    sub = mgr.subscribe(sid, "slow-viewer")
    try:
        # When worker is busy with Agent action, capture_once yields without blocking
        worker.busy = True
        assert await mgr.capture_once(sid) is None
        worker.busy = False

        # Produce 10 frames without consuming -> queue stays bounded at 2, oldest 8 dropped
        for i in range(10):
            await worker.scroll(sid, delta_y=50)
            evt = await mgr.capture_once(sid)
            assert evt is not None and evt.kind == "frame"
            assert evt.frame is not None and evt.frame.frame_seq == i + 1
        assert len(sub.queue) == 2
        assert sub.frames_dropped == 8
        seqs = [item.frame.frame_seq for item in sub.queue if item.frame is not None]
        assert seqs == [9, 10]

        # Pausing / unsubscribing stops producer task
        mgr.pause_viewer("slow-viewer")
        assert await mgr.capture_once(sid) is None
        mgr.unsubscribe("slow-viewer")
        assert mgr.audit_snapshot(sid)["activeViewers"] == 0
    finally:
        await mgr.shutdown()


@pytest.mark.asyncio
async def test_service_takeover_crash_and_cancel_revoke_observation() -> None:
    worker = FakeLiveWorker()
    fence = MockFence()
    auth = MockAuth()
    fixtures = MockFixtures()
    fixtures.data["fixture://alpha.test/safe"] = FixtureResponse(200, "<h1>Safe Page</h1>")
    gate_port = MockGate()
    mgr = LiveObservationManager(worker=worker, privacy_gate=PrivacyGate(allowed_origins=frozenset({"fixture://*"})))
    ids = iter(
        [
            "01940000-0000-7000-8000-000000000010",
            "01940000-0000-7000-8000-000000000011",
        ]
    )
    svc = BrowserSessionService(
        worker=worker,
        authority=auth,
        fence=fence,
        fixture_gate=gate_port,
        fixture=fixtures,
        redactor=MockRedactor(),
        new_id=lambda: next(ids),
        allowed_fixture_hosts=frozenset({"alpha.test"}),
        live_observer=mgr,
    )
    a1 = _auth(lease_epoch="1")
    view = await svc.create(a1)
    await svc.navigate(view.session_id, a1, "fixture://alpha.test/safe")
    sub = mgr.subscribe(view.session_id, "sub-1")
    assert await mgr.capture_once(view.session_id) is not None
    assert len(sub.queue) == 1

    # Human takeover immediately revokes live observation and wipes queue
    a_human = replace(a1, lease_epoch="2")
    await svc.takeover(view.session_id, a1, a_human)
    assert not mgr.has_session(view.session_id)
    assert all(item.kind != "frame" for item in sub.queue)
    assert sub.queue[-1].state == "ENDED"

    # Second session: cancel revokes observation
    a2 = _auth(task_id="task-2", lease_epoch="1")
    view2 = await svc.create(a2)
    await svc.navigate(view2.session_id, a2, "fixture://alpha.test/safe")
    sub2 = mgr.subscribe(view2.session_id, "sub-2")
    await svc.cancel(view2.session_id, a2)
    assert not mgr.has_session(view2.session_id)
    assert sub2.closed is True
    await mgr.shutdown()


@pytest.mark.asyncio
async def test_playwright_worker_or_local_http_server_integration() -> None:
    """Real PlaywrightBrowserWorker against a local safe HTTP server; skips cleanly if Chromium binary is unavailable."""

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/login":
                body = b"<h1>Login</h1><form><input type='password' name='pw'></form>"
            else:
                body = b"<h1>Safe Catalog</h1><div style='height:1800px'>Item 1</div><p id='bottom'>Bottom</p>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    class _ReusableTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _ReusableTCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    worker = PlaywrightBrowserWorker()
    mgr = LiveObservationManager(
        worker=worker,
        privacy_gate=PrivacyGate(allowed_origins=frozenset({f"http://127.0.0.1:{port}"})),
        config=FrameProducerConfig(fps=2.0, max_width=1280, max_height=720),
    )
    sid = "01940000-0000-7000-8000-000000000099"
    try:
        try:
            await worker.start(sid)
        except BrowserError as exc:
            if (
                exc.code == "BROWSER_START_BLOCKED"
                and os.environ.get("AIAGENT_REQUIRE_BROWSER") != "1"
                and os.environ.get("AIAGENT_REQUIRE_CHROMIUM") != "1"
            ):
                pytest.skip("NOT_RUN: Camoufox binary/prerequisites unavailable in environment")
            raise
        safe_url = f"http://127.0.0.1:{port}/catalog"
        await worker.render(
            sid,
            "<h1>Safe Catalog</h1>"
            "<div style='height:600px;background:#ffffff'>Top Section</div>"
            "<div style='height:1200px;background:#1e3a8a;color:#ffffff'>Scrolled Section</div>",
            origin_url=safe_url,
        )
        mgr.attach_session(sid, state=State.ACTIVE, mode="AGENT", page_generation=2)
        sub1 = mgr.subscribe(sid, "v1")
        sub2 = mgr.subscribe(sid, "v2")
        evt1 = await mgr.capture_once(sid)
        assert evt1 is not None and evt1.kind == "frame" and evt1.frame is not None
        assert evt1.frame.data[:2] == b"\xff\xd8"  # Valid JPEG header
        await worker.scroll(sid, delta_y=500)
        evt2 = await mgr.capture_once(sid)
        assert evt2 is not None and evt2.kind == "frame" and evt2.frame is not None
        assert evt2.frame.data[:2] == b"\xff\xd8"
        assert evt2.frame.frame_seq > evt1.frame.frame_seq
        assert evt2.frame.data != evt1.frame.data
        assert 1 <= len(sub1.queue) <= mgr.config.max_queue_size
        assert 1 <= len(sub2.queue) <= mgr.config.max_queue_size

        # Real Chromium DOM privacy gate blocks password page and purges viewer queues
        login_url = f"http://127.0.0.1:{port}/login"
        await worker.render(sid, "<h1>Login</h1><form><input type='password' name='pw'></form>", origin_url=login_url)
        mgr.update_session_state(sid, page_generation=3)
        evt3 = await mgr.capture_once(sid)
        assert evt3 is not None and evt3.kind == "status" and evt3.state == "PRIVACY_BLOCKED"
        assert all(item.kind != "frame" for item in sub1.queue)
        assert all(item.kind != "frame" for item in sub2.queue)
    finally:
        await mgr.shutdown()
        await worker.shutdown()
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_playwright_worker_live_observe_methods_with_stub_page() -> None:
    """Exercise PlaywrightBrowserWorker multi-tab, inspect_privacy, cross-origin iframe, and capture_frame."""
    from aiagent_browser.worker import _PrivatePage, _PrivateTab

    class _FakeFrame:
        def __init__(self, url: str, inspect_res: dict | Exception) -> None:
            self.url = url
            self._res = inspect_res

        async def evaluate(self, _script: str):
            if isinstance(self._res, Exception):
                raise self._res
            return self._res

    class _FakePage:
        def __init__(self, url: str, title: str = "Safe") -> None:
            self.url = url
            self._title = title
            self.closed = False
            self.viewport_size = {"width": 1600, "height": 900}
            self.main_frame = _FakeFrame(
                url,
                {
                    "reason": None,
                    "title": title,
                    "scrollX": 0,
                    "scrollY": 0,
                    "innerWidth": 1280,
                    "innerHeight": 720,
                    "elementCount": 5,
                    "textLen": 20,
                },
            )
            self.frames = [self.main_frame]
            self.scroll_calls: list[int] = []
            self.screenshot_bytes = b"\xff\xd8\xff\xe0FAKEJPEG"

        def is_closed(self) -> bool:
            return self.closed

        async def title(self) -> str:
            return self._title

        async def set_viewport_size(self, vp: dict[str, int]) -> None:
            self.viewport_size = dict(vp)

        async def screenshot(self, **_kwargs) -> bytes:
            return self.screenshot_bytes

        async def evaluate(self, _script: str, arg=None):
            if isinstance(arg, int):
                self.scroll_calls.append(arg)

        async def close(self) -> None:
            self.closed = True

    class _FakeContext:
        def __init__(self) -> None:
            self.created: list[_FakePage] = []

        async def new_page(self) -> _FakePage:
            p = _FakePage("https://safe.test/tab2", "Tab 2")
            self.created.append(p)
            return p

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        def is_connected(self) -> bool:
            return True

    worker = PlaywrightBrowserWorker()
    worker._browser = _FakeBrowser()  # type: ignore[assignment]
    ctx = _FakeContext()
    p1 = _FakePage("https://safe.test/home?token=secret", "Home")
    sid = "01940000-0000-7000-8000-000000000055"
    worker._pages[sid] = _PrivatePage(
        context=ctx,  # type: ignore[arg-type]
        page=p1,  # type: ignore[arg-type]
        tabs={"tab-1": _PrivateTab(tab_id="tab-1", page=p1)},  # type: ignore[arg-type]
        active_tab_id="tab-1",
        next_tab_seq=2,
    )

    tabs = await worker.list_tabs(sid)
    assert len(tabs) == 1
    assert tabs[0].safe_origin == "https://safe.test"  # query token stripped!

    # Capture clamps oversized viewport down to max_width/max_height
    raw = await worker.capture_frame(sid, max_width=1280, max_height=720)
    assert raw is not None and raw.width == 1280 and raw.height == 720
    assert raw.data.startswith(b"\xff\xd8")

    # Max bytes guard
    p1.screenshot_bytes = b"X" * 5000
    with pytest.raises(BrowserError, match="FRAME_TOO_LARGE"):
        await worker.capture_frame(sid, max_bytes=1024)

    # Scroll delegates to page
    await worker.scroll(sid, delta_y=250)
    assert p1.scroll_calls == [250]

    # Cross-origin iframe detected as CROSS_ORIGIN_IFRAME
    p1.frames.append(_FakeFrame("https://evil.other/embed", {}))
    insp_iframe = await worker.inspect_privacy(sid)
    assert insp_iframe.allowed is False and insp_iframe.reason == "CROSS_ORIGIN_IFRAME"

    # Open and switch tab
    t2 = await worker.open_tab(sid)
    assert t2.tab_id == "tab-2"
    sel = await worker.select_tab(sid, "tab-2")
    assert sel.tab_id == "tab-2" and sel.active is True
    await worker.close_tab(sid, "tab-1")
    assert [t.tab_id for t in await worker.list_tabs(sid)] == ["tab-2"]
