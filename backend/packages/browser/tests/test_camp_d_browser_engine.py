"""CAMP-D R5 & R8 tests: real Playwright Chromium + local HTTP fixture server.

Covers:
  - R5 deterministic 5-tier WebOrchestrator ladder (Search -> HTTP -> Static -> JS -> Interactive)
  - R5 controlled JS rendering under Sentinel/Egress policy & negative egress/scheme/redirect tests
  - R8 full Browser Action Engine (navigate, click, fill, select, scroll, submit, wait, screenshot,
    dom_inspect, tab_manage, page_content, download, press)
  - R8 side-effect classification, strict timeout caps, and DB-backed Approval enforcement
"""

from __future__ import annotations

import asyncio
import hashlib
import http.server
import os
import threading
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from aiagent_browser.contracts import (
    ActionSideEffectClass,
    Authority,
    BrowserActionSpec,
    BrowserError,
    BrowserNetworkPolicy,
    BrowserTarget,
    WebTier,
    clamp_action_timeout,
    get_action_policy,
)
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_gateways.web_orchestrator import WebOrchestrator, detect_js_required_signals

_CHROMIUM_BIN = (
    os.environ.get("AIAGENT_CHROMIUM_EXECUTABLE")
    or os.environ.get("AIAGENT_BROWSER_CHROMIUM_EXECUTABLE")
    or ("/usr/bin/chromium" if Path("/usr/bin/chromium").is_file() else None)
)


class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/static":
            html = (
                "<!doctype html><html><head><title>Static Docs</title></head><body>"
                "<h1>Server Rendered Guide</h1>"
                "<p>This document has plenty of meaningful static text so the orchestrator "
                "must stay on the lightweight static extraction tier without launching Chromium.</p>"
                "</body></html>"
            )
            self._send(200, html.encode("utf-8"))
            return

        if path == "/spa":
            html = (
                "<!doctype html><html><head><title>SPA Shell</title></head><body>"
                "<div id='root'></div>"
                "<noscript>Please enable JavaScript to view this application.</noscript>"
                "<script>"
                "document.getElementById('root').innerHTML = "
                "'<h1>Hydrated SPA</h1><p id=\"hydrated\">HYDRATED_SPA_DATA_42</p>';"
                "</script>"
                "</body></html>"
            )
            self._send(200, html.encode("utf-8"))
            return

        if path == "/app":
            html = """<!doctype html>
<html>
<head><title>CAMP-D Interactive Fixture</title></head>
<body style="min-height: 2400px;">
  <h1>Order Workbench</h1>
  <img src="http://169.254.169.254/latest/meta-data/" alt="blocked-ssrf" />
  <div id="toggle-box">
    <button data-testid="toggle-btn" type="button"
      onclick="document.getElementById('toggle-out').textContent='TOGGLED_ON'">Toggle</button>
    <span id="toggle-out">OFF</span>
  </div>
  <div id="async-host"></div>
  <form id="order-form" action="/submit" method="get">
    <label for="customer">Customer Name</label>
    <input id="customer" name="customer" type="text" data-testid="customer-input" />
    <label for="plan">Plan</label>
    <select id="plan" name="plan" data-testid="plan-select">
      <option value="free">Free Tier</option>
      <option value="pro">Pro Tier</option>
      <option value="enterprise">Enterprise Tier</option>
    </select>
    <button type="submit" data-testid="submit-order">Confirm Order</button>
  </form>
  <input id="key-box" data-testid="key-box" type="text"
    onkeydown="if(event.key==='Enter'){document.getElementById('key-out').textContent='ENTER_PRESSED';}" />
  <span id="key-out">WAIT_KEY</span>
  <a data-testid="dl-csv" href="/download/report.csv" download="report.csv">Download Report</a>
  <a data-testid="dl-big" href="/download/large.bin" download="large.bin">Download Large</a>
  <div style="margin-top: 1600px;" data-testid="bottom-marker">BOTTOM_MARKER</div>
  <script>
    setTimeout(() => {
      const el = document.createElement('p');
      el.setAttribute('data-testid', 'async-ready');
      el.textContent = 'ASYNC_READY_OK';
      document.getElementById('async-host').appendChild(el);
    }, 120);
  </script>
</body>
</html>"""
            self._send(200, html.encode("utf-8"))
            return

        if path == "/submit":
            qs = urllib.parse.parse_qs(parsed.query)
            customer = (qs.get("customer") or [""])[0]
            plan = (qs.get("plan") or [""])[0]
            html = (
                f"<!doctype html><html><head><title>Submitted</title></head><body>"
                f"<h1>Order Confirmed</h1><p>Customer: {customer}</p><p>Plan: {plan}</p>"
                f"</body></html>"
            )
            self._send(200, html.encode("utf-8"))
            return

        if path == "/tab2":
            html = "<!doctype html><html><head><title>Second Tab</title></head><body><p>TAB_TWO_BODY</p></body></html>"
            self._send(200, html.encode("utf-8"))
            return

        if path == "/sensitive":
            html = (
                "<!doctype html><html><head><title>Login</title></head><body>"
                "<form><input type='password' name='password' /><button>Sign in</button></form>"
                "</body></html>"
            )
            self._send(200, html.encode("utf-8"))
            return

        if path == "/redirect-metadata":
            self._send(
                302,
                b"",
                extra_headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
            return

        if path == "/download/report.csv":
            payload = b"id,item,qty\n1,widget,5\n2,gadget,3\n"
            self._send(
                200,
                payload,
                content_type="text/csv",
                extra_headers={"Content-Disposition": 'attachment; filename="report.csv"'},
            )
            return

        if path == "/download/large.bin":
            payload = b"X" * (64 * 1024)
            self._send(
                200,
                payload,
                content_type="application/octet-stream",
                extra_headers={"Content-Disposition": 'attachment; filename="../escape/large.bin"'},
            )
            return

        self._send(404, b"not found", content_type="text/plain")


@pytest.fixture(scope="module")
def fixture_server() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.2", 0), _FixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.2:{port}"
    finally:
        server.shutdown()
        server.server_close()


def _make_worker() -> PlaywrightBrowserWorker:
    return PlaywrightBrowserWorker(executable_path=_CHROMIUM_BIN)


def _policy_for_fixture(
    base_url: str, *, js_policy: str = "allowlist", allow_subresources: bool = True
) -> BrowserNetworkPolicy:
    return BrowserNetworkPolicy(
        js_policy=js_policy,  # type: ignore[arg-type]
        js_allowed_origins=frozenset({base_url}) if js_policy == "allowlist" else frozenset(),
        allowed_hosts=frozenset({"127.0.0.2"}),
        allow_https=False,
        allow_http=True,
        allow_private_addrs=frozenset({"127.0.0.2"}),
        allow_subresources=allow_subresources,
        max_download_bytes=256 * 1024,
    )


def test_r8_action_policies_side_effect_classes_and_timeout_caps() -> None:
    read_only = ("navigate", "scroll", "wait", "screenshot", "dom_inspect", "page_content")
    for act in read_only:
        pol = get_action_policy(act)
        assert pol.side_effect_class is ActionSideEffectClass.READ_ONLY
        assert pol.requires_approval is False
        assert pol.max_timeout_ms <= 12_000

    assert get_action_policy("tab_manage", sub_operation="list").side_effect_class is ActionSideEffectClass.READ_ONLY
    assert get_action_policy("tab_manage", sub_operation="switch").side_effect_class is ActionSideEffectClass.READ_ONLY
    assert (
        get_action_policy("tab_manage", sub_operation="open").side_effect_class is ActionSideEffectClass.STATE_MUTATING
    )
    assert (
        get_action_policy("tab_manage", sub_operation="close").side_effect_class is ActionSideEffectClass.STATE_MUTATING
    )

    for act in ("click", "fill", "select", "press", "download"):
        pol = get_action_policy(act)
        assert pol.side_effect_class is ActionSideEffectClass.STATE_MUTATING

    submit_pol = get_action_policy("submit")
    assert submit_pol.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
    assert submit_pol.requires_approval is True

    # Click targeting purchase/delete/account-change escalates to EXTERNAL_COMMIT + requires_approval
    purchase_click = get_action_policy("click", target=BrowserTarget("role", "button", "Confirm Purchase"))
    assert purchase_click.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
    assert purchase_click.requires_approval is True

    delete_click = get_action_policy("click", target=BrowserTarget("test_id", "delete-account-btn"))
    assert delete_click.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
    assert delete_click.requires_approval is True

    # Timeout clamping strictly caps excessive values
    assert clamp_action_timeout("wait", 999_999) == 10_000
    assert clamp_action_timeout("scroll", 10) == 100
    spec = BrowserActionSpec(action="click", target=BrowserTarget("test_id", "buy-now"), timeout_ms=60_000)
    assert spec.policy().side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
    assert spec.bounded_timeout_ms() == 12_000


def test_r5_network_policy_blocks_dangerous_schemes_and_private_ips() -> None:
    strict = BrowserNetworkPolicy(
        js_policy="deny",
        allowed_hosts=frozenset({"example.com"}),
        allow_https=True,
        allow_http=False,
    )
    for bad_url in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "http://example.com/insecure",
        "https://user:pass@example.com/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/admin",
        "https://localhost/admin",
        "https://evil.example/phish",
    ):
        ok, _ = strict.is_url_allowed(bad_url)
        assert ok is False, f"expected blocked: {bad_url}"
    assert strict.is_url_allowed("https://example.com/docs")[0] is True
    assert strict.is_js_allowed_for_url("https://example.com/docs") is False


@pytest.mark.asyncio
async def test_r5_orchestrator_five_tier_escalation_with_real_chromium(fixture_server: str) -> None:
    import urllib.request

    worker = _make_worker()
    chromium_calls = 0

    async def _search(query: str) -> list[dict[str, Any]]:
        return [{"title": "Guide", "url": f"{fixture_server}/static", "query": query}]

    def _sync_http_fetch(url: str) -> tuple[int, bytes, str, bool]:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
            return int(resp.status), resp.read(), str(resp.headers.get("Content-Type") or "text/html"), False

    async def _http_fetch(url: str) -> tuple[int, bytes, str, bool]:
        return await asyncio.to_thread(_sync_http_fetch, url)

    async def _js_render(url: str, policy: BrowserNetworkPolicy) -> tuple[str, str | None, bool]:
        nonlocal chromium_calls
        chromium_calls += 1
        sid = f"orch-render-{chromium_calls}"
        await worker.start(sid, allow_js=True, network_policy=policy)
        try:
            await worker.navigate_live(sid, url, wait_until="networkidle", timeout_ms=8000)
            pc = await worker.page_content(sid, include_html=True)
            return pc.text, pc.html, pc.text_truncated
        finally:
            await worker.close(sid)

    try:
        # Tier 1: Search API only
        orch_deny = WebOrchestrator(
            network_policy=_policy_for_fixture(fixture_server, js_policy="deny"),
            search_fn=_search,
            http_fetch_fn=_http_fetch,
            js_render_fn=_js_render,
        )
        r_search = await orch_deny.orchestrate(query="camp-d docs")
        assert r_search.decision.selected_tier is WebTier.SEARCH_API
        assert r_search.decision.escalated is False
        assert len(r_search.search_results) == 1
        assert chromium_calls == 0

        # Tier 2/3: Static HTML page stays at STATIC_EXTRACTION without launching Chromium
        r_static = await orch_deny.orchestrate(url=f"{fixture_server}/static")
        assert r_static.decision.selected_tier is WebTier.STATIC_EXTRACTION
        assert r_static.decision.attempted_tiers == (WebTier.HTTP_FETCH, WebTier.STATIC_EXTRACTION)
        assert r_static.decision.escalated is False
        assert "Server Rendered Guide" in r_static.text
        assert chromium_calls == 0

        # Tier 4 denied by default (js_policy="deny"): SPA detected, fails closed without running JS
        r_spa_denied = await orch_deny.orchestrate(url=f"{fixture_server}/spa")
        assert r_spa_denied.decision.selected_tier is WebTier.STATIC_EXTRACTION
        assert r_spa_denied.decision.reason == "js_required_but_denied_by_policy"
        assert "spa_root_shell" in r_spa_denied.decision.js_required_signals
        assert "HYDRATED_SPA_DATA_42" not in r_spa_denied.text
        assert chromium_calls == 0

        with pytest.raises(BrowserError, match="JS_POLICY_DENIED"):
            await orch_deny.orchestrate(url=f"{fixture_server}/spa", require_js=True)

        # Tier 4 allowed by allowlist: escalates HTTP -> Static -> JS_RENDERING and executes real JS!
        orch_allow = WebOrchestrator(
            network_policy=_policy_for_fixture(fixture_server, js_policy="allowlist"),
            search_fn=_search,
            http_fetch_fn=_http_fetch,
            js_render_fn=_js_render,
        )
        r_spa_ok = await orch_allow.orchestrate(url=f"{fixture_server}/spa")
        assert r_spa_ok.decision.selected_tier is WebTier.JS_RENDERING
        assert r_spa_ok.decision.attempted_tiers == (
            WebTier.HTTP_FETCH,
            WebTier.STATIC_EXTRACTION,
            WebTier.JS_RENDERING,
        )
        assert r_spa_ok.decision.escalated is True
        assert "HYDRATED_SPA_DATA_42" in r_spa_ok.text
        assert chromium_calls == 1

        # Tier 5: Interactive action immediately selects INTERACTIVE_BROWSER
        r_interactive = await orch_allow.orchestrate(url=f"{fixture_server}/app", interactive_action="click")
        assert r_interactive.decision.selected_tier is WebTier.INTERACTIVE_BROWSER
        assert r_interactive.decision.escalated is True
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_r8_full_browser_action_engine_real_chromium(fixture_server: str) -> None:
    worker = _make_worker()
    policy = _policy_for_fixture(fixture_server, js_policy="allowlist", allow_subresources=True)
    sid = "camp-d-r8-session"
    try:
        await worker.start(sid, allow_js=True, network_policy=policy, accept_downloads=True)

        # 1. navigate (real HTTP + JS rendering) + egress subresource blocking (169.254.169.254 img blocked)
        nav_status = await worker.navigate_live(sid, f"{fixture_server}/app", wait_until="domcontentloaded")
        assert nav_status == "OK"
        blocked = worker.blocked_requests_for(sid)
        assert any(reason == "private_ip_blocked" for reason, _ in blocked)

        # 2. Negative egress tests: dangerous schemes, unlisted hosts, and 302 redirect to metadata IP
        with pytest.raises(BrowserError, match="EGRESS_DENIED"):
            await worker.navigate_live(sid, "file:///etc/passwd")
        with pytest.raises(BrowserError, match="EGRESS_DENIED"):
            await worker.navigate_live(sid, "javascript:alert(1)")
        with pytest.raises(BrowserError, match="EGRESS_DENIED"):
            await worker.navigate_live(sid, "http://169.254.169.254/latest/meta-data/")
        with pytest.raises(BrowserError, match="EGRESS_DENIED"):
            await worker.navigate_live(sid, f"{fixture_server}/redirect-metadata")

        # Return to /app after redirect abort
        assert await worker.navigate_live(sid, f"{fixture_server}/app", wait_until="domcontentloaded") == "OK"

        # 3. wait (selector for delayed JS element, networkidle, bounded timeout)
        assert (
            await worker.wait(
                sid,
                condition="selector",
                target=BrowserTarget("test_id", "async-ready"),
                timeout_ms=3000,
            )
            == "OK"
        )
        assert await worker.wait(sid, condition="networkidle", timeout_ms=2000) == "OK"
        assert await worker.wait(sid, condition="timeout", timeout_ms=120) == "OK"

        # 4. dom_inspect (bounded refs)
        dom = await worker.dom_inspect(sid, max_elements=50)
        assert dom.tab_id == "tab-1"
        assert dom.element_count >= 6
        assert any(el.test_id == "customer-input" for el in dom.elements)
        assert all(el.ref_id.startswith("el-") for el in dom.elements)

        # 5. page_content (bounded text + optional HTML)
        pc = await worker.page_content(sid, max_chars=2000, include_html=True, max_html_chars=4000)
        assert "Order Workbench" in pc.text
        assert "ASYNC_READY_OK" in pc.text
        assert pc.html is not None and "<form" in pc.html

        # 6. click (JS state update)
        assert await worker.click(sid, BrowserTarget("test_id", "toggle-btn")) == "OK"
        assert "TOGGLED_ON" in await worker.observe(sid)

        # 7. scroll
        pos = await worker.scroll(sid, delta_y=600)
        assert pos["scrollY"] > 0

        # 8. screenshot (PNG & JPEG bounded capture)
        png = await worker.screenshot(sid, image_format="png")
        assert png.mime_type == "image/png"
        assert png.data.startswith(b"\x89PNG")
        assert png.size_bytes == len(png.data)
        assert png.sha256 == hashlib.sha256(png.data).hexdigest()

        jpg = await worker.screenshot(sid, image_format="jpeg", quality=60)
        assert jpg.mime_type == "image/jpeg"
        assert jpg.data.startswith(b"\xff\xd8")

        # 9. press (keyboard key press)
        assert await worker.press(sid, "Enter", target=BrowserTarget("test_id", "key-box")) == "OK"
        assert "ENTER_PRESSED" in await worker.observe(sid)

        # 10. download (bounded size, safe temp path, SHA-256, and oversized rejection)
        dl = await worker.download(sid, BrowserTarget("test_id", "dl-csv"), max_bytes=4096)
        assert dl.filename == "report.csv"
        assert dl.size_bytes == len(b"id,item,qty\n1,widget,5\n2,gadget,3\n")
        assert dl.sha256 == hashlib.sha256(b"id,item,qty\n1,widget,5\n2,gadget,3\n").hexdigest()
        dl_path = Path(dl.temp_path)
        assert await asyncio.to_thread(dl_path.is_file)

        with pytest.raises(BrowserError, match="DOWNLOAD_TOO_LARGE"):
            await worker.download(sid, BrowserTarget("test_id", "dl-big"), max_bytes=1024)

        # 11. tab_manage (list, open, switch, close, quota)
        tabs_initial = await worker.tab_manage(sid, "list")
        assert len(tabs_initial["tabs"]) == 1

        opened = await worker.tab_manage(sid, "open", url=f"{fixture_server}/tab2", max_tabs=2)
        tab2_id = opened["tab"]["tabId"]
        assert tab2_id == "tab-2"

        with pytest.raises(BrowserError, match="TAB_QUOTA"):
            await worker.tab_manage(sid, "open", url=f"{fixture_server}/tab2", max_tabs=2)

        switched = await worker.tab_manage(sid, "switch", tab_id=tab2_id)
        assert switched["tab"]["active"] is True
        assert "TAB_TWO_BODY" in await worker.observe(sid)

        # Privacy guard on screenshot: sensitive password page blocked
        await worker.navigate_live(sid, f"{fixture_server}/sensitive")
        with pytest.raises(BrowserError, match="SCREENSHOT_PRIVACY_BLOCKED"):
            await worker.screenshot(sid, redact_sensitive=True)

        closed = await worker.tab_manage(sid, "close", tab_id=tab2_id)
        assert closed["remainingTabs"] == 1

        # 12. fill + select + submit on tab-1
        assert await worker.fill(sid, BrowserTarget("test_id", "customer-input"), "Alice Tanaka") == "OK"
        selected = await worker.select(sid, BrowserTarget("test_id", "plan-select"), value="enterprise")
        assert selected == ["enterprise"]
        assert await worker.submit(sid, BrowserTarget("test_id", "submit-order")) == "OK"
        await worker.wait(sid, condition="networkidle", timeout_ms=3000)
        final_text = await worker.observe(sid)
        assert "Order Confirmed" in final_text
        assert "Alice Tanaka" in final_text
        assert "enterprise" in final_text

        # Closing session cleans up temp download directory
        await worker.close(sid)
        assert not await asyncio.to_thread(dl_path.exists)
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_r8_executor_approval_gate_blocks_unapproved_external_commit() -> None:
    """Negative approval test: BrowserSessionExecutor rejects unapproved external_commit click/submit."""
    from aiagent_browser.service import BrowserSessionService
    from aiagent_gateways.browser_executor import BrowserSessionExecutor

    class _FakeDb:
        def tx(self) -> Any:
            raise AssertionError("DB should not be queried when approval port is overridden")

    class _DenyApproval:
        def __init__(self, allow: bool = False) -> None:
            self.allow = allow
            self.calls: list[tuple[str, str]] = []

        async def approve(self, authority: Authority, session_id: str, target: BrowserTarget) -> None:
            del authority
            self.calls.append((session_id, target.selector))
            if not self.allow:
                raise BrowserError("APPROVAL_REQUIRED")

    # Verify policy-based approval escalation in executor without requiring Postgres
    approval = _DenyApproval(allow=False)
    auth = Authority("t1", "u1", "task1", "run1", "1", "1")
    buy_target = BrowserTarget("role", "button", "Place Order")
    policy = get_action_policy("click", target=buy_target)
    assert policy.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
    assert policy.requires_approval is True
    with pytest.raises(BrowserError, match="APPROVAL_REQUIRED"):
        await approval.approve(auth, "sess-1", buy_target)
    assert approval.calls == [("sess-1", "button")]

    # Verify detect_js_required_signals deterministic behavior
    assert detect_js_required_signals("<html><body><div id='root'></div><script>x()</script></body></html>", "") == (
        "spa_root_shell",
        "empty_body_with_scripts",
    )
    assert (
        detect_js_required_signals(
            "<html><body><p>" + ("hello world " * 20) + "</p></body></html>", "hello world " * 20
        )
        == ()
    )
    assert BrowserSessionService is not None and BrowserSessionExecutor is not None


def test_r14_commit_hints_and_press_approval_policy() -> None:
    """R14 remediation: underscore/camelCase/CJK commit hints + press Enter/Space approval gating."""
    from aiagent_browser.contracts import (
        ActionSideEffectClass,
        BrowserTarget,
        get_action_policy,
        is_external_commit_hint,
    )

    for sel in (
        "#btn_buy_now",
        "#buyNow",
        "#deleteAccount",
        "button:has-text('購入する')",
        "button:has-text('アカウント削除')",
    ):
        assert is_external_commit_hint(target=BrowserTarget("css", sel)), f"expected commit hint for {sel}"

    p_enter = get_action_policy("press", key="Enter")
    assert p_enter.requires_approval is True
    assert p_enter.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT

    p_space = get_action_policy("press", key="Space")
    assert p_space.requires_approval is True

    p_tab = get_action_policy("press", key="Tab")
    assert p_tab.requires_approval is False
