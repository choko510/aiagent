"""R11-Final Legacy Regression Recovery Suite (All 9 MISSING_COVERAGE Tests).

Recovers every assertion from the 9 legacy Playwright E2E regression tests listed in
`docs/08-interfaces/rust-mobile-progress/evidence/r11-hf06-legacy-regression-ledger.md`
against real PostgreSQL 15 + real Chromium + compiled Rust/WASM (`client-app-web`).
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
import uvicorn
from aiagent_api.app import create_app
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_gateways.context_keys import KeyRing

try:
    from conftest import PgEnv
except ModuleNotFoundError:
    from tests.conftest import PgEnv

pytestmark = pytest.mark.pg


def _resolve_rust_web_dist() -> Path:
    env_dir = os.environ.get("AIAGENT_RUST_WEB_DIST_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parents[2] / "client" / "dist" / "rust-web"


def _require_wasm_and_playwright() -> Any:
    dist_dir = _resolve_rust_web_dist()
    wasm_present = (dist_dir / "pkg" / "client_app_web_bg.wasm").is_file()
    if not wasm_present:
        if os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"):
            pytest.fail(f"Missing compiled WASM bundle at {dist_dir}; run build-web-wasm.sh first")
        pytest.skip("Rust/WASM bundle not built; run build-web-wasm.sh first")
    if os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"):
        from playwright import sync_api as playwright_sync

        return playwright_sync
    return pytest.importorskip("playwright.sync_api")


def _start_uvicorn_thread(app: Any) -> tuple[int, uvicorn.Server, threading.Thread, socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    th = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    th.start()
    deadline = time.time() + 10.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn failed to start within 10s"
    return port, server, th, sock


def _make_live_server(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path, *, notify_allow_private: frozenset[str] | None = None
) -> tuple[str, str, str, uvicorn.Server, threading.Thread, socket.socket, Database]:
    t1 = admin.provision_tenant(pg.owner)
    owner_db = Database(pg.owner)
    ring = KeyRing.single(b"a" * 32, key_id="r11-store")
    notify_ring = KeyRing.single(b"b" * 32, key_id="r11-notify")
    app = create_app(
        dbs["api"],
        rust_web_dist_dir=_resolve_rust_web_dist(),
        rust_web_enabled=True,
        multimodal_blob_root=tmp_path / "mmi-blobs",
        storage_key_ring=ring,
        notification_key_ring=notify_ring,
        egress_proxy="",
        notify_allow_private=notify_allow_private or frozenset(),
    )
    port, server, th, sock = _start_uvicorn_thread(app)
    base_url = f"http://127.0.0.1:{port}"
    return base_url, str(t1["tenantId"]), str(t1["token"]), server, th, sock, owner_db


def _stop_live_server(server: uvicorn.Server, th: threading.Thread, sock: socket.socket, db: Database) -> None:
    server.should_exit = True
    th.join(timeout=5.0)
    sock.close()
    db.close()


def _login_in_page(page: Any, base_url: str, token: str, query: str = "") -> None:
    url = f"{base_url}/{query}" if query else f"{base_url}/"
    page.goto(url, wait_until="networkidle")
    page.wait_for_selector("#v8-root", timeout=15000)
    # Wait for either login view or already authenticated
    page.wait_for_selector("#v8-login-token, #v8-shell-view:not([hidden])", timeout=15000)
    if page.locator("#v8-login-view:not([hidden])").count() > 0:
        page.fill("#v8-login-token", token)
        page.click("#btn-login-submit")
    page.wait_for_selector('#v8-root[data-auth-state="authenticated"]', timeout=15000)


def _api_session(base_url: str, token: str) -> tuple[httpx.Client, str]:
    client = httpx.Client(base_url=base_url, timeout=15.0)
    r = client.post("/v1/auth/session", json={"token": token})
    assert r.status_code in (200, 201), r.text
    csrf = r.json().get("csrfToken") or r.cookies.get("aiagent_csrf") or ""
    assert csrf
    return client, csrf


# =============================================================================
# Legacy Test 1: backend/tests/test_phase6_integration.py:789
#   test_web_ui_full_playwright_e2e
# =============================================================================
def test_r11_legacy_01_browser_takeover_context_policy_and_automation_notify_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_web_ui_full_playwright_e2e: Browser Takeover observe/start/complete UI,
    Context Policy UI update, Automation & Notify UI (Watch + Campaign + Binding explicit-selection
    guard, Dry-Run 0-HTTP preview, live ConfirmDialog send, delivered + READ ack)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    pw = _require_wasm_and_playwright()
    ui_wh_hits: list[dict[str, Any]] = []

    class _UiReceiver(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            del fmt, args

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            ui_wh_hits.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"receiptId":"ui-wh-1"}')

    wh_srv = ThreadingHTTPServer(("127.0.0.1", 0), _UiReceiver)
    threading.Thread(target=wh_srv.serve_forever, daemon=True).start()
    wh_port = wh_srv.server_address[1]

    base_url, _tid, token, server, th, sock, db = _make_live_server(
        pg, dbs, tmp_path, notify_allow_private=frozenset({"127.0.0.1"})
    )
    api, csrf = _api_session(base_url, token)
    try:
        # Seed a real task in PG15 for Context Policy
        tr = api.post(
            "/v1/tasks",
            json={"schemaVersion": "1.0", "goal": "Legacy01 context policy task"},
            headers={"X-CSRF-Token": csrf},
        )
        assert tr.status_code in (200, 201), tr.text
        task_id = tr.json().get("taskId") or tr.json().get("id") or tr.json().get("task", {}).get("id")
        assert task_id

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            # Track browser session observation & takeover calls via real UI
            obs_state = {"mode": "observe", "gen": 1, "text": "Initial DOM snapshot"}
            bs_id = "bs-legacy-01"

            def handle_bs_list(route: Any) -> None:
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "items": [
                                {
                                    "id": bs_id,
                                    "taskId": task_id,
                                    "state": "OPEN",
                                    "mode": obs_state["mode"],
                                    "currentUrl": "https://example.com/checkout",
                                }
                            ]
                        }
                    ),
                )

            def handle_bs_obs(route: Any) -> None:
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "sessionId": bs_id,
                            "taskId": task_id,
                            "state": "OPEN",
                            "mode": obs_state["mode"],
                            "generation": obs_state["gen"],
                            "currentUrl": "https://example.com/checkout",
                            "lastObservationText": obs_state["text"],
                        }
                    ),
                )

            def handle_bs_start(route: Any) -> None:
                obs_state["mode"] = "takeover"
                obs_state["gen"] += 1
                obs_state["text"] = "Takeover active DOM snapshot"
                route.fulfill(
                    status=200, content_type="application/json", body=json.dumps({"ok": True, "mode": "takeover"})
                )

            def handle_bs_complete(route: Any) -> None:
                obs_state["mode"] = "observe"
                obs_state["gen"] += 1
                obs_state["text"] = "Post-takeover DOM snapshot"
                route.fulfill(
                    status=200, content_type="application/json", body=json.dumps({"ok": True, "mode": "observe"})
                )

            page.route("**/v1/browser/sessions", handle_bs_list)
            page.route(f"**/v1/browser/sessions/{bs_id}/observation", handle_bs_obs)
            page.route(f"**/v1/browser/sessions/{bs_id}/takeover/start", handle_bs_start)
            page.route(f"**/v1/browser/sessions/{bs_id}/takeover/complete", handle_bs_complete)

            _login_in_page(page, base_url, token)

            # Open Workspace -> Console -> Browser
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.click('[data-console-subtab="browser"]')
            page.wait_for_selector(f'[data-ws-action="browser_observe"][data-target-id="{bs_id}"]', timeout=10000)

            # Observe -> Takeover Start -> Takeover Complete
            page.click(f'[data-ws-action="browser_observe"][data-target-id="{bs_id}"]')
            page.wait_for_selector("#v8-browser-observation-box", timeout=10000)
            assert "Initial DOM snapshot" in page.inner_text("#v8-browser-observation-box")

            page.click(f'[data-ws-action="browser_takeover_start"][data-target-id="{bs_id}"]')
            page.wait_for_function(
                "() => (document.getElementById('v8-browser-observation-box')?.innerText || '').includes('Takeover active')",
                timeout=10000,
            )

            page.click(f'[data-ws-action="browser_takeover_complete"][data-target-id="{bs_id}"]')
            page.wait_for_selector(f'[data-ws-action="browser_observe"][data-target-id="{bs_id}"]', timeout=10000)

            # Context Policy UI update (real PG15 backend!)
            page.click('[data-console-subtab="memory"]')
            page.wait_for_selector("#v8-context-policy-form", timeout=10000)
            cp_calls: list[dict[str, Any]] = []

            def track_cp(route: Any) -> None:
                if route.request.method == "PUT":
                    cp_calls.append(json.loads(route.request.post_data or "{}"))
                route.continue_()

            page.route(f"**/v1/tasks/{task_id}/context-policy", track_cp)
            page.fill("#v8-context-policy-task-id", task_id)
            page.fill("#v8-context-policy-recipient", "ops-team")
            page.select_option("#v8-context-policy-mode", "ALWAYS")
            page.click('#v8-context-policy-form button[type="submit"]')
            page.wait_for_function("() => document.body.innerText.includes('Context Policy')", timeout=10000)
            assert len(cp_calls) >= 1
            assert cp_calls[-1]["recipient"] == "ops-team"
            assert cp_calls[-1]["semanticVerifierMode"] == "ALWAYS"

            # Automation & Notify UI
            page.click('[data-console-subtab="automation"]')
            page.wait_for_selector("#v8-console-watch-form", timeout=10000)

            # 1) Create Watch (real PG15 + pass-through POST /v1/watches observer)
            watch_posts: list[dict[str, Any]] = []

            def track_watches(route: Any) -> None:
                if route.request.method == "POST":
                    watch_posts.append(json.loads(route.request.post_data or "{}"))
                route.continue_()

            page.route("**/v1/watches", track_watches)
            page.fill("#v8-console-watch-title", "Check stock")
            page.fill("#v8-console-watch-url", "https://example.com/stock")
            page.click('#v8-console-watch-form button[type="submit"]')
            page.wait_for_selector("[data-console-watch-id]", timeout=10000)
            assert len(watch_posts) >= 1, "Expected outgoing POST /v1/watches"
            assert watch_posts[-1].get("title") == "Check stock", f"Unexpected watch payload: {watch_posts[-1]}"
            assert "https://example.com/stock" in json.dumps(watch_posts[-1]), (
                f"Expected target URL in POST /v1/watches payload, got {watch_posts[-1]}"
            )
            watch_list_resp = api.get("/v1/watches")
            assert watch_list_resp.status_code == 200, watch_list_resp.text
            watch_items = watch_list_resp.json().get("items") or watch_list_resp.json().get("watches") or []
            assert len(watch_items) >= 1, f"Created watch not persisted in PG15 GET /v1/watches: {watch_items}"
            page.unroute("**/v1/watches", track_watches)

            # 2) Create Campaign (real PG15 + POST /v1/campaigns + GET /v1/campaigns persistence)
            campaign_posts: list[dict[str, Any]] = []

            def track_campaigns(route: Any) -> None:
                if route.request.method == "POST":
                    campaign_posts.append(json.loads(route.request.post_data or "{}"))
                route.continue_()

            page.route("**/v1/campaigns", track_campaigns)
            page.fill("#v8-campaign-name", "Legacy01 Campaign")
            page.fill("#v8-campaign-goal", "Verify campaign persistence on PG15")
            with page.expect_response(
                lambda r: r.url.rstrip("/").endswith("/v1/campaigns") and r.request.method == "POST",
                timeout=10000,
            ) as camp_resp_info:
                page.click('#v8-campaign-create-form button[type="submit"]')
            camp_post_resp = camp_resp_info.value
            assert camp_post_resp.status in (200, 201), (
                f"Expected 200/201 from POST /v1/campaigns, got {camp_post_resp.status}: {camp_post_resp.text()}"
            )
            assert len(campaign_posts) >= 1, "Expected outgoing POST /v1/campaigns"
            assert campaign_posts[-1].get("title") == "Legacy01 Campaign", (
                f"Unexpected campaign title payload: {campaign_posts[-1]}"
            )
            assert campaign_posts[-1].get("goalText") == "Verify campaign persistence on PG15", (
                f"Unexpected campaign goal payload: {campaign_posts[-1]}"
            )
            created_campaign_id = camp_post_resp.json().get("campaignId")
            assert created_campaign_id, f"Expected campaignId in POST /v1/campaigns response: {camp_post_resp.json()}"
            camp_list_resp = api.get("/v1/campaigns")
            assert camp_list_resp.status_code == 200, camp_list_resp.text
            camp_items = camp_list_resp.json().get("items") or camp_list_resp.json().get("campaigns") or []
            assert any(item.get("id") == created_campaign_id for item in camp_items), (
                f"Created campaign {created_campaign_id} not persisted in PG15 GET /v1/campaigns: {camp_items}"
            )
            camp_detail_resp = api.get(f"/v1/campaigns/{created_campaign_id}")
            assert camp_detail_resp.status_code == 200, camp_detail_resp.text
            assert "Verify campaign persistence on PG15" in json.dumps(camp_detail_resp.json()), (
                f"Expected campaign goal persisted in PG15 GET /v1/campaigns/{created_campaign_id}: "
                f"{camp_detail_resp.json()}"
            )
            page.unroute("**/v1/campaigns", track_campaigns)

            # 3) Explicit-selection guard: Dry-Run & Live Send MUST be disabled when no binding selected
            assert page.locator("#btn-notify-dryrun").is_disabled()
            assert page.locator("#btn-notify-send-live").is_disabled()

            # 4) Create Notification Binding (real PG15!)
            page.select_option("#v8-notify-channel", "webhook")
            page.fill("#v8-notify-label", "Ops Webhook")
            page.fill("#v8-notify-target", f"http://127.0.0.1:{wh_port}/ops")
            page.click('#v8-notify-binding-form button[type="submit"]')
            page.wait_for_function(
                "() => document.querySelectorAll('#v8-notify-send-binding option').length > 1",
                timeout=10000,
            )

            # Select the newly created binding
            binding_val = page.evaluate(
                "() => { const opts = document.querySelectorAll('#v8-notify-send-binding option'); return opts[1]?.value || ''; }"
            )
            assert binding_val
            page.select_option("#v8-notify-send-binding", binding_val)
            page.wait_for_function("() => !document.getElementById('btn-notify-dryrun').disabled", timeout=10000)
            assert not page.locator("#btn-notify-send-live").is_disabled()

            # 5) Dry-Run 0-HTTP preview
            notify_posts: list[dict[str, Any]] = []

            def track_notify(route: Any) -> None:
                if route.request.method == "POST":
                    notify_posts.append(json.loads(route.request.post_data or "{}"))
                route.continue_()

            page.route("**/v1/notifications", track_notify)
            page.fill("#v8-notify-send-title", "Deploy Alert")
            page.fill("#v8-notify-send-body", "Release v1.2 ready")
            page.click("#btn-notify-dryrun")
            page.wait_for_selector("#v8-manual-dryrun-preview", timeout=10000)
            dry_posts = [p for p in notify_posts if p.get("dryRun") is True]
            assert len(dry_posts) >= 1, f"Expected dry-run POST /v1/notifications, got {notify_posts}"
            assert dry_posts[-1].get("summaryText") == "Release v1.2 ready", (
                f"Expected summaryText=='Release v1.2 ready' on dry-run POST, got {dry_posts[-1]}"
            )
            assert not any(p.get("dryRun") is False for p in notify_posts)
            assert len(ui_wh_hits) == 0, f"Dry-run must send 0 HTTP requests, got {ui_wh_hits}"

            # 6) Live ConfirmDialog send -> delivered + READ ack
            page.click("#btn-notify-send-live")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)
            page.click("[data-ws-confirm-execute]")
            page.wait_for_function(
                "() => document.querySelectorAll('[data-ws-action=\"notify_mark_read\"]').length > 0",
                timeout=10000,
            )
            live_posts = [p for p in notify_posts if p.get("dryRun") is False and p.get("dispatch") is True]
            assert len(live_posts) >= 1, f"Expected live POST /v1/notifications, got {notify_posts}"
            assert live_posts[-1].get("summaryText") == "Release v1.2 ready", (
                f"Expected summaryText=='Release v1.2 ready' on live POST, got {live_posts[-1]}"
            )
            assert len(ui_wh_hits) == 1, f"Live send must deliver 1 HTTP webhook, got {len(ui_wh_hits)}"
            assert "Release v1.2 ready" in json.dumps(ui_wh_hits[0]), (
                f"Expected 'Release v1.2 ready' in delivered webhook payload, got {ui_wh_hits[0]}"
            )

            read_calls: list[str] = []

            def track_read(route: Any) -> None:
                read_calls.append(route.request.url)
                route.continue_()

            page.route("**/v1/notifications/*/read", track_read)
            page.click('[data-ws-action="notify_mark_read"]')
            page.wait_for_function("() => document.body.innerText.includes('READ')", timeout=10000)
            assert len(read_calls) >= 1

            browser.close()
    finally:
        wh_srv.shutdown()
        wh_srv.server_close()
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 2: backend/tests/test_phase6_integration.py:1442
#   test_web_ui_regression_sse_races_confirm_mobile_and_a11y
# =============================================================================
def test_r11_legacy_02_sse_races_confirm_escape_422_tabs_a11y_mobile_and_logout_500_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_web_ui_regression_sse_races_confirm_mobile_and_a11y: Task SSE live
    transition without reload, Escape closing ConfirmDialog with 0 network calls, Task 422
    input preservation, ARIA tabs ArrowRight/End/Home, Browser Session A/B stale observation
    discard, 320/375/768 responsive checks, and DELETE /v1/auth/session 500 session preservation."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        tr = api.post(
            "/v1/tasks",
            json={"schemaVersion": "1.0", "goal": "Legacy02 SSE live task"},
            headers={"X-CSRF-Token": csrf},
        )
        assert tr.status_code in (200, 201), tr.text
        task_id = tr.json().get("taskId") or tr.json().get("id") or tr.json().get("task", {}).get("id")

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            # 1) Task SSE live transition without reload
            def handle_task_sse(route: Any) -> None:
                sse_body = (
                    f"id: 1\nevent: task_state\ndata: {json.dumps({'state': 'RUNNING', 'step': 'analyzing'})}\n\n"
                    f"id: 2\nevent: task_state\ndata: {json.dumps({'state': 'SUCCEEDED', 'summary': 'All done live'})}\n\n"
                )
                route.fulfill(status=200, content_type="text/event-stream", body=sse_body)

            page.route(f"**/v1/tasks/{task_id}/events/stream*", handle_task_sse)

            _login_in_page(page, base_url, token)
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.wait_for_selector(f'[data-ws-action="task_inspect"][data-target-id="{task_id}"]', timeout=10000)
            page.click(f'[data-ws-action="task_inspect"][data-target-id="{task_id}"]')
            page.wait_for_selector("#v8-task-sse-log", timeout=10000)
            page.wait_for_function(
                "() => (document.getElementById('v8-task-sse-log')?.innerText || '').includes('SUCCEEDED')",
                timeout=10000,
            )

            # 2) Task form input preservation on HTTP 422
            def handle_422(route: Any) -> None:
                if route.request.method == "POST":
                    route.fulfill(
                        status=422,
                        content_type="application/json",
                        body=json.dumps({"detail": "invalid deadline format"}),
                    )
                else:
                    route.continue_()

            page.route("**/v1/tasks", handle_422)
            preserved_goal = "Keep this goal intact on 422 error"
            page.fill("#v8-console-task-goal", preserved_goal)
            page.click('#v8-console-create-task-form button[type="submit"]')
            page.wait_for_function("() => document.body.innerText.includes('422')", timeout=10000)
            assert page.input_value("#v8-console-task-goal") == preserved_goal
            page.unroute("**/v1/tasks", handle_422)

            # 3) ARIA Tabs keyboard navigation (ArrowRight / End / Home)
            first_tab = page.locator('[role="tablist"] [role="tab"]').first
            first_tab.focus()
            page.keyboard.press("ArrowRight")
            page.wait_for_timeout(150)
            second_selected = page.evaluate(
                "() => document.activeElement?.getAttribute('role') === 'tab' && document.activeElement?.getAttribute('aria-selected') === 'true'"
            )
            assert second_selected, "ArrowRight should focus and select next ARIA tab"
            page.keyboard.press("End")
            page.wait_for_timeout(150)
            page.keyboard.press("Home")
            page.wait_for_timeout(150)
            first_selected = page.evaluate(
                "() => document.querySelectorAll('[role=\"tablist\"] [role=\"tab\"]')[0]?.getAttribute('aria-selected') === 'true'"
            )
            assert first_selected, "Home should return selection to first ARIA tab"

            # 4) Escape-key closing ConfirmDialog with 0 network calls
            page.click('[data-workspace-tab="console"]')
            page.click('[data-console-subtab="automation"]')
            page.wait_for_selector("#v8-notify-binding-form", timeout=10000)
            # Ensure a binding exists so we can open ConfirmDialog
            api.post(
                "/v1/notifications/bindings",
                json={
                    "channel": "webhook",
                    "label": "EscHook",
                    "destination": {"url": "https://hooks.example.com/esc"},
                    "consentGranted": True,
                },
                headers={"X-CSRF-Token": csrf},
            )
            page.click('[data-workspace-refresh="console"]')
            page.wait_for_function(
                "() => document.querySelectorAll('#v8-notify-send-binding option').length > 1",
                timeout=10000,
            )
            bval = page.evaluate("() => document.querySelectorAll('#v8-notify-send-binding option')[1].value")
            page.select_option("#v8-notify-send-binding", bval)
            page.click("#btn-notify-send-live")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)

            escaped_sends: list[str] = []
            page.route(
                "**/v1/notifications",
                lambda r: (
                    (escaped_sends.append(r.request.method), r.continue_())
                    if r.request.method == "POST"
                    else r.continue_()
                ),
            )
            page.keyboard.press("Escape")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=5000)
            assert len(escaped_sends) == 0, "Escape closing ConfirmDialog must trigger 0 network calls"

            # 5) Browser Session A/B fast-switch stale observation discard
            page.route(
                "**/v1/browser/sessions",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "items": [
                                {
                                    "id": "sess-a",
                                    "taskId": task_id,
                                    "state": "OPEN",
                                    "mode": "observe",
                                    "currentUrl": "https://a.example",
                                },
                                {
                                    "id": "sess-b",
                                    "taskId": task_id,
                                    "state": "OPEN",
                                    "mode": "observe",
                                    "currentUrl": "https://b.example",
                                },
                            ]
                        }
                    ),
                ),
            )

            def obs_a(route: Any) -> None:
                time.sleep(0.35)
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "sessionId": "sess-a",
                            "state": "OPEN",
                            "mode": "observe",
                            "generation": 1,
                            "lastObservationText": "STALE_SESSION_A_TEXT",
                        }
                    ),
                )

            def obs_b(route: Any) -> None:
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "sessionId": "sess-b",
                            "state": "OPEN",
                            "mode": "observe",
                            "generation": 2,
                            "lastObservationText": "FRESH_SESSION_B_TEXT",
                        }
                    ),
                )

            page.route("**/v1/browser/sessions/sess-a/observation", obs_a)
            page.route("**/v1/browser/sessions/sess-b/observation", obs_b)
            page.click('[data-console-subtab="browser"]')
            page.wait_for_selector('[data-ws-action="browser_observe"][data-target-id="sess-a"]', timeout=10000)
            page.click('[data-ws-action="browser_observe"][data-target-id="sess-a"]')
            page.click('[data-ws-action="browser_observe"][data-target-id="sess-b"]')
            page.wait_for_function(
                "() => (document.getElementById('v8-browser-observation-box')?.innerText || '').includes('FRESH_SESSION_B_TEXT')",
                timeout=10000,
            )
            page.wait_for_timeout(500)
            obs_txt = page.inner_text("#v8-browser-observation-box")
            assert "FRESH_SESSION_B_TEXT" in obs_txt
            assert "STALE_SESSION_A_TEXT" not in obs_txt

            # 6) Responsive checks at 320px / 375px / 768px
            for vw, vh in [(320, 568), (375, 667), (768, 1024)]:
                page.set_viewport_size({"width": vw, "height": vh})
                page.wait_for_timeout(150)
                overflow = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
                assert overflow <= 1, f"Horizontal overflow {overflow}px at {vw}x{vh}"

            # 7) DELETE /v1/auth/session 500 keeps session intact
            page.set_viewport_size({"width": 1280, "height": 800})
            page.route(
                "**/v1/auth/session",
                lambda r: (
                    r.fulfill(status=500, content_type="application/json", body='{"detail":"boom"}')
                    if r.request.method == "DELETE"
                    else r.continue_()
                ),
            )
            page.click("#btn-logout")
            page.wait_for_function("() => document.body.innerText.includes('500')", timeout=10000)
            assert page.get_attribute("#v8-root", "data-auth-state") == "authenticated"

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 3: backend/tests/test_phase6_integration.py:1932
#   test_web_ui_final_review_regressions_p1_3_and_p2_1_to_4
# =============================================================================
def test_r11_legacy_03_task_sse_refresh_takeover_campaign_switch_outbox_and_focus_trap_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_web_ui_final_review_regressions_p1_3_and_p2_1_to_4: Task SSE survival
    across manual workspace refresh, Browser Takeover start immediately refreshing observation,
    Campaign A/B fast-switch discarding delayed A events, Pending Outbox preview+confirm
    cancel-0-send vs confirm-deliver, and ConfirmDialog Tab/Shift+Tab focus trap + inert."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        tr = api.post(
            "/v1/tasks",
            json={"schemaVersion": "1.0", "goal": "Legacy03 SSE refresh survival"},
            headers={"X-CSRF-Token": csrf},
        )
        assert tr.status_code in (200, 201), tr.text
        task_id = tr.json().get("taskId") or tr.json().get("id") or tr.json().get("task", {}).get("id")

        # Seed binding + 1 queued notification in PG15
        br = api.post(
            "/v1/notifications/bindings",
            json={
                "channel": "webhook",
                "label": "OutboxHook",
                "destination": {"url": "https://hooks.example.com/outbox"},
                "consentGranted": True,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert br.status_code in (200, 201), br.text
        binding_id = br.json().get("id") or br.json().get("binding", {}).get("id")
        nr = api.post(
            "/v1/notifications",
            json={
                "bindingId": binding_id,
                "title": "Queued A",
                "summaryText": "Body A",
                "dryRun": False,
                "dispatch": False,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert nr.status_code in (200, 201), nr.text

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            page_errors: list[str] = []
            post_login_console_errors: list[str] = []
            logged_in_flag = {"ready": False}
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: (
                    post_login_console_errors.append(msg.text)
                    if (msg.type == "error" and logged_in_flag["ready"])
                    else None
                ),
            )

            # 1) Task SSE survival across manual workspace refresh (two-stage live stream)
            sse_stage = {"sent_before": False, "after_refresh": False, "sent_after": False}

            def handle_two_stage_sse(route: Any) -> None:
                if not sse_stage["sent_before"]:
                    sse_stage["sent_before"] = True
                    body = f"id: 1\nevent: step\ndata: {json.dumps({'state': 'RUNNING', 'note': 'SSE_BEFORE_REFRESH'})}\n\n"
                elif sse_stage["after_refresh"] and not sse_stage["sent_after"]:
                    sse_stage["sent_after"] = True
                    body = f"id: 2\nevent: step\ndata: {json.dumps({'state': 'SUCCEEDED', 'note': 'SSE_AFTER_REFRESH_LIVE'})}\n\n"
                else:
                    body = ": keepalive\n\n"
                route.fulfill(status=200, content_type="text/event-stream", body=body)

            page.route(f"**/v1/tasks/{task_id}/events/stream*", handle_two_stage_sse)
            _login_in_page(page, base_url, token)
            logged_in_flag["ready"] = True
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.wait_for_selector(f'[data-ws-action="task_inspect"][data-target-id="{task_id}"]', timeout=10000)
            page.click(f'[data-ws-action="task_inspect"][data-target-id="{task_id}"]')
            page.wait_for_selector(f'#v8-task-detail-card[data-task-id="{task_id}"]', timeout=10000)
            page.wait_for_function(
                "() => (document.getElementById('v8-task-sse-log')?.innerText || '').includes('SSE_BEFORE_REFRESH')",
                timeout=10000,
            )
            with page.expect_response(
                lambda resp: (
                    resp.request.method == "GET"
                    and urlparse(resp.url).path.rstrip("/") == "/v1/tasks"
                    and resp.status == 200
                ),
                timeout=10000,
            ):
                page.click('[data-workspace-refresh="console"]')
            sse_stage["after_refresh"] = True
            page.wait_for_function(
                "() => { const t = document.getElementById('v8-task-sse-log')?.innerText || ''; return t.includes('SSE_AFTER_REFRESH_LIVE') && t.includes('SUCCEEDED'); }",
                timeout=10000,
            )
            assert page.locator(f'#v8-task-detail-card[data-task-id="{task_id}"]').is_visible()
            sse_log_txt = page.inner_text("#v8-task-sse-log")
            assert "SSE_BEFORE_REFRESH" in sse_log_txt
            assert "SSE_AFTER_REFRESH_LIVE" in sse_log_txt
            assert "SUCCEEDED" in sse_log_txt
            assert post_login_console_errors == [], (
                f"Unexpected post-login console.error during SSE/refresh: {post_login_console_errors}"
            )

            # 2) Browser Takeover start immediately refreshes observation
            obs_calls = {"count": 0}
            page.route(
                "**/v1/browser/sessions",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "items": [
                                {
                                    "id": "bs-takeover-3",
                                    "taskId": task_id,
                                    "state": "OPEN",
                                    "mode": "observe",
                                    "currentUrl": "https://ex.test",
                                }
                            ]
                        }
                    ),
                ),
            )
            page.route(
                "**/v1/browser/sessions/bs-takeover-3/takeover/start",
                lambda r: r.fulfill(status=200, content_type="application/json", body='{"ok":true,"mode":"takeover"}'),
            )

            def handle_obs3(route: Any) -> None:
                obs_calls["count"] += 1
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "sessionId": "bs-takeover-3",
                            "state": "OPEN",
                            "mode": "takeover",
                            "generation": obs_calls["count"],
                            "lastObservationText": "AUTO_REFRESHED_ON_TAKEOVER",
                        }
                    ),
                )

            page.route("**/v1/browser/sessions/bs-takeover-3/observation", handle_obs3)
            page.click('[data-console-subtab="browser"]')
            page.wait_for_selector(
                '[data-ws-action="browser_takeover_start"][data-target-id="bs-takeover-3"]', timeout=10000
            )
            page.click('[data-ws-action="browser_takeover_start"][data-target-id="bs-takeover-3"]')
            page.wait_for_function(
                "() => (document.getElementById('v8-browser-observation-box')?.innerText || '').includes('AUTO_REFRESHED_ON_TAKEOVER')",
                timeout=10000,
            )
            assert obs_calls["count"] >= 1

            # 3) Campaign A/B fast-switch discards delayed A stream events
            page.route(
                "**/v1/campaigns",
                lambda r: (
                    r.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "items": [
                                    {"id": "camp-a", "name": "Camp A", "state": "ACTIVE"},
                                    {"id": "camp-b", "name": "Camp B", "state": "ACTIVE"},
                                ]
                            }
                        ),
                    )
                    if r.request.method == "GET"
                    else r.continue_()
                ),
            )

            def camp_a_sse(route: Any) -> None:
                time.sleep(0.35)
                route.fulfill(
                    status=200,
                    content_type="text/event-stream",
                    body='data: {"campaign":"A","event":"STALE_CAMP_A"}\n\n',
                )

            def camp_b_sse(route: Any) -> None:
                route.fulfill(
                    status=200,
                    content_type="text/event-stream",
                    body='data: {"campaign":"B","event":"FRESH_CAMP_B"}\n\n',
                )

            page.route("**/v1/campaigns/camp-a/events/stream*", camp_a_sse)
            page.route("**/v1/campaigns/camp-b/events/stream*", camp_b_sse)
            page.click('[data-console-subtab="automation"]')
            page.wait_for_selector('[data-ws-action="campaign_select"][data-target-id="camp-a"]', timeout=10000)
            page.click('[data-ws-action="campaign_select"][data-target-id="camp-a"]')
            page.click('[data-ws-action="campaign_select"][data-target-id="camp-b"]')
            page.wait_for_function(
                "() => (document.getElementById('v8-campaign-events-log')?.innerText || '').includes('FRESH_CAMP_B')",
                timeout=10000,
            )
            page.wait_for_timeout(500)
            clog = page.inner_text("#v8-campaign-events-log")
            assert "FRESH_CAMP_B" in clog
            assert "STALE_CAMP_A" not in clog

            # 4) Pending Outbox preview + ConfirmDialog Tab/Shift+Tab focus trap + background inert + cancel 0-send vs confirm deliver
            dispatch_live_calls: list[dict[str, Any]] = []

            def track_dispatch(route: Any) -> None:
                body = json.loads(route.request.post_data or "{}")
                if body.get("dryRun") is False:
                    dispatch_live_calls.append(body)
                route.continue_()

            page.route("**/v1/notifications/dispatch", track_dispatch)

            page.click('[data-ws-action="notify_dispatch_preview"]')
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)

            # Verify background regions have inert attribute
            assert page.evaluate("() => document.getElementById('v8-rail')?.hasAttribute('inert') === true")
            assert page.evaluate("() => document.getElementById('v8-side')?.hasAttribute('inert') === true")

            # Verify Tab / Shift+Tab stays trapped inside #v8-workspace-confirm-dialog
            for _ in range(4):
                page.keyboard.press("Tab")
                assert page.evaluate(
                    "() => document.getElementById('v8-workspace-confirm-dialog')?.contains(document.activeElement) === true"
                )
            for _ in range(2):
                page.keyboard.press("Shift+Tab")
                assert page.evaluate(
                    "() => document.getElementById('v8-workspace-confirm-dialog')?.contains(document.activeElement) === true"
                )

            # Cancel sends 0 live dispatch calls and removes inert
            page.click("[data-ws-confirm-cancel]")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=5000)
            assert len(dispatch_live_calls) == 0
            assert page.evaluate("() => document.getElementById('v8-rail')?.hasAttribute('inert') === false")

            # Re-open and Confirm -> delivers live!
            page.click('[data-ws-action="notify_dispatch_preview"]')
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)
            page.click("[data-ws-confirm-execute]")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=10000)
            page.wait_for_timeout(300)
            assert len(dispatch_live_calls) == 1
            assert page_errors == [], f"Unexpected pageerror events: {page_errors}"

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 4: backend/tests/test_phase6_integration.py:2552
#   test_web_ui_dispatch_toctou_snapshot_and_cancel_zero_send
# =============================================================================
def test_r11_legacy_04_pending_outbox_dispatch_toctou_snapshot_and_cancel_zero_send_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_web_ui_dispatch_toctou_snapshot_and_cancel_zero_send: preview [A],
    inject [B] while ConfirmDialog is open, confirm sends ONLY [A] leaving [B] QUEUED;
    cancel sends 0."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        br = api.post(
            "/v1/notifications/bindings",
            json={
                "channel": "webhook",
                "label": "ToctouHook",
                "destination": {"url": "https://hooks.example.com/toctou"},
                "consentGranted": True,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert br.status_code in (200, 201), br.text
        binding_id = br.json().get("id") or br.json().get("binding", {}).get("id")

        na = api.post(
            "/v1/notifications",
            json={
                "bindingId": binding_id,
                "title": "TOCTOU Item A",
                "summaryText": "Only A",
                "dryRun": False,
                "dispatch": False,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert na.status_code in (200, 201), na.text
        id_a = na.json().get("id") or na.json().get("notification", {}).get("id")
        assert id_a

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            live_payloads: list[dict[str, Any]] = []

            def track_disp(route: Any) -> None:
                body = json.loads(route.request.post_data or "{}")
                if body.get("dryRun") is False:
                    live_payloads.append(body)
                route.continue_()

            page.route("**/v1/notifications/dispatch", track_disp)

            _login_in_page(page, base_url, token)
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.click('[data-console-subtab="automation"]')
            page.wait_for_selector('[data-ws-action="notify_dispatch_preview"]', timeout=10000)

            # Preview snapshots ONLY [A]
            page.click('[data-ws-action="notify_dispatch_preview"]')
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)

            # Inject [B] into PG15 WHILE ConfirmDialog is open!
            nb = api.post(
                "/v1/notifications",
                json={
                    "bindingId": binding_id,
                    "title": "TOCTOU Item B",
                    "summaryText": "Injected B",
                    "dryRun": False,
                    "dispatch": False,
                },
                headers={"X-CSRF-Token": csrf},
            )
            assert nb.status_code in (200, 201), nb.text
            id_b = nb.json().get("id") or nb.json().get("notification", {}).get("id")
            assert id_b and id_b != id_a

            # Confirm dispatches ONLY snapshotted [A]
            page.click("[data-ws-confirm-execute]")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=10000)
            page.wait_for_timeout(400)

            assert len(live_payloads) == 1
            sent_ids = live_payloads[0].get("intentIds") or []
            assert id_a in sent_ids, f"Expected {id_a} in intentIds={sent_ids}"
            assert id_b not in sent_ids, f"Injected {id_b} must NOT be in snapshotted intentIds={sent_ids}"

            # Verify in PG15 via API: [B] is still QUEUED!
            lst = api.get("/v1/notifications")
            assert lst.status_code == 200
            by_id = {it["id"]: it for it in lst.json().get("items", [])}
            assert by_id[id_b]["status"] == "QUEUED", f"Expected B QUEUED, got {by_id[id_b]}"
            assert by_id[id_a]["status"] != "QUEUED", f"Expected A dispatched, got {by_id[id_a]}"

            # Now preview [B] and Cancel -> 0 additional live dispatches, [B] stays QUEUED
            page.click('[data-ws-action="notify_dispatch_preview"]')
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)
            page.click("[data-ws-confirm-cancel]")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=5000)
            assert len(live_payloads) == 1
            lst2 = api.get("/v1/notifications")
            by_id2 = {it["id"]: it for it in lst2.json().get("items", [])}
            assert by_id2[id_b]["status"] == "QUEUED"

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 5: backend/tests/test_phase7_integration.py:2221
#   test_phase7_web_ui_development_tab_playwright_e2e
# =============================================================================
def test_r11_legacy_05_development_design_picker_and_demo_approval_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_phase7_web_ui_development_tab_playwright_e2e: 3-candidate Design Picker
    selection and Demo approval dialog in Chromium."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        # Create real Dev Project in PG15
        pr = api.post(
            "/v1/development/projects",
            json={
                "name": "Legacy05 WebApp",
                "repository": "example/legacy05",
                "defaultBranch": "main",
                "framework": "web",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert pr.status_code in (200, 201), pr.text
        proj_id = pr.json().get("id") or pr.json().get("project", {}).get("id")
        cycle_id = "cyc-legacy-05"
        digest = "a" * 64

        design_posts: list[dict[str, Any]] = []
        demo_posts: list[dict[str, Any]] = []
        selected_cand = {"id": None}
        demo_state = {"decision": "PENDING"}

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            page.route(
                "**/v1/development/cycles*",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {"items": [{"id": cycle_id, "projectId": proj_id, "state": "DEMO_READY", "title": "Cycle 1"}]}
                    ),
                ),
            )
            page.route(
                f"**/v1/development/cycles/{cycle_id}",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "cycle": {"id": cycle_id, "projectId": proj_id, "state": "DEMO_READY"},
                            "designDecisions": [
                                {
                                    "designRevision": 2,
                                    "selectedCandidateId": selected_cand["id"],
                                    "demoDecision": demo_state["decision"],
                                    "demoSnapshotDigest": digest,
                                    "candidates": [
                                        {"id": "cand-1", "title": "Minimalist Layout", "summary": "Clean 2-column"},
                                        {"id": "cand-2", "title": "Dashboard Pro", "summary": "Dense KPI grid"},
                                        {"id": "cand-3", "title": "Editorial Focus", "summary": "Reader-first"},
                                    ],
                                }
                            ],
                        }
                    ),
                ),
            )

            def handle_design_dec(route: Any) -> None:
                body = json.loads(route.request.post_data or "{}")
                design_posts.append(body)
                selected_cand["id"] = body.get("selectedCandidateId")
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"ok": True, "selectedCandidateId": selected_cand["id"]}),
                )

            def handle_demo_dec(route: Any) -> None:
                body = json.loads(route.request.post_data or "{}")
                demo_posts.append(body)
                demo_state["decision"] = body.get("decision", "APPROVED")
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"ok": True, "decision": demo_state["decision"]}),
                )

            page.route(f"**/v1/development/cycles/{cycle_id}/design-decision", handle_design_dec)
            page.route(f"**/v1/development/cycles/{cycle_id}/demo-decision", handle_demo_dec)

            _login_in_page(page, base_url, token)
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.click('[data-console-subtab="development"]')
            page.wait_for_selector(f'[data-ws-action="dev_select_project"][data-target-id="{proj_id}"]', timeout=10000)
            page.click(f'[data-ws-action="dev_select_project"][data-target-id="{proj_id}"]')
            page.wait_for_selector(f'[data-ws-action="dev_select_cycle"][data-target-id="{cycle_id}"]', timeout=10000)
            page.click(f'[data-ws-action="dev_select_cycle"][data-target-id="{cycle_id}"]')

            # Verify 3 design candidates and titles rendered visibly
            page.wait_for_selector("#v8-dev-design-picker", timeout=10000)
            assert page.locator('#v8-dev-design-picker [data-ws-action="dev_select_design"]').count() == 3
            picker_text = page.locator("#v8-dev-design-picker").inner_text()
            for cand_title in ("Minimalist Layout", "Dashboard Pro", "Editorial Focus"):
                assert cand_title in picker_text, f"Missing candidate title {cand_title!r} in #v8-dev-design-picker"
                assert page.locator("#v8-dev-design-picker").get_by_text(cand_title).is_visible(), (
                    f"Candidate title {cand_title!r} not visible in #v8-dev-design-picker"
                )

            # Select candidate 2
            page.click('[data-ws-action="dev_select_design"][data-target-id="cand-2"]')
            page.wait_for_function(
                "() => document.querySelector('[data-candidate-id=\"cand-2\"]')?.getAttribute('data-selected') === 'true'",
                timeout=10000,
            )
            assert len(design_posts) == 1
            assert design_posts[0]["selectedCandidateId"] == "cand-2"
            assert design_posts[0]["designRevision"] == 2

            # Demo approval via ConfirmDialog
            page.click(f'[data-ws-action="dev_demo_approve_open"][data-target-id="{cycle_id}"]')
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10000)
            page.click("[data-ws-confirm-execute]")
            page.wait_for_function("() => !document.getElementById('v8-workspace-confirm-dialog')", timeout=10000)
            page.wait_for_function(
                "() => (document.getElementById('v8-dev-demo-status')?.innerText || '').includes('APPROVED')",
                timeout=10000,
            )
            assert len(demo_posts) == 1
            assert demo_posts[0]["decision"] == "APPROVED"
            assert demo_posts[0]["demoSnapshotDigest"] == digest

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 6: backend/tests/test_ui_v8_acceptance_e2e.py:1089
#   test_v8_e2e_core_shell_activity_approval_right_panel_console_and_classic
# =============================================================================
def test_r11_legacy_06_core_shell_activity_approval_right_panel_and_safemode_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_v8_e2e_core_shell_activity_approval_right_panel_console_and_classic:
    Right-Panel Threads CRUD, Notes CRUD/shareScope, Activity Center 5-filter/Watch
    pause-resume/UNKNOWN non-green styling, ntlint.scan actionAvailable=False disclosure UI,
    and ?safe_mode=1 + Ctrl+Alt+Shift+R emergency reset."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        # Create a Space & Channel in PG15 so Right-Panel Threads & Notes have a scope
        sp = api.post("/v1/ui/spaces", json={"name": "Legacy06 Space"}, headers={"X-CSRF-Token": csrf})
        assert sp.status_code in (200, 201), sp.text
        w_res = api.post(
            "/v1/watches", json={"title": "Legacy06 Watch", "prompt": "Monitor"}, headers={"X-CSRF-Token": csrf}
        )
        assert w_res.status_code in (200, 201), w_res.text
        watch_id = w_res.json().get("watchId") or w_res.json().get("id") or w_res.json().get("watch", {}).get("id")

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            # 1) ?safe_mode=1 startup check
            _login_in_page(page, base_url, token, query="?safe_mode=1")
            assert page.get_attribute("#v8-root", "data-safe-mode") == "true"
            assert not page.locator("#v8-safestart-banner").is_hidden()

            # Navigate to normal shell (without safe_mode) and test Ctrl+Alt+Shift+R
            page.goto(f"{base_url}/", wait_until="networkidle")
            page.wait_for_selector('#v8-root[data-auth-state="authenticated"]', timeout=15000)
            assert page.get_attribute("#v8-root", "data-safe-mode") == "false"
            page.keyboard.press("Control+Alt+Shift+R")
            page.wait_for_function(
                "() => document.getElementById('v8-root')?.getAttribute('data-safe-mode') === 'true'", timeout=5000
            )
            assert page.get_attribute("#v8-root", "data-theme") == "dark"

            # 2) Right-Panel Threads CRUD & Notes CRUD/shareScope on real PG15
            page.click(".v8-space-btn")
            page.wait_for_selector(".v8-channel-btn", timeout=10000)
            page.click(".v8-channel-btn")
            page.click("#btn-open-runs")
            page.wait_for_selector('[data-panel-tab="thread"]', timeout=10000)
            page.click('[data-panel-tab="thread"]')
            page.wait_for_selector("#v8-create-thread-form", timeout=10000)
            page.fill("#v8-thread-title", "Legacy06 Thread")
            page.click("#btn-create-thread")
            page.wait_for_function("() => document.body.innerText.includes('Legacy06 Thread')", timeout=10000)
            page.wait_for_selector("[data-select-thread]", timeout=10000)
            page.click("[data-select-thread]")
            page.wait_for_selector('section[aria-label="Thread"][data-thread-loading="false"]', timeout=10000)
            page.wait_for_selector("#v8-thread-reply-input", timeout=10000)
            page.fill("#v8-thread-reply-input", "Legacy06 Thread Reply")
            page.click("#btn-send-thread-reply")
            page.wait_for_function("() => document.body.innerText.includes('Legacy06 Thread Reply')", timeout=10000)

            # Notes CRUD with shareScope="space" (create -> select -> update rev=2 -> two-step confirm delete)
            note_posts: list[dict[str, Any]] = []
            page.route(
                "**/v1/ui/notes",
                lambda r: (
                    (note_posts.append(json.loads(r.request.post_data or "{}")), r.continue_())
                    if r.request.method == "POST"
                    else r.continue_()
                ),
            )
            page.click('[data-panel-tab="notes"]')
            page.wait_for_selector("#v8-create-note-form", timeout=10000)
            page.fill("#v8-note-title", "Shared Note 06")
            page.select_option("#v8-note-share-scope", "space")
            page.fill("#v8-note-body", "Note body content")
            page.click("#btn-create-note")
            page.wait_for_function("() => document.body.innerText.includes('Shared Note 06')", timeout=10000)
            assert any(np.get("shareScope") == "space" for np in note_posts)
            assert page.locator('.v8-note-item[data-share-scope="space"]').count() >= 1

            page.wait_for_selector("[data-select-note]", timeout=10000)
            page.click("[data-select-note]")
            page.wait_for_selector("#v8-update-note-form", timeout=10000)
            page.fill("#v8-edit-note-title", "Shared Note 06 Updated")
            page.fill("#v8-edit-note-body", "Updated note body content")
            page.click("#btn-save-note")
            page.wait_for_selector('.v8-note-item[data-note-rev="2"]', timeout=10000)
            page.wait_for_function("() => document.body.innerText.includes('Shared Note 06 Updated')", timeout=10000)

            page.click("[data-request-delete-note]")
            page.wait_for_selector("[data-confirm-delete-note]", timeout=10000)
            page.click("[data-confirm-delete-note]")
            page.wait_for_function(
                "() => !document.body.innerText.includes('Shared Note 06 Updated')",
                timeout=10000,
            )

            # 3) Activity Center 5-filter + Watch pause/resume + UNKNOWN non-green styling
            watch_ui_status = {"status": "ACTIVE"}

            def track_watch_pause(r: Any) -> None:
                watch_ui_status["status"] = "PAUSED"
                r.continue_()

            def track_watch_resume(r: Any) -> None:
                watch_ui_status["status"] = "ACTIVE"
                r.continue_()

            page.route(f"**/v1/watches/{watch_id}/pause", track_watch_pause)
            page.route(f"**/v1/watches/{watch_id}/resume", track_watch_resume)
            page.route(
                "**/v1/ui/activity*",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "items": [
                                {
                                    "id": "act-unk",
                                    "kind": "run",
                                    "title": "Unknown Effect Run",
                                    "status": "WAITING_RECONCILIATION",
                                },
                                {"id": "act-done", "kind": "completed", "title": "Done Run", "status": "COMPLETED"},
                                {"id": "act-ap", "kind": "approval", "title": "Pending Approval", "status": "PENDING"},
                                {
                                    "id": watch_id,
                                    "kind": "watch",
                                    "title": "Legacy06 Watch",
                                    "status": watch_ui_status["status"],
                                },
                            ],
                            "badges": {"runningRuns": 1, "pendingApprovals": 1, "activeWatches": 1},
                        }
                    ),
                ),
            )
            page.click("#btn-nav-activity")
            page.wait_for_selector('[data-activity-filter="running"]', timeout=10000)

            # Running filter -> UNKNOWN has warning tone (non-green)
            page.click('[data-activity-filter="running"]')
            page.wait_for_selector('[data-activity-id="act-unk"]', timeout=10000)
            assert page.get_attribute('[data-activity-id="act-unk"]', "data-status-tone") == "warning"

            # Completed filter -> includes act-done, EXCLUDES act-unk
            page.click('[data-activity-filter="completed"]')
            page.wait_for_selector('[data-activity-id="act-done"]', timeout=10000)
            assert page.locator('[data-activity-id="act-unk"]').count() == 0

            # Watch filter -> Pause & Resume real watch in PG15
            page.click('[data-activity-filter="watch"]')
            page.wait_for_selector(f'[data-watch-id="{watch_id}"]', timeout=10000)
            page.click(f'[data-watch-action="pause"][data-watch-id="{watch_id}"]')
            page.wait_for_selector(f'[data-watch-action="resume"][data-watch-id="{watch_id}"]', timeout=10000)
            page.click(f'[data-watch-action="resume"][data-watch-id="{watch_id}"]')
            page.wait_for_selector(f'[data-watch-action="pause"][data-watch-id="{watch_id}"]', timeout=10000)

            # 4) ntlint.scan actionAvailable=False disclosure UI
            ap_id = "apr-ntlint-06"
            page.route(
                "**/v1/tasks/task-ntlint-06",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "id": "task-ntlint-06",
                            "state": "WAITING_APPROVAL",
                            "approvals": [
                                {
                                    "id": ap_id,
                                    "tool": "ntlint.scan",
                                    "summary": "ntlint Scan Unavailable",
                                    "decision": "PENDING",
                                    "requestSha256": "2" * 64,
                                    "recordVersion": 1,
                                    "goalRevision": 1,
                                    "expired": False,
                                    "actionAvailable": False,
                                    "disclosure": {"rule": "typesafe-systemone", "file": "TrustedApprovalDialog.tsx"},
                                }
                            ],
                        }
                    ),
                ),
            )
            # Seed via Runs & Approvals panel after inspecting task in Console
            page.route(
                "**/v1/tasks/task-ntlint-06/events/stream*",
                lambda r: r.fulfill(status=200, content_type="text/event-stream", body=": ok\n\n"),
            )
            page.route(
                "**/v1/tasks",
                lambda r: (
                    r.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {"items": [{"id": "task-ntlint-06", "goal": "ntlint scan", "state": "WAITING_APPROVAL"}]}
                        ),
                    )
                    if r.request.method == "GET"
                    else r.continue_()
                ),
            )
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.wait_for_selector('[data-ws-action="task_inspect"][data-target-id="task-ntlint-06"]', timeout=10000)
            page.click('[data-ws-action="task_inspect"][data-target-id="task-ntlint-06"]')
            page.click('[data-panel-tab="runs"]')
            page.wait_for_selector('[data-testid="trusted-approval-ntlint"]', timeout=10000)
            disc_txt = page.inner_text('[data-testid="trusted-approval-ntlint"]')
            assert "typesafe-systemone" in disc_txt
            assert "TrustedApprovalDialog.tsx" in disc_txt
            assert page.locator(f'[data-approval-decision="approve"][data-approval-id="{ap_id}"]').is_disabled()

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 7: backend/tests/test_ui_v8_acceptance_e2e.py:1341
#   test_v8_e2e_ui2b_integrated_flows
# =============================================================================
def test_r11_legacy_07_ui2b_flyout_chat_crud_drafts_branch_proposal_and_theme_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_v8_e2e_ui2b_integrated_flows: HomeFlyout 200ms hover zero-layout-shift,
    chat search/pin/rename/archive/delete UI, per-target unsent draft preservation across
    chat/Space switches, message branch-to-thread & Space proposal accept UI, and Settings theme switching."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        # Seed 2 personal chats and 1 Space in PG15
        c1 = api.post("/v1/ui/chats", json={"title": "Alpha Chat"}, headers={"X-CSRF-Token": csrf})
        c2 = api.post("/v1/ui/chats", json={"title": "Beta Chat"}, headers={"X-CSRF-Token": csrf})
        sp = api.post("/v1/ui/spaces", json={"name": "DraftSpace"}, headers={"X-CSRF-Token": csrf})
        assert c1.status_code in (200, 201) and c2.status_code in (200, 201) and sp.status_code in (200, 201)
        c1j = c1.json().get("chat", c1.json())
        c2j = c2.json().get("chat", c2.json())
        chat1_id = c1j.get("chatId") or c1j.get("id")
        chat2_id = c2j.get("chatId") or c2j.get("id")
        chat1_ch = c1j.get("defaultChannelId") or c1j.get("channelId")
        # Seed a message in chat1 for branch & space proposal
        if chat1_ch:
            api.post(
                f"/v1/ui/channels/{chat1_ch}/messages",
                json={"content": "Let us spin up a dedicated space for this"},
                headers={"X-CSRF-Token": csrf},
            )

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            _login_in_page(page, base_url, token)

            # 1) HomeFlyout 200ms hover zero-layout-shift
            page.locator("#btn-home").wait_for(state="visible", timeout=10000)
            main_box_before = page.locator("#v8-main").bounding_box()
            assert main_box_before is not None
            page.mouse.move(640, 400)
            page.hover("#btn-home")
            try:
                page.wait_for_selector("#v8-history-overlay:not([hidden])", timeout=10000)
            except pw.TimeoutError:
                page.mouse.move(640, 400)
                page.hover("#btn-home")
                page.wait_for_selector("#v8-history-overlay:not([hidden])", timeout=10000)
            main_box_after = page.locator("#v8-main").bounding_box()
            assert main_box_after is not None
            assert abs(main_box_before["x"] - main_box_after["x"]) < 1.0
            assert abs(main_box_before["width"] - main_box_after["width"]) < 1.0

            # 2) Chat search, pin, rename, archive, delete UI
            page.fill("#v8-flyout-search", "Alpha")
            page.wait_for_function("() => document.querySelectorAll('.v8-history-row').length === 1", timeout=5000)
            page.fill("#v8-flyout-search", "")
            page.wait_for_function("() => document.querySelectorAll('.v8-history-row').length >= 2", timeout=5000)

            # Pin Beta Chat
            page.click(f'[data-chat-action="toggle_pin"][data-target-chat-id="{chat2_id}"]')
            page.wait_for_selector(
                f'.v8-history-row[data-history-chat-id="{chat2_id}"][data-pinned="true"]', timeout=10000
            )

            # Rename Beta Chat
            page.click(f'[data-chat-action="rename_open"][data-target-chat-id="{chat2_id}"]')
            page.fill(f"#v8-chat-rename-input-{chat2_id}", "Beta Renamed")
            page.click(f'[data-chat-rename-form="{chat2_id}"] button[type="submit"]')
            page.wait_for_function(
                "() => document.getElementById('v8-history-list').innerText.includes('Beta Renamed')", timeout=10000
            )

            # Archive Beta Renamed -> toggle Archived view -> Delete Beta Renamed
            page.click(f'[data-chat-action="toggle_archive"][data-target-chat-id="{chat2_id}"]')
            page.wait_for_function(
                f"() => !document.querySelector('[data-history-chat-id=\"{chat2_id}\"]')", timeout=10000
            )
            page.click("#btn-flyout-archived")
            page.wait_for_selector(f'[data-history-chat-id="{chat2_id}"]', timeout=10000)
            page.click(f'[data-chat-action="delete_open"][data-target-chat-id="{chat2_id}"]')
            page.click(f'[data-chat-action="delete_confirm"][data-target-chat-id="{chat2_id}"]')
            page.wait_for_function(
                f"() => !document.querySelector('[data-history-chat-id=\"{chat2_id}\"]')", timeout=10000
            )
            page.click("#btn-flyout-archived")

            # 3) Per-target unsent draft preservation across chat / Space switches
            page.click(f'.v8-history-item[data-chat-id="{chat1_id}"]')
            page.wait_for_selector("#v8-input", timeout=10000)
            page.fill("#v8-input", "Unsent draft for Alpha")
            page.click(".v8-space-btn")
            page.wait_for_selector(".v8-channel-btn", timeout=10000)
            page.click(".v8-channel-btn")
            page.wait_for_timeout(200)
            assert page.input_value("#v8-input") == ""
            page.fill("#v8-input", "Unsent draft for Space")

            # Switch back to Alpha Chat -> draft restored!
            page.click("#btn-home")
            page.wait_for_selector(f'.v8-history-item[data-chat-id="{chat1_id}"]', timeout=5000)
            page.click(f'.v8-history-item[data-chat-id="{chat1_id}"]')
            page.wait_for_function(
                "() => document.getElementById('v8-input').value === 'Unsent draft for Alpha'", timeout=5000
            )

            # 4) Message branch-to-thread & Space proposal accept UI
            page.wait_for_selector("[data-branch-msg-id]", timeout=10000)
            page.click("[data-branch-msg-id]")
            page.wait_for_selector("#v8-side:not([hidden])", timeout=10000)

            page.click("[data-propose-space-msg-id]")
            page.wait_for_selector("[data-accept-proposal]", timeout=10000)
            spaces_before = page.locator("#v8-space-list [data-space-id]").count()
            page.click("[data-accept-proposal]")
            page.wait_for_function("() => !document.querySelector('[data-accept-proposal]')", timeout=10000)
            # Wait for the async space-creation refresh & auto-navigation to settle before switching to Workspace.
            page.wait_for_function(
                f"() => document.querySelectorAll('#v8-space-list [data-space-id]').length > {spaces_before}",
                timeout=10000,
            )
            page.wait_for_load_state("networkidle", timeout=10000)

            # 5) Settings theme switching (retry click if an in-flight space effect raced the section switch)
            for _attempt in range(3):
                page.click("#btn-nav-workspace")
                page.wait_for_function(
                    "() => document.getElementById('btn-nav-workspace')?.getAttribute('aria-current') === 'page'",
                    timeout=5000,
                )
                settings_tab = page.locator('[data-workspace-tab="settings"]')
                settings_tab.wait_for(state="visible", timeout=5000)
                try:
                    settings_tab.click(timeout=5000)
                    break
                except pw.TimeoutError:
                    if _attempt == 2:
                        raise
            page.wait_for_selector('[data-set-theme="light"]', timeout=10000)
            page.click('[data-set-theme="light"]')
            assert page.get_attribute("html", "data-theme") == "light"
            assert page.get_attribute("#v8-root", "data-theme-id") == "builtin.light"
            page.click('[data-set-theme="warm-light"]')
            assert page.get_attribute("html", "data-theme") == "warm-light"
            page.click('[data-set-theme="dark"]')
            assert page.get_attribute("html", "data-theme") == "dark"

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 8: backend/tests/test_ui_wave4_mobile_and_policy_e2e.py:547
#   test_wave4_mobile_responsive_ime_a11y_and_cui_t18_e2e
# =============================================================================
def test_r11_legacy_08_wave4_mobile_viewports_touch_targets_ime_and_focus_visible_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_wave4_mobile_responsive_ime_a11y_and_cui_t18_e2e: 4-viewport matrix
    (390x844, 844x390, 360x800, 768x1024), rendered >=44px touch-target bounding-box checks,
    CDP Input.imeSetComposition Enter-guard non-submission, and :focus-visible >=2px outline."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    try:
        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 390, "height": 844})
            page = context.new_page()

            _login_in_page(page, base_url, token)

            # 1) 4-viewport Chromium matrix (zero horizontal overflow)
            for vw, vh in [(390, 844), (844, 390), (360, 800), (768, 1024)]:
                page.set_viewport_size({"width": vw, "height": vh})
                page.wait_for_timeout(150)
                overflow = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
                assert overflow <= 1, f"Horizontal overflow {overflow}px at {vw}x{vh}"

            # 2) Rendered >=44px touch-target bounding-box checks at 390x844
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(150)
            for sel in ["#btn-home", "#btn-send", "#btn-theme-cycle", "#btn-logout"]:
                box = page.locator(sel).bounding_box()
                assert box is not None, f"{sel} not visible"
                assert box["height"] >= 43.5, f"{sel} height {box['height']} < 44px"
                assert box["width"] >= 43.5, f"{sel} width {box['width']} < 44px"

            # 3) CDP Input.imeSetComposition Enter-guard non-submission
            msg_posts: list[str] = []
            page.route(
                "**/v1/ui/channels/*/messages",
                lambda r: (
                    (msg_posts.append(r.request.url), r.continue_()) if r.request.method == "POST" else r.continue_()
                ),
            )
            cdp = context.new_cdp_session(page)
            page.click("#v8-input")
            cdp.send("Input.imeSetComposition", {"text": "にほんご", "selectionStart": 4, "selectionEnd": 4})
            page.keyboard.press("Enter")
            page.wait_for_timeout(300)
            assert len(msg_posts) == 0, "IME composition Enter MUST NOT submit message"

            # 4) :focus-visible >=2px keyboard outline verification
            page.set_viewport_size({"width": 1280, "height": 800})
            page.evaluate(
                "() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); document.body.focus(); }"
            )
            for _ in range(6):
                page.keyboard.press("Tab")
                if page.evaluate(
                    "() => document.activeElement && document.activeElement.matches(':focus-visible') && ['BUTTON','INPUT','TEXTAREA','A','SELECT'].includes(document.activeElement.tagName)"
                ):
                    break
            outline_info = page.evaluate("""() => {
                const el = document.activeElement;
                if (!el) return { width: 0, style: 'none', tag: 'NONE' };
                const cs = getComputedStyle(el);
                return { width: parseFloat(cs.outlineWidth || '0'), style: cs.outlineStyle, tag: el.tagName, id: el.id };
            }""")
            assert outline_info["style"] != "none" and outline_info["width"] >= 2.0, (
                f"Expected :focus-visible outline >= 2px, got {outline_info}"
            )

            browser.close()
    finally:
        _stop_live_server(server, th, sock, db)


# =============================================================================
# Legacy Test 9: backend/tests/test_wave4_ui_ux.py:83
#   test_ux_t01_t02_t03_t04_real_chromium_against_web_dist
# =============================================================================
def test_r11_legacy_09_wave4_console_503_idempotency_safemarkdown_and_deeplink_pg_e2e(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """Recovers test_ux_t01_t02_t03_t04_real_chromium_against_web_dist: Console Task submit
    HTTP 503 form preservation + retry with identical Idempotency-Key, SafeMarkdown XSS &
    rel='noopener noreferrer nofollow' DOM verification, ?task= deep-link reload & logout
    URL scrubbing, and 320px/375px viewports."""
    pw = _require_wasm_and_playwright()
    base_url, _tid, token, server, th, sock, db = _make_live_server(pg, dbs, tmp_path)
    api, csrf = _api_session(base_url, token)
    try:
        # Seed a chat with XSS + SafeMarkdown message in PG15
        c_res = api.post("/v1/ui/chats", json={"title": "SafeMD Chat"}, headers={"X-CSRF-Token": csrf})
        assert c_res.status_code in (200, 201), c_res.text
        cj = c_res.json().get("chat", c_res.json())
        chat_id = cj.get("chatId") or cj.get("id")
        ch_id = cj.get("defaultChannelId") or cj.get("channelId")
        xss_md = (
            "Hello **safe** "
            "<script>window.__xss_fired=1</script>"
            '<img src=x onerror="window.__xss_fired=2">'
            "[SafeLink](https://example.com/docs) "
            "[EvilLink](javascript:alert(1))"
        )
        m_res = api.post(f"/v1/ui/channels/{ch_id}/messages", json={"content": xss_md}, headers={"X-CSRF-Token": csrf})
        assert m_res.status_code in (200, 201), m_res.text

        with pw.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            _login_in_page(page, base_url, token)

            # 1) SafeMarkdown XSS & rel="noopener noreferrer nofollow" DOM verification
            page.click("#btn-home")
            page.wait_for_selector(f'.v8-history-item[data-chat-id="{chat_id}"]', timeout=10000)
            page.click(f'.v8-history-item[data-chat-id="{chat_id}"]')
            page.wait_for_selector('.v8-md a[href="https://example.com/docs"]', timeout=10000)
            assert page.evaluate("() => typeof window.__xss_fired === 'undefined'")
            assert page.locator(".v8-md script").count() == 0
            assert page.locator('.v8-md a[href^="javascript:"]').count() == 0
            assert (
                page.get_attribute('.v8-md a[href="https://example.com/docs"]', "rel") == "noopener noreferrer nofollow"
            )

            # 2) Console Task submit HTTP 503 form preservation + retry with identical Idempotency-Key
            page.click("#btn-nav-workspace")
            page.click('[data-workspace-tab="console"]')
            page.wait_for_selector("#v8-console-create-task-form", timeout=10000)

            idem_keys: list[str] = []
            first_503 = {"done": False}

            def intercept_task_post(route: Any) -> None:
                if route.request.method == "POST":
                    idem_keys.append(route.request.headers.get("idempotency-key", ""))
                    if not first_503["done"]:
                        first_503["done"] = True
                        route.fulfill(
                            status=503,
                            content_type="application/json",
                            body='{"detail":"service temporarily unavailable"}',
                        )
                        return
                route.continue_()

            page.route("**/v1/tasks", intercept_task_post)
            goal_text = "Retryable 503 idempotent task"
            page.fill("#v8-console-task-goal", goal_text)
            page.click('#v8-console-create-task-form button[type="submit"]')
            page.wait_for_selector("#v8-task-submit-recovery", timeout=10000)
            assert page.input_value("#v8-console-task-goal") == goal_text

            # Click Retry -> sends identical Idempotency-Key and succeeds in PG15!
            page.click('[data-ws-action="task_retry_same_key"]')
            page.wait_for_function("() => !document.getElementById('v8-task-submit-recovery')", timeout=10000)
            assert len(idem_keys) == 2
            assert idem_keys[0] and idem_keys[0] == idem_keys[1], f"Idempotency keys differed: {idem_keys}"
            page.unroute("**/v1/tasks", intercept_task_post)

            # 3) ?task= deep-link reload & logout URL scrubbing
            lst = api.get("/v1/tasks")
            created_task_id = lst.json()["items"][0]["id"]
            page.goto(f"{base_url}/?task={created_task_id}", wait_until="domcontentloaded")
            page.wait_for_selector('#v8-root[data-auth-state="authenticated"]', timeout=15000)
            page.wait_for_function(
                f"() => window.location.search.includes('{created_task_id}')",
                timeout=10000,
            )
            detail_sel = f'#v8-task-detail-card[data-task-id="{created_task_id}"]'
            page.wait_for_selector(detail_sel, timeout=10000)
            page.wait_for_function(
                """([sel, tid, goal]) => {
                    const txt = document.querySelector(sel)?.innerText || '';
                    return txt.includes(tid) && txt.includes(goal);
                }""",
                arg=[detail_sel, created_task_id, goal_text],
                timeout=10000,
            )
            detail_txt = page.inner_text(detail_sel)
            assert created_task_id in detail_txt, (
                f"Expected {created_task_id} in #v8-task-detail-card, got {detail_txt!r}"
            )
            assert goal_text in detail_txt, f"Expected {goal_text!r} in #v8-task-detail-card, got {detail_txt!r}"

            # 4) 320px / 375px viewport checks
            for vw, vh in [(320, 568), (375, 667)]:
                page.set_viewport_size({"width": vw, "height": vh})
                page.wait_for_timeout(150)
                overflow = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
                assert overflow <= 1, f"Horizontal overflow {overflow}px at {vw}x{vh}"

            # Logout scrubs ?task= URL parameter
            page.set_viewport_size({"width": 1280, "height": 800})
            page.click("#btn-logout")
            page.wait_for_selector('#v8-root[data-auth-state="unauthenticated"]', timeout=10000)
            assert page.evaluate("() => window.location.search") == ""

            browser.close()
    finally:
        api.close()
        _stop_live_server(server, th, sock, db)
