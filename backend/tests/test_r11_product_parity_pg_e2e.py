"""R11 + HF-06 Real PostgreSQL 15 + Chromium Product Feature Parity & Negative Control E2E Suite.

Verifies real UI -> Backend -> PostgreSQL 15 mutations, confirmation dialogs with summary/SHA-256
and TOCTOU generation fencing, 2-skill update picker & rollback, full MCP lifecycle through a
deterministic local HTTP MCP server + Sentinel + EgressProxy (loopback test allowance via
`allow_loopback_for_tests=True` and `allow_marketplace_loopback_for_tests=True` under
`AIAGENT_PROFILE=test`), integrated chat attachments, reload persistence, zero
raw-JSON-only Console degradation, strict CSP, zero React revival, and real negative controls.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from aiagent_api.app import create_app
from aiagent_api.mcp_registry import PostgresMcpRegistryStore
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_core.rpc import parse_keys
from aiagent_gateways.mcp_authority import PostgresMcpAuthority
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_sentinel.authority import EgressConfig, Sentinel
from aiagent_sentinel.egress import EgressProxy
from aiagent_sentinel.main import build_server as build_sentinel_rpc_server

try:
    from conftest import PgEnv
except ModuleNotFoundError:
    from tests.conftest import PgEnv

pytestmark = pytest.mark.pg

R11_MANIFEST_PATH = Path(__file__).resolve().parent / "r11_required_flows.json"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _resolve_rust_web_dist() -> Path:
    env_dir = os.environ.get("AIAGENT_RUST_WEB_DIST_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parents[2] / "client" / "dist" / "rust-web"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _BgLoop:
    """Background asyncio event loop thread for Sentinel RPC server & EgressProxy."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def call(self, coro: Any, timeout: float = 10.0) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=timeout)

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5.0)
        self._loop.close()


def _start_deterministic_mcp_server() -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread]:
    """Start a deterministic local HTTP MCP server on 127.0.0.1:<ephemeral_port>.

    - `/mcp` serves JSON-RPC `initialize` + `tools/list` with `[alpha_tool]`.
    - `/mcp-v2` serves JSON-RPC `initialize` + `tools/list` with `[alpha_tool, beta_tool]`.
    """

    class _McpHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            del fmt, args

        def do_DELETE(self) -> None:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            rid = req.get("id")
            if method == "notifications/initialized":
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            is_v2 = self.path.rstrip("/") == "/mcp-v2"
            if method == "initialize":
                res: dict[str, Any] = {
                    "protocolVersion": "2025-11-25",
                    "serverInfo": {
                        "name": "hf05-local-mcp",
                        "version": "2.0.0" if is_v2 else "1.0.0",
                    },
                    "capabilities": {"tools": {}},
                }
            elif method == "tools/list":
                tools: list[dict[str, Any]] = [
                    {
                        "name": "alpha_tool",
                        "description": "Deterministic alpha tool",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                            "required": ["query"],
                            "additionalProperties": False,
                        },
                        "annotations": {"readOnlyHint": True},
                    }
                ]
                if is_v2:
                    tools.append(
                        {
                            "name": "beta_tool",
                            "description": "Deterministic beta tool added in v2",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"target": {"type": "string"}},
                                "required": ["target"],
                                "additionalProperties": False,
                            },
                            "annotations": {"readOnlyHint": True},
                        }
                    )
                res = {"tools": tools}
            else:
                res = {}
            payload = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "sess-hf05-local")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _McpHandler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port, thread


def _make_skill_zip(
    path: Path,
    *,
    name: str,
    version: str,
    description: str,
    allowed_tools: str = "tool:web.search",
    body: str = "Safe read-only instructions.",
) -> Path:
    skill_md = (
        "---\n"
        f"name: {name}\n"
        f"version: {version}\n"
        f"description: {description}\n"
        f"allowed-tools: {allowed_tools}\n"
        "---\n"
        f"# {name} v{version}\n"
        f"{body}\n"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", skill_md)
    return path


def _assert_confirm_modal_has_summary_and_sha256(page: Any) -> str:
    page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10_000)
    assert page.locator("#v8-workspace-confirm-dialog dl.v8-confirm-summary").count() == 1
    sha_loc = page.locator("#v8-workspace-confirm-dialog [data-testid='confirm-payload-sha256']")
    assert sha_loc.count() == 1
    sha_text = sha_loc.inner_text()
    match = _SHA256_RE.search(sha_text)
    assert match is not None, f"Confirm modal missing 64-hex SHA-256: {sha_text!r}"
    return match.group(0)


def _stage_skill_zip(page: Any, zip_path: Path) -> None:
    page.set_input_files("#v8-skill-zip-file", str(zip_path))
    with page.expect_response(
        lambda r: "/v1/extensions/skills/ingest" in r.url and r.request.method == "POST",
        timeout=15_000,
    ) as zip_resp:
        page.click("#v8-skill-stage-zip-form button[type='submit']")
    assert zip_resp.value.status in (200, 201, 202), (
        f"Skill ZIP ingest failed: {zip_resp.value.status} {zip_resp.value.text()}"
    )
    page.wait_for_selector("#v8-skill-ingest-job", timeout=15_000)
    assert page.locator("#v8-marketplace-view .v8-error-banner").count() == 0


def _stage_approve_and_install_skill(page: Any, zip_path: Path, skill_name: str) -> None:
    _stage_skill_zip(page, zip_path)
    page.click("button[data-ws-confirm-kind='skill_approve']")
    _assert_confirm_modal_has_summary_and_sha256(page)
    page.click("button[data-ws-confirm-execute='1']")
    page.wait_for_selector("#v8-skill-ingest-job:has-text('APPROVED')", timeout=15_000)
    page.click("button[data-ws-action='skill_install_release']")
    page.wait_for_selector(f"li.v8-skill-row:has-text('{skill_name}')", timeout=15_000)


def _start_uvicorn_thread(app: Any) -> tuple[int, uvicorn.Server, threading.Thread, socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
    th.start()
    deadline = time.time() + 10.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn failed to start within 10s"
    return port, server, th, sock


class _StubMarketplaceCatalogTransport:
    async def get(self, source: str, path: str, params: Any) -> dict[str, Any]:
        del path, params
        if source == "mcp":
            return {"servers": [], "metadata": {}}
        return {"items": []}


def _make_app(
    pg: PgEnv,
    dbs: dict[str, Database],
    tmp_path: Path,
    *,
    allow_loopback_for_tests: bool = False,
) -> tuple[Any, Database, str, str]:
    t1 = admin.provision_tenant(pg.owner)
    owner_db = Database(pg.owner)
    app = create_app(
        dbs["api"],
        rust_web_dist_dir=_resolve_rust_web_dist(),
        rust_web_enabled=True,
        multimodal_blob_root=tmp_path / "mmi-blobs",
        multimodal_executor=InProcessParserExecutor(),
        mcp_registry_store=PostgresMcpRegistryStore(
            dbs["api"],
            authority=PostgresMcpAuthority(dbs["tool_gateway"]),
            allow_loopback_for_tests=allow_loopback_for_tests,
        ),
        marketplace_transport=_StubMarketplaceCatalogTransport() if allow_loopback_for_tests else None,
        allow_marketplace_loopback_for_tests=allow_loopback_for_tests,
    )
    return app, owner_db, str(t1["tenantId"]), str(t1["token"])


def test_r11_negative_controls_auth_csrf_and_zero_react(pg: PgEnv, dbs: dict[str, Database], tmp_path: Path) -> None:
    """Negative controls: unauthenticated 401, cookie-without-CSRF 403, and zero React bundle."""
    app, db, _tenant_id, token = _make_app(pg, dbs, tmp_path)
    port, server, th, sock = _start_uvicorn_thread(app)
    base_url = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            # 1. Unauthenticated requests MUST be rejected with 401
            for ep in (
                "/v1/tasks",
                "/v1/marketplace/items",
                "/v1/mcp/providers",
                "/v1/events/subscriptions",
                "/v1/development/projects",
            ):
                r = client.get(ep)
                assert r.status_code == 401, f"{ep} should require auth, got {r.status_code}"

            # 2. Root HTML serves Rust/WASM shell with zero React/Vite remnants when built
            dist_dir = _resolve_rust_web_dist()
            if (dist_dir / "index.html").is_file() or os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"):
                root = client.get("/")
                assert root.status_code == 200
                assert "bootstrap.mjs" in root.text
                assert "react-dom" not in root.text.lower()
                assert "/assets/index-" not in root.text

            # 3. Cookie session without X-CSRF-Token MUST fail closed with 403 on mutations
            sess = client.post("/v1/auth/session", json={"token": token})
            assert sess.status_code in (200, 201), sess.text
            bad_post = client.post("/v1/tasks", json={"schemaVersion": "1.0", "goal": "csrf bypass attempt"})
            assert bad_post.status_code == 403, f"Expected 403 without CSRF, got {bad_post.status_code}"

            # 4. Authenticated mutation with valid CSRF succeeds
            csrf = sess.json().get("csrfToken") or sess.cookies.get("aiagent_csrf") or ""
            assert csrf, "Session must issue CSRF token"
            ok_post = client.post(
                "/v1/tasks",
                json={"schemaVersion": "1.0", "goal": "R11 CSRF verified task"},
                headers={"X-CSRF-Token": csrf},
            )
            assert ok_post.status_code in (200, 201), ok_post.text
    finally:
        server.should_exit = True
        th.join(timeout=5.0)
        sock.close()
        db.close()


def test_r11_full_product_parity_real_chromium_and_pg15(
    pg: PgEnv, dbs: dict[str, Database], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real Chromium + PG15 full UI parity test covering Console 11 subtabs, HF-02 2-skill
    update/rollback, HF-03 TOCTOU confirmation fencing, HF-05 full MCP lifecycle via real
    Sentinel + EgressProxy + local HTTP MCP server, integrated chat attachments,
    Artifacts, confirmation dialogs, DB persistence, and reload survival."""
    dist_dir = _resolve_rust_web_dist()
    wasm_present = (dist_dir / "pkg" / "client_app_web_bg.wasm").is_file()
    if not wasm_present:
        if os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"):
            pytest.fail(f"Missing compiled WASM bundle at {dist_dir}; run build-web-wasm.sh first")
        pytest.skip("Rust/WASM bundle not built in backend-only job; covered by rust-web-wasm CI job")
    if os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"):
        from playwright import sync_api as playwright_sync
    else:
        playwright_sync = pytest.importorskip("playwright.sync_api")

    manifest = json.loads(R11_MANIFEST_PATH.read_text(encoding="utf-8"))
    passed_flows: set[str] = set()

    # Deterministic local HTTP MCP server + Sentinel + EgressProxy for HF-05 real MCP discovery
    # Test-only loopback allowance: backend SSRF guard blocks 127.0.0.1/http unless
    # AIAGENT_PROFILE=test + PostgresMcpRegistryStore(allow_loopback_for_tests=True) +
    # create_app(allow_marketplace_loopback_for_tests=True) + EgressConfig allow_private=["127.0.0.1"].
    mcp_httpd, mcp_port, mcp_thread = _start_deterministic_mcp_server()
    bg = _BgLoop()
    egress_cfg = EgressConfig.from_json(
        json.dumps(
            {
                "destinations": {
                    "hf05-local-mcp": {
                        "scheme": "http",
                        "host": "127.0.0.1",
                        "port": mcp_port,
                        "methods": ["GET", "POST", "DELETE"],
                        "needs_permit": True,
                        "identities": ["tool_gateway"],
                        "allow_private": ["127.0.0.1"],
                    }
                }
            }
        ),
        production=False,
    )
    permit_key = secrets.token_bytes(32)
    api_sentinel_key = secrets.token_bytes(32)
    tool_sentinel_key = secrets.token_bytes(32)
    sentinel_core = Sentinel(dbs["sentinel"], egress_cfg, permit_key)
    sentinel_ep = f"tcp:127.0.0.1:{_free_port()}"
    rpc_keys = parse_keys(f"api={api_sentinel_key.hex()},tool_gateway={tool_sentinel_key.hex()}")
    sentinel_srv = build_sentinel_rpc_server(rpc_keys, sentinel_ep, sentinel_core)

    async def _loopback_resolver(host: str, port: int) -> list[str]:
        del host, port
        return ["127.0.0.1"]

    proxy = EgressProxy(sentinel_core, egress_cfg, resolver=_loopback_resolver)
    proxy_port = bg.call(proxy.start("127.0.0.1", 0))
    bg.call(sentinel_srv.start())

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_SKILLS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MARKETPLACE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
    monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MCP_KEY", "44" * 32)
    monkeypatch.delenv("AIAGENT_MCP_PROVIDERS_JSON", raising=False)
    monkeypatch.setenv("AIAGENT_SENTINEL_ENDPOINT", sentinel_ep)
    monkeypatch.setenv("AIAGENT_API_SENTINEL_RPC_KEY", api_sentinel_key.hex())
    monkeypatch.setenv("AIAGENT_EGRESS_PROXY", f"http://127.0.0.1:{proxy_port}")

    app, db, tenant_id, token = _make_app(pg, dbs, tmp_path, allow_loopback_for_tests=True)
    port, server, th, sock = _start_uvicorn_thread(app)
    base_url = f"http://127.0.0.1:{port}"
    mcp_v1_url = f"http://127.0.0.1:{mcp_port}/mcp"
    mcp_v2_url = f"http://127.0.0.1:{mcp_port}/mcp-v2"
    try:
        with playwright_sync.sync_playwright() as p:
            launch_kwargs: dict[str, Any] = {
                "headless": True,
                "args": ["--no-sandbox", "--disable-dev-shm-usage"],
            }
            if os.environ.get("AIAGENT_USE_SYSTEM_CHROMIUM") == "1":
                chromium_bin = (
                    shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
                )
                if chromium_bin:
                    launch_kwargs["executable_path"] = chromium_bin
            browser = p.chromium.launch(**launch_kwargs)
            context = browser.new_context(viewport={"width": 1280, "height": 900})
            page = context.new_page()

            # 1. Load Rust/WASM Web UI and verify zero React globals
            page.goto(f"{base_url}/?tab=console", wait_until="networkidle", timeout=30_000)
            page.wait_for_selector("#v8-login-form", timeout=20_000)
            has_react = page.evaluate("() => Boolean(window.React || window.__REACT_DEVTOOLS_GLOBAL_HOOK__)")
            assert not has_react, "React global detected in Rust-only Web client"

            # 2. Authenticate via real login form
            page.fill("#v8-login-token", token)
            page.click("#v8-login-form button[type='submit']")
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            passed_flows.add("R11-AUTH-SESSION-LOGIN")

            # 3. Settings & System Status
            page.click("button[data-workspace-tab='settings']")
            page.wait_for_selector("#v8-settings-view", timeout=10_000)
            page.click("button[data-workspace-refresh='settings']")
            page.wait_for_timeout(500)
            settings_html = page.inner_html("#v8-settings-view")
            assert "Schema Version" in settings_html
            passed_flows.add("R11-SETTINGS-STATUS-CAPABILITIES")

            # 4. Console: verify ALL 11 subtabs render interactive UI with ZERO raw-JSON-only fallbacks
            page.click("button[data-workspace-tab='console']")
            page.wait_for_selector("#v8-console-view", timeout=10_000)
            all_subtabs = [
                "tasks",
                "memory",
                "browser",
                "automation",
                "device",
                "extraction",
                "artifacts",
                "connectors",
                "intelligence",
                "events",
                "development",
            ]
            for sub in all_subtabs:
                page.click(f"button[data-console-subtab='{sub}']")
                page.wait_for_selector(f"#v8-console-view[data-subtab='{sub}']", timeout=10_000)
                body_html = page.inner_html("#v8-console-view")
                assert "v8-json-preview" not in body_html, f"Subtab {sub} regressed to raw JSON preview"
                assert "style=" not in body_html, f"Subtab {sub} violated strict CSP with inline style="
                assert "<script" not in body_html.lower(), f"Subtab {sub} violated strict CSP with <script>"
            passed_flows.add("R11-CONSOLE-ALL-11-SUBTABS-NO-RAW-JSON")
            passed_flows.add("R11-NEG-ZERO-REACT-AND-STRICT-CSP")

            # 5. Console -> Tasks: Create -> Inspect -> Cancel -> Verify PG15 persistence & reload
            page.click("button[data-console-subtab='tasks']")
            page.wait_for_selector("#v8-console-create-task-form", timeout=10_000)
            unique_goal = "R11 Real UI Persistent Task 42"
            page.fill("#v8-console-task-goal", unique_goal)
            page.click("#v8-console-create-task-form button[type='submit']")
            page.wait_for_selector(f"li.v8-task-row:has-text('{unique_goal}')", timeout=15_000)

            with db.conn() as conn:
                row = conn.execute(
                    "SELECT t.id, t.status_code FROM agent.tasks t "
                    "JOIN agent.task_goal_revisions gr "
                    "  ON gr.tenant_id = t.tenant_id AND gr.task_id = t.id AND gr.revision = t.goal_revision "
                    "WHERE t.tenant_id = %s AND gr.goal_text = %s",
                    (tenant_id, unique_goal),
                ).fetchone()
                assert row is not None, "Task created in UI was not persisted to PostgreSQL 15"
                task_id = str(row["id"])

            page.click(f"li.v8-task-row[data-task-id='{task_id}'] button[data-ws-action='task_inspect']")
            page.wait_for_selector("#v8-task-detail-card", timeout=10_000)
            assert page.locator("#v8-console-steer-task-form").count() == 1
            with page.expect_response(lambda r: f"/v1/tasks/{task_id}/steer" in r.url, timeout=15_000) as steer_resp:
                page.fill("#v8-console-steer-input", "R11 steer verification")
                page.click("#v8-console-steer-task-form button[type='submit']")
            assert steer_resp.value.status in (200, 201, 202), f"Steer failed: {steer_resp.value.status}"
            with page.expect_response(lambda r: f"/v1/tasks/{task_id}/cancel" in r.url, timeout=15_000) as cancel_resp:
                page.click(f"li.v8-task-row[data-task-id='{task_id}'] button[data-console-task-action='cancel']")
            assert cancel_resp.value.status in (200, 202), f"Cancel failed: {cancel_resp.value.status}"

            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='console']")
            page.wait_for_selector(
                f"li.v8-task-row[data-task-id='{task_id}']:has-text('R11 steer verification')", timeout=15_000
            )
            passed_flows.add("R11-CONSOLE-TASKS-CREATE-INSPECT-CONTROL-RELOAD")

            # 6. Console -> Memory & Policy: Grant Consent + Confirmation Dialog on Revoke
            page.click("button[data-console-subtab='memory']")
            page.wait_for_selector("#v8-memory-consent-form", timeout=10_000)
            page.fill("#v8-memory-consent-recipient", "r11-audit-partner")
            page.click("#v8-memory-consent-form button[type='submit']")
            page.wait_for_selector("li:has-text('r11-audit-partner')", timeout=15_000)
            page.click("li:has-text('r11-audit-partner') button[data-ws-confirm-kind='memory_consent_revoke']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10_000)
            page.click("button[data-ws-confirm-cancel='1']")
            assert page.locator("#v8-workspace-confirm-dialog").count() == 0
            page.click("li:has-text('r11-audit-partner') button[data-ws-confirm-kind='memory_consent_revoke']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10_000)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", state="detached", timeout=10_000)
            page.wait_for_timeout(600)
            assert page.locator("#v8-console-view .v8-error-banner").count() == 0
            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='console']")
            page.click("button[data-console-subtab='memory']")
            page.wait_for_selector("#v8-memory-consent-form", timeout=10_000)
            assert page.locator("li:has-text('r11-audit-partner'):has-text('active')").count() == 0
            passed_flows.add("R11-CONSOLE-MEMORY-CONSENT-GRANT-CONFIRM-REVOKE")

            # 7. Console -> Events: Create webhook subscription & verify UI list
            page.click("button[data-console-subtab='events']")
            page.wait_for_selector("#v8-event-sub-form", timeout=10_000)
            page.fill("#v8-event-target-url", "https://hooks.example.test/r11")
            page.fill("#v8-event-types", "task.completed")
            page.click("#v8-event-sub-form button[type='submit']")
            page.wait_for_selector("li:has-text('https://hooks.example.test/r11')", timeout=15_000)
            with page.expect_response(lambda r: "/dry-run" in r.url, timeout=15_000) as dry_resp:
                page.click("li:has-text('https://hooks.example.test/r11') button[data-ws-action='event_dry_run']")
            assert dry_resp.value.status in (200, 201, 202), f"Event dry-run failed: {dry_resp.value.status}"
            page.click("li:has-text('https://hooks.example.test/r11') button[data-ws-confirm-kind='event_delete']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10_000)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector("li:has-text('https://hooks.example.test/r11'):has-text('revoked')", timeout=15_000)
            passed_flows.add("R11-CONSOLE-EVENTS-SUBSCRIPTION-CREATE-CONFIRM")

            # 8. Console -> Development: Create project
            page.click("button[data-console-subtab='development']")
            page.wait_for_selector("#v8-dev-project-form", timeout=10_000)
            page.fill("#v8-dev-project-name", "r11-rust-project")
            page.fill("#v8-dev-project-repo", "example/r11-rust-project")
            page.click("#v8-dev-project-form button[type='submit']")
            page.wait_for_selector("li:has-text('r11-rust-project')", timeout=15_000)
            passed_flows.add("R11-CONSOLE-DEVELOPMENT-PROJECT-CREATE")

            # 9. Console -> Artifacts: Real Artifact Generation -> HTTP 200/201 -> UI reflection
            page.click("button[data-console-subtab='artifacts']")
            page.wait_for_selector("#v8-artifact-generate-form", timeout=10_000)
            page.fill("#v8-artifact-title", "R11 Artifact Report")
            page.select_option("#v8-artifact-kind", "html")
            page.fill("#v8-artifact-prompt", "Generate R11 execution verification report")
            with page.expect_response(lambda r: "/v1/artifacts/generate" in r.url, timeout=15_000) as art_resp:
                page.click("#v8-artifact-generate-form button[type='submit']")
            assert art_resp.value.status in (200, 201), f"Artifact generation failed: {art_resp.value.status}"
            page.wait_for_selector("#v8-artifacts-panel li:has-text('R11 Artifact Report')", timeout=15_000)
            assert page.locator("#v8-artifacts-panel .v8-error-banner").count() == 0
            passed_flows.add("R11-CONSOLE-ARTIFACTS-GENERATOR-UI")

            # 10. Marketplace: Catalog search + REAL Skill Lifecycle E2E (unconditional Enable)
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector("#v8-marketplace-view", timeout=10_000)
            page.fill("#v8-mkt-query", "github")
            with page.expect_response(
                lambda r: "/v1/marketplace/items" in r.url and "q=github" in r.url,
                timeout=15_000,
            ) as mkt_resp:
                page.click("#v8-mkt-search-form button[type='submit']")
            assert mkt_resp.value.status == 200, f"Marketplace search failed: {mkt_resp.value.status}"
            page.wait_for_selector("#v8-mkt-query[value='github']", timeout=10_000)
            assert page.locator("#v8-marketplace-view").is_visible()
            assert page.locator("#v8-marketplace-view .v8-error-banner").count() == 0
            passed_flows.add("R11-MARKETPLACE-CATALOG-SEARCH")

            skill_zip = _make_skill_zip(
                tmp_path / "r11-demo-skill.zip",
                name="r11-demo-skill",
                version="1.0.0",
                description="R11-Final executable E2E demo skill",
                body="Safe read-only instructions for R11-Final E2E verification.",
            )
            _stage_skill_zip(page, skill_zip)

            # List staged files & preview SKILL.md (raw text/plain)
            page.click("button[data-ws-action='skill_list_files']")
            page.wait_for_selector("button[data-ws-action='skill_preview_file']", timeout=10_000)
            page.click("button[data-ws-action='skill_preview_file']")
            page.wait_for_selector("#v8-skill-file-preview", timeout=10_000)
            assert "r11-demo-skill" in page.inner_text("#v8-skill-file-preview")

            # Confirm-Dialog Cancel MUST fire 0 network requests
            cancel_requests: list[str] = []

            def _track_cancel(req: Any) -> None:
                cancel_requests.append(req.url)

            page.on("request", _track_cancel)
            page.click("button[data-ws-confirm-kind='skill_approve']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", timeout=10_000)
            page.click("button[data-ws-confirm-cancel='1']")
            page.wait_for_selector("#v8-workspace-confirm-dialog", state="detached", timeout=10_000)
            page.wait_for_timeout(200)
            page.remove_listener("request", _track_cancel)
            assert len(cancel_requests) == 0, f"Confirm Cancel fired unexpected network requests: {cancel_requests}"

            # Approve -> Install -> UNCONDITIONAL Enable -> Disable -> Reload -> Remove
            page.click("button[data-ws-confirm-kind='skill_approve']")
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector("#v8-skill-ingest-job:has-text('APPROVED')", timeout=15_000)
            page.click("button[data-ws-action='skill_install_release']")
            page.wait_for_selector("li.v8-skill-row:has-text('r11-demo-skill')", timeout=15_000)

            # Unconditional Skill Enable (no `if` skip)
            page.wait_for_selector(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-confirm-kind='skill_enable']",
                timeout=15_000,
            )
            page.locator(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-confirm-kind='skill_enable']"
            ).click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-action='skill_disable']", timeout=15_000
            )

            page.locator("li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-action='skill_disable']").click()
            page.wait_for_selector(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-confirm-kind='skill_enable']", timeout=15_000
            )

            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-confirm-kind='skill_enable']",
                timeout=15_000,
            )
            page.locator(
                "li.v8-skill-row:has-text('r11-demo-skill') button[data-ws-confirm-kind='skill_remove']"
            ).click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector("li.v8-skill-row:has-text('r11-demo-skill'):has-text('removed')", timeout=15_000)
            passed_flows.add("R11-MARKETPLACE-SKILL-LIFECYCLE-E2E")

            # 10a. HF-02: 2-Skill Update Picker & Rollback E2E through real Rust/WASM UI
            skill_a_v1 = _make_skill_zip(
                tmp_path / "hf02-skill-a-v1.zip",
                name="hf02-skill-a",
                version="1.0.0",
                description="HF-02 Skill A v1.0.0",
                body="Skill A version 1.0.0 instructions.",
            )
            skill_b_v1 = _make_skill_zip(
                tmp_path / "hf02-skill-b-v1.zip",
                name="hf02-skill-b",
                version="1.0.0",
                description="HF-02 Skill B v1.0.0",
                body="Skill B version 1.0.0 instructions.",
            )
            skill_a_v2 = _make_skill_zip(
                tmp_path / "hf02-skill-a-v2.zip",
                name="hf02-skill-a",
                version="1.1.0",
                description="HF-02 Skill A v1.1.0",
                body="Skill A version 1.1.0 upgraded instructions.",
            )

            _stage_approve_and_install_skill(page, skill_a_v1, "hf02-skill-a")
            _stage_approve_and_install_skill(page, skill_b_v1, "hf02-skill-b")
            # Stage Skill A v1.1.0 (do not install as a new installation)
            _stage_skill_zip(page, skill_a_v2)

            # Open Skill A's update picker -> Skill A v1.1.0 selectable, Skill B NOT listed
            page.locator(
                "li.v8-skill-row:has-text('hf02-skill-a') button[data-ws-action='skill_open_update_picker']"
            ).click()
            page.wait_for_selector("#v8-skill-update-picker", timeout=10_000)
            picker_text = page.inner_text("#v8-skill-update-picker")
            assert "v1.1.0" in picker_text, f"Expected v1.1.0 in update picker: {picker_text}"
            assert "hf02-skill-b" not in picker_text, f"Skill B leaked into Skill A update picker: {picker_text}"
            assert page.locator("#v8-skill-update-picker li.v8-skill-update-candidate:has-text('v1.1.0')").count() == 1

            # Click Skill A v1.1.0 update -> confirm modal summary + SHA-256 -> execute
            skill_a_rev_before = int(
                page.locator("li.v8-skill-row:has-text('hf02-skill-a')").first.get_attribute("data-record-version")
                or "0"
            )
            skill_b_rev_before = int(
                page.locator("li.v8-skill-row:has-text('hf02-skill-b')").first.get_attribute("data-record-version")
                or "0"
            )
            page.locator(
                "#v8-skill-update-picker li.v8-skill-update-candidate:has-text('v1.1.0') "
                "button[data-ws-confirm-kind='skill_update']"
            ).click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/extensions/skills/installations/" in r.url and r.url.endswith("/update"),
                timeout=15_000,
            ) as skill_upd_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert skill_upd_resp.value.status == 200, f"Skill update failed: {skill_upd_resp.value.text()}"
            page.wait_for_selector(
                f"li.v8-skill-row[data-record-version='{skill_a_rev_before + 1}']:has-text('hf02-skill-a')",
                timeout=15_000,
            )
            assert (
                page.locator(
                    f"li.v8-skill-row[data-record-version='{skill_b_rev_before}']:has-text('hf02-skill-b')"
                ).count()
                == 1
            )

            # Open Skill A history -> verify v1.1.0 is [Active] -> Rollback to v1.0.0 -> confirm modal -> reload
            page.locator("li.v8-skill-row:has-text('hf02-skill-a') button[data-ws-action='skill_history']").click()
            page.wait_for_selector("#v8-skill-history-card li:has-text('v1.1.0'):has-text('[Active]')", timeout=10_000)
            page.locator(
                "#v8-skill-history-card li:has-text('v1.0.0') button[data-ws-confirm-kind='skill_rollback']"
            ).click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/extensions/skills/installations/" in r.url and r.url.endswith("/rollback"),
                timeout=15_000,
            ) as skill_rb_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert skill_rb_resp.value.status == 200, f"Skill rollback failed: {skill_rb_resp.value.text()}"
            page.wait_for_selector(
                f"li.v8-skill-row[data-record-version='{skill_a_rev_before + 2}']:has-text('hf02-skill-a')",
                timeout=15_000,
            )

            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector(
                f"li.v8-skill-row[data-record-version='{skill_a_rev_before + 2}']:has-text('hf02-skill-a')",
                timeout=15_000,
            )
            page.locator("li.v8-skill-row:has-text('hf02-skill-a') button[data-ws-action='skill_history']").click()
            page.wait_for_selector("#v8-skill-history-card li:has-text('v1.0.0'):has-text('[Active]')", timeout=10_000)
            assert (
                page.locator(
                    f"li.v8-skill-row[data-record-version='{skill_b_rev_before}']:has-text('hf02-skill-b')"
                ).count()
                == 1
            )
            passed_flows.add("HF02-SKILL-2SKILL-UPDATE-PICKER-AND-ROLLBACK-E2E")

            # 10b. HF-03: Confirmation TOCTOU Negative Control (tab switch bumps active_request_generation)
            toctou_mutations: list[str] = []

            def _track_toctou(req: Any) -> None:
                if req.method in ("POST", "PUT", "DELETE") and "/extensions/skills/" in req.url:
                    toctou_mutations.append(f"{req.method} {req.url}")

            page.on("request", _track_toctou)
            page.locator("li.v8-skill-row:has-text('hf02-skill-a') button[data-ws-confirm-kind='skill_remove']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            # Switch workspace tab -> bumps active_request_generation and clears pending_confirmation fail-closed
            page.click("button[data-workspace-tab='settings']")
            page.wait_for_selector("#v8-settings-view", timeout=10_000)
            assert page.locator("#v8-workspace-confirm-dialog").count() == 0
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector("#v8-marketplace-view", timeout=10_000)
            assert page.locator("#v8-workspace-confirm-dialog").count() == 0
            page.remove_listener("request", _track_toctou)
            assert not toctou_mutations, f"Stale confirmation fired unexpected mutations: {toctou_mutations}"
            assert page.locator("li.v8-skill-row:has-text('hf02-skill-a'):has-text('removed')").count() == 0
            passed_flows.add("HF03-CONFIRMATION-TOCTOU-STALE-GENERATION-NEG")

            # 10c. HF-05: Full MCP Lifecycle E2E via deterministic local HTTP MCP server + Sentinel + EgressProxy
            # Discover /mcp (alpha_tool)
            page.fill("#v8-mcp-discover-url", mcp_v1_url)
            with page.expect_response(
                lambda r: r.url.endswith("/v1/mcp/providers/discover") and r.request.method == "POST",
                timeout=15_000,
            ) as disc_v1_resp:
                page.click("#v8-mcp-discover-form button[type='submit']")
            assert disc_v1_resp.value.status == 200, f"MCP discover failed: {disc_v1_resp.value.text()}"
            page.wait_for_selector("#v8-mcp-discovery-card:has-text('alpha_tool')", timeout=15_000)

            # Register (pinnedVersion=1.0.0)
            page.fill("#v8-mcp-reg-name", "HF05 Local MCP")
            page.fill("#v8-mcp-reg-url", mcp_v1_url)
            page.fill("#v8-mcp-reg-version", "1.0.0")
            page.click("#v8-mcp-register-form button[type='submit']")
            page.wait_for_selector("li.v8-mcp-row:has-text('HF05 Local MCP')", timeout=15_000)

            # Approve -> Pin -> Enable -> Disable
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_approve']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('承認済み')", timeout=15_000
            )

            mcp_row_v1 = page.locator("li.v8-mcp-row:has-text('HF05 Local MCP')").first
            rev_before_pin_v1 = int(mcp_row_v1.get_attribute("data-record-version") or "0")
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/discover"), timeout=15_000
            ) as disc_prov_v1:
                mcp_row_v1.locator("button[data-ws-action='mcp_verify']").click()
            assert disc_prov_v1.value.status == 200, f"Per-provider discover v1 failed: {disc_prov_v1.value.text()}"
            page.wait_for_selector(".v8-mcp-discovery-entry[data-mcp-id]", timeout=15_000)
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_pin']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/pin"), timeout=15_000
            ) as pin_v1_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert pin_v1_resp.value.status == 200, f"MCP pin failed: {pin_v1_resp.value.text()}"
            page.wait_for_selector(
                f"li.v8-mcp-row[data-record-version='{rev_before_pin_v1 + 1}']:has-text('HF05 Local MCP')",
                timeout=15_000,
            )

            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_enable']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/enable"), timeout=15_000
            ) as en_v1_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert en_v1_resp.value.status == 200, f"MCP enable failed: {en_v1_resp.value.text()}"
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('有効')", timeout=15_000
            )
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/discover"), timeout=15_000
            ) as verify_v1_resp:
                page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-action='mcp_verify']").click()
            assert verify_v1_resp.value.status == 200, f"MCP v1 verify failed: {verify_v1_resp.value.text()}"
            assert verify_v1_resp.value.json().get("matchesPinnedSchema") is True
            page.click("button[data-workspace-refresh='marketplace']")
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-action='mcp_disable']", timeout=15_000
            )

            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-action='mcp_disable']").click()
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_enable']", timeout=15_000
            )

            # Open Upgrade -> Discover /mcp-v2 -> Verify schema diff (beta_tool) -> Submit -> Confirm Upgrade
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-action='mcp_open_upgrade']").click()
            page.wait_for_selector("#v8-mcp-upgrade-form", timeout=10_000)
            page.fill("#v8-mcp-upgrade-endpoint", mcp_v2_url)
            page.fill("#v8-mcp-upgrade-version", "2.0.0")
            with page.expect_response(
                lambda r: r.url.endswith("/v1/mcp/providers/discover") and r.request.method == "POST",
                timeout=15_000,
            ) as disc_v2_resp:
                page.click("button[data-ws-action='mcp_upgrade_discover']")
            assert disc_v2_resp.value.status == 200, f"MCP v2 discover failed: {disc_v2_resp.value.text()}"
            page.wait_for_selector("[data-testid='mcp-upgrade-schema-diff']:has-text('beta_tool')", timeout=15_000)

            page.click("#v8-mcp-upgrade-form button[type='submit']")
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/upgrade"), timeout=15_000
            ) as upg_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert upg_resp.value.status == 200, f"MCP upgrade failed: {upg_resp.value.text()}"
            page.wait_for_selector("li.v8-mcp-row:has-text('HF05 Local MCP'):has-text('v2.0.0')", timeout=15_000)
            # Reload to clear stale v1 per-provider discovery cache and verify v2 upgrade persisted in PG15
            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector("li.v8-mcp-row:has-text('HF05 Local MCP'):has-text('v2.0.0')", timeout=15_000)

            # Re-approve -> Re-enable (clears upgrade Sentinel revocation) -> Verify (mcp_verify) -> Re-pin
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_approve']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('承認済み')", timeout=15_000
            )

            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_enable']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/enable"), timeout=15_000
            ) as en_v2_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert en_v2_resp.value.status == 200, f"MCP re-enable failed: {en_v2_resp.value.text()}"
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('有効')", timeout=15_000
            )

            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/discover"), timeout=15_000
            ) as verify_resp:
                page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-action='mcp_verify']").click()
            assert verify_resp.value.status == 200, f"MCP verify failed: {verify_resp.value.text()}"
            assert verify_resp.value.json().get("matchesPinnedSchema") is True
            page.wait_for_selector(".v8-mcp-discovery-entry:has-text('スキーマ一致')", timeout=15_000)

            mcp_row_v2 = page.locator("li.v8-mcp-row:has-text('HF05 Local MCP')").first
            rev_before_pin_v2 = int(mcp_row_v2.get_attribute("data-record-version") or "0")
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_pin']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/" in r.url and r.url.endswith("/pin"), timeout=15_000
            ) as pin_v2_resp:
                page.click("button[data-ws-confirm-execute='1']")
            assert pin_v2_resp.value.status == 200, f"MCP re-pin failed: {pin_v2_resp.value.text()}"
            page.wait_for_selector(
                f"li.v8-mcp-row[data-record-version='{rev_before_pin_v2 + 1}']:has-text('HF05 Local MCP')",
                timeout=15_000,
            )

            # Credential Binding (#v8-mcp-cred-form): register bearer-auth provider, bind secret via UI,
            # assert HTTP 201, #v8-mcp-cred-secret cleared, and secret value never appears in DOM.
            with httpx.Client(base_url=base_url, timeout=10.0) as api_client:
                bearer_reg = api_client.post(
                    "/v1/mcp/providers",
                    headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "hf05-bearer-reg"},
                    json={
                        "providerId": "hf05-bearer-mcp",
                        "displayName": "HF05 Bearer MCP",
                        "endpointUrl": mcp_v2_url,
                        "pinnedVersion": "2.0.0",
                        "authMode": "bearer",
                        "allowedTools": ["alpha_tool"],
                    },
                )
                assert bearer_reg.status_code == 201, bearer_reg.text
            page.click("button[data-workspace-refresh='marketplace']")
            page.wait_for_selector("li.v8-mcp-row[data-mcp-id='hf05-bearer-mcp']", timeout=15_000)
            page.locator(
                "li.v8-mcp-row[data-mcp-id='hf05-bearer-mcp'] button[data-ws-action='mcp_select_cred']"
            ).click()
            page.wait_for_selector("#v8-mcp-cred-form", timeout=10_000)
            cred_secret = "hf05-vault-secret-never-in-dom-999"
            page.fill("#v8-mcp-cred-key", "Authorization")
            page.fill("#v8-mcp-cred-secret", cred_secret)
            with page.expect_response(
                lambda r: "/v1/mcp/providers/hf05-bearer-mcp/credentials" in r.url and r.request.method == "POST",
                timeout=15_000,
            ) as cred_resp:
                page.click("#v8-mcp-cred-form button[type='submit']")
            assert cred_resp.value.status == 201, f"MCP credential bind failed: {cred_resp.value.text()}"
            assert cred_secret not in cred_resp.value.text()
            if page.locator("#v8-mcp-cred-secret").count() > 0:
                assert page.input_value("#v8-mcp-cred-secret") == ""
            assert cred_secret not in page.content()
            assert cred_secret not in page.inner_text("body")

            # Revoke HF05 Local MCP -> Reload persistence check
            page.locator("li.v8-mcp-row:has-text('HF05 Local MCP') button[data-ws-confirm-kind='mcp_revoke']").click()
            _assert_confirm_modal_has_summary_and_sha256(page)
            page.click("button[data-ws-confirm-execute='1']")
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('失効')", timeout=15_000
            )
            page.reload(wait_until="networkidle", timeout=30_000)
            page.wait_for_selector(".v8-workspace-hub", timeout=20_000)
            page.click("button[data-workspace-tab='marketplace']")
            page.wait_for_selector(
                "li.v8-mcp-row:has-text('HF05 Local MCP') .v8-status-pill:has-text('失効')", timeout=15_000
            )
            passed_flows.add("R11-MARKETPLACE-MCP-LIFECYCLE-E2E")
            passed_flows.add("HF05-MCP-FULL-DISCOVER-PIN-ENABLE-UPGRADE-CRED-VERIFY-REVOKE-E2E")

            # 11. REAL Chat Attachment E2E: dedicated Multimodal tab removed; attach directly in chat composer -> verify rich chip & remove
            assert page.locator("button[data-workspace-tab='multimodal']").count() == 0
            page.click("#btn-home")
            page.wait_for_selector("#btn-new-chat", timeout=10_000)
            page.click("#btn-new-chat")
            page.wait_for_selector("#v8-composer", timeout=10_000)
            sample_file = tmp_path / "r11-sample.csv"
            sample_file.write_text("item,price\nrustparity,\u00a54200\n", encoding="utf-8")
            page.set_input_files("#v8-file-input", str(sample_file))
            page.wait_for_selector(".v8-attachment-chip[data-upload-state='completed']", timeout=15_000)
            chip_html = page.locator(".v8-attachment-chip").first.inner_html()
            assert "r11-sample.csv" in chip_html
            assert "表データ" in chip_html
            page.click("button[data-remove-attachment]")
            page.wait_for_selector(".v8-attachment-chip", state="detached", timeout=10_000)
            passed_flows.add("R11-CHAT-ATTACHMENT-UPLOAD-PREVIEW-REMOVE-E2E")

            # 12. Mobile 390x844 viewport layout check
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(300)
            overflow_x = page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 24")
            assert overflow_x, "Mobile 390x844 viewport has horizontal overflow"
            passed_flows.add("R11-REGRESSION-CANCEL-ZERO-NET-AND-MOBILE-390")

            browser.close()

        # Verify all UI flows from manifest (excluding standalone negative control test)
        expected_ui_flows = {f for f in manifest["requiredFlowIds"] if f != "R11-NEG-UNAUTH-401-AND-CSRF-403"}
        missing = expected_ui_flows - passed_flows
        extra = passed_flows - expected_ui_flows
        assert not missing and not extra, f"Flow manifest mismatch: missing={sorted(missing)}, extra={sorted(extra)}"
    finally:
        server.should_exit = True
        th.join(timeout=5.0)
        sock.close()
        db.close()
        bg.call(sentinel_srv.close())
        bg.call(proxy.close())
        bg.close()
        mcp_httpd.shutdown()
        mcp_httpd.server_close()
        mcp_thread.join(timeout=5.0)
