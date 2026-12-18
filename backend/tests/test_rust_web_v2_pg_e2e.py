"""Real PostgreSQL 15 + FastAPI + Headless Chromium E2E test for AI Customization Platform 2.0 (R10-02 & R10-05).

All product flows are driven exclusively through real browser DOM interactions
(login form submit, Studio 2.0 prompt input & buttons, Extension Manager buttons, page reload)
routed through Rust/WASM (`browser_executor.rs::wasm_net`) — zero `page.evaluate("fetch(...)")` shortcuts.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import socket
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from aiagent_api.app import create_app
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_core.ui_customization_v2 import REFERENCE_EXTENSIONS

try:
    from conftest import PgEnv
except ModuleNotFoundError:
    from tests.conftest import PgEnv

pytestmark = pytest.mark.pg

ALL_16_SLOTS: tuple[str, ...] = (
    "navigation.items",
    "chat.header.actions",
    "chat.header.widgets",
    "chat.message.actions",
    "chat.message.footer",
    "composer.actions",
    "composer.shortcuts",
    "workspace.panels",
    "workspace.dashboard",
    "home.widgets",
    "home.layout",
    "settings.sections",
    "mobile.bottom_navigation",
    "app.routes",
    "command.palette",
    "notifications.items",
)


def _start_uvicorn_thread(
    app: Any, host: str = "127.0.0.1"
) -> tuple[int, uvicorn.Server, threading.Thread, socket.socket]:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.bind((host, 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])
    cfg = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
    th.start()
    deadline = time.time() + 10.0
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn failed to start within 10s"
    return port, server, th, sock


def _resolve_rust_web_dist() -> Path:
    env_dir = os.environ.get("AIAGENT_RUST_WEB_DIST_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parents[2] / "client" / "dist" / "rust-web"


def _resolve_chromium_executable() -> str | None:
    for candidate in ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"):
        if Path(candidate).is_file():
            return candidate
    return shutil.which("chromium") or shutil.which("google-chrome")


def test_pg_chromium_rust_wasm_platform_v2_studio_lifecycle_and_reload(
    pg: PgEnv,
    dbs: dict[str, Database],
) -> None:
    """Real PG15 + FastAPI + Chromium E2E:
    1. Login via real DOM form.
    2. Assert all 16 Platform 2.0 slot product anchors exist in live DOM & trusted shell is immutable.
    3. Open Studio -> Studio Generate -> Approve -> Activate -> LKG Promote -> Sync -> Toggle Disable.
    4. Reload page -> verify persisted PG15 state is restored automatically in the DOM.
    5. Verify real PostgreSQL 15 tables (`ui_workspace_config_head`, `ui_extension_installations`, `ui_device_sync_state`).
    """
    fail_closed = bool(os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"))
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        if fail_closed:
            pytest.fail(f"playwright.async_api is required when AIAGENT_RUST_WEB_DIST_DIR is set: {exc}")
        pytest.skip(f"playwright.async_api unavailable: {exc}")

    rust_dist = _resolve_rust_web_dist()
    wasm_path = rust_dist / "pkg" / "client_app_web_bg.wasm"
    if not (rust_dist / "index.html").is_file() or not wasm_path.is_file():
        msg = f"Rust/WASM dist bundle not built at {rust_dist}; run client/scripts/build-web-wasm.sh"
        if fail_closed:
            pytest.fail(msg)
        pytest.skip(msg)

    tenant = admin.provision_tenant(pg.owner)
    app = create_app(
        dbs["api"],
        rust_web_dist_dir=rust_dist,
        rust_web_enabled=True,
    )
    bind_host = os.environ.get("AIAGENT_E2E_BIND_HOST", "127.0.0.1")
    port, srv, th, sock = _start_uvicorn_thread(app, host=bind_host)
    url_host = f"[{bind_host}]" if ":" in bind_host else bind_host
    base_url = f"http://{url_host}:{port}"

    async def _drive() -> dict[str, Any]:
        page_errors: list[str] = []
        v2_api_trace: list[tuple[str, str, int]] = []
        launch_kw: dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                f"--unsafely-treat-insecure-origin-as-secure={base_url}",
            ],
        }
        exe = _resolve_chromium_executable()
        if exe and os.environ.get("AIAGENT_USE_SYSTEM_CHROMIUM") == "1":
            launch_kw["executable_path"] = exe

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kw)
            try:
                context = await browser.new_context(viewport={"width": 1280, "height": 860}, locale="ja-JP")
                page = await context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def _on_resp(r: Any) -> None:
                    if "/v1/ui/v2/" in r.url:
                        path = r.url.split("/v1/ui/v2/", 1)[1]
                        v2_api_trace.append((r.request.method, f"/v1/ui/v2/{path}", r.status))

                page.on("response", _on_resp)

                # 1. Boot & Login through real DOM form
                resp = await page.goto(f"{base_url}/", wait_until="networkidle")
                assert resp is not None and resp.status == 200
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)

                await page.locator("#v8-login-token").fill(tenant["token"])
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)

                # 2. Verify all 16 product slot anchors exist in live DOM & trusted shell is intact
                for slot in ALL_16_SLOTS:
                    cnt = await page.locator(f'[data-product-anchor="{slot}"]').count()
                    assert cnt >= 1, f"Missing live product anchor for slot {slot}"
                assert await page.locator("#v8-trusted-shell").count() == 1
                assert await page.locator("#v8-trusted-shell #v8-status-bar").count() == 1
                assert await page.locator("#v8-trusted-shell #btn-logout").count() == 1

                # 3. Navigate to Studio tab via real click
                await page.locator("#btn-nav-studio").click()
                await page.locator("#v8-studio:not([hidden])").wait_for(timeout=10000)
                await page.locator("#v8-customization-v2-panel").wait_for(timeout=10000)

                # 4. Studio 2.0 Generate Draft (real input + button click -> POST /v1/ui/v2/studio/generate)
                await page.locator("#v2-studio-prompt-input").fill("Add a compact context meter widget")
                await page.locator('[data-v2-studio-action="generate"]').click()
                await page.wait_for_function(
                    """() => {
                        const sec = document.querySelector('.v2-studio');
                        return sec && sec.getAttribute('data-pending') === 'false'
                            && (sec.getAttribute('data-candidate-release-id') || '').length > 0;
                    }""",
                    timeout=15000,
                )
                release_id = await page.locator(".v2-studio").get_attribute("data-candidate-release-id")
                assert release_id and len(release_id) > 8

                # 5. Approve Digest (real button click -> POST /v1/ui/v2/releases/{id}/approve)
                await page.locator('[data-v2-studio-action="approve"]').click()
                await page.wait_for_function(
                    """() => {
                        const st = document.querySelector('.v2-studio-status');
                        return st && st.getAttribute('data-v2-pending') === 'false'
                            && (st.textContent || '').includes('Approved release');
                    }""",
                    timeout=15000,
                )

                # 6. Activate Release (real button click -> POST /v1/ui/v2/releases/{id}/activate + GET /v1/ui/v2/state)
                await page.locator('[data-v2-studio-action="activate"]').click()
                await page.wait_for_function(
                    """() => {
                        const items = document.querySelectorAll('.v2-installed-item');
                        const bar = document.querySelector('.v2-sync-bar');
                        const rev = bar ? Number(bar.getAttribute('data-config-revision') || '0') : 0;
                        return items.length >= 1 && rev >= 2;
                    }""",
                    timeout=15000,
                )

                # 7. Promote LKG (real button click -> POST /v1/ui/v2/lkg/promote)
                await page.locator('[data-v2-mgr-action="promote-lkg"]').click()
                await page.wait_for_function(
                    """() => {
                        const st = document.querySelector('.v2-studio-status');
                        return st && st.getAttribute('data-v2-pending') === 'false';
                    }""",
                    timeout=15000,
                )

                # 8. Device Sync (real button click -> POST /v1/ui/v2/devices/sync)
                await page.locator('[data-v2-mgr-action="sync"]').click()
                await page.wait_for_function(
                    """() => {
                        const st = document.querySelector('.v2-studio-status');
                        return st && st.getAttribute('data-v2-pending') === 'false';
                    }""",
                    timeout=15000,
                )

                # 9. Toggle Extension -> Disabled (real button click -> POST /v1/ui/v2/extensions/{ext_id}/disable)
                await page.locator('.v2-installed-item [data-v2-mgr-action="toggle"]').first.click()
                await page.wait_for_function(
                    """() => {
                        const item = document.querySelector('.v2-installed-item');
                        return item && item.getAttribute('data-status') === 'disabled';
                    }""",
                    timeout=15000,
                )

                rev_before_reload = int(
                    (await page.locator(".v2-sync-bar").get_attribute("data-config-revision")) or "0"
                )
                assert rev_before_reload >= 2

                # 10. Real Page Reload -> verify persisted PG15 state is restored automatically
                await page.reload(wait_until="networkidle")
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)
                await page.locator("#btn-nav-studio").click()
                await page.locator("#v8-studio:not([hidden])").wait_for(timeout=10000)
                await page.wait_for_function(
                    """(expectedRev) => {
                        const bar = document.querySelector('.v2-sync-bar');
                        const item = document.querySelector('.v2-installed-item');
                        const rev = bar ? Number(bar.getAttribute('data-config-revision') || '0') : 0;
                        return rev >= expectedRev && item && item.getAttribute('data-status') === 'disabled';
                    }""",
                    arg=rev_before_reload,
                    timeout=15000,
                )

                return {
                    "release_id": release_id,
                    "rev_before_reload": rev_before_reload,
                    "page_errors": page_errors,
                    "v2_api_trace": v2_api_trace,
                }
            finally:
                await browser.close()

    try:
        result = asyncio.run(_drive())
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)
        sock.close()

    assert result["page_errors"] == [], f"Unexpected browser page errors: {result['page_errors']}"

    # Verify real HTTP calls hit /v1/ui/v2/* with 2xx status
    methods_paths = [(m, p, s) for (m, p, s) in result["v2_api_trace"]]
    assert any(m == "POST" and p == "/v1/ui/v2/studio/generate" and s == 201 for m, p, s in methods_paths), (
        methods_paths
    )
    assert any(m == "POST" and p.endswith("/approve") and s == 200 for m, p, s in methods_paths), methods_paths
    assert any(m == "POST" and p.endswith("/activate") and s == 200 for m, p, s in methods_paths), methods_paths
    assert any(m == "POST" and p == "/v1/ui/v2/lkg/promote" and s == 200 for m, p, s in methods_paths), methods_paths
    assert any(m == "POST" and p == "/v1/ui/v2/devices/sync" and s == 200 for m, p, s in methods_paths), methods_paths
    assert any(m == "POST" and p.endswith("/disable") and s == 200 for m, p, s in methods_paths), methods_paths
    assert sum(1 for m, p, s in methods_paths if m == "GET" and p == "/v1/ui/v2/state" and s == 200) >= 2

    # Verify real PostgreSQL 15 persistence
    with dbs["owner"].conn() as conn:
        head_row = conn.execute(
            "SELECT config_revision, lkg_snapshot_id FROM agent.ui_workspace_config_head "
            "WHERE tenant_id = %s AND owner_user_id = %s",
            (tenant["tenantId"], tenant["userId"]),
        ).fetchone()
        assert head_row is not None
        assert int(head_row["config_revision"]) >= result["rev_before_reload"]
        assert head_row["lkg_snapshot_id"] is not None

        inst_rows = conn.execute(
            "SELECT extension_id, enabled FROM agent.ui_extension_installations "
            "WHERE tenant_id = %s AND owner_user_id = %s",
            (tenant["tenantId"], tenant["userId"]),
        ).fetchall()
        assert len(inst_rows) >= 1
        assert any(row["enabled"] is False for row in inst_rows)

        sync_rows = conn.execute(
            "SELECT device_id, platform FROM agent.ui_device_sync_state WHERE tenant_id = %s AND owner_user_id = %s",
            (tenant["tenantId"], tenant["userId"]),
        ).fetchall()
        assert len(sync_rows) >= 1
        assert sync_rows[0]["platform"] == "web"


def _api_json_request(
    base_url: str,
    method: str,
    path: str,
    token: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})


def test_pg_chromium_rust_wasm_r11_all_6_reference_extensions_e2e(
    pg: PgEnv,
    dbs: dict[str, Database],
) -> None:
    """R11-06 Real PG15 + FastAPI + Headless Chromium + Rust/WASM 6-Reference-Extension Acceptance E2E:
    1. ext.context-meter: displays real context usage from context.usage.read AND triggers context.compact.run
       -> HTTP 409 USER_CONFIRMATION_REQUIRED -> immutable Trusted Shell modal (#v8-v2-confirm-modal)
       -> user clicks Approve -> POST /v1/ui/v2/capabilities/confirm -> re-executes with confirmationToken -> 200 OK.
       Zero bare `userConfirmed: true` and zero empty `{}` capability payloads anywhere.
    2. ext.cost-tracker: fetches real PG15 usage/cost via usage.summary.read and displays live metric in DOM.
    3. ext.message-translator: triggers per-message chat.message.translate from chat.message.actions on
       Message A vs Message B and renders each translation in its own message's chat.message.footer with zero cross-talk.
    4. ext.quick-prompts: clicks ui.composer.insert in composer.actions/shortcuts and inserts prompt text
       directly into #v8-input locally with zero server capability request.
    5. ext.agent-progress: fetches real PG15 task state via agent.task.read and displays real task data in workspace.panels.
    6. ext.custom-home: applies home.layout & home.widgets on the Home screen and persists across full page reload.
    """
    fail_closed = bool(os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"))
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        if fail_closed:
            pytest.fail(f"playwright.async_api is required when AIAGENT_RUST_WEB_DIST_DIR is set: {exc}")
        pytest.skip(f"playwright.async_api unavailable: {exc}")

    rust_dist = _resolve_rust_web_dist()
    wasm_path = rust_dist / "pkg" / "client_app_web_bg.wasm"
    if not (rust_dist / "index.html").is_file() or not wasm_path.is_file():
        msg = f"Rust/WASM dist bundle not built at {rust_dist}; run client/scripts/build-web-wasm.sh"
        if fail_closed:
            pytest.fail(msg)
        pytest.skip(msg)

    tenant = admin.provision_tenant(pg.owner)
    t_id = tenant["tenantId"]
    u_id = tenant["userId"]
    w_id = tenant["workspaceId"]
    token = tenant["token"]

    # Seed real PostgreSQL 15 task + run + model_attempt telemetry so usage.summary.read & agent.task.read
    # return real PG15 rows (4500 input + 1500 output = 6000 tokens; $0.0090 USD; 1 RUNNING task).
    seeded_task_id = str(uuid.uuid4())
    seeded_run_id = str(uuid.uuid4())
    seeded_ma_id = str(uuid.uuid4())
    with dbs["owner"].tx() as conn, conn.cursor() as cur:
        cur.execute("SET CONSTRAINTS ALL DEFERRED")
        cur.execute(
            """
            INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, status_code)
            VALUES (%s, %s, %s, %s, 'RUNNING')
            """,
            (t_id, seeded_task_id, u_id, w_id),
        )
        cur.execute(
            """
            INSERT INTO agent.task_goal_revisions
              (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
            VALUES (%s, %s, 1, 'R11 live telemetry task', %s, %s)
            """,
            (t_id, seeded_task_id, "c" * 64, u_id),
        )
        cur.execute(
            """
            INSERT INTO agent.runs
              (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code, tokens_used, model_calls)
            VALUES (%s, %s, %s, 1, 1, 'RUNNING', 6000, 2)
            """,
            (t_id, seeded_run_id, seeded_task_id),
        )
        cur.execute(
            "UPDATE agent.tasks SET active_run_id = %s WHERE tenant_id = %s AND id = %s",
            (seeded_run_id, t_id, seeded_task_id),
        )
        cur.execute(
            """
            INSERT INTO agent.model_attempts
              (tenant_id, id, task_id, run_id, stream, request_identity, model_key, run_lease_epoch,
               goal_revision, admitted, status_code, input_tokens, output_tokens, usage_quality)
            VALUES (%s, %s, %s, %s, 'default', %s, 'gemini-2.5-pro', 1, 1, true, 'COMPLETED', 4500, 1500, 'MEASURED')
            """,
            (t_id, seeded_ma_id, seeded_task_id, seeded_run_id, "d" * 64),
        )

    class _DeterministicTranslateInvoker:
        """Deterministic non-agentic translator wired into ProductionTranslateService."""

        def studio_complete(self, **kwargs: Any) -> dict[str, Any]:
            msgs = kwargs.get("messages") or []
            user_text = str(msgs[0].get("content") or "") if msgs and isinstance(msgs[0], dict) else ""
            if "Alpha" in user_text:
                return {"text": "[EN] Hello World Alpha", "model": "gemini-2.5-flash"}
            if "Beta" in user_text:
                return {"text": "[EN] Great Work Beta", "model": "gemini-2.5-flash"}
            return {"text": f"[EN] {user_text}", "model": "gemini-2.5-flash"}

    app = create_app(
        dbs["api"],
        rust_web_dist_dir=rust_dist,
        rust_web_enabled=True,
        model_studio_invoker=_DeterministicTranslateInvoker(),
    )
    bind_host = os.environ.get("AIAGENT_E2E_BIND_HOST", "127.0.0.1")
    port, srv, th, sock = _start_uvicorn_thread(app, host=bind_host)
    url_host = f"[{bind_host}]" if ":" in bind_host else bind_host
    base_url = f"http://{url_host}:{port}"

    # 1. Seed a real personal chat + 2 distinct messages via real REST endpoints
    st_chat, chat_resp = _api_json_request(base_url, "POST", "/v1/ui/chats", token, {"title": "R11 Reference Chat"})
    assert st_chat == 201, chat_resp
    chat_obj = chat_resp.get("chat") or chat_resp
    channel_id = str(
        chat_obj.get("defaultChannelId") or chat_obj.get("channelId") or chat_obj.get("channel_id") or chat_obj["id"]
    )

    st_m1, m1_resp = _api_json_request(
        base_url,
        "POST",
        f"/v1/ui/channels/{channel_id}/messages",
        token,
        {"content": "こんにちは世界 Alpha message"},
    )
    assert st_m1 == 201, m1_resp
    msg_a_id = str((m1_resp.get("message") or m1_resp)["id"])

    st_m2, m2_resp = _api_json_request(
        base_url,
        "POST",
        f"/v1/ui/channels/{channel_id}/messages",
        token,
        {"content": "お疲れ様です Beta message"},
    )
    assert st_m2 == 201, m2_resp
    msg_b_id = str((m2_resp.get("message") or m2_resp)["id"])

    # 2. Publish, approve, and activate all 6 reference extensions in PG15
    ref_ext_ids = (
        "ext.context-meter",
        "ext.cost-tracker",
        "ext.message-translator",
        "ext.quick-prompts",
        "ext.agent-progress",
        "ext.custom-home",
    )
    for ext_id in ref_ext_ids:
        manifest = copy.deepcopy(REFERENCE_EXTENSIONS[ext_id])
        st_rel, rel_resp = _api_json_request(
            base_url,
            "POST",
            "/v1/ui/v2/releases",
            token,
            {
                "extensionId": ext_id,
                "version": manifest["version"],
                "packageKind": "client-ui",
                "manifest": manifest,
            },
        )
        assert st_rel == 201, (ext_id, rel_resp)
        rel = rel_resp["release"]
        st_app, app_resp = _api_json_request(
            base_url,
            "POST",
            f"/v1/ui/v2/releases/{rel['releaseId']}/approve",
            token,
            {
                "expectedArtifactSha256": rel["artifactSha256"],
                "approvedCapabilities": manifest["permissions"],
            },
        )
        assert st_app == 200, (ext_id, app_resp)
        _, state_now = _api_json_request(base_url, "GET", "/v1/ui/v2/state", token)
        st_act, act_resp = _api_json_request(
            base_url,
            "POST",
            f"/v1/ui/v2/releases/{rel['releaseId']}/activate",
            token,
            {
                "expectedArtifactSha256": rel["artifactSha256"],
                "expectedConfigRevision": state_now["configRevision"],
                "expectedRevocationEpoch": state_now["revocationEpoch"],
            },
        )
        assert st_act == 200, (ext_id, act_resp)

    async def _drive() -> dict[str, Any]:
        page_errors: list[str] = []
        cap_execute_calls: list[dict[str, Any]] = []
        cap_confirm_calls: list[dict[str, Any]] = []
        launch_kw: dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                f"--unsafely-treat-insecure-origin-as-secure={base_url}",
            ],
        }
        exe = _resolve_chromium_executable()
        if exe and os.environ.get("AIAGENT_USE_SYSTEM_CHROMIUM") == "1":
            launch_kw["executable_path"] = exe

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kw)
            try:
                context = await browser.new_context(viewport={"width": 1440, "height": 1100}, locale="ja-JP")
                page = await context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def _on_resp(r: Any) -> None:
                    if "/v1/ui/v2/capabilities/execute" in r.url:
                        raw_post = r.request.post_data or "{}"
                        try:
                            parsed = json.loads(raw_post)
                        except json.JSONDecodeError:
                            parsed = {"_raw": raw_post}
                        cap_execute_calls.append({"status": r.status, "body": parsed})
                    elif "/v1/ui/v2/capabilities/confirm" in r.url:
                        raw_post = r.request.post_data or "{}"
                        try:
                            parsed = json.loads(raw_post)
                        except json.JSONDecodeError:
                            parsed = {"_raw": raw_post}
                        cap_confirm_calls.append({"status": r.status, "body": parsed})

                page.on("response", _on_resp)

                # Boot & Login through real DOM form
                resp = await page.goto(f"{base_url}/", wait_until="networkidle")
                assert resp is not None and resp.status == 200
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                await page.locator("#v8-login-token").fill(token)
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)

                # --- Extension 6: ext.custom-home (Home layout & widgets) ---
                await page.locator(
                    '[data-product-anchor="home.layout"] [data-v2-ext="ext.custom-home"]'
                ).first.wait_for(timeout=15000)
                await page.locator(
                    '[data-product-anchor="home.widgets"] [data-v2-ext="ext.custom-home"]'
                ).first.wait_for(timeout=15000)

                # Open the seeded Personal Chat via real sidebar click
                if (
                    await page.locator(".v8-history-item").count() == 0
                    or not await page.locator(".v8-history-item").first.is_visible()
                ):
                    if await page.locator("#btn-home").count() > 0:
                        await page.locator("#btn-home").click()
                chat_btn = page.locator(".v8-history-item").first
                await chat_btn.wait_for(timeout=15000)
                await chat_btn.click()
                await page.locator(f'article[data-message-id="{msg_a_id}"]').wait_for(timeout=15000)
                await page.locator(f'article[data-message-id="{msg_b_id}"]').wait_for(timeout=15000)

                # --- Extension 2: ext.cost-tracker (real PG15 usage.summary.read in chat.header.widgets) ---
                await page.wait_for_function(
                    """() => {
                        const el = document.querySelector('[data-product-anchor="chat.header.widgets"] [data-v2-ext="ext.cost-tracker"]');
                        const txt = el ? (el.textContent || '') : '';
                        return txt.includes('$0.0090') && txt.includes('6000 tokens');
                    }""",
                    timeout=15000,
                )

                # --- Extension 1: ext.context-meter (context.usage.read + 409 Trusted Shell confirm + context.compact.run) ---
                await page.locator(
                    '[data-product-anchor="chat.header.widgets"] [data-v2-ext="ext.context-meter"]'
                ).first.wait_for(timeout=15000)
                compact_btn = page.locator(
                    '[data-product-anchor="chat.header.widgets"] [data-v2-ext="ext.context-meter"] '
                    '[data-v2-ext-action="act_compact"]'
                ).first
                await compact_btn.click()

                # Trusted Shell confirmation modal MUST open inside #v8-trusted-shell on HTTP 409
                modal = page.locator("#v8-trusted-shell #v8-v2-confirm-modal:not([hidden])")
                await modal.wait_for(timeout=15000)
                modal_text = await modal.text_content() or ""
                assert "ext.context-meter" in modal_text, modal_text
                assert "context.compact.run" in modal_text, modal_text

                # Approve inside Trusted Shell -> POST /v1/ui/v2/capabilities/confirm -> re-execute with token -> 200
                await page.locator("#v8-v2-confirm-modal [data-v2-confirm-approve]").click()
                await page.wait_for_function(
                    """() => {
                        const m = document.getElementById('v8-v2-confirm-modal');
                        return m && m.hasAttribute('hidden');
                    }""",
                    timeout=15000,
                )
                await page.wait_for_function(
                    """() => {
                        const el = document.querySelector('[data-product-anchor="chat.header.widgets"] [data-v2-ext="ext.context-meter"]');
                        return el !== null;
                    }""",
                    timeout=10000,
                )

                # --- Extension 3: ext.message-translator (per-message actions & footer isolation, zero cross-talk) ---
                translate_a = page.locator(
                    f'article[data-message-id="{msg_a_id}"] [data-slot="chat.message.actions"] '
                    f'[data-v2-ext-action="act_translate"]'
                ).first
                await translate_a.dispatch_event("click")
                await page.wait_for_function(
                    """(midA) => {
                        const footerA = document.querySelector(`article[data-message-id="${midA}"] [data-slot="chat.message.footer"]`);
                        return footerA && (footerA.textContent || '').includes('[EN] Hello World Alpha');
                    }""",
                    arg=msg_a_id,
                    timeout=15000,
                )
                footer_b_before = (
                    await page.locator(
                        f'article[data-message-id="{msg_b_id}"] [data-slot="chat.message.footer"]'
                    ).text_content()
                    or ""
                )
                assert "[EN] Hello World Alpha" not in footer_b_before, (
                    f"Cross-talk detected! Message A translation leaked into Message B footer: {footer_b_before}"
                )

                translate_b = page.locator(
                    f'article[data-message-id="{msg_b_id}"] [data-slot="chat.message.actions"] '
                    f'[data-v2-ext-action="act_translate"]'
                ).first
                await translate_b.dispatch_event("click")
                await page.wait_for_function(
                    """(midB) => {
                        const footerB = document.querySelector(`article[data-message-id="${midB}"] [data-slot="chat.message.footer"]`);
                        return footerB && (footerB.textContent || '').includes('[EN] Great Work Beta');
                    }""",
                    arg=msg_b_id,
                    timeout=15000,
                )
                footer_a_after = (
                    await page.locator(
                        f'article[data-message-id="{msg_a_id}"] [data-slot="chat.message.footer"]'
                    ).text_content()
                    or ""
                )
                assert "[EN] Hello World Alpha" in footer_a_after
                assert "[EN] Great Work Beta" not in footer_a_after

                # --- Extension 4: ext.quick-prompts (local UI composer insert, zero server capability call) ---
                exec_count_before_insert = len(cap_execute_calls)
                insert_btn = page.locator('[data-v2-ext="ext.quick-prompts"] [data-v2-ext-action="act_insert"]').first
                await insert_btn.dispatch_event("click")
                await page.wait_for_function(
                    """() => {
                        const inp = document.getElementById('v8-input');
                        return inp && (inp.value || '').includes('Summarize thread');
                    }""",
                    timeout=10000,
                )
                await asyncio.sleep(0.3)
                assert len(cap_execute_calls) == exec_count_before_insert, (
                    "Quick Prompts ui.composer.insert must execute locally without calling /v1/ui/v2/capabilities/execute"
                )

                # --- Extension 5: ext.agent-progress (real PG15 agent.task.read in workspace.panels) ---
                await page.locator("#btn-nav-workspace").click()
                await page.wait_for_function(
                    """() => {
                        const el = document.querySelector('[data-product-anchor="workspace.panels"] [data-v2-ext="ext.agent-progress"]');
                        const txt = el ? (el.textContent || '') : '';
                        return txt.includes('Tasks') && txt.includes('1');
                    }""",
                    timeout=15000,
                )

                # --- Extension 6 persistence across full page reload ---
                await page.reload(wait_until="networkidle")
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)
                await page.locator(
                    '[data-product-anchor="home.layout"] [data-v2-ext="ext.custom-home"]'
                ).first.wait_for(timeout=15000)
                await page.locator(
                    '[data-product-anchor="home.widgets"] [data-v2-ext="ext.custom-home"]'
                ).first.wait_for(timeout=15000)
                assert await page.locator("#v8-trusted-shell").count() == 1
                assert await page.locator("#v8-trusted-shell #v8-status-bar").count() == 1
                assert await page.locator("#v8-trusted-shell #btn-logout").count() == 1

                return {
                    "page_errors": page_errors,
                    "cap_execute_calls": cap_execute_calls,
                    "cap_confirm_calls": cap_confirm_calls,
                }
            finally:
                await browser.close()

    try:
        result = asyncio.run(_drive())
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)
        sock.close()

    assert result["page_errors"] == [], f"Unexpected browser page errors: {result['page_errors']}"

    exec_calls = result["cap_execute_calls"]
    confirm_calls = result["cap_confirm_calls"]

    # R11-01: ZERO userConfirmed anywhere, real 409 -> confirm -> 200 with confirmationToken
    for call in exec_calls:
        body = call["body"]
        assert "userConfirmed" not in body, f"Forbidden userConfirmed sent in {body}"
        assert "user_confirmed" not in body, f"Forbidden user_confirmed sent in {body}"
        # R11-02: ZERO empty {} capability payloads
        payload = body.get("payload")
        assert isinstance(payload, dict) and len(payload) > 0, (
            f"Empty capability payload sent for {body.get('capabilityId')}: {body}"
        )

    compact_calls = [c for c in exec_calls if c["body"].get("capabilityId") == "context.compact.run"]
    assert any(c["status"] == 409 and not c["body"].get("confirmationToken") for c in compact_calls), compact_calls
    assert any(c["status"] == 200 and bool(c["body"].get("confirmationToken")) for c in compact_calls), compact_calls
    assert any(c["status"] == 200 and c["body"].get("capabilityId") == "context.compact.run" for c in confirm_calls), (
        confirm_calls
    )

    # Verify read-only capabilities executed with 200 OK
    for cap_id in ("context.usage.read", "usage.summary.read", "agent.task.read", "chat.message.translate"):
        assert any(c["status"] == 200 and c["body"].get("capabilityId") == cap_id for c in exec_calls), (
            f"Expected 200 OK execution for {cap_id}, got: {exec_calls}"
        )


def test_pg_chromium_rust_wasm_r12_arbitrary_declarative_form_and_trusted_consent_e2e(
    pg: PgEnv,
    dbs: dict[str, Database],
) -> None:
    """R12 Web E2E: Arbitrary custom declarative form (TextInput, Select, Toggle, Slider, Form submit),
    human-readable #v8-v2-confirm-modal ConfirmationPreview, stable Idempotency-Key separated from
    confirmationToken, durable receipt verification via GET /v1/idempotency/receipts/{key}, and zero
    cross-talk between two actions sharing the same capability (`chat.messages.send`).
    """
    fail_closed = bool(os.environ.get("AIAGENT_RUST_WEB_DIST_DIR"))
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        if fail_closed:
            pytest.fail(f"playwright.async_api is required when AIAGENT_RUST_WEB_DIST_DIR is set: {exc}")
        pytest.skip(f"playwright.async_api unavailable: {exc}")

    rust_dist = _resolve_rust_web_dist()
    wasm_path = rust_dist / "pkg" / "client_app_web_bg.wasm"
    if not (rust_dist / "index.html").is_file() or not wasm_path.is_file():
        msg = f"Rust/WASM dist bundle not built at {rust_dist}; run client/scripts/build-web-wasm.sh"
        if fail_closed:
            pytest.fail(msg)
        pytest.skip(msg)

    prov = admin.provision_tenant(pg.owner)
    token = prov["token"]

    app = create_app(dbs["api"], rust_web_dist_dir=rust_dist, rust_web_enabled=True)
    bind_host = os.environ.get("AIAGENT_E2E_BIND_HOST", "127.0.0.1")
    port, srv, th, sock = _start_uvicorn_thread(app, host=bind_host)
    url_host = f"[{bind_host}]" if ":" in bind_host else bind_host
    base_url = f"http://{url_host}:{port}"

    # 1. Seed a real personal chat so channel_id is active in Chromium
    st_chat, chat_resp = _api_json_request(base_url, "POST", "/v1/ui/chats", token, {"title": "R12 Custom Form Chat"})
    assert st_chat == 201, chat_resp
    chat_obj = chat_resp.get("chat") or chat_resp
    channel_id = str(
        chat_obj.get("defaultChannelId") or chat_obj.get("channelId") or chat_obj.get("channel_id") or chat_obj["id"]
    )
    st_m1, m1_resp = _api_json_request(
        base_url,
        "POST",
        f"/v1/ui/channels/{channel_id}/messages",
        token,
        {"content": "Initial R12 channel seed message"},
    )
    assert st_m1 == 201, m1_resp
    seed_msg_id = str((m1_resp.get("message") or m1_resp)["id"])

    # 2. Publish, approve, and activate an ARBITRARY custom extension (NOT one of the 6 reference extensions)
    custom_ext_id = "ext.r12-custom-dispatch"
    custom_manifest = {
        "schemaVersion": 2,
        "tier": 1,
        "extensionId": custom_ext_id,
        "publisher": "ext",
        "name": "r12-custom-dispatch",
        "displayName": "R12 Custom Dispatch Form",
        "version": "1.0.0",
        "minHostVersion": "2.0.0",
        "kind": "ui-extension",
        "platforms": ["desktop_egui", "web_wasm_dom", "android", "ios"],
        "permissions": [
            "ui.slot.chat_header",
            "chat.messages.send",
        ],
        "contributes": {
            "slots": [
                {
                    "contributionId": "contrib_dispatch_forms",
                    "slotId": "chat.header.widgets",
                    "mutation": "append",
                    "title": "R12 Custom Dispatch",
                    "surface": {
                        "schemaVersion": 2,
                        "surfaceId": "surf_r12_dispatch",
                        "catalog": "aiagent.rich.v2",
                        "revision": 1,
                        "root": "root_col",
                        "title": "R12 Custom Dispatch Forms",
                        "fallbackText": "R12 Custom Dispatch Forms",
                        "nodes": [
                            {
                                "id": "root_col",
                                "kind": "Column",
                                "children": ["form_primary", "form_secondary"],
                                "props": {"gap": "sm"},
                            },
                            {
                                "id": "form_primary",
                                "kind": "Form",
                                "children": [
                                    "primary_text",
                                    "primary_category",
                                    "primary_urgent",
                                    "primary_priority",
                                    "btn_submit_primary",
                                ],
                                "props": {"actionId": "act_send_primary", "gap": "sm"},
                            },
                            {
                                "id": "primary_text",
                                "kind": "TextInput",
                                "props": {
                                    "label": "Primary Message",
                                    "placeholder": "Enter primary dispatch note",
                                    "bind": "/local/text",
                                },
                            },
                            {
                                "id": "primary_category",
                                "kind": "Select",
                                "props": {
                                    "label": "Primary Category",
                                    "bind": "/local/category",
                                    "options": [
                                        {"value": "general", "label": "General"},
                                        {"value": "ops", "label": "Operations"},
                                        {"value": "billing", "label": "Billing"},
                                    ],
                                },
                            },
                            {
                                "id": "primary_urgent",
                                "kind": "Toggle",
                                "props": {
                                    "label": "Mark Urgent",
                                    "checked": False,
                                    "bind": "/local/urgent",
                                },
                            },
                            {
                                "id": "primary_priority",
                                "kind": "Slider",
                                "props": {
                                    "label": "Priority Score",
                                    "min": 0,
                                    "max": 100,
                                    "step": 5,
                                    "value": 50,
                                    "bind": "/local/priorityScore",
                                },
                            },
                            {
                                "id": "btn_submit_primary",
                                "kind": "Button",
                                "props": {
                                    "label": "Send Primary",
                                    "actionId": "act_send_primary",
                                    "variant": "primary",
                                },
                            },
                            {
                                "id": "form_secondary",
                                "kind": "Form",
                                "children": [
                                    "secondary_text",
                                    "secondary_category",
                                    "secondary_urgent",
                                    "secondary_priority",
                                    "btn_submit_secondary",
                                ],
                                "props": {"actionId": "act_send_secondary", "gap": "sm"},
                            },
                            {
                                "id": "secondary_text",
                                "kind": "TextInput",
                                "props": {
                                    "label": "Secondary Message",
                                    "placeholder": "Enter secondary note",
                                    "bind": "/local/text",
                                },
                            },
                            {
                                "id": "secondary_category",
                                "kind": "Select",
                                "props": {
                                    "label": "Secondary Category",
                                    "bind": "/local/category",
                                    "options": [
                                        {"value": "general", "label": "General"},
                                        {"value": "ops", "label": "Operations"},
                                        {"value": "billing", "label": "Billing"},
                                    ],
                                },
                            },
                            {
                                "id": "secondary_urgent",
                                "kind": "Toggle",
                                "props": {
                                    "label": "Secondary Urgent",
                                    "checked": False,
                                    "bind": "/local/urgent",
                                },
                            },
                            {
                                "id": "secondary_priority",
                                "kind": "Slider",
                                "props": {
                                    "label": "Secondary Priority",
                                    "min": 0,
                                    "max": 100,
                                    "step": 5,
                                    "value": 10,
                                    "bind": "/local/priorityScore",
                                },
                            },
                            {
                                "id": "btn_submit_secondary",
                                "kind": "Button",
                                "props": {
                                    "label": "Send Secondary",
                                    "actionId": "act_send_secondary",
                                    "variant": "secondary",
                                },
                            },
                        ],
                        "actions": [
                            {
                                "id": "act_send_primary",
                                "kind": "SubmitForm",
                                "label": "Send Primary Dispatch",
                                "target": "chat.messages.send",
                            },
                            {
                                "id": "act_send_secondary",
                                "kind": "SubmitForm",
                                "label": "Send Secondary Dispatch",
                                "target": "chat.messages.send",
                            },
                        ],
                    },
                }
            ]
        },
    }

    st_rel, rel_resp = _api_json_request(
        base_url,
        "POST",
        "/v1/ui/v2/releases",
        token,
        {
            "extensionId": custom_ext_id,
            "version": custom_manifest["version"],
            "packageKind": "client-ui",
            "manifest": custom_manifest,
        },
    )
    assert st_rel == 201, rel_resp
    rel = rel_resp["release"]
    st_app, app_resp = _api_json_request(
        base_url,
        "POST",
        f"/v1/ui/v2/releases/{rel['releaseId']}/approve",
        token,
        {
            "expectedArtifactSha256": rel["artifactSha256"],
            "approvedCapabilities": custom_manifest["permissions"],
        },
    )
    assert st_app == 200, app_resp
    _, state_now = _api_json_request(base_url, "GET", "/v1/ui/v2/state", token)
    st_act, act_resp = _api_json_request(
        base_url,
        "POST",
        f"/v1/ui/v2/releases/{rel['releaseId']}/activate",
        token,
        {
            "expectedArtifactSha256": rel["artifactSha256"],
            "expectedConfigRevision": state_now["configRevision"],
            "expectedRevocationEpoch": state_now["revocationEpoch"],
        },
    )
    assert st_act == 200, act_resp

    async def _drive() -> dict[str, Any]:
        page_errors: list[str] = []
        cap_execute_calls: list[dict[str, Any]] = []
        cap_confirm_calls: list[dict[str, Any]] = []
        launch_kw: dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                f"--unsafely-treat-insecure-origin-as-secure={base_url}",
            ],
        }
        exe = _resolve_chromium_executable()
        if exe and os.environ.get("AIAGENT_USE_SYSTEM_CHROMIUM") == "1":
            launch_kw["executable_path"] = exe

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kw)
            try:
                context = await browser.new_context(viewport={"width": 1440, "height": 1100}, locale="en-US")
                page = await context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def _on_resp(r: Any) -> None:
                    if "/v1/ui/v2/capabilities/execute" in r.url:
                        raw_post = r.request.post_data or "{}"
                        try:
                            parsed = json.loads(raw_post)
                        except json.JSONDecodeError:
                            parsed = {"_raw": raw_post}
                        headers = {k.lower(): v for k, v in r.request.headers.items()}
                        cap_execute_calls.append(
                            {
                                "status": r.status,
                                "body": parsed,
                                "idempotency_key": headers.get("idempotency-key"),
                            }
                        )
                    elif "/v1/ui/v2/capabilities/confirm" in r.url:
                        raw_post = r.request.post_data or "{}"
                        try:
                            parsed = json.loads(raw_post)
                        except json.JSONDecodeError:
                            parsed = {"_raw": raw_post}
                        headers = {k.lower(): v for k, v in r.request.headers.items()}
                        cap_confirm_calls.append(
                            {
                                "status": r.status,
                                "body": parsed,
                                "idempotency_key": headers.get("idempotency-key"),
                            }
                        )

                page.on("response", _on_resp)

                # Boot & Login
                resp = await page.goto(f"{base_url}/", wait_until="networkidle")
                assert resp is not None and resp.status == 200
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                await page.locator("#v8-login-token").fill(token)
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)

                # Open seeded chat
                if (
                    await page.locator(".v8-history-item").count() == 0
                    or not await page.locator(".v8-history-item").first.is_visible()
                ):
                    if await page.locator("#btn-home").count() > 0:
                        await page.locator("#btn-home").click()
                chat_btn = page.locator(".v8-history-item").first
                await chat_btn.wait_for(timeout=15000)
                await chat_btn.click()
                await page.locator(f'article[data-message-id="{seed_msg_id}"]').wait_for(timeout=15000)

                # Navigate to Workspace where chat.header.widgets renders (active channel_id stays bound)
                # chat.header.widgets is visible directly in chat view
                # Wait for our arbitrary custom extension surface in chat.header.widgets
                ext_root = page.locator(
                    f'[data-product-anchor="chat.header.widgets"] [data-v2-ext="{custom_ext_id}"]'
                ).first
                await asyncio.sleep(1.5)
                await ext_root.wait_for(timeout=15000)

                # Fill Form A controls (TextInput, Select, Toggle, Slider)
                p_text = ext_root.locator('input[data-v2-node-id="primary_text"]')
                p_cat = ext_root.locator('select[data-v2-node-id="primary_category"]')
                p_urgent = ext_root.locator('input[data-v2-node-id="primary_urgent"]')
                p_prio = ext_root.locator('input[data-v2-node-id="primary_priority"]')

                await p_text.fill("R12 Alpha Dispatch Message")
                await p_cat.select_option("ops")
                await p_urgent.check()
                await p_prio.evaluate(
                    """(el) => {
                        el.value = '85';
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                        el.dispatchEvent(new Event('change', { bubbles: true }));
                    }"""
                )

                # Fill Form B controls with distinct values (same capability, different actionId!)
                s_text = ext_root.locator('input[data-v2-node-id="secondary_text"]')
                s_cat = ext_root.locator('select[data-v2-node-id="secondary_category"]')
                s_prio = ext_root.locator('input[data-v2-node-id="secondary_priority"]')

                await s_text.fill("R12 Beta Secondary Note")
                await s_cat.select_option("billing")
                await s_prio.evaluate(
                    """(el) => {
                        el.value = '25';
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                        el.dispatchEvent(new Event('change', { bubbles: true }));
                    }"""
                )

                # Submit Form A -> expect HTTP 409 and human-readable #v8-v2-confirm-modal
                await ext_root.locator('button[data-v2-node-id="btn_submit_primary"]').click()
                modal = page.locator("#v8-trusted-shell #v8-v2-confirm-modal:not([hidden])")
                await modal.wait_for(timeout=15000)

                modal_text_a = await modal.text_content() or ""
                assert "Send Chat Message" in modal_text_a, f"Missing human-readable actionTitle: {modal_text_a}"
                assert f"Channel {channel_id}" in modal_text_a, f"Missing target/destination: {modal_text_a}"
                assert "Posts a new user message" in modal_text_a, f"Missing sideEffects: {modal_text_a}"
                assert "R12 Alpha Dispatch Message" in modal_text_a, f"Missing message preview: {modal_text_a}"
                assert "R12 Beta Secondary Note" not in modal_text_a, f"Cross-talk in modal A: {modal_text_a}"
                assert await modal.locator("details.v2-confirm-reference-meta").count() == 1, (
                    "payloadSha256 must be tucked into secondary reference <details>"
                )

                # Confirm Form A -> POST /capabilities/confirm -> retry /capabilities/execute -> 200
                await modal.locator("[data-v2-confirm-approve]").click()
                await page.wait_for_function(
                    """() => {
                        const m = document.getElementById('v8-v2-confirm-modal');
                        return m && m.hasAttribute('hidden');
                    }""",
                    timeout=15000,
                )
                # Wait for 200 execute response to be recorded
                for _ in range(40):
                    if any(
                        c["status"] == 200 and c["body"].get("capabilityId") == "chat.messages.send"
                        for c in cap_execute_calls
                    ):
                        break
                    await asyncio.sleep(0.1)

                # Now submit Form B -> verify zero cross-talk from Form A!
                await ext_root.locator('button[data-v2-node-id="btn_submit_secondary"]').click()
                await modal.wait_for(timeout=15000)
                modal_text_b = await modal.text_content() or ""
                assert "Send Chat Message" in modal_text_b, modal_text_b
                assert "R12 Beta Secondary Note" in modal_text_b, modal_text_b
                assert "R12 Alpha Dispatch Message" not in modal_text_b, (
                    f"Cross-talk from Form A leaked into Form B modal: {modal_text_b}"
                )
                await modal.locator("[data-v2-confirm-cancel]").click()
                await page.wait_for_function(
                    """() => {
                        const m = document.getElementById('v8-v2-confirm-modal');
                        return m && m.hasAttribute('hidden');
                    }""",
                    timeout=15000,
                )

                return {
                    "page_errors": page_errors,
                    "cap_execute_calls": cap_execute_calls,
                    "cap_confirm_calls": cap_confirm_calls,
                }
            finally:
                await browser.close()

    try:
        result = asyncio.run(_drive())

        assert result["page_errors"] == [], f"Unexpected browser page errors: {result['page_errors']}"

        exec_calls = [c for c in result["cap_execute_calls"] if c["body"].get("capabilityId") == "chat.messages.send"]
        confirm_calls = [
            c for c in result["cap_confirm_calls"] if c["body"].get("capabilityId") == "chat.messages.send"
        ]

        assert len(exec_calls) >= 3, f"Expected 409(A) + 200(A) + 409(B), got {exec_calls}"
        call_a_409 = exec_calls[0]
        call_a_200 = exec_calls[1]
        call_b_409 = exec_calls[2]

        # Verify Form A typed payload (TextInput, Select, Toggle, Slider)
        assert call_a_409["status"] == 409, call_a_409
        assert call_a_200["status"] == 200, call_a_200
        payload_a = call_a_200["body"]["payload"]
        assert payload_a["text"] == "R12 Alpha Dispatch Message", payload_a
        assert payload_a["category"] == "ops", payload_a
        assert payload_a["urgent"] is True, payload_a
        assert float(payload_a["priorityScore"]) == 85.0, payload_a

        # R12-03: Stable Idempotency-Key across 409 -> confirm -> 200 retry, distinct from confirmationToken
        op_key_a = call_a_409["idempotency_key"]
        assert op_key_a and op_key_a == call_a_200["idempotency_key"], (
            f"Expected identical Idempotency-Key across 409 and confirmed 200 retry: {call_a_409} vs {call_a_200}"
        )
        confirm_tok_a = call_a_200["body"].get("confirmationToken")
        assert confirm_tok_a and confirm_tok_a != op_key_a, (
            f"confirmationToken must be distinct from Idempotency-Key: tok={confirm_tok_a}, key={op_key_a}"
        )
        assert len(confirm_calls) >= 1 and confirm_calls[0]["status"] == 200, confirm_calls
        assert confirm_calls[0]["body"].get("operationId") == op_key_a, confirm_calls[0]

        # Verify Form B payload has zero cross-talk from Form A
        assert call_b_409["status"] == 409, call_b_409
        payload_b = call_b_409["body"]["payload"]
        assert payload_b["text"] == "R12 Beta Secondary Note", payload_b
        assert payload_b["category"] == "billing", payload_b
        assert payload_b["urgent"] is False, payload_b
        assert float(payload_b["priorityScore"]) == 25.0, payload_b
        assert call_b_409["idempotency_key"] != op_key_a, "Form B must have a distinct operation Idempotency-Key"

        # R12-03: Verify durable receipt lookup via GET /v1/idempotency/receipts/{key}?operationName=ui.v2.capability
        st_rec, rec_resp = _api_json_request(
            base_url,
            "GET",
            f"/v1/idempotency/receipts/{op_key_a}?operationName=ui.v2.capability&extensionId={custom_ext_id}",
            token,
        )
        assert st_rec == 200, f"Expected 200 receipt lookup for {op_key_a}, got {st_rec}: {rec_resp}"
        receipt_obj = rec_resp.get("receipt") or rec_resp
        assert (
            receipt_obj.get("operationKey") == op_key_a
            or receipt_obj.get("idempotencyKey") == op_key_a
            or receipt_obj.get("found") is True
        ), rec_resp

    finally:
        srv.should_exit = True
        th.join(timeout=5.0)
        sock.close()
