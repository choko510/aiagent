"""Real PostgreSQL 15 + multi-process Stack + Chromium full-UI E2E & performance tests for Rust/WASM Web (/rust-web/).

All product flows are driven exclusively through real browser UI interactions (clicks, form inputs,
select changes, file input selection) routed through Rust/WASM (`browser_executor.rs`) — zero
`page.evaluate("fetch(...)")` API shortcuts.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import math
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from aiagent_api.app import create_app
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_multimodal.pipeline import InProcessParserExecutor
from psycopg.types.json import Jsonb

try:
    from conftest import PgEnv
    from r8_final_perf_verdict import (
        CI_REGRESSION_GUARD_FRAME_P95_MAX_MS,
        FORMAL_FRAME_P95_MAX_MS,
        classify_frame_verdict,
    )
    from stack import Stack
except ModuleNotFoundError:
    from tests.conftest import PgEnv
    from tests.r8_final_perf_verdict import (
        CI_REGRESSION_GUARD_FRAME_P95_MAX_MS,
        FORMAL_FRAME_P95_MAX_MS,
        classify_frame_verdict,
    )
    from tests.stack import Stack

pytestmark = pytest.mark.pg

REQUIRED_FLOWS_MANIFEST_PATH = Path(__file__).resolve().parent / "r8_final_required_flows.json"
DEFAULT_R8_FINAL_E2E_OUT = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "08-interfaces"
    / "rust-mobile-progress"
    / "evidence"
    / "r8-final-web-full-e2e.json"
)


def load_required_flow_manifest() -> tuple[tuple[str, ...], str]:
    """Load and validate the fixed fail-closed required-flow manifest (F3-06)."""
    raw_bytes = REQUIRED_FLOWS_MANIFEST_PATH.read_bytes()
    manifest_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))
    flow_ids = data.get("requiredFlowIds")
    expected_count = data.get("requiredFlowCount")
    if not isinstance(flow_ids, list) or not flow_ids or not all(isinstance(x, str) and x for x in flow_ids):
        raise ValueError(f"Invalid requiredFlowIds in {REQUIRED_FLOWS_MANIFEST_PATH}")
    if len(set(flow_ids)) != len(flow_ids):
        raise ValueError(f"Duplicate flow IDs in {REQUIRED_FLOWS_MANIFEST_PATH}")
    if expected_count != len(flow_ids):
        raise ValueError(
            f"requiredFlowCount ({expected_count}) != len(requiredFlowIds) ({len(flow_ids)}) in {REQUIRED_FLOWS_MANIFEST_PATH}"
        )
    return tuple(flow_ids), manifest_sha256


REQUIRED_R8_FLOW_IDS, REQUIRED_FLOWS_MANIFEST_SHA256 = load_required_flow_manifest()


def _model_catalog(_tenant_id: str) -> dict[str, Any]:
    return {
        "schemaVersion": "1.0",
        "gatewayConnected": True,
        "profile": "test",
        "catalogRevision": "1",
        "models": [
            {
                "model": "fake-gateway",
                "enabled": True,
                "revision": "1",
                "status": "READY_DEV",
                "reason": "OK",
                "selectable": True,
                "externalRecipient": False,
                "capabilities": None,
                "rate": {"configured": False},
            },
            {
                "model": "fake-gateway-fast",
                "enabled": True,
                "revision": "1",
                "status": "READY_DEV",
                "reason": "OK",
                "selectable": True,
                "externalRecipient": False,
                "capabilities": None,
                "rate": {"configured": False},
            },
        ],
    }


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


def _percentile(values: list[float], pct: float) -> float:
    assert values, "cannot compute percentile of empty list"
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def _cmd_version(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=5)
        return out.strip().splitlines()[0] if out.strip() else "unknown"
    except Exception:
        return "unknown"


def collect_environment_metadata(chromium_version: str) -> dict[str, Any]:
    """Collects deterministic host CPU/RAM/OS/Chromium/rustc/wasm-bindgen metadata (C-05)."""
    mem_total_mib: float | None = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                mem_total_mib = round(kb / 1024.0, 1)
                break
    except Exception:
        mem_total_mib = None

    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    wbg_bin = shutil.which("wasm-bindgen") or "/home/spark/.cargo/bin/wasm-bindgen"
    return {
        "os": platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpuCount": os.cpu_count(),
        "cpuModel": cpu_model,
        "ramTotalMiB": mem_total_mib,
        "python": platform.python_version(),
        "chromium": chromium_version,
        "rustc": _cmd_version(["rustc", "--version"]),
        "wasmBindgen": _cmd_version([wbg_bin, "--version"]),
    }


def _sha256_hex(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha256(data).hexdigest()


def _seed_approval_record(
    owner_db: Database,
    *,
    tenant_id: str,
    owner_user_id: str,
    task_id: str,
    run_id: str,
    summary: str,
    invocation_key: str,
    decision_code: str = "PENDING",
    expires_delta: timedelta = timedelta(hours=1),
) -> str:
    intent_id = uuid7()
    approval_id = uuid7()
    req_hash = _sha256_hex(f"{invocation_key}:{summary}")
    expires_at = datetime.now(UTC) + expires_delta
    with owner_db.conn() as oc, oc.transaction():
        oc.execute(
            "INSERT INTO agent.tool_intents"
            " (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
            " safe_arguments_json, risk_class, goal_revision, status_code)"
            " VALUES (%s,%s,%s,%s,'http.post',%s,%s,%s,'external_irreversible',1,'UNKNOWN')",
            (
                tenant_id,
                intent_id,
                task_id,
                run_id,
                invocation_key,
                req_hash,
                Jsonb({"url": "https://example.com/r8"}),
            ),
        )
        oc.execute(
            "INSERT INTO agent.approval_records"
            " (tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id, tool_key,"
            " request_sha256, goal_revision, safe_summary, decision_code, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,'http.post',%s,1,%s,%s,%s)",
            (
                tenant_id,
                approval_id,
                intent_id,
                task_id,
                run_id,
                owner_user_id,
                req_hash,
                summary,
                decision_code,
                expires_at,
            ),
        )
    return approval_id


def _seed_generated_artifact(
    owner_db: Database,
    *,
    blob_root: Path,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    task_id: str,
    run_id: str,
    fmt: str,
    mime_type: str,
    file_name: str,
    content: bytes,
) -> str:
    from aiagent_artifact_generation.store import ArtifactGenBlobStore, Principal

    art_id = uuid7()
    principal = Principal(tenant_id=tenant_id, owner_user_id=owner_user_id, workspace_id=workspace_id)
    storage_key, digest, byte_length = ArtifactGenBlobStore(blob_root, max_file_bytes=10 * 1024 * 1024).put_blob(
        principal, art_id, content
    )
    with owner_db.conn() as oc, oc.transaction():
        oc.execute(
            "INSERT INTO agent.generated_artifacts"
            " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id, version_group_id, version_number,"
            " format, mime_type, file_name, byte_length, content_sha256, storage_key, renderer, renderer_version,"
            " font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,1,%s,%s,%s,%s,%s,%s,'weasyprint','1.0','ok','verified',%s,%s,%s,%s)",
            (
                tenant_id,
                art_id,
                owner_user_id,
                workspace_id,
                task_id,
                run_id,
                uuid7(),
                fmt,
                mime_type,
                file_name,
                byte_length,
                digest,
                storage_key,
                Jsonb({}),
                Jsonb({}),
                Jsonb({}),
                datetime.now(UTC) + timedelta(days=7),
            ),
        )
    return art_id


def test_pg_chromium_rust_wasm_web_full_ui_e2e_and_perf(
    stack: Stack,
    pg: PgEnv,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Real PostgreSQL 15 + FastAPI + Queue + Runtime Worker + Fake Model Provider + Chromium WASM full-UI E2E.

    Fail-closed gating is keyed ONLY on `AIAGENT_RUST_WEB_DIST_DIR` (never generic `CI`).
    Covers all 16 R8-C acceptance flows (01..16) + C-05 performance targets & environment metadata.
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

    t1 = admin.provision_tenant(pg.owner)
    t2 = admin.provision_tenant(pg.owner)
    art_blob_root = tmp_path / "art-gen-blobs"
    art_blob_root.mkdir(parents=True, exist_ok=True)

    old_env = {
        k: os.environ.get(k)
        for k in (
            "AIAGENT_MODEL_GATEWAY_ENDPOINT",
            "AIAGENT_API_MODEL_RPC_KEY",
            "AIAGENT_MEMORY_TOMBSTONE_LOG",
            "AIAGENT_MEMORY_TOMBSTONE_HMAC_KEY",
            "AIAGENT_ARTIFACT_GEN_BLOB_ROOT",
            "AIAGENT_ARTIFACT_GEN_ENABLED",
        )
    }
    os.environ["AIAGENT_MODEL_GATEWAY_ENDPOINT"] = f"tcp:127.0.0.1:{stack.ports['model']}"
    os.environ["AIAGENT_API_MODEL_RPC_KEY"] = stack.keys["api_model"]
    os.environ["AIAGENT_ARTIFACT_GEN_BLOB_ROOT"] = str(art_blob_root)
    os.environ["AIAGENT_ARTIFACT_GEN_ENABLED"] = "1"
    os.environ.update(stack.tombstone_env())

    app = create_app(
        dbs["api"],
        rust_web_dist_dir=rust_dist,
        rust_web_enabled=True,
        multimodal_blob_root=tmp_path / "mmi-blobs",
        multimodal_executor=InProcessParserExecutor(),
        model_catalog_provider=_model_catalog,
    )
    bind_host = os.environ.get("AIAGENT_E2E_BIND_HOST", "127.0.0.1")
    port, srv, th, sock = _start_uvicorn_thread(app, host=bind_host)
    url_host = f"[{bind_host}]" if ":" in bind_host else bind_host
    base_url = f"http://{url_host}:{port}"
    e2e_out = (
        os.environ.get("AIAGENT_R8_FINAL_E2E_OUT")
        or os.environ.get("AIAGENT_R8_E2E_OUT")
        or os.environ.get("AIAGENT_R7_E2E_OUT")
        or str(DEFAULT_R8_FINAL_E2E_OUT)
    )
    perf_out = os.environ.get("AIAGENT_R8_PERF_OUT") or os.environ.get("AIAGENT_R7_PERF_OUT")

    upload_file = tmp_path / "r8-prices.csv"
    upload_file.write_text("item,price\nquantum_widget,4200\n", encoding="utf-8")

    async def _drive() -> tuple[dict[str, Any], dict[str, Any]]:
        page_errors: list[str] = []
        console_errors: list[str] = []
        api_trace: list[str] = []
        flows: dict[str, str] = {}
        launch_kw: dict[str, Any] = {
            "headless": True,
            "args": ["--no-sandbox", "--disable-dev-shm-usage", "--enable-precise-memory-info"],
        }
        if os.environ.get("AIAGENT_USE_SYSTEM_CHROMIUM") == "1":
            exe = _resolve_chromium_executable()
            if exe:
                launch_kw["executable_path"] = exe

        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kw)
            chromium_version = browser.version
            try:
                # -----------------------------------------------------------------
                # Measure Cold Boot across 5 fresh browser contexts
                # -----------------------------------------------------------------
                cold_boot_trials_ms: list[float] = []
                for _ in range(5):
                    boot_ctx = await browser.new_context(viewport={"width": 1280, "height": 860}, locale="ja-JP")
                    boot_page = await boot_ctx.new_page()
                    boot_page.on("pageerror", lambda err: page_errors.append(str(err)))
                    try:
                        t0 = time.perf_counter()
                        bresp = await boot_page.goto(f"{base_url}/", wait_until="networkidle")
                        assert bresp is not None and bresp.status == 200
                        await boot_page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                        cold_boot_trials_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))
                    finally:
                        await boot_ctx.close()

                # -----------------------------------------------------------------
                # Main E2E Context (16 full-UI flows, zero fetch() shortcuts)
                # -----------------------------------------------------------------
                context = await browser.new_context(viewport={"width": 1280, "height": 860}, locale="ja-JP")
                page = await context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                page.on(
                    "response",
                    lambda r: (
                        api_trace.append(
                            f"{r.request.method} {r.url.split('127.0.0.1')[1] if '127.0.0.1' in r.url else r.url} -> {r.status}"
                        )
                        if "/v1/" in r.url
                        else None
                    ),
                )

                # 1. Unauthenticated boot (0 sample data, strict CSP)
                resp = await page.goto(f"{base_url}/", wait_until="networkidle")
                assert resp is not None and resp.status == 200
                csp = resp.headers.get("content-security-policy", "")
                assert "'wasm-unsafe-eval'" in csp
                assert "'unsafe-eval'" not in csp
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                assert await page.locator("#v8-shell-view").get_attribute("hidden") is not None
                assert await page.locator("#v8-message-list .v8-msg").count() == 0
                flows["01_unauthenticated_boot_strict_csp"] = "PASSED"

                # 2. Invalid token login failure -> valid token login success
                await page.locator("#v8-login-token").fill("aiag_invalid_token_r8")
                await page.locator("#btn-login-submit").click()
                await page.wait_for_function(
                    """() => {
                        const err = document.querySelector('#v8-login-error');
                        return err && err.textContent && err.textContent.trim().length > 0;
                    }""",
                    timeout=10000,
                )
                assert await page.locator("#v8-login-view").get_attribute("hidden") is None
                assert await page.locator("#v8-shell-view").get_attribute("hidden") is not None

                await page.locator("#v8-login-token").fill(t1["token"])
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)
                assert await page.locator("#v8-login-view").get_attribute("hidden") is not None
                flows["02_login_failure_then_success"] = "PASSED"

                # 3. Personal chat create, switch & model selection (#v8-model-select)
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-model-select option[value="fake-gateway"]').length > 0""",
                    timeout=10000,
                )
                await page.locator("#v8-model-select").select_option("fake-gateway")
                selected_model = await page.locator("#v8-model-select").input_value()
                assert selected_model == "fake-gateway"

                await page.locator("#btn-home").click()
                await page.locator("#v8-history-overlay:not([hidden])").wait_for(timeout=5000)
                await page.locator("#btn-new-chat").click()
                await page.locator("#v8-input").focus()
                assert await page.evaluate("document.activeElement && document.activeElement.id") == "v8-input"
                flows["03_personal_chat_create_and_model_select"] = "PASSED"

                # 4. Message send -> real SSE / Runtime Worker / Fake Model Provider assistant response
                await page.locator("#v8-input").fill("こんにちは、最初の質問です。合言葉は ALPHA-88 です。")
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/messages" in r.url and r.status == 201,
                    timeout=15000,
                ):
                    await page.locator("#btn-send").click()

                await page.wait_for_function(
                    """() => {
                        const users = document.querySelectorAll("#v8-message-list .v8-msg[data-role='user']");
                        return Array.from(users).some(el => el.innerText.includes('ALPHA-88'));
                    }""",
                    timeout=15000,
                )
                res_w1 = await asyncio.to_thread(stack.drive, rounds=4, AIAGENT_RESOURCE_PROFILE="standard-8g")
                assert all(r.returncode == 0 for r in res_w1), res_w1[-1].stderr[-2000:]
                await page.wait_for_function(
                    """() => {
                        const assistants = document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']");
                        return assistants.length >= 1 && assistants[0].innerText.trim().length > 0;
                    }""",
                    timeout=25000,
                )
                flows["04_message_send_and_live_assistant_sse_response"] = "PASSED"

                # 5. Multi-turn send & PostgreSQL persistence + personal chat history switch
                await page.locator("#v8-input").focus()
                await page.locator("#v8-input").fill("さきほどの合言葉を繰り返してください。")
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/messages" in r.url and r.status == 201,
                    timeout=15000,
                ):
                    await page.locator("#btn-send").click()
                await page.wait_for_function(
                    """() => document.querySelectorAll("#v8-message-list .v8-msg[data-role='user']").length >= 2""",
                    timeout=15000,
                )
                res_w2 = await asyncio.to_thread(stack.drive, rounds=4, AIAGENT_RESOURCE_PROFILE="standard-8g")
                assert all(r.returncode == 0 for r in res_w2), res_w2[-1].stderr[-2000:]
                await page.wait_for_function(
                    """() => {
                        const users = document.querySelectorAll("#v8-message-list .v8-msg[data-role='user']");
                        const assistants = document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']");
                        return users.length >= 2 && assistants.length >= 2;
                    }""",
                    timeout=25000,
                )
                await page.locator("#btn-home").click()
                await page.locator("#v8-history-overlay:not([hidden])").wait_for(timeout=5000)
                assert await page.locator("#v8-history-list .v8-history-item").count() >= 1
                await page.locator("#v8-history-list .v8-history-item").first.click()
                await page.wait_for_function(
                    """() => document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']").length >= 2""",
                    timeout=15000,
                )
                flows["05_multi_turn_and_pg_persistence"] = "PASSED"

                # 6. Space create, Channel create, Channel switch
                await page.locator("#btn-create-space").click()
                await page.locator("#v8-new-space-form:not([hidden])").wait_for(timeout=5000)
                await page.locator("#v8-new-space-name").fill("R8 E2E Space")
                await page.locator("#btn-new-space-submit").click()
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-space-list .v8-space-btn').length >= 1""",
                    timeout=15000,
                )

                await page.locator("#btn-create-channel").click()
                await page.locator("#v8-new-channel-form:not([hidden])").wait_for(timeout=5000)
                await page.locator("#v8-new-channel-name").fill("r8-live")
                await page.locator("#btn-new-channel-submit").click()
                await page.wait_for_function(
                    """() => Array.from(document.querySelectorAll('#v8-channel-list .v8-channel-btn'))
                        .some(el => el.innerText.includes('r8-live'))""",
                    timeout=15000,
                )
                await page.locator("#v8-channel-list .v8-channel-btn", has_text="r8-live").click()
                await page.wait_for_function(
                    """() => {
                        const t = document.querySelector('#v8-title');
                        return t && t.textContent && t.textContent.includes('r8-live');
                    }""",
                    timeout=10000,
                )
                flows["06_space_and_channel_create_and_switch"] = "PASSED"

                # 7. File attachment (#v8-file-input) -> 3-step Upload -> message send with attachment
                await page.locator("#v8-file-input").set_input_files(str(upload_file))
                await page.wait_for_function(
                    """() => Array.from(document.querySelectorAll('#v8-attachment-drafts .v8-attachment-chip[data-upload-state="completed"]'))
                        .some(el => el.innerText.includes('r8-prices.csv'))""",
                    timeout=15000,
                )
                await page.locator("#v8-input").fill("添付ファイルの内容を確認してください。")
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/messages" in r.url and r.status == 201,
                    timeout=15000,
                ):
                    await page.locator("#btn-send").click()
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-message-list .v8-msg .v8-msg-attachments').length >= 1""",
                    timeout=15000,
                )
                res_w3 = await asyncio.to_thread(stack.drive, rounds=4, AIAGENT_RESOURCE_PROFILE="standard-8g")
                assert all(r.returncode == 0 for r in res_w3), res_w3[-1].stderr[-2000:]
                await page.wait_for_function(
                    """() => document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']").length >= 1""",
                    timeout=25000,
                )
                flows["07_attachment_3step_upload_and_message_send"] = "PASSED"

                # 8. Activity / Studio / Artifact panels & Observe production hard-off
                await page.locator("#btn-nav-activity").click()
                await page.locator("#v8-activity:not([hidden])").wait_for(timeout=5000)
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-activity-list .v8-activity-item').length >= 1""",
                    timeout=15000,
                )

                await page.locator("#btn-nav-studio").click()
                await page.locator("#v8-studio:not([hidden])").wait_for(timeout=5000)
                assert await page.locator("#v8-studio").get_attribute("data-wasm-enabled") == "false"
                studio_text = await page.locator("#v8-studio-body").inner_text()
                assert "Tier 1" in studio_text

                await page.locator("#btn-open-artifacts").click()
                await page.locator("#v8-side:not([hidden])").wait_for(timeout=5000)
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-tab-body .v8-artifact-item').length >= 1""",
                    timeout=15000,
                )

                await page.locator("#btn-open-observe").click()
                await page.locator("#v8-observe-panel").wait_for(timeout=5000)
                assert await page.locator("#v8-observe-panel").get_attribute("data-status") == "HARD_OFF"
                observe_text = await page.locator("#v8-observe-panel").inner_text()
                assert "HARD_OFF" in observe_text
                flows["08_activity_studio_artifact_and_observe_hard_off"] = "PASSED"

                # Lookup a real persisted task_id + run_id for t1 in PG15 so Flows 11-13 attach to real records
                with dbs["owner"].conn() as oc:
                    tr = oc.execute(
                        "SELECT id, active_run_id FROM agent.tasks"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND active_run_id IS NOT NULL"
                        " ORDER BY created_at DESC LIMIT 1",
                        (t1["tenantId"], t1["userId"]),
                    ).fetchone()
                    assert tr is not None, "Expected at least one real task for t1"
                    real_task_id = str(tr["id"])
                    real_run_id = str(tr["active_run_id"])

                # -----------------------------------------------------------------
                # 11. Approval: approve & reject via real UI -> real PG15 backend
                # -----------------------------------------------------------------
                appr_approve_id = _seed_approval_record(
                    dbs["owner"],
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    summary="R8 Approve Real PG Call",
                    invocation_key="r8-inv-approve",
                )
                appr_reject_id = _seed_approval_record(
                    dbs["owner"],
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    summary="R8 Reject Real PG Call",
                    invocation_key="r8-inv-reject",
                )

                await page.locator("#btn-open-runs").click()
                await page.locator(f'.v8-approval-item[data-approval-id="{appr_approve_id}"]').wait_for(timeout=15000)
                await page.locator(f'.v8-approval-item[data-approval-id="{appr_reject_id}"]').wait_for(timeout=15000)

                async with page.expect_response(
                    lambda r: (
                        r.request.method == "POST"
                        and f"/v1/approvals/{appr_approve_id}/decision" in r.url
                        and r.status == 200
                    ),
                    timeout=15000,
                ):
                    await page.locator(
                        f'button[data-approval-decision="approve"][data-approval-id="{appr_approve_id}"]'
                    ).click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_approve_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'Approved';
                    }}""",
                    timeout=10000,
                )

                async with page.expect_response(
                    lambda r: (
                        r.request.method == "POST"
                        and f"/v1/approvals/{appr_reject_id}/decision" in r.url
                        and r.status == 200
                    ),
                    timeout=15000,
                ):
                    await page.locator(
                        f'button[data-approval-decision="reject"][data-approval-id="{appr_reject_id}"]'
                    ).click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_reject_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'Rejected';
                    }}""",
                    timeout=10000,
                )
                with dbs["owner"].conn() as oc:
                    row_a = oc.execute(
                        "SELECT decision_code FROM agent.approval_records WHERE tenant_id=%s AND id=%s",
                        (t1["tenantId"], appr_approve_id),
                    ).fetchone()
                    row_r = oc.execute(
                        "SELECT decision_code FROM agent.approval_records WHERE tenant_id=%s AND id=%s",
                        (t1["tenantId"], appr_reject_id),
                    ).fetchone()
                    assert row_a is not None and row_a["decision_code"] == "APPROVED"
                    assert row_r is not None and row_r["decision_code"] == "REJECTED"
                flows["11_approval_approve_and_reject_ui"] = "PASSED"

                # -----------------------------------------------------------------
                # 12. Approval: double-click idempotency, expired/already-decided,
                #     and OutcomeUnknown disconnect + reconcile
                # -----------------------------------------------------------------
                appr_dbl_id = _seed_approval_record(
                    dbs["owner"],
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    summary="R8 Double-Click Idempotency",
                    invocation_key="r8-inv-dbl",
                )
                appr_exp_id = _seed_approval_record(
                    dbs["owner"],
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    summary="R8 Expired Conflict",
                    invocation_key="r8-inv-exp",
                    expires_delta=timedelta(minutes=5),
                )
                appr_unk_id = _seed_approval_record(
                    dbs["owner"],
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    summary="R8 OutcomeUnknown Reconcile",
                    invocation_key="r8-inv-unk",
                )

                await page.locator("#btn-reconcile-approvals").click()
                await page.locator(f'.v8-approval-item[data-approval-id="{appr_unk_id}"]').wait_for(timeout=15000)

                # Double-click idempotency: second click must be blocked by disabled button / reducer lock
                dbl_posts = 0

                def _count_dbl(req: Any) -> None:
                    nonlocal dbl_posts
                    if req.method == "POST" and f"/v1/approvals/{appr_dbl_id}/decision" in req.url:
                        dbl_posts += 1

                page.on("request", _count_dbl)
                dbl_btn = page.locator(f'button[data-approval-decision="approve"][data-approval-id="{appr_dbl_id}"]')
                await dbl_btn.click()
                # Attempt immediate second click (force=True to ensure even a forced click is dropped by reducer)
                await dbl_btn.click(force=True)
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_dbl_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'Approved';
                    }}""",
                    timeout=10000,
                )
                assert dbl_posts == 1, f"Expected exactly 1 approval POST on double-click, got {dbl_posts}"

                # Already-decided / expired conflict (409)
                with dbs["owner"].conn() as oc, oc.transaction():
                    oc.execute(
                        "UPDATE agent.approval_records SET decision_code='EXPIRED', record_version=record_version+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (t1["tenantId"], appr_exp_id),
                    )
                async with page.expect_response(
                    lambda r: (
                        r.request.method == "POST"
                        and f"/v1/approvals/{appr_exp_id}/decision" in r.url
                        and r.status == 409
                    ),
                    timeout=15000,
                ):
                    await page.locator(
                        f'button[data-approval-decision="approve"][data-approval-id="{appr_exp_id}"]'
                    ).click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_exp_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'Expired';
                    }}""",
                    timeout=10000,
                )

                # OutcomeUnknown disconnect -> locked -> server-side settle -> Reconcile UI click
                abort_once = {"done": False}

                async def _abort_unknown(route: Any) -> None:
                    if not abort_once["done"]:
                        abort_once["done"] = True
                        await route.abort("failed")
                    else:
                        await route.continue_()

                await page.route(f"**/v1/approvals/{appr_unk_id}/decision", _abort_unknown)
                await page.locator(
                    f'button[data-approval-decision="approve"][data-approval-id="{appr_unk_id}"]'
                ).click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_unk_id}"]');
                        const btn = document.querySelector('button[data-approval-decision="approve"][data-approval-id="{appr_unk_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'UnknownRequiresReconcile'
                            && btn && btn.disabled;
                    }}""",
                    timeout=10000,
                )
                await page.unroute(f"**/v1/approvals/{appr_unk_id}/decision")
                # Authoritative server state settles to APPROVED; click Reconcile button
                with dbs["owner"].conn() as oc, oc.transaction():
                    oc.execute(
                        "UPDATE agent.approval_records SET decision_code='APPROVED', record_version=record_version+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (t1["tenantId"], appr_unk_id),
                    )
                await page.locator("#btn-reconcile-approvals").click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-approval-item[data-approval-id="{appr_unk_id}"]');
                        return el && el.getAttribute('data-approval-status') === 'Approved';
                    }}""",
                    timeout=15000,
                )
                flows["12_approval_idempotency_expired_and_outcome_unknown_reconcile"] = "PASSED"

                # -----------------------------------------------------------------
                # 13. Artifact: list, select, safe download, HTML-reject (XSS),
                #     and ObjectURL cleanup on channel switch
                # -----------------------------------------------------------------
                safe_art_id = _seed_generated_artifact(
                    dbs["owner"],
                    blob_root=art_blob_root,
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    workspace_id=t1["workspaceId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    fmt="pdf",
                    mime_type="application/pdf",
                    file_name="r8-safe-report.pdf",
                    content=b"%PDF-1.4\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n",
                )
                html_art_id = _seed_generated_artifact(
                    dbs["owner"],
                    blob_root=art_blob_root,
                    tenant_id=t1["tenantId"],
                    owner_user_id=t1["userId"],
                    workspace_id=t1["workspaceId"],
                    task_id=real_task_id,
                    run_id=real_run_id,
                    fmt="html",
                    mime_type="text/html",
                    file_name="r8-unsafe-xss.html",
                    content=b"<!doctype html><html><body><script>window.__XSS_PWNED__=1;</script></body></html>",
                )

                await page.locator("#btn-open-artifacts").click()
                await page.locator(f'.v8-artifact-item[data-artifact-id="{safe_art_id}"]').wait_for(timeout=15000)
                await page.locator(f'.v8-artifact-item[data-artifact-id="{html_art_id}"]').wait_for(timeout=15000)

                # Select artifact
                await page.locator(f'button[data-select-artifact="{safe_art_id}"]').click()
                await page.locator(f'#v8-artifact-detail[data-artifact-id="{safe_art_id}"]').wait_for(timeout=5000)

                # Safe download -> registers ObjectURL
                await page.locator(f'button[data-download-artifact="{safe_art_id}"]').click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-artifact-item[data-artifact-id="{safe_art_id}"]');
                        return el && el.getAttribute('data-download-status') === 'completed';
                    }}""",
                    timeout=15000,
                )
                status_after_dl = await page.evaluate("JSON.parse(window.__RUST_V8_DIAG__.statusJson())")
                assert status_after_dl["activeObjectUrlCount"] >= 1

                # HTML-reject (XSS active content safety)
                await page.locator(f'button[data-download-artifact="{html_art_id}"]').click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-artifact-item[data-artifact-id="{html_art_id}"]');
                        return el && el.getAttribute('data-download-status') === 'rejected';
                    }}""",
                    timeout=15000,
                )
                assert await page.evaluate("window.__XSS_PWNED__ === undefined")

                # ObjectURL cleanup on channel switch (return to personal chat via Home history)
                await page.locator("#btn-home").click()
                await page.locator("#v8-history-overlay:not([hidden])").wait_for(timeout=5000)
                await page.locator("#v8-history-list .v8-history-item").first.click()
                await page.wait_for_function(
                    """() => JSON.parse(window.__RUST_V8_DIAG__.statusJson()).activeObjectUrlCount === 0""",
                    timeout=10000,
                )
                flows["13_artifact_list_select_download_html_reject_and_objecturl_cleanup"] = "PASSED"

                # -----------------------------------------------------------------
                # 16. Real Studio Operations: state load, space proposal, generate,
                #     release lifecycle (approve -> install -> activate -> revoke) & rollback
                # -----------------------------------------------------------------
                await page.locator("#btn-nav-studio").click()
                await page.locator("#v8-studio:not([hidden])").wait_for(timeout=5000)
                assert await page.locator("#v8-studio").get_attribute("data-wasm-enabled") == "false"

                # Space proposal
                async with page.expect_response(
                    lambda r: (
                        r.request.method == "POST" and "/v1/ui/studio/space-proposal" in r.url and r.status == 200
                    ),
                    timeout=15000,
                ):
                    await page.locator("#btn-studio-proposal").click()
                await page.locator("#v8-studio-proposal-result").wait_for(timeout=10000)

                # Generate release 1 (will become LKG)
                await page.locator("#v8-studio-prompt").fill("R8 editorial dark theme v1")
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/v1/ui/studio/generate" in r.url and r.status == 201,
                    timeout=15000,
                ):
                    await page.locator("#btn-studio-generate").click()
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-studio-releases .v8-studio-release-item').length >= 1""",
                    timeout=15000,
                )
                rel1_id = await page.locator("#v8-studio-releases .v8-studio-release-item").first.get_attribute(
                    "data-release-id"
                )
                assert rel1_id

                # Approve -> Install -> Activate release 1
                for step_action in ("approve", "install", "activate"):
                    async with page.expect_response(
                        lambda r, act=step_action: (
                            r.request.method == "POST"
                            and f"/v1/ui/studio/releases/{rel1_id}/{act}" in r.url
                            and r.status == 200
                        ),
                        timeout=15000,
                    ):
                        await page.locator(
                            f'button[data-studio-action="{step_action}"][data-release-id="{rel1_id}"]'
                        ).click()

                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('#v8-studio-active-theme');
                        return el && el.getAttribute('data-active-release') === '{rel1_id}';
                    }}""",
                    timeout=15000,
                )

                # Generate release 2 -> approve -> install -> activate, then LKG rollback to release 1
                await page.locator("#v8-studio-prompt").fill("R8 editorial light theme v2")
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/v1/ui/studio/generate" in r.url and r.status == 201,
                    timeout=15000,
                ):
                    await page.locator("#btn-studio-generate").click()
                await page.wait_for_function(
                    """() => document.querySelectorAll('#v8-studio-releases .v8-studio-release-item').length >= 2""",
                    timeout=15000,
                )
                rel_ids = await page.evaluate(
                    """() => Array.from(document.querySelectorAll('#v8-studio-releases .v8-studio-release-item')).map(el => el.getAttribute('data-release-id'))"""
                )
                rel2_candidates = [rid for rid in rel_ids if rid and rid != rel1_id]
                assert rel2_candidates
                rel2_id = rel2_candidates[0]
                for step_action in ("approve", "install", "activate"):
                    async with page.expect_response(
                        lambda r, act=step_action, rid=rel2_id: (
                            r.request.method == "POST"
                            and f"/v1/ui/studio/releases/{rid}/{act}" in r.url
                            and r.status == 200
                        ),
                        timeout=15000,
                    ):
                        await page.locator(
                            f'button[data-studio-action="{step_action}"][data-release-id="{rel2_id}"]'
                        ).click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('#v8-studio-active-theme');
                        return el && el.getAttribute('data-active-release') === '{rel2_id}';
                    }}""",
                    timeout=15000,
                )

                # Rollback to LKG (release 1)
                async with page.expect_response(
                    lambda r: r.request.method == "POST" and "/v1/ui/studio/rollback" in r.url and r.status == 200,
                    timeout=15000,
                ):
                    await page.locator('button[data-studio-rollback="lkg"]').click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('#v8-studio-active-theme');
                        return el && el.getAttribute('data-active-release') === '{rel1_id}';
                    }}""",
                    timeout=15000,
                )

                # Revoke release 1
                async with page.expect_response(
                    lambda r: (
                        r.request.method == "POST"
                        and f"/v1/ui/studio/releases/{rel1_id}/revoke" in r.url
                        and r.status == 200
                    ),
                    timeout=15000,
                ):
                    await page.locator(f'button[data-studio-action="revoke"][data-release-id="{rel1_id}"]').click()
                await page.wait_for_function(
                    f"""() => {{
                        const el = document.querySelector('.v8-studio-release-item[data-release-id="{rel1_id}"]');
                        return el && el.getAttribute('data-release-status') === 'Revoked';
                    }}""",
                    timeout=15000,
                )
                flows["16_studio_real_state_generate_proposal_lifecycle_and_rollback"] = "PASSED"

                # Return to personal chat for perf sampling & reload recovery
                await page.locator("#btn-home").click()
                await page.locator("#v8-history-overlay:not([hidden])").wait_for(timeout=5000)
                await page.locator("#v8-history-list .v8-history-item").first.click()
                await page.wait_for_function(
                    """() => document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']").length >= 2""",
                    timeout=15000,
                )

                # -----------------------------------------------------------------
                # High-load Frame p95 (scroll + Japanese IME + rapid updates)
                # -----------------------------------------------------------------
                load_metrics = await page.evaluate(
                    """async () => {
                        const feed = document.querySelector('#v8-feed');
                        const input = document.querySelector('#v8-input');
                        const frames = [];
                        let last = performance.now();
                        for (let i = 0; i < 30; i++) {
                            if (feed) {
                                feed.scrollTop = (i % 5) * 80;
                                feed.dispatchEvent(new Event('scroll'));
                            }
                            if (input) {
                                if (i % 6 === 0) {
                                    input.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true, data: '' }));
                                } else if (i % 6 === 2) {
                                    input.dispatchEvent(new CompositionEvent('compositionupdate', { bubbles: true, data: 'にほんご変換' }));
                                } else if (i % 6 === 4) {
                                    input.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: '日本語変換' }));
                                }
                                input.value = '負荷計測テスト ' + i;
                                input.dispatchEvent(new Event('input', { bubbles: true }));
                            }
                            await new Promise(r => requestAnimationFrame(r));
                            const now = performance.now();
                            frames.push(now - last);
                            last = now;
                        }
                        if (input) {
                            input.value = '';
                            input.dispatchEvent(new Event('input', { bubbles: true }));
                        }
                        const diag = window.__RUST_V8_DIAG__;
                        const statusObj = diag && typeof diag.statusJson === 'function'
                            ? JSON.parse(diag.statusJson())
                            : {};
                        const wasmLinearMemoryBytes = diag && typeof diag.wasmMemoryBytes === 'function'
                            ? diag.wasmMemoryBytes()
                            : 0;
                        const jsHeap = performance.memory ? {
                            usedJSHeapSizeBytes: performance.memory.usedJSHeapSize,
                            totalJSHeapSizeBytes: performance.memory.totalJSHeapSize,
                            jsHeapSizeLimitBytes: performance.memory.jsHeapSizeLimit,
                        } : null;
                        return {
                            frameDeltasMs: frames.map(v => Math.round(v * 100) / 100),
                            domNodeCount: document.querySelectorAll('*').length,
                            jsHeap,
                            wasmLinearMemoryBytes,
                            listenerBindInvocations: statusObj.listenerBindInvocations ?? null,
                            closureForgetCount: statusObj.closureForgetCount ?? null,
                            domPatchesApplied: statusObj.domPatchesApplied ?? null,
                            domRootRebuilds: statusObj.domRootRebuilds ?? null,
                        };
                    }"""
                )
                assert load_metrics["listenerBindInvocations"] == 1
                assert load_metrics["closureForgetCount"] == 0
                assert load_metrics["domRootRebuilds"] == 1
                assert load_metrics["wasmLinearMemoryBytes"] > 0

                # 9. Reload recovery (session cookie restored + PostgreSQL persisted messages restored)
                await page.reload(wait_until="networkidle")
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)
                await page.wait_for_function(
                    """() => {
                        const users = document.querySelectorAll("#v8-message-list .v8-msg[data-role='user']");
                        const assistants = document.querySelectorAll("#v8-message-list .v8-msg[data-role='assistant']");
                        return users.length >= 2 && assistants.length >= 2;
                    }""",
                    timeout=20000,
                )
                flows["09_reload_session_and_pg_message_recovery"] = "PASSED"

                # -----------------------------------------------------------------
                # 14. SSE Fault Recovery: Last-Event-ID, dup & out-of-order,
                #     410 Gone snapshot resync, 429 & 503 backoff reconnect,
                #     403 handling, mid-stream channel switch isolation
                # -----------------------------------------------------------------
                sse_state = {
                    "step": 0,
                    "saw_last_event_id": None,
                    "saw_410": False,
                    "saw_429": False,
                    "saw_503": False,
                }

                async def _sse_fault_injector(route: Any) -> None:
                    req = route.request
                    headers = await req.all_headers()
                    step = sse_state["step"]
                    sse_state["step"] += 1
                    if step == 0:
                        # Emit delta 1 with cursor cur-r8-1, then close stream cleanly to force reconnect
                        body = (
                            "id: cur-r8-1\n"
                            "event: message.delta\n"
                            'data: {"runId":"run-sse-r8","chunkId":"c1","cursor":"cur-r8-1","seq":1,"delta":"FAULT-OK-"}\n\n'
                        )
                        await route.fulfill(
                            status=200,
                            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"},
                            body=body,
                        )
                        return
                    if step == 1:
                        sse_state["saw_last_event_id"] = headers.get("last-event-id")
                        # Duplicate chunk c1 + out-of-order seq 1 + valid seq 2
                        body = (
                            "id: cur-r8-1\n"
                            "event: message.delta\n"
                            'data: {"runId":"run-sse-r8","chunkId":"c1","cursor":"cur-r8-1","seq":1,"delta":"DUP-BAD-"}\n\n'
                            "id: cur-r8-2\n"
                            "event: message.delta\n"
                            'data: {"runId":"run-sse-r8","chunkId":"c2","cursor":"cur-r8-2","seq":2,"delta":"RECOVERED"}\n\n'
                        )
                        await route.fulfill(
                            status=200,
                            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"},
                            body=body,
                        )
                        return
                    if step == 2:
                        sse_state["saw_429"] = True
                        await route.fulfill(status=429, body='{"error":"RATE_LIMITED"}')
                        return
                    if step == 3:
                        sse_state["saw_503"] = True
                        await route.fulfill(status=503, body='{"error":"UPSTREAM_UNAVAILABLE"}')
                        return
                    if step == 4:
                        sse_state["saw_410"] = True
                        await route.fulfill(status=410, body='{"error":"CURSOR_EXPIRED"}')
                        return
                    if step == 5:
                        await route.fulfill(status=403, body='{"error":"FORBIDDEN"}')
                        return
                    await route.continue_()

                # Open the R8 E2E Space first and scope fault injection exclusively to r8-live
                await page.locator("#v8-space-list .v8-space-btn").first.click()
                r8_live_btn = page.locator("#v8-channel-list .v8-channel-btn", has_text="r8-live")
                await r8_live_btn.wait_for(timeout=15000)
                r8_live_channel_id = await r8_live_btn.get_attribute("data-channel-id")
                assert r8_live_channel_id, "r8-live channel button missing data-channel-id"
                r8_live_stream_pattern = f"**/v1/ui/channels/{r8_live_channel_id}/stream*"
                await page.route(r8_live_stream_pattern, _sse_fault_injector)
                # Trigger fresh SSE stream deterministically on r8-live
                await r8_live_btn.click()

                await page.wait_for_function(
                    """() => {
                        const st = JSON.parse(window.__RUST_V8_DIAG__.statusJson());
                        return st.sseResyncCount >= 1 && st.sseReconnectCount >= 2;
                    }""",
                    timeout=35000,
                )
                assert sse_state["saw_last_event_id"] == "cur-r8-1", (
                    f"Expected Last-Event-ID cur-r8-1, got {sse_state['saw_last_event_id']}"
                )
                assert sse_state["saw_410"] and sse_state["saw_429"] and sse_state["saw_503"]
                # Verify 403 did NOT log out the valid session
                assert await page.locator("#v8-shell-view").get_attribute("hidden") is None
                # Verify duplicate/out-of-order chunk text was never duplicated into DOM
                feed_text = await page.locator("#v8-message-list").inner_text()
                assert "DUP-BAD-" not in feed_text
                await page.unroute(r8_live_stream_pattern)

                # Mid-stream channel switch isolation: switch back to personal chat while old channel is inactive
                for _attempt in range(3):
                    await page.locator("#btn-home").click()
                    await page.locator("#v8-history-overlay:not([hidden])").wait_for(timeout=5000)
                    item = page.locator("#v8-history-list .v8-history-item").first
                    try:
                        await item.click(timeout=3000)
                        break
                    except Exception:
                        if _attempt == 2:
                            raise
                await page.wait_for_function(
                    """() => document.querySelectorAll("#v8-message-list .v8-msg[data-role='user']").length >= 2""",
                    timeout=15000,
                )
                flows["14_sse_fault_recovery_last_event_id_410_429_5xx_dup_ooo_isolation"] = "PASSED"

                # 10. Logout button (#btn-logout) -> #v8-login-view & scope purge
                await page.locator("#btn-logout").click()
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                assert await page.locator("#v8-shell-view").get_attribute("hidden") is not None
                assert await page.locator("#v8-message-list .v8-msg").count() == 0
                assert await page.locator("#v8-space-list .v8-space-btn").count() == 0
                assert await page.locator("#v8-channel-list .v8-channel-btn").count() == 0
                await page.reload(wait_until="networkidle")
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                assert await page.locator("#v8-message-list .v8-msg").count() == 0
                flows["10_logout_ui_and_scope_purge"] = "PASSED"

                # -----------------------------------------------------------------
                # 15. Auth Revocation (401 purge) & Principal Switch (t1 -> t2)
                #     verifying zero cross-principal state leakage
                # -----------------------------------------------------------------
                # Log in as t1, trigger 401 on SSE stream -> immediate purge to login view
                await page.locator("#v8-login-token").fill(t1["token"])
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)

                from playwright.async_api import Error as PlaywrightError

                sse_401_hit = False

                async def _sse_401(route: Any) -> None:
                    nonlocal sse_401_hit
                    sse_401_hit = True
                    await route.fulfill(status=401, body='{"error":"SESSION_REVOKED"}')

                await page.locator("#v8-space-list .v8-space-btn").first.wait_for(timeout=15000)
                await page.locator("#v8-space-list .v8-space-btn").first.click()
                r8_chan = page.locator("#v8-channel-list .v8-channel-btn", has_text="r8-live")
                await r8_chan.wait_for(timeout=15000)
                await page.route("**/v1/ui/channels/*/stream*", _sse_401)
                if await page.locator("#v8-login-view").is_hidden():
                    try:
                        await r8_chan.click(timeout=3000)
                    except PlaywrightError:
                        # 401 on the already-opening channel stream may purge the channel list
                        # and navigate to #v8-login-view mid-click.
                        if await page.locator("#v8-login-view").is_hidden():
                            raise
                await page.locator("#v8-login-view:not([hidden])").wait_for(timeout=15000)
                assert sse_401_hit, "Expected _sse_401 route handler to be triggered"
                await page.unroute("**/v1/ui/channels/*/stream*")
                assert await page.locator("#v8-message-list .v8-msg").count() == 0
                assert await page.locator("#v8-space-list .v8-space-btn").count() == 0

                # Now log in as completely separate principal t2
                await page.locator("#v8-login-token").fill(t2["token"])
                await page.locator("#btn-login-submit").click()
                await page.locator("#v8-shell-view:not([hidden])").wait_for(timeout=15000)
                # Give initial workspace fetch a moment to settle
                await page.wait_for_timeout(800)
                assert await page.locator("#v8-space-list .v8-space-btn").count() == 0
                assert await page.locator("#v8-message-list .v8-msg").count() == 0
                t2_status = await page.evaluate("JSON.parse(window.__RUST_V8_DIAG__.statusJson())")
                assert t2_status["spaceCount"] == 0
                assert t2_status["personalChatCount"] == 0
                assert t2_status["messageCount"] == 0
                assert t2_status["activeObjectUrlCount"] == 0
                assert t2_status["studioReleaseCount"] == 0
                flows["15_auth_revocation_and_principal_switch_zero_leakage"] = "PASSED"

                assert page_errors == [], f"Uncaught page errors in Rust/WASM Web app: {page_errors}"

                wasm_bytes = wasm_path.read_bytes()
                wasm_raw_bytes = len(wasm_bytes)
                wasm_gzip_bytes = len(gzip.compress(wasm_bytes, compresslevel=9))
                wasm_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
                measured_at = datetime.now(UTC).isoformat()
                env_meta = collect_environment_metadata(chromium_version)

                manifest_flow_ids, manifest_sha256 = load_required_flow_manifest()
                assert manifest_flow_ids == REQUIRED_R8_FLOW_IDS
                ordered_flows = {fid: flows.get(fid, "MISSING") for fid in manifest_flow_ids}
                passed_flow_count = sum(1 for v in ordered_flows.values() if v == "PASSED")
                all_flows_passed = passed_flow_count == len(manifest_flow_ids) and len(page_errors) == 0
                e2e_evidence: dict[str, Any] = {
                    "schemaVersion": "r8-final-web-full-e2e.v1",
                    "measuredAtUtc": measured_at,
                    "environment": {
                        **env_meta,
                        "backend": "PostgreSQL 15 + pgvector + FastAPI + Queue + Runtime Worker + Fake Model Provider",
                        "client": "Rust/WASM client-app-web (Chromium Playwright)",
                        "uiDrivenOnly": True,
                        "directFetchBypassCount": 0,
                    },
                    "wasmArtifact": {
                        "file": "pkg/client_app_web_bg.wasm",
                        "rawBytes": wasm_raw_bytes,
                        "gzipBytes": wasm_gzip_bytes,
                        "sha256": wasm_sha256,
                    },
                    "requiredFlowManifest": {
                        "path": "backend/tests/r8_final_required_flows.json",
                        "sha256": manifest_sha256,
                        "requiredFlowCount": len(manifest_flow_ids),
                    },
                    "requiredFlowIds": list(manifest_flow_ids),
                    "flows": ordered_flows,
                    "passedFlowCount": passed_flow_count,
                    "allFlowsPassed": all_flows_passed,
                    "pageErrorCount": len(page_errors),
                    "verdict": "FORMAL_PASS" if all_flows_passed else "DEGRADED",
                }

                frame_deltas = load_metrics["frameDeltasMs"]
                cold_boot_p95 = _percentile(cold_boot_trials_ms, 95.0)
                frame_p95 = _percentile(frame_deltas, 95.0)
                wasm_gzip_kib = round(wasm_gzip_bytes / 1024.0, 2)
                targets = {
                    "coldBootP95Ms": {
                        "targetMax": 2000.0,
                        "measured": cold_boot_p95,
                        "passed": cold_boot_p95 <= 2000.0,
                    },
                    "highLoadFrameP95Ms": {
                        "formalTargetMaxMs": FORMAL_FRAME_P95_MAX_MS,
                        "ciRegressionGuardMaxMs": CI_REGRESSION_GUARD_FRAME_P95_MAX_MS,
                        "measured": frame_p95,
                        "formalPassed": frame_p95 <= FORMAL_FRAME_P95_MAX_MS,
                        "passed": frame_p95 <= CI_REGRESSION_GUARD_FRAME_P95_MAX_MS,
                    },
                    "wasmGzipKiB": {
                        "targetMax": 1024.0,
                        "measured": wasm_gzip_kib,
                        "passed": wasm_gzip_kib <= 1024.0,
                    },
                    "listenerBindInvocations": {
                        "targetExact": 1,
                        "measured": load_metrics["listenerBindInvocations"],
                        "passed": load_metrics["listenerBindInvocations"] == 1,
                    },
                    "closureForgetCount": {
                        "targetExact": 0,
                        "measured": load_metrics["closureForgetCount"],
                        "passed": load_metrics["closureForgetCount"] == 0,
                    },
                    "domRootRebuilds": {
                        "targetExact": 1,
                        "measured": load_metrics["domRootRebuilds"],
                        "passed": load_metrics["domRootRebuilds"] == 1,
                    },
                }

                perf_evidence: dict[str, Any] = {
                    "schemaVersion": "r8-web-performance.v1",
                    "measuredAtUtc": measured_at,
                    "environment": env_meta,
                    "wasmArtifact": {
                        "file": "pkg/client_app_web_bg.wasm",
                        "rawBytes": wasm_raw_bytes,
                        "gzipBytes": wasm_gzip_bytes,
                        "gzipKiB": wasm_gzip_kib,
                        "sha256": wasm_sha256,
                    },
                    "coldBoot": {
                        "trials": len(cold_boot_trials_ms),
                        "rawMs": cold_boot_trials_ms,
                        "p50Ms": _percentile(cold_boot_trials_ms, 50.0),
                        "p95Ms": cold_boot_p95,
                    },
                    "highLoadFrame": {
                        "scenario": "scroll + Japanese IME composition events + rapid composer input updates",
                        "sampleCount": len(frame_deltas),
                        "p50Ms": _percentile(frame_deltas, 50.0),
                        "p95Ms": frame_p95,
                        "maxMs": max(frame_deltas),
                    },
                    "memory": {
                        "jsHeap": load_metrics["jsHeap"],
                        "wasmLinearMemoryBytes": load_metrics["wasmLinearMemoryBytes"],
                    },
                    "domAndListeners": {
                        "domNodeCount": load_metrics["domNodeCount"],
                        "listenerBindInvocations": load_metrics["listenerBindInvocations"],
                        "closureForgetCount": load_metrics["closureForgetCount"],
                        "domPatchesApplied": load_metrics["domPatchesApplied"],
                        "domRootRebuilds": load_metrics["domRootRebuilds"],
                    },
                    "targets": targets,
                    "allTargetsPassed": all(bool(t["passed"]) for t in targets.values()),
                    "verdictClassification": classify_frame_verdict(
                        frame_p95_ms=frame_p95,
                        functional_checks_passed=(
                            cold_boot_p95 <= 2000.0
                            and wasm_gzip_kib <= 1024.0
                            and load_metrics["listenerBindInvocations"] == 1
                            and load_metrics["closureForgetCount"] == 0
                            and load_metrics["domRootRebuilds"] == 1
                        ),
                    ),
                }
                return e2e_evidence, perf_evidence
            except Exception:
                print("FLOWS_SO_FAR:", flows, flush=True)
                print("API_TRACE:", api_trace[-30:], flush=True)
                print("PAGE_ERRORS:", page_errors, flush=True)
                print("CONSOLE_ERRORS:", console_errors, flush=True)
                with dbs["owner"].conn() as oc:
                    print("DB_TASKS:", oc.execute("SELECT id, status_code FROM agent.tasks").fetchall(), flush=True)
                    print(
                        "DB_MSGS:",
                        oc.execute("SELECT id, role, left(content, 40) FROM agent.ui_messages").fetchall(),
                        flush=True,
                    )
                raise
            finally:
                await browser.close()

    try:
        e2e_evidence, perf_evidence = asyncio.run(_drive())
        assert e2e_evidence["allFlowsPassed"] is True, f"Incomplete flows: {e2e_evidence['flows']}"
        if e2e_out:
            Path(e2e_out).parent.mkdir(parents=True, exist_ok=True)
            Path(e2e_out).write_text(json.dumps(e2e_evidence, indent=2) + "\n", encoding="utf-8")
        if perf_out:
            Path(perf_out).parent.mkdir(parents=True, exist_ok=True)
            Path(perf_out).write_text(json.dumps(perf_evidence, indent=2) + "\n", encoding="utf-8")
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)
        sock.close()
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
