"""Unit tests for the consolidated 4-container backend (`app_supervisor`, `tcpforward`, and Compose layout)."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_core.app_supervisor import (
    AppSupervisor,
    ChildSpec,
    build_child_specs,
    run_startup_migrations,
)
from aiagent_core.tcpforward import _split_host_port, start_forwarder

REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_compose_yaml(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8").replace("!override ", "").replace("!reset ", "")
    data = yaml.safe_load(raw)
    assert isinstance(data, dict)
    return data


def test_build_child_specs_non_colliding_health_ports_and_env_scoping() -> None:
    base_env = {
        "AIAGENT_API_PORT": "8080",
        "AIAGENT_MIGRATE_DSN_FILE": "/run/secrets/migrate_dsn",
        "AIAGENT_LOGIN_PASSWORDS_FILE": "/run/secrets/login_passwords",
        "AIAGENT_SENTINEL_ENDPOINT": "tcp:sentinel:7100",
        "AIAGENT_API_SENTINEL_RPC_KEY_FILE": "/run/secrets/api_sentinel_rpc_key",
        "AIAGENT_ANTHROPIC_API_KEY_FILE": "/run/secrets/anthropic_api_key",
        "AIAGENT_SANDBOX_GRANT_KEY_FILE": "/run/secrets/sandbox_grant_key",
        "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE": "/run/secrets/api_device_rpc_key",
        "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE": "/run/secrets/tool_device_rpc_key",
        "AIAGENT_RELAY_DSN_FILE": "/run/secrets/relay_dsn",
    }
    specs = build_child_specs(base_env)
    by_name = {s.name: s for s in specs}
    assert list(by_name.keys()) == ["model-gateway", "tool-gateway", "api", "relay", "runtime"]
    assert by_name["model-gateway"].stage == 1
    assert by_name["tool-gateway"].stage == 1
    assert by_name["api"].stage == 2
    assert by_name["relay"].stage == 2
    assert by_name["runtime"].stage == 2

    # All ready_url ports must be distinct (no collision on 9100).
    ports = [s.ready_url.rsplit(":", 1)[1].split("/", 1)[0] for s in specs]
    assert len(set(ports)) == 5
    assert "9100" not in ports

    # Verify per-child env scoping via AppSupervisor._build_child_env.
    sup = AppSupervisor(specs=specs, base_env=base_env)
    relay_env = sup._build_child_env(by_name["relay"])
    api_env = sup._build_child_env(by_name["api"])
    tool_env = sup._build_child_env(by_name["tool-gateway"])
    model_env = sup._build_child_env(by_name["model-gateway"])

    # No long-running child inherits migrate credentials or raw dual device-gateway vars.
    for env_map in (relay_env, api_env, tool_env, model_env):
        assert "AIAGENT_MIGRATE_DSN_FILE" not in env_map
        assert "AIAGENT_LOGIN_PASSWORDS_FILE" not in env_map
        assert "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE" not in env_map
        assert "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE" not in env_map
        assert env_map["PYTHONUNBUFFERED"] == "1"

    # Relay must NOT inherit api's sentinel RPC key or endpoint (prevents caller/key mismatch).
    assert "AIAGENT_API_SENTINEL_RPC_KEY_FILE" not in relay_env
    assert "AIAGENT_SENTINEL_ENDPOINT" not in relay_env
    assert "AIAGENT_ANTHROPIC_API_KEY_FILE" not in relay_env
    assert relay_env["AIAGENT_RELAY_DSN_FILE"] == "/run/secrets/relay_dsn"

    # Caller-scoped device-gateway RPC key mapping.
    assert api_env["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] == "/run/secrets/api_device_rpc_key"
    assert tool_env["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] == "/run/secrets/tool_device_rpc_key"
    assert "AIAGENT_ANTHROPIC_API_KEY_FILE" not in api_env
    assert "AIAGENT_SANDBOX_GRANT_KEY_FILE" not in api_env
    assert model_env["AIAGENT_ANTHROPIC_API_KEY_FILE"] == "/run/secrets/anthropic_api_key"
    assert tool_env["AIAGENT_SANDBOX_GRANT_KEY_FILE"] == "/run/secrets/sandbox_grant_key"


@pytest.mark.asyncio
async def test_run_startup_migrations_honors_passed_env_skip() -> None:
    # Must read AIAGENT_SKIP_MIGRATE from the passed env dict without touching os.environ.
    await run_startup_migrations({"AIAGENT_SKIP_MIGRATE": "1"})


@pytest.mark.asyncio
async def test_app_supervisor_staged_startup_aggregate_health_and_graceful_shutdown() -> None:
    p1 = _free_port()
    p2 = _free_port()
    sup_port = _free_port()

    http_child = (
        "import http.server, json, signal, sys\n"
        "port = int(sys.argv[1])\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "  def do_GET(self):\n"
        "    body = json.dumps({'ready': True}).encode()\n"
        "    self.send_response(200)\n"
        "    self.send_header('content-type', 'application/json')\n"
        "    self.send_header('content-length', str(len(body)))\n"
        "    self.end_headers()\n"
        "    self.wfile.write(body)\n"
        "  def log_message(self, *a): pass\n"
        "srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
        "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
        "srv.serve_forever()\n"
    )
    specs = (
        ChildSpec(
            name="gw",
            cmd=(sys.executable, "-c", http_child, str(p1)),
            ready_url=f"http://127.0.0.1:{p1}/readyz",
            stage=1,
        ),
        ChildSpec(
            name="api",
            cmd=(sys.executable, "-c", http_child, str(p2)),
            ready_url=f"http://127.0.0.1:{p2}/readyz",
            stage=2,
        ),
    )

    sup = AppSupervisor(
        specs=specs, health_host="127.0.0.1", health_port=sup_port, gateway_ready_timeout_s=10.0, stop_grace_s=5.0
    )
    run_task = asyncio.create_task(sup.run(run_migrations=False))

    try:

        def _fetch_json(url: str) -> tuple[int, dict[str, Any]]:
            with urllib.request.urlopen(url, timeout=2) as r:
                return r.status, json.loads(r.read().decode())

        def _fetch_head(url: str) -> tuple[int, bytes]:
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=2) as r:
                return r.status, r.read()

        # Poll supervisor /readyz?v=1 (verifies query-string stripping) until 200.
        ready_body: dict[str, Any] = {}
        for _ in range(50):
            try:
                status, body = await asyncio.to_thread(_fetch_json, f"http://127.0.0.1:{sup_port}/readyz?v=1")
                if status == 200:
                    ready_body = body
                    break
            except Exception:
                await asyncio.sleep(0.1)
        assert ready_body.get("ready") is True
        assert ready_body.get("checks") == {"gw": "ok", "api": "ok"}

        hz_status, hz = await asyncio.to_thread(_fetch_json, f"http://127.0.0.1:{sup_port}/healthz")
        assert hz_status == 200
        assert hz["status"] == "alive"

        head_status, head_body = await asyncio.to_thread(_fetch_head, f"http://127.0.0.1:{sup_port}/healthz")
        assert head_status == 200
        assert head_body == b""
    finally:
        sup.stopping.set()
        rc = await asyncio.wait_for(run_task, timeout=10.0)
    assert rc == 0


@pytest.mark.asyncio
async def test_app_supervisor_exits_nonzero_on_stage1_or_stage2_crash() -> None:
    sup_port = _free_port()
    specs_s1 = (
        ChildSpec(
            name="gw",
            cmd=(sys.executable, "-c", "import sys; sys.exit(17)"),
            ready_url="http://127.0.0.1:1/readyz",
            stage=1,
        ),
    )
    sup_s1 = AppSupervisor(
        specs=specs_s1, health_host="127.0.0.1", health_port=sup_port, gateway_ready_timeout_s=5.0, stop_grace_s=3.0
    )
    rc_s1 = await asyncio.wait_for(sup_s1.run(run_migrations=False), timeout=10.0)
    assert rc_s1 == 1

    p1 = _free_port()
    sup_port2 = _free_port()
    http_child = (
        "import http.server, signal, sys\n"
        "port = int(sys.argv[1])\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "  def do_GET(self):\n"
        "    self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
        "  def log_message(self, *a): pass\n"
        "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
        "http.server.ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()\n"
    )
    crashing_child = "import sys, time; time.sleep(0.15); sys.exit(42)"
    specs_s2 = (
        ChildSpec(
            name="gw",
            cmd=(sys.executable, "-c", http_child, str(p1)),
            ready_url=f"http://127.0.0.1:{p1}/readyz",
            stage=1,
        ),
        ChildSpec(
            name="crasher", cmd=(sys.executable, "-c", crashing_child), ready_url="http://127.0.0.1:1/readyz", stage=2
        ),
    )
    sup_s2 = AppSupervisor(
        specs=specs_s2, health_host="127.0.0.1", health_port=sup_port2, gateway_ready_timeout_s=10.0, stop_grace_s=5.0
    )
    rc_s2 = await asyncio.wait_for(sup_s2.run(run_migrations=False), timeout=10.0)
    assert rc_s2 == 42


def test_tcpforward_split_host_port_ipv4_and_ipv6() -> None:
    assert _split_host_port("0.0.0.0:8080") == ("0.0.0.0", 8080)
    assert _split_host_port("[::1]:8080") == ("::1", 8080)
    assert _split_host_port("app:8080") == ("app", 8080)


@pytest.mark.asyncio
async def test_tcpforward_start_forwarder_roundtrip_and_bounded_shutdown() -> None:
    backend_port = _free_port()
    front_port = _free_port()

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()

    backend = await asyncio.start_server(echo, "127.0.0.1", backend_port)
    fwd = await start_forwarder(f"127.0.0.1:{front_port}", f"127.0.0.1:{backend_port}", max_conns=8, idle_timeout_s=5.0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", front_port)
        w.write(b"ping")
        await w.drain()
        w.write_eof()
        resp = await r.read(1024)
        w.close()
        assert resp == b"ECHO:ping"
    finally:
        fwd.close()
        await asyncio.wait_for(fwd.wait_closed(drain_timeout_s=2.0), timeout=4.0)
        backend.close()
        await backend.wait_closed()


def test_consolidated_4_container_compose_invariants() -> None:
    prod = _load_compose_yaml(REPO_ROOT / "deploy" / "compose" / "compose.yaml")
    assert set(prod["services"].keys()) == {"postgres", "sentinel", "app", "cell"}
    assert prod["services"]["app"].get("init") is True
    # `app` is strictly on internal networks (zero direct egress).
    assert set(prod["services"]["app"]["networks"]) == {"db", "rpc", "sandbox-rpc"}
    for net in ("db", "rpc", "sandbox-rpc"):
        assert prod["networks"][net]["internal"] is True
    # Only `sentinel` is on `egress`.
    egress_svcs = [name for name, cfg in prod["services"].items() if "egress" in cfg.get("networks", [])]
    assert egress_svcs == ["sentinel"]
    # `app` never mounts sentinel_permit_key or pg_superuser_password.
    app_secrets = set(prod["services"]["app"]["secrets"])
    assert "sentinel_permit_key" not in app_secrets
    assert "pg_superuser_password" not in app_secrets
    assert "attestation_signing_key" not in app_secrets

    # Quickstart matches the exact same 4 long-running containers (+ one-shot init).
    qs = _load_compose_yaml(REPO_ROOT / "deploy" / "compose" / "compose.quickstart.yaml")
    assert set(qs["services"].keys()) == {"init", "postgres", "sentinel", "app", "cell"}
    assert qs["services"]["app"].get("init") is True
    assert qs["services"]["init"]["restart"] == "no"
    assert set(qs["services"]["app"]["networks"]) == {"db", "rpc", "sandbox-rpc"}
    qs_egress = [name for name, cfg in qs["services"].items() if "egress" in cfg.get("networks", [])]
    assert qs_egress == ["sentinel"]
