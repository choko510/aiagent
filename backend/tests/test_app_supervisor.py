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
from aiagent_core.app_supervisor import AppSupervisor, ChildSpec, build_child_specs
from aiagent_core.tcpforward import start_forwarder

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


def test_build_child_specs_non_colliding_health_ports_and_device_keys() -> None:
    specs = build_child_specs(
        {
            "AIAGENT_API_PORT": "8080",
            "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE": "/run/secrets/api_device_rpc_key",
            "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE": "/run/secrets/tool_device_rpc_key",
        }
    )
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

    # Per-child device-gateway caller-scoped RPC key mapping.
    assert by_name["api"].extra_env["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] == "/run/secrets/api_device_rpc_key"
    assert by_name["tool-gateway"].extra_env["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] == "/run/secrets/tool_device_rpc_key"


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
        ChildSpec(name="gw", cmd=(sys.executable, "-c", http_child, str(p1)), ready_url=f"http://127.0.0.1:{p1}/readyz", stage=1),
        ChildSpec(name="api", cmd=(sys.executable, "-c", http_child, str(p2)), ready_url=f"http://127.0.0.1:{p2}/readyz", stage=2),
    )

    sup = AppSupervisor(specs=specs, health_host="127.0.0.1", health_port=sup_port, gateway_ready_timeout_s=10.0, stop_grace_s=5.0)
    run_task = asyncio.create_task(sup.run(run_migrations=False))

    try:
        def _fetch_json(url: str) -> tuple[int, dict[str, Any]]:
            with urllib.request.urlopen(url, timeout=2) as r:
                return r.status, json.loads(r.read().decode())

        # Poll supervisor /readyz until 200.
        ready_body: dict[str, Any] = {}
        for _ in range(50):
            try:
                status, body = await asyncio.to_thread(_fetch_json, f"http://127.0.0.1:{sup_port}/readyz")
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
    finally:
        sup.stopping.set()
        rc = await asyncio.wait_for(run_task, timeout=10.0)
    assert rc == 0


@pytest.mark.asyncio
async def test_app_supervisor_exits_nonzero_on_child_crash() -> None:
    p1 = _free_port()
    sup_port = _free_port()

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
    crashing_child = "import sys, time; time.sleep(0.2); sys.exit(42)"

    specs = (
        ChildSpec(name="gw", cmd=(sys.executable, "-c", http_child, str(p1)), ready_url=f"http://127.0.0.1:{p1}/readyz", stage=1),
        ChildSpec(name="crasher", cmd=(sys.executable, "-c", crashing_child), ready_url="http://127.0.0.1:1/readyz", stage=2),
    )

    sup = AppSupervisor(specs=specs, health_host="127.0.0.1", health_port=sup_port, gateway_ready_timeout_s=10.0, stop_grace_s=5.0)
    rc = await asyncio.wait_for(sup.run(run_migrations=False), timeout=10.0)
    assert rc == 42


@pytest.mark.asyncio
async def test_tcpforward_start_forwarder_roundtrip() -> None:
    backend_port = _free_port()
    front_port = _free_port()

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(1024)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()

    backend = await asyncio.start_server(echo, "127.0.0.1", backend_port)
    fwd = await start_forwarder(f"127.0.0.1:{front_port}", f"127.0.0.1:{backend_port}")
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
        await fwd.wait_closed()
        backend.close()
        await backend.wait_closed()


def test_consolidated_4_container_compose_invariants() -> None:
    prod = _load_compose_yaml(REPO_ROOT / "deploy" / "compose" / "compose.yaml")
    assert set(prod["services"].keys()) == {"postgres", "sentinel", "app", "cell"}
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
    assert qs["services"]["init"]["restart"] == "no"
    assert set(qs["services"]["app"]["networks"]) == {"db", "rpc", "sandbox-rpc"}
    qs_egress = [name for name, cfg in qs["services"].items() if "egress" in cfg.get("networks", [])]
    assert qs_egress == ["sentinel"]
