#!/usr/bin/env python3
"""CAMP-D R18-05: Real SearXNG Optional Container Acceptance E2E.

Runs on Docker-enabled CI hosts to verify:
1. Optional profile isolation (core-2g does NOT start SearXNG by default).
2. Secret requirement (compose fails closed when AIAGENT_SEARXNG_SECRET is unset).
3. Real pinned searxng/searxng:2026.12.11-810901eb5 container starts with hardened flags
   (read-only rootfs, cap_drop ALL, no-new-privileges, non-root UID 977, 256m memory cap)
   and passes /healthz.
4. Real UnifiedSearchRouter HTTP JSON search against the live SearXNG container.
5. Private-IP SSRF protection (arbitrary private IPs remain rejected; only explicit allowlist passes).
6. Container restart recovery and memory footprint check.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_DIR = REPO_ROOT / "deploy" / "compose"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    cp = subprocess.run(cmd, env=env, text=True, capture_output=True, check=False)  # noqa: S603
    if check and cp.returncode != 0:
        raise RuntimeError(f"cmd failed ({cp.returncode}): {cmd}\nstdout={cp.stdout}\nstderr={cp.stderr}")
    return cp


def _wait_healthz(url: str, timeout_s: float = 60.0) -> tuple[bool, int]:
    deadline = time.monotonic() + timeout_s
    last_status = 0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3.0) as resp:  # noqa: S310
                last_status = int(resp.status)
                if last_status == 200:
                    return True, last_status
        except Exception:
            pass
        time.sleep(1.0)
    return False, last_status


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="r18-05-searxng-container-e2e.json")
    args = parser.parse_args()

    image = os.environ.get("AIAGENT_SEARXNG_IMAGE", "searxng/searxng:2026.12.11-810901eb5")
    secret = secrets.token_hex(32)
    container_name = f"aiagent-r18-searxng-{secrets.token_hex(4)}"
    host_port = _free_port()
    report: dict[str, Any] = {
        "campaign": "CAMP-D / R18-05",
        "image": image,
        "checks": {},
    }

    # 1. Verify core-2g does NOT include searxng by default
    p_core = _run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_DIR / "compose.yaml"),
            "-f",
            str(COMPOSE_DIR / "compose.core-2g.yaml"),
            "config",
            "--services",
        ]
    )
    core_services = [ln.strip() for ln in p_core.stdout.splitlines() if ln.strip()]
    assert "searxng" not in core_services, f"searxng must not be in default core-2g services: {core_services}"
    report["checks"]["core_2g_unaffected"] = True

    # 2. Verify compose.searxng.yaml fails closed without AIAGENT_SEARXNG_SECRET and passes with it
    env_no_secret = {k: v for k, v in os.environ.items() if k != "AIAGENT_SEARXNG_SECRET"}
    p_fail = _run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_DIR / "compose.yaml"),
            "-f",
            str(COMPOSE_DIR / "compose.searxng.yaml"),
            "--profile",
            "search-searxng",
            "config",
            "--quiet",
        ],
        env=env_no_secret,
        check=False,
    )
    assert p_fail.returncode != 0, "compose.searxng.yaml must fail when AIAGENT_SEARXNG_SECRET is unset"

    env_with_secret = {**os.environ, "AIAGENT_SEARXNG_SECRET": secret}
    _run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_DIR / "compose.yaml"),
            "-f",
            str(COMPOSE_DIR / "compose.searxng.yaml"),
            "--profile",
            "search-searxng",
            "config",
            "--quiet",
        ],
        env=env_with_secret,
    )
    report["checks"]["compose_secret_required"] = True

    # 3. Verify explicit SearXNG allowlist does NOT loosen arbitrary private-IP SSRF protection
    from aiagent_gateways.search_router import (
        ProviderConfig,
        QuotaConfig,
        SearchRequest,
        UnifiedSearchRouter,
        is_explicit_searxng_service_url,
    )

    os.environ.setdefault("AIAGENT_PROFILE", "test")
    os.environ["AIAGENT_SEARXNG_INTERNAL_HOST"] = "searxng:8080"
    assert is_explicit_searxng_service_url("http://searxng:8080/search") is True
    assert is_explicit_searxng_service_url("http://127.0.0.1:5432/search") is False
    assert is_explicit_searxng_service_url("http://169.254.169.254/latest/meta-data/") is False
    assert is_explicit_searxng_service_url("http://10.0.0.1:8080/search") is False
    report["checks"]["private_ip_ssrf_blocked"] = True

    # 4. Launch real pinned SearXNG container with hardened runtime flags
    settings_path = COMPOSE_DIR / "searxng" / "settings.yml"
    try:
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container_name,
                "--read-only",
                "--user",
                "977:977",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "256m",
                "--pids-limit",
                "128",
                "--tmpfs",
                "/tmp:size=32m,mode=1777",  # noqa: S108
                "--tmpfs",
                "/var/cache/searxng:size=32m,mode=1777",
                "-e",
                "SEARXNG_SETTINGS_PATH=/etc/searxng/settings.yml",
                "-e",
                f"SEARXNG_SECRET={secret}",
                "-e",
                "SEARXNG_LIMITER=false",
                "-e",
                f"SEARXNG_BASE_URL=http://127.0.0.1:{host_port}/",
                "-v",
                f"{settings_path}:/etc/searxng/settings.yml:ro",
                "-p",
                f"127.0.0.1:{host_port}:8080",
                image,
            ]
        )
        ok_hz, hz_status = _wait_healthz(f"http://127.0.0.1:{host_port}/healthz", timeout_s=60.0)
        if not ok_hz:
            logs = _run(["docker", "logs", container_name], check=False)
            raise RuntimeError(f"SearXNG /healthz failed (last_status={hz_status})\nlogs={logs.stdout}\n{logs.stderr}")
        report["checks"]["healthz_initial"] = {"ok": True, "status": hz_status}

        # 5. Execute real UnifiedSearchRouter query against the live SearXNG container
        router = UnifiedSearchRouter(
            providers=[
                ProviderConfig(
                    provider_id="searxng_live_ci",
                    kind="searxng",
                    endpoint_url=f"http://127.0.0.1:{host_port}/search",
                    cost_per_request_usd=0.0,
                    quota=QuotaConfig(daily_limit=100, per_minute_limit=30),
                )
            ],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            require_proxy=False,
        )
        search_res = asyncio.run(router.search(SearchRequest(query="python", result_count=3)))
        results = search_res.get("results") if isinstance(search_res, dict) else getattr(search_res, "results", None)
        provider_used = (
            search_res.get("provider") if isinstance(search_res, dict) else getattr(search_res, "provider_used", None)
        )
        assert results is not None, f"unexpected search_res: {search_res!r}"
        report["checks"]["gateway_router_live_search"] = {
            "ok": True,
            "result_count": len(results),
            "provider_used": provider_used,
        }

        # 6. Restart container and re-verify healthz + memory usage
        _run(["docker", "restart", container_name])
        ok_hz2, hz_status2 = _wait_healthz(f"http://127.0.0.1:{host_port}/healthz", timeout_s=60.0)
        assert ok_hz2, f"SearXNG /healthz after restart failed (last_status={hz_status2})"
        stats = _run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container_name])
        report["checks"]["restart_recovery"] = {
            "ok": True,
            "status": hz_status2,
            "mem_usage": stats.stdout.strip(),
        }
        report["passed"] = True
    finally:
        _run(["docker", "rm", "-f", container_name], check=False)

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
