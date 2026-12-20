"""Consolidated single-container supervisor for the backend control plane (`app`).

Runs idempotent startup migrations, launches internal gateways (`model-gateway`,
`tool-gateway`) and waits for their readiness, then launches `api`, `relay`, and
`runtime` as managed child processes inside one container. Exposes an aggregated
`/healthz` and `/readyz` endpoint and propagates SIGTERM/SIGINT for clean drains.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .logging import setup

log = logging.getLogger("aiagent.app_supervisor")

_TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class ChildSpec:
    name: str
    cmd: tuple[str, ...]
    ready_url: str
    extra_env: dict[str, str] = field(default_factory=dict)
    stage: int = 2  # 1 = gateways (started & waited on first), 2 = api/relay/runtime


def _env_truthy(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def build_child_specs(env: dict[str, str] | None = None) -> tuple[ChildSpec, ...]:
    """Return the ordered child service specs for the consolidated `app` container."""
    e = os.environ if env is None else env
    py = sys.executable
    api_port = int(e.get("AIAGENT_API_PORT", "8080") or "8080")
    model_health_port = int(e.get("AIAGENT_MODEL_GATEWAY_HEALTH_PORT", "9101") or "9101")
    tool_health_port = int(e.get("AIAGENT_TOOL_GATEWAY_HEALTH_PORT", "9102") or "9102")
    runtime_health_port = int(e.get("AIAGENT_RUNTIME_HEALTH_PORT", "9104") or "9104")
    relay_health_port = int(e.get("AIAGENT_RELAY_HEALTH_PORT", "9105") or "9105")

    tool_extra: dict[str, str] = {
        "AIAGENT_HEALTH_HOST": "127.0.0.1",
        "AIAGENT_HEALTH_PORT": str(tool_health_port),
    }
    if e.get("AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE"):
        tool_extra["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] = e["AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE"]

    api_extra: dict[str, str] = {}
    if e.get("AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE"):
        api_extra["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] = e["AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE"]

    return (
        ChildSpec(
            name="model-gateway",
            cmd=(py, "-m", "aiagent_gateways.servers", "model"),
            ready_url=f"http://127.0.0.1:{model_health_port}/readyz",
            extra_env={
                "AIAGENT_HEALTH_HOST": "127.0.0.1",
                "AIAGENT_HEALTH_PORT": str(model_health_port),
            },
            stage=1,
        ),
        ChildSpec(
            name="tool-gateway",
            cmd=(py, "-m", "aiagent_gateways.servers", "tool"),
            ready_url=f"http://127.0.0.1:{tool_health_port}/readyz",
            extra_env=tool_extra,
            stage=1,
        ),
        ChildSpec(
            name="api",
            cmd=(py, "-m", "aiagent_api.app"),
            ready_url=f"http://127.0.0.1:{api_port}/readyz",
            extra_env=api_extra,
            stage=2,
        ),
        ChildSpec(
            name="relay",
            cmd=(py, "-m", "aiagent_core.relay_main"),
            ready_url=f"http://127.0.0.1:{relay_health_port}/readyz",
            extra_env={
                "AIAGENT_HEALTH_HOST": "127.0.0.1",
                "AIAGENT_HEALTH_PORT": str(relay_health_port),
            },
            stage=2,
        ),
        ChildSpec(
            name="runtime",
            cmd=(py, "-m", "aiagent_runtime.worker"),
            ready_url=f"http://127.0.0.1:{runtime_health_port}/readyz",
            extra_env={
                "AIAGENT_HEALTH_HOST": "127.0.0.1",
                "AIAGENT_HEALTH_PORT": str(runtime_health_port),
            },
            stage=2,
        ),
    )


def _probe_http_ready(url: str, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status == 200:
                return True, "ok"
            return False, f"http_{resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"http_{exc.code}"
    except Exception as exc:
        return False, type(exc).__name__


async def run_startup_migrations(env: dict[str, str] | None = None) -> None:
    """Run idempotent schema migrations, per-role login setup, and tombstone init."""
    e = dict(os.environ if env is None else env)
    if _env_truthy("AIAGENT_SKIP_MIGRATE", False):
        log.info("skipping startup migrations (AIAGENT_SKIP_MIGRATE set)")
        return

    py = sys.executable
    steps: list[tuple[str, tuple[str, ...]]] = [
        ("migrate-up", (py, "-m", "aiagent_core.migrate", "up")),
        ("admin-logins", (py, "-m", "aiagent_core.admin", "logins")),
    ]

    mem_log = e.get("AIAGENT_MEMORY_TOMBSTONE_LOG", "").strip()
    if mem_log and not Path(mem_log).is_file():
        steps.append(("memory-tombstone-init", (py, "-m", "aiagent_core.admin", "memory-tombstone-init")))

    erasure_log = e.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip()
    if erasure_log and not (Path(erasure_log).is_file() or Path(f"{erasure_log}.head").is_file()):
        steps.append(("erasure-tombstone-init", (py, "-m", "aiagent_core.admin", "erasure-tombstone-init")))

    for label, cmd in steps:
        log.info("running startup step", extra={"fields": {"step": label}})
        proc = await asyncio.create_subprocess_exec(*cmd, env=e)
        rc = await proc.wait()
        if rc != 0:
            raise RuntimeError(f"startup step {label!r} failed with exit code {rc}")
        log.info("startup step completed", extra={"fields": {"step": label}})


class AppSupervisor:
    """Supervises all backend control-plane Python services inside one container."""

    def __init__(
        self,
        specs: tuple[ChildSpec, ...] | None = None,
        *,
        health_host: str | None = None,
        health_port: int | None = None,
        gateway_ready_timeout_s: float | None = None,
        stop_grace_s: float | None = None,
        base_env: dict[str, str] | None = None,
    ) -> None:
        self.base_env = dict(os.environ if base_env is None else base_env)
        self.specs = specs if specs is not None else build_child_specs(self.base_env)
        self.health_host = health_host if health_host is not None else self.base_env.get("AIAGENT_HEALTH_HOST", "0.0.0.0")
        self.health_port = (
            health_port if health_port is not None else _env_int("AIAGENT_HEALTH_PORT", 9100)
        )
        self.gateway_ready_timeout_s = (
            gateway_ready_timeout_s
            if gateway_ready_timeout_s is not None
            else _env_float("AIAGENT_SUPERVISOR_GATEWAY_READY_TIMEOUT_S", 60.0)
        )
        self.stop_grace_s = (
            stop_grace_s
            if stop_grace_s is not None
            else _env_float("AIAGENT_SUPERVISOR_STOP_GRACE_S", 25.0)
        )
        self.procs: dict[str, asyncio.subprocess.Process] = {}
        self.stopping = asyncio.Event()
        self._health_server: asyncio.base_events.Server | None = None

    async def _spawn(self, spec: ChildSpec) -> asyncio.subprocess.Process:
        child_env = dict(self.base_env)
        child_env.update(spec.extra_env)
        log.info("starting child service", extra={"fields": {"service": spec.name}})
        proc = await asyncio.create_subprocess_exec(*spec.cmd, env=child_env)
        self.procs[spec.name] = proc
        return proc

    async def _wait_stage_ready(self, stage_specs: list[ChildSpec]) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.gateway_ready_timeout_s
        pending = {s.name: s for s in stage_specs}
        while pending:
            if self.stopping.is_set():
                return
            for name, spec in list(pending.items()):
                proc = self.procs.get(name)
                if proc is None or proc.returncode is not None:
                    rc = proc.returncode if proc is not None else -1
                    raise RuntimeError(f"service {name!r} exited before becoming ready (rc={rc})")
                ok, _ = await asyncio.to_thread(_probe_http_ready, spec.ready_url, 2.0)
                if ok:
                    log.info("child service ready", extra={"fields": {"service": name}})
                    pending.pop(name, None)
            if pending:
                if loop.time() >= deadline:
                    raise TimeoutError(
                        f"timed out after {self.gateway_ready_timeout_s:.1f}s waiting for {sorted(pending)}"
                    )
                await asyncio.sleep(0.5)

    async def check_ready(self) -> tuple[bool, dict[str, str]]:
        if self.stopping.is_set():
            return False, {"supervisor": "draining"}

        async def _check_one(spec: ChildSpec) -> tuple[str, bool, str]:
            proc = self.procs.get(spec.name)
            if proc is None:
                return spec.name, False, "not_started"
            if proc.returncode is not None:
                return spec.name, False, f"exited_{proc.returncode}"
            ok, why = await asyncio.to_thread(_probe_http_ready, spec.ready_url, 3.0)
            return spec.name, ok, why

        results = await asyncio.gather(*(_check_one(s) for s in self.specs))
        detail = {name: why for name, _, why in results}
        all_ok = all(ok for _, ok, _ in results)
        return all_ok, detail

    def check_alive(self) -> tuple[bool, dict[str, str]]:
        if self.stopping.is_set():
            return False, {"supervisor": "draining"}
        detail: dict[str, str] = {}
        all_ok = True
        for spec in self.specs:
            proc = self.procs.get(spec.name)
            if proc is None:
                detail[spec.name] = "not_started"
                all_ok = False
            elif proc.returncode is not None:
                detail[spec.name] = f"exited_{proc.returncode}"
                all_ok = False
            else:
                detail[spec.name] = "running"
        return all_ok, detail

    async def start_health_server(self) -> None:
        if not self.health_port:
            return

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                line = (await asyncio.wait_for(reader.readline(), timeout=5)).decode("latin-1")
                path = line.split(" ")[1] if " " in line else "/"
                code: int
                body: dict[str, object]
                if path == "/healthz":
                    ok, detail = self.check_alive()
                    code, body = (200 if ok else 503), {"status": "alive" if ok else "degraded", "services": detail}
                elif path == "/readyz":
                    ok, detail = await self.check_ready()
                    code, body = (200 if ok else 503), {"ready": ok, "checks": detail}
                else:
                    code, body = 404, {"error": "not found"}
                data = json.dumps(body).encode()
                writer.write(
                    f"HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {len(data)}\r\n"
                    "connection: close\r\n\r\n".encode()
                    + data
                )
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        self._health_server = await asyncio.start_server(handle, self.health_host, self.health_port)

    async def stop_health_server(self) -> None:
        if self._health_server is not None:
            self._health_server.close()
            with contextlib.suppress(Exception):
                await self._health_server.wait_closed()
            self._health_server = None

    async def _terminate_group(self, names: list[str], timeout_s: float) -> None:
        active = [
            (name, self.procs[name])
            for name in names
            if name in self.procs and self.procs[name].returncode is None
        ]
        if not active:
            return
        for name, proc in active:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
                log.info("sent SIGTERM to child", extra={"fields": {"service": name}})
        try:
            await asyncio.wait_for(
                asyncio.gather(*(proc.wait() for _, proc in active), return_exceptions=True),
                timeout=max(1.0, timeout_s),
            )
        except TimeoutError:
            for name, proc in active:
                if proc.returncode is None:
                    log.warning("child did not exit in time; sending SIGKILL", extra={"fields": {"service": name}})
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
            await asyncio.gather(*(proc.wait() for _, proc in active), return_exceptions=True)

    async def shutdown(self) -> None:
        self.stopping.set()
        await self.stop_health_server()
        # Drain stage 2 (api, relay, runtime) before stage 1 (tool-gateway, model-gateway).
        stage2 = [s.name for s in self.specs if s.stage >= 2]
        stage1 = [s.name for s in self.specs if s.stage < 2]
        await self._terminate_group(stage2, self.stop_grace_s * 0.6)
        await self._terminate_group(stage1, self.stop_grace_s * 0.4)

    async def run(self, *, run_migrations: bool = True) -> int:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, self.stopping.set)

        exit_code = 0
        try:
            if run_migrations:
                await run_startup_migrations(self.base_env)
            if self.stopping.is_set():
                return 0

            await self.start_health_server()

            stage1 = [s for s in self.specs if s.stage == 1]
            stage2 = [s for s in self.specs if s.stage != 1]

            for spec in stage1:
                await self._spawn(spec)
            if stage1:
                await self._wait_stage_ready(stage1)

            if self.stopping.is_set():
                return 0

            for spec in stage2:
                await self._spawn(spec)

            waiters: dict[asyncio.Task[int], str] = {
                asyncio.create_task(proc.wait()): name for name, proc in self.procs.items()
            }
            stop_task = asyncio.create_task(self.stopping.wait())
            all_tasks: set[asyncio.Task[object]] = {*waiters.keys(), stop_task}  # type: ignore[arg-type]

            done, pending = await asyncio.wait(all_tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(*pending, return_exceptions=True)

            if not self.stopping.is_set():
                for t in done:
                    if t in waiters:
                        dead_name = waiters[t]  # type: ignore[index]
                        rc = t.result()
                        log.error(
                            "managed child exited unexpectedly; shutting down container",
                            extra={"fields": {"service": dead_name, "returncode": rc}},
                        )
                        exit_code = rc if isinstance(rc, int) and rc != 0 else 1
        except Exception as exc:
            log.error("supervisor startup failed", extra={"fields": {"error": str(exc)}})
            exit_code = 1
        finally:
            await self.shutdown()
        return exit_code


def main() -> None:
    setup("app_supervisor")
    rc = asyncio.run(AppSupervisor().run())
    sys.exit(rc)


if __name__ == "__main__":
    main()
