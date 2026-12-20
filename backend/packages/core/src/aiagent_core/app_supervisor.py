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
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .logging import setup

log = logging.getLogger("aiagent.app_supervisor")

_TRUTHY = frozenset({"1", "true", "yes", "on"})

# Sensitive env vars stripped from ALL long-running child processes (used only by startup migrations
# or mapped to AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE for the specific service that owns it).
_COMMON_STRIP_ENV: frozenset[str] = frozenset(
    {
        "AIAGENT_MIGRATE_DSN_FILE",
        "AIAGENT_LOGIN_PASSWORDS_FILE",
        "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE",
        "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE",
    }
)

_PROVIDER_KEY_ENVS: frozenset[str] = frozenset(
    {
        "AIAGENT_ANTHROPIC_API_KEY_FILE",
        "AIAGENT_OPENAI_API_KEY_FILE",
        "AIAGENT_GEMINI_API_KEY_FILE",
        "AIAGENT_OPENROUTER_API_KEY_FILE",
        "AIAGENT_ANTHROPIC_API_KEY",
        "AIAGENT_OPENAI_API_KEY",
        "AIAGENT_GEMINI_API_KEY",
        "AIAGENT_OPENROUTER_API_KEY",
    }
)

_SANDBOX_AND_DEVICE_SIGNING_ENVS: frozenset[str] = frozenset(
    {
        "AIAGENT_SANDBOX_RPC_KEY_FILE",
        "AIAGENT_SANDBOX_GRANT_KEY_FILE",
        "AIAGENT_PREVIEW_CAPABILITY_KEY_FILE",
        "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE",
    }
)


@dataclass(frozen=True)
class ChildSpec:
    name: str
    cmd: tuple[str, ...]
    ready_url: str
    extra_env: dict[str, str] = field(default_factory=dict)
    strip_env: frozenset[str] = field(default_factory=frozenset)
    stage: int = 2  # 1 = gateways (started & waited on first), 2 = api/relay/runtime


def _env_truthy(name: str, default: bool = False, env: Mapping[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    raw = src.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY


def _env_float(name: str, default: float, env: Mapping[str, str] | None = None) -> float:
    src = os.environ if env is None else env
    raw = src.get(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int, env: Mapping[str, str] | None = None) -> int:
    src = os.environ if env is None else env
    raw = src.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def build_child_specs(env: Mapping[str, str] | None = None) -> tuple[ChildSpec, ...]:
    """Return the ordered child service specs for the consolidated `app` container."""
    e = os.environ if env is None else env
    py = sys.executable
    api_port = _env_int("AIAGENT_API_PORT", 8080, e)
    model_health_port = _env_int("AIAGENT_MODEL_GATEWAY_HEALTH_PORT", 9101, e)
    tool_health_port = _env_int("AIAGENT_TOOL_GATEWAY_HEALTH_PORT", 9102, e)
    runtime_health_port = _env_int("AIAGENT_RUNTIME_HEALTH_PORT", 9104, e)
    relay_health_port = _env_int("AIAGENT_RELAY_HEALTH_PORT", 9105, e)

    stage1_drain = e.get("AIAGENT_STAGE1_DRAIN_S", "4")
    stage2_drain = e.get("AIAGENT_STAGE2_DRAIN_S", "12")

    tool_extra: dict[str, str] = {
        "AIAGENT_HEALTH_HOST": "127.0.0.1",
        "AIAGENT_HEALTH_PORT": str(tool_health_port),
        "AIAGENT_DRAIN_S": stage1_drain,
    }
    if e.get("AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE"):
        tool_extra["AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE"] = e["AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE"]

    api_extra: dict[str, str] = {
        "AIAGENT_DRAIN_S": stage2_drain,
    }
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
                "AIAGENT_DRAIN_S": stage1_drain,
            },
            strip_env=_COMMON_STRIP_ENV
            | _SANDBOX_AND_DEVICE_SIGNING_ENVS
            | {
                "AIAGENT_TOOL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_TOOL_GATEWAY_DSN_FILE",
                "AIAGENT_API_DSN_FILE",
                "AIAGENT_RELAY_DSN_FILE",
                "AIAGENT_RUNTIME_DSN_FILE",
                "AIAGENT_API_SENTINEL_RPC_KEY_FILE",
                "AIAGENT_API_ASR_RPC_KEY_FILE",
            },
            stage=1,
        ),
        ChildSpec(
            name="tool-gateway",
            cmd=(py, "-m", "aiagent_gateways.servers", "tool"),
            ready_url=f"http://127.0.0.1:{tool_health_port}/readyz",
            extra_env=tool_extra,
            strip_env=_COMMON_STRIP_ENV
            | _PROVIDER_KEY_ENVS
            | {
                "AIAGENT_MODEL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_MODEL_GATEWAY_DSN_FILE",
                "AIAGENT_API_DSN_FILE",
                "AIAGENT_RELAY_DSN_FILE",
                "AIAGENT_RUNTIME_DSN_FILE",
                "AIAGENT_API_SENTINEL_RPC_KEY_FILE",
                "AIAGENT_API_ASR_RPC_KEY_FILE",
            },
            stage=1,
        ),
        ChildSpec(
            name="api",
            cmd=(py, "-m", "aiagent_api.app"),
            ready_url=f"http://127.0.0.1:{api_port}/readyz",
            extra_env=api_extra,
            strip_env=_COMMON_STRIP_ENV
            | _PROVIDER_KEY_ENVS
            | _SANDBOX_AND_DEVICE_SIGNING_ENVS
            | {
                "AIAGENT_MODEL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_TOOL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_MODEL_GATEWAY_DSN_FILE",
                "AIAGENT_TOOL_GATEWAY_DSN_FILE",
                "AIAGENT_RELAY_DSN_FILE",
                "AIAGENT_RUNTIME_DSN_FILE",
                "AIAGENT_SENTINEL_CLIENT_KEY_FILE",
            },
            stage=2,
        ),
        ChildSpec(
            name="relay",
            cmd=(py, "-m", "aiagent_core.relay_main"),
            ready_url=f"http://127.0.0.1:{relay_health_port}/readyz",
            extra_env={
                "AIAGENT_HEALTH_HOST": "127.0.0.1",
                "AIAGENT_HEALTH_PORT": str(relay_health_port),
                "AIAGENT_DRAIN_S": stage2_drain,
            },
            strip_env=_COMMON_STRIP_ENV
            | _PROVIDER_KEY_ENVS
            | _SANDBOX_AND_DEVICE_SIGNING_ENVS
            | {
                "AIAGENT_SENTINEL_ENDPOINT",
                "AIAGENT_API_SENTINEL_RPC_KEY_FILE",
                "AIAGENT_API_SENTINEL_RPC_KEY",
                "AIAGENT_SENTINEL_CLIENT_KEY_FILE",
                "AIAGENT_MODEL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_TOOL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_API_MODEL_RPC_KEY_FILE",
                "AIAGENT_API_TOOL_RPC_KEY_FILE",
                "AIAGENT_API_ASR_RPC_KEY_FILE",
                "AIAGENT_API_DSN_FILE",
                "AIAGENT_RUNTIME_DSN_FILE",
                "AIAGENT_MODEL_GATEWAY_DSN_FILE",
                "AIAGENT_TOOL_GATEWAY_DSN_FILE",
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
                "AIAGENT_DRAIN_S": stage2_drain,
            },
            strip_env=_COMMON_STRIP_ENV
            | _PROVIDER_KEY_ENVS
            | _SANDBOX_AND_DEVICE_SIGNING_ENVS
            | {
                "AIAGENT_MODEL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_TOOL_GATEWAY_RPC_KEYS_FILE",
                "AIAGENT_API_DSN_FILE",
                "AIAGENT_RELAY_DSN_FILE",
                "AIAGENT_MODEL_GATEWAY_DSN_FILE",
                "AIAGENT_TOOL_GATEWAY_DSN_FILE",
                "AIAGENT_API_SENTINEL_RPC_KEY_FILE",
                "AIAGENT_API_ASR_RPC_KEY_FILE",
                "AIAGENT_SENTINEL_CLIENT_KEY_FILE",
            },
            stage=2,
        ),
    )


def _probe_http_ready(url: str, timeout: float = 3.0) -> tuple[bool, str]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        return False, "invalid_scheme"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310
            if resp.status == 200:
                return True, "ok"
            return False, f"http_{resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"http_{exc.code}"
    except Exception as exc:
        return False, type(exc).__name__


def _path_is_file(path_str: str) -> bool:
    return Path(path_str).is_file()


async def _wait_subprocess_with_stop(
    proc: asyncio.subprocess.Process,
    *,
    label: str,
    stop_event: asyncio.Event | None,
    timeout_s: float,
) -> int:
    wait_task = asyncio.create_task(proc.wait())
    stop_task = asyncio.create_task(stop_event.wait()) if stop_event is not None else None
    tasks: set[asyncio.Task[object]] = {wait_task}  # type: ignore[arg-type]
    if stop_task is not None:
        tasks.add(stop_task)  # type: ignore[arg-type]

    done, pending = await asyncio.wait(tasks, timeout=timeout_s, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    with contextlib.suppress(Exception):
        await asyncio.gather(*pending, return_exceptions=True)

    if wait_task in done:
        return wait_task.result()

    reason = "shutdown requested" if (stop_task is not None and stop_task in done) else f"timed out after {timeout_s:.1f}s"
    log.warning("terminating startup step", extra={"fields": {"step": label, "reason": reason}})
    with contextlib.suppress(ProcessLookupError):
        proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), timeout=5.0)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()

    if stop_task is not None and stop_task in done:
        return 0
    raise TimeoutError(f"startup step {label!r} {reason}")


async def run_startup_migrations(
    env: Mapping[str, str] | None = None,
    *,
    stop_event: asyncio.Event | None = None,
    step_timeout_s: float | None = None,
) -> None:
    """Run idempotent schema migrations, per-role login setup, and tombstone init."""
    e = dict(os.environ if env is None else env)
    if _env_truthy("AIAGENT_SKIP_MIGRATE", False, e):
        log.info("skipping startup migrations (AIAGENT_SKIP_MIGRATE set)")
        return

    timeout_s = (
        step_timeout_s
        if step_timeout_s is not None
        else _env_float("AIAGENT_SUPERVISOR_MIGRATE_TIMEOUT_S", 180.0, e)
    )

    py = sys.executable
    steps: list[tuple[str, tuple[str, ...]]] = [
        ("migrate-up", (py, "-m", "aiagent_core.migrate", "up")),
        ("admin-logins", (py, "-m", "aiagent_core.admin", "logins")),
    ]

    mem_log = e.get("AIAGENT_MEMORY_TOMBSTONE_LOG", "").strip()
    if mem_log and not await asyncio.to_thread(_path_is_file, mem_log):
        steps.append(("memory-tombstone-init", (py, "-m", "aiagent_core.admin", "memory-tombstone-init")))

    erasure_log = e.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip()
    if erasure_log:
        has_erasure = await asyncio.to_thread(_path_is_file, erasure_log)
        has_head = await asyncio.to_thread(_path_is_file, f"{erasure_log}.head")
        if not (has_erasure or has_head):
            steps.append(("erasure-tombstone-init", (py, "-m", "aiagent_core.admin", "erasure-tombstone-init")))

    for label, cmd in steps:
        if stop_event is not None and stop_event.is_set():
            return
        log.info("running startup step", extra={"fields": {"step": label}})
        proc = await asyncio.create_subprocess_exec(*cmd, env=e)
        rc = await _wait_subprocess_with_stop(proc, label=label, stop_event=stop_event, timeout_s=timeout_s)
        if stop_event is not None and stop_event.is_set():
            return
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
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        self.base_env = dict(os.environ if base_env is None else base_env)
        self.specs = specs if specs is not None else build_child_specs(self.base_env)
        self.health_host = (
            health_host if health_host is not None else self.base_env.get("AIAGENT_HEALTH_HOST", "0.0.0.0")  # noqa: S104
        )
        self.health_port = (
            health_port if health_port is not None else _env_int("AIAGENT_HEALTH_PORT", 9100, self.base_env)
        )
        self.gateway_ready_timeout_s = (
            gateway_ready_timeout_s
            if gateway_ready_timeout_s is not None
            else _env_float("AIAGENT_SUPERVISOR_GATEWAY_READY_TIMEOUT_S", 60.0, self.base_env)
        )
        self.stop_grace_s = (
            stop_grace_s
            if stop_grace_s is not None
            else _env_float("AIAGENT_SUPERVISOR_STOP_GRACE_S", 25.0, self.base_env)
        )
        self.procs: dict[str, asyncio.subprocess.Process] = {}
        self.stopping = asyncio.Event()
        self._health_server: asyncio.base_events.Server | None = None
        self._ready_lock = asyncio.Lock()
        self._ready_cache_ts: float = 0.0
        self._ready_cache_val: tuple[bool, dict[str, str]] | None = None

    def _build_child_env(self, spec: ChildSpec) -> dict[str, str]:
        child_env = {k: v for k, v in self.base_env.items() if k not in spec.strip_env}
        child_env.setdefault("PYTHONUNBUFFERED", "1")
        child_env.update(spec.extra_env)
        return child_env

    async def _spawn(self, spec: ChildSpec) -> asyncio.subprocess.Process:
        child_env = self._build_child_env(spec)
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
            for name in list(pending):
                proc = self.procs.get(name)
                if proc is None or proc.returncode is not None:
                    rc = proc.returncode if proc is not None else -1
                    raise RuntimeError(f"service {name!r} exited before becoming ready (rc={rc})")

            remaining = max(0.2, min(2.0, deadline - loop.time()))

            async def _probe_one(spec: ChildSpec, t: float = remaining) -> tuple[str, bool]:
                ok, _ = await asyncio.to_thread(_probe_http_ready, spec.ready_url, t)
                return spec.name, ok

            results = await asyncio.gather(*(_probe_one(spec) for spec in pending.values()))
            for name, ok in results:
                if ok:
                    log.info("child service ready", extra={"fields": {"service": name}})
                    pending.pop(name, None)

            if pending:
                if self.stopping.is_set():
                    return
                if loop.time() >= deadline:
                    raise TimeoutError(
                        f"timed out after {self.gateway_ready_timeout_s:.1f}s waiting for {sorted(pending)}"
                    )
                await asyncio.sleep(min(0.5, max(0.05, deadline - loop.time())))

    async def check_ready(self, *, cache_ttl_s: float = 0.75) -> tuple[bool, dict[str, str]]:
        if self.stopping.is_set():
            return False, {"supervisor": "draining"}

        loop = asyncio.get_running_loop()
        async with self._ready_lock:
            now = loop.time()
            if cache_ttl_s > 0 and self._ready_cache_val is not None and (now - self._ready_cache_ts) < cache_ttl_s:
                return self._ready_cache_val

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
            self._ready_cache_val = (all_ok, detail)
            self._ready_cache_ts = loop.time()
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
                line = (await asyncio.wait_for(reader.readline(), timeout=5)).decode("latin-1").strip()
                parts = line.split(" ")
                method = parts[0].upper() if parts else "GET"
                raw_target = parts[1] if len(parts) > 1 else "/"
                path = urllib.parse.urlsplit(raw_target).path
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
                payload = b"" if method == "HEAD" else data
                writer.write(
                    f"HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {len(data)}\r\n"
                    "connection: close\r\n\r\n".encode()
                    + payload
                )
                await writer.drain()
            except Exception:
                pass
            finally:
                with contextlib.suppress(OSError, RuntimeError):
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

        self._health_server = await asyncio.start_server(handle, self.health_host, self.health_port)

    async def stop_health_server(self) -> None:
        if self._health_server is not None:
            self._health_server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._health_server.wait_closed(), timeout=2.0)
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
                await run_startup_migrations(self.base_env, stop_event=self.stopping)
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
