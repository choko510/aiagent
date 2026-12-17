"""Subprocess-isolated ParserExecutor with scrubbed environment and hard kill on timeout."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .errors import MmiError
from .parsers.base import Document, ParseInput

_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 8 * 1024
_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "TESSDATA_PREFIX")


def _drain_bounded(
    pipe: Any,
    *,
    limit: int,
    out: bytearray,
    overflow: threading.Event,
    on_overflow: Any,
) -> None:
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                break
            if len(out) + len(chunk) > limit:
                overflow.set()
                on_overflow()
                break
            out.extend(chunk)
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _block_network_sockets() -> None:
    """Deny all outbound/inbound socket operations inside the isolated parser child process."""

    def _denied(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("NETWORK_ISOLATED: network socket access denied in isolated parser worker")

    socket.socket = _denied  # type: ignore[misc,assignment]
    socket.create_connection = _denied  # type: ignore[assignment]
    socket.create_server = _denied  # type: ignore[assignment]
    socket.getaddrinfo = _denied  # type: ignore[assignment]
    socket.gethostbyname = _denied  # type: ignore[assignment]
    socket.gethostbyname_ex = _denied  # type: ignore[assignment]
    socket.gethostbyaddr = _denied  # type: ignore[assignment]
    if hasattr(socket, "socketpair"):
        socket.socketpair = _denied  # type: ignore[assignment]


def _probe_seccomp_enforced() -> bool:
    """Probe actual Linux kernel seccomp mode from /proc/self/status (Seccomp: > 0)."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("Seccomp:"):
                return int(line.split(":", 1)[1].strip()) > 0
    except (OSError, ValueError):
        return False
    return False


def _probe_read_only_rootfs() -> bool:
    """Probe actual Linux rootfs mount options from /proc/self/mountinfo."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 6 and parts[4] == "/":
                return "ro" in parts[5].split(",")
    except OSError:
        return False
    return False


def _probe_landlock_enforced() -> bool:
    """Return False unless kernel/container Landlock enforcement is actually active (never hardcoded)."""
    return False


def _probe_no_new_privileges() -> bool:
    """Probe actual Linux NoNewPrivs flag from /proc/self/status."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("NoNewPrivs:"):
                return int(line.split(":", 1)[1].strip()) == 1
    except (OSError, ValueError):
        return False
    return False


def _probe_os_network_isolated() -> bool:
    """Probe real Linux network namespace isolation (only loopback routes/interfaces exist).

    Python socket monkeypatching is NOT OS-level network isolation for native binaries
    (such as Tesseract, pdftoppm, or LibreOffice). This probe checks kernel interfaces,
    IPv4 routes, and IPv6 routes.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        devs = Path("/proc/self/net/dev").read_text(encoding="utf-8").splitlines()
        for line in devs[2:]:
            if ":" not in line:
                continue
            iface = line.split(":", 1)[0].strip()
            if iface and iface != "lo":
                return False
        routes = Path("/proc/self/net/route").read_text(encoding="utf-8").splitlines()
        non_lo_v4 = [line.split()[0] for line in routes[1:] if line.strip() and line.split()[0] != "lo"]
        if non_lo_v4:
            return False
        v6_path = Path("/proc/self/net/ipv6_route")
        if v6_path.exists():
            for line in v6_path.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) >= 10 and parts[9] != "lo":
                    return False
        return True
    except OSError:
        return False


def _apply_pr_set_no_new_privs() -> bool:
    """Set PR_SET_NO_NEW_PRIVS on Linux so child & execve'd native binaries cannot gain privileges."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_NO_NEW_PRIVS = 38
        rc = libc.prctl(38, 1, 0, 0, 0)
        return bool(rc == 0)
    except Exception:
        return False


class SubprocessJailParserExecutor:
    """Runs parsing in a short-lived, scrubbed child process with network blocking, RLIMITs, and hard kill."""

    @property
    def is_trusted_isolated_executor(self) -> bool:
        """Return True only when backed by a cryptographically verified container/cell attestation (R16-C-001)."""
        if os.environ.get("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "").strip().lower() not in {
            "1",
            "true",
            "yes",
            "on",
        }:
            return False
        try:
            from aiagent_core.capability_gate import (
                has_cross_subsystem_worker_identity_collision,
                verify_isolated_worker_attestation,
            )
        except ImportError:
            return False
        if has_cross_subsystem_worker_identity_collision(os.environ):
            return False
        raw_att = os.environ.get("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", "").strip()
        if not raw_att:
            att_file = os.environ.get("AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE", "").strip()
            if att_file:
                try:
                    p = Path(att_file)
                    if p.is_file():
                        raw_att = p.read_text(encoding="utf-8").strip()
                except OSError:
                    raw_att = ""
        if not self.block_network or self._cmd_override is not None:
            return False
        other_id = os.environ.get("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "").strip()
        if other_id and other_id == self.worker_identity:
            return False
        live_digest = self.runtime_config_digest()
        env_digest = os.environ.get("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", "").strip()
        if env_digest and env_digest != live_digest:
            return False
        env_worker_id = os.environ.get("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "").strip()
        if env_worker_id and env_worker_id != self.worker_identity:
            return False
        env_dep = os.environ.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip()
        if env_dep and env_dep != self.deployment_identity:
            return False
        expected_dep = self.deployment_identity
        ok, _unmet = verify_isolated_worker_attestation(
            raw_att,
            env=os.environ,
            expected_worker_identity=self.worker_identity,
            expected_deployment_identity=expected_dep,
            expected_runtime_config_digest=live_digest,
            expected_worker_endpoint=self.worker_endpoint,
            require_bindings=True,
        )
        return ok

    def __init__(
        self,
        *,
        strict_linux: bool = False,
        worker_identity: str = "multimodal-parser-worker",
        deployment_identity: str = "local",
        cell_id: str = "multimodal-parser-cell",
        container_id: str = "multimodal-parser-container",
        worker_endpoint: str = "subprocess://aiagent_multimodal.jail_executor",
        cpu_limit: int = 20,
        memory_limit_mb: int = 384,
        pid_limit: int = 64,
        block_network: bool = True,
        cmd_override: Sequence[str] | None = None,
    ) -> None:
        self.strict_linux = strict_linux
        self.worker_identity = worker_identity
        self.deployment_identity = deployment_identity
        self.cell_id = cell_id
        self.container_id = container_id
        self.worker_endpoint = worker_endpoint
        self.cpu_limit = max(1, int(cpu_limit))
        self.memory_limit_mb = max(64, int(memory_limit_mb))
        self.pid_limit = max(1, int(pid_limit))
        self.block_network = bool(block_network)
        self._cmd_override = list(cmd_override) if cmd_override is not None else None
        self._lock = threading.Lock()
        self._active: dict[int, subprocess.Popen[bytes]] = {}

    def runtime_config_digest(self) -> str:
        canonical = json.dumps(
            {
                "worker_identity": self.worker_identity,
                "cell_id": self.cell_id,
                "container_id": self.container_id,
                "worker_endpoint": self.worker_endpoint,
                "strict_linux": self.strict_linux,
                "cpu_limit": self.cpu_limit,
                "memory_limit_mb": self.memory_limit_mb,
                "pid_limit": self.pid_limit,
                "block_network": self.block_network,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def attestation_binding_metadata(self) -> dict[str, Any]:
        uid = os.geteuid() if hasattr(os, "geteuid") else 10001
        attested = self.is_trusted_isolated_executor
        return {
            "worker_identity": self.worker_identity,
            "deployment_identity": self.deployment_identity,
            "cell_id": self.cell_id,
            "container_id": self.container_id,
            "worker_endpoint": self.worker_endpoint,
            "runtime_config_digest": self.runtime_config_digest(),
            "non_root_uid": uid,
            "network_isolated": _probe_os_network_isolated(),
            "os_network_isolated": _probe_os_network_isolated(),
            "python_socket_guard": self.block_network,
            "no_new_privileges": _probe_no_new_privileges(),
            "read_only_rootfs": _probe_read_only_rootfs(),
            "seccomp_enforced": _probe_seccomp_enforced(),
            "landlock_enforced": _probe_landlock_enforced(),
            "cpu_limit": self.cpu_limit,
            "memory_limit_mb": self.memory_limit_mb,
            "pid_limit": self.pid_limit,
            "isolation_mode": self.isolation_label if attested else "subprocess_python_i",
        }

    @property
    def isolation_label(self) -> str:
        if self.strict_linux and sys.platform.startswith("linux"):
            return "linux_jail"
        return "subprocess_rlimit"

    def _scrubbed_env(self, tmpdir: str) -> dict[str, str]:
        env: dict[str, str] = {
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": tmpdir,
            "TEMP": tmpdir,
            "TMP": tmpdir,
        }
        for key in _ENV_ALLOWLIST:
            val = os.environ.get(key)
            if val:
                env[key] = val
        return env

    @staticmethod
    def _kill_proc_group(proc: subprocess.Popen[bytes]) -> None:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        else:
            proc.kill()

    def kill_all(self) -> int:
        with self._lock:
            procs = list(self._active.values())
        killed = 0
        for proc in procs:
            if proc.poll() is None:
                self._kill_proc_group(proc)
                killed += 1
        return killed

    def execute(
        self,
        inp: ParseInput,
        deadline_monotonic: float,
        *,
        cancel_event: threading.Event | None = None,
    ) -> Document:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0.0:
            raise MmiError("PARSE_TIMEOUT", "parse deadline expired before start", retryable=True)
        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled before start")

        with tempfile.TemporaryDirectory(prefix="mmi-jail-") as workdir:
            payload: dict[str, Any] = {
                "sourceArtifactId": inp.source_artifact_id,
                "sourceSha256": inp.source_sha256,
                "format": inp.format,
                "dataB64": base64.b64encode(inp.data).decode("ascii"),
                "parserRevision": inp.parser_revision,
                "buildDigest": inp.build_digest,
                "policyRevision": inp.policy_revision,
                "limits": dataclasses.asdict(inp.limits),
                "options": dict(inp.options),
                "encoding": inp.encoding,
                "delimiter": inp.delimiter,
                "remainingSeconds": remaining,
                "workdir": str(Path(workdir)),
                "strictLinux": self.strict_linux,
                "blockNetwork": self.block_network,
                "cpuLimitSeconds": self.cpu_limit,
                "memoryLimitMb": self.memory_limit_mb,
                "pidLimit": self.pid_limit,
            }
            raw_in = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            cmd = self._cmd_override or [sys.executable, "-I", "-m", "aiagent_multimodal.jail_executor", "--child"]
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=workdir,
                env=self._scrubbed_env(workdir),
                start_new_session=(os.name == "posix"),
            )
            with self._lock:
                self._active[proc.pid] = proc
            stdout_buf = bytearray()
            stderr_buf = bytearray()
            stdout_overflow = threading.Event()
            stderr_overflow = threading.Event()

            def _kill_now() -> None:
                self._kill_proc_group(proc)

            out_reader = threading.Thread(
                target=_drain_bounded,
                kwargs={
                    "pipe": proc.stdout,
                    "limit": _MAX_OUTPUT_BYTES,
                    "out": stdout_buf,
                    "overflow": stdout_overflow,
                    "on_overflow": _kill_now,
                },
                daemon=True,
            )
            err_reader = threading.Thread(
                target=_drain_bounded,
                kwargs={
                    "pipe": proc.stderr,
                    "limit": _MAX_STDERR_BYTES,
                    "out": stderr_buf,
                    "overflow": stderr_overflow,
                    "on_overflow": _kill_now,
                },
                daemon=True,
            )

            def _write_stdin() -> None:
                assert proc.stdin is not None
                try:
                    proc.stdin.write(raw_in)
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except (OSError, ValueError):
                        pass

            stdin_writer = threading.Thread(target=_write_stdin, daemon=True)
            out_reader.start()
            err_reader.start()
            stdin_writer.start()
            try:
                while True:
                    if proc.poll() is not None:
                        break
                    if cancel_event is not None and cancel_event.is_set():
                        self._kill_proc_group(proc)
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                        raise MmiError("CANCELLED", "parse cancelled during execution")
                    remaining = deadline_monotonic - time.monotonic()
                    if remaining <= 0.0:
                        self._kill_proc_group(proc)
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                        raise MmiError("PARSE_TIMEOUT", "subprocess parser exceeded wall-clock budget", retryable=True)
                    wait_slice = min(0.05, remaining) if cancel_event is not None else remaining
                    try:
                        proc.wait(timeout=wait_slice)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if proc.poll() is None:
                    self._kill_proc_group(proc)
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
                stdin_writer.join(timeout=1.0)
                out_reader.join(timeout=1.0)
                err_reader.join(timeout=1.0)
                with self._lock:
                    self._active.pop(proc.pid, None)

        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled during execution")
        if stdout_overflow.is_set() or stderr_overflow.is_set():
            raise MmiError("EXPANSION_LIMIT", "isolated parser output exceeded byte budget")
        if proc.returncode != 0:
            limit_signals = {
                -int(getattr(signal, "SIGXCPU", 24)),
                -int(getattr(signal, "SIGXFSZ", 25)),
                -int(getattr(signal, "SIGKILL", 9)),
            }
            if proc.returncode in limit_signals:
                raise MmiError(
                    "RESOURCE_LIMIT_EXCEEDED",
                    f"isolated parser terminated by resource limit (status {proc.returncode})",
                )
            raise MmiError("PARSER_CRASH", f"isolated parser exited with status {proc.returncode}")
        try:
            resp = json.loads(bytes(stdout_buf).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MmiError("PARSER_CRASH", "invalid worker output (redacted)") from exc
        if not isinstance(resp, dict) or not resp.get("ok"):
            code = str(resp.get("code") or "PARSER_CRASH") if isinstance(resp, dict) else "PARSER_CRASH"
            msg = (
                str(resp.get("message") or "isolated parser failed")
                if isinstance(resp, dict)
                else "isolated parser failed"
            )
            retryable = bool(resp.get("retryable", False)) if isinstance(resp, dict) else False
            raise MmiError(code, msg, retryable=retryable)
        try:
            return Document.from_dict(resp["document"])
        except (KeyError, TypeError, ValueError) as exc:
            raise MmiError("PARSER_CRASH", "malformed worker document payload") from exc


def _run_child() -> int:
    _block_network_sockets()
    from . import _worker

    return _worker.main()


def main() -> None:
    if sys.platform.startswith("linux") and not _apply_pr_set_no_new_privs():
        sys.stderr.write("failed to apply PR_SET_NO_NEW_PRIVS\n")
        raise SystemExit(71)
    if "--child" in sys.argv:
        raise SystemExit(_run_child())
    raise SystemExit(2)


if __name__ == "__main__":
    main()
