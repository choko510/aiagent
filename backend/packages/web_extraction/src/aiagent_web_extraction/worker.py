"""Isolated offline Extraction Worker subprocess (`python -I -m aiagent_web_extraction.worker`).

Security boundaries:
- Parent process NEVER parses untrusted HTML directly; all parsing runs inside this
  short-lived child process with scrubbed environment and zero network access.
- Socket creation and DNS resolution are explicitly blocked inside the worker (`_disable_network_sockets`)
  in addition to `lxml` (`resolve_entities=False, no_network=True`).
- Bounded stdin, stdout, stderr, wall-clock timeout, CPU/RSS rlimits (POSIX), and
  process-group kill on timeout or cancellation.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .contracts import (
    ExtractionLimits,
    ExtractRequest,
    ExtractResult,
    WebExtractionError,
)
from .extractor import extract_document

_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR")
_MAX_STDIN_WIRE_BYTES = 8 * 1024 * 1024  # base64 of 4 MiB + request metadata
_SECRET_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|"
    r"AIza[0-9A-Za-z_-]{20,}|password=[^&\s]+|token=[^&\s]+)"
)


def redact_stderr(raw: bytes, *, limit: int = 512) -> str:
    text = raw[:limit].decode("utf-8", errors="replace")
    text = _SECRET_RE.sub("[REDACTED]", text)
    return " ".join(text.split())[:limit]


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


class SubprocessWebExtractionWorker:
    """Runs web extraction inside an isolated, offline subprocess with hard kill on timeout/cancel."""

    def __init__(self, *, strict_linux: bool = False) -> None:
        self.strict_linux = strict_linux
        self._lock = threading.Lock()
        self._active: dict[int, subprocess.Popen[bytes]] = {}

    @property
    def isolation_label(self) -> str:
        if self.strict_linux and sys.platform.startswith("linux"):
            return "linux_isolated_offline_worker"
        return "subprocess_offline_rlimit"

    @staticmethod
    def _scrubbed_env(tmpdir: str) -> dict[str, str]:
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
        request: ExtractRequest,
        *,
        deadline_monotonic: float | None = None,
        cancel_event: threading.Event | None = None,
        limits: ExtractionLimits | None = None,
    ) -> ExtractResult:
        eff_limits = limits or request.limits
        deadline = (
            deadline_monotonic
            if deadline_monotonic is not None
            else (time.monotonic() + float(eff_limits.wall_clock_seconds))
        )
        if deadline - time.monotonic() <= 0.0:
            raise WebExtractionError(
                "EXTRACTION_TIMEOUT", "deadline expired before start", http_status=504, retryable=True
            )
        if cancel_event is not None and cancel_event.is_set():
            raise WebExtractionError("CANCELLED", "extraction cancelled before start", http_status=409)
        if len(request.artifact.content_bytes) > eff_limits.max_input_bytes:
            raise WebExtractionError("INPUT_TOO_LARGE", "input exceeds max_input_bytes", http_status=413)

        with tempfile.TemporaryDirectory(prefix="aiagent-webext-") as workdir:
            payload = {
                "request": request.to_wire_dict(),
                "workdir": str(Path(workdir)),
                "strictLinux": self.strict_linux,
                "remainingSeconds": max(0.05, deadline - time.monotonic()),
            }
            raw_in = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if len(raw_in) > _MAX_STDIN_WIRE_BYTES:
                raise WebExtractionError("INPUT_TOO_LARGE", "serialized worker input too large", http_status=413)

            proc = subprocess.Popen(
                [sys.executable, "-I", "-m", "aiagent_web_extraction.worker"],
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
                    "limit": eff_limits.max_output_bytes,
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
                    "limit": eff_limits.max_stderr_bytes,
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
                        raise WebExtractionError("CANCELLED", "extraction cancelled during execution", http_status=409)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        self._kill_proc_group(proc)
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                        raise WebExtractionError(
                            "EXTRACTION_TIMEOUT",
                            "isolated worker exceeded wall-clock budget",
                            http_status=504,
                            retryable=True,
                        )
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
            raise WebExtractionError("CANCELLED", "extraction cancelled", http_status=409)
        if stdout_overflow.is_set() or stderr_overflow.is_set():
            raise WebExtractionError("OUTPUT_TOO_LARGE", "isolated worker output exceeded byte limit", http_status=502)
        if proc.returncode != 0:
            safe_err = redact_stderr(bytes(stderr_buf))
            raise WebExtractionError(
                "WORKER_CRASH",
                f"worker exited {proc.returncode}: {safe_err}" if safe_err else f"worker exited {proc.returncode}",
                http_status=502,
            )

        try:
            resp = json.loads(bytes(stdout_buf).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise WebExtractionError("WORKER_CRASH", "invalid worker stdout JSON", http_status=502) from exc

        if not isinstance(resp, dict) or not resp.get("ok"):
            code = str(resp.get("code") or "WORKER_CRASH") if isinstance(resp, dict) else "WORKER_CRASH"
            msg = str(resp.get("message") or "worker failed") if isinstance(resp, dict) else "worker failed"
            retryable = bool(resp.get("retryable", False)) if isinstance(resp, dict) else False
            raise WebExtractionError(
                code, msg, http_status=422 if code.startswith("SELECTOR_") else 502, retryable=retryable
            )

        try:
            return ExtractResult.from_dict(resp["result"])
        except (KeyError, TypeError, ValueError) as exc:
            raise WebExtractionError("WORKER_CRASH", "malformed extraction result payload", http_status=502) from exc


def _disable_network_sockets() -> None:
    """Defense-in-depth offline guard: block any socket/DNS usage inside the worker."""

    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("NETWORK_FORBIDDEN_IN_WORKER")

    socket.socket = _blocked  # type: ignore[misc,assignment]
    socket.create_connection = _blocked  # type: ignore[assignment]
    socket.getaddrinfo = _blocked  # type: ignore[assignment]
    socket.gethostbyname = _blocked  # type: ignore[assignment]


def _apply_posix_confinement(limits: ExtractionLimits, *, workdir: Path, strict_linux: bool) -> None:
    if sys.platform == "win32":
        if strict_linux:
            raise WebExtractionError("POLICY_DENIED", "strict Linux isolation requires Linux")
        return
    import resource

    def _set_limit(kind: int, value: int) -> None:
        _soft, hard = resource.getrlimit(kind)
        target = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(kind, (target, target))

    _set_limit(resource.RLIMIT_CORE, 0)
    _set_limit(resource.RLIMIT_CPU, max(1, int(limits.cpu_seconds)))
    _set_limit(resource.RLIMIT_FSIZE, 4 * 1024 * 1024)
    if hasattr(resource, "RLIMIT_NOFILE"):
        _set_limit(resource.RLIMIT_NOFILE, 64)
    if hasattr(resource, "RLIMIT_AS"):
        _set_limit(resource.RLIMIT_AS, max(int(limits.rss_bytes), 256 * 1024 * 1024))

    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(4, 0, 0, 0, 0) != 0 and strict_linux:
                raise WebExtractionError("POLICY_DENIED", "PR_SET_DUMPABLE failed")
            if libc.prctl(38, 1, 0, 0, 0) != 0 and strict_linux:
                raise WebExtractionError("POLICY_DENIED", "PR_SET_NO_NEW_PRIVS failed")
        except OSError as exc:
            if strict_linux:
                raise WebExtractionError("POLICY_DENIED", "Linux prctl confinement unavailable") from exc
        if strict_linux:
            try:
                from aiagent_sandbox.landlock import restrict_to_workspace

                restrict_to_workspace(workdir)
            except Exception as exc:
                raise WebExtractionError("POLICY_DENIED", "Linux Landlock confinement failed") from exc
    elif strict_linux:
        raise WebExtractionError("POLICY_DENIED", "strict Linux isolation requires Linux")


def main() -> int:
    _disable_network_sockets()
    raw_in = sys.stdin.buffer.read(_MAX_STDIN_WIRE_BYTES + 1)
    if len(raw_in) > _MAX_STDIN_WIRE_BYTES:
        sys.stdout.buffer.write(
            json.dumps({"ok": False, "code": "INPUT_TOO_LARGE", "message": "worker stdin too large"}).encode("utf-8")
        )
        return 0
    try:
        envelope: dict[str, Any] = json.loads(raw_in.decode("utf-8"))
        req = ExtractRequest.from_wire_dict(envelope["request"])
        strict_linux = bool(envelope.get("strictLinux", False))
        workdir = Path(str(envelope["workdir"]))
        _apply_posix_confinement(req.limits, workdir=workdir, strict_linux=strict_linux)
        res = extract_document(req)
        out = json.dumps({"ok": True, "result": res.to_dict()}, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        if len(out) > req.limits.max_output_bytes:
            raise WebExtractionError("OUTPUT_TOO_LARGE", "extraction output exceeded max_output_bytes")
    except WebExtractionError as exc:
        out = json.dumps(
            {
                "ok": False,
                "code": exc.code,
                "message": exc.detail[:200],
                "retryable": exc.retryable,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    except Exception as exc:
        out = json.dumps(
            {
                "ok": False,
                "code": "WORKER_CRASH",
                "message": f"worker fault: {type(exc).__name__}",
                "retryable": False,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
