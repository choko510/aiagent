"""Subprocess-isolated artifact rendering worker with wall timeout, max output cap, and cancel kill."""

from __future__ import annotations

import base64
import errno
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .contracts import (
    MIME_TYPES,
    ArtifactFormat,
    ArtifactGenError,
    ArtifactManifestV1,
    GenerationLimits,
    InspectionReportV1,
    validate_plan,
)
from .inspector import inspect_artifact
from .renderers import render_plan

_MAX_STDOUT_BYTES = 1 * 1024 * 1024
_MAX_STDERR_BYTES = 16 * 1024
_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "SYSTEMROOT",
    "WINDIR",
    "FONTCONFIG_PATH",
    "AIAGENT_ARTIFACT_GEN_CJK_FONT_PATH",
    "AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA",
    "AIAGENT_DECKCRAFT_MCP_BIN",
    "AIAGENT_DECKCRAFT_MCP_SHA256",
    "AIAGENT_DECKCRAFT_ISOLATED",
)


@dataclass(frozen=True, slots=True)
class WorkerResult:
    content: bytes
    manifest: ArtifactManifestV1
    inspection: InspectionReportV1


class ArtifactWorker(Protocol):
    def execute(
        self,
        *,
        fmt: ArtifactFormat,
        plan_dict: dict[str, Any],
        images: dict[str, bytes],
        parent_artifact_id: str | None,
        limits: GenerationLimits,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
        allow_defects: bool = False,
    ) -> WorkerResult: ...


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
    """Probe real Linux network namespace isolation (only loopback routes/interfaces exist)."""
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
        rc = libc.prctl(38, 1, 0, 0, 0)
        return bool(rc == 0)
    except Exception:
        return False


class SubprocessArtifactWorker:
    """Executes rendering and post-write inspection inside a short-lived scrubbed child process."""

    @property
    def is_trusted_isolated_executor(self) -> bool:
        """Return True only when backed by a cryptographically verified container/cell attestation (R16-C-001)."""
        if os.environ.get("AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER", "").strip().lower() not in {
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
        raw_att = os.environ.get("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION", "").strip()
        if not raw_att:
            att_file = os.environ.get("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION_FILE", "").strip()
            if att_file:
                try:
                    p = Path(att_file)
                    if p.is_file():
                        raw_att = p.read_text(encoding="utf-8").strip()
                except OSError:
                    raw_att = ""
        if not self.block_network or self._cmd_override is not None:
            return False
        other_id = os.environ.get("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "").strip()
        if other_id and other_id == self.worker_identity:
            return False
        live_digest = self.runtime_config_digest()
        env_digest = os.environ.get("AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST", "").strip()
        if env_digest and env_digest != live_digest:
            return False
        env_worker_id = os.environ.get("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "").strip()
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
        cmd_override: Sequence[str] | None = None,
        worker_identity: str = "artifact-generation-worker",
        deployment_identity: str = "local",
        cell_id: str = "artifact-worker-cell",
        container_id: str = "artifact-worker-container",
        worker_endpoint: str = "subprocess://aiagent_artifact_generation.worker",
        cpu_limit_seconds: int = 30,
        memory_limit_mb: int = 512,
        pid_limit: int = 64,
        block_network: bool = True,
    ) -> None:
        self._cmd_override = list(cmd_override) if cmd_override is not None else None
        self.worker_identity = worker_identity
        self.deployment_identity = deployment_identity
        self.cell_id = cell_id
        self.container_id = container_id
        self.worker_endpoint = worker_endpoint
        self.cpu_limit_seconds = max(1, int(cpu_limit_seconds))
        self.memory_limit_mb = max(64, int(memory_limit_mb))
        self.pid_limit = max(1, int(pid_limit))
        self.block_network = bool(block_network)
        self._lock = threading.Lock()
        self._active: dict[int, subprocess.Popen[bytes]] = {}

    def runtime_config_digest(self) -> str:
        canonical = json.dumps(
            {
                "worker_identity": self.worker_identity,
                "cell_id": self.cell_id,
                "container_id": self.container_id,
                "worker_endpoint": self.worker_endpoint,
                "cpu_limit_seconds": self.cpu_limit_seconds,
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
            "cpu_limit": self.cpu_limit_seconds,
            "memory_limit_mb": self.memory_limit_mb,
            "pid_limit": self.pid_limit,
            "isolation_mode": "isolated_worker" if attested else "subprocess_python_i",
        }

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

    @staticmethod
    def _scrubbed_env(workdir: str) -> dict[str, str]:
        mpl_dir = Path(workdir) / "mplconfig"
        mpl_dir.mkdir(parents=True, exist_ok=True)
        env: dict[str, str] = {
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            "MPLCONFIGDIR": str(mpl_dir),
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "TMPDIR": workdir,
            "TEMP": workdir,
            "TMP": workdir,
            "HOME": workdir,
        }
        for key in _ENV_ALLOWLIST:
            val = os.environ.get(key)
            if val:
                env[key] = val
        return env

    def execute(
        self,
        *,
        fmt: ArtifactFormat,
        plan_dict: dict[str, Any],
        images: dict[str, bytes],
        parent_artifact_id: str | None,
        limits: GenerationLimits,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
        allow_defects: bool = False,
    ) -> WorkerResult:
        eff_timeout = min(max(0.1, float(timeout_seconds)), limits.wall_timeout_seconds)
        deadline = time.monotonic() + eff_timeout
        if cancel_event is not None and cancel_event.is_set():
            raise ArtifactGenError("CANCELLED", "artifact generation cancelled before worker start", http_status=409)

        with tempfile.TemporaryDirectory(prefix="artgen-worker-") as workdir:
            out_path = Path(workdir) / "output.bin"
            payload = {
                "format": fmt,
                "plan": plan_dict,
                "imagesB64": {k: base64.b64encode(v).decode("ascii") for k, v in images.items()},
                "parentArtifactId": parent_artifact_id,
                "maxOutputBytes": limits.max_output_bytes,
                "outputPath": str(out_path),
                "cpuLimitSeconds": self.cpu_limit_seconds,
                "memoryLimitMb": self.memory_limit_mb,
                "pidLimit": self.pid_limit,
                "blockNetwork": self.block_network,
            }
            raw_in = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            cmd = self._cmd_override or [sys.executable, "-I", "-m", "aiagent_artifact_generation.worker", "--child"]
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
                    "limit": _MAX_STDOUT_BYTES,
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
                        raise ArtifactGenError("CANCELLED", "artifact generation cancelled", http_status=409)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        self._kill_proc_group(proc)
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                        raise ArtifactGenError(
                            "GENERATION_TIMEOUT",
                            "artifact generation worker exceeded wall-clock timeout",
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
                raise ArtifactGenError("CANCELLED", "artifact generation cancelled", http_status=409)
            if stdout_overflow.is_set() or stderr_overflow.is_set():
                raise ArtifactGenError("MAX_INPUT", "worker output exceeded stream limit", http_status=413)
            if proc.returncode != 0:
                limit_signals = {
                    -int(getattr(signal, "SIGXCPU", 24)),
                    -int(getattr(signal, "SIGXFSZ", 25)),
                    -int(getattr(signal, "SIGKILL", 9)),
                }
                if proc.returncode in limit_signals:
                    raise ArtifactGenError(
                        "RESOURCE_LIMIT_EXCEEDED",
                        f"isolated artifact worker terminated by resource limit (status {proc.returncode})",
                        http_status=413,
                    )
                raise ArtifactGenError(
                    "WORKER_CRASH",
                    f"isolated artifact worker exited with status {proc.returncode}",
                    http_status=500,
                )
            try:
                resp = json.loads(bytes(stdout_buf).decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ArtifactGenError("WORKER_CRASH", "malformed worker response", http_status=500) from exc

            if not isinstance(resp, dict) or not resp.get("ok"):
                code = str(resp.get("code") or "WORKER_CRASH") if isinstance(resp, dict) else "WORKER_CRASH"
                msg = (
                    str(resp.get("message") or "isolated worker failed")
                    if isinstance(resp, dict)
                    else "isolated worker failed"
                )
                status = (
                    422 if code in {"INVALID_PLAN", "POLICY_DENIED", "IMAGE_NOT_FOUND", "UNSUPPORTED_FORMAT"} else 500
                )
                raise ArtifactGenError(code, msg, http_status=status)

            if not out_path.is_file() or out_path.is_symlink():
                raise ArtifactGenError("WORKER_CRASH", "worker did not produce a valid regular output file")
            content = out_path.read_bytes()
            if not content or len(content) > limits.max_output_bytes:
                raise ArtifactGenError("MAX_INPUT", "generated artifact exceeded max_output_bytes", http_status=413)
            manifest = ArtifactManifestV1.from_dict(resp["manifest"])
            inspection = InspectionReportV1.from_dict(resp["inspection"])
            actual_sha = hashlib.sha256(content).hexdigest()
            if actual_sha != manifest.sha256 or len(content) != manifest.byte_size:
                raise ArtifactGenError("VERIFICATION_FAILED", "generated artifact failed parent integrity check")
            if not allow_defects and not inspection.passed:
                raise ArtifactGenError("VERIFICATION_FAILED", "generated artifact failed parent integrity check")
            return WorkerResult(content=content, manifest=manifest, inspection=inspection)


def _block_network_sockets() -> None:
    """Deny all outbound/inbound socket operations inside the isolated worker child process."""

    def _denied(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("NETWORK_ISOLATED: network socket access denied in isolated artifact worker")

    socket.socket = _denied  # type: ignore[misc,assignment]
    socket.create_connection = _denied  # type: ignore[assignment]
    socket.create_server = _denied  # type: ignore[assignment]
    socket.getaddrinfo = _denied  # type: ignore[assignment]
    socket.gethostbyname = _denied  # type: ignore[assignment]
    socket.gethostbyname_ex = _denied  # type: ignore[assignment]
    socket.gethostbyaddr = _denied  # type: ignore[assignment]
    if hasattr(socket, "socketpair"):
        socket.socketpair = _denied  # type: ignore[assignment]


def _apply_posix_rlimits(
    max_output_bytes: int,
    *,
    cpu_limit_seconds: int = 30,
    memory_limit_mb: int = 512,
    pid_limit: int | None = None,
) -> None:
    if os.name != "posix":
        return
    import resource

    def _clamp(kind: int, target: int) -> None:
        _soft, hard = resource.getrlimit(kind)
        bounded = target if hard == resource.RLIM_INFINITY else min(target, hard)
        resource.setrlimit(kind, (bounded, bounded))

    _clamp(resource.RLIMIT_CORE, 0)
    fsize = max(max_output_bytes * 2, 64 * 1024 * 1024)
    _clamp(resource.RLIMIT_FSIZE, fsize)
    _clamp(resource.RLIMIT_CPU, max(1, int(cpu_limit_seconds)))
    if hasattr(resource, "RLIMIT_NOFILE"):
        _clamp(resource.RLIMIT_NOFILE, 128)
    if hasattr(resource, "RLIMIT_AS"):
        _clamp(resource.RLIMIT_AS, max(int(memory_limit_mb) * 1024 * 1024, 256 * 1024 * 1024))
    if pid_limit is not None and hasattr(resource, "RLIMIT_NPROC"):
        _clamp(resource.RLIMIT_NPROC, max(1, int(pid_limit)))


def _preload_format_libs(fmt: ArtifactFormat) -> None:
    """Preload only the format-specific libraries before RLIMIT_AS/NPROC is enforced in the child worker."""
    if fmt == "xlsx":
        import openpyxl  # noqa: F401
        import xlsxwriter  # noqa: F401
    elif fmt == "docx":
        import docx  # noqa: F401
    elif fmt == "pptx":
        import pptx  # noqa: F401
    elif fmt == "pdf":
        import reportlab  # noqa: F401
    elif fmt in {"png", "svg"}:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot

        if fmt == "png":
            from PIL import Image
    elif fmt == "html":
        import jinja2  # noqa: F401
    if fmt in {"pdf", "docx", "pptx"}:
        from PIL import Image  # noqa: F401


def _run_child() -> int:
    try:
        raw_req = sys.stdin.buffer.read(40 * 1024 * 1024)
        req = json.loads(raw_req.decode("utf-8"))
        fmt: ArtifactFormat = req["format"]
        plan_dict: dict[str, Any] = req["plan"]
        parent_artifact_id: str | None = req.get("parentArtifactId")
        max_output_bytes = int(req.get("maxOutputBytes", 25 * 1024 * 1024))
        cpu_limit_seconds = int(req.get("cpuLimitSeconds", 30))
        memory_limit_mb = int(req.get("memoryLimitMb", 512))
        pid_limit_raw = req.get("pidLimit")
        pid_limit = int(pid_limit_raw) if pid_limit_raw is not None else None
        block_network = bool(req.get("blockNetwork", True))
        out_path = Path(req["outputPath"]).resolve()
        cwd = Path.cwd().resolve()
        if not out_path.is_relative_to(cwd):
            raise ArtifactGenError("UNSAFE_PATH", "outputPath escaped worker directory")
        _preload_format_libs(fmt)
        if block_network:
            _block_network_sockets()
        _apply_posix_rlimits(
            max_output_bytes,
            cpu_limit_seconds=cpu_limit_seconds,
            memory_limit_mb=memory_limit_mb,
            pid_limit=pid_limit,
        )

        images: dict[str, bytes] = {}
        for k, v_b64 in dict(req.get("imagesB64") or {}).items():
            images[str(k)] = base64.b64decode(str(v_b64), validate=True)

        plan = validate_plan(fmt, plan_dict)
        outcome = render_plan(fmt, plan, images=images, output_path=out_path)
        content = out_path.read_bytes()
        if len(content) > max_output_bytes:
            out_path.unlink(missing_ok=True)
            raise ArtifactGenError("MAX_INPUT", "generated output exceeded max_output_bytes", http_status=413)

        inspection = inspect_artifact(
            content,
            fmt,
            plan,
            font_status=outcome.font_status,
            warnings=outcome.warnings,
        )
        manifest = ArtifactManifestV1(
            format=fmt,
            mime_type=MIME_TYPES[fmt],
            byte_size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            renderer=outcome.renderer,
            renderer_version=outcome.renderer_version,
            font_status=outcome.font_status,
            warnings=list(outcome.warnings),
            parent_artifact_id=parent_artifact_id,
            formulas_evaluated=outcome.formulas_evaluated,
        )
        sys.stdout.buffer.write(
            json.dumps(
                {
                    "ok": True,
                    "manifest": manifest.to_dict(),
                    "inspection": inspection.to_dict(),
                },
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0
    except ArtifactGenError as exc:
        sys.stdout.buffer.write(
            json.dumps(
                {"ok": False, "code": exc.code, "message": exc.message},
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0
    except PermissionError as exc:
        code = "NETWORK_DENIED" if "NETWORK_ISOLATED" in str(exc) else "POLICY_DENIED"
        sys.stdout.buffer.write(
            json.dumps(
                {"ok": False, "code": code, "message": str(exc)[:300]},
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0
    except MemoryError:
        sys.stdout.buffer.write(
            json.dumps(
                {"ok": False, "code": "RESOURCE_LIMIT_EXCEEDED", "message": "worker memory limit exceeded"},
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0
    except OSError as exc:
        code = "RESOURCE_LIMIT_EXCEEDED" if exc.errno == errno.EFBIG else "WORKER_CRASH"
        sys.stdout.buffer.write(
            json.dumps(
                {"ok": False, "code": code, "message": f"{type(exc).__name__}: {exc}"[:300]},
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0
    except Exception as exc:
        sys.stdout.buffer.write(
            json.dumps(
                {"ok": False, "code": "WORKER_CRASH", "message": f"{type(exc).__name__}: {exc}"[:300]},
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        )
        sys.stdout.buffer.flush()
        return 0


def main() -> None:
    if sys.platform.startswith("linux") and not _apply_pr_set_no_new_privs():
        sys.stderr.write("failed to apply PR_SET_NO_NEW_PRIVS\n")
        raise SystemExit(71)
    if "--child" in sys.argv:
        raise SystemExit(_run_child())
    raise SystemExit(2)


if __name__ == "__main__":
    main()
