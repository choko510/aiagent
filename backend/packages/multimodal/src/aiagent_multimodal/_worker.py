"""Isolated subprocess parser entrypoint (`python -I -m aiagent_multimodal._worker`).

Reads a single ParseInput payload from stdin, applies OS-level resource limits
(and Linux dumpability / NO_NEW_PRIVS confinement where supported) inside a fresh
temporary working directory with zero database/network/secret environment access,
and writes a single Document JSON response to stdout.
"""

from __future__ import annotations

import base64
import ctypes
import json
import sys
import time
from pathlib import Path
from typing import Any

from .errors import MmiError
from .limits import MmiLimits
from .parser_registry import DEFAULT_REGISTRY
from .parsers.base import ParseInput

_MAX_STDIN_BYTES = 40 * 1024 * 1024  # base64 of 20 MiB + metadata overhead


def _apply_posix_confinement(
    limits: MmiLimits,
    *,
    workdir: Path,
    strict_linux: bool,
    cpu_limit_seconds: int | None = None,
    memory_limit_mb: int | None = None,
    pid_limit: int | None = None,
) -> None:
    if sys.platform == "win32":
        if strict_linux:
            raise MmiError("POLICY_DENIED", "strict Linux jail is unavailable on Windows")
        return
    import resource

    def _set_limit(kind: int, value: int) -> None:
        _soft, hard = resource.getrlimit(kind)
        target = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(kind, (target, target))

    _set_limit(resource.RLIMIT_CORE, 0)
    eff_cpu = (
        min(max(1, int(limits.cpu_seconds)), max(1, int(cpu_limit_seconds)))
        if cpu_limit_seconds
        else max(1, int(limits.cpu_seconds))
    )
    _set_limit(resource.RLIMIT_CPU, eff_cpu)
    _set_limit(resource.RLIMIT_FSIZE, max(1024 * 1024, int(limits.temp_bytes)))
    if hasattr(resource, "RLIMIT_NOFILE"):
        _set_limit(resource.RLIMIT_NOFILE, 64)
    if hasattr(resource, "RLIMIT_AS"):
        # Enforce an upper memory bound during parse without prematurely breaking 64-bit shared libs.
        target_mem = max(int(limits.rss_bytes), 256 * 1024 * 1024)
        if memory_limit_mb is not None:
            target_mem = min(target_mem, max(int(memory_limit_mb) * 1024 * 1024, 256 * 1024 * 1024))
        _set_limit(resource.RLIMIT_AS, target_mem)
    if pid_limit is not None and hasattr(resource, "RLIMIT_NPROC"):
        _set_limit(resource.RLIMIT_NPROC, max(1, int(pid_limit)))

    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            pr_set_dumpable = 4
            pr_set_no_new_privs = 38
            if libc.prctl(pr_set_dumpable, 0, 0, 0, 0) != 0 and strict_linux:
                raise MmiError("POLICY_DENIED", "failed to disable dumpability in parser jail")
            if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0 and strict_linux:
                raise MmiError("POLICY_DENIED", "failed to set NO_NEW_PRIVS in parser jail")
        except OSError as exc:
            if strict_linux:
                raise MmiError("POLICY_DENIED", "Linux prctl confinement unavailable") from exc
        if strict_linux:
            try:
                from aiagent_sandbox.landlock import restrict_to_workspace

                restrict_to_workspace(workdir)
            except Exception as exc:
                raise MmiError("POLICY_DENIED", "Linux Landlock confinement failed") from exc
    elif strict_linux:
        raise MmiError("POLICY_DENIED", "strict Linux jail requires Linux")


def main() -> int:
    raw_in = sys.stdin.buffer.read(_MAX_STDIN_BYTES + 1)
    if len(raw_in) > _MAX_STDIN_BYTES:
        sys.stdout.buffer.write(
            json.dumps({"ok": False, "code": "MAX_INPUT", "message": "worker input too large"}).encode()
        )
        return 0
    try:
        payload: dict[str, Any] = json.loads(raw_in.decode("utf-8"))
        limits = MmiLimits(**dict(payload.get("limits") or {}))
        strict_linux = bool(payload.get("strictLinux", False))
        workdir = Path(str(payload["workdir"]))
        _apply_posix_confinement(
            limits,
            workdir=workdir,
            strict_linux=strict_linux,
            cpu_limit_seconds=payload.get("cpuLimitSeconds"),
            memory_limit_mb=payload.get("memoryLimitMb"),
            pid_limit=payload.get("pidLimit"),
        )
        remaining = float(payload.get("remainingSeconds", limits.wall_clock_seconds))
        inp = ParseInput(
            source_artifact_id=str(payload["sourceArtifactId"]),
            source_sha256=str(payload["sourceSha256"]),
            format=str(payload["format"]),
            data=base64.b64decode(str(payload["dataB64"]).encode("ascii"), validate=True),
            parser_revision=str(payload["parserRevision"]),
            build_digest=str(payload["buildDigest"]),
            policy_revision=str(payload["policyRevision"]),
            limits=limits,
            options=dict(payload.get("options") or {}),
            encoding=payload.get("encoding"),
            delimiter=payload.get("delimiter"),
            deadline_monotonic=time.monotonic() + max(0.001, remaining),
        )
        doc = DEFAULT_REGISTRY.parse(inp)
        out = json.dumps({"ok": True, "document": doc.to_dict()}, separators=(",", ":")).encode("utf-8")
    except MmiError as exc:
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
            {"ok": False, "code": "PARSER_CRASH", "message": f"worker fault: {type(exc).__name__}", "retryable": False},
            separators=(",", ":"),
        ).encode("utf-8")
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
