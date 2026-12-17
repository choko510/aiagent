"""Docker-first Sandbox Lifecycle Manager (D2-D, D3-C, R1-06).

Provides bounded execution admission (max concurrency + fail-closed backpressure),
per-task/tenant workspace isolation with symlink/path-traversal guards,
idle/orphan workspace reaping, context-managed execution leases for Supervisor wiring,
and secret-free runtime posture diagnostics.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class SandboxAdmissionError(RuntimeError):
    """Fail-closed admission rejection when concurrency or workspace constraints are violated."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(slots=True)
class ActiveExecution:
    execution_id: str
    tenant_id: str
    task_id: str
    workspace: Path
    started_at: float
    deadline_at: float


def _env_int(name: str, default: int, *, minimum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_float(name: str, default: float, *, minimum: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


@dataclass(slots=True)
class SandboxLifecycleManager:
    """Manages bounded sandbox admission, isolated workspace allocation, and orphan cleanup."""

    workspace_root: Path
    max_concurrency: int = 4
    orphan_ttl_seconds: float = 1800.0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _active: dict[str, ActiveExecution] = field(default_factory=dict)
    _total_admitted: int = 0
    _total_rejected: int = 0
    _total_reaped: int = 0
    _total_expired_reaped: int = 0

    def __post_init__(self) -> None:
        self.workspace_root = self.workspace_root.resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.max_concurrency = max(1, int(self.max_concurrency))

    @classmethod
    def from_env(
        cls,
        workspace_root: Path,
        *,
        default_max_concurrency: int = 2,
        default_orphan_ttl_seconds: float = 1800.0,
    ) -> SandboxLifecycleManager:
        """Build a SandboxLifecycleManager configured from standard Docker Compose env vars."""
        return cls(
            workspace_root=workspace_root,
            max_concurrency=_env_int(
                "AIAGENT_SANDBOX_MAX_CONCURRENCY",
                default_max_concurrency,
                minimum=1,
            ),
            orphan_ttl_seconds=_env_float(
                "AIAGENT_SANDBOX_ORPHAN_TTL_S",
                default_orphan_ttl_seconds,
                minimum=60.0,
            ),
        )

    def _safe_segment(self, raw: str, label: str) -> str:
        val = raw.strip()
        if not val or "/" in val or "\\" in val or ".." in val or val.startswith("."):
            raise SandboxAdmissionError("INVALID_IDENTIFIER", f"unsafe {label} identifier")
        return val

    def workspace_for(self, *, tenant_id: str, task_id: str) -> Path:
        t_seg = self._safe_segment(tenant_id, "tenant_id")
        k_seg = self._safe_segment(task_id, "task_id")
        candidate = (self.workspace_root / t_seg / k_seg).resolve()
        if not candidate.is_relative_to(self.workspace_root):
            raise SandboxAdmissionError("PATH_TRAVERSAL", "workspace escaped root")
        return candidate

    def admit(
        self,
        *,
        execution_id: str,
        tenant_id: str,
        task_id: str,
        wall_seconds: float,
        now: float | None = None,
    ) -> ActiveExecution:
        ts = time.monotonic() if now is None else now
        with self._lock:
            if execution_id in self._active:
                self._total_rejected += 1
                raise SandboxAdmissionError("EXECUTION_ALREADY_ACTIVE", f"execution {execution_id} already active")
            if len(self._active) >= self.max_concurrency:
                self._total_rejected += 1
                raise SandboxAdmissionError(
                    "SANDBOX_BUSY",
                    f"sandbox concurrency limit reached ({len(self._active)}/{self.max_concurrency})",
                )
            ws = self.workspace_for(tenant_id=tenant_id, task_id=task_id)
            ws.mkdir(parents=True, exist_ok=True)
            # Guard against symlink replacement inside workspace root
            if ws.is_symlink() or ws.parent.is_symlink():
                self._total_rejected += 1
                raise SandboxAdmissionError("SYMLINK_ESCAPE", "symlink detected in workspace path")
            exec_rec = ActiveExecution(
                execution_id=execution_id,
                tenant_id=tenant_id,
                task_id=task_id,
                workspace=ws,
                started_at=ts,
                deadline_at=ts + max(1.0, float(wall_seconds)),
            )
            self._active[execution_id] = exec_rec
            self._total_admitted += 1
            return exec_rec

    def release(self, execution_id: str, *, cleanup_tmp: bool = True) -> None:
        with self._lock:
            rec = self._active.pop(execution_id, None)
        if rec is not None and cleanup_tmp:
            tmp_dir = rec.workspace / ".tmp"
            if tmp_dir.is_dir() and not tmp_dir.is_symlink():
                shutil.rmtree(tmp_dir, ignore_errors=True)

    @contextlib.contextmanager
    def execution_lease(
        self,
        *,
        execution_id: str,
        tenant_id: str,
        task_id: str,
        wall_seconds: float,
        cleanup_tmp: bool = True,
        reap_orphans: bool = False,
        now: float | None = None,
    ) -> Iterator[ActiveExecution]:
        """Context-managed admission/release lease designed for direct Supervisor._execute wiring."""
        rec = self.admit(
            execution_id=execution_id,
            tenant_id=tenant_id,
            task_id=task_id,
            wall_seconds=wall_seconds,
            now=now,
        )
        try:
            yield rec
        finally:
            self.release(execution_id, cleanup_tmp=cleanup_tmp)
            if reap_orphans:
                self.cleanup_orphan_workspaces()

    def reap_expired_executions(self, *, now: float | None = None, cleanup_tmp: bool = True) -> list[str]:
        """Reclaim leaked active execution slots whose wall-clock deadline has elapsed."""
        ts = time.monotonic() if now is None else now
        expired: list[ActiveExecution] = []
        with self._lock:
            for exec_id, rec in list(self._active.items()):
                if ts >= rec.deadline_at:
                    expired.append(self._active.pop(exec_id))
            self._total_expired_reaped += len(expired)
        for rec in expired:
            if cleanup_tmp:
                tmp_dir = rec.workspace / ".tmp"
                if tmp_dir.is_dir() and not tmp_dir.is_symlink():
                    shutil.rmtree(tmp_dir, ignore_errors=True)
        return [rec.execution_id for rec in expired]

    def cleanup_orphan_workspaces(self, *, now_epoch: float | None = None) -> list[str]:
        """Remove idle task workspaces older than `orphan_ttl_seconds` that have no active execution."""
        cutoff = (time.time() if now_epoch is None else now_epoch) - max(60.0, self.orphan_ttl_seconds)
        with self._lock:
            active_paths = {rec.workspace for rec in self._active.values()}
        removed: list[str] = []
        if not self.workspace_root.is_dir():
            return removed
        for tenant_dir in list(self.workspace_root.iterdir()):
            if not tenant_dir.is_dir() or tenant_dir.is_symlink():
                continue
            for task_dir in list(tenant_dir.iterdir()):
                resolved = task_dir.resolve()
                if resolved in active_paths or task_dir.is_symlink() or not task_dir.is_dir():
                    continue
                try:
                    mtime = task_dir.stat().st_mtime
                except OSError:
                    continue
                if mtime <= cutoff:
                    shutil.rmtree(task_dir, ignore_errors=True)
                    removed.append(f"{tenant_dir.name}/{task_dir.name}")
                    with self._lock:
                        self._total_reaped += 1
            # Remove empty tenant directory if nothing remains
            try:
                if not any(tenant_dir.iterdir()):
                    tenant_dir.rmdir()
            except OSError:
                pass
        return removed

    def health_summary(self) -> dict[str, Any]:
        with self._lock:
            active_count = len(self._active)
            admitted = self._total_admitted
            rejected = self._total_rejected
            reaped = self._total_reaped
            expired_reaped = self._total_expired_reaped
        return {
            "activeExecutions": active_count,
            "maxConcurrency": self.max_concurrency,
            "orphanTtlSeconds": self.orphan_ttl_seconds,
            "totalAdmitted": admitted,
            "totalRejected": rejected,
            "totalOrphansReaped": reaped,
            "totalExpiredReaped": expired_reaped,
            "workspaceRoot": str(self.workspace_root),
            "idle": active_count == 0,
            "dockerSocketVisible": os.path.exists("/var/run/docker.sock"),
        }

    def stats_snapshot(self) -> dict[str, Any]:
        """Structured lifecycle snapshot for metrics and Supervisor health reporting."""
        return self.health_summary()
