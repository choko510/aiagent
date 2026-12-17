"""Deprecated compatibility shim for HostResourceGovernor (BE-56 -> unified into aiagent_core.resources.ResourceGovernor).

All admission, pressure refresh, and drain governance is now owned by
``aiagent_core.resources.ResourceGovernor``. ``HostResourceGovernor`` delegates
directly to ``ResourceGovernor`` to preserve backwards compatibility for
existing callers and tests.
"""

from __future__ import annotations

import os
import time
import warnings
from dataclasses import dataclass, field, replace
from enum import StrEnum

from .resources import (
    RESOURCE_PROFILES,
    CgroupSnapshot,
    ProcessResourceSnapshot,
    ResourceClassPolicy,
    ResourceExhaustedError,
    ResourceGovernor,
    ResourceSnapshot,
)


class AdmissionAction(StrEnum):
    ALLOW = "allow"
    REJECT_QUEUE_FULL = "reject_queue_full"
    REJECT_MEMORY_PRESSURE = "reject_memory_pressure"
    REJECT_CPU_PRESSURE = "reject_cpu_pressure"
    REJECT_FD_LIMIT = "reject_fd_limit"
    REJECT_DRAINING = "reject_draining"


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    max_ram_mb: int = 4096
    ram_high_watermark_pct: float = 85.0
    max_cpu_pct: float = 90.0
    max_queue_depth: int = 128
    max_open_fds: int = 1024
    max_worker_rss_mb: int = 768
    leak_monotonic_samples: int = 4
    idle_shutdown_seconds: float = 300.0


@dataclass(frozen=True, slots=True)
class HostTelemetry:
    used_ram_mb: int
    cpu_pct: float
    queue_depth: int
    open_fds: int


@dataclass(frozen=True, slots=True)
class AdmissionDecision:
    allowed: bool
    action: AdmissionAction
    reason: str = ""


@dataclass(slots=True)
class WorkerHealthState:
    worker_id: str
    last_active_epoch: float
    rss_samples_mb: list[int] = field(default_factory=list)
    recycled: bool = False


class HostResourceGovernor:
    """Deprecated compatibility adapter delegating admission and drain control to ``ResourceGovernor``."""

    def __init__(
        self,
        limits: ResourceLimits | None = None,
        *,
        governor: ResourceGovernor | None = None,
    ) -> None:
        warnings.warn(
            "HostResourceGovernor is deprecated; use aiagent_core.resources.ResourceGovernor directly.",
            DeprecationWarning,
            stacklevel=2,
        )
        self._limits = limits or ResourceLimits()
        self._workers: dict[str, WorkerHealthState] = {}

        if governor is not None:
            self._governor = governor
        else:
            watermark = self._limits.ram_high_watermark_pct / 100.0
            base = RESOURCE_PROFILES["development-4g"]
            run_policy = ResourceClassPolicy(
                max_concurrency=max(1, self._limits.max_queue_depth),
                max_per_owner=max(1, self._limits.max_queue_depth),
                max_queue_depth=max(1, self._limits.max_queue_depth),
                deadline_s=30.0,
            )
            class_limits = dict(base.class_limits)
            class_limits["run"] = run_policy
            profile = replace(
                base,
                total_ram_mib=max(256, self._limits.max_ram_mb),
                soft_pressure_ratio=watermark,
                soft_clear_ratio=watermark,
                drain_pressure_ratio=watermark,
                drain_clear_ratio=watermark,
                emergency_stop_ratio=2.0,
                sustained_samples=1,
                cooldown_s=0.0,
                max_cpu_pct=self._limits.max_cpu_pct,
                max_open_fds=self._limits.max_open_fds,
                class_limits=class_limits,
            )
            self._governor = ResourceGovernor(profile=profile)

    @property
    def governor(self) -> ResourceGovernor:
        """Return the authoritative underlying ``ResourceGovernor`` instance."""
        return self._governor

    def enter_drain(self) -> None:
        self._governor.enter_drain()

    def exit_drain(self) -> None:
        self._governor.exit_drain()

    def admit(self, telemetry: HostTelemetry) -> AdmissionDecision:
        if self._governor.is_draining and self._governor._manual_drain:
            return AdmissionDecision(False, AdmissionAction.REJECT_DRAINING, "governor is draining")

        if telemetry.queue_depth >= self._limits.max_queue_depth:
            return AdmissionDecision(
                False,
                AdmissionAction.REJECT_QUEUE_FULL,
                f"queue depth {telemetry.queue_depth} >= {self._limits.max_queue_depth}",
            )

        max_ram_bytes = self._limits.max_ram_mb * 1024 * 1024 if self._limits.max_ram_mb > 0 else 1
        used_ram_bytes = telemetry.used_ram_mb * 1024 * 1024 if self._limits.max_ram_mb > 0 else 1
        snap = ResourceSnapshot(
            captured_at_epoch=time.time(),
            cgroup=CgroupSnapshot(
                available=True,
                version="v2",
                memory_current_bytes=used_ram_bytes,
                memory_max_bytes=max_ram_bytes,
            ),
            process=ProcessResourceSnapshot(
                pid=os.getpid(),
                rss_bytes=telemetry.used_ram_mb * 1024 * 1024,
                open_fds=telemetry.open_fds,
                fd_limit=None,
            ),
            memory_source="cgroup_v2",
            observed_ram_limit_bytes=max_ram_bytes,
            cpu_pct=telemetry.cpu_pct,
        )
        self._governor.evaluate(snap)

        try:
            lease = self._governor.admit(
                "run",
                owner_key="host-governor-compat",
                task_id="host-governor-compat",
                run_id="host-governor-compat",
                lease_epoch=0,
                refresh=False,
                queue_depth=telemetry.queue_depth,
            )
            self._governor.release(lease, run_id="host-governor-compat", lease_epoch=0)
            return AdmissionDecision(True, AdmissionAction.ALLOW, "admitted")
        except ResourceExhaustedError as exc:
            if exc.reason == "MANUAL_DRAIN":
                return AdmissionDecision(False, AdmissionAction.REJECT_DRAINING, "governor is draining")
            if exc.reason.startswith("QUEUE_DEPTH_LIMIT"):
                return AdmissionDecision(
                    False,
                    AdmissionAction.REJECT_QUEUE_FULL,
                    f"queue depth {telemetry.queue_depth} >= {self._limits.max_queue_depth}",
                )
            if exc.reason in ("MEMORY_EMERGENCY_STOP", "WORKER_DRAINING_HIGH_PRESSURE"):
                ram_pct = (
                    (telemetry.used_ram_mb / self._limits.max_ram_mb) * 100.0 if self._limits.max_ram_mb > 0 else 100.0
                )
                return AdmissionDecision(
                    False,
                    AdmissionAction.REJECT_MEMORY_PRESSURE,
                    f"RAM pressure {ram_pct:.1f}% >= {self._limits.ram_high_watermark_pct:.1f}%",
                )
            if exc.reason == "CPU_PRESSURE_LIMIT":
                return AdmissionDecision(
                    False,
                    AdmissionAction.REJECT_CPU_PRESSURE,
                    f"CPU {telemetry.cpu_pct:.1f}% >= {self._limits.max_cpu_pct:.1f}%",
                )
            if exc.reason == "FD_LIMIT_PRESSURE":
                return AdmissionDecision(
                    False,
                    AdmissionAction.REJECT_FD_LIMIT,
                    f"open FDs {telemetry.open_fds} >= {self._limits.max_open_fds}",
                )
            return AdmissionDecision(False, AdmissionAction.REJECT_MEMORY_PRESSURE, exc.reason)

    def record_worker_sample(self, *, worker_id: str, rss_mb: int, now_epoch: float) -> bool:
        """Record worker RSS and return True if worker must be recycled (OOM cap or monotonic leak)."""
        st = self._workers.setdefault(worker_id, WorkerHealthState(worker_id=worker_id, last_active_epoch=now_epoch))
        st.last_active_epoch = now_epoch
        st.rss_samples_mb.append(rss_mb)
        if len(st.rss_samples_mb) > self._limits.leak_monotonic_samples:
            st.rss_samples_mb = st.rss_samples_mb[-self._limits.leak_monotonic_samples :]

        if rss_mb >= self._limits.max_worker_rss_mb:
            st.recycled = True
            return True

        n = self._limits.leak_monotonic_samples
        if len(st.rss_samples_mb) == n and all(st.rss_samples_mb[i] < st.rss_samples_mb[i + 1] for i in range(n - 1)):
            st.recycled = True
            return True

        return False

    def idle_workers_to_shutdown(self, *, now_epoch: float) -> list[str]:
        return [
            wid
            for wid, st in self._workers.items()
            if (now_epoch - st.last_active_epoch) >= self._limits.idle_shutdown_seconds
        ]
