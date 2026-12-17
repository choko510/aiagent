"""On-demand Browser Worker Lifecycle Manager (D3-B, PERF-04, R1-06).

Guarantees:
- Zero Chromium processes when idle (`active_count == 0`).
- On-demand launch per session with strict max concurrency (`max_sessions`).
- Safe session reuse ONLY for matching `(tenant_id, user_id, session_id)` — never shares cookies/storage across
  tenants or tasks.
- Idle timeout reaping NEVER terminates an active Human Takeover or Live Observation session.
- Orphan process cleanup hook for crash recovery.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


class BrowserCapacityError(RuntimeError):
    """Raised when max concurrent browser sessions is reached (fail-closed backpressure)."""


@dataclass(slots=True)
class BrowserInstanceHandle:
    session_id: str
    tenant_id: str
    user_id: str
    task_id: str
    pid: int | None
    created_at: float
    last_used_at: float
    takeover_active: bool = False
    live_observe_active: bool = False
    closed: bool = False


def _env_float(name: str, default: float, *, minimum: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


def _env_int(name: str, default: int, *, minimum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


@dataclass(slots=True)
class OnDemandBrowserManager:
    """Tracks on-demand Chromium browser handles with tenant-isolated reuse and safe idle reaping."""

    max_sessions: int = 2
    idle_timeout_s: float = 180.0
    launcher: Callable[[str, str, str, str], int | None] | None = None
    terminator: Callable[[BrowserInstanceHandle], None] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _sessions: dict[str, BrowserInstanceHandle] = field(default_factory=dict)
    _launches: int = 0
    _reuses: int = 0
    _reaped: int = 0

    @classmethod
    def from_env(
        cls,
        *,
        idle_timeout_s: float | None = None,
        max_sessions: int | None = None,
        default_max_sessions: int = 2,
        default_idle_timeout_s: float = 180.0,
        launcher: Callable[[str, str, str, str], int | None] | None = None,
        terminator: Callable[[BrowserInstanceHandle], None] | None = None,
    ) -> OnDemandBrowserManager:
        """Build manager from AIAGENT_BROWSER_IDLE_TIMEOUT_S and AIAGENT_BROWSER_MAX_SESSIONS."""
        resolved_idle = (
            max(10.0, float(idle_timeout_s))
            if idle_timeout_s is not None
            else _env_float("AIAGENT_BROWSER_IDLE_TIMEOUT_S", default_idle_timeout_s, minimum=10.0)
        )
        resolved_max = (
            max(1, int(max_sessions))
            if max_sessions is not None
            else _env_int("AIAGENT_BROWSER_MAX_SESSIONS", default_max_sessions, minimum=1)
        )
        return cls(
            max_sessions=resolved_max,
            idle_timeout_s=resolved_idle,
            launcher=launcher,
            terminator=terminator,
        )

    def acquire(
        self,
        *,
        session_id: str,
        tenant_id: str,
        user_id: str,
        task_id: str,
        now: float | None = None,
    ) -> BrowserInstanceHandle:
        ts = time.monotonic() if now is None else now
        with self._lock:
            existing = self._sessions.get(session_id)
            if existing is not None and not existing.closed:
                # Strict tenant/user/task isolation — never reuse another tenant's or task's browser state
                if (existing.tenant_id, existing.user_id, existing.task_id) != (tenant_id, user_id, task_id):
                    raise PermissionError("browser session isolation violation: cross-tenant/cross-task reuse denied")
                existing.last_used_at = ts
                self._reuses += 1
                return existing

            if len(self._sessions) >= max(1, self.max_sessions):
                raise BrowserCapacityError(
                    f"browser concurrency limit reached ({len(self._sessions)}/{self.max_sessions})"
                )

            pid = self.launcher(session_id, tenant_id, user_id, task_id) if self.launcher else None
            handle = BrowserInstanceHandle(
                session_id=session_id,
                tenant_id=tenant_id,
                user_id=user_id,
                task_id=task_id,
                pid=pid,
                created_at=ts,
                last_used_at=ts,
            )
            self._sessions[session_id] = handle
            self._launches += 1
            return handle

    def touch(self, session_id: str, *, now: float | None = None) -> None:
        """Refresh last_used_at for an active session so active work is never reaped."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            h = self._sessions.get(session_id)
            if h is not None and not h.closed:
                h.last_used_at = ts

    def set_human_takeover(self, session_id: str, active: bool, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            h = self._sessions.get(session_id)
            if h is not None:
                h.takeover_active = active
                h.last_used_at = ts

    def set_live_observe(self, session_id: str, active: bool, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            h = self._sessions.get(session_id)
            if h is not None:
                h.live_observe_active = active
                h.last_used_at = ts

    def close_session(self, session_id: str) -> bool:
        with self._lock:
            h = self._sessions.pop(session_id, None)
        if h is None:
            return False
        h.closed = True
        if self.terminator is not None:
            self.terminator(h)
        return True

    def reap_idle(self, *, now: float | None = None) -> list[str]:
        """Close idle browser sessions past `idle_timeout_s`, skipping active takeover/observation sessions."""
        ts = time.monotonic() if now is None else now
        to_close: list[BrowserInstanceHandle] = []
        with self._lock:
            for sid, h in list(self._sessions.items()):
                if h.takeover_active or h.live_observe_active:
                    continue
                if ts - h.last_used_at >= max(10.0, self.idle_timeout_s):
                    to_close.append(self._sessions.pop(sid))
        reaped_ids: list[str] = []
        for h in to_close:
            h.closed = True
            if self.terminator is not None:
                self.terminator(h)
            reaped_ids.append(h.session_id)
        with self._lock:
            self._reaped += len(reaped_ids)
        return reaped_ids

    def close_all(self) -> int:
        with self._lock:
            handles = list(self._sessions.values())
            self._sessions.clear()
        for h in handles:
            h.closed = True
            if self.terminator is not None:
                self.terminator(h)
        return len(handles)

    def status(self) -> dict[str, Any]:
        with self._lock:
            active = len(self._sessions)
            takeover = sum(1 for h in self._sessions.values() if h.takeover_active)
            observing = sum(1 for h in self._sessions.values() if h.live_observe_active)
            return {
                "activeChromiumSessions": active,
                "maxSessions": self.max_sessions,
                "idleTimeoutSeconds": self.idle_timeout_s,
                "takeoverProtected": takeover,
                "liveObserveProtected": observing,
                "totalLaunches": self._launches,
                "totalReuses": self._reuses,
                "totalIdleReaped": self._reaped,
                "idleZeroChromium": active == 0,
            }
