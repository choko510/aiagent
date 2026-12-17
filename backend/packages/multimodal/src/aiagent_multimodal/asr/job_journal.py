"""Durable, zero-migration JSON job journal for Kanaria Native ASR (R12-05).

Stores bounded ASR job snapshots on disk using atomic temp-file + ``os.replace``
writes (mode ``0o600``) so worker restarts can reconcile interrupted in-flight
jobs into retryable ``WORKER_RESTARTED`` failures without requiring a database
migration or any third-party dependency.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Final

from aiagent_domain.canonical import fast_clone

_TERMINAL_STATES: Final[frozenset[str]] = frozenset({"completed", "failed", "cancelled", "expired"})
_IN_FLIGHT_STATES: Final[frozenset[str]] = frozenset({"accepted", "preprocessing", "queued", "running", "cancelling"})
_SNAPSHOT_KEYS: Final[tuple[str, ...]] = (
    "job_id",
    "tenant_id",
    "user_id",
    "state",
    "progress",
    "retryable",
    "interrupted",
    "error",
    "result",
    "created_at",
    "updated_at",
    "worker_boot_id",
)


class AsrJobJournal:
    """Thread-safe, atomic JSON journal for ASR job durability across worker restarts."""

    def __init__(
        self,
        path: Path | None,
        *,
        worker_boot_id: str,
        max_entries: int = 1024,
    ) -> None:
        if not worker_boot_id or not worker_boot_id.strip():
            raise ValueError("worker_boot_id must be a non-empty string")
        self._path: Path | None = Path(path).expanduser().resolve() if path is not None else None
        self._worker_boot_id: str = worker_boot_id.strip()
        self._max_entries: int = max(1, int(max_entries))
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._load_existing()

    @property
    def path(self) -> Path | None:
        return self._path

    @property
    def worker_boot_id(self) -> str:
        return self._worker_boot_id

    def _load_existing(self) -> None:
        if self._path is None or not self._path.exists():
            return
        try:
            raw = self._path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, ValueError):
            return
        if not isinstance(parsed, dict):
            return
        items = parsed.get("jobs")
        if not isinstance(items, dict):
            return
        with self._lock:
            for job_id, item in items.items():
                if isinstance(job_id, str) and job_id and isinstance(item, dict):
                    snap = self._normalize_entry(item, default_job_id=job_id)
                    self._entries[snap["job_id"]] = snap

    def _normalize_entry(self, entry: dict[str, Any], *, default_job_id: str | None = None) -> dict[str, Any]:
        job_id = str(entry.get("job_id") or default_job_id or "").strip()
        if not job_id:
            raise ValueError("journal entry requires non-empty job_id")
        now = time.time()
        snap: dict[str, Any] = {
            "job_id": job_id,
            "tenant_id": str(entry.get("tenant_id") or ""),
            "user_id": str(entry.get("user_id") or ""),
            "state": str(entry.get("state") or "queued"),
            "progress": fast_clone(entry.get("progress")),
            "retryable": bool(entry.get("retryable", False)),
            "interrupted": bool(entry.get("interrupted", False)),
            "error": fast_clone(entry.get("error")),
            "result": fast_clone(entry.get("result")),
            "created_at": float(entry.get("created_at", now)),
            "updated_at": float(entry.get("updated_at", now)),
            "worker_boot_id": str(entry.get("worker_boot_id") or self._worker_boot_id),
        }
        return snap

    def _evict_terminal_locked(self) -> None:
        if len(self._entries) <= self._max_entries:
            return
        terminal = sorted(
            (item for item in self._entries.values() if str(item.get("state", "")) in _TERMINAL_STATES),
            key=lambda item: float(item.get("updated_at", 0.0)),
        )
        for item in terminal:
            if len(self._entries) <= self._max_entries:
                break
            self._entries.pop(str(item["job_id"]), None)

    def _persist_locked(self) -> None:
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "worker_boot_id": self._worker_boot_id,
            "updated_at": time.time(),
            "jobs": self._entries,
        }
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        tmp_path = self._path.parent / f".{self._path.name}.{uuid.uuid4().hex[:8]}.tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self._path)
            os.chmod(self._path, 0o600)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def record(self, entry: dict[str, Any]) -> None:
        """Record or update a job snapshot atomically on disk with terminal-only eviction."""
        snap = self._normalize_entry(entry)
        with self._lock:
            self._entries[snap["job_id"]] = snap
            self._evict_terminal_locked()
            self._persist_locked()

    def get(self, job_id: str) -> dict[str, Any] | None:
        """Return a copy of the stored journal entry for ``job_id``, or ``None``."""
        with self._lock:
            item = self._entries.get(job_id)
            return fast_clone(item) if item is not None else None

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return copies of all journaled job snapshots ordered by ``created_at``."""
        with self._lock:
            ordered = sorted(self._entries.values(), key=lambda item: float(item.get("created_at", 0.0)))
            return [fast_clone(item) for item in ordered]

    def reconcile_interrupted_jobs(self) -> list[dict[str, Any]]:
        """Mark in-flight jobs from prior worker boots as retryable ``WORKER_RESTARTED`` failures."""
        reconciled: list[dict[str, Any]] = []
        now = time.time()
        with self._lock:
            for item in self._entries.values():
                state = str(item.get("state", ""))
                boot_id = str(item.get("worker_boot_id", ""))
                if state in _IN_FLIGHT_STATES and boot_id != self._worker_boot_id:
                    item["state"] = "failed"
                    item["retryable"] = True
                    item["interrupted"] = True
                    item["error"] = {
                        "code": "WORKER_RESTARTED",
                        "message": "ASR worker restarted while job was in flight; safe to retry.",
                        "retryable": True,
                    }
                    item["updated_at"] = now
                    reconciled.append(fast_clone(item))
            if reconciled:
                self._evict_terminal_locked()
                self._persist_locked()
        return reconciled


__all__ = [
    "AsrJobJournal",
]
