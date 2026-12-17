"""Lazy Initialization, Bounded Retrieval Cache & Event-Driven Extraction Deduplication for Memory/Mem0 (D3-D, D3-G, R1-06).

Ensures:
- Embedding clients and optional local models are NOT initialized/loaded until first real memory request.
- Idle state triggers zero LLM calls and zero token consumption.
- Bounded per-tenant LRU + TTL retrieval cache prevents unbounded memory growth and stale tombstones.
- Extraction deduplication avoids redundant LLM extraction calls for unchanged turn digests within a window.
- Does NOT weaken Mem0 deletion, tombstone, or reconciliation authority.
"""

from __future__ import annotations

import collections
import hashlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class LazyResource(Generic[T]):
    """Thread-safe lazy loader ensuring optional heavy clients/models are never loaded while idle."""

    def __init__(self, factory: Callable[[], T]) -> None:
        self._factory = factory
        self._lock = threading.Lock()
        self._value: T | None = None
        self._loaded = False

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def get(self) -> T:
        if self._loaded:
            assert self._value is not None
            return self._value
        with self._lock:
            if not self._loaded:
                self._value = self._factory()
                self._loaded = True
            assert self._value is not None
            return self._value

    def unload(self) -> None:
        with self._lock:
            self._value = None
            self._loaded = False


@dataclass(slots=True)
class BoundedMemoryCache:
    """Tenant-scoped bounded LRU+TTL cache for memory retrieval results (invalidated on write/delete/tombstone)."""

    max_entries: int = 256
    ttl_seconds: float | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _store: collections.OrderedDict[tuple[str, str], tuple[Any, float | None]] = field(
        default_factory=collections.OrderedDict
    )
    _hits: int = 0
    _misses: int = 0
    _evictions: int = 0
    _invalidations: int = 0

    def get(self, tenant_id: str, query_key: str, *, now: float | None = None) -> Any | None:
        k = (tenant_id, query_key)
        ts = time.monotonic() if now is None else now
        with self._lock:
            item = self._store.get(k)
            if item is None:
                self._misses += 1
                return None
            val, expires_at = item
            if expires_at is not None and ts >= expires_at:
                del self._store[k]
                self._evictions += 1
                self._misses += 1
                return None
            self._store.move_to_end(k)
            self._hits += 1
            return val

    def put(self, tenant_id: str, query_key: str, value: Any, *, now: float | None = None) -> None:
        k = (tenant_id, query_key)
        ts = time.monotonic() if now is None else now
        expires_at = (ts + self.ttl_seconds) if (self.ttl_seconds is not None and self.ttl_seconds > 0) else None
        with self._lock:
            self._store[k] = (value, expires_at)
            self._store.move_to_end(k)
            while len(self._store) > max(1, self.max_entries):
                self._store.popitem(last=False)
                self._evictions += 1

    def invalidate_tenant(self, tenant_id: str) -> int:
        """Must be called on any memory write, delete, or tombstone for the tenant."""
        with self._lock:
            keys = [k for k in self._store if k[0] == tenant_id]
            for k in keys:
                del self._store[k]
            self._invalidations += len(keys)
            return len(keys)

    def clear(self) -> int:
        with self._lock:
            count = len(self._store)
            self._store.clear()
            self._invalidations += count
            return count

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._store),
                "maxEntries": self.max_entries,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "invalidations": self._invalidations,
            }


@dataclass(slots=True)
class ExtractionDeduplicator:
    """Event-driven deduplication of memory extraction requests so idle/repeated turns spend 0 LLM tokens."""

    max_digests: int = 1024
    window_seconds: float | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _seen: collections.OrderedDict[str, float] = field(default_factory=collections.OrderedDict)
    _skipped: int = 0
    _accepted: int = 0

    @staticmethod
    def digest_for(tenant_id: str, conversation_id: str, payload: str) -> str:
        raw = f"{tenant_id}\x00{conversation_id}\x00{payload}".encode()
        return hashlib.sha256(raw).hexdigest()

    def should_extract(
        self,
        tenant_id: str,
        conversation_id: str,
        payload: str,
        *,
        now: float | None = None,
    ) -> bool:
        if not payload.strip():
            with self._lock:
                self._skipped += 1
            return False
        ts = time.monotonic() if now is None else now
        d = self.digest_for(tenant_id, conversation_id, payload)
        with self._lock:
            prev_ts = self._seen.get(d)
            if prev_ts is not None and (self.window_seconds is None or (ts - prev_ts) < self.window_seconds):
                self._seen.move_to_end(d)
                self._skipped += 1
                return False
            self._seen[d] = ts
            self._seen.move_to_end(d)
            self._accepted += 1
            while len(self._seen) > max(1, self.max_digests):
                self._seen.popitem(last=False)
            return True

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "trackedDigests": len(self._seen),
                "skippedDuplicates": self._skipped,
                "acceptedExtractions": self._accepted,
            }
