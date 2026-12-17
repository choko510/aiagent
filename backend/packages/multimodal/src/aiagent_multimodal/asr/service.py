"""Long-form audio & video transcription services with VAD, admission control, async jobs, and dedup cache."""

from __future__ import annotations

import asyncio
import ctypes
import gc
import hashlib
import sys
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
from numpy.typing import NDArray

from aiagent_multimodal.asr.admission import AsrAdmissionController
from aiagent_multimodal.asr.config import AsrConfig, AsrResourcePreset
from aiagent_multimodal.asr.contracts import (
    AsrDecodingMode,
    AsrError,
    AsrErrorCode,
    AsrJobPriority,
    AsrJobState,
    AsrProvider,
    AsrProviderRegistry,
    CancellationToken,
    TranscriptionProgress,
    TranscriptionRequest,
    TranscriptionResult,
    TranscriptionSegment,
)
from aiagent_multimodal.asr.kanaria import KanariaAsrProvider
from aiagent_multimodal.asr.model_manager import AsrModelManager
from aiagent_multimodal.asr.observability import AsrMetrics
from aiagent_multimodal.asr.preprocessor import (
    SUPPORTED_MEDIA_EXTENSIONS,
    TARGET_SAMPLE_RATE_HZ,
    MediaProbeInfo,
    probe_media,
    resample_linear_f32,
    stream_pcm_16k_mono,
    validate_media_path,
)
from aiagent_multimodal.asr.scheduler import AsrInferenceScheduler
from aiagent_multimodal.asr.vad import (
    VAD_CHUNK_SAMPLES,
    SileroVadOnnx,
    SileroVadSession,
    VadBackend,
    VadSegmenter,
    VadUtterance,
)

_HASH_CHUNK_BYTES: int = 1024 * 1024
_DEFAULT_JOB_RESULT_TTL_SECONDS: float = 3600.0
_SUBSCRIBER_QUEUE_MAXSIZE: int = 64


def _job_state(name: str, fallback: AsrJobState) -> AsrJobState:
    return getattr(AsrJobState, name, fallback)


def _state_accepted() -> AsrJobState:
    return _job_state("ACCEPTED", AsrJobState.QUEUED)


def _state_preprocessing() -> AsrJobState:
    return _job_state("PREPROCESSING", AsrJobState.RUNNING)


def _state_cancelling() -> AsrJobState:
    return _job_state("CANCELLING", AsrJobState.CANCELLED)


def _state_expired() -> AsrJobState:
    return _job_state("EXPIRED", AsrJobState.FAILED)


def _terminal_states() -> frozenset[AsrJobState]:
    return frozenset(
        {
            AsrJobState.COMPLETED,
            AsrJobState.FAILED,
            AsrJobState.CANCELLED,
            _state_expired(),
        }
    )


def _estimate_result_bytes(result: TranscriptionResult | None) -> int:
    if result is None:
        return 0
    total = len(result.text.encode("utf-8", errors="ignore")) + 256
    for seg in result.segments:
        total += len(seg.text.encode("utf-8", errors="ignore")) + 96
    return total


def _trim_linux_heap() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def _close_vad_safely(vad: VadBackend | None) -> None:
    if vad is None:
        return
    close_fn = getattr(vad, "close", None)
    if callable(close_fn):
        try:
            close_fn()
            return
        except Exception:
            pass
    unload_fn = getattr(vad, "unload", None)
    if callable(unload_fn):
        try:
            unload_fn()
        except Exception:
            pass


def _should_close_vad(vad: VadBackend | None, owns_vad: bool | None) -> bool:
    if vad is None:
        return False
    if owns_vad is not None:
        return bool(owns_vad)
    return isinstance(vad, SileroVadSession)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(_HASH_CHUNK_BYTES)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _sha256_pcm(pcm_f32: NDArray[np.float32], sample_rate_hz: int) -> str:
    digest = hashlib.sha256()
    digest.update(str(sample_rate_hz).encode("ascii"))
    digest.update(pcm_f32.tobytes())
    return digest.hexdigest()


def _write_temp_and_hash(audio_bytes: bytes, suffix: str) -> tuple[Path, str]:
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
        tf.write(audio_bytes)
        temp_path = Path(tf.name)
    return temp_path, hashlib.sha256(audio_bytes).hexdigest()


def _iter_pcm_chunks(
    pcm_f32: NDArray[np.float32],
    *,
    sample_rate_hz: int,
    chunk_samples: int = VAD_CHUNK_SAMPLES,
) -> Iterator[NDArray[np.float32]]:
    arr = np.ascontiguousarray(pcm_f32, dtype=np.float32)
    if sample_rate_hz != TARGET_SAMPLE_RATE_HZ:
        arr = resample_linear_f32(arr, sample_rate_hz, TARGET_SAMPLE_RATE_HZ)
    total = int(arr.shape[0])
    for offset in range(0, total, chunk_samples):
        yield arr[offset : offset + chunk_samples]


@dataclass(frozen=True, slots=True)
class AsrJobRecord:
    """Tenant-scoped snapshot of a tracked transcription job."""

    job_id: str
    tenant_id: str
    user_id: str
    state: AsrJobState
    created_at_ms: int
    updated_at_ms: int
    progress: TranscriptionProgress | None = None
    result: TranscriptionResult | None = None
    error: AsrError | None = None
    stage: str = ""
    progress_pct: float = 0.0
    segments_so_far: int = 0


@dataclass(slots=True)
class _MutableJobEntry:
    job_id: str
    tenant_id: str
    user_id: str
    state: AsrJobState
    cancel_token: CancellationToken
    created_at_ms: int
    updated_at_ms: int
    stage: str = "accepted"
    progress_pct: float = 0.0
    segments_so_far: int = 0
    completed_at_ms: int | None = None
    estimated_bytes: int = 0
    progress: TranscriptionProgress | None = None
    result: TranscriptionResult | None = None
    error: AsrError | None = None
    subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any] | None]]] = field(
        default_factory=list
    )

    def snapshot(self) -> AsrJobRecord:
        return AsrJobRecord(
            job_id=self.job_id,
            tenant_id=self.tenant_id,
            user_id=self.user_id,
            state=self.state,
            created_at_ms=self.created_at_ms,
            updated_at_ms=self.updated_at_ms,
            progress=self.progress,
            result=self.result,
            error=self.error,
            stage=self.stage,
            progress_pct=self.progress_pct,
            segments_so_far=self.segments_so_far,
        )

    def event_dict(self, *, message: str = "") -> dict[str, Any]:
        processed = self.progress.processed_seconds if self.progress is not None else 0.0
        total = self.progress.total_seconds if self.progress is not None else 0.0
        total_audio: float | None = round(total, 3) if total > 0.0 else None
        total_segments: int | None = self.segments_so_far if self.state is AsrJobState.COMPLETED else None
        return {
            "job_id": self.job_id,
            "jobId": self.job_id,
            "stage": self.stage,
            "state": self.state.value,
            "progress_pct": round(self.progress_pct, 2),
            "progressPct": round(self.progress_pct, 2),
            "processed_seconds": round(processed, 3),
            "processedSeconds": round(processed, 3),
            "total_seconds": round(total, 3),
            "totalAudioSeconds": total_audio,
            "segments_so_far": self.segments_so_far,
            "processedSegments": self.segments_so_far,
            "totalSegments": total_segments,
            "isTerminal": self.state in _terminal_states(),
            "message": message,
            "updated_at_ms": self.updated_at_ms,
        }


_ITER_SENTINEL: object = object()
# (tenant, user, sha256, provider_id, model_id, model_version, language, decoding_mode,
#  effective_beam_width, audio_track_index, vad_threshold, vad_min_speech_ms,
#  vad_min_silence_ms, vad_speech_pad_ms, vad_max_utterance_ms, config_generation)
_DedupKey = tuple[
    str,
    str,
    str,
    str,
    str,
    str,
    str,
    str,
    int,
    int | None,
    float,
    int,
    int,
    int,
    int,
    int,
]


class TranscriptionService:
    """End-to-end streaming audio transcription service with admission control, async jobs, and dedup cache."""

    def __init__(
        self,
        config: AsrConfig | None = None,
        *,
        registry: AsrProviderRegistry | None = None,
        scheduler: AsrInferenceScheduler | None = None,
        model_manager: AsrModelManager | None = None,
        metrics: AsrMetrics | None = None,
        vad_backend: VadBackend | None = None,
        admission: AsrAdmissionController | None = None,
        allowed_media_root: Path | None = None,
        cache_max_entries: int = 128,
        max_tracked_jobs: int = 1024,
        io_executor_workers: int = 4,
        enabled: bool = True,
    ) -> None:
        self._config = config if config is not None else AsrConfig()
        self._config.validate()
        self._config_generation: int = 1
        self._enabled = bool(enabled)
        self._model_manager = (
            model_manager
            if model_manager is not None
            else AsrModelManager(
                self._config.model_cache_dir,
                offline_mode=self._config.offline_mode,
            )
        )
        self._metrics = metrics if metrics is not None else AsrMetrics()
        self._admission = admission if admission is not None else AsrAdmissionController(config=self._config)

        if registry is not None:
            self._registry = registry
        else:
            self._registry = AsrProviderRegistry()
            self._registry.register(KanariaAsrProvider(self._config, self._model_manager))

        self._schedulers_lock = threading.Lock()
        self._schedulers: dict[str, AsrInferenceScheduler] = {}
        self._owned_schedulers: list[AsrInferenceScheduler] = []
        if scheduler is not None:
            default_provider = self._registry.get(AsrProviderRegistry.DEFAULT_JAPANESE_PROVIDER_ID)
            if default_provider is not None:
                self._schedulers[default_provider.provider_id] = scheduler
            else:
                self._schedulers["__default__"] = scheduler
        self._injected_scheduler = scheduler

        self._default_vad_backend = vad_backend
        self._allowed_media_root = allowed_media_root

        self._cache_lock = threading.Lock()
        self._cache_max_entries = max(1, int(cache_max_entries))
        self._dedup_cache: OrderedDict[_DedupKey, tuple[TranscriptionResult, int]] = OrderedDict()
        self._dedup_cache_bytes: int = 0

        self._jobs_lock = threading.Lock()
        self._max_tracked_jobs = max(1, int(max_tracked_jobs))
        self._jobs: OrderedDict[str, _MutableJobEntry] = OrderedDict()
        self._job_result_bytes: int = 0

        self._io_executor = ThreadPoolExecutor(
            max_workers=max(1, int(io_executor_workers)),
            thread_name_prefix="asr-io",
        )
        self._background_tasks: set[asyncio.Task[None]] = set()

    @property
    def config(self) -> AsrConfig:
        """Return the service configuration."""
        return self._config

    @property
    def config_generation(self) -> int:
        """Return the monotonic configuration generation counter."""
        return self._config_generation

    @property
    def admission(self) -> AsrAdmissionController:
        """Return the active admission controller."""
        return self._admission

    @property
    def enabled(self) -> bool:
        """Return True if native ASR is enabled."""
        return self._enabled and bool(getattr(self._config, "enabled", True))

    @enabled.setter
    def enabled(self, value: bool) -> None:
        self._enabled = bool(value)

    @property
    def registry(self) -> AsrProviderRegistry:
        """Return the ASR provider registry."""
        return self._registry

    @property
    def metrics(self) -> AsrMetrics:
        """Return the operational metrics tracker."""
        return self._metrics

    def apply_config(self, new_config: AsrConfig, *, enabled: bool | None = None) -> None:
        """Dynamically apply validated configuration changes and bump cache generation."""
        new_config.validate()
        self._config = new_config
        self._config_generation += 1
        if enabled is not None:
            self._enabled = bool(enabled)
        self._admission.apply_config(new_config)
        with self._schedulers_lock:
            schedulers = list(self._schedulers.values())
        for sched in schedulers:
            sched.apply_config(new_config)

    def _scheduler_for(self, provider: AsrProvider) -> AsrInferenceScheduler:
        with self._schedulers_lock:
            existing = self._schedulers.get(provider.provider_id)
            if existing is not None:
                return existing
            if self._injected_scheduler is not None and "__default__" in self._schedulers:
                return self._injected_scheduler
            created = AsrInferenceScheduler(provider, self._config, self._metrics)
            self._schedulers[provider.provider_id] = created
            self._owned_schedulers.append(created)
            return created

    def _job_result_ttl_ms(self) -> int:
        ttl_s = float(getattr(self._config, "job_result_ttl_seconds", _DEFAULT_JOB_RESULT_TTL_SECONDS))
        return max(0, int(ttl_s * 1000.0))

    def _notify_subscribers_locked(
        self,
        entry: _MutableJobEntry,
        event: dict[str, Any],
        *,
        is_terminal: bool = False,
    ) -> None:
        if not entry.subscribers:
            return
        for loop, queue in list(entry.subscribers):
            if loop.is_closed():
                continue

            def _push(
                q: asyncio.Queue[dict[str, Any] | None] = queue,
                ev: dict[str, Any] = event,
                term: bool = is_terminal,
            ) -> None:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    q.put_nowait(ev)
                except asyncio.QueueFull:
                    pass
                if term:
                    if q.full():
                        try:
                            q.get_nowait()
                        except asyncio.QueueEmpty:
                            pass
                    try:
                        q.put_nowait(None)
                    except asyncio.QueueFull:
                        pass

            loop.call_soon_threadsafe(_push)
        if is_terminal:
            entry.subscribers.clear()

    def _evict_terminal_jobs_locked(self, now_ms: int) -> None:
        terminal_set = _terminal_states()
        ttl_ms = self._job_result_ttl_ms()
        max_bytes = self._admission.max_result_cache_bytes

        # Pass 1: Evict expired terminal jobs first.
        if ttl_ms > 0:
            expired_ids = [
                jid
                for jid, ent in self._jobs.items()
                if ent.state in terminal_set
                and ent.completed_at_ms is not None
                and (now_ms - ent.completed_at_ms) >= ttl_ms
            ]
            for jid in expired_ids:
                removed = self._jobs.pop(jid, None)
                if removed is not None:
                    self._job_result_bytes = max(0, self._job_result_bytes - removed.estimated_bytes)

        # Pass 2: Evict oldest TERMINAL jobs until within both count and byte budgets.
        # Never evict active (non-terminal) jobs!
        if len(self._jobs) > self._max_tracked_jobs or self._job_result_bytes > max_bytes:
            for jid in list(self._jobs.keys()):
                if len(self._jobs) <= self._max_tracked_jobs and self._job_result_bytes <= max_bytes:
                    break
                ent = self._jobs.get(jid)
                if ent is None or ent.state not in terminal_set:
                    continue
                self._jobs.pop(jid, None)
                self._job_result_bytes = max(0, self._job_result_bytes - ent.estimated_bytes)

        self._admission.update_result_cache_bytes(self._job_result_bytes + self._dedup_cache_bytes)

    def _register_job(
        self,
        job_id: str,
        tenant_id: str,
        user_id: str,
        cancel_token: CancellationToken,
        *,
        initial_state: AsrJobState | None = None,
    ) -> _MutableJobEntry:
        now_ms = int(time.time() * 1000)
        state = initial_state if initial_state is not None else _state_accepted()
        entry = _MutableJobEntry(
            job_id=job_id,
            tenant_id=tenant_id,
            user_id=user_id,
            state=state,
            cancel_token=cancel_token,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            stage=state.value,
        )
        with self._jobs_lock:
            self._evict_terminal_jobs_locked(now_ms)
            self._jobs[job_id] = entry
            self._jobs.move_to_end(job_id)
            self._evict_terminal_jobs_locked(now_ms)
        return entry

    def _transition_state(
        self,
        entry: _MutableJobEntry,
        new_state: AsrJobState,
        *,
        stage: str | None = None,
        progress: TranscriptionProgress | None = None,
        progress_pct: float | None = None,
        segments_so_far: int | None = None,
        result: TranscriptionResult | None = None,
        error: AsrError | None = None,
        message: str = "",
    ) -> bool:
        """Atomically transition job state; forbids leaving terminal states and resolves cancel races."""
        terminal_set = _terminal_states()
        cancelling_state = _state_cancelling()
        now_ms = int(time.time() * 1000)
        with self._jobs_lock:
            if entry.state in terminal_set:
                return False

            # Deterministic completion-vs-cancellation race resolution:
            # If cancellation was requested before COMPLETED committed, finalize CANCELLED and discard result.
            if new_state is AsrJobState.COMPLETED and (
                entry.state is cancelling_state or entry.cancel_token.is_cancelled
            ):
                new_state = AsrJobState.CANCELLED
                result = None
                error = AsrError(
                    AsrErrorCode.CANCELLED,
                    entry.cancel_token.reason or "Transcription cancelled",
                )
                stage = "cancelled"

            entry.state = new_state
            entry.updated_at_ms = now_ms
            if stage is not None:
                entry.stage = stage
            else:
                entry.stage = new_state.value
            if progress is not None:
                entry.progress = progress
            if progress_pct is not None:
                entry.progress_pct = max(0.0, min(100.0, float(progress_pct)))
            if segments_so_far is not None:
                entry.segments_so_far = segments_so_far
            if result is not None:
                old_bytes = entry.estimated_bytes
                new_bytes = _estimate_result_bytes(result)
                entry.result = result
                entry.estimated_bytes = new_bytes
                self._job_result_bytes = max(0, self._job_result_bytes - old_bytes) + new_bytes
            if error is not None:
                entry.error = error

            is_term = new_state in terminal_set
            if is_term:
                entry.completed_at_ms = now_ms
                if new_state is AsrJobState.COMPLETED:
                    entry.progress_pct = 100.0
                self._evict_terminal_jobs_locked(now_ms)

            ev = entry.event_dict(message=message)
            self._notify_subscribers_locked(entry, ev, is_terminal=is_term)
            return True

    def get_job(self, job_id: str, tenant_id: str, user_id: str) -> AsrJobRecord | None:
        """Return a tenant- and user-isolated job snapshot, or None if not found/unauthorized."""
        now_ms = int(time.time() * 1000)
        with self._jobs_lock:
            self._evict_terminal_jobs_locked(now_ms)
            entry = self._jobs.get(job_id)
            if entry is None:
                return None
            if entry.tenant_id != tenant_id or entry.user_id != user_id:
                return None
            return entry.snapshot()

    def cancel_job(
        self,
        job_id: str,
        tenant_id: str,
        user_id: str,
        *,
        reason: str = "cancelled",
    ) -> bool:
        """Cancel a job strictly owned by ``(tenant_id, user_id)``."""
        terminal_set = _terminal_states()
        cancelling_state = _state_cancelling()
        now_ms = int(time.time() * 1000)
        with self._jobs_lock:
            entry = self._jobs.get(job_id)
            if entry is None or entry.tenant_id != tenant_id or entry.user_id != user_id:
                return False
            if entry.state in terminal_set:
                return False
            if entry.state is not cancelling_state:
                entry.state = cancelling_state
                entry.stage = "cancelling"
                entry.updated_at_ms = now_ms
                self._notify_subscribers_locked(
                    entry,
                    entry.event_dict(message=reason),
                    is_terminal=False,
                )
            token = entry.cancel_token
        token.cancel(reason)
        return True

    async def subscribe_job_events(
        self,
        job_id: str,
        tenant_id: str,
        user_id: str,
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield structured progress event dicts for SSE streaming until the job reaches a terminal state."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=_SUBSCRIBER_QUEUE_MAXSIZE)
        terminal_set = _terminal_states()

        with self._jobs_lock:
            entry = self._jobs.get(job_id)
            if entry is None or entry.tenant_id != tenant_id or entry.user_id != user_id:
                raise AsrError(AsrErrorCode.PERMISSION_DENIED, "ASR job not found or unauthorized.")
            initial_event = entry.event_dict()
            already_terminal = entry.state in terminal_set
            if not already_terminal:
                entry.subscribers.append((loop, queue))

        yield initial_event
        if already_terminal:
            return

        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            with self._jobs_lock:
                if entry is not None:
                    entry.subscribers = [(lp, q) for lp, q in entry.subscribers if q is not queue]

    def _cache_get(self, key: _DedupKey) -> TranscriptionResult | None:
        with self._cache_lock:
            hit = self._dedup_cache.get(key)
            if hit is not None:
                self._dedup_cache.move_to_end(key)
                return hit[0]
            return None

    def _cache_put(self, key: _DedupKey, value: TranscriptionResult) -> None:
        est = _estimate_result_bytes(value)
        max_bytes = self._admission.max_result_cache_bytes
        if est > max_bytes:
            return
        with self._cache_lock:
            old = self._dedup_cache.pop(key, None)
            if old is not None:
                self._dedup_cache_bytes = max(0, self._dedup_cache_bytes - old[1])
            self._dedup_cache[key] = (value, est)
            self._dedup_cache_bytes += est
            self._dedup_cache.move_to_end(key)
            while (
                len(self._dedup_cache) > self._cache_max_entries or self._dedup_cache_bytes > max_bytes
            ) and self._dedup_cache:
                _, (_, evicted_bytes) = self._dedup_cache.popitem(last=False)
                self._dedup_cache_bytes = max(0, self._dedup_cache_bytes - evicted_bytes)
            self._admission.update_result_cache_bytes(self._job_result_bytes + self._dedup_cache_bytes)

    def _emit_progress(
        self,
        entry: _MutableJobEntry,
        callback: Callable[[TranscriptionProgress], None] | None,
        *,
        state: AsrJobState,
        stage: str,
        completed_chunks: int,
        processed_seconds: float,
        total_seconds: float,
        result: TranscriptionResult | None = None,
        message: str = "",
    ) -> bool:
        pct = 0.0
        if state is AsrJobState.COMPLETED:
            pct = 100.0
        elif total_seconds > 0.0:
            pct = min(99.0, max(0.0, (processed_seconds / total_seconds) * 100.0))

        progress = TranscriptionProgress(
            state=state,
            completed_chunks=completed_chunks,
            total_chunks=completed_chunks,
            processed_seconds=round(processed_seconds, 3),
            total_seconds=round(total_seconds, 3),
            message=message,
        )
        committed = self._transition_state(
            entry,
            state,
            stage=stage,
            progress=progress,
            progress_pct=pct,
            segments_so_far=completed_chunks,
            result=result,
            message=message,
        )
        if committed and callback is not None:
            callback(progress)
        return committed

    async def _run_in_io(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        if kwargs:
            return await loop.run_in_executor(self._io_executor, lambda: func(*args, **kwargs))
        return await loop.run_in_executor(self._io_executor, func, *args)

    def submit_job(
        self,
        request: TranscriptionRequest,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
        audio_track_index: int | None = None,
        cancel_token: CancellationToken | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
        vad_backend: VadBackend | None = None,
        owns_vad: bool | None = None,
        job_id: str | None = None,
        is_video: bool = False,
        cleanup_path: Path | None = None,
    ) -> AsrJobRecord:
        """Admit an async transcription job, spawn background execution, and return job snapshot immediately."""
        acquired_job = False
        handed_off = False
        eff_tenant = tenant_id if tenant_id is not None else str(request.metadata.get("tenant_id", ""))
        eff_user = user_id if user_id is not None else str(request.metadata.get("user_id", ""))
        try:
            if not self.enabled:
                raise AsrError(
                    AsrErrorCode.PROVIDER_UNAVAILABLE,
                    "Native ASR is disabled by configuration.",
                )

            provider = self._registry.resolve(
                request.language,
                requested_provider_id=request.provider_id,
                allow_external_fallback=request.allow_external_fallback or self._config.allow_external_fallback,
            )

            timeout_seconds = (
                request.timeout_seconds if request.timeout_seconds is not None else self._config.timeout_seconds
            )
            if timeout_seconds <= 0.0:
                raise AsrError(AsrErrorCode.TIMEOUT, "timeout_seconds must be > 0.")

            token = (
                cancel_token
                if cancel_token is not None
                else (request.cancellation_token if request.cancellation_token is not None else CancellationToken())
            )
            cb = progress_callback if progress_callback is not None else request.progress_callback
            jid = job_id or f"tx-{uuid.uuid4().hex[:12]}"

            self._admission.acquire_job(eff_tenant, eff_user)
            acquired_job = True
            job_entry = self._register_job(jid, eff_tenant, eff_user, token, initial_state=_state_accepted())
            self._transition_state(job_entry, AsrJobState.QUEUED, stage="queued")
            snapshot = job_entry.snapshot()

            async def _runner() -> None:
                try:
                    await self._execute_job(
                        request=request,
                        provider=provider,
                        job_entry=job_entry,
                        eff_tenant=eff_tenant,
                        eff_user=eff_user,
                        audio_track_index=audio_track_index,
                        token=token,
                        cb=cb,
                        vad_backend=vad_backend,
                        owns_vad=owns_vad,
                        timeout_seconds=timeout_seconds,
                        is_video=is_video,
                    )
                except AsrError:
                    # Terminal state and error are already recorded on job_entry.
                    pass
                except Exception:
                    pass
                finally:
                    self._admission.release_job(eff_tenant, eff_user)
                    if cleanup_path is not None:
                        await self._run_in_io(cleanup_path.unlink, True)

            task = asyncio.create_task(_runner(), name=f"asr-job-{jid}")
            handed_off = True
            self._background_tasks.add(task)
            task.add_done_callback(self._background_tasks.discard)
            return snapshot
        except BaseException:
            if not handed_off:
                if acquired_job:
                    self._admission.release_job(eff_tenant, eff_user)
                if cleanup_path is not None:
                    cleanup_path.unlink(missing_ok=True)
                if _should_close_vad(vad_backend, owns_vad):
                    _close_vad_safely(vad_backend)
            raise

    async def transcribe(
        self,
        request: TranscriptionRequest,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
        audio_track_index: int | None = None,
        cancel_token: CancellationToken | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
        vad_backend: VadBackend | None = None,
        owns_vad: bool | None = None,
        job_id: str | None = None,
    ) -> TranscriptionResult:
        """Transcribe in-memory PCM samples, raw audio bytes, or a streaming audio/video file."""
        acquired_job = False
        handed_off = False
        eff_tenant = tenant_id if tenant_id is not None else str(request.metadata.get("tenant_id", ""))
        eff_user = user_id if user_id is not None else str(request.metadata.get("user_id", ""))
        try:
            if not self.enabled:
                raise AsrError(
                    AsrErrorCode.PROVIDER_UNAVAILABLE,
                    "Native ASR is disabled by configuration.",
                )

            provider = self._registry.resolve(
                request.language,
                requested_provider_id=request.provider_id,
                allow_external_fallback=request.allow_external_fallback or self._config.allow_external_fallback,
            )

            timeout_seconds = (
                request.timeout_seconds if request.timeout_seconds is not None else self._config.timeout_seconds
            )
            if timeout_seconds <= 0.0:
                raise AsrError(AsrErrorCode.TIMEOUT, "timeout_seconds must be > 0.")

            token = (
                cancel_token
                if cancel_token is not None
                else (request.cancellation_token if request.cancellation_token is not None else CancellationToken())
            )
            cb = progress_callback if progress_callback is not None else request.progress_callback
            jid = job_id or f"tx-{uuid.uuid4().hex[:12]}"

            self._admission.acquire_job(eff_tenant, eff_user)
            acquired_job = True
            job_entry = self._register_job(jid, eff_tenant, eff_user, token, initial_state=_state_accepted())
            self._transition_state(job_entry, AsrJobState.QUEUED, stage="queued")
            handed_off = True
            return await self._execute_job(
                request=request,
                provider=provider,
                job_entry=job_entry,
                eff_tenant=eff_tenant,
                eff_user=eff_user,
                audio_track_index=audio_track_index,
                token=token,
                cb=cb,
                vad_backend=vad_backend,
                owns_vad=owns_vad,
                timeout_seconds=timeout_seconds,
                is_video=False,
            )
        except BaseException:
            if not handed_off and _should_close_vad(vad_backend, owns_vad):
                _close_vad_safely(vad_backend)
            raise
        finally:
            if acquired_job:
                self._admission.release_job(eff_tenant, eff_user)

    async def _execute_job(
        self,
        *,
        request: TranscriptionRequest,
        provider: AsrProvider,
        job_entry: _MutableJobEntry,
        eff_tenant: str,
        eff_user: str,
        audio_track_index: int | None,
        token: CancellationToken,
        cb: Callable[[TranscriptionProgress], None] | None,
        vad_backend: VadBackend | None,
        owns_vad: bool | None,
        timeout_seconds: float,
        is_video: bool,
    ) -> TranscriptionResult:
        scheduler = self._scheduler_for(provider)
        decoding_mode = request.decoding_mode or self._config.decoding_mode
        eff_beam_width = self._config.beam_width if decoding_mode is AsrDecodingMode.BEAM_SEARCH else 1
        jid = job_entry.job_id

        t_wall_start = time.monotonic()
        deadline = t_wall_start + timeout_seconds
        temp_path: Path | None = None
        active_vad: VadBackend | None = vad_backend
        should_close_vad: bool = _should_close_vad(vad_backend, owns_vad)

        try:
            token.raise_if_cancelled()
            self._transition_state(job_entry, _state_preprocessing(), stage="preprocessing")

            resolved_path: Path | None = None
            pcm_arr: NDArray[np.float32] | None = None
            total_seconds: float = 0.0
            eff_track_index = audio_track_index

            if request.audio_samples is not None:
                pcm_arr = np.ascontiguousarray(np.asarray(request.audio_samples, dtype=np.float32))
                if pcm_arr.ndim != 1:
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        f"Expected 1-D PCM samples, got shape {pcm_arr.shape}.",
                    )
                if not bool(np.all(np.isfinite(pcm_arr))):
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        "PCM samples contain non-finite (NaN or Inf) values.",
                    )
                if request.sample_rate <= 0:
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        f"sample_rate must be > 0, got {request.sample_rate}.",
                    )
                total_seconds = float(pcm_arr.shape[0]) / float(request.sample_rate)
                if total_seconds > self._config.max_audio_duration_seconds:
                    raise AsrError(
                        AsrErrorCode.AUDIO_TOO_LONG,
                        (
                            f"Audio duration ({total_seconds:.1f}s) exceeds maximum "
                            f"({self._config.max_audio_duration_seconds:.1f}s)."
                        ),
                    )
                content_sha256 = str(await self._run_in_io(_sha256_pcm, pcm_arr, request.sample_rate))
            elif request.audio_path is not None:
                resolved_path = validate_media_path(
                    request.audio_path,
                    allowed_root=self._allowed_media_root,
                    max_bytes=self._config.max_input_bytes,
                )
                async with self._admission.async_ffmpeg_slot(timeout_seconds=min(5.0, timeout_seconds)):
                    probe = await self._run_in_io(
                        probe_media,
                        resolved_path,
                        timeout_seconds=min(15.0, timeout_seconds),
                        use_default_semaphore=False,
                    )
                if not probe.audio_streams:
                    if is_video:
                        empty_result = TranscriptionResult(
                            text="",
                            language=request.language,
                            provider_id=provider.provider_id,
                            provider_kind=provider.capabilities.kind,
                            model_id=self._config.model_id,
                            duration_seconds=round((probe.duration_ms or 0) / 1000.0, 4),
                            processing_seconds=round(time.monotonic() - t_wall_start, 4),
                            decoding_mode=decoding_mode,
                            segments=(),
                            untrusted_data=True,
                        )
                        self._emit_progress(
                            job_entry,
                            cb,
                            state=AsrJobState.COMPLETED,
                            stage="completed",
                            completed_chunks=0,
                            processed_seconds=empty_result.duration_seconds,
                            total_seconds=empty_result.duration_seconds,
                            result=empty_result,
                        )
                        return empty_result
                    raise AsrError(AsrErrorCode.INVALID_AUDIO, "Media file contains no audio streams.")
                if is_video and eff_track_index is None:
                    eff_track_index = 0
                if eff_track_index is not None and (eff_track_index < 0 or eff_track_index >= len(probe.audio_streams)):
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        (
                            f"Requested audio_track_index={eff_track_index} out of range "
                            f"(found {len(probe.audio_streams)} audio stream(s))."
                        ),
                        details={"audio_track_index": eff_track_index, "available_tracks": len(probe.audio_streams)},
                    )
                if probe.duration_ms is not None:
                    total_seconds = probe.duration_ms / 1000.0
                    if total_seconds > self._config.max_audio_duration_seconds:
                        raise AsrError(
                            AsrErrorCode.AUDIO_TOO_LONG,
                            (
                                f"Audio duration ({total_seconds:.1f}s) exceeds maximum "
                                f"({self._config.max_audio_duration_seconds:.1f}s)."
                            ),
                        )
                content_sha256 = str(await self._run_in_io(_sha256_file, resolved_path))
            elif request.audio_bytes is not None:
                if len(request.audio_bytes) > self._config.max_input_bytes:
                    raise AsrError(
                        AsrErrorCode.AUDIO_TOO_LONG,
                        f"Audio payload ({len(request.audio_bytes)} bytes) exceeds max_input_bytes.",
                    )
                raw_ext = str(request.metadata.get("extension", ".wav")).strip().lower()
                if not raw_ext or "/" in raw_ext or "\\" in raw_ext or "\x00" in raw_ext or ".." in raw_ext:
                    raise AsrError(
                        AsrErrorCode.UNSUPPORTED_FORMAT,
                        f"Unsupported or unsafe audio extension {raw_ext!r}.",
                        details={"extension": raw_ext},
                    )
                ext = raw_ext if raw_ext.startswith(".") else f".{raw_ext}"
                if ext not in SUPPORTED_MEDIA_EXTENSIONS:
                    raise AsrError(
                        AsrErrorCode.UNSUPPORTED_FORMAT,
                        f"Unsupported audio extension {ext!r}.",
                        details={"extension": ext},
                    )
                temp_path, content_sha256 = await self._run_in_io(_write_temp_and_hash, request.audio_bytes, ext)
                resolved_path = temp_path
                async with self._admission.async_ffmpeg_slot(timeout_seconds=min(5.0, timeout_seconds)):
                    probe = await self._run_in_io(
                        probe_media,
                        resolved_path,
                        timeout_seconds=min(15.0, timeout_seconds),
                        use_default_semaphore=False,
                    )
                if not probe.audio_streams:
                    raise AsrError(AsrErrorCode.INVALID_AUDIO, "Audio payload contains no audio streams.")
                if probe.duration_ms is not None:
                    total_seconds = probe.duration_ms / 1000.0
                    if total_seconds > self._config.max_audio_duration_seconds:
                        raise AsrError(
                            AsrErrorCode.AUDIO_TOO_LONG,
                            (
                                f"Audio duration ({total_seconds:.1f}s) exceeds maximum "
                                f"({self._config.max_audio_duration_seconds:.1f}s)."
                            ),
                        )
            else:
                raise AsrError(
                    AsrErrorCode.INVALID_AUDIO,
                    "One of audio_samples, audio_path, or audio_bytes must be provided.",
                )

            dedup_key: _DedupKey = (
                eff_tenant,
                eff_user,
                content_sha256,
                provider.provider_id,
                self._config.model_id,
                provider.capabilities.model_version,
                request.language,
                decoding_mode.value,
                eff_beam_width,
                eff_track_index,
                round(float(self._config.vad_threshold), 4),
                int(self._config.vad_min_speech_ms),
                int(self._config.vad_min_silence_ms),
                int(self._config.vad_speech_pad_ms),
                int(self._config.vad_max_utterance_ms),
                self._config_generation,
            )

            cached = self._cache_get(dedup_key)
            if cached is not None:
                token.raise_if_cancelled()
                committed = self._emit_progress(
                    job_entry,
                    cb,
                    state=AsrJobState.COMPLETED,
                    stage="completed",
                    completed_chunks=len(cached.segments),
                    processed_seconds=cached.duration_seconds,
                    total_seconds=cached.duration_seconds,
                    result=cached,
                    message="cache_hit",
                )
                if not committed or job_entry.state is AsrJobState.CANCELLED:
                    raise AsrError(AsrErrorCode.CANCELLED, token.reason or "Transcription cancelled")
                return cached

            self._emit_progress(
                job_entry,
                cb,
                state=AsrJobState.RUNNING,
                stage="running",
                completed_chunks=0,
                processed_seconds=0.0,
                total_seconds=total_seconds,
            )

            if vad_backend is not None:
                active_vad = vad_backend
                should_close_vad = _should_close_vad(vad_backend, owns_vad)
            elif self._default_vad_backend is not None:
                active_vad = self._default_vad_backend
                should_close_vad = False
            else:
                active_vad = SileroVadOnnx(self._model_manager, config=self._config)
                should_close_vad = True

            await self._run_in_io(active_vad.reset_state)

            max_mem_mb = getattr(self._config, "max_memory_mb", None)
            is_low_mem = self._config.preset is AsrResourcePreset.LOW_RESOURCE or (
                isinstance(max_mem_mb, (int, float)) and not isinstance(max_mem_mb, bool) and max_mem_mb <= 768
            )
            eff_max_utterance_ms = (
                min(int(self._config.vad_max_utterance_ms), 20000)
                if is_low_mem
                else int(self._config.vad_max_utterance_ms)
            )
            segmenter = VadSegmenter(
                active_vad,
                threshold=self._config.vad_threshold,
                min_speech_ms=self._config.vad_min_speech_ms,
                min_silence_ms=self._config.vad_min_silence_ms,
                speech_pad_ms=self._config.vad_speech_pad_ms,
                max_utterance_ms=eff_max_utterance_ms,
                sample_rate_hz=TARGET_SAMPLE_RATE_HZ,
            )

            segments: list[TranscriptionSegment] = []

            async def _transcribe_utterance(utt_pcm: NDArray[np.float32], start_ms: int, end_ms: int) -> None:
                token.raise_if_cancelled()
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise AsrError(
                        AsrErrorCode.TIMEOUT,
                        f"Transcription job '{jid}' timed out after {timeout_seconds}s.",
                        retryable=True,
                    )

                utt_req = TranscriptionRequest(
                    audio_samples=utt_pcm,
                    sample_rate=TARGET_SAMPLE_RATE_HZ,
                    language=request.language,
                    provider_id=provider.provider_id,
                    decoding_mode=decoding_mode,
                    priority=request.priority,
                    allow_external_fallback=request.allow_external_fallback,
                    timeout_seconds=remaining,
                    cancellation_token=token,
                )
                utt_result = await scheduler.submit(utt_req)
                cleaned = utt_result.text.strip()
                if cleaned:
                    segments.append(
                        TranscriptionSegment(
                            text=cleaned,
                            start_seconds=round(start_ms / 1000.0, 3),
                            end_seconds=round(end_ms / 1000.0, 3),
                            confidence=None,
                            tokens=(),
                            speaker=None,
                        )
                    )

                self._emit_progress(
                    job_entry,
                    cb,
                    state=AsrJobState.RUNNING,
                    stage="running",
                    completed_chunks=len(segments),
                    processed_seconds=end_ms / 1000.0,
                    total_seconds=total_seconds,
                )

            def _process_chunk_sync(chunk: NDArray[np.float32]) -> list[VadUtterance]:
                with self._admission.vad_slot(timeout_seconds=min(5.0, max(0.5, deadline - time.monotonic()))):
                    return segmenter.process_chunk(chunk)

            def _flush_sync() -> list[VadUtterance]:
                with self._admission.vad_slot(timeout_seconds=min(5.0, max(0.5, deadline - time.monotonic()))):
                    return segmenter.flush()

            if pcm_arr is not None:
                chunk_iter: Iterator[NDArray[np.float32]] = _iter_pcm_chunks(
                    pcm_arr,
                    sample_rate_hz=request.sample_rate,
                    chunk_samples=VAD_CHUNK_SAMPLES,
                )
                while True:
                    token.raise_if_cancelled()
                    if time.monotonic() > deadline:
                        raise AsrError(
                            AsrErrorCode.TIMEOUT,
                            f"Transcription job '{jid}' timed out after {timeout_seconds}s.",
                            retryable=True,
                        )
                    nxt_pcm = await self._run_in_io(next, chunk_iter, _ITER_SENTINEL)
                    if nxt_pcm is _ITER_SENTINEL:
                        break
                    assert isinstance(nxt_pcm, np.ndarray)
                    utterances: list[VadUtterance] = await self._run_in_io(_process_chunk_sync, nxt_pcm)
                    del nxt_pcm
                    for utt in utterances:
                        await _transcribe_utterance(utt.pcm_f32, utt.start_ms, utt.end_ms)
                    utterances.clear()
                    if (
                        segmenter.sample_offset / float(TARGET_SAMPLE_RATE_HZ)
                    ) > self._config.max_audio_duration_seconds:
                        raise AsrError(
                            AsrErrorCode.AUDIO_TOO_LONG,
                            (
                                f"Streamed audio duration exceeds maximum "
                                f"({self._config.max_audio_duration_seconds:.1f}s)."
                            ),
                        )
            else:
                assert resolved_path is not None
                async with self._admission.async_ffmpeg_slot(timeout_seconds=min(5.0, max(0.5, timeout_seconds))):
                    stream_iter = stream_pcm_16k_mono(
                        resolved_path,
                        chunk_samples=VAD_CHUNK_SAMPLES,
                        audio_track_index=eff_track_index,
                        cancel_token=token,
                        timeout_seconds=max(1.0, deadline - time.monotonic()),
                        use_default_semaphore=False,
                    )
                    try:
                        while True:
                            token.raise_if_cancelled()
                            if time.monotonic() > deadline:
                                raise AsrError(
                                    AsrErrorCode.TIMEOUT,
                                    f"Transcription job '{jid}' timed out after {timeout_seconds}s.",
                                    retryable=True,
                                )
                            nxt = await self._run_in_io(next, stream_iter, _ITER_SENTINEL)
                            if nxt is _ITER_SENTINEL:
                                break
                            assert isinstance(nxt, np.ndarray)
                            utterances_s: list[VadUtterance] = await self._run_in_io(_process_chunk_sync, nxt)
                            del nxt
                            for utt in utterances_s:
                                await _transcribe_utterance(utt.pcm_f32, utt.start_ms, utt.end_ms)
                            utterances_s.clear()
                            if (
                                segmenter.sample_offset / float(TARGET_SAMPLE_RATE_HZ)
                            ) > self._config.max_audio_duration_seconds:
                                raise AsrError(
                                    AsrErrorCode.AUDIO_TOO_LONG,
                                    (
                                        f"Streamed audio duration exceeds maximum "
                                        f"({self._config.max_audio_duration_seconds:.1f}s)."
                                    ),
                                )
                    finally:
                        close_fn = getattr(stream_iter, "close", None)
                        if callable(close_fn):
                            await self._run_in_io(close_fn)

            flushed_utts: list[VadUtterance] = await self._run_in_io(_flush_sync)
            for utt in flushed_utts:
                await _transcribe_utterance(utt.pcm_f32, utt.start_ms, utt.end_ms)

            token.raise_if_cancelled()

            streamed_seconds = segmenter.sample_offset / float(TARGET_SAMPLE_RATE_HZ)
            final_duration_seconds = total_seconds if total_seconds > 0.0 else streamed_seconds
            processing_seconds = time.monotonic() - t_wall_start
            joined_text = (
                "\n".join(seg.text for seg in segments) if len(segments) > 1 else (segments[0].text if segments else "")
            )

            result = TranscriptionResult(
                text=joined_text,
                language=request.language,
                provider_id=provider.provider_id,
                provider_kind=provider.capabilities.kind,
                model_id=self._config.model_id,
                duration_seconds=round(final_duration_seconds, 4),
                processing_seconds=round(processing_seconds, 4),
                decoding_mode=decoding_mode,
                segments=tuple(segments),
                untrusted_data=True,
            )

            committed = self._emit_progress(
                job_entry,
                cb,
                state=AsrJobState.COMPLETED,
                stage="completed",
                completed_chunks=len(segments),
                processed_seconds=final_duration_seconds,
                total_seconds=final_duration_seconds,
                result=result,
            )
            if not committed or job_entry.state is AsrJobState.CANCELLED:
                raise AsrError(AsrErrorCode.CANCELLED, token.reason or "Transcription cancelled")

            self._cache_put(dedup_key, result)
            if len(segments) >= 4 or final_duration_seconds >= 30.0:
                await self._run_in_io(gc.collect)
                await self._run_in_io(_trim_linux_heap)
            return result

        except AsrError as exc:
            terminal = AsrJobState.CANCELLED if exc.code is AsrErrorCode.CANCELLED else AsrJobState.FAILED
            self._transition_state(
                job_entry,
                terminal,
                stage=terminal.value,
                error=exc,
                message=exc.message,
            )
            raise
        except Exception as exc:
            wrapped = AsrError(
                AsrErrorCode.INFERENCE_FAILED,
                f"Unexpected transcription error ({type(exc).__name__}).",
            )
            self._transition_state(
                job_entry,
                AsrJobState.FAILED,
                stage="failed",
                error=wrapped,
                message=wrapped.message,
            )
            raise wrapped from exc
        finally:
            if active_vad is not None:
                if should_close_vad:
                    _close_vad_safely(active_vad)
                else:
                    try:
                        active_vad.reset_state()
                    except Exception:
                        pass
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    async def shutdown(self, *, wait: bool = True) -> None:
        """Cancel background jobs, shut down owned schedulers, and close the I/O executor."""
        tasks = list(self._background_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if wait and tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        with self._schedulers_lock:
            owned = list(self._owned_schedulers)
            self._owned_schedulers.clear()
        for sched in owned:
            await sched.shutdown(wait=wait)
        self._io_executor.shutdown(wait=False)


@dataclass(frozen=True, slots=True)
class FrameAnnotation:
    """Optional visual/frame annotation anchored to a video timestamp."""

    timestamp_ms: int
    description: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AnnotatedTranscriptSegment:
    """A transcript segment paired with overlapping visual frame annotations."""

    segment: TranscriptionSegment
    frame_annotations: tuple[FrameAnnotation, ...] = ()


@dataclass(frozen=True, slots=True)
class VideoTranscriptionResult:
    """Result of transcribing a video file, gracefully supporting silent/no-audio videos."""

    has_audio_track: bool
    audio_track_index: int | None
    probe_info: MediaProbeInfo
    transcription: TranscriptionResult | None
    annotated_segments: tuple[AnnotatedTranscriptSegment, ...] = ()
    untrusted_data: bool = True


class VideoTranscriptionService:
    """Video transcription wrapper handling stream probing, silent videos, and frame alignment."""

    def __init__(
        self,
        transcription_service: TranscriptionService,
        *,
        allowed_media_root: Path | None = None,
    ) -> None:
        self._transcription_service = transcription_service
        self._allowed_media_root = allowed_media_root

    async def transcribe_video(
        self,
        video_path: str | Path,
        *,
        language: str = "ja",
        audio_track_index: int | None = None,
        provider_id: str | None = None,
        decoding_mode: AsrDecodingMode | None = None,
        timeout_seconds: float | None = None,
        priority: AsrJobPriority = AsrJobPriority.BATCH,
        tenant_id: str = "",
        user_id: str = "",
        allow_external_fallback: bool = False,
        frame_annotations: Sequence[FrameAnnotation] | None = None,
        cancel_token: CancellationToken | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
        vad_backend: VadBackend | None = None,
        owns_vad: bool | None = None,
        job_id: str | None = None,
    ) -> VideoTranscriptionResult:
        """Probe and transcribe a video file's audio track and align optional frame annotations."""
        handed_off = False
        try:
            if not self._transcription_service.enabled:
                raise AsrError(
                    AsrErrorCode.PROVIDER_UNAVAILABLE,
                    "Native ASR is disabled by configuration.",
                )

            cfg = self._transcription_service.config
            resolved = validate_media_path(
                video_path,
                allowed_root=self._allowed_media_root,
                max_bytes=cfg.max_input_bytes,
            )
            async with self._transcription_service.admission.async_ffmpeg_slot(timeout_seconds=5.0):
                probe = await self._transcription_service._run_in_io(
                    probe_media,
                    resolved,
                    use_default_semaphore=False,
                )

            if probe.duration_ms is not None and (probe.duration_ms / 1000.0) > cfg.max_audio_duration_seconds:
                raise AsrError(
                    AsrErrorCode.AUDIO_TOO_LONG,
                    (
                        f"Video duration ({probe.duration_ms / 1000.0:.1f}s) exceeds maximum "
                        f"({cfg.max_audio_duration_seconds:.1f}s)."
                    ),
                )

            if not probe.audio_streams:
                if _should_close_vad(vad_backend, owns_vad):
                    _close_vad_safely(vad_backend)
                return VideoTranscriptionResult(
                    has_audio_track=False,
                    audio_track_index=None,
                    probe_info=probe,
                    transcription=None,
                    annotated_segments=(),
                    untrusted_data=True,
                )

            selected_track = 0 if audio_track_index is None else audio_track_index
            if selected_track < 0 or selected_track >= len(probe.audio_streams):
                raise AsrError(
                    AsrErrorCode.INVALID_AUDIO,
                    (
                        f"Requested audio_track_index={selected_track} out of range "
                        f"(found {len(probe.audio_streams)} audio stream(s))."
                    ),
                    details={"audio_track_index": selected_track, "available_tracks": len(probe.audio_streams)},
                )

            req = TranscriptionRequest(
                audio_path=resolved,
                language=language,
                provider_id=provider_id,
                decoding_mode=decoding_mode,
                priority=priority,
                allow_external_fallback=allow_external_fallback,
                timeout_seconds=timeout_seconds,
                cancellation_token=cancel_token,
                progress_callback=progress_callback,
            )

            handed_off = True
            tx_result = await self._transcription_service.transcribe(
                req,
                tenant_id=tenant_id,
                user_id=user_id,
                audio_track_index=selected_track,
                cancel_token=cancel_token,
                progress_callback=progress_callback,
                vad_backend=vad_backend,
                owns_vad=owns_vad,
                job_id=job_id,
            )
        except BaseException:
            if not handed_off and _should_close_vad(vad_backend, owns_vad):
                _close_vad_safely(vad_backend)
            raise

        annotations = tuple(frame_annotations) if frame_annotations else ()
        annotated: list[AnnotatedTranscriptSegment] = []
        for seg in tx_result.segments:
            seg_start_ms = round(seg.start_seconds * 1000.0)
            seg_end_ms = round(seg.end_seconds * 1000.0)
            overlapping = tuple(frame for frame in annotations if seg_start_ms <= frame.timestamp_ms <= seg_end_ms)
            annotated.append(AnnotatedTranscriptSegment(segment=seg, frame_annotations=overlapping))

        return VideoTranscriptionResult(
            has_audio_track=True,
            audio_track_index=selected_track,
            probe_info=probe,
            transcription=tx_result,
            annotated_segments=tuple(annotated),
            untrusted_data=True,
        )


__all__ = [
    "AnnotatedTranscriptSegment",
    "AsrJobRecord",
    "FrameAnnotation",
    "TranscriptionService",
    "VideoTranscriptionResult",
    "VideoTranscriptionService",
]
