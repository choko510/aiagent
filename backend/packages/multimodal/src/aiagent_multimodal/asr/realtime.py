"""Utterance-final realtime ASR session and tenant-isolated session manager (Wave 5 / R11)."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum

import numpy as np
from numpy.typing import NDArray

from aiagent_multimodal.asr.admission import AsrAdmissionController
from aiagent_multimodal.asr.config import AsrConfig
from aiagent_multimodal.asr.contracts import (
    AsrDecodingMode,
    AsrError,
    AsrErrorCode,
    AsrJobPriority,
    CancellationToken,
    TranscriptionRequest,
    TranscriptionSegment,
)
from aiagent_multimodal.asr.scheduler import AsrInferenceScheduler
from aiagent_multimodal.asr.vad import (
    VAD_CHUNK_SAMPLES,
    VAD_SAMPLE_RATE_HZ,
    VadBackend,
    VadSegmenter,
    VadUtterance,
)

_DEFAULT_MAX_SESSION_DURATION_SECONDS: float = 3600.0
_DEFAULT_IDLE_TIMEOUT_SECONDS: float = 300.0


class RealtimeEventKind(StrEnum):
    """Lifecycle and speech event kinds emitted by a realtime ASR session."""

    SESSION_STARTED = "session_started"
    SPEECH_STARTED = "speech_started"
    SPEECH_ENDED = "speech_ended"
    UTTERANCE_FINAL = "utterance_final"
    BACKPRESSURE = "backpressure"
    ERROR = "error"
    SESSION_CLOSED = "session_closed"


@dataclass(frozen=True, slots=True)
class RealtimeAsrEvent:
    """Event emitted by ``RealtimeAsrSession``.

    ``mode="utterance_final"`` explicitly distinguishes utterance-level finality
    (Kanaria + VAD) from native token-level streaming partials.
    """

    event_kind: RealtimeEventKind
    session_id: str
    epoch: int
    mode: str = "utterance_final"
    segment: TranscriptionSegment | None = None
    timestamp_ms: int = 0
    message: str = ""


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


def _normalize_pcm_frame(frame: bytes | bytearray | memoryview | NDArray[np.float32]) -> NDArray[np.float32]:
    """Convert raw int16 little-endian PCM bytes or float32 array to 1-D contiguous float32."""
    if isinstance(frame, (bytes, bytearray, memoryview)):
        raw_len = len(frame)
        if raw_len == 0:
            return np.empty((0,), dtype=np.float32)
        if raw_len % 2 != 0:
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                f"int16 PCM byte buffer length must be even, got {raw_len} bytes.",
            )
        arr_i16 = np.frombuffer(frame, dtype="<i2")
        return np.ascontiguousarray(arr_i16.astype(np.float32) / 32768.0)

    arr = np.ascontiguousarray(np.asarray(frame, dtype=np.float32))
    if arr.ndim != 1:
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            f"Expected 1-D PCM float32 frame, got shape {arr.shape}.",
        )
    if arr.size > 0 and not bool(np.all(np.isfinite(arr))):
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            "Realtime PCM frame contains non-finite (NaN or Inf) samples.",
        )
    return arr


class RealtimeAsrSession:
    """Tenant-, user-, and session-scoped utterance-final realtime ASR session."""

    def __init__(
        self,
        *,
        tenant_id: str,
        user_id: str,
        session_id: str,
        scheduler: AsrInferenceScheduler,
        vad_backend: VadBackend,
        config: AsrConfig | None = None,
        language: str = "ja",
        provider_id: str | None = None,
        decoding_mode: AsrDecodingMode | None = None,
        max_buffer_seconds: float = 30.0,
        max_session_duration_seconds: float | None = None,
        idle_timeout_seconds: float | None = None,
        vad_executor: ThreadPoolExecutor | None = None,
        admission: AsrAdmissionController | None = None,
        config_generation: int = 1,
    ) -> None:
        if max_buffer_seconds <= 0.0:
            raise ValueError("max_buffer_seconds must be > 0.0")

        self._tenant_id = tenant_id
        self._user_id = user_id
        self._session_id = session_id
        self._scheduler = scheduler
        self._config = config if config is not None else AsrConfig()
        self._language = language
        self._provider_id = provider_id
        self._decoding_mode = decoding_mode or self._config.decoding_mode
        self._vad_backend = vad_backend
        self._vad_executor = vad_executor
        self._owns_executor = vad_executor is None
        self._admission = admission

        self._max_buffer_samples = max(VAD_CHUNK_SAMPLES, round(max_buffer_seconds * VAD_SAMPLE_RATE_HZ))
        self._max_session_duration_seconds = float(
            max_session_duration_seconds
            if max_session_duration_seconds is not None
            else getattr(self._config, "max_session_duration_seconds", _DEFAULT_MAX_SESSION_DURATION_SECONDS)
        )
        self._idle_timeout_seconds = float(
            idle_timeout_seconds
            if idle_timeout_seconds is not None
            else getattr(self._config, "realtime_idle_timeout_seconds", _DEFAULT_IDLE_TIMEOUT_SECONDS)
        )

        now_mono = time.monotonic()
        self._created_at_mono: float = now_mono
        self._last_activity_mono: float = now_mono

        self._lock = threading.RLock()
        self._closed: bool = False
        self._vad_released: bool = False
        self._epoch: int = 1
        self._generation: int = int(config_generation)
        self._pending_pcm: NDArray[np.float32] = np.empty((0,), dtype=np.float32)
        self._active_cancel_token: CancellationToken | None = None

        vad_backend.reset_state()
        self._segmenter = VadSegmenter(
            vad_backend,
            threshold=self._config.vad_threshold,
            min_speech_ms=self._config.vad_min_speech_ms,
            min_silence_ms=self._config.vad_min_silence_ms,
            speech_pad_ms=self._config.vad_speech_pad_ms,
            max_utterance_ms=self._config.vad_max_utterance_ms,
            sample_rate_hz=VAD_SAMPLE_RATE_HZ,
        )

    @property
    def tenant_id(self) -> str:
        """Owning tenant identifier."""
        return self._tenant_id

    @property
    def user_id(self) -> str:
        """Owning user identifier."""
        return self._user_id

    @property
    def session_id(self) -> str:
        """Session identifier."""
        return self._session_id

    @property
    def epoch(self) -> int:
        """Current monotonic session epoch."""
        with self._lock:
            return self._epoch

    @property
    def generation(self) -> int:
        """Current configuration generation for stale-result fencing."""
        with self._lock:
            return self._generation

    @property
    def closed(self) -> bool:
        """Return True if the session has been closed."""
        with self._lock:
            return self._closed

    def _current_timestamp_ms(self) -> int:
        return round((self._segmenter.sample_offset * 1000.0) / float(VAD_SAMPLE_RATE_HZ))

    def _ensure_executor(self) -> ThreadPoolExecutor:
        if self._vad_executor is None:
            self._vad_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="asr-rt-vad")
            self._owns_executor = True
        return self._vad_executor

    def _release_vad_locked(self) -> None:
        if not self._vad_released:
            self._vad_released = True
            _close_vad_safely(self._vad_backend)

    def _check_session_timeouts_locked(self, now_mono: float) -> str | None:
        if (
            self._max_session_duration_seconds > 0.0
            and (now_mono - self._created_at_mono) > self._max_session_duration_seconds
        ):
            return f"Realtime session exceeded maximum duration ({self._max_session_duration_seconds:.0f}s)."
        if self._idle_timeout_seconds > 0.0 and (now_mono - self._last_activity_mono) > self._idle_timeout_seconds:
            return f"Realtime session exceeded idle timeout ({self._idle_timeout_seconds:.0f}s)."
        return None

    def bump_generation(self, new_generation: int) -> None:
        """Advance config generation so any in-flight utterances from older configs are discarded."""
        with self._lock:
            if new_generation > self._generation:
                self._generation = new_generation
                if self._active_cancel_token is not None:
                    self._active_cancel_token.cancel("config_generation_changed")

    def reset_epoch(self) -> int:
        """Advance session epoch, cancel any in-flight utterance, and clear buffered audio."""
        with self._lock:
            self._epoch += 1
            new_epoch = self._epoch
            self._last_activity_mono = time.monotonic()
            if self._active_cancel_token is not None:
                self._active_cancel_token.cancel("epoch_changed")
            self._pending_pcm = np.empty((0,), dtype=np.float32)
            if not self._vad_released:
                self._segmenter.reset()
        return new_epoch

    async def _transcribe_utterance(
        self,
        utterance: VadUtterance,
        capture_epoch: int,
        capture_generation: int,
    ) -> RealtimeAsrEvent | None:
        token = CancellationToken()
        req = TranscriptionRequest(
            audio_samples=utterance.pcm_f32,
            sample_rate=VAD_SAMPLE_RATE_HZ,
            language=self._language,
            provider_id=self._provider_id,
            decoding_mode=self._decoding_mode,
            priority=AsrJobPriority.INTERACTIVE,
            allow_external_fallback=self._config.allow_external_fallback,
            timeout_seconds=self._config.timeout_seconds,
            cancellation_token=token,
        )

        with self._lock:
            if self._closed or self._epoch != capture_epoch or self._generation != capture_generation:
                return None
            self._active_cancel_token = token

        try:
            result = await self._scheduler.submit(req)
        except AsrError as exc:
            with self._lock:
                if (
                    self._closed
                    or self._epoch != capture_epoch
                    or self._generation != capture_generation
                    or exc.code is AsrErrorCode.CANCELLED
                ):
                    return None
                return RealtimeAsrEvent(
                    event_kind=RealtimeEventKind.ERROR,
                    session_id=self._session_id,
                    epoch=capture_epoch,
                    timestamp_ms=utterance.end_ms,
                    message=exc.message,
                )
        finally:
            with self._lock:
                if self._active_cancel_token is token:
                    self._active_cancel_token = None

        with self._lock:
            if self._closed or self._epoch != capture_epoch or self._generation != capture_generation:
                return None
            cleaned = result.text.strip()
            if not cleaned:
                return None
            segment = TranscriptionSegment(
                text=cleaned,
                start_seconds=round(utterance.start_ms / 1000.0, 3),
                end_seconds=round(utterance.end_ms / 1000.0, 3),
                confidence=None,
                tokens=(),
                speaker=None,
            )
            return RealtimeAsrEvent(
                event_kind=RealtimeEventKind.UTTERANCE_FINAL,
                session_id=self._session_id,
                epoch=capture_epoch,
                mode="utterance_final",
                segment=segment,
                timestamp_ms=utterance.end_ms,
            )

    def _run_vad_chunks_sync(
        self,
        chunks: list[NDArray[np.float32]],
        capture_epoch: int,
        capture_generation: int,
    ) -> tuple[list[RealtimeAsrEvent], list[VadUtterance]]:
        """Execute VAD framing + optional lazy VAD load off the asyncio event loop."""
        events: list[RealtimeAsrEvent] = []
        utterances_out: list[VadUtterance] = []

        load_fn = getattr(self._vad_backend, "load", None)
        is_loaded_fn = getattr(self._vad_backend, "is_loaded", None)
        if callable(load_fn) and callable(is_loaded_fn) and not is_loaded_fn():
            load_fn()

        for chunk in chunks:
            slot_cm = (
                self._admission.vad_slot(timeout_seconds=2.0)
                if self._admission is not None
                else contextlib.nullcontext()
            )
            with slot_cm, self._lock:
                if self._closed or self._epoch != capture_epoch or self._generation != capture_generation:
                    break
                was_in_speech = self._segmenter.in_speech
                utts = self._segmenter.process_chunk(chunk)
                now_in_speech = self._segmenter.in_speech
                ts_ms = self._current_timestamp_ms()

            if not was_in_speech and now_in_speech:
                events.append(
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.SPEECH_STARTED,
                        session_id=self._session_id,
                        epoch=capture_epoch,
                        timestamp_ms=ts_ms,
                    )
                )
            elif was_in_speech and not now_in_speech:
                events.append(
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.SPEECH_ENDED,
                        session_id=self._session_id,
                        epoch=capture_epoch,
                        timestamp_ms=ts_ms,
                    )
                )
            utterances_out.extend(utts)

        return events, utterances_out

    def _run_vad_flush_sync(
        self,
        residual: NDArray[np.float32],
        capture_epoch: int,
        capture_generation: int,
    ) -> tuple[list[RealtimeAsrEvent], list[VadUtterance]]:
        events: list[RealtimeAsrEvent] = []
        utterances_out: list[VadUtterance] = []

        slot_cm = (
            self._admission.vad_slot(timeout_seconds=2.0) if self._admission is not None else contextlib.nullcontext()
        )
        with slot_cm, self._lock:
            if self._closed or self._epoch != capture_epoch or self._generation != capture_generation:
                return events, utterances_out

            if residual.size > 0:
                was_in_speech = self._segmenter.in_speech
                utterances_out.extend(self._segmenter.process_chunk(residual))
                now_in_speech = self._segmenter.in_speech
                if not was_in_speech and now_in_speech:
                    events.append(
                        RealtimeAsrEvent(
                            event_kind=RealtimeEventKind.SPEECH_STARTED,
                            session_id=self._session_id,
                            epoch=capture_epoch,
                            timestamp_ms=self._current_timestamp_ms(),
                        )
                    )

            was_in_speech = self._segmenter.in_speech
            flushed = self._segmenter.flush()
            if was_in_speech:
                events.append(
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.SPEECH_ENDED,
                        session_id=self._session_id,
                        epoch=capture_epoch,
                        timestamp_ms=self._current_timestamp_ms(),
                    )
                )
            utterances_out.extend(flushed)

        return events, utterances_out

    async def push_audio(
        self,
        frame: bytes | bytearray | memoryview | NDArray[np.float32],
    ) -> list[RealtimeAsrEvent]:
        """Push a 16 kHz PCM frame (int16 bytes or float32 array) and return emitted events."""
        now_mono = time.monotonic()
        with self._lock:
            if self._closed:
                return [
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.ERROR,
                        session_id=self._session_id,
                        epoch=self._epoch,
                        timestamp_ms=self._current_timestamp_ms(),
                        message="Realtime ASR session is already closed.",
                    )
                ]
            timeout_msg = self._check_session_timeouts_locked(now_mono)
            if timeout_msg is not None:
                closed_evt = self.close()
                return [
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.ERROR,
                        session_id=self._session_id,
                        epoch=closed_evt.epoch,
                        timestamp_ms=closed_evt.timestamp_ms,
                        message=timeout_msg,
                    ),
                    closed_evt,
                ]
            self._last_activity_mono = now_mono
            capture_epoch = self._epoch
            capture_generation = self._generation

        try:
            samples = _normalize_pcm_frame(frame)
        except AsrError as exc:
            return [
                RealtimeAsrEvent(
                    event_kind=RealtimeEventKind.ERROR,
                    session_id=self._session_id,
                    epoch=capture_epoch,
                    timestamp_ms=self._current_timestamp_ms(),
                    message=exc.message,
                )
            ]

        if samples.size == 0:
            return []

        chunks_to_run: list[NDArray[np.float32]] = []

        with self._lock:
            if self._closed or self._epoch != capture_epoch or self._generation != capture_generation:
                return []

            if int(self._pending_pcm.shape[0]) + int(samples.shape[0]) > self._max_buffer_samples:
                return [
                    RealtimeAsrEvent(
                        event_kind=RealtimeEventKind.BACKPRESSURE,
                        session_id=self._session_id,
                        epoch=capture_epoch,
                        timestamp_ms=self._current_timestamp_ms(),
                        message=(
                            f"Realtime input buffer exceeded max capacity "
                            f"({self._max_buffer_samples} samples); frame dropped."
                        ),
                    )
                ]

            self._pending_pcm = (
                np.concatenate((self._pending_pcm, samples), axis=0) if self._pending_pcm.size > 0 else samples
            )

            offset = 0
            total = int(self._pending_pcm.shape[0])
            while total - offset >= VAD_CHUNK_SAMPLES:
                chunks_to_run.append(self._pending_pcm[offset : offset + VAD_CHUNK_SAMPLES].copy())
                offset += VAD_CHUNK_SAMPLES

            if offset > 0:
                self._pending_pcm = self._pending_pcm[offset:].copy()

        if not chunks_to_run:
            return []

        loop = asyncio.get_running_loop()
        executor = self._ensure_executor()
        try:
            events, completed_utterances = await loop.run_in_executor(
                executor,
                self._run_vad_chunks_sync,
                chunks_to_run,
                capture_epoch,
                capture_generation,
            )
        except AsrError as exc:
            return [
                RealtimeAsrEvent(
                    event_kind=RealtimeEventKind.ERROR,
                    session_id=self._session_id,
                    epoch=capture_epoch,
                    timestamp_ms=self._current_timestamp_ms(),
                    message=exc.message,
                )
            ]

        for utt in completed_utterances:
            evt = await self._transcribe_utterance(utt, capture_epoch, capture_generation)
            if evt is not None:
                events.append(evt)

        return events

    async def finish(self) -> list[RealtimeAsrEvent]:
        """Flush residual buffered PCM and VAD state, returning final speech events."""
        with self._lock:
            if self._closed:
                return []
            self._last_activity_mono = time.monotonic()
            capture_epoch = self._epoch
            capture_generation = self._generation
            residual = self._pending_pcm
            self._pending_pcm = np.empty((0,), dtype=np.float32)

        loop = asyncio.get_running_loop()
        executor = self._ensure_executor()
        try:
            events, completed_utterances = await loop.run_in_executor(
                executor,
                self._run_vad_flush_sync,
                residual,
                capture_epoch,
                capture_generation,
            )
        except AsrError as exc:
            return [
                RealtimeAsrEvent(
                    event_kind=RealtimeEventKind.ERROR,
                    session_id=self._session_id,
                    epoch=capture_epoch,
                    timestamp_ms=self._current_timestamp_ms(),
                    message=exc.message,
                )
            ]

        for utt in completed_utterances:
            evt = await self._transcribe_utterance(utt, capture_epoch, capture_generation)
            if evt is not None:
                events.append(evt)

        return events

    def close(self) -> RealtimeAsrEvent:
        """Close the session, cancel pending inference, advance epoch, and release VAD/buffers."""
        with self._lock:
            ts_ms = self._current_timestamp_ms()
            self._closed = True
            self._epoch += 1
            closed_epoch = self._epoch
            if self._active_cancel_token is not None:
                self._active_cancel_token.cancel("session_closed")
            self._pending_pcm = np.empty((0,), dtype=np.float32)
            try:
                self._segmenter.reset()
            except Exception:
                pass
            self._release_vad_locked()
            if self._owns_executor and self._vad_executor is not None:
                self._vad_executor.shutdown(wait=False)
                self._vad_executor = None

        return RealtimeAsrEvent(
            event_kind=RealtimeEventKind.SESSION_CLOSED,
            session_id=self._session_id,
            epoch=closed_epoch,
            timestamp_ms=ts_ms,
        )


_SessionKey = tuple[str, str, str]


class RealtimeAsrSessionManager:
    """Manages active realtime ASR sessions with strict ``(tenant_id, user_id, session_id)`` isolation."""

    def __init__(
        self,
        scheduler: AsrInferenceScheduler,
        *,
        config: AsrConfig | None = None,
        admission: AsrAdmissionController | None = None,
        max_concurrent_sessions: int = 16,
        vad_executor_workers: int = 4,
        enabled: bool = True,
    ) -> None:
        if max_concurrent_sessions < 1:
            raise ValueError("max_concurrent_sessions must be >= 1")
        self._scheduler = scheduler
        self._config = config if config is not None else AsrConfig()
        self._max_concurrent_sessions = int(max_concurrent_sessions)
        self._enabled = bool(enabled)
        self._config_generation: int = 1
        self._admission = admission if admission is not None else AsrAdmissionController(config=self._config)
        self._vad_executor = ThreadPoolExecutor(
            max_workers=max(1, int(vad_executor_workers)),
            thread_name_prefix="asr-rt-vad",
        )
        self._lock = threading.Lock()
        self._sessions: dict[_SessionKey, RealtimeAsrSession] = {}

    @property
    def active_session_count(self) -> int:
        """Return the number of currently active realtime sessions."""
        with self._lock:
            return len(self._sessions)

    @property
    def admission(self) -> AsrAdmissionController:
        """Return the admission controller used for realtime sessions."""
        return self._admission

    def apply_config(self, new_config: AsrConfig, enabled: bool | None = None) -> None:
        """Thread-safely update runtime configuration and fence active sessions to a new generation."""
        new_config.validate()
        with self._lock:
            self._config = new_config
            if enabled is not None:
                self._enabled = bool(enabled)
            self._config_generation += 1
            new_gen = self._config_generation
            active_sessions = list(self._sessions.values())
        self._admission.apply_config(new_config)
        for sess in active_sessions:
            sess.bump_generation(new_gen)

    def create_session(
        self,
        *,
        tenant_id: str,
        user_id: str,
        vad_backend: VadBackend,
        session_id: str | None = None,
        language: str = "ja",
        provider_id: str | None = None,
        decoding_mode: AsrDecodingMode | None = None,
        max_buffer_seconds: float = 30.0,
        max_session_duration_seconds: float | None = None,
        idle_timeout_seconds: float | None = None,
    ) -> tuple[RealtimeAsrSession, RealtimeAsrEvent]:
        """Create and register a new tenant- and user-isolated realtime ASR session."""
        with self._lock:
            is_enabled = self._enabled and bool(getattr(self._config, "enabled", True))
            cfg = self._config
            gen = self._config_generation

        if not is_enabled:
            _close_vad_safely(vad_backend)
            raise AsrError(
                AsrErrorCode.PROVIDER_UNAVAILABLE,
                "Native ASR is disabled by configuration.",
            )

        sid = (session_id or f"rt-{uuid.uuid4().hex[:12]}").strip()
        key: _SessionKey = (tenant_id, user_id, sid)

        try:
            self._admission.acquire_realtime_session(tenant_id, user_id)
        except Exception:
            _close_vad_safely(vad_backend)
            raise

        try:
            with self._lock:
                if key in self._sessions:
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        f"Realtime session '{sid}' already exists for this tenant/user.",
                    )
                if len(self._sessions) >= self._max_concurrent_sessions:
                    raise AsrError(
                        AsrErrorCode.QUEUE_FULL,
                        f"Maximum concurrent realtime ASR sessions reached ({self._max_concurrent_sessions}).",
                        retryable=True,
                        details={"limit": self._max_concurrent_sessions, "retry_after_seconds": 2.0},
                    )
                session = RealtimeAsrSession(
                    tenant_id=tenant_id,
                    user_id=user_id,
                    session_id=sid,
                    scheduler=self._scheduler,
                    vad_backend=vad_backend,
                    config=cfg,
                    language=language,
                    provider_id=provider_id,
                    decoding_mode=decoding_mode,
                    max_buffer_seconds=max_buffer_seconds,
                    max_session_duration_seconds=max_session_duration_seconds,
                    idle_timeout_seconds=idle_timeout_seconds,
                    vad_executor=self._vad_executor,
                    admission=self._admission,
                    config_generation=gen,
                )
                self._sessions[key] = session
        except Exception:
            self._admission.release_realtime_session(tenant_id, user_id)
            _close_vad_safely(vad_backend)
            raise

        started = RealtimeAsrEvent(
            event_kind=RealtimeEventKind.SESSION_STARTED,
            session_id=sid,
            epoch=session.epoch,
            mode="utterance_final",
            timestamp_ms=0,
        )
        return session, started

    def get_session(self, tenant_id: str, user_id: str, session_id: str) -> RealtimeAsrSession | None:
        """Retrieve an active session strictly matching ``(tenant_id, user_id, session_id)``."""
        with self._lock:
            return self._sessions.get((tenant_id, user_id, session_id))

    def close_session(self, tenant_id: str, user_id: str, session_id: str) -> RealtimeAsrEvent | None:
        """Close and remove a session strictly matching ``(tenant_id, user_id, session_id)``."""
        with self._lock:
            session = self._sessions.pop((tenant_id, user_id, session_id), None)
        if session is None:
            return None
        try:
            return session.close()
        finally:
            self._admission.release_realtime_session(tenant_id, user_id)

    def close_all(self) -> list[RealtimeAsrEvent]:
        """Close and remove all active sessions and release their admission slots."""
        with self._lock:
            items = list(self._sessions.items())
            self._sessions.clear()
        events: list[RealtimeAsrEvent] = []
        for (tenant_id, user_id, _sid), session in items:
            try:
                events.append(session.close())
            finally:
                self._admission.release_realtime_session(tenant_id, user_id)
        return events

    def shutdown(self) -> None:
        """Close all sessions and shut down the shared VAD executor."""
        self.close_all()
        self._vad_executor.shutdown(wait=False)


__all__ = [
    "RealtimeAsrEvent",
    "RealtimeAsrSession",
    "RealtimeAsrSessionManager",
    "RealtimeEventKind",
]
