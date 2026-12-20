"""FastAPI routes for native Kanaria ASR (Waves 5, 6, 9 & R11).

ZERO top-level ``numpy`` or ``onnxruntime`` imports: only pure-Python ASR modules
(``contracts``, ``config``, ``observability``, ``rpc_client``, ``admission``,
``agent_bridge``) are imported at module load time. Local inference engines are
imported lazily only when ``execution_mode == "in_process"``.

All HTTP routes require the authenticated ``scope`` dependency and enforce strict
tenant/user isolation. Privileged operational routes require explicit operator
authorization (fail-closed 403). Realtime WebSocket connections require a
single-use, short-lived ticket minted via ``POST /v1/asr/realtime/ticket`` and
same-origin verification before ``accept()``. Audio bytes and transcript text
are never logged.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
import hashlib
import hmac
import inspect
import json
import logging
import math
import os
import secrets
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Annotated, Any

from aiagent_domain.canonical import fast_json_dumps, fast_json_loads
from aiagent_multimodal.asr.admission import AsrAdmissionController
from aiagent_multimodal.asr.agent_bridge import format_transcript_for_agent
from aiagent_multimodal.asr.config import (
    DYNAMIC_CONFIG_FIELDS,
    PERSISTABLE_OVERRIDE_FIELDS,
    RELOAD_CONFIG_FIELDS,
    RESTART_REQUIRED_FIELDS,
    AsrConfig,
    AsrResourcePreset,
    detect_available_cpus,
    load_runtime_overrides,
    save_runtime_overrides,
)
from aiagent_multimodal.asr.contracts import (
    AsrCapabilityDescriptor,
    AsrDecodingMode,
    AsrError,
    AsrErrorCode,
    AsrJobPriority,
    AsrPrecision,
    AsrProviderKind,
    AsrProviderRegistry,
    ConfigGenerationState,
    TranscriptionRequest,
    TranscriptionResult,
    TranscriptionSegment,
)
from aiagent_multimodal.asr.observability import AsrMetrics
from aiagent_multimodal.asr.rpc_client import RemoteAsrClient, load_rpc_key_from_env
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import JSONResponse, StreamingResponse

from aiagent_api.asr_chunked_upload import ASR_MAX_CHUNKS, AsrChunkedUploadError, AsrChunkedUploadManager

_log = logging.getLogger("aiagent_api.asr_routes")

_UPLOAD_CHUNK_BYTES: int = 64 * 1024
_MAX_WS_FRAME_BYTES: int = 262_144
_WS_TICKET_TTL_SECONDS: float = 60.0
_WS_TICKET_PROTOCOL_PREFIX: str = "asr-ticket."
_FORBIDDEN_WS_QUERY_PARAMS: frozenset[str] = frozenset({"tenant_id", "user_id", "ticket"})
_SUPPORTED_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".wav",
        ".mp3",
        ".m4a",
        ".aac",
        ".flac",
        ".ogg",
        ".opus",
        ".wma",
        ".webm",
        ".mp4",
        ".mkv",
        ".mov",
        ".avi",
        ".m4v",
        ".ts",
    }
)

_ERROR_HTTP_STATUS: dict[AsrErrorCode, int] = {
    AsrErrorCode.MODEL_NOT_FOUND: 404,
    AsrErrorCode.OFFLINE_MODEL_MISSING: 503,
    AsrErrorCode.MODEL_CORRUPT: 500,
    AsrErrorCode.DISK_FULL: 507,
    AsrErrorCode.INVALID_AUDIO: 400,
    AsrErrorCode.AUDIO_TOO_SHORT: 400,
    AsrErrorCode.AUDIO_TOO_LONG: 413,
    AsrErrorCode.UNSUPPORTED_FORMAT: 415,
    AsrErrorCode.UNSUPPORTED_LANGUAGE: 400,
    AsrErrorCode.QUEUE_FULL: 429,
    AsrErrorCode.RATE_LIMITED: 429,
    AsrErrorCode.TIMEOUT: 504,
    AsrErrorCode.CANCELLED: 409,
    AsrErrorCode.OUT_OF_MEMORY: 503,
    AsrErrorCode.INFERENCE_FAILED: 500,
    AsrErrorCode.EXTERNAL_FALLBACK_FORBIDDEN: 403,
    AsrErrorCode.DEPENDENCY_MISSING: 503,
    AsrErrorCode.PERMISSION_DENIED: 403,
    AsrErrorCode.PROVIDER_UNAVAILABLE: 503,
    AsrErrorCode.WORKER_UNAVAILABLE: 503,
    AsrErrorCode.SSRF_BLOCKED: 403,
    AsrErrorCode.PATH_TRAVERSAL: 400,
    AsrErrorCode.CONFIG_RESTART_REQUIRED: 409,
    AsrErrorCode.CONFIG_GENERATION_CONFLICT: 409,
}


def _env_asr_enabled() -> bool:
    raw = os.environ.get("AIAGENT_ASR_ENABLED")
    if raw is None or not raw.strip():
        return True
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_operator_token() -> str:
    """Load operator token via aiagent_core.config.secret (supporting *_FILE), falling back to os.environ."""
    try:
        from aiagent_core import config as core_config

        sec = core_config.secret("AIAGENT_ASR_OPERATOR_TOKEN", required=False)
        if sec is not None:
            revealed = sec.reveal().strip()
            if revealed:
                return revealed
    except Exception:
        pass
    return os.environ.get("AIAGENT_ASR_OPERATOR_TOKEN", "").strip()


def _asr_error_to_http(exc: AsrError) -> HTTPException:
    status = _ERROR_HTTP_STATUS.get(exc.code, 500)
    detail = exc.to_public_dict()
    headers: dict[str, str] | None = None
    retry_after = detail.get("retryAfterSeconds")
    if isinstance(retry_after, (int, float)) and retry_after > 0:
        headers = {"Retry-After": str(max(1, math.ceil(float(retry_after))))}
    elif status == 429:
        headers = {"Retry-After": "1"}
    return HTTPException(status_code=status, detail=detail, headers=headers)


def _capability_to_dict(cap: AsrCapabilityDescriptor) -> dict[str, Any]:
    return {
        "providerId": cap.provider_id,
        "displayName": cap.display_name,
        "kind": cap.kind.value,
        "supportedLanguages": list(cap.supported_languages),
        "supportedDecodingModes": [m.value for m in cap.supported_decoding_modes],
        "supportedPrecisions": [p.value for p in cap.supported_precisions],
        "supportsStreaming": cap.supports_streaming,
        "supportsTimestamps": cap.supports_timestamps,
        "maxAudioDurationSeconds": cap.max_audio_duration_seconds,
        "requiresNetwork": cap.requires_network,
        "modelVersion": cap.model_version,
    }


def _worker_capability_to_dict(cap: dict[str, Any]) -> dict[str, Any]:
    return {
        "providerId": cap.get("provider_id", ""),
        "displayName": cap.get("display_name", ""),
        "kind": cap.get("kind", "local"),
        "supportedLanguages": list(cap.get("supported_languages", [])),
        "supportedDecodingModes": list(cap.get("supported_decoding_modes", [])),
        "supportedPrecisions": list(cap.get("supported_precisions", [])),
        "supportsStreaming": bool(cap.get("supports_streaming", False)),
        "supportsTimestamps": bool(cap.get("supports_timestamps", False)),
        "maxAudioDurationSeconds": cap.get("max_audio_duration_seconds"),
        "requiresNetwork": bool(cap.get("requires_network", False)),
        "modelVersion": str(cap.get("model_version", "")),
    }


def _result_to_dict(result: TranscriptionResult, *, job_id: str) -> dict[str, Any]:
    return {
        "jobId": job_id,
        "untrustedData": True,
        "providerId": result.provider_id,
        "providerKind": result.provider_kind.value,
        "modelId": result.model_id,
        "language": result.language,
        "decodingMode": result.decoding_mode.value,
        "durationSeconds": result.duration_seconds,
        "processingSeconds": result.processing_seconds,
        "rtf": round(result.rtf, 6),
        "text": result.text,
        "segments": [
            {
                "segmentIndex": idx,
                "startSeconds": seg.start_seconds,
                "endSeconds": seg.end_seconds,
                "text": seg.text,
            }
            for idx, seg in enumerate(result.segments)
        ],
        "agentPayload": format_transcript_for_agent(result),
    }


def _worker_result_to_dict(raw: dict[str, Any], *, job_id: str, is_video: bool = False) -> dict[str, Any]:
    if is_video and "has_audio_track" in raw:
        tx_raw = raw.get("transcription")
        if not raw.get("has_audio_track") or not isinstance(tx_raw, dict):
            return {
                "jobId": job_id,
                "untrustedData": True,
                "hasAudioTrack": False,
                "audioTrackIndex": None,
                "text": "",
                "segments": [],
                "agentPayload": None,
            }
        payload = _worker_result_to_dict(tx_raw, job_id=job_id, is_video=False)
        payload["hasAudioTrack"] = True
        payload["audioTrackIndex"] = raw.get("audio_track_index")
        return payload

    segs = tuple(
        TranscriptionSegment(
            text=str(seg.get("text", "")),
            start_seconds=float(seg.get("start_seconds", 0.0)),
            end_seconds=float(seg.get("end_seconds", 0.0)),
        )
        for seg in raw.get("segments", [])
        if isinstance(seg, dict)
    )
    tx_result = TranscriptionResult(
        text=str(raw.get("text", "")),
        language=str(raw.get("language", "ja")),
        provider_id=str(raw.get("provider_id", "kanaria")),
        provider_kind=AsrProviderKind(str(raw.get("provider_kind", "local"))),
        model_id=str(raw.get("model_id", "")),
        duration_seconds=float(raw.get("duration_seconds", 0.0)),
        processing_seconds=float(raw.get("processing_seconds", 0.0)),
        decoding_mode=AsrDecodingMode(str(raw.get("decoding_mode", "greedy"))),
        segments=segs,
        untrusted_data=True,
    )
    return _result_to_dict(tx_result, job_id=job_id)


def _job_record_to_dict(record: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "jobId": record.job_id,
        "state": record.state.value,
        "status": record.state.value,
        "isTerminal": record.state.is_terminal,
        "createdAtMs": record.created_at_ms,
        "updatedAtMs": record.updated_at_ms,
        "untrustedData": True,
    }
    if record.progress is not None:
        payload["progress"] = {
            "state": record.progress.state.value,
            "completedChunks": record.progress.completed_chunks,
            "totalChunks": record.progress.total_chunks,
            "processedSeconds": record.progress.processed_seconds,
            "totalSeconds": record.progress.total_seconds,
        }
    if record.result is not None:
        payload["result"] = _result_to_dict(record.result, job_id=record.job_id)
    if record.error is not None:
        payload["error"] = record.error.to_public_dict()
    return payload


def _worker_job_to_dict(raw: dict[str, Any]) -> dict[str, Any]:
    job_id = str(raw.get("job_id", ""))
    state = str(raw.get("state", "queued"))
    payload: dict[str, Any] = {
        "jobId": job_id,
        "state": state,
        "status": state,
        "isTerminal": bool(raw.get("is_terminal", False)),
        "interrupted": bool(raw.get("interrupted", False)),
        "retryable": bool(raw.get("retryable", False)),
        "untrustedData": True,
    }
    if "worker_pid" in raw:
        payload["workerPid"] = raw["worker_pid"]
    progress_raw = raw.get("progress")
    if isinstance(progress_raw, dict):
        payload["progress"] = dict(progress_raw)
        payload["processedSeconds"] = progress_raw.get("processedSeconds", 0.0)
        payload["totalAudioSeconds"] = progress_raw.get("totalAudioSeconds")
        payload["processedSegments"] = progress_raw.get("processedSegments", 0)
        payload["totalSegments"] = progress_raw.get("totalSegments")
        payload["progressPct"] = progress_raw.get("progressPct", 0.0)
    result_raw = raw.get("result")
    if isinstance(result_raw, dict):
        payload["result"] = _worker_result_to_dict(
            result_raw,
            job_id=job_id,
            is_video="has_audio_track" in result_raw,
        )
    err_raw = raw.get("error")
    if isinstance(err_raw, dict):
        payload["error"] = err_raw
    return payload


def _realtime_event_to_dict(event: Any) -> dict[str, Any]:
    if isinstance(event, dict):
        payload: dict[str, Any] = {
            "eventKind": str(event.get("event_kind", "")),
            "sessionId": str(event.get("session_id", "")),
            "epoch": int(event.get("epoch", 0)),
            "mode": str(event.get("mode", "utterance_final")),
            "timestampMs": int(event.get("timestamp_ms", 0)),
            "untrustedData": True,
        }
        msg = event.get("message")
        if msg:
            payload["message"] = str(msg)
        seg = event.get("segment")
        if isinstance(seg, dict):
            payload["segment"] = {
                "text": str(seg.get("text", "")),
                "startSeconds": float(seg.get("start_seconds", 0.0)),
                "endSeconds": float(seg.get("end_seconds", 0.0)),
            }
        return payload

    payload = {
        "eventKind": event.event_kind.value,
        "sessionId": event.session_id,
        "epoch": event.epoch,
        "mode": event.mode,
        "timestampMs": event.timestamp_ms,
        "untrustedData": True,
    }
    if event.message:
        payload["message"] = event.message
    if event.segment is not None:
        payload["segment"] = {
            "text": event.segment.text,
            "startSeconds": event.segment.start_seconds,
            "endSeconds": event.segment.end_seconds,
        }
    return payload


def _safe_upload_extension(filename: str | None, *, is_video: bool) -> str:
    if filename:
        ext = Path(filename).suffix.lower()
        if ext in _SUPPORTED_MEDIA_EXTENSIONS:
            return ext
    return ".mp4" if is_video else ".wav"


def _is_same_origin_ws(origin_header: str, host_header: str) -> bool:
    """Verify WebSocket ``Origin`` header matches the request ``Host`` header."""
    if not host_header.strip():
        return False
    parsed = urllib.parse.urlsplit(origin_header.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return False
    return parsed.netloc.lower() == host_header.strip().lower()


def _extract_ws_ticket(websocket: WebSocket) -> tuple[str | None, str | None]:
    """Extract ticket from ``x-asr-ticket`` or ``Sec-WebSocket-Protocol`` (``asr-ticket.<token>``)."""
    header_ticket = (websocket.headers.get("x-asr-ticket") or "").strip()
    if header_ticket:
        return header_ticket, None

    raw_proto = websocket.headers.get("sec-websocket-protocol") or ""
    for item in raw_proto.split(","):
        proto = item.strip()
        if proto.startswith(_WS_TICKET_PROTOCOL_PREFIX):
            token = proto[len(_WS_TICKET_PROTOCOL_PREFIX) :].strip()
            if token:
                return token, proto
    return None, None


class _RealtimeTicketStore:
    """Thread-safe, short-lived, single-use SHA-256 ticket store for realtime WebSocket auth."""

    def __init__(self, *, ttl_seconds: float = _WS_TICKET_TTL_SECONDS) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._lock = threading.Lock()
        self._tickets: dict[str, tuple[str, str, float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, (_, _, exp) in self._tickets.items() if exp <= now]
        for k in expired:
            self._tickets.pop(k, None)

    @property
    def size(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            return len(self._tickets)

    def mint(self, tenant_id: str, user_id: str) -> str:
        raw_token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._tickets[digest] = (tenant_id, user_id, now + self._ttl_seconds)
        return raw_token

    def consume(self, raw_token: str) -> tuple[str, str] | None:
        if not raw_token:
            return None
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._tickets.pop(digest, None)
        if entry is None:
            return None
        tenant_id, user_id, expires_at = entry
        if expires_at <= now:
            return None
        return tenant_id, user_id


class AsrRuntimeContainer:
    """Lazy ASR runtime container supporting authenticated Worker RPC mode and in-process dev/test mode."""

    def __init__(
        self,
        config: AsrConfig | None = None,
        *,
        enabled: bool | None = None,
        remote_client: RemoteAsrClient | None = None,
        model_manager: Any | None = None,
        registry: AsrProviderRegistry | None = None,
        scheduler: Any | None = None,
        metrics: AsrMetrics | None = None,
        vad_backend: Any | None = None,
        vad_backend_factory: Callable[[], Any] | None = None,
        admission: AsrAdmissionController | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._config = config if config is not None else AsrConfig.from_env()
        self._enabled = (
            bool(enabled)
            if enabled is not None
            else (bool(getattr(self._config, "enabled", True)) and _env_asr_enabled())
        )
        self._remote_client: RemoteAsrClient | None = remote_client
        self._metrics = metrics
        self._admission = admission if admission is not None else AsrAdmissionController(config=self._config)
        self._model_manager: Any | None = model_manager
        self._registry: AsrProviderRegistry | None = registry
        self._kanaria: Any | None = None
        self._scheduler: Any | None = scheduler
        self._transcription_service: Any | None = None
        self._video_service: Any | None = None
        self._realtime_manager: Any | None = None
        self._vad_backend: Any | None = vad_backend
        self._vad_backend_factory = vad_backend_factory
        self._shared_vad: Any | None = None
        self._ticket_store = _RealtimeTicketStore()
        self._generation: int = 1
        self._config_state: ConfigGenerationState = ConfigGenerationState.ACTIVE
        self._persisted_overrides: dict[str, Any] = (
            load_runtime_overrides(self._config.config_state_path) if self._config.config_state_path is not None else {}
        )
        self._spool_release_tasks: set[asyncio.Task[None]] = set()
        self._shutdown_done: bool = False

    @property
    def is_worker_mode(self) -> bool:
        with self._lock:
            return self._remote_client is not None or self._config.execution_mode == "worker"

    @property
    def config(self) -> AsrConfig:
        with self._lock:
            return self._config

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    @property
    def admission(self) -> AsrAdmissionController:
        return self._admission

    @property
    def metrics(self) -> AsrMetrics:
        with self._lock:
            if self._metrics is None:
                self._metrics = AsrMetrics()
            return self._metrics

    @property
    def ticket_store(self) -> _RealtimeTicketStore:
        return self._ticket_store

    def require_remote_client(self) -> RemoteAsrClient:
        """Return configured RemoteAsrClient in worker mode, or fail closed with WORKER_UNAVAILABLE."""
        with self._lock:
            if self._remote_client is not None:
                return self._remote_client
            endpoint = self._config.worker_endpoint
            if not endpoint:
                raise AsrError(
                    AsrErrorCode.WORKER_UNAVAILABLE,
                    "ASR worker endpoint is not configured.",
                    retryable=True,
                )
            key = self._load_api_rpc_key()
            self._remote_client = RemoteAsrClient(
                endpoint,
                key,
                timeout_seconds=self._config.timeout_seconds,
            )
            return self._remote_client

    @staticmethod
    def _load_api_rpc_key() -> bytes:
        try:
            from aiagent_core import config as core_config

            sec = core_config.secret("AIAGENT_API_ASR_RPC_KEY", required=False)
            if sec is not None:
                raw = sec.reveal().strip()
                if raw:
                    key = bytes.fromhex(raw)
                    if len(key) >= 32:
                        return key
        except Exception:
            pass
        return load_rpc_key_from_env("AIAGENT_API_ASR_RPC_KEY")

    def _ensure_local_runtime(self) -> None:
        if self.is_worker_mode:
            raise AsrError(
                AsrErrorCode.WORKER_UNAVAILABLE,
                "In-process ASR runtime is disabled in worker execution mode.",
                retryable=False,
            )

    @property
    def model_manager(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._model_manager is None:
                from aiagent_multimodal.asr.model_manager import AsrModelManager

                self._model_manager = AsrModelManager(
                    self._config.model_cache_dir,
                    offline_mode=self._config.offline_mode,
                )
            return self._model_manager

    @property
    def kanaria(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._kanaria is None:
                from aiagent_multimodal.asr.kanaria import KanariaAsrProvider

                self._kanaria = KanariaAsrProvider(self._config, self.model_manager)
            return self._kanaria

    @property
    def registry(self) -> AsrProviderRegistry:
        self._ensure_local_runtime()
        with self._lock:
            if self._registry is None:
                reg = AsrProviderRegistry()
                reg.register(self.kanaria)
                self._registry = reg
            return self._registry

    @property
    def scheduler(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._scheduler is None:
                from aiagent_multimodal.asr.scheduler import AsrInferenceScheduler

                default_provider = self.registry.get(AsrProviderRegistry.DEFAULT_JAPANESE_PROVIDER_ID)
                provider = default_provider if default_provider is not None else self.kanaria
                self._scheduler = AsrInferenceScheduler(provider, self._config, self.metrics)
            return self._scheduler

    @property
    def transcription_service(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._transcription_service is None:
                from aiagent_multimodal.asr.service import TranscriptionService

                self._transcription_service = TranscriptionService(
                    self._config,
                    registry=self.registry,
                    scheduler=self.scheduler,
                    model_manager=self.model_manager,
                    metrics=self.metrics,
                    vad_backend=(
                        self._vad_backend
                        if self._vad_backend is not None
                        else (self._vad_backend_factory() if self._vad_backend_factory is not None else None)
                    ),
                    admission=self._admission,
                    enabled=self._enabled,
                )
            return self._transcription_service

    @property
    def video_service(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._video_service is None:
                from aiagent_multimodal.asr.service import VideoTranscriptionService

                self._video_service = VideoTranscriptionService(self.transcription_service)
            return self._video_service

    @property
    def realtime_manager(self) -> Any:
        self._ensure_local_runtime()
        with self._lock:
            if self._realtime_manager is None:
                from aiagent_multimodal.asr.realtime import RealtimeAsrSessionManager

                self._realtime_manager = RealtimeAsrSessionManager(
                    self.scheduler,
                    config=self._config,
                    admission=self._admission,
                    enabled=self._enabled,
                )
            return self._realtime_manager

    def create_vad_backend(self) -> Any:
        """Create a fresh per-session VAD backend sharing a single SharedSileroVadModel."""
        self._ensure_local_runtime()
        with self._lock:
            if self._vad_backend_factory is not None:
                return self._vad_backend_factory()
            if self._vad_backend is not None:
                return self._vad_backend
            from aiagent_multimodal.asr.vad import SharedSileroVadModel

            if self._shared_vad is None:
                self._shared_vad = SharedSileroVadModel(self.model_manager, config=self._config)
            return self._shared_vad.create_session()

    def public_config(self) -> dict[str, Any]:
        with self._lock:
            data = self._config.to_public_dict()
            data["enabled"] = self._enabled
            data["generation"] = self._generation
            data["configState"] = self._config_state.value
            return data

    def update_config(
        self,
        patch: dict[str, Any],
        *,
        expected_generation: int | None = None,
    ) -> dict[str, Any]:
        """Atomically validate, apply, and propagate runtime ASR config updates in in-process mode."""
        restart_keys = sorted(k for k in patch if k in RESTART_REQUIRED_FIELDS)
        if restart_keys:
            raise AsrError(
                AsrErrorCode.CONFIG_RESTART_REQUIRED,
                f"Fields require restart: {', '.join(restart_keys)}",
                details={"restart_required_fields": restart_keys},
            )

        allowed_keys = PERSISTABLE_OVERRIDE_FIELDS | {"enabled"}
        unknown_keys = sorted(k for k in patch if k not in allowed_keys)
        if unknown_keys:
            raise ValueError(f"Unknown or immutable config fields: {', '.join(unknown_keys)}")

        with self._lock:
            if self._config_state is not ConfigGenerationState.ACTIVE:
                raise AsrError(
                    AsrErrorCode.CONFIG_GENERATION_CONFLICT,
                    "Configuration update already in progress.",
                    retryable=True,
                )
            if expected_generation is not None and int(expected_generation) != self._generation:
                raise AsrError(
                    AsrErrorCode.CONFIG_GENERATION_CONFLICT,
                    f"Config generation mismatch: expected {expected_generation}, active {self._generation}.",
                    retryable=True,
                )

            old_config = self._config
            old_enabled = self._enabled
            self._config_state = ConfigGenerationState.APPLYING

            try:
                candidate = copy.deepcopy(old_config)
                new_enabled = old_enabled

                if "preset" in patch and patch["preset"] is not None:
                    preset = AsrResourcePreset(str(patch["preset"]).strip().lower())
                    candidate.apply_preset(preset)

                for key, raw_val in patch.items():
                    if key == "preset" or raw_val is None:
                        continue
                    if key == "enabled":
                        if not isinstance(raw_val, bool):
                            raise ValueError("enabled must be a boolean")
                        new_enabled = raw_val
                    elif key == "precision":
                        candidate.precision = AsrPrecision(str(raw_val).strip().lower())
                    elif key == "decoding_mode":
                        candidate.decoding_mode = AsrDecodingMode(str(raw_val).strip().lower())
                    elif key == "model_id":
                        candidate.model_id = str(raw_val).strip()
                    else:
                        current = getattr(candidate, key)
                        if isinstance(current, bool):
                            if not isinstance(raw_val, bool):
                                raise ValueError(f"{key} must be a boolean")
                            setattr(candidate, key, raw_val)
                        elif isinstance(current, int):
                            if isinstance(raw_val, bool):
                                raise ValueError(f"{key} must be an integer")
                            setattr(candidate, key, int(raw_val))
                        elif isinstance(current, float):
                            if isinstance(raw_val, bool):
                                raise ValueError(f"{key} must be a float")
                            setattr(candidate, key, float(raw_val))
                        else:
                            setattr(candidate, key, raw_val)

                avail_cpu = max(1, detect_available_cpus())
                max_enc = max(1, avail_cpu // max(1, candidate.max_concurrency))
                candidate.encoder_threads = min(candidate.encoder_threads, max_enc)
                candidate.validate()

                # Propagate atomically across all initialized local components
                self._admission.apply_config(candidate)
                if self._model_manager is not None:
                    self._model_manager.set_offline_mode(candidate.offline_mode)
                if self._kanaria is not None and any(k in RELOAD_CONFIG_FIELDS for k in patch):
                    self._kanaria.apply_config(candidate)
                if self._scheduler is not None:
                    self._scheduler.apply_config(candidate)
                if self._transcription_service is not None:
                    self._transcription_service.apply_config(candidate, enabled=new_enabled)
                if self._realtime_manager is not None:
                    self._realtime_manager.apply_config(candidate, enabled=new_enabled)

                self._config = candidate
                self._enabled = new_enabled
                self._persisted_overrides.update(
                    {k: v for k, v in patch.items() if k in (DYNAMIC_CONFIG_FIELDS | RELOAD_CONFIG_FIELDS)}
                )
                if candidate.config_state_path is not None:
                    save_runtime_overrides(candidate.config_state_path, self._persisted_overrides)
                self._generation += 1
                self._config_state = ConfigGenerationState.ACTIVE
                return self.public_config()
            except Exception:
                # Rollback state cleanly on failure
                self._config = old_config
                self._enabled = old_enabled
                self._admission.apply_config(old_config)
                if self._model_manager is not None:
                    self._model_manager.set_offline_mode(old_config.offline_mode)
                self._config_state = ConfigGenerationState.ACTIVE
                raise

    def health_payload(self) -> dict[str, Any]:
        """Return safe operational health status without loading or downloading models."""
        with self._lock:
            enabled = self._enabled
            model_id = self._config.model_id
            model_loaded = self._kanaria.is_loaded() if self._kanaria is not None else False
            if not enabled:
                return {
                    "status": "disabled",
                    "asrEnabled": False,
                    "modelId": model_id,
                    "modelLoaded": False,
                    "modelInstalled": False,
                }
            try:
                verification = self.model_manager.verify_model(model_id, check_hashes=False)
                installed = verification.is_valid
            except AsrError:
                installed = False
            return {
                "status": "ready" if installed else "model_not_downloaded",
                "asrEnabled": True,
                "modelId": model_id,
                "modelLoaded": model_loaded,
                "modelInstalled": installed,
            }

    def track_async_spool_release(
        self,
        job_id: str,
        tenant_id: str,
        user_id: str,
        spooled_bytes: int,
    ) -> None:
        """Release reserved spool bytes once an in-process async job reaches a terminal state."""
        if spooled_bytes <= 0:
            return

        async def _wait_and_release() -> None:
            try:
                async for _evt in self.transcription_service.subscribe_job_events(job_id, tenant_id, user_id):
                    pass
            except Exception:
                pass
            finally:
                self._admission.release_spool_bytes(spooled_bytes)

        task = asyncio.create_task(_wait_and_release(), name=f"asr-spool-release-{job_id}")
        self._spool_release_tasks.add(task)
        task.add_done_callback(self._spool_release_tasks.discard)

    async def transcribe_bytes(
        self,
        audio_bytes: bytes,
        *,
        filename: str = "upload.wav",
        tenant_id: str = "",
        user_id: str = "",
        language: str = "ja",
        is_video: bool = False,
        audio_track_index: int | None = None,
        decoding_mode: AsrDecodingMode | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Unified helper used by MultimodalService AudioVideoAsrParser in worker or in-process mode."""
        if self.is_worker_mode:
            client = self.require_remote_client()
            job = await client.transcribe_sync(
                audio_bytes=audio_bytes,
                filename=filename,
                tenant_id=tenant_id,
                user_id=user_id,
                language=language,
                decoding_mode=decoding_mode,
                is_video=is_video,
                audio_track_index=audio_track_index,
                idempotency_key=idempotency_key,
            )
            return _worker_job_to_dict(job).get("result") or {}

        suffix = _safe_upload_extension(filename, is_video=is_video)
        tmp_path: Path | None = None
        job_id = f"tx-{uuid.uuid4().hex[:12]}"
        try:
            with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
                tmp_path = Path(tf.name)
                await asyncio.to_thread(tf.write, audio_bytes)
            if is_video:
                video_res = await self.video_service.transcribe_video(
                    tmp_path,
                    language=language,
                    audio_track_index=audio_track_index,
                    decoding_mode=decoding_mode,
                    priority=AsrJobPriority.BATCH,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    vad_backend=self.create_vad_backend(),
                    owns_vad=True,
                    job_id=job_id,
                )
                if not video_res.has_audio_track or video_res.transcription is None:
                    return {
                        "jobId": job_id,
                        "untrustedData": True,
                        "hasAudioTrack": False,
                        "text": "",
                        "segments": [],
                    }
                out = _result_to_dict(video_res.transcription, job_id=job_id)
                out["hasAudioTrack"] = True
                out["audioTrackIndex"] = video_res.audio_track_index
                return out

            req = TranscriptionRequest(
                audio_path=tmp_path,
                language=language,
                decoding_mode=decoding_mode,
                priority=AsrJobPriority.INTERACTIVE,
            )
            res = await self.transcription_service.transcribe(
                req,
                tenant_id=tenant_id,
                user_id=user_id,
                audio_track_index=audio_track_index,
                vad_backend=self.create_vad_backend(),
                owns_vad=True,
                job_id=job_id,
            )
            return _result_to_dict(res, job_id=job_id)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    async def shutdown(self, timeout_s: float = 10.0) -> None:
        """Gracefully shut down remote RPC client or local ASR runtime components."""
        with self._lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True
            remote = self._remote_client
            rt_mgr = self._realtime_manager
            tx_svc = self._transcription_service
            shared_vad = self._shared_vad
            kanaria = self._kanaria
            scheduler = self._scheduler
            spool_tasks = list(self._spool_release_tasks)

        for task in spool_tasks:
            task.cancel()
        if spool_tasks:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(*spool_tasks, return_exceptions=True),
                    timeout=min(timeout_s, 2.0),
                )
        if remote is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(remote.close(), timeout=timeout_s)
        if rt_mgr is not None:
            with contextlib.suppress(Exception):
                rt_shutdown = rt_mgr.shutdown()
                if inspect.isawaitable(rt_shutdown):
                    await asyncio.wait_for(rt_shutdown, timeout=timeout_s)
        if tx_svc is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(tx_svc.shutdown(wait=True), timeout=timeout_s)
        if shared_vad is not None:
            with contextlib.suppress(Exception):
                shared_vad.unload(force=True)
        if kanaria is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(kanaria.unload)
        if scheduler is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(scheduler.shutdown(wait=True), timeout=timeout_s)


def build_asr_router(
    scope: Callable[..., Any],
    container: AsrRuntimeContainer | None = None,
    *,
    operator_auth: Callable[..., Any] | None = None,
) -> APIRouter:
    """Build the FastAPI APIRouter for native ASR endpoints."""
    router = APIRouter(prefix="/v1/asr", tags=["asr"])
    rt = container if container is not None else AsrRuntimeContainer()
    scope_dep: Any = Depends(scope)

    async def _operator_scope(
        request: Request,
        s: Any = scope_dep,
    ) -> Any:
        if operator_auth is not None:
            try:
                decision = operator_auth(s)
                if inspect.isawaitable(decision):
                    decision = await decision
            except HTTPException:
                raise
            except Exception as exc:
                _log.warning("ASR operator_auth callback raised %s; failing closed", type(exc).__name__)
                raise HTTPException(status_code=403, detail={"error": "OPERATOR_REQUIRED"}) from None
            if decision is True:
                return s
            raise HTTPException(status_code=403, detail={"error": "OPERATOR_REQUIRED"})

        if bool(getattr(s, "is_operator", False)):
            return s

        role = getattr(s, "role", None)
        if isinstance(role, str) and role.strip().lower() in {"admin", "operator"}:
            return s

        expected_token = _load_operator_token()
        provided_token = (request.headers.get("x-asr-operator-token") or "").strip()
        if expected_token and provided_token and hmac.compare_digest(provided_token, expected_token):
            return s

        raise HTTPException(status_code=403, detail={"error": "OPERATOR_REQUIRED"})

    operator_dep: Any = Depends(_operator_scope)
    chunked_uploads = AsrChunkedUploadManager(
        on_reserve_spool=rt.admission.reserve_spool_bytes,
        on_release_spool=rt.admission.release_spool_bytes,
    )

    def _chunk_err_to_http(exc: AsrChunkedUploadError) -> HTTPException:
        return HTTPException(
            status_code=exc.http_status,
            detail={"code": exc.code, "error": exc.code, "message": exc.message},
        )

    async def _stream_path_to_worker(
        path: Path,
        *,
        filename: str,
        tenant_id: str,
        user_id: str,
    ) -> tuple[str, int]:
        """Stream an assembled file on disk to the ASR worker without full-file buffering in API RAM."""
        max_bytes = rt.config.max_input_bytes

        async def _iter_file() -> AsyncIterator[bytes]:
            with path.open("rb") as f:
                while True:
                    chunk = await asyncio.to_thread(f.read, _UPLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    yield chunk

        rt.admission.acquire_upload(0)
        try:
            return await rt.require_remote_client().upload_stream(
                _iter_file(),
                filename=filename,
                tenant_id=tenant_id,
                user_id=user_id,
                max_bytes=max_bytes,
                chunk_size=_UPLOAD_CHUNK_BYTES,
            )
        finally:
            rt.admission.release_upload(0)

    async def _stream_upload_to_worker(
        file: UploadFile,
        *,
        tenant_id: str,
        user_id: str,
        is_video: bool,
    ) -> tuple[str, int]:
        """Stream UploadFile chunks directly to the ASR worker without full-file buffering in API RAM."""
        max_bytes = rt.config.max_input_bytes
        filename = file.filename or ("upload.mp4" if is_video else "upload.wav")
        spooled_bytes = 0

        async def _iter_chunks() -> AsyncIterator[bytes]:
            nonlocal spooled_bytes
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                if spooled_bytes + len(chunk) > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail={
                            "code": AsrErrorCode.AUDIO_TOO_LONG.value,
                            "message": f"Uploaded file exceeds max_input_bytes ({max_bytes}).",
                        },
                    )
                rt.admission.reserve_spool_bytes(len(chunk))
                spooled_bytes += len(chunk)
                yield chunk
            if spooled_bytes == 0:
                raise HTTPException(
                    status_code=400,
                    detail={"code": AsrErrorCode.INVALID_AUDIO.value, "message": "Uploaded media file is empty."},
                )

        rt.admission.acquire_upload(0)
        try:
            return await rt.require_remote_client().upload_stream(
                _iter_chunks(),
                filename=filename,
                tenant_id=tenant_id,
                user_id=user_id,
                max_bytes=max_bytes,
                chunk_size=_UPLOAD_CHUNK_BYTES,
            )
        finally:
            if spooled_bytes > 0:
                rt.admission.release_spool_bytes(spooled_bytes)
            rt.admission.release_upload(0)

    async def _read_upload_with_admission(
        file: UploadFile,
        *,
        is_video: bool,
    ) -> tuple[Path, int]:
        """Spool upload directly to a temporary file enforcing max_input_bytes and admission budgets."""
        max_bytes = rt.config.max_input_bytes
        suffix = _safe_upload_extension(file.filename, is_video=is_video)
        spooled_bytes = 0
        tmp_path: Path | None = None

        rt.admission.acquire_upload(0)
        try:
            with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
                tmp_path = Path(tf.name)
                while True:
                    chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    if spooled_bytes + len(chunk) > max_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail={
                                "code": AsrErrorCode.AUDIO_TOO_LONG.value,
                                "message": f"Uploaded file exceeds max_input_bytes ({max_bytes}).",
                            },
                        )
                    rt.admission.reserve_spool_bytes(len(chunk))
                    spooled_bytes += len(chunk)
                    await asyncio.to_thread(tf.write, chunk)

            if spooled_bytes == 0:
                raise HTTPException(
                    status_code=400,
                    detail={"code": AsrErrorCode.INVALID_AUDIO.value, "message": "Uploaded media file is empty."},
                )
            return tmp_path, spooled_bytes
        except Exception:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
                if tmp_path.parent.name.startswith("asrup-"):
                    with contextlib.suppress(OSError):
                        tmp_path.parent.rmdir()
            if spooled_bytes > 0:
                rt.admission.release_spool_bytes(spooled_bytes)
            raise
        finally:
            rt.admission.release_upload(0)

    @router.get("/capabilities")
    async def get_capabilities(
        _s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                raw = await rt.require_remote_client().capabilities()
                providers = [_worker_capability_to_dict(c) for c in raw.get("providers", []) if isinstance(c, dict)]
                return {
                    "enabled": rt.enabled,
                    "defaultProvider": AsrProviderRegistry.DEFAULT_JAPANESE_PROVIDER_ID,
                    "providers": providers,
                    "workerPid": raw.get("worker_pid"),
                    "chunkedUpload": {
                        "enabled": True,
                        "maxInputBytes": rt.config.max_input_bytes,
                        "chunkBytes": chunked_uploads.default_chunk_bytes,
                    },
                }
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None

        providers = [_capability_to_dict(cap) for cap in rt.registry.list_providers()]
        return {
            "enabled": rt.enabled,
            "defaultProvider": AsrProviderRegistry.DEFAULT_JAPANESE_PROVIDER_ID,
            "providers": providers,
            "chunkedUpload": {
                "enabled": True,
                "maxInputBytes": rt.config.max_input_bytes,
                "chunkBytes": chunked_uploads.default_chunk_bytes,
            },
        }

    @router.get("/health")
    async def get_health(
        _s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                raw = await rt.require_remote_client().health()
                return {
                    "status": raw.get("status", "ok"),
                    "asrEnabled": bool(raw.get("asr_enabled", True)),
                    "modelId": rt.config.model_id,
                    "modelLoaded": bool(raw.get("model_loaded", False)),
                    "modelInstalled": bool(raw.get("model_installed", False)),
                    "workerPid": raw.get("pid"),
                }
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        return rt.health_payload()

    @router.get("/metrics")
    async def get_metrics(
        _s: Any = operator_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                return await rt.require_remote_client().metrics()
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        snap = rt.metrics.snapshot()
        snap["admission"] = rt.admission.snapshot()
        return snap

    @router.get("/config")
    async def get_config(
        _s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                raw = await rt.require_remote_client().get_config()
                cfg_data = dict(raw.get("config", {}))
                cfg_data["enabled"] = rt.enabled
                cfg_data["generation"] = raw.get("generation", 1)
                cfg_data["configState"] = raw.get("state", "active")
                return cfg_data
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        return rt.public_config()

    @router.patch("/config")
    async def patch_config(
        request: Request,
        _s: Any = operator_dep,
    ) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"error": "INVALID_JSON"}) from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail={"error": "INVALID_PAYLOAD"})

        expected_gen_raw = body.pop("expected_generation", None)
        expected_gen = int(expected_gen_raw) if expected_gen_raw is not None else None

        if rt.is_worker_mode:
            try:
                raw = await rt.require_remote_client().update_config(body, expected_generation=expected_gen)
                cfg_data = dict(raw.get("config", {}))
                cfg_data["enabled"] = rt.enabled
                cfg_data["generation"] = raw.get("generation", 1)
                cfg_data["configState"] = raw.get("state", "active")
                return cfg_data
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None

        try:
            return rt.update_config(body, expected_generation=expected_gen)
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail={"error": "INVALID_CONFIG", "message": str(exc)}) from exc

    @router.get("/models")
    async def list_models(
        _s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                return await rt.require_remote_client().list_models(check_hashes=False)
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        return dict(rt.model_manager.get_status(check_hashes=False))

    @router.post("/models/{model_id}/download")
    async def download_model(
        model_id: str,
        _s: Any = operator_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                return await rt.require_remote_client().download_model(model_id)
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        try:
            await asyncio.to_thread(rt.model_manager.ensure_model, model_id)
            return dict(rt.model_manager.get_status(model_id, check_hashes=False))
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None

    @router.delete("/models/{model_id}")
    async def delete_model(
        model_id: str,
        _s: Any = operator_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                res = await rt.require_remote_client().delete_model(model_id)
                return {"modelId": model_id, "deleted": bool(res.get("deleted", False))}
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
        try:
            deleted = await asyncio.to_thread(rt.model_manager.delete_model, model_id)
            return {"modelId": model_id, "deleted": deleted}
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None

    @router.post("/uploads", status_code=201)
    async def begin_asr_upload(request: Request, s: Any = scope_dep) -> JSONResponse:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )
        try:
            body = fast_json_loads(await request.body())
        except Exception as exc:
            raise HTTPException(status_code=400, detail={"error": "INVALID_JSON"}) from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail={"error": "INVALID_PAYLOAD"})
        raw_is_video = body.get("isVideo", False)
        if not isinstance(raw_is_video, bool):
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_IS_VIDEO", "message": "isVideo must be a boolean."},
            )
        raw_byte_length = body.get("byteLength")
        if not isinstance(raw_byte_length, int) or isinstance(raw_byte_length, bool) or raw_byte_length < 1:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_BYTELENGTH", "message": "byteLength must be a positive integer"},
            )
        try:
            res = await asyncio.to_thread(
                chunked_uploads.begin_upload,
                tenant_id=str(s.tenant_id),
                user_id=str(s.user_id),
                filename=str(body.get("fileName") or ""),
                declared_media_type=str(body.get("declaredMediaType") or "application/octet-stream"),
                expected_bytes=raw_byte_length,
                sha256=str(body.get("sha256") or ""),
                is_video=raw_is_video,
                idempotency_key=str(body.get("idempotencyKey") or ""),
                max_input_bytes=rt.config.max_input_bytes,
            )
        except AsrChunkedUploadError as exc:
            raise _chunk_err_to_http(exc) from None
        return JSONResponse(res, status_code=201)

    @router.put("/uploads/{upload_id}/chunks/{index}")
    async def put_asr_upload_chunk(
        upload_id: str,
        index: int,
        request: Request,
        s: Any = scope_dep,
        x_chunk_sha256: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )
        if index < 0 or index >= ASR_MAX_CHUNKS:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_CHUNK_INDEX", "message": "chunk index out of range"},
            )
        tenant_id = str(s.tenant_id)
        user_id = str(s.user_id)
        try:
            max_chunk_bytes = chunked_uploads.get_chunk_limit(tenant_id=tenant_id, user_id=user_id, upload_id=upload_id)
        except AsrChunkedUploadError as exc:
            raise _chunk_err_to_http(exc) from None
        total = 0
        parts: list[bytes] = []
        async for part in request.stream():
            total += len(part)
            if total > max_chunk_bytes:
                raise HTTPException(
                    status_code=413,
                    detail={"code": "CHUNK_TOO_LARGE", "error": "CHUNK_TOO_LARGE", "maxChunkBytes": max_chunk_bytes},
                )
            parts.append(part)
        if not parts:
            raise HTTPException(status_code=422, detail={"code": "EMPTY_CHUNK", "error": "EMPTY_CHUNK"})
        try:
            res = await asyncio.to_thread(
                chunked_uploads.put_chunk,
                tenant_id=tenant_id,
                user_id=user_id,
                upload_id=upload_id,
                index=index,
                data=b"".join(parts),
                claimed_sha256=x_chunk_sha256,
            )
        except AsrChunkedUploadError as exc:
            raise _chunk_err_to_http(exc) from None
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None
        return JSONResponse(res)

    @router.post("/uploads/{upload_id}/complete")
    async def complete_asr_upload(
        upload_id: str,
        s: Any = scope_dep,
        is_video: bool = False,
    ) -> JSONResponse:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )
        try:
            fname, sess_is_video = chunked_uploads.get_session_meta(
                tenant_id=str(s.tenant_id),
                user_id=str(s.user_id),
                upload_id=upload_id,
            )
            suffix = _safe_upload_extension(fname, is_video=(is_video or sess_is_video))
            res = await asyncio.to_thread(
                chunked_uploads.complete_upload,
                tenant_id=str(s.tenant_id),
                user_id=str(s.user_id),
                upload_id=upload_id,
                suffix=suffix,
            )
        except AsrChunkedUploadError as exc:
            raise _chunk_err_to_http(exc) from None
        return JSONResponse(res)

    async def _submit_async_job(
        *,
        file: UploadFile | None = None,
        chunked_upload_id: str | None = None,
        tenant_id: str,
        user_id: str,
        language: str,
        provider_id: str | None,
        parsed_decoding: AsrDecodingMode | None,
        is_video: bool,
        audio_track_index: int | None,
        idempotency_key: str | None = None,
    ) -> JSONResponse:
        if file is None and not chunked_upload_id:
            raise HTTPException(
                status_code=400,
                detail={"code": AsrErrorCode.INVALID_AUDIO.value, "message": "Either file or upload_id is required."},
            )
        if file is not None and chunked_upload_id:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": AsrErrorCode.INVALID_AUDIO.value,
                    "message": "Provide either file or upload_id, not both.",
                },
            )

        if rt.is_worker_mode:
            if chunked_upload_id:
                try:
                    assembled_path, spooled_bytes, fname, uploaded_is_video = await asyncio.to_thread(
                        chunked_uploads.consume_completed,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        upload_id=chunked_upload_id,
                    )
                except AsrChunkedUploadError as exc:
                    raise _chunk_err_to_http(exc) from None
                eff_is_video = is_video or uploaded_is_video
                try:
                    worker_upload_id, _ = await _stream_path_to_worker(
                        assembled_path,
                        filename=fname,
                        tenant_id=tenant_id,
                        user_id=user_id,
                    )
                finally:
                    assembled_path.unlink(missing_ok=True)
                    with contextlib.suppress(OSError):
                        assembled_path.parent.rmdir()
                    if spooled_bytes > 0:
                        rt.admission.release_spool_bytes(spooled_bytes)
            else:
                assert file is not None
                eff_is_video = is_video
                worker_upload_id, _ = await _stream_upload_to_worker(
                    file,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    is_video=eff_is_video,
                )
            submitted = await rt.require_remote_client().submit_job_uploaded(
                upload_id=worker_upload_id,
                tenant_id=tenant_id,
                user_id=user_id,
                language=language,
                decoding_mode=parsed_decoding,
                is_video=eff_is_video,
                audio_track_index=audio_track_index,
                idempotency_key=idempotency_key,
                provider_id=provider_id,
            )
            return JSONResponse(
                status_code=202,
                content={
                    "jobId": str(submitted["job_id"]),
                    "status": "queued",
                    "state": str(submitted.get("state", "accepted")),
                    "workerPid": submitted.get("worker_pid"),
                    "untrustedData": True,
                },
            )

        if chunked_upload_id:
            try:
                tmp_path, spooled_bytes, _, uploaded_is_video = await asyncio.to_thread(
                    chunked_uploads.consume_completed,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    upload_id=chunked_upload_id,
                )
            except AsrChunkedUploadError as exc:
                raise _chunk_err_to_http(exc) from None
            eff_is_video = is_video or uploaded_is_video
        else:
            assert file is not None
            eff_is_video = is_video
            tmp_path, spooled_bytes = await _read_upload_with_admission(file, is_video=eff_is_video)

        job_id = f"tx-{uuid.uuid4().hex[:12]}"
        req = TranscriptionRequest(
            audio_path=tmp_path,
            language=language,
            provider_id=provider_id,
            decoding_mode=parsed_decoding,
            priority=AsrJobPriority.BATCH if eff_is_video else AsrJobPriority.INTERACTIVE,
        )
        try:
            record = rt.transcription_service.submit_job(
                req,
                tenant_id=tenant_id,
                user_id=user_id,
                audio_track_index=audio_track_index,
                vad_backend=rt.create_vad_backend(),
                owns_vad=True,
                job_id=job_id,
                is_video=eff_is_video,
                cleanup_path=tmp_path,
            )
        except Exception:
            tmp_path.unlink(missing_ok=True)
            if tmp_path.parent.name.startswith("asrup-"):
                with contextlib.suppress(OSError):
                    tmp_path.parent.rmdir()
            rt.admission.release_spool_bytes(spooled_bytes)
            raise
        rt.track_async_spool_release(record.job_id, tenant_id, user_id, spooled_bytes)
        return JSONResponse(
            status_code=202,
            content={
                "jobId": record.job_id,
                "status": "queued",
                "state": record.state.value,
                "untrustedData": True,
            },
        )

    @router.post("/jobs", status_code=202)
    async def create_asr_job(
        s: Any = scope_dep,
        file: Annotated[UploadFile | None, File()] = None,
        upload_id: Annotated[str | None, Form()] = None,
        language: Annotated[str, Form()] = "ja",
        provider_id: Annotated[str | None, Form()] = None,
        decoding_mode: Annotated[str | None, Form()] = None,
        is_video: Annotated[bool, Form()] = False,
        audio_track_index: Annotated[int | None, Form()] = None,
        idempotency_key: Annotated[str | None, Form()] = None,
    ) -> JSONResponse:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )
        parsed_decoding: AsrDecodingMode | None = None
        if decoding_mode is not None and decoding_mode.strip():
            try:
                parsed_decoding = AsrDecodingMode(decoding_mode.strip().lower())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail={"error": "INVALID_DECODING_MODE", "message": str(exc)},
                ) from exc

        try:
            return await _submit_async_job(
                file=file,
                chunked_upload_id=(upload_id.strip() if upload_id and upload_id.strip() else None),
                tenant_id=str(s.tenant_id),
                user_id=str(s.user_id),
                language=language,
                provider_id=provider_id,
                parsed_decoding=parsed_decoding,
                is_video=is_video,
                audio_track_index=audio_track_index,
                idempotency_key=idempotency_key,
            )
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None
        finally:
            if file is not None:
                await file.close()

    @router.get("/jobs/{job_id}")
    async def get_asr_job(
        job_id: str,
        s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                raw = await rt.require_remote_client().get_job(job_id, str(s.tenant_id), str(s.user_id))
                return _worker_job_to_dict(raw)
            except AsrError as exc:
                if exc.code is AsrErrorCode.MODEL_NOT_FOUND:
                    raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"}) from None
                raise _asr_error_to_http(exc) from None

        record = rt.transcription_service.get_job(job_id, str(s.tenant_id), str(s.user_id))
        if record is None:
            raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"})
        return _job_record_to_dict(record)

    @router.get("/jobs/{job_id}/events")
    async def stream_asr_job_events(
        job_id: str,
        request: Request,
        s: Any = scope_dep,
    ) -> StreamingResponse:
        tenant_id = str(s.tenant_id)
        user_id = str(s.user_id)

        if rt.is_worker_mode:
            # Verify ownership before opening SSE stream
            try:
                client = rt.require_remote_client()
                initial = await client.get_job(job_id, tenant_id, user_id)
            except AsrError as exc:
                if exc.code is AsrErrorCode.MODEL_NOT_FOUND:
                    raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"}) from None
                raise _asr_error_to_http(exc) from None

            async def _worker_sse() -> AsyncIterator[str]:
                current = initial
                last_fingerprint: tuple[Any, ...] | None = None
                idle_polls = 0
                while True:
                    payload = _worker_job_to_dict(current)
                    fingerprint = (
                        str(payload.get("state", "")),
                        payload.get("processedSeconds"),
                        payload.get("totalAudioSeconds"),
                        payload.get("processedSegments"),
                        payload.get("totalSegments"),
                        payload.get("progressPct"),
                    )
                    if fingerprint != last_fingerprint or payload.get("isTerminal"):
                        yield f"data: {fast_json_dumps(payload)}\n\n"
                        last_fingerprint = fingerprint
                        idle_polls = 0
                    else:
                        idle_polls = min(idle_polls + 1, 4)
                    if payload.get("isTerminal"):
                        break
                    if await request.is_disconnected():
                        break
                    await asyncio.sleep(min(0.5, 0.1 * (1 + idle_polls)))
                    try:
                        current = await client.get_job(job_id, tenant_id, user_id)
                    except AsrError as exc:
                        yield f"data: {fast_json_dumps({'jobId': job_id, 'error': exc.to_public_dict()})}\n\n"
                        break

            return StreamingResponse(_worker_sse(), media_type="text/event-stream")

        record = rt.transcription_service.get_job(job_id, tenant_id, user_id)
        if record is None:
            raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"})

        async def _local_sse() -> AsyncIterator[str]:
            try:
                async for evt in rt.transcription_service.subscribe_job_events(job_id, tenant_id, user_id):
                    yield f"data: {fast_json_dumps(evt)}\n\n"
            except AsrError as exc:
                yield f"data: {fast_json_dumps({'jobId': job_id, 'error': exc.to_public_dict()})}\n\n"

        return StreamingResponse(_local_sse(), media_type="text/event-stream")

    @router.post("/jobs/{job_id}/cancel")
    async def cancel_asr_job(
        job_id: str,
        s: Any = scope_dep,
    ) -> dict[str, Any]:
        if rt.is_worker_mode:
            try:
                res = await rt.require_remote_client().cancel_job(job_id, str(s.tenant_id), str(s.user_id))
                return {
                    "jobId": job_id,
                    "cancelled": bool(res.get("cancelled", False)),
                    "state": str(res.get("state", "")),
                }
            except AsrError as exc:
                if exc.code is AsrErrorCode.MODEL_NOT_FOUND:
                    raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"}) from None
                raise _asr_error_to_http(exc) from None

        tenant_id = str(s.tenant_id)
        user_id = str(s.user_id)
        record = rt.transcription_service.get_job(job_id, tenant_id, user_id)
        if record is None:
            raise HTTPException(status_code=404, detail={"error": "NOT_FOUND"})
        if record.state.is_terminal:
            return {"jobId": job_id, "cancelled": False, "state": record.state.value}
        cancelled = rt.transcription_service.cancel_job(job_id, tenant_id, user_id)
        updated = rt.transcription_service.get_job(job_id, tenant_id, user_id)
        state_val = updated.state.value if updated is not None else record.state.value
        return {"jobId": job_id, "cancelled": bool(cancelled), "state": state_val}

    @router.post("/transcriptions")
    async def create_transcription(
        s: Any = scope_dep,
        file: Annotated[UploadFile | None, File()] = None,
        upload_id: Annotated[str | None, Form()] = None,
        language: Annotated[str, Form()] = "ja",
        provider_id: Annotated[str | None, Form()] = None,
        decoding_mode: Annotated[str | None, Form()] = None,
        is_video: Annotated[bool, Form()] = False,
        audio_track_index: Annotated[int | None, Form()] = None,
        async_mode: Annotated[bool, Form()] = False,
        idempotency_key: Annotated[str | None, Form()] = None,
    ) -> Any:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )

        parsed_decoding: AsrDecodingMode | None = None
        if decoding_mode is not None and decoding_mode.strip():
            try:
                parsed_decoding = AsrDecodingMode(decoding_mode.strip().lower())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail={"error": "INVALID_DECODING_MODE", "message": str(exc)},
                ) from exc

        tenant_id = str(s.tenant_id)
        user_id = str(s.user_id)
        clean_upload_id = upload_id.strip() if upload_id and upload_id.strip() else None

        if async_mode:
            try:
                return await _submit_async_job(
                    file=file,
                    chunked_upload_id=clean_upload_id,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    language=language,
                    provider_id=provider_id,
                    parsed_decoding=parsed_decoding,
                    is_video=is_video,
                    audio_track_index=audio_track_index,
                    idempotency_key=idempotency_key,
                )
            except AsrError as exc:
                raise _asr_error_to_http(exc) from None
            finally:
                if file is not None:
                    await file.close()

        if file is None and not clean_upload_id:
            raise HTTPException(
                status_code=400,
                detail={"code": AsrErrorCode.INVALID_AUDIO.value, "message": "Either file or upload_id is required."},
            )
        if file is not None and clean_upload_id:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": AsrErrorCode.INVALID_AUDIO.value,
                    "message": "Provide either file or upload_id, not both.",
                },
            )

        tmp_path: Path | None = None
        spooled_bytes = 0
        job_id = f"tx-{uuid.uuid4().hex[:12]}"
        eff_is_video = is_video
        try:
            if rt.is_worker_mode:
                if clean_upload_id:
                    try:
                        tmp_path, spooled_bytes, fname, uploaded_is_video = await asyncio.to_thread(
                            chunked_uploads.consume_completed,
                            tenant_id=tenant_id,
                            user_id=user_id,
                            upload_id=clean_upload_id,
                        )
                    except AsrChunkedUploadError as exc:
                        raise _chunk_err_to_http(exc) from None
                    eff_is_video = is_video or uploaded_is_video
                    assert tmp_path is not None
                    worker_upload_id, _ = await _stream_path_to_worker(
                        tmp_path,
                        filename=fname,
                        tenant_id=tenant_id,
                        user_id=user_id,
                    )
                else:
                    assert file is not None
                    worker_upload_id, _ = await _stream_upload_to_worker(
                        file,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        is_video=eff_is_video,
                    )
                job = await rt.require_remote_client().transcribe_uploaded_sync(
                    upload_id=worker_upload_id,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    language=language,
                    decoding_mode=parsed_decoding,
                    is_video=eff_is_video,
                    audio_track_index=audio_track_index,
                    idempotency_key=idempotency_key,
                    provider_id=provider_id,
                )
                worker_job_id = str(job.get("job_id", job_id))
                result_raw = job.get("result") or {}
                out = _worker_result_to_dict(result_raw, job_id=worker_job_id, is_video=eff_is_video)
                if "worker_pid" in job:
                    out["workerPid"] = job["worker_pid"]
                return out

            if clean_upload_id:
                try:
                    tmp_path, spooled_bytes, _, uploaded_is_video = await asyncio.to_thread(
                        chunked_uploads.consume_completed,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        upload_id=clean_upload_id,
                    )
                except AsrChunkedUploadError as exc:
                    raise _chunk_err_to_http(exc) from None
                eff_is_video = is_video or uploaded_is_video
            else:
                assert file is not None
                tmp_path, spooled_bytes = await _read_upload_with_admission(file, is_video=eff_is_video)
            if eff_is_video:
                video_res = await rt.video_service.transcribe_video(
                    tmp_path,
                    language=language,
                    audio_track_index=audio_track_index,
                    provider_id=provider_id,
                    decoding_mode=parsed_decoding,
                    priority=AsrJobPriority.BATCH,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    vad_backend=rt.create_vad_backend(),
                    owns_vad=True,
                    job_id=job_id,
                )
                if not video_res.has_audio_track or video_res.transcription is None:
                    return {
                        "jobId": job_id,
                        "untrustedData": True,
                        "hasAudioTrack": False,
                        "audioTrackIndex": None,
                        "text": "",
                        "segments": [],
                        "agentPayload": None,
                    }
                payload = _result_to_dict(video_res.transcription, job_id=job_id)
                payload["hasAudioTrack"] = True
                payload["audioTrackIndex"] = video_res.audio_track_index
                return payload

            req = TranscriptionRequest(
                audio_path=tmp_path,
                language=language,
                provider_id=provider_id,
                decoding_mode=parsed_decoding,
                priority=AsrJobPriority.INTERACTIVE,
            )
            result = await rt.transcription_service.transcribe(
                req,
                tenant_id=tenant_id,
                user_id=user_id,
                audio_track_index=audio_track_index,
                vad_backend=rt.create_vad_backend(),
                owns_vad=True,
                job_id=job_id,
            )
            return _result_to_dict(result, job_id=job_id)
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None
        finally:
            if file is not None:
                await file.close()
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
                if tmp_path.parent.name.startswith("asrup-"):
                    with contextlib.suppress(OSError):
                        tmp_path.parent.rmdir()
            if spooled_bytes > 0:
                rt.admission.release_spool_bytes(spooled_bytes)

    @router.get("/transcriptions/{job_id}")
    async def get_transcription_job(
        job_id: str,
        s: Any = scope_dep,
    ) -> dict[str, Any]:
        return await get_asr_job(job_id, s)

    @router.post("/transcriptions/{job_id}/cancel")
    async def cancel_transcription_job(
        job_id: str,
        s: Any = scope_dep,
    ) -> dict[str, Any]:
        return await cancel_asr_job(job_id, s)

    @router.post("/realtime/ticket")
    async def create_realtime_ticket(
        s: Any = scope_dep,
    ) -> dict[str, Any]:
        if not rt.enabled:
            raise HTTPException(
                status_code=503,
                detail={"code": AsrErrorCode.PROVIDER_UNAVAILABLE.value, "message": "Native ASR is disabled."},
            )
        try:
            rt.admission.check_ticket_issue(
                str(s.tenant_id),
                str(s.user_id),
                current_store_size=rt.ticket_store.size,
            )
        except AsrError as exc:
            raise _asr_error_to_http(exc) from None
        ticket = rt.ticket_store.mint(str(s.tenant_id), str(s.user_id))
        return {"ticket": ticket, "expiresInSeconds": int(_WS_TICKET_TTL_SECONDS)}

    @router.websocket("/realtime")
    async def realtime_asr_ws(websocket: WebSocket) -> None:
        # Reject forbidden identity/secret query parameters BEFORE accept().
        if any(param in websocket.query_params for param in _FORBIDDEN_WS_QUERY_PARAMS):
            await websocket.close(code=1008)
            return

        # Enforce same-origin check when Origin header is present BEFORE accept().
        origin_header = websocket.headers.get("origin")
        if origin_header is not None:
            host_header = websocket.headers.get("host") or ""
            if not _is_same_origin_ws(origin_header, host_header):
                await websocket.close(code=1008)
                return

        raw_ticket, selected_subprotocol = _extract_ws_ticket(websocket)
        if raw_ticket is None:
            await websocket.close(code=1008)
            return

        verified_owner = rt.ticket_store.consume(raw_ticket)
        if verified_owner is None:
            await websocket.close(code=1008)
            return

        tenant_id, user_id = verified_owner
        language = websocket.query_params.get("language", "ja")

        if selected_subprotocol is not None:
            await websocket.accept(subprotocol=selected_subprotocol)
        else:
            await websocket.accept()

        session_id: str | None = None
        local_session: Any | None = None
        audio_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=32)
        send_lock = asyncio.Lock()
        stop_event = asyncio.Event()

        async def _send_safe(payload: dict[str, Any]) -> None:
            async with send_lock:
                await websocket.send_json(payload)

        try:
            if rt.is_worker_mode:
                client = rt.require_remote_client()
                opened = await client.rt_open(tenant_id=tenant_id, user_id=user_id, language=language)
                session_id = str(opened["session_id"])
                await _send_safe(_realtime_event_to_dict(opened["event"]))
            else:
                local_session, started_evt = rt.realtime_manager.create_session(
                    tenant_id=tenant_id,
                    user_id=user_id,
                    vad_backend=rt.create_vad_backend(),
                    language=language,
                )
                session_id = local_session.session_id
                await _send_safe(_realtime_event_to_dict(started_evt))

            async def _audio_pump() -> None:
                while not stop_event.is_set():
                    frame = await audio_queue.get()
                    if frame is None:
                        break
                    try:
                        if rt.is_worker_mode:
                            assert session_id is not None
                            pcm_b64 = base64.b64encode(frame).decode("ascii")
                            res = await rt.require_remote_client().rt_push(
                                session_id, tenant_id, pcm_b64, user_id=user_id
                            )
                            for evt in res.get("events", []):
                                await _send_safe(_realtime_event_to_dict(evt))
                        else:
                            assert local_session is not None
                            events = await local_session.push_audio(frame)
                            for evt in events:
                                await _send_safe(_realtime_event_to_dict(evt))
                    except AsrError as exc:
                        await _send_safe({"eventKind": "error", "error": exc.to_public_dict()})
                    except Exception:
                        break

            pump_task = asyncio.create_task(_audio_pump(), name=f"asr-ws-pump-{session_id}")
            try:
                while True:
                    msg = await websocket.receive()
                    msg_type = msg.get("type")
                    if msg_type == "websocket.disconnect":
                        break

                    raw_bytes = msg.get("bytes")
                    if raw_bytes is not None:
                        if len(raw_bytes) > _MAX_WS_FRAME_BYTES:
                            await websocket.close(code=1009)
                            break
                        try:
                            audio_queue.put_nowait(raw_bytes)
                        except asyncio.QueueFull:
                            await _send_safe(
                                {
                                    "eventKind": "backpressure",
                                    "sessionId": session_id,
                                    "message": "Audio input queue is full; dropping frame.",
                                }
                            )
                        continue

                    raw_text = msg.get("text")
                    if raw_text is not None:
                        if len(raw_text.encode("utf-8")) > _MAX_WS_FRAME_BYTES:
                            await websocket.close(code=1009)
                            break
                        try:
                            control = fast_json_loads(raw_text)
                        except json.JSONDecodeError:
                            await _send_safe({"eventKind": "error", "message": "Invalid JSON control frame."})
                            continue
                        action = str(control.get("type", "")).lower() if isinstance(control, dict) else ""
                        if action == "finish":
                            # Drain queued audio before finishing
                            if not pump_task.done():
                                await audio_queue.put(None)
                                await pump_task
                            if rt.is_worker_mode:
                                assert session_id is not None
                                res = await rt.require_remote_client().rt_finish(session_id, tenant_id, user_id=user_id)
                                for evt in res.get("events", []):
                                    await _send_safe(_realtime_event_to_dict(evt))
                            else:
                                assert local_session is not None
                                for evt in await local_session.finish():
                                    await _send_safe(_realtime_event_to_dict(evt))
                            # Restart pump for any further audio after finish
                            pump_task = asyncio.create_task(_audio_pump(), name=f"asr-ws-pump-{session_id}")
                        elif action in {"reset", "cancel"}:
                            # Drain any pending queued frames immediately
                            while not audio_queue.empty():
                                with contextlib.suppress(asyncio.QueueEmpty):
                                    audio_queue.get_nowait()
                            if rt.is_worker_mode:
                                assert session_id is not None
                                res = await rt.require_remote_client().rt_reset(session_id, tenant_id, user_id=user_id)
                                new_epoch = int(res.get("epoch", 0))
                            else:
                                assert local_session is not None
                                new_epoch = local_session.reset_epoch()
                            await _send_safe({"eventKind": "epoch_reset", "sessionId": session_id, "epoch": new_epoch})
                        elif action == "close":
                            break
            finally:
                stop_event.set()
                with contextlib.suppress(asyncio.QueueFull):
                    audio_queue.put_nowait(None)
                if not pump_task.done():
                    pump_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await pump_task
        except WebSocketDisconnect:
            pass
        except AsrError as exc:
            with contextlib.suppress(Exception):
                await _send_safe({"eventKind": "error", "error": exc.to_public_dict()})
        finally:
            if session_id is not None:
                if rt.is_worker_mode:
                    with contextlib.suppress(Exception):
                        await rt.require_remote_client().rt_close(session_id, tenant_id, user_id=user_id)
                else:
                    with contextlib.suppress(Exception):
                        rt.realtime_manager.close_session(tenant_id, user_id, session_id)

    return router


__all__ = [
    "AsrRuntimeContainer",
    "build_asr_router",
]
