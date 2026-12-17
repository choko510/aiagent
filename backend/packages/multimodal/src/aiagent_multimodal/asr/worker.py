"""Standalone ASR worker entrypoint (``python -m aiagent_multimodal.asr.worker``).

Runs an authenticated ``aiagent_core.rpc.RpcServer`` on ``config.worker_rpc_bind``
(default ``tcp:0.0.0.0:9110``) alongside a lightweight local HTTP health probe
(``/healthz``, ``/readyz``, ``/metrics``) on ``config.worker_health_host:worker_health_port``
(default ``127.0.0.1:9111``) on a single shared ``asyncio`` event loop.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import inspect
import json
import os
import signal
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from aiagent_core.rpc import Endpoint, RpcServer, parse_keys
from aiagent_domain.canonical import fast_clone
from aiagent_domain.rpcwire import RpcError

from aiagent_multimodal.asr.admission import AsrAdmissionController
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
    AsrDecodingMode,
    AsrError,
    AsrErrorCode,
    AsrJobPriority,
    AsrJobState,
    AsrPrecision,
    AsrProviderRegistry,
    CancellationToken,
    ConfigGenerationState,
    TranscriptionProgress,
    TranscriptionRequest,
    TranscriptionResult,
)
from aiagent_multimodal.asr.job_journal import AsrJobJournal
from aiagent_multimodal.asr.kanaria import KanariaAsrProvider
from aiagent_multimodal.asr.model_manager import AsrModelManager
from aiagent_multimodal.asr.observability import AsrMetrics
from aiagent_multimodal.asr.preprocessor import SUPPORTED_MEDIA_EXTENSIONS
from aiagent_multimodal.asr.realtime import RealtimeAsrEvent, RealtimeAsrSessionManager
from aiagent_multimodal.asr.scheduler import AsrInferenceScheduler
from aiagent_multimodal.asr.service import TranscriptionService, VideoTranscriptionResult, VideoTranscriptionService
from aiagent_multimodal.asr.vad import SharedSileroVadModel

DEFAULT_WORKER_HOST: str = "127.0.0.1"
DEFAULT_WORKER_PORT: int = 9111
DEFAULT_UPLOAD_CHUNK_BYTES: int = 1024 * 1024
_MAX_TRACKED_JOBS: int = 1024


def _env_enabled() -> bool:
    raw = os.environ.get("AIAGENT_ASR_ENABLED")
    if raw is None or not raw.strip():
        return True
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_worker_rpc_keys(
    *,
    keys: dict[str, bytes] | None = None,
    allow_insecure_test_key: bool = False,
) -> dict[str, bytes]:
    if keys is not None:
        if not keys:
            raise ValueError("ASR worker RPC keys mapping must be non-empty")
        return dict(keys)

    spec = os.environ.get("AIAGENT_ASR_WORKER_RPC_KEYS", "").strip()
    if not spec:
        key_file = os.environ.get("AIAGENT_ASR_WORKER_RPC_KEYS_FILE", "").strip()
        if key_file:
            spec = Path(key_file).read_text(encoding="utf-8").strip()

    if spec:
        parsed = parse_keys(spec)
        if not parsed:
            raise ValueError("AIAGENT_ASR_WORKER_RPC_KEYS parsed to empty key set")
        return parsed

    if allow_insecure_test_key:
        return {"api": b"0" * 32}

    raise RuntimeError(
        "AIAGENT_ASR_WORKER_RPC_KEYS or AIAGENT_ASR_WORKER_RPC_KEYS_FILE must be configured for ASR worker"
    )


def _to_rpc_error(exc: AsrError) -> RpcError:
    return RpcError(exc.code.value, json.dumps(exc.to_public_dict(), ensure_ascii=False))


def _serialize_transcription_result(result: TranscriptionResult) -> dict[str, Any]:
    return {
        "text": result.text,
        "language": result.language,
        "provider_id": result.provider_id,
        "provider_kind": result.provider_kind.value,
        "model_id": result.model_id,
        "duration_seconds": result.duration_seconds,
        "processing_seconds": result.processing_seconds,
        "decoding_mode": result.decoding_mode.value,
        "rtf": result.rtf,
        "untrusted_data": result.untrusted_data,
        "warnings": list(result.warnings),
        "segments": [
            {
                "text": seg.text,
                "start_seconds": seg.start_seconds,
                "end_seconds": seg.end_seconds,
                "confidence": seg.confidence,
                "speaker": seg.speaker,
            }
            for seg in result.segments
        ],
    }


def _serialize_video_result(result: VideoTranscriptionResult) -> dict[str, Any]:
    duration_seconds = (
        float(result.probe_info.duration_ms) / 1000.0 if result.probe_info.duration_ms is not None else 0.0
    )
    payload: dict[str, Any] = {
        "has_audio_track": result.has_audio_track,
        "audio_track_index": result.audio_track_index,
        "duration_seconds": duration_seconds,
        "audio_tracks": [
            {
                "stream_index": st.stream_index,
                "codec_name": st.codec_name,
                "sample_rate_hz": st.sample_rate_hz,
                "channels": st.channels,
                "language": st.language,
            }
            for st in result.probe_info.audio_streams
        ],
        "untrusted_data": result.untrusted_data,
        "transcription": (
            _serialize_transcription_result(result.transcription) if result.transcription is not None else None
        ),
        "annotated_segments": [
            {
                "text": seg.segment.text,
                "start_seconds": seg.segment.start_seconds,
                "end_seconds": seg.segment.end_seconds,
                "frame_annotations": [
                    {
                        "timestamp_ms": fa.timestamp_ms,
                        "description": fa.description,
                        "metadata": dict(fa.metadata),
                    }
                    for fa in seg.frame_annotations
                ],
            }
            for seg in result.annotated_segments
        ],
    }
    return payload


def _serialize_rt_event(event: RealtimeAsrEvent) -> dict[str, Any]:
    return {
        "event_kind": event.event_kind.value,
        "session_id": event.session_id,
        "epoch": event.epoch,
        "mode": event.mode,
        "timestamp_ms": event.timestamp_ms,
        "message": event.message,
        "segment": (
            {
                "text": event.segment.text,
                "start_seconds": event.segment.start_seconds,
                "end_seconds": event.segment.end_seconds,
                "confidence": event.segment.confidence,
                "speaker": event.segment.speaker,
            }
            if event.segment is not None
            else None
        ),
    }


def _append_chunk_sync(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


class _UploadState(StrEnum):
    OPEN = "open"
    COMMITTED = "committed"
    ABORTED = "aborted"


@dataclass(slots=True)
class _UploadSession:
    upload_id: str
    tenant_id: str
    user_id: str
    path: Path
    expected_bytes: int
    reserved_bytes: int = 0
    received_bytes: int = 0
    next_seq: int = 0
    created_at: float = field(default_factory=time.monotonic)
    state: _UploadState = _UploadState.OPEN
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    chunk_hashes: dict[int, str] = field(default_factory=dict)

    @property
    def committed(self) -> bool:
        return self.state is _UploadState.COMMITTED


@dataclass(slots=True)
class _WorkerJobEntry:
    job_id: str
    tenant_id: str
    user_id: str
    state: AsrJobState
    cancel_token: CancellationToken
    created_at: float = field(default_factory=time.monotonic)
    updated_at: float = field(default_factory=time.monotonic)
    created_wall_at: float = field(default_factory=time.time)
    updated_wall_at: float = field(default_factory=time.time)
    progress: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    result_bytes: int = 0
    error: dict[str, Any] | None = None
    interrupted: bool = False
    retryable: bool = False
    task: asyncio.Task[None] | None = None
    idempotency_key: str | None = None


class AsrWorkerRuntime:
    """Lifecycle container for the standalone native ASR worker process."""

    def __init__(
        self,
        config: AsrConfig | None = None,
        *,
        host: str | None = None,
        port: int | None = None,
        rpc_bind: str | None = None,
        rpc_keys: dict[str, bytes] | None = None,
        allow_insecure_test_key: bool = False,
        enabled: bool | None = None,
        job_journal_path: Path | None = None,
        worker_boot_id: str | None = None,
    ) -> None:
        self._config = config if config is not None else AsrConfig.from_env()
        self._enabled = (
            bool(enabled) if enabled is not None else (bool(getattr(self._config, "enabled", True)) and _env_enabled())
        )
        self._health_host = host if host is not None else self._config.worker_health_host
        self._health_port = int(port) if port is not None else int(self._config.worker_health_port)
        self._rpc_bind = rpc_bind if rpc_bind is not None else self._config.worker_rpc_bind
        self._rpc_keys = _load_worker_rpc_keys(
            keys=rpc_keys,
            allow_insecure_test_key=allow_insecure_test_key,
        )

        self._spool_dir = Path(self._config.spool_dir).expanduser().resolve()
        self._spool_dir.mkdir(parents=True, exist_ok=True)

        self._metrics = AsrMetrics()
        self._admission = AsrAdmissionController(config=self._config)
        self._model_manager = AsrModelManager(
            self._config.model_cache_dir,
            offline_mode=self._config.offline_mode,
        )
        self._shared_vad = SharedSileroVadModel(self._model_manager, config=self._config)
        self._kanaria = KanariaAsrProvider(self._config, self._model_manager)
        self._registry = AsrProviderRegistry()
        self._registry.register(self._kanaria)
        self._scheduler = AsrInferenceScheduler(self._kanaria, self._config, self._metrics)
        self._transcription_service = TranscriptionService(
            self._config,
            registry=self._registry,
            scheduler=self._scheduler,
            model_manager=self._model_manager,
            metrics=self._metrics,
            admission=self._admission,
            allowed_media_root=self._spool_dir,
            enabled=self._enabled,
        )
        self._video_service = VideoTranscriptionService(
            self._transcription_service,
            allowed_media_root=self._spool_dir,
        )
        self._realtime_manager = RealtimeAsrSessionManager(
            self._scheduler,
            config=self._config,
            admission=self._admission,
            max_concurrent_sessions=max(1, self._config.max_tenant_realtime_sessions * 4),
            enabled=self._enabled,
        )

        self._state_lock = threading.RLock()
        self._config_generation: int = 1
        self._config_state: ConfigGenerationState = ConfigGenerationState.ACTIVE
        self._persisted_overrides: dict[str, Any] = (
            load_runtime_overrides(self._config.config_state_path) if self._config.config_state_path is not None else {}
        )

        self._uploads: dict[str, _UploadSession] = {}
        self._spool_bytes: int = 0
        self._jobs: dict[str, _WorkerJobEntry] = {}
        self._idempotency_map: dict[tuple[str, str, str], str] = {}
        self._rt_owners: dict[str, tuple[str, str]] = {}

        self._worker_boot_id: str = (
            worker_boot_id.strip() if worker_boot_id and worker_boot_id.strip() else f"boot-{uuid.uuid4().hex[:12]}"
        )
        cfg_journal = getattr(self._config, "job_journal_path", None)
        env_journal = os.environ.get("AIAGENT_ASR_JOB_JOURNAL_PATH", "").strip()
        resolved_journal_path: Path | None
        if job_journal_path is not None:
            resolved_journal_path = Path(job_journal_path)
        elif env_journal:
            resolved_journal_path = Path(env_journal)
        elif cfg_journal is not None:
            resolved_journal_path = Path(cfg_journal)
        elif self._config.config_state_path is not None:
            resolved_journal_path = Path(self._config.config_state_path).parent / "asr-job-journal.json"
        else:
            resolved_journal_path = self._config.model_cache_dir / "asr-job-journal.json"
        self._job_journal = AsrJobJournal(
            resolved_journal_path,
            worker_boot_id=self._worker_boot_id,
            max_entries=_MAX_TRACKED_JOBS,
        )
        self._hydrate_jobs_from_journal()
        self.sweep_orphan_spool_files(min_age_seconds=0.0)

        self._rpc_server: RpcServer | None = None
        self._health_server: ThreadingHTTPServer | None = None
        self._health_thread: threading.Thread | None = None
        self._orphan_sweep_task: asyncio.Task[None] | None = None
        self._accepting: bool = True
        self._shutdown_started: bool = False

    @property
    def config(self) -> AsrConfig:
        with self._state_lock:
            return self._config

    @property
    def metrics(self) -> AsrMetrics:
        return self._metrics

    @property
    def admission(self) -> AsrAdmissionController:
        return self._admission

    @property
    def scheduler(self) -> AsrInferenceScheduler:
        return self._scheduler

    @property
    def model_manager(self) -> AsrModelManager:
        return self._model_manager

    @property
    def kanaria(self) -> KanariaAsrProvider:
        return self._kanaria

    @property
    def rpc_port(self) -> int:
        if self._rpc_server is not None:
            return self._rpc_server.port
        return Endpoint(self._rpc_bind).host_port[1]

    @property
    def server_address(self) -> tuple[str, int]:
        if self._health_server is not None:
            addr = self._health_server.server_address
            return (str(addr[0]), int(addr[1]))
        return (self._health_host, self._health_port)

    def healthz_payload(self) -> dict[str, Any]:
        return {
            "status": "ok" if self._accepting else "draining",
            "pid": os.getpid(),
            "config_generation": self._config_generation,
            "config_state": self._config_state.value,
        }

    def readyz_payload(self) -> dict[str, Any]:
        if not self._enabled:
            return {
                "status": "disabled",
                "asr_enabled": False,
                "model_loaded": False,
                "model_installed": False,
                "pid": os.getpid(),
            }

        model_loaded = self._kanaria.is_loaded()
        try:
            verification = self._model_manager.verify_model(self._config.model_id, check_hashes=False)
            model_installed = verification.is_valid
        except AsrError:
            model_installed = False

        status = "ready" if model_installed else "model_not_downloaded"
        return {
            "status": status,
            "asr_enabled": True,
            "model_loaded": model_loaded,
            "model_installed": model_installed,
            "pid": os.getpid(),
            "config_generation": self._config_generation,
            "config_state": self._config_state.value,
        }

    def metrics_payload(self) -> dict[str, Any]:
        snap = self._metrics.snapshot()
        with self._state_lock:
            snap["worker_pid"] = os.getpid()
            snap["spool_bytes"] = self._spool_bytes
            snap["active_uploads"] = len(self._uploads)
            snap["tracked_jobs"] = len(self._jobs)
            snap["active_realtime_sessions"] = self._realtime_manager.active_session_count
            snap["config_generation"] = self._config_generation
        return snap

    def _build_rpc_server(self) -> RpcServer:
        server = RpcServer(
            name="asr-worker",
            endpoint=Endpoint(self._rpc_bind),
            keys=self._rpc_keys,
            max_connections=64,
            max_request_bytes=4 * 1024 * 1024,
            max_response_bytes=16 * 1024 * 1024,
            read_timeout_s=30.0,
        )
        callers = {"api"}
        routes: dict[str, Any] = {
            "asr.health": self._rpc_health,
            "asr.metrics": self._rpc_metrics,
            "asr.capabilities": self._rpc_capabilities,
            "asr.get_config": self._rpc_get_config,
            "asr.update_config": self._rpc_update_config,
            "asr.list_models": self._rpc_list_models,
            "asr.download_model": self._rpc_download_model,
            "asr.delete_model": self._rpc_delete_model,
            "asr.upload_begin": self._rpc_upload_begin,
            "asr.upload_chunk": self._rpc_upload_chunk,
            "asr.upload_abort": self._rpc_upload_abort,
            "asr.submit_job": self._rpc_submit_job,
            "asr.get_job": self._rpc_get_job,
            "asr.cancel_job": self._rpc_cancel_job,
            "asr.rt_open": self._rpc_rt_open,
            "asr.rt_push": self._rpc_rt_push,
            "asr.rt_reset": self._rpc_rt_reset,
            "asr.rt_finish": self._rpc_rt_finish,
            "asr.rt_close": self._rpc_rt_close,
        }
        for method_name, handler in routes.items():
            server.register(method_name, handler, callers=callers)
        return server

    def _start_health_server(self) -> ThreadingHTTPServer:
        runtime = self

        class _HealthHandler(BaseHTTPRequestHandler):
            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                route = self.path.split("?", 1)[0]
                if route == "/healthz":
                    self._send_json(200, runtime.healthz_payload())
                elif route == "/readyz":
                    self._send_json(200, runtime.readyz_payload())
                elif route == "/metrics":
                    self._send_json(200, runtime.metrics_payload())
                else:
                    self._send_json(404, {"error": "not_found"})

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        server = ThreadingHTTPServer((self._health_host, self._health_port), _HealthHandler)
        self._health_server = server
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.5},
            name="asr-worker-health",
            daemon=True,
        )
        thread.start()
        self._health_thread = thread
        return server

    def _hydrate_jobs_from_journal(self) -> None:
        self._job_journal.reconcile_interrupted_jobs()
        now_mono = time.monotonic()
        with self._state_lock:
            for snap in self._job_journal.list_jobs():
                job_id = str(snap.get("job_id", "")).strip()
                tenant_id = str(snap.get("tenant_id", "")).strip()
                user_id = str(snap.get("user_id", "")).strip()
                if not job_id or not tenant_id or not user_id:
                    continue
                try:
                    state = AsrJobState(str(snap.get("state", "failed")))
                except ValueError:
                    state = AsrJobState.FAILED
                result_val = snap.get("result") if isinstance(snap.get("result"), dict) else None
                result_bytes = (
                    len(json.dumps(result_val, ensure_ascii=False).encode("utf-8")) if result_val is not None else 0
                )
                entry = _WorkerJobEntry(
                    job_id=job_id,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    state=state,
                    cancel_token=CancellationToken(),
                    created_at=now_mono,
                    updated_at=now_mono,
                    created_wall_at=float(snap.get("created_at", time.time())),
                    updated_wall_at=float(snap.get("updated_at", time.time())),
                    progress=snap.get("progress") if isinstance(snap.get("progress"), dict) else None,
                    result=result_val,
                    result_bytes=result_bytes,
                    error=snap.get("error") if isinstance(snap.get("error"), dict) else None,
                    interrupted=bool(snap.get("interrupted", False)),
                    retryable=bool(snap.get("retryable", False)),
                )
                self._jobs[job_id] = entry

    def _persist_job_entry(self, entry: _WorkerJobEntry) -> None:
        with self._state_lock:
            snap: dict[str, Any] = {
                "job_id": entry.job_id,
                "tenant_id": entry.tenant_id,
                "user_id": entry.user_id,
                "state": entry.state.value,
                "progress": fast_clone(entry.progress),
                "retryable": entry.retryable,
                "interrupted": entry.interrupted,
                "error": fast_clone(entry.error),
                "result": fast_clone(entry.result),
                "created_at": entry.created_wall_at,
                "updated_at": entry.updated_wall_at,
                "worker_boot_id": self._worker_boot_id,
            }
        with contextlib.suppress(OSError):
            self._job_journal.record(snap)

    def sweep_orphan_spool_files(self, *, min_age_seconds: float = 0.0) -> int:
        """Remove unreferenced ``asr-upload-*`` / ``up-*`` spool files from ``spool_dir``."""
        with self._state_lock:
            active_paths = {session.path.resolve() for session in self._uploads.values()}
        removed = 0
        now = time.time()
        try:
            candidates = list(self._spool_dir.iterdir())
        except OSError:
            return 0
        for candidate in candidates:
            name = candidate.name
            if not (name.startswith("asr-upload-") or name.startswith("up-")):
                continue
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                resolved = candidate.resolve()
                if not resolved.is_relative_to(self._spool_dir) or resolved in active_paths:
                    continue
                if min_age_seconds > 0.0:
                    age = now - candidate.stat().st_mtime
                    if age < min_age_seconds:
                        continue
                candidate.unlink(missing_ok=True)
                removed += 1
            except OSError:
                continue
        return removed

    async def _orphan_sweep_loop(self, interval_seconds: float = 60.0) -> None:
        while self._accepting:
            await asyncio.sleep(interval_seconds)
            if not self._accepting:
                break
            await asyncio.to_thread(self.sweep_orphan_spool_files, min_age_seconds=300.0)

    async def start(self, *, start_health_http: bool = True) -> None:
        """Start the authenticated RpcServer and optional local HTTP probe on the active event loop."""
        self.sweep_orphan_spool_files(min_age_seconds=0.0)
        self._rpc_server = self._build_rpc_server()
        await self._rpc_server.start()
        if start_health_http:
            self._start_health_server()
        self._orphan_sweep_task = asyncio.create_task(
            self._orphan_sweep_loop(),
            name="asr-worker-orphan-sweep",
        )

    async def shutdown(self, *, grace_seconds: float = 10.0) -> None:
        """Idempotent 9-step graceful shutdown on the shared asyncio event loop."""
        with self._state_lock:
            if self._shutdown_started:
                return
            self._shutdown_started = True
            self._accepting = False

        # Step 0: Stop periodic orphan spool sweeper.
        if self._orphan_sweep_task is not None:
            self._orphan_sweep_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._orphan_sweep_task
            self._orphan_sweep_task = None

        # Step 1: Stop accepting new RPC & health connections.
        if self._rpc_server is not None:
            await self._rpc_server.close(grace_s=grace_seconds)
            self._rpc_server = None
        if self._health_server is not None:
            self._health_server.shutdown()
            self._health_server.server_close()
            self._health_server = None

        # Step 2: Drain/cancel active transcription jobs.
        tasks: list[asyncio.Task[None]] = []
        with self._state_lock:
            now = time.monotonic()
            for entry in self._jobs.values():
                if not entry.state.is_terminal:
                    entry.cancel_token.cancel("ASR worker shutting down")
                    entry.state = AsrJobState.CANCELLING
                    entry.updated_at = now
                if entry.task is not None and not entry.task.done():
                    tasks.append(entry.task)
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=min(grace_seconds, 5.0))
            for pending_task in pending:
                pending_task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        # Step 3: Shut down all realtime sessions and their VAD executor.
        rt_shutdown_fn: Any = self._realtime_manager.shutdown
        rt_shutdown = rt_shutdown_fn()
        if inspect.isawaitable(rt_shutdown):
            await rt_shutdown
        with self._state_lock:
            self._rt_owners.clear()

        # Step 4: Shutdown transcription service (cancels active preprocessing/FFmpeg).
        await self._transcription_service.shutdown(wait=True)

        # Step 5: Unload shared Silero VAD model.
        with contextlib.suppress(Exception):
            self._shared_vad.unload(force=True)

        # Step 6: Unload Kanaria provider sessions.
        with contextlib.suppress(Exception):
            self._kanaria.unload()

        # Step 7: Shutdown inference scheduler on the same running event loop.
        with contextlib.suppress(Exception):
            await self._scheduler.shutdown(wait=True)

        # Step 8: Clean up all remaining spool files.
        with self._state_lock:
            upload_ids = list(self._uploads.keys())
        for uid in upload_ids:
            self._cleanup_upload(uid)

        # Step 9: Finalize any non-terminal job states.
        to_persist: list[_WorkerJobEntry] = []
        with self._state_lock:
            now = time.monotonic()
            now_wall = time.time()
            for entry in self._jobs.values():
                if not entry.state.is_terminal:
                    entry.state = AsrJobState.CANCELLED
                    entry.updated_at = now
                    entry.updated_wall_at = now_wall
                    to_persist.append(entry)
        for entry in to_persist:
            self._persist_job_entry(entry)

    def _ensure_accepting(self) -> None:
        if not self._accepting:
            raise _to_rpc_error(
                AsrError(
                    AsrErrorCode.WORKER_UNAVAILABLE,
                    "ASR worker is shutting down",
                    retryable=True,
                )
            )

    def _cleanup_upload(self, upload_id: str) -> bool:
        with self._state_lock:
            session = self._uploads.pop(upload_id, None)
            if session is not None:
                self._spool_bytes = max(0, self._spool_bytes - session.reserved_bytes)
        if session is None:
            return False
        with contextlib.suppress(OSError):
            session.path.unlink(missing_ok=True)
        return True

    def _evict_terminal_jobs(self) -> None:
        ttl = self._config.job_result_ttl_seconds
        max_cache_bytes = self._config.max_result_cache_bytes
        now = time.monotonic()
        with self._state_lock:
            expired_ids = [
                jid for jid, entry in self._jobs.items() if entry.state.is_terminal and (now - entry.updated_at) > ttl
            ]
            for jid in expired_ids:
                entry = self._jobs.pop(jid, None)
                if entry is not None and entry.idempotency_key is not None:
                    self._idempotency_map.pop((entry.tenant_id, entry.user_id, entry.idempotency_key), None)

            terminal_entries = sorted(
                (entry for entry in self._jobs.values() if entry.state.is_terminal),
                key=lambda item: item.updated_at,
            )
            total_result_bytes = sum(entry.result_bytes for entry in terminal_entries)

            for entry in terminal_entries:
                if len(self._jobs) <= _MAX_TRACKED_JOBS and total_result_bytes <= max_cache_bytes:
                    break
                removed = self._jobs.pop(entry.job_id, None)
                if removed is not None:
                    total_result_bytes = max(0, total_result_bytes - removed.result_bytes)
                    if removed.idempotency_key is not None:
                        self._idempotency_map.pop(
                            (removed.tenant_id, removed.user_id, removed.idempotency_key),
                            None,
                        )

            self._admission.update_result_cache_bytes(total_result_bytes)

    def _prune_expired_jobs(self) -> None:
        self._evict_terminal_jobs()

    # --- RPC Handlers ---

    async def _rpc_health(self, _caller: str, _body: dict[str, Any]) -> dict[str, Any]:
        return self.readyz_payload()

    async def _rpc_metrics(self, _caller: str, _body: dict[str, Any]) -> dict[str, Any]:
        return self.metrics_payload()

    async def _rpc_capabilities(self, _caller: str, _body: dict[str, Any]) -> dict[str, Any]:
        providers = [
            {
                "provider_id": cap.provider_id,
                "display_name": cap.display_name,
                "kind": cap.kind.value,
                "supported_languages": list(cap.supported_languages),
                "supported_decoding_modes": [m.value for m in cap.supported_decoding_modes],
                "supported_precisions": [p.value for p in cap.supported_precisions],
                "supports_streaming": cap.supports_streaming,
                "supports_timestamps": cap.supports_timestamps,
                "max_audio_duration_seconds": cap.max_audio_duration_seconds,
                "requires_network": cap.requires_network,
                "model_version": cap.model_version,
            }
            for cap in self._registry.list_providers()
        ]
        return {"providers": providers, "worker_pid": os.getpid()}

    async def _rpc_get_config(self, _caller: str, _body: dict[str, Any]) -> dict[str, Any]:
        with self._state_lock:
            return {
                "config": self._config.to_public_dict(),
                "generation": self._config_generation,
                "state": self._config_state.value,
                "worker_pid": os.getpid(),
            }

    async def _rpc_update_config(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        patch = body.get("patch")
        if not isinstance(patch, dict):
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "patch must be a JSON object"))

        expected_gen = body.get("expected_generation")

        restart_keys = sorted(k for k in patch if k in RESTART_REQUIRED_FIELDS)
        if restart_keys:
            raise _to_rpc_error(
                AsrError(
                    AsrErrorCode.CONFIG_RESTART_REQUIRED,
                    f"Fields require worker restart: {', '.join(restart_keys)}",
                    details={"restart_required_fields": restart_keys},
                )
            )

        allowed_keys = PERSISTABLE_OVERRIDE_FIELDS | {"enabled"}
        unknown_keys = sorted(k for k in patch if k not in allowed_keys)
        if unknown_keys:
            raise _to_rpc_error(
                AsrError(
                    AsrErrorCode.INVALID_AUDIO,
                    f"Unknown or immutable config fields: {', '.join(unknown_keys)}",
                    details={"unknown_fields": unknown_keys},
                )
            )

        with self._state_lock:
            if self._config_state is not ConfigGenerationState.ACTIVE:
                raise _to_rpc_error(
                    AsrError(
                        AsrErrorCode.CONFIG_GENERATION_CONFLICT,
                        "Another configuration update is currently in progress",
                        retryable=True,
                    )
                )
            if expected_gen is not None and int(expected_gen) != self._config_generation:
                raise _to_rpc_error(
                    AsrError(
                        AsrErrorCode.CONFIG_GENERATION_CONFLICT,
                        f"Config generation mismatch: expected {expected_gen}, active {self._config_generation}",
                        retryable=True,
                    )
                )
            old_config = self._config
            old_enabled = self._enabled
            self._config_state = ConfigGenerationState.APPLYING
            candidate = fast_clone(old_config)
            new_enabled = old_enabled

        async def _rollback_config() -> None:
            with contextlib.suppress(Exception):
                self._admission.apply_config(old_config)
            with contextlib.suppress(Exception):
                self._model_manager.set_offline_mode(old_config.offline_mode)
            with contextlib.suppress(Exception):
                await asyncio.to_thread(self._kanaria.apply_config, old_config)
            with contextlib.suppress(Exception):
                self._scheduler.apply_config(old_config)
            with contextlib.suppress(Exception):
                self._transcription_service.apply_config(old_config, enabled=old_enabled)
            with contextlib.suppress(Exception):
                self._realtime_manager.apply_config(old_config, enabled=old_enabled)
            with self._state_lock:
                self._config = old_config
                self._enabled = old_enabled
                self._config_state = ConfigGenerationState.ACTIVE

        try:
            if "preset" in patch:
                candidate.apply_preset(AsrResourcePreset(str(patch["preset"]).strip().lower()))
            for key, raw_val in patch.items():
                if key == "preset":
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

            self._admission.apply_config(candidate)
            self._model_manager.set_offline_mode(candidate.offline_mode)
            reloaded = await asyncio.to_thread(self._kanaria.apply_config, candidate)
            self._scheduler.apply_config(candidate)
            self._transcription_service.apply_config(candidate, enabled=new_enabled)
            self._realtime_manager.apply_config(candidate, enabled=new_enabled)

            with self._state_lock:
                self._config = candidate
                self._enabled = new_enabled
                self._persisted_overrides.update(
                    {k: v for k, v in patch.items() if k in (DYNAMIC_CONFIG_FIELDS | RELOAD_CONFIG_FIELDS)}
                )
                if candidate.config_state_path is not None:
                    save_runtime_overrides(candidate.config_state_path, self._persisted_overrides)
                self._config_generation += 1
                self._config_state = ConfigGenerationState.ACTIVE
                return {
                    "config": self._config.to_public_dict(),
                    "generation": self._config_generation,
                    "state": self._config_state.value,
                    "reloaded": reloaded,
                }
        except AsrError as exc:
            await _rollback_config()
            raise _to_rpc_error(exc) from exc
        except Exception as exc:
            await _rollback_config()
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, f"Invalid configuration update: {exc}")) from exc

    async def _rpc_list_models(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        check_hashes = bool(body.get("check_hashes", False))
        try:
            return await asyncio.to_thread(self._model_manager.get_status, None, check_hashes=check_hashes)
        except AsrError as exc:
            raise _to_rpc_error(exc) from exc

    async def _rpc_download_model(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        model_id = str(body.get("model_id", "")).strip()
        if not model_id:
            raise _to_rpc_error(AsrError(AsrErrorCode.MODEL_NOT_FOUND, "model_id is required"))
        try:
            await asyncio.to_thread(self._model_manager.ensure_model, model_id)
            return await asyncio.to_thread(self._model_manager.get_status, model_id, check_hashes=False)
        except AsrError as exc:
            raise _to_rpc_error(exc) from exc

    async def _rpc_delete_model(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        model_id = str(body.get("model_id", "")).strip()
        if not model_id:
            raise _to_rpc_error(AsrError(AsrErrorCode.MODEL_NOT_FOUND, "model_id is required"))
        try:
            deleted = await asyncio.to_thread(self._model_manager.delete_model, model_id)
            return {"model_id": model_id, "deleted": deleted}
        except AsrError as exc:
            raise _to_rpc_error(exc) from exc

    async def _rpc_upload_begin(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        filename = str(body.get("filename", "upload.wav"))
        total_bytes = int(body.get("total_bytes", 0))
        tenant_id = str(body.get("tenant_id", "")).strip()
        user_id = str(body.get("user_id", "")).strip()
        if not tenant_id or not user_id:
            raise _to_rpc_error(
                AsrError(AsrErrorCode.PERMISSION_DENIED, "Authenticated tenant_id and user_id are required")
            )

        if total_bytes < 0 or total_bytes > self._config.max_input_bytes:
            raise _to_rpc_error(
                AsrError(
                    AsrErrorCode.INVALID_AUDIO,
                    f"Upload size {total_bytes} exceeds limit {self._config.max_input_bytes}",
                )
            )

        ext = Path(filename).suffix.lower()
        if ext not in SUPPORTED_MEDIA_EXTENSIONS:
            ext = ".wav"

        with self._state_lock:
            if len(self._uploads) >= self._config.max_concurrent_uploads:
                raise _to_rpc_error(
                    AsrError(
                        AsrErrorCode.QUEUE_FULL,
                        "Maximum concurrent ASR uploads reached",
                        retryable=True,
                    )
                )
            if self._spool_bytes + total_bytes > self._config.max_spool_bytes:
                raise _to_rpc_error(
                    AsrError(
                        AsrErrorCode.DISK_FULL,
                        "ASR upload spool capacity exceeded",
                        retryable=True,
                    )
                )
            upload_id = f"up-{uuid.uuid4().hex[:16]}"
            spool_path = (self._spool_dir / f"asr-upload-{upload_id}{ext}").resolve()
            if not spool_path.is_relative_to(self._spool_dir):
                raise _to_rpc_error(AsrError(AsrErrorCode.PATH_TRAVERSAL, "Invalid upload path"))
            spool_path.touch(mode=0o600, exist_ok=False)
            self._spool_bytes += total_bytes
            self._uploads[upload_id] = _UploadSession(
                upload_id=upload_id,
                tenant_id=tenant_id,
                user_id=user_id,
                path=spool_path,
                expected_bytes=total_bytes,
                reserved_bytes=total_bytes,
            )

        return {"upload_id": upload_id, "chunk_size_bytes": DEFAULT_UPLOAD_CHUNK_BYTES}

    async def _rpc_upload_chunk(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        upload_id = str(body.get("upload_id", ""))
        raw_index = body.get("chunk_index", body.get("seq", -1))
        chunk_index = int(raw_index)
        data_b64 = str(body.get("data_b64", ""))
        expected_sha256_raw = body.get("sha256")
        expected_sha256 = (
            str(expected_sha256_raw).strip().lower()
            if expected_sha256_raw is not None and str(expected_sha256_raw).strip()
            else None
        )

        try:
            raw = base64.b64decode(data_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Invalid base64 upload chunk")) from exc

        actual_sha256 = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and actual_sha256 != expected_sha256:
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Upload chunk sha256 checksum mismatch"))

        with self._state_lock:
            session = self._uploads.get(upload_id)
        if session is None:
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Unknown or closed upload session"))

        async with session.lock:
            extra_bytes = 0
            with self._state_lock:
                active_session = self._uploads.get(upload_id)
                if active_session is not session or session.state is not _UploadState.OPEN:
                    raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Unknown or closed upload session"))
                existing_hash = session.chunk_hashes.get(chunk_index)
                if existing_hash is not None:
                    if existing_hash == actual_sha256:
                        return {
                            "upload_id": upload_id,
                            "received_bytes": session.received_bytes,
                            "chunk_index": chunk_index,
                            "duplicate": True,
                        }
                    raise _to_rpc_error(
                        AsrError(
                            AsrErrorCode.INVALID_AUDIO,
                            f"Conflicting duplicate upload chunk {chunk_index}",
                        )
                    )
                if chunk_index != session.next_seq:
                    raise _to_rpc_error(
                        AsrError(
                            AsrErrorCode.INVALID_AUDIO,
                            f"Out-of-order upload chunk: expected {session.next_seq}, got {chunk_index}",
                        )
                    )
                new_received = session.received_bytes + len(raw)
                if new_received > self._config.max_input_bytes:
                    raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Upload exceeded max_input_bytes"))
                extra_bytes = max(0, new_received - session.reserved_bytes)
                if extra_bytes > 0 and self._spool_bytes + extra_bytes > self._config.max_spool_bytes:
                    raise _to_rpc_error(
                        AsrError(AsrErrorCode.DISK_FULL, "ASR upload spool capacity exceeded", retryable=True)
                    )
                if extra_bytes > 0:
                    self._spool_bytes += extra_bytes
                    session.reserved_bytes += extra_bytes
                spool_path = session.path

            try:
                await asyncio.to_thread(_append_chunk_sync, spool_path, raw)
            except Exception:
                if extra_bytes > 0:
                    with self._state_lock:
                        self._spool_bytes = max(0, self._spool_bytes - extra_bytes)
                        session.reserved_bytes = max(0, session.reserved_bytes - extra_bytes)
                raise

            with self._state_lock:
                session.received_bytes += len(raw)
                session.next_seq += 1
                session.chunk_hashes[chunk_index] = actual_sha256
                return {
                    "upload_id": upload_id,
                    "received_bytes": session.received_bytes,
                    "chunk_index": chunk_index,
                    "duplicate": False,
                }

    async def _rpc_upload_abort(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        upload_id = str(body.get("upload_id", ""))
        with self._state_lock:
            session = self._uploads.get(upload_id)
        if session is None:
            return {"upload_id": upload_id, "aborted": False}

        async with session.lock:
            with self._state_lock:
                active_session = self._uploads.get(upload_id)
                if active_session is not session or session.state is not _UploadState.OPEN:
                    return {"upload_id": upload_id, "aborted": False}
                session.state = _UploadState.ABORTED
            aborted = self._cleanup_upload(upload_id)
            return {"upload_id": upload_id, "aborted": aborted}

    async def _rpc_submit_job(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        self._prune_expired_jobs()

        upload_id = str(body.get("upload_id", ""))
        tenant_id = str(body.get("tenant_id", "")).strip()
        user_id = str(body.get("user_id", "")).strip()
        if not tenant_id or not user_id:
            raise _to_rpc_error(
                AsrError(AsrErrorCode.PERMISSION_DENIED, "Authenticated tenant_id and user_id are required")
            )
        language = str(body.get("language", "ja"))
        raw_mode = body.get("decoding_mode")
        decoding_mode = AsrDecodingMode(str(raw_mode)) if raw_mode else None
        is_video = bool(body.get("is_video", False))
        audio_track_index = body.get("audio_track_index")
        if audio_track_index is not None:
            audio_track_index = int(audio_track_index)
        idempotency_key = body.get("idempotency_key")
        if idempotency_key is not None:
            idempotency_key = str(idempotency_key).strip() or None
        timeout_seconds = body.get("timeout_seconds")
        if timeout_seconds is not None:
            timeout_seconds = float(timeout_seconds)
        provider_id = body.get("provider_id")
        if provider_id is not None:
            provider_id = str(provider_id).strip() or None

        with self._state_lock:
            if idempotency_key is not None:
                existing_id = self._idempotency_map.get((tenant_id, user_id, idempotency_key))
                if existing_id is not None and existing_id in self._jobs:
                    existing = self._jobs[existing_id]
                    dup_session = self._uploads.get(upload_id)
                else:
                    existing = None
                    dup_session = None
            else:
                existing = None
                dup_session = None
            session = self._uploads.get(upload_id) if existing is None else None

        if existing is not None:
            if dup_session is not None:
                async with dup_session.lock:
                    should_cleanup = False
                    with self._state_lock:
                        if self._uploads.get(upload_id) is dup_session and dup_session.state is _UploadState.OPEN:
                            dup_session.state = _UploadState.ABORTED
                            should_cleanup = True
                    if should_cleanup:
                        self._cleanup_upload(upload_id)
            return {
                "job_id": existing.job_id,
                "state": existing.state.value,
                "worker_pid": os.getpid(),
            }

        if session is None:
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Unknown or already-submitted upload"))

        async with session.lock:
            raced_existing: _WorkerJobEntry | None = None
            should_cleanup_raced = False
            with self._state_lock:
                active_session = self._uploads.get(upload_id)
                if active_session is not session or session.state is not _UploadState.OPEN:
                    raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Unknown or already-submitted upload"))
                if session.tenant_id != tenant_id or session.user_id != user_id:
                    raise _to_rpc_error(AsrError(AsrErrorCode.PERMISSION_DENIED, "Upload ownership mismatch"))

                if idempotency_key is not None:
                    raced_id = self._idempotency_map.get((tenant_id, user_id, idempotency_key))
                    if raced_id is not None and raced_id in self._jobs:
                        raced_existing = self._jobs[raced_id]
                        session.state = _UploadState.ABORTED
                        should_cleanup_raced = True

                if raced_existing is None:
                    try:
                        self._admission.acquire_job(tenant_id, user_id)
                    except AsrError as exc:
                        raise _to_rpc_error(exc) from exc

                    try:
                        session.state = _UploadState.COMMITTED
                        spool_path = session.path

                        job_id = f"job-{uuid.uuid4().hex[:16]}"
                        cancel_token = CancellationToken()
                        entry = _WorkerJobEntry(
                            job_id=job_id,
                            tenant_id=tenant_id,
                            user_id=user_id,
                            state=AsrJobState.ACCEPTED,
                            cancel_token=cancel_token,
                            progress={
                                "state": AsrJobState.ACCEPTED.value,
                                "processedSeconds": 0.0,
                                "totalAudioSeconds": None,
                                "processedSegments": 0,
                                "totalSegments": None,
                                "progressPct": 0.0,
                                "message": "accepted",
                            },
                            idempotency_key=idempotency_key,
                        )
                        self._jobs[job_id] = entry
                        if idempotency_key is not None:
                            self._idempotency_map[(tenant_id, user_id, idempotency_key)] = job_id
                    except Exception:
                        self._admission.release_job(tenant_id, user_id)
                        raise
            if raced_existing is not None:
                if should_cleanup_raced:
                    self._cleanup_upload(upload_id)
                return {
                    "job_id": raced_existing.job_id,
                    "state": raced_existing.state.value,
                    "worker_pid": os.getpid(),
                }
        self._persist_job_entry(entry)

        def _on_progress(prog: TranscriptionProgress) -> None:
            total_audio: float | None = round(prog.total_seconds, 3) if prog.total_seconds > 0.0 else None
            processed_sec = round(prog.processed_seconds, 3)
            pct = (
                round(min(100.0, (prog.processed_seconds / prog.total_seconds) * 100.0), 2)
                if prog.total_seconds > 0.0
                else 0.0
            )
            with self._state_lock:
                if entry.state.is_terminal:
                    return
                entry.progress = {
                    "state": prog.state.value,
                    "processedSeconds": processed_sec,
                    "totalAudioSeconds": total_audio,
                    "processedSegments": int(prog.completed_chunks),
                    "totalSegments": None,
                    "progressPct": pct,
                    "message": prog.message,
                }
                entry.updated_at = time.monotonic()
                entry.updated_wall_at = time.time()

        async def _run_job() -> None:
            slot_held = True
            try:
                with self._state_lock:
                    if entry.state is AsrJobState.CANCELLING or entry.cancel_token.is_cancelled:
                        raise AsrError(
                            AsrErrorCode.CANCELLED,
                            entry.cancel_token.reason or "ASR job cancelled",
                        )
                    entry.state = AsrJobState.PREPROCESSING
                    entry.updated_at = time.monotonic()
                    entry.updated_wall_at = time.time()
                self._persist_job_entry(entry)

                if getattr(self._transcription_service, "_default_vad_backend", None) is None:
                    job_vad: Any | None = self._shared_vad.create_session()
                    owns_vad = True
                else:
                    job_vad = None
                    owns_vad = False
                # Hand off admission slot cleanly to TranscriptionService.transcribe() on the
                # same shared AsrAdmissionController to avoid double-counting a single job.
                self._admission.release_job(tenant_id, user_id)
                slot_held = False

                if is_video:
                    video_res = await self._video_service.transcribe_video(
                        spool_path,
                        language=language,
                        audio_track_index=audio_track_index,
                        provider_id=provider_id,
                        decoding_mode=decoding_mode,
                        timeout_seconds=timeout_seconds,
                        priority=AsrJobPriority.BATCH,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        progress_callback=_on_progress,
                        vad_backend=job_vad,
                        owns_vad=owns_vad,
                        cancel_token=cancel_token,
                        job_id=job_id,
                    )
                    serialized = _serialize_video_result(video_res)
                else:
                    req = TranscriptionRequest(
                        audio_path=spool_path,
                        language=language,
                        provider_id=provider_id,
                        decoding_mode=decoding_mode,
                        timeout_seconds=timeout_seconds,
                        cancellation_token=cancel_token,
                    )
                    with self._state_lock:
                        if entry.state is AsrJobState.CANCELLING or entry.cancel_token.is_cancelled:
                            raise AsrError(
                                AsrErrorCode.CANCELLED,
                                entry.cancel_token.reason or "ASR job cancelled",
                            )
                        entry.state = AsrJobState.RUNNING
                        entry.updated_at = time.monotonic()
                        entry.updated_wall_at = time.time()
                    self._persist_job_entry(entry)
                    tx_res = await self._transcription_service.transcribe(
                        req,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        audio_track_index=audio_track_index,
                        progress_callback=_on_progress,
                        vad_backend=job_vad,
                        owns_vad=owns_vad,
                        cancel_token=cancel_token,
                        job_id=job_id,
                    )
                    serialized = _serialize_transcription_result(tx_res)

                serialized_bytes = len(json.dumps(serialized, ensure_ascii=False).encode("utf-8"))
                tx_payload = serialized.get("transcription") if is_video else serialized
                final_segments = (
                    len(tx_payload.get("segments", []))
                    if isinstance(tx_payload, dict) and isinstance(tx_payload.get("segments"), list)
                    else 0
                )
                raw_dur = (
                    tx_payload.get("duration_seconds")
                    if isinstance(tx_payload, dict)
                    else serialized.get("duration_seconds")
                )
                final_dur: float | None = (
                    round(float(raw_dur), 3) if isinstance(raw_dur, (int, float)) and float(raw_dur) > 0.0 else None
                )
                with self._state_lock:
                    if entry.state is AsrJobState.CANCELLING or entry.cancel_token.is_cancelled:
                        entry.state = AsrJobState.CANCELLED
                        entry.result = None
                        entry.result_bytes = 0
                        entry.error = AsrError(
                            AsrErrorCode.CANCELLED,
                            entry.cancel_token.reason or "ASR job cancelled",
                        ).to_public_dict()
                        entry.updated_at = time.monotonic()
                        entry.updated_wall_at = time.time()
                    else:
                        entry.result = serialized
                        entry.result_bytes = serialized_bytes
                        entry.state = AsrJobState.COMPLETED
                        entry.progress = {
                            "state": AsrJobState.COMPLETED.value,
                            "processedSeconds": final_dur if final_dur is not None else 0.0,
                            "totalAudioSeconds": final_dur,
                            "processedSegments": final_segments,
                            "totalSegments": final_segments,
                            "progressPct": 100.0,
                            "message": "completed",
                        }
                        entry.updated_at = time.monotonic()
                        entry.updated_wall_at = time.time()
                self._persist_job_entry(entry)
            except AsrError as exc:
                with self._state_lock:
                    entry.state = AsrJobState.CANCELLED if exc.code is AsrErrorCode.CANCELLED else AsrJobState.FAILED
                    entry.error = exc.to_public_dict()
                    entry.retryable = bool(exc.retryable)
                    entry.updated_at = time.monotonic()
                    entry.updated_wall_at = time.time()
                self._persist_job_entry(entry)
            except asyncio.CancelledError:
                with self._state_lock:
                    entry.state = AsrJobState.CANCELLED
                    entry.error = AsrError(AsrErrorCode.CANCELLED, "ASR job cancelled").to_public_dict()
                    entry.updated_at = time.monotonic()
                    entry.updated_wall_at = time.time()
                self._persist_job_entry(entry)
            except Exception as exc:
                safe_err = AsrError(
                    AsrErrorCode.INFERENCE_FAILED,
                    "ASR job failed unexpectedly",
                    details={"exception_type": type(exc).__name__},
                )
                with self._state_lock:
                    entry.state = AsrJobState.FAILED
                    entry.error = safe_err.to_public_dict()
                    entry.updated_at = time.monotonic()
                    entry.updated_wall_at = time.time()
                self._persist_job_entry(entry)
            finally:
                if slot_held:
                    self._admission.release_job(tenant_id, user_id)
                self._cleanup_upload(upload_id)
                self._evict_terminal_jobs()

        try:
            entry.task = asyncio.create_task(_run_job(), name=f"asr-job-{job_id}")
        except Exception:
            self._admission.release_job(tenant_id, user_id)
            self._cleanup_upload(upload_id)
            raise
        return {"job_id": job_id, "state": entry.state.value, "worker_pid": os.getpid()}

    async def _rpc_get_job(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._prune_expired_jobs()
        job_id = str(body.get("job_id", ""))
        tenant_id = str(body.get("tenant_id", "")).strip()
        user_id = str(body.get("user_id", "")).strip()
        if not tenant_id or not user_id:
            raise _to_rpc_error(
                AsrError(AsrErrorCode.PERMISSION_DENIED, "Authenticated tenant_id and user_id are required")
            )

        with self._state_lock:
            entry = self._jobs.get(job_id)
            if entry is None or entry.tenant_id != tenant_id or entry.user_id != user_id:
                raise _to_rpc_error(AsrError(AsrErrorCode.MODEL_NOT_FOUND, "ASR job not found"))
            return {
                "job_id": entry.job_id,
                "state": entry.state.value,
                "is_terminal": entry.state.is_terminal,
                "worker_pid": os.getpid(),
                "progress": fast_clone(entry.progress),
                "interrupted": entry.interrupted,
                "retryable": entry.retryable,
                "result": entry.result,
                "error": entry.error,
            }

    async def _rpc_cancel_job(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        job_id = str(body.get("job_id", ""))
        tenant_id = str(body.get("tenant_id", "")).strip()
        user_id = str(body.get("user_id", "")).strip()
        if not tenant_id or not user_id:
            raise _to_rpc_error(
                AsrError(AsrErrorCode.PERMISSION_DENIED, "Authenticated tenant_id and user_id are required")
            )

        with self._state_lock:
            entry = self._jobs.get(job_id)
            if entry is None or entry.tenant_id != tenant_id or entry.user_id != user_id:
                raise _to_rpc_error(AsrError(AsrErrorCode.MODEL_NOT_FOUND, "ASR job not found"))
            if entry.state.is_terminal:
                return {"job_id": job_id, "cancelled": False, "state": entry.state.value}
            entry.state = AsrJobState.CANCELLING
            entry.updated_at = time.monotonic()
            entry.updated_wall_at = time.time()
            entry.cancel_token.cancel("Cancelled by client")
            state_val = entry.state.value
        self._persist_job_entry(entry)
        return {"job_id": job_id, "cancelled": True, "state": state_val}

    def _resolve_rt_owner(self, session_id: str, tenant_id: str, user_id: str) -> tuple[str, str]:
        with self._state_lock:
            owner = self._rt_owners.get(session_id)
        if owner is None or owner[0] != tenant_id or not user_id or owner[1] != user_id:
            raise _to_rpc_error(AsrError(AsrErrorCode.PERMISSION_DENIED, "Realtime ASR session not found"))
        return owner

    async def _rpc_rt_open(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_accepting()
        tenant_id = str(body.get("tenant_id", ""))
        user_id = str(body.get("user_id", ""))
        language = str(body.get("language", "ja"))
        raw_mode = body.get("decoding_mode")
        decoding_mode = AsrDecodingMode(str(raw_mode)) if raw_mode else None
        session_id = body.get("session_id")
        if session_id is not None:
            session_id = str(session_id).strip() or None

        with self._state_lock:
            tenant_count = sum(1 for t, _u in self._rt_owners.values() if t == tenant_id)
            user_count = sum(1 for t, u in self._rt_owners.values() if t == tenant_id and u == user_id)
            if tenant_count >= self._config.max_tenant_realtime_sessions:
                raise _to_rpc_error(
                    AsrError(AsrErrorCode.RATE_LIMITED, "Tenant realtime session limit reached", retryable=True)
                )
            if user_count >= self._config.max_user_realtime_sessions:
                raise _to_rpc_error(
                    AsrError(AsrErrorCode.RATE_LIMITED, "User realtime session limit reached", retryable=True)
                )

        vad = self._shared_vad.create_session()
        try:
            session, started = self._realtime_manager.create_session(
                tenant_id=tenant_id,
                user_id=user_id,
                vad_backend=vad,
                session_id=session_id,
                language=language,
                decoding_mode=decoding_mode,
            )
        except AsrError as exc:
            with contextlib.suppress(Exception):
                vad.close()
            raise _to_rpc_error(exc) from exc
        except Exception:
            with contextlib.suppress(Exception):
                vad.close()
            raise

        with self._state_lock:
            self._rt_owners[session.session_id] = (tenant_id, user_id)
        return {
            "session_id": session.session_id,
            "event": _serialize_rt_event(started),
            "worker_pid": os.getpid(),
        }

    async def _rpc_rt_push(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        session_id = str(body.get("session_id", ""))
        tenant_id = str(body.get("tenant_id", ""))
        user_id = str(body.get("user_id", ""))
        pcm_b64 = str(body.get("pcm_b64", ""))
        owner_tenant, owner_user = self._resolve_rt_owner(session_id, tenant_id, user_id)
        session = self._realtime_manager.get_session(owner_tenant, owner_user, session_id)
        if session is None:
            raise _to_rpc_error(AsrError(AsrErrorCode.PERMISSION_DENIED, "Realtime ASR session not found"))
        try:
            pcm_bytes = base64.b64decode(pcm_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise _to_rpc_error(AsrError(AsrErrorCode.INVALID_AUDIO, "Invalid base64 PCM frame")) from exc
        try:
            events = await session.push_audio(pcm_bytes)
        except AsrError as exc:
            raise _to_rpc_error(exc) from exc
        return {"events": [_serialize_rt_event(ev) for ev in events]}

    async def _rpc_rt_reset(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        session_id = str(body.get("session_id", ""))
        tenant_id = str(body.get("tenant_id", ""))
        user_id = str(body.get("user_id", ""))
        owner_tenant, owner_user = self._resolve_rt_owner(session_id, tenant_id, user_id)
        session = self._realtime_manager.get_session(owner_tenant, owner_user, session_id)
        if session is None:
            raise _to_rpc_error(AsrError(AsrErrorCode.PERMISSION_DENIED, "Realtime ASR session not found"))
        new_epoch = session.reset_epoch()
        return {"session_id": session_id, "epoch": new_epoch}

    async def _rpc_rt_finish(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        session_id = str(body.get("session_id", ""))
        tenant_id = str(body.get("tenant_id", ""))
        user_id = str(body.get("user_id", ""))
        owner_tenant, owner_user = self._resolve_rt_owner(session_id, tenant_id, user_id)
        session = self._realtime_manager.get_session(owner_tenant, owner_user, session_id)
        if session is None:
            raise _to_rpc_error(AsrError(AsrErrorCode.PERMISSION_DENIED, "Realtime ASR session not found"))
        try:
            events = await session.finish()
        except AsrError as exc:
            raise _to_rpc_error(exc) from exc
        return {"events": [_serialize_rt_event(ev) for ev in events]}

    async def _rpc_rt_close(self, _caller: str, body: dict[str, Any]) -> dict[str, Any]:
        session_id = str(body.get("session_id", ""))
        tenant_id = str(body.get("tenant_id", ""))
        user_id = str(body.get("user_id", ""))
        owner_tenant, owner_user = self._resolve_rt_owner(session_id, tenant_id, user_id)
        ev = self._realtime_manager.close_session(owner_tenant, owner_user, session_id)
        with self._state_lock:
            self._rt_owners.pop(session_id, None)
        return {
            "session_id": session_id,
            "closed": ev is not None,
            "event": _serialize_rt_event(ev) if ev is not None else None,
        }


async def _serve_async() -> int:
    runtime = AsrWorkerRuntime()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)

    await runtime.start(start_health_http=True)
    try:
        await stop_event.wait()
    finally:
        await runtime.shutdown()
    return 0


def main() -> int:
    """CLI entrypoint for ``python -m aiagent_multimodal.asr.worker``."""
    try:
        return asyncio.run(_serve_async())
    except KeyboardInterrupt:
        return 0


__all__ = [
    "DEFAULT_UPLOAD_CHUNK_BYTES",
    "DEFAULT_WORKER_HOST",
    "DEFAULT_WORKER_PORT",
    "AsrWorkerRuntime",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
