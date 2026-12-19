"""3-step chunked upload manager for ASR audio/video files.

Allows uploading large audio/video payloads (up to ``AsrConfig.max_input_bytes``,
default 500 MiB) safely through reverse proxies and CDNs with single-request
caps (Cloudflare 100 MB, Edge/API 64 MiB, Tauri local proxy 32 MiB) without
buffering full files in API RAM.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from aiagent_core.config import max_request_body_bytes

ASR_CHUNK_MIN_BYTES: int = 64 * 1024
ASR_CHUNK_DEFAULT_BYTES: int = 4 * 1024 * 1024
ASR_CHUNK_MAX_BYTES: int = 16 * 1024 * 1024
ASR_UPLOAD_TTL_SECONDS: int = 3600
ASR_MAX_CHUNKS: int = 65536
_STREAM_COPY_BYTES: int = 64 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def resolve_asr_chunk_bytes(env: Mapping[str, str] | None = None) -> int:
    """Resolve effective ASR chunk size, safely bounded below AIAGENT_MAX_REQUEST_BYTES."""
    source = os.environ if env is None else env
    raw = source.get("AIAGENT_ASR_UPLOAD_CHUNK_BYTES", "").strip()
    requested = ASR_CHUNK_DEFAULT_BYTES
    if raw:
        try:
            requested = int(raw)
        except ValueError:
            requested = ASR_CHUNK_DEFAULT_BYTES
    req_cap = max(ASR_CHUNK_MIN_BYTES, max_request_body_bytes(source) // 2)
    upper = min(ASR_CHUNK_MAX_BYTES, req_cap)
    return min(max(requested, ASR_CHUNK_MIN_BYTES), upper)


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


class AsrChunkedUploadError(Exception):
    """Domain error mapped cleanly to HTTP status codes in asr_routes."""

    def __init__(self, code: str, message: str, *, http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass
class AsrChunkedUploadSession:
    upload_id: str
    tenant_id: str
    user_id: str
    filename: str
    declared_media_type: str
    expected_bytes: int
    sha256: str
    is_video: bool
    idempotency_key: str
    chunk_bytes: int
    created_at: float
    expires_at: float
    session_dir: Path
    state: Literal["open", "completed", "consumed"] = "open"
    chunks: dict[int, tuple[int, str]] = field(default_factory=dict)
    received_bytes: int = 0
    assembled_path: Path | None = None

    def to_init_dict(self) -> dict[str, Any]:
        return {
            "uploadId": self.upload_id,
            "chunkBytes": self.chunk_bytes,
            "maxChunkBytes": self.chunk_bytes,
            "expectedBytes": self.expected_bytes,
            "receivedBytes": self.received_bytes,
            "chunkCount": len(self.chunks),
            "receivedIndices": sorted(self.chunks.keys()),
            "state": self.state,
            "expiresAt": _iso_utc(self.expires_at),
        }


class AsrChunkedUploadManager:
    """Thread-safe disk-backed manager for 3-step ASR chunked uploads."""

    def __init__(
        self,
        *,
        base_dir: Path | None = None,
        ttl_seconds: int = ASR_UPLOAD_TTL_SECONDS,
        on_reserve_spool: Callable[[int], None] | None = None,
        on_release_spool: Callable[[int], None] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._ttl_seconds = max(60, int(ttl_seconds))
        self._on_reserve_spool = on_reserve_spool
        self._on_release_spool = on_release_spool
        self._env = env
        if base_dir is not None:
            base_dir.mkdir(parents=True, exist_ok=True)
            self._base_dir = base_dir
        else:
            self._base_dir = Path(tempfile.mkdtemp(prefix="aiagent-asr-uploads-"))
        self._sessions: dict[str, AsrChunkedUploadSession] = {}
        self._idem_index: dict[tuple[str, str, str], str] = {}

    @property
    def default_chunk_bytes(self) -> int:
        return resolve_asr_chunk_bytes(self._env)

    def _cleanup_session_locked(self, session: AsrChunkedUploadSession) -> None:
        self._sessions.pop(session.upload_id, None)
        idem_k = (session.tenant_id, session.user_id, session.idempotency_key)
        if self._idem_index.get(idem_k) == session.upload_id:
            self._idem_index.pop(idem_k, None)
        if session.state != "consumed" and session.received_bytes > 0 and self._on_release_spool is not None:
            self._on_release_spool(session.received_bytes)
        shutil.rmtree(session.session_dir, ignore_errors=True)

    def purge_expired(self, *, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        purged = 0
        with self._lock:
            expired = [s for s in self._sessions.values() if s.expires_at <= ts]
            for s in expired:
                self._cleanup_session_locked(s)
                purged += 1
        return purged

    def begin_upload(
        self,
        *,
        tenant_id: str,
        user_id: str,
        filename: str,
        declared_media_type: str,
        expected_bytes: int,
        sha256: str,
        is_video: bool,
        idempotency_key: str,
        max_input_bytes: int,
    ) -> dict[str, Any]:
        self.purge_expired()
        if not isinstance(expected_bytes, int) or isinstance(expected_bytes, bool) or expected_bytes < 1:
            raise AsrChunkedUploadError("INVALID_BYTELENGTH", "byteLength must be a positive integer", http_status=422)
        if expected_bytes > max_input_bytes:
            raise AsrChunkedUploadError(
                "AUDIO_TOO_LONG",
                f"Declared byteLength ({expected_bytes}) exceeds max_input_bytes ({max_input_bytes}).",
                http_status=413,
            )
        clean_sha = (sha256 or "").strip().lower()
        if not _SHA256_RE.fullmatch(clean_sha):
            raise AsrChunkedUploadError("INVALID_SHA256", "sha256 must be 64-char lowercase hex", http_status=422)
        clean_idem = (idempotency_key or "").strip()
        if not clean_idem or len(clean_idem) > 256:
            raise AsrChunkedUploadError(
                "INVALID_IDEMPOTENCY_KEY",
                "idempotencyKey is required (1..=256 chars)",
                http_status=422,
            )
        clean_name = (filename or ("upload.mp4" if is_video else "upload.wav")).strip()[:255]
        clean_media = (declared_media_type or "application/octet-stream").strip()[:128]
        chunk_bytes = self.default_chunk_bytes
        now = time.time()

        with self._lock:
            idem_k = (tenant_id, user_id, clean_idem)
            existing_id = self._idem_index.get(idem_k)
            if existing_id is not None:
                existing = self._sessions.get(existing_id)
                if existing is not None and existing.expires_at > now:
                    if (
                        existing.expected_bytes == expected_bytes
                        and existing.sha256 == clean_sha
                        and existing.is_video == is_video
                    ):
                        return existing.to_init_dict()
                    raise AsrChunkedUploadError(
                        "IDEMPOTENCY_KEY_REUSED",
                        "idempotencyKey was already used with a different payload",
                        http_status=409,
                    )

            upload_id = f"asrup-{uuid.uuid4().hex}"
            session_dir = self._base_dir / upload_id
            session_dir.mkdir(parents=True, exist_ok=True)
            session = AsrChunkedUploadSession(
                upload_id=upload_id,
                tenant_id=tenant_id,
                user_id=user_id,
                filename=clean_name,
                declared_media_type=clean_media,
                expected_bytes=expected_bytes,
                sha256=clean_sha,
                is_video=bool(is_video),
                idempotency_key=clean_idem,
                chunk_bytes=chunk_bytes,
                created_at=now,
                expires_at=now + self._ttl_seconds,
                session_dir=session_dir,
            )
            self._sessions[upload_id] = session
            self._idem_index[idem_k] = upload_id
            return session.to_init_dict()

    def get_session_meta(self, *, tenant_id: str, user_id: str, upload_id: str) -> tuple[str, bool]:
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None or session.tenant_id != tenant_id or session.user_id != user_id:
                raise AsrChunkedUploadError("UPLOAD_NOT_FOUND", "ASR upload session not found", http_status=404)
            if session.expires_at <= time.time():
                self._cleanup_session_locked(session)
                raise AsrChunkedUploadError("UPLOAD_EXPIRED", "ASR upload session expired", http_status=410)
            return session.filename, session.is_video

    def get_chunk_limit(self, *, tenant_id: str, user_id: str, upload_id: str) -> int:
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None or session.tenant_id != tenant_id or session.user_id != user_id:
                raise AsrChunkedUploadError("UPLOAD_NOT_FOUND", "ASR upload session not found", http_status=404)
            if session.expires_at <= time.time():
                self._cleanup_session_locked(session)
                raise AsrChunkedUploadError("UPLOAD_EXPIRED", "ASR upload session expired", http_status=410)
            return session.chunk_bytes

    def put_chunk(
        self,
        *,
        tenant_id: str,
        user_id: str,
        upload_id: str,
        index: int,
        data: bytes,
        claimed_sha256: str | None = None,
    ) -> dict[str, Any]:
        if index < 0 or index >= ASR_MAX_CHUNKS:
            raise AsrChunkedUploadError("INVALID_CHUNK_INDEX", "chunk index out of range", http_status=422)
        if not data:
            raise AsrChunkedUploadError("EMPTY_CHUNK", "chunk payload is empty", http_status=422)

        digest = hashlib.sha256(data).hexdigest()
        if claimed_sha256 is not None and claimed_sha256.strip().lower() != digest:
            raise AsrChunkedUploadError("CHUNK_DIGEST_MISMATCH", "X-Chunk-SHA256 mismatch", http_status=422)

        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None or session.tenant_id != tenant_id or session.user_id != user_id:
                raise AsrChunkedUploadError("UPLOAD_NOT_FOUND", "ASR upload session not found", http_status=404)
            if session.expires_at <= time.time():
                self._cleanup_session_locked(session)
                raise AsrChunkedUploadError("UPLOAD_EXPIRED", "ASR upload session expired", http_status=410)
            if session.state != "open":
                raise AsrChunkedUploadError("UPLOAD_NOT_OPEN", "ASR upload session is not open", http_status=409)
            if len(data) > session.chunk_bytes:
                raise AsrChunkedUploadError(
                    "CHUNK_TOO_LARGE",
                    f"Chunk exceeds limit ({session.chunk_bytes} bytes).",
                    http_status=413,
                )

            existing = session.chunks.get(index)
            if existing is not None:
                if existing == (len(data), digest):
                    return {
                        "uploadId": upload_id,
                        "index": index,
                        "receivedBytes": session.received_bytes,
                        "chunkCount": len(session.chunks),
                        "state": session.state,
                    }
                raise AsrChunkedUploadError(
                    "CHUNK_CONFLICT",
                    "chunk replay differs from previously accepted chunk",
                    http_status=409,
                )

            if session.received_bytes + len(data) > session.expected_bytes:
                raise AsrChunkedUploadError(
                    "PAYLOAD_TOO_LARGE",
                    "uploaded bytes exceed declared byteLength",
                    http_status=413,
                )

            if self._on_reserve_spool is not None:
                self._on_reserve_spool(len(data))

            part_path = session.session_dir / f"chunk_{index:06d}.part"
            try:
                part_path.write_bytes(data)
            except Exception:
                if self._on_release_spool is not None:
                    self._on_release_spool(len(data))
                raise

            session.chunks[index] = (len(data), digest)
            session.received_bytes += len(data)
            return {
                "uploadId": upload_id,
                "index": index,
                "receivedBytes": session.received_bytes,
                "chunkCount": len(session.chunks),
                "state": session.state,
            }

    def complete_upload(
        self,
        *,
        tenant_id: str,
        user_id: str,
        upload_id: str,
        suffix: str,
    ) -> dict[str, Any]:
        self.purge_expired()
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None or session.tenant_id != tenant_id or session.user_id != user_id:
                raise AsrChunkedUploadError("UPLOAD_NOT_FOUND", "ASR upload session not found", http_status=404)
            if session.expires_at <= time.time():
                self._cleanup_session_locked(session)
                raise AsrChunkedUploadError("UPLOAD_EXPIRED", "ASR upload session expired", http_status=410)
            if session.state == "completed":
                return {
                    "uploadId": session.upload_id,
                    "state": "completed",
                    "byteLength": session.expected_bytes,
                    "sha256": session.sha256,
                    "expiresAt": _iso_utc(session.expires_at),
                }
            if session.state != "open":
                raise AsrChunkedUploadError(
                    "UPLOAD_ALREADY_CONSUMED",
                    "ASR upload session has already been consumed",
                    http_status=409,
                )

            chunk_count = len(session.chunks)
            expected_indices = set(range(chunk_count))
            if chunk_count == 0 or set(session.chunks.keys()) != expected_indices:
                raise AsrChunkedUploadError(
                    "INCOMPLETE_UPLOAD",
                    "upload chunks are missing or non-contiguous",
                    http_status=409,
                )
            if session.received_bytes != session.expected_bytes:
                raise AsrChunkedUploadError(
                    "INCOMPLETE_UPLOAD",
                    f"received {session.received_bytes} bytes, expected {session.expected_bytes}",
                    http_status=409,
                )

            assembled_path = session.session_dir / f"assembled{suffix}"
            hasher = hashlib.sha256()
            total_written = 0
            try:
                with assembled_path.open("wb") as out_f:
                    for idx in range(chunk_count):
                        part_path = session.session_dir / f"chunk_{idx:06d}.part"
                        with part_path.open("rb") as in_f:
                            while True:
                                buf = in_f.read(_STREAM_COPY_BYTES)
                                if not buf:
                                    break
                                hasher.update(buf)
                                out_f.write(buf)
                                total_written += len(buf)
            except Exception:
                assembled_path.unlink(missing_ok=True)
                raise

            actual_sha = hasher.hexdigest()
            if total_written != session.expected_bytes or actual_sha != session.sha256:
                assembled_path.unlink(missing_ok=True)
                raise AsrChunkedUploadError(
                    "DIGEST_MISMATCH",
                    "assembled file digest does not match declared sha256",
                    http_status=422,
                )

            # Remove part files so disk usage stays 1x.
            for idx in range(chunk_count):
                (session.session_dir / f"chunk_{idx:06d}.part").unlink(missing_ok=True)

            session.assembled_path = assembled_path
            session.state = "completed"
            return {
                "uploadId": session.upload_id,
                "state": "completed",
                "byteLength": session.expected_bytes,
                "sha256": session.sha256,
                "expiresAt": _iso_utc(session.expires_at),
            }

    def consume_completed(
        self,
        *,
        tenant_id: str,
        user_id: str,
        upload_id: str,
    ) -> tuple[Path, int, str, bool]:
        """Atomically claim a completed upload's assembled file and spool ownership."""
        self.purge_expired()
        with self._lock:
            session = self._sessions.get(upload_id)
            if session is None or session.tenant_id != tenant_id or session.user_id != user_id:
                raise AsrChunkedUploadError("UPLOAD_NOT_FOUND", "ASR upload session not found", http_status=404)
            if session.expires_at <= time.time():
                self._cleanup_session_locked(session)
                raise AsrChunkedUploadError("UPLOAD_EXPIRED", "ASR upload session expired", http_status=410)
            if session.state != "completed" or session.assembled_path is None or not session.assembled_path.is_file():
                raise AsrChunkedUploadError(
                    "UPLOAD_NOT_COMPLETED",
                    "ASR upload must be completed before submitting a transcription job",
                    http_status=409,
                )

            session.state = "consumed"
            self._sessions.pop(upload_id, None)
            idem_k = (session.tenant_id, session.user_id, session.idempotency_key)
            if self._idem_index.get(idem_k) == upload_id:
                self._idem_index.pop(idem_k, None)
            return session.assembled_path, session.expected_bytes, session.filename, session.is_video
