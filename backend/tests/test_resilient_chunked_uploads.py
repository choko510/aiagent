"""Tests for resilient chunked uploads across Multimodal and ASR APIs."""

from __future__ import annotations

import hashlib
import io
import math
import struct
import time
import wave
from dataclasses import dataclass
from pathlib import Path

import pytest
from aiagent_api.asr_chunked_upload import (
    ASR_CHUNK_MIN_BYTES,
    AsrChunkedUploadManager,
    resolve_asr_chunk_bytes,
)
from aiagent_api.asr_routes import AsrRuntimeContainer, build_asr_router
from aiagent_api.multimodal_api import build_router
from aiagent_multimodal.asr.config import AsrConfig
from aiagent_multimodal.asr.contracts import (
    AsrCapabilityDescriptor,
    AsrDecodingMode,
    AsrPrecision,
    AsrProviderKind,
    AsrProviderRegistry,
    TranscriptionRequest,
    TranscriptionResult,
    TranscriptionSegment,
)
from aiagent_multimodal.asr.scheduler import AsrInferenceScheduler
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.service import MultimodalService, ServiceConfig
from aiagent_multimodal.store import InMemoryStore
from fastapi import FastAPI
from fastapi.testclient import TestClient


@dataclass(frozen=True)
class _StubScope:
    tenant_id: str = "tenant-1"
    user_id: str = "user-1"
    workspace_id: str = "ws-1"
    is_operator: bool = True


def _make_wav_bytes(duration_sec: float = 0.25, sample_rate: int = 16000) -> bytes:
    n_samples = int(duration_sec * sample_rate)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for i in range(n_samples):
            val = int(12000 * math.sin(2.0 * math.pi * 440.0 * i / sample_rate))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


class _StubAsrProvider:
    provider_id = "kanaria"

    def __init__(self, text: str = "チャンク音声テスト") -> None:
        self._text = text
        self._loaded = False

    @property
    def capabilities(self) -> AsrCapabilityDescriptor:
        return AsrCapabilityDescriptor(
            provider_id="kanaria",
            display_name="Stub Kanaria",
            kind=AsrProviderKind.LOCAL,
            supported_languages=("ja", "en"),
            supported_decoding_modes=(AsrDecodingMode.GREEDY,),
            supported_precisions=(AsrPrecision.INT8,),
            supports_streaming=False,
            supports_timestamps=True,
            requires_network=False,
            model_version="stub-1.0",
        )

    def is_loaded(self) -> bool:
        return self._loaded

    def load(self) -> None:
        self._loaded = True

    def unload(self) -> None:
        self._loaded = False

    def transcribe(self, req: TranscriptionRequest) -> TranscriptionResult:
        assert req.audio_samples is not None or (req.audio_path is not None and req.audio_path.is_file())
        samples = req.audio_samples
        dur = float(len(samples)) / float(req.sample_rate) if samples is not None else 0.25
        return TranscriptionResult(
            text=self._text,
            language=req.language,
            provider_id="kanaria",
            provider_kind=AsrProviderKind.LOCAL,
            model_id="stub-model",
            duration_seconds=dur,
            processing_seconds=0.001,
            decoding_mode=req.decoding_mode or AsrDecodingMode.GREEDY,
            segments=(TranscriptionSegment(text=self._text, start_seconds=0.0, end_seconds=dur),),
            untrusted_data=True,
        )


def test_multimodal_service_config_from_env_clamping() -> None:
    assert ServiceConfig.from_env({}).chunk_bytes == 1 << 20
    assert ServiceConfig.from_env({"AIAGENT_MULTIMODAL_CHUNK_BYTES": "262144"}).chunk_bytes == 262144
    # Clamps below 64 KiB floor
    assert ServiceConfig.from_env({"AIAGENT_MULTIMODAL_CHUNK_BYTES": "1024"}).chunk_bytes == 64 * 1024
    # Clamps above 1 MiB ceiling
    assert ServiceConfig.from_env({"AIAGENT_MULTIMODAL_CHUNK_BYTES": "99999999"}).chunk_bytes == 1 << 20
    # Invalid falls back to 1 MiB
    assert ServiceConfig.from_env({"AIAGENT_MULTIMODAL_CHUNK_BYTES": "not-an-int"}).chunk_bytes == 1 << 20


def test_multimodal_capabilities_and_configured_chunk_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MULTIMODAL_CHUNK_BYTES", str(128 * 1024))
    limits = MmiLimits()
    svc = MultimodalService(
        store=InMemoryStore(),
        blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=limits.max_file_bytes),
        executor=InProcessParserExecutor(limits),
        limits=limits,
        config=ServiceConfig.from_env(),
        profile="development",
    )
    # Test service.begin_upload returns both chunkBytes and maxChunkBytes
    from aiagent_multimodal.store import Principal

    principal = Principal("tenant-1", "user-1", "ws-1")
    payload = b"a" * (200 * 1024)
    sha = hashlib.sha256(payload).hexdigest()
    init_direct = svc.begin_upload(
        principal,
        original_filename="sample.txt",
        declared_media_type="text/plain",
        expected_bytes=len(payload),
        content_sha256=sha,
        idempotency_key="mmi-chunk-direct-1",
    )
    assert init_direct["chunkBytes"] == 128 * 1024
    assert init_direct["maxChunkBytes"] == 128 * 1024

    # Test API router capabilities + streaming 413 on oversized chunk
    scope = _StubScope()
    app = FastAPI()
    app.include_router(
        build_router(
            get_db=lambda: None,
            auth_scope=lambda: scope,
            blob_root=tmp_path / "api_blobs",
            executor=InProcessParserExecutor(limits),
            allow_inprocess=True,
            profile="development",
        )
    )
    client = TestClient(app)

    cap = client.get("/v1/multimodal/capabilities")
    assert cap.status_code == 200
    body = cap.json()
    assert body["maxFileBytes"] == 20 * 1024 * 1024
    assert body["maxTaskBytes"] == 80 * 1024 * 1024
    assert body["maxTaskFiles"] == 10
    assert body["maxChunkBytes"] == 128 * 1024
    assert body["uploadLimits"]["maxFileBytes"] == 20 * 1024 * 1024
    assert body["uploadLimits"]["maxChunkBytes"] == 128 * 1024

    # Streaming chunk > 128 KiB is rejected before DB write with 413
    too_big = client.put(
        "/v1/multimodal/uploads/nonexistent/chunks/0",
        content=b"x" * (128 * 1024 + 1),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert too_big.status_code == 413
    assert too_big.json()["detail"]["maxChunkBytes"] == 128 * 1024


def test_asr_chunk_bytes_resolution_bounded_by_max_request_bytes() -> None:
    assert resolve_asr_chunk_bytes({}) == 4 * 1024 * 1024
    # When AIAGENT_MAX_REQUEST_BYTES is tight (e.g. 512 KiB), chunk cap shrinks to <= half
    assert resolve_asr_chunk_bytes({"AIAGENT_MAX_REQUEST_BYTES": str(512 * 1024)}) == 256 * 1024
    assert resolve_asr_chunk_bytes({"AIAGENT_ASR_UPLOAD_CHUNK_BYTES": "1024"}) == ASR_CHUNK_MIN_BYTES


def test_asr_chunked_upload_end_to_end_and_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Use small 64 KiB chunks to exercise multi-chunk upload & resume
    monkeypatch.setenv("AIAGENT_ASR_UPLOAD_CHUNK_BYTES", str(64 * 1024))
    cfg = AsrConfig(model_cache_dir=tmp_path, max_input_bytes=10 * 1024 * 1024)
    provider = _StubAsrProvider(text="分割アップロード成功")
    reg = AsrProviderRegistry()
    reg.register(provider)
    scheduler = AsrInferenceScheduler(provider, config=cfg)
    container = AsrRuntimeContainer(config=cfg, enabled=True, registry=reg, scheduler=scheduler)
    from aiagent_multimodal.asr.vad import EnergyVad

    monkeypatch.setattr(container, "create_vad_backend", lambda: EnergyVad())

    active_scope = [_StubScope(tenant_id="tenant-a", user_id="user-1")]

    def _scope_dep() -> _StubScope:
        return active_scope[0]

    app = FastAPI()
    app.include_router(build_asr_router(_scope_dep, container=container))

    wav_bytes = _make_wav_bytes(duration_sec=2.5)  # ~80 KiB -> 2 chunks at 64 KiB
    assert len(wav_bytes) > 64 * 1024
    full_sha = hashlib.sha256(wav_bytes).hexdigest()
    c0 = wav_bytes[: 64 * 1024]
    c1 = wav_bytes[64 * 1024 :]

    with TestClient(app) as client:
        # Capabilities advertise chunkedUpload
        cap = client.get("/v1/asr/capabilities")
        assert cap.status_code == 200
        assert cap.json()["chunkedUpload"]["enabled"] is True
        assert cap.json()["chunkedUpload"]["chunkBytes"] == 64 * 1024

        # Step 1: Init upload
        r_init = client.post(
            "/v1/asr/uploads",
            json={
                "fileName": "meeting.wav",
                "declaredMediaType": "audio/wav",
                "byteLength": len(wav_bytes),
                "sha256": full_sha,
                "isVideo": False,
                "idempotencyKey": "asr-idem-001",
            },
        )
        assert r_init.status_code == 201, r_init.text
        upload_id = r_init.json()["uploadId"]
        assert r_init.json()["chunkBytes"] == 64 * 1024
        assert r_init.json()["maxChunkBytes"] == 64 * 1024

        # Conflicting idempotency key -> 409
        r_conflict = client.post(
            "/v1/asr/uploads",
            json={
                "fileName": "meeting.wav",
                "byteLength": len(wav_bytes) - 1,
                "sha256": full_sha,
                "idempotencyKey": "asr-idem-001",
            },
        )
        assert r_conflict.status_code == 409

        # Cross-tenant access blocked (404)
        active_scope[0] = _StubScope(tenant_id="tenant-b", user_id="user-2")
        r_other = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/0",
            content=c0,
            headers={"X-Chunk-SHA256": hashlib.sha256(c0).hexdigest()},
        )
        assert r_other.status_code == 404
        active_scope[0] = _StubScope(tenant_id="tenant-a", user_id="user-1")

        # Bad chunk digest -> 422
        r_bad_sha = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/0",
            content=c0,
            headers={"X-Chunk-SHA256": "0" * 64},
        )
        assert r_bad_sha.status_code == 422

        # Oversized chunk -> 413
        r_oversized = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/0",
            content=b"z" * (64 * 1024 + 1),
        )
        assert r_oversized.status_code == 413

        # Step 2a: Put chunk 0
        r_c0 = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/0",
            content=c0,
            headers={"X-Chunk-SHA256": hashlib.sha256(c0).hexdigest()},
        )
        assert r_c0.status_code == 200
        assert r_c0.json()["receivedBytes"] == len(c0)
        assert r_c0.json()["chunkCount"] == 1

        # Idempotent replay of chunk 0 succeeds without double-counting
        r_c0_replay = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/0",
            content=c0,
            headers={"X-Chunk-SHA256": hashlib.sha256(c0).hexdigest()},
        )
        assert r_c0_replay.status_code == 200
        assert r_c0_replay.json()["receivedBytes"] == len(c0)

        # Resume check via idempotent begin_upload returns progress
        r_resume = client.post(
            "/v1/asr/uploads",
            json={
                "fileName": "meeting.wav",
                "byteLength": len(wav_bytes),
                "sha256": full_sha,
                "isVideo": False,
                "idempotencyKey": "asr-idem-001",
            },
        )
        assert r_resume.status_code == 201
        assert r_resume.json()["uploadId"] == upload_id
        assert r_resume.json()["receivedBytes"] == len(c0)
        assert r_resume.json()["chunkCount"] == 1
        assert r_resume.json()["receivedIndices"] == [0]

        # Complete before chunk 1 -> 409 INCOMPLETE_UPLOAD
        r_inc = client.post(f"/v1/asr/uploads/{upload_id}/complete")
        assert r_inc.status_code == 409

        # Step 2b: Put chunk 1
        r_c1 = client.put(
            f"/v1/asr/uploads/{upload_id}/chunks/1",
            content=c1,
            headers={"X-Chunk-SHA256": hashlib.sha256(c1).hexdigest()},
        )
        assert r_c1.status_code == 200
        assert r_c1.json()["receivedBytes"] == len(wav_bytes)

        # Step 3: Complete upload
        r_comp = client.post(f"/v1/asr/uploads/{upload_id}/complete")
        assert r_comp.status_code == 200
        assert r_comp.json()["state"] == "completed"
        assert r_comp.json()["byteLength"] == len(wav_bytes)

        # Step 4: Submit synchronous transcription using upload_id (no multipart file!)
        r_tx = client.post(
            "/v1/asr/transcriptions",
            data={"upload_id": upload_id, "language": "ja"},
        )
        assert r_tx.status_code == 200, r_tx.text
        assert r_tx.json()["text"] == "分割アップロード成功"

        # Consumed upload_id cannot be reused
        r_reuse = client.post(
            "/v1/asr/transcriptions",
            data={"upload_id": upload_id, "language": "ja"},
        )
        assert r_reuse.status_code == 404


def test_asr_chunked_upload_expiry_releases_spool(tmp_path: Path) -> None:
    reserved: list[int] = []
    released: list[int] = []
    mgr = AsrChunkedUploadManager(
        base_dir=tmp_path / "asr-up",
        ttl_seconds=60,
        on_reserve_spool=reserved.append,
        on_release_spool=released.append,
    )
    payload = b"hello-audio-bytes"
    init = mgr.begin_upload(
        tenant_id="t1",
        user_id="u1",
        filename="a.wav",
        declared_media_type="audio/wav",
        expected_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        is_video=False,
        idempotency_key="exp-1",
        max_input_bytes=1024 * 1024,
    )
    mgr.put_chunk(tenant_id="t1", user_id="u1", upload_id=init["uploadId"], index=0, data=payload)
    assert sum(reserved) == len(payload)
    assert sum(released) == 0

    purged = mgr.purge_expired(now=time.time() + 120)
    assert purged == 1
    assert sum(released) == len(payload)


def test_asr_chunked_upload_edge_cases_and_session_cap(tmp_path: Path) -> None:
    from aiagent_api.asr_chunked_upload import AsrChunkedUploadError, AsrChunkedUploadManager

    spool_used = [0]

    def _reserve(n: int) -> None:
        spool_used[0] += n

    def _release(n: int) -> None:
        spool_used[0] -= n

    mgr = AsrChunkedUploadManager(
        base_dir=tmp_path / "spool",
        max_sessions_per_principal=2,
        on_reserve_spool=_reserve,
        on_release_spool=_release,
        env={"AIAGENT_ASR_UPLOAD_CHUNK_BYTES": str(64 * 1024)},
    )

    # byteLength=0 rejected
    with pytest.raises(AsrChunkedUploadError) as exc_zero:
        mgr.begin_upload(
            tenant_id="t1",
            user_id="u1",
            filename="empty.wav",
            declared_media_type="audio/wav",
            expected_bytes=0,
            sha256=hashlib.sha256(b"").hexdigest(),
            is_video=False,
            idempotency_key="idem-zero",
            max_input_bytes=10 * 1024 * 1024,
        )
    assert exc_zero.value.http_status == 422

    # 1-byte upload succeeds and spool returns to 0 after close
    one_byte = b"x"
    s1 = mgr.begin_upload(
        tenant_id="t1",
        user_id="u1",
        filename="one.wav",
        declared_media_type="audio/wav",
        expected_bytes=1,
        sha256=hashlib.sha256(one_byte).hexdigest(),
        is_video=False,
        idempotency_key="idem-one",
        max_input_bytes=10 * 1024 * 1024,
    )
    mgr.put_chunk(tenant_id="t1", user_id="u1", upload_id=s1["uploadId"], index=0, data=one_byte)
    done = mgr.complete_upload(tenant_id="t1", user_id="u1", upload_id=s1["uploadId"], suffix=".wav")
    assert done["state"] == "completed"
    # Spool should reflect 1x steady state after assembly finishes (2x peak released).
    assert spool_used[0] == 1

    # Conflicting replay on same chunk index returns 409
    s2 = mgr.begin_upload(
        tenant_id="t1",
        user_id="u1",
        filename="exact.wav",
        declared_media_type="audio/wav",
        expected_bytes=128 * 1024,
        sha256=hashlib.sha256(b"a" * (64 * 1024) + b"b" * (64 * 1024)).hexdigest(),
        is_video=False,
        idempotency_key="idem-exact",
        max_input_bytes=10 * 1024 * 1024,
    )
    # Third active session for same principal exceeds limit (2) -> 429
    with pytest.raises(AsrChunkedUploadError) as exc_cap:
        mgr.begin_upload(
            tenant_id="t1",
            user_id="u1",
            filename="third.wav",
            declared_media_type="audio/wav",
            expected_bytes=1,
            sha256=hashlib.sha256(b"z").hexdigest(),
            is_video=False,
            idempotency_key="idem-third",
            max_input_bytes=10 * 1024 * 1024,
        )
    assert exc_cap.value.http_status == 429

    chunk0 = b"a" * (64 * 1024)
    chunk1 = b"b" * (64 * 1024)
    mgr.put_chunk(tenant_id="t1", user_id="u1", upload_id=s2["uploadId"], index=0, data=chunk0)
    with pytest.raises(AsrChunkedUploadError) as exc_conflict:
        mgr.put_chunk(tenant_id="t1", user_id="u1", upload_id=s2["uploadId"], index=0, data=chunk1)
    assert exc_conflict.value.http_status == 409

    # Non-contiguous chunks (0 and 2) rejected on complete
    with pytest.raises(AsrChunkedUploadError) as exc_incomp:
        mgr.put_chunk(tenant_id="t1", user_id="u1", upload_id=s2["uploadId"], index=2, data=chunk1)
        mgr.complete_upload(tenant_id="t1", user_id="u1", upload_id=s2["uploadId"], suffix=".wav")
    assert exc_incomp.value.http_status == 409

    mgr.close()
    assert spool_used[0] == 0


def test_asr_routes_reject_invalid_index_and_non_bool_is_video(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ASR_UPLOAD_CHUNK_BYTES", str(64 * 1024))
    cfg = AsrConfig(model_cache_dir=tmp_path, max_input_bytes=10 * 1024 * 1024)
    provider = _StubAsrProvider(text="ok")
    reg = AsrProviderRegistry()
    reg.register(provider)
    scheduler = AsrInferenceScheduler(provider, config=cfg)
    container = AsrRuntimeContainer(config=cfg, enabled=True, registry=reg, scheduler=scheduler)
    scope = _StubScope(tenant_id="tenant-a", user_id="user-1")
    app = FastAPI()
    app.include_router(build_asr_router(lambda: scope, container=container))
    client = TestClient(app)

    bad_video = client.post(
        "/v1/asr/uploads",
        json={
            "fileName": "test.wav",
            "byteLength": 10,
            "sha256": hashlib.sha256(b"0" * 10).hexdigest(),
            "isVideo": "false",
            "idempotencyKey": "idem-bad-video",
        },
    )
    assert bad_video.status_code == 422

    bad_idx = client.put(
        "/v1/asr/uploads/asrup-nonexistent/chunks/999999",
        content=b"abc",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert bad_idx.status_code == 422
