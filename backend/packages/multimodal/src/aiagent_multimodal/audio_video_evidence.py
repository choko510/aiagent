"""Audio/Video Kanaria ASR & Keyframe -> CanonicalEvidenceStore bridge (CAMP-G R11).

Design invariants:
- Pure Python at module import time: ZERO top-level ``numpy`` or ``onnxruntime``
  imports to preserve the low-memory profile of PR #175 Kanaria ASR.
- Does NOT duplicate Kanaria ASR or introduce any second ASR model.
- Explicitly distinguishes:
  - ``observation_type="audio_transcript"`` (``timestamp_ms``, ``end_ms``,
    ``segment_id``, ``speaker``, ``asr_engine="kanaria"``, ``language``)
  - ``observation_type="video_keyframe"`` (``timestamp_ms``, ``frame_index``,
    ``sha256``, ``caption_or_ocr``)
- Preserves existing Kanaria progress, cooperative cancellation, ResourceGovernor
  admission/release, and idempotent worker-recovery contracts (deterministic
  observation/evidence IDs so retries upsert cleanly without duplicates).
"""

from __future__ import annotations

import hashlib
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    EvidenceAuthorityScope,
)

from .asr.contracts import (
    AsrError,
    AsrErrorCode,
    AsrJobState,
    CancellationToken,
    TranscriptionProgress,
    TranscriptionResult,
    TranscriptionSegment,
)

_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_PARSER_VERSION: Final[str] = "aiagent-multimodal/kanaria-av-evidence/1.0"


def _deterministic_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _clamp_confidence(value: float | None, default: float = 0.0) -> float:
    if value is None:
        return default
    fval = float(value)
    if fval > 1.0 and fval <= 100.0:
        fval = fval / 100.0
    return max(0.0, min(1.0, fval))


def _check_cancelled(
    cancellation_token: CancellationToken | None,
    cancel_event: threading.Event | None,
) -> None:
    if cancellation_token is not None:
        cancellation_token.raise_if_cancelled()
    if cancel_event is not None and cancel_event.is_set():
        raise AsrError(AsrErrorCode.CANCELLED, "Audio/video evidence ingestion cancelled", retryable=False)


def _normalize_asr_engine(provider_id: str | None) -> str:
    raw = (provider_id or "").strip().lower()
    if not raw or "kanaria" in raw:
        return "kanaria"
    return raw


@dataclass(frozen=True, slots=True)
class VideoKeyframe:
    """Extracted video keyframe metadata and caption/OCR text."""

    timestamp_ms: int
    frame_index: int
    sha256: str
    caption_or_ocr: str = ""
    confidence: float = 0.0
    width_px: int | None = None
    height_px: int | None = None
    provenance: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.timestamp_ms < 0:
            raise ValueError("timestamp_ms must be >= 0")
        if self.frame_index < 0:
            raise ValueError("frame_index must be >= 0")
        if not isinstance(self.sha256, str) or not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        if self.confidence < 0.0 or self.confidence > 1.0:
            raise ValueError("confidence must be within 0.0..1.0")


@dataclass(frozen=True, slots=True)
class AudioVideoEvidenceContext:
    """Tenant/owner/artifact identity for recording audio/video observations & evidence."""

    tenant_id: str
    owner_id: str
    workspace_id: str
    source_artifact_id: str
    source_sha256: str
    parser_version: str = DEFAULT_PARSER_VERSION
    access_authority: str = "owner_private"
    retention_until: str | None = None
    job_id: str | None = None
    recovery_epoch: int = 0

    def __post_init__(self) -> None:
        if not _SHA256_RE.fullmatch(self.source_sha256):
            raise ValueError("source_sha256 must be 64 lowercase hex characters")


@dataclass(frozen=True, slots=True)
class AudioVideoEvidenceBatch:
    """Summary of observations and evidence persisted to CanonicalEvidenceStore."""

    transcript_observations: tuple[CanonicalObservationV1, ...] = ()
    transcript_evidence: tuple[CanonicalEvidenceV1, ...] = ()
    keyframe_observations: tuple[CanonicalObservationV1, ...] = ()
    keyframe_evidence: tuple[CanonicalEvidenceV1, ...] = ()

    @property
    def all_observations(self) -> tuple[CanonicalObservationV1, ...]:
        return self.transcript_observations + self.keyframe_observations

    @property
    def all_evidence(self) -> tuple[CanonicalEvidenceV1, ...]:
        return self.transcript_evidence + self.keyframe_evidence


class AudioVideoEvidenceBridge:
    """Connects Kanaria ASR transcripts and video keyframes into CanonicalEvidenceStore."""

    def __init__(
        self,
        store: CanonicalEvidenceStore,
        *,
        resource_governor: Any | None = None,
        resource_pool: str = "parser",
    ) -> None:
        self._store = store
        self._resource_governor = resource_governor
        self._resource_pool = resource_pool

    def ingest_kanaria_transcript(
        self,
        context: AudioVideoEvidenceContext,
        result: TranscriptionResult,
        *,
        audio_track_index: int | None = 0,
        cancellation_token: CancellationToken | None = None,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
    ) -> tuple[tuple[CanonicalObservationV1, ...], tuple[CanonicalEvidenceV1, ...]]:
        """Persist Kanaria ASR transcript segments as ``audio_transcript`` observations & evidence."""
        _check_cancelled(cancellation_token, cancel_event)
        asr_engine = _normalize_asr_engine(result.provider_id)
        language = (result.language or "ja").strip() or "ja"
        segments: Sequence[TranscriptionSegment] = result.segments
        if not segments and result.text.strip():
            segments = (
                TranscriptionSegment(
                    text=result.text.strip(),
                    start_seconds=0.0,
                    end_seconds=max(0.0, float(result.duration_seconds)),
                    confidence=None,
                    speaker=None,
                ),
            )

        total = len(segments)
        observations: list[CanonicalObservationV1] = []
        evidences: list[CanonicalEvidenceV1] = []

        for idx, seg in enumerate(segments, start=1):
            _check_cancelled(cancellation_token, cancel_event)
            text = seg.text.strip()
            if not text:
                continue
            start_ms = max(0, round(float(seg.start_seconds) * 1000.0))
            end_ms = max(start_ms, round(float(seg.end_seconds) * 1000.0))
            segment_id = f"seg_{idx:04d}"
            confidence = _clamp_confidence(seg.confidence, default=0.0)

            obs_id = _deterministic_id(
                "obs_at",
                context.tenant_id,
                context.source_artifact_id,
                "audio_transcript",
                segment_id,
                str(start_ms),
                str(end_ms),
            )
            ev_id = _deterministic_id(
                "ev_at",
                context.tenant_id,
                context.source_artifact_id,
                "audio_transcript",
                segment_id,
                str(start_ms),
                str(end_ms),
            )

            payload: dict[str, Any] = {
                "text": text,
                "timestamp_ms": start_ms,
                "end_ms": end_ms,
                "segment_id": segment_id,
                "speaker": seg.speaker,
                "asr_engine": asr_engine,
                "language": language,
                "untrusted_data": bool(result.untrusted_data),
            }
            locator: dict[str, Any] = {
                "kind": "media_time",
                "artifactId": context.source_artifact_id,
                "sourceSha256": context.source_sha256,
                "timestamp_ms": start_ms,
                "startMs": start_ms,
                "end_ms": end_ms,
                "endMs": end_ms,
                "segment_id": segment_id,
                "audioTrackIndex": audio_track_index,
            }
            provenance: dict[str, Any] = {
                "asr_engine": asr_engine,
                "provider_id": result.provider_id,
                "provider_kind": result.provider_kind.value,
                "model_id": result.model_id,
                "decoding_mode": result.decoding_mode.value,
                "language": language,
                "recovery_epoch": context.recovery_epoch,
            }
            if context.job_id:
                provenance["job_id"] = context.job_id

            obs = CanonicalObservationV1(
                observation_id=obs_id,
                tenant_id=context.tenant_id,
                owner_id=context.owner_id,
                workspace_id=context.workspace_id,
                source_artifact_id=context.source_artifact_id,
                source_artifact_kind="audio_video",
                content_hash=context.source_sha256,
                parser_version=context.parser_version,
                observation_type="audio_transcript",
                payload_json=payload,
                locator_json=locator,
                confidence=confidence,
                quality_flags_json=("untrusted_asr_transcript",),
                provenance_json=provenance,
                retention_until=context.retention_until,
                access_authority=context.access_authority,
            )
            saved_obs = self._store.record_observation(
                obs,
                authority=EvidenceAuthorityScope(
                    tenant_id=obs.tenant_id,
                    owner_id=obs.owner_id,
                    workspace_id=obs.workspace_id,
                    source_artifact_id=obs.source_artifact_id,
                    caller_role="multimodal_service",
                ),
            )
            observations.append(saved_obs)

            ev = CanonicalEvidenceV1(
                evidence_id=ev_id,
                tenant_id=context.tenant_id,
                owner_id=context.owner_id,
                workspace_id=context.workspace_id,
                observation_id=saved_obs.observation_id,
                source_artifact_id=context.source_artifact_id,
                claim_key=f"audio_transcript:{segment_id}",
                claim_summary=text[:500],
                normalized_value_json={
                    "text": text,
                    "timestamp_ms": start_ms,
                    "end_ms": end_ms,
                    "segment_id": segment_id,
                    "speaker": seg.speaker,
                    "asr_engine": asr_engine,
                    "language": language,
                },
                verification_status="unverified",
                confidence=confidence,
                provenance_json=provenance,
                retention_until=context.retention_until,
                access_authority=context.access_authority,
            )
            evidences.append(
                self._store.record_evidence(
                    ev,
                    authority=EvidenceAuthorityScope(
                        tenant_id=ev.tenant_id,
                        owner_id=ev.owner_id,
                        workspace_id=ev.workspace_id,
                        source_artifact_id=ev.source_artifact_id,
                        caller_role="multimodal_service",
                    ),
                )
            )

            if progress_callback is not None:
                progress_callback(
                    TranscriptionProgress(
                        state=AsrJobState.RUNNING,
                        completed_chunks=idx,
                        total_chunks=total,
                        processed_seconds=float(seg.end_seconds),
                        total_seconds=float(result.duration_seconds),
                        message=f"recorded audio_transcript {segment_id}",
                    )
                )

        return tuple(observations), tuple(evidences)

    def ingest_video_keyframes(
        self,
        context: AudioVideoEvidenceContext,
        keyframes: Sequence[VideoKeyframe],
        *,
        cancellation_token: CancellationToken | None = None,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
    ) -> tuple[tuple[CanonicalObservationV1, ...], tuple[CanonicalEvidenceV1, ...]]:
        """Persist extracted video keyframes as ``video_keyframe`` observations & evidence."""
        _check_cancelled(cancellation_token, cancel_event)
        total = len(keyframes)
        observations: list[CanonicalObservationV1] = []
        evidences: list[CanonicalEvidenceV1] = []

        for idx, kf in enumerate(keyframes, start=1):
            _check_cancelled(cancellation_token, cancel_event)
            obs_id = _deterministic_id(
                "obs_kf",
                context.tenant_id,
                context.source_artifact_id,
                "video_keyframe",
                str(kf.frame_index),
                str(kf.timestamp_ms),
                kf.sha256,
            )
            ev_id = _deterministic_id(
                "ev_kf",
                context.tenant_id,
                context.source_artifact_id,
                "video_keyframe",
                str(kf.frame_index),
                str(kf.timestamp_ms),
                kf.sha256,
            )

            payload: dict[str, Any] = {
                "timestamp_ms": kf.timestamp_ms,
                "frame_index": kf.frame_index,
                "sha256": kf.sha256,
                "caption_or_ocr": kf.caption_or_ocr,
            }
            if kf.width_px is not None:
                payload["width_px"] = kf.width_px
            if kf.height_px is not None:
                payload["height_px"] = kf.height_px

            locator: dict[str, Any] = {
                "kind": "video_keyframe",
                "artifactId": context.source_artifact_id,
                "sourceSha256": context.source_sha256,
                "timestamp_ms": kf.timestamp_ms,
                "frame_index": kf.frame_index,
                "sha256": kf.sha256,
            }
            provenance: dict[str, Any] = {
                "source": "video_keyframe_extractor",
                "frame_sha256": kf.sha256,
                "recovery_epoch": context.recovery_epoch,
                **dict(kf.provenance),
            }
            if context.job_id:
                provenance["job_id"] = context.job_id

            obs = CanonicalObservationV1(
                observation_id=obs_id,
                tenant_id=context.tenant_id,
                owner_id=context.owner_id,
                workspace_id=context.workspace_id,
                source_artifact_id=context.source_artifact_id,
                source_artifact_kind="audio_video",
                content_hash=kf.sha256,
                parser_version=context.parser_version,
                observation_type="video_keyframe",
                payload_json=payload,
                locator_json=locator,
                confidence=kf.confidence,
                quality_flags_json=("untrusted_video_keyframe",),
                provenance_json=provenance,
                retention_until=context.retention_until,
                access_authority=context.access_authority,
            )
            saved_obs = self._store.record_observation(
                obs,
                authority=EvidenceAuthorityScope(
                    tenant_id=obs.tenant_id,
                    owner_id=obs.owner_id,
                    workspace_id=obs.workspace_id,
                    source_artifact_id=obs.source_artifact_id,
                    caller_role="multimodal_service",
                ),
            )
            observations.append(saved_obs)

            ev = CanonicalEvidenceV1(
                evidence_id=ev_id,
                tenant_id=context.tenant_id,
                owner_id=context.owner_id,
                workspace_id=context.workspace_id,
                observation_id=saved_obs.observation_id,
                source_artifact_id=context.source_artifact_id,
                claim_key=f"video_keyframe:frame_{kf.frame_index:06d}",
                claim_summary=kf.caption_or_ocr[:500],
                normalized_value_json={
                    "timestamp_ms": kf.timestamp_ms,
                    "frame_index": kf.frame_index,
                    "sha256": kf.sha256,
                    "caption_or_ocr": kf.caption_or_ocr,
                },
                verification_status="unverified",
                confidence=kf.confidence,
                provenance_json=provenance,
                retention_until=context.retention_until,
                access_authority=context.access_authority,
            )
            evidences.append(
                self._store.record_evidence(
                    ev,
                    authority=EvidenceAuthorityScope(
                        tenant_id=ev.tenant_id,
                        owner_id=ev.owner_id,
                        workspace_id=ev.workspace_id,
                        source_artifact_id=ev.source_artifact_id,
                        caller_role="multimodal_service",
                    ),
                )
            )

            if progress_callback is not None:
                progress_callback(
                    TranscriptionProgress(
                        state=AsrJobState.RUNNING,
                        completed_chunks=idx,
                        total_chunks=total,
                        processed_seconds=kf.timestamp_ms / 1000.0,
                        total_seconds=max(kf.timestamp_ms / 1000.0, 0.0),
                        message=f"recorded video_keyframe {kf.frame_index}",
                    )
                )

        return tuple(observations), tuple(evidences)

    def ingest(
        self,
        context: AudioVideoEvidenceContext,
        *,
        transcription: TranscriptionResult | None = None,
        keyframes: Sequence[VideoKeyframe] = (),
        audio_track_index: int | None = 0,
        cancellation_token: CancellationToken | None = None,
        cancel_event: threading.Event | None = None,
        progress_callback: Callable[[TranscriptionProgress], None] | None = None,
    ) -> AudioVideoEvidenceBatch:
        """Ingest Kanaria transcript and/or video keyframes with ResourceGovernor & cancel contracts."""
        _check_cancelled(cancellation_token, cancel_event)
        lease = None
        run_id = context.job_id or context.source_artifact_id
        if self._resource_governor is not None:
            lease = self._resource_governor.admit(
                self._resource_pool,
                owner_key=f"{context.tenant_id}:{context.owner_id}",
                task_id=context.source_artifact_id,
                run_id=run_id,
                lease_epoch=context.recovery_epoch,
            )
        try:
            t_obs: tuple[CanonicalObservationV1, ...] = ()
            t_ev: tuple[CanonicalEvidenceV1, ...] = ()
            k_obs: tuple[CanonicalObservationV1, ...] = ()
            k_ev: tuple[CanonicalEvidenceV1, ...] = ()

            if transcription is not None:
                t_obs, t_ev = self.ingest_kanaria_transcript(
                    context,
                    transcription,
                    audio_track_index=audio_track_index,
                    cancellation_token=cancellation_token,
                    cancel_event=cancel_event,
                    progress_callback=progress_callback,
                )
            if keyframes:
                k_obs, k_ev = self.ingest_video_keyframes(
                    context,
                    keyframes,
                    cancellation_token=cancellation_token,
                    cancel_event=cancel_event,
                    progress_callback=progress_callback,
                )

            if progress_callback is not None:
                progress_callback(
                    TranscriptionProgress(
                        state=AsrJobState.COMPLETED,
                        completed_chunks=len(t_obs) + len(k_obs),
                        total_chunks=len(t_obs) + len(k_obs),
                        processed_seconds=float(transcription.duration_seconds) if transcription is not None else 0.0,
                        total_seconds=float(transcription.duration_seconds) if transcription is not None else 0.0,
                        message="audio/video canonical evidence ingestion completed",
                    )
                )
            return AudioVideoEvidenceBatch(
                transcript_observations=t_obs,
                transcript_evidence=t_ev,
                keyframe_observations=k_obs,
                keyframe_evidence=k_ev,
            )
        finally:
            if self._resource_governor is not None and lease is not None:
                self._resource_governor.release(
                    lease,
                    run_id=run_id,
                    lease_epoch=context.recovery_epoch,
                )


__all__ = [
    "DEFAULT_PARSER_VERSION",
    "AudioVideoEvidenceBatch",
    "AudioVideoEvidenceBridge",
    "AudioVideoEvidenceContext",
    "VideoKeyframe",
]
