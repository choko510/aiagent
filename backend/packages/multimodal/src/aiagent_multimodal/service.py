"""Application service for upload, quarantine, parse jobs and grounded retrieval."""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    CanonicalProjectionStateV1,
    EvidenceAuthorityScope,
)

from .blobstore import QuarantineBlobStore
from .context import grounded_answer, retrieve
from .contracts import MmiCandidate, MmiRequestV1, canonical_parse_key
from .detection import Detection
from .errors import MmiError
from .ids import uuid7
from .limits import MmiLimits
from .parser_registry import parser_build_digest
from .parsers.audio_video import AUDIO_VIDEO_FORMATS
from .parsers.base import Document
from .pipeline import AsrWorkerOnlyParserExecutor, ParserExecutor, Pipeline, citations_from_outcome
from .store import ArtifactRecord, JobRecord, Principal, Store, UploadSession
from .vision_fallback import (
    CropSpec,
    ModelGatewayVisionAdapter,
    RedactedCrop,
    VisionConsent,
    VisionConsentVerifier,
    VisionFallbackPolicy,
)

_SHA = re.compile(r"^[0-9a-f]{64}$")
_CHUNK_MAX = 1 << 20
_ASR_UPLOAD_EXTENSIONS = frozenset(f".{fmt}" for fmt in AUDIO_VIDEO_FORMATS)
_ASR_ALLOWED_GENERIC_MIMES = frozenset(
    {
        "",
        "application/octet-stream",
        "binary/octet-stream",
        "application/unknown",
        "unknown",
        "application/ogg",
        "application/mp4",
    }
)
_ASR_ONLY_DENIED_MSG = (
    "MMI_PRODUCTION_NON_ASR_DISABLED: only isolated ASR audio/video ingestion is enabled in production"
)


def _validate_asr_only_upload_declaration(original_filename: str, declared_media_type: str) -> None:
    display_name = safe_display_name(original_filename)
    dot = display_name.rfind(".")
    ext = display_name[dot:].lower() if dot > 0 else ""
    if ext and ext not in _ASR_UPLOAD_EXTENSIONS:
        raise MmiError("POLICY_DENIED", _ASR_ONLY_DENIED_MSG, http_status=403)
    mime = declared_media_type.split(";", 1)[0].strip().lower()
    if mime and not (mime.startswith("audio/") or mime.startswith("video/") or mime in _ASR_ALLOWED_GENERIC_MIMES):
        raise MmiError("POLICY_DENIED", _ASR_ONLY_DENIED_MSG, http_status=403)


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _plus(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _deadline_seconds(value: str) -> float:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        return 0.0
    return (parsed - datetime.now(UTC)).total_seconds()


def _deadline_elapsed(value: str) -> bool:
    return _deadline_seconds(value) <= 0.0


def safe_display_name(raw: str) -> str:
    name = unicodedata.normalize("NFKC", raw or "upload").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in "\x00\r\n")
    name = name.strip().strip(".") or "upload"
    return name[:255]


_CHUNK_MIN = 64 * 1024


@dataclass(frozen=True, slots=True)
class ServiceConfig:
    upload_ttl_seconds: int = 3600
    artifact_ttl_seconds: int = 7 * 24 * 3600
    job_ttl_seconds: int = 24 * 3600
    lease_seconds: int = 120
    chunk_bytes: int = 1 << 20

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> ServiceConfig:
        source = os.environ if env is None else env
        raw_chunk = source.get("AIAGENT_MULTIMODAL_CHUNK_BYTES", "").strip()
        chunk_bytes = 1 << 20
        if raw_chunk:
            try:
                parsed = int(raw_chunk)
                chunk_bytes = min(max(parsed, _CHUNK_MIN), _CHUNK_MAX)
            except ValueError:
                chunk_bytes = 1 << 20
        return cls(chunk_bytes=chunk_bytes)


class MultimodalService:
    def __init__(
        self,
        *,
        store: Store,
        blobs: QuarantineBlobStore,
        executor: ParserExecutor | None,
        limits: MmiLimits | None = None,
        config: ServiceConfig | None = None,
        isolation_note: str = "",
        evidence_store: CanonicalEvidenceStore | None = None,
        vision_gateway: ModelGatewayVisionAdapter | None = None,
        vision_policy: VisionFallbackPolicy | None = None,
        vision_gateway_url: str | None = None,
        vision_gateway_auth_token: str | None = None,
        vision_consent_verifier: VisionConsentVerifier | None = None,
        profile: str | None = None,
    ) -> None:
        self._profile = (profile or os.environ.get("AIAGENT_PROFILE", "development")).strip().lower()
        self.store = store
        self.blobs = blobs
        self.limits = limits or MmiLimits()
        self.config = config or ServiceConfig()
        self.executor = executor
        self.vision_policy = vision_policy or (
            vision_gateway.policy if vision_gateway is not None else VisionFallbackPolicy()
        )
        if vision_gateway is not None:
            self.vision_gateway: ModelGatewayVisionAdapter | None = vision_gateway
        else:
            gw_url = vision_gateway_url or os.environ.get("AIAGENT_MODEL_GATEWAY_VISION_URL")
            if gw_url and gw_url.strip():
                self.vision_gateway = ModelGatewayVisionAdapter.from_gateway_url(
                    gw_url.strip(),
                    auth_token=vision_gateway_auth_token or os.environ.get("AIAGENT_MODEL_GATEWAY_TOKEN"),
                    policy=self.vision_policy,
                    consent_verifier=vision_consent_verifier,
                    profile=self._profile,
                )
            else:
                self.vision_gateway = None
        self.pipeline = (
            Pipeline(
                self.limits,
                executor,
                vision_gateway=self.vision_gateway,
                vision_policy=self.vision_policy,
            )
            if executor is not None
            else None
        )
        self.isolation_note = isolation_note
        if evidence_store is not None:
            self.evidence_store = evidence_store
        else:
            store_db = getattr(store, "db", None)
            self.evidence_store = CanonicalEvidenceStore(db=store_db, profile=profile)
        self._complete_lock = threading.Lock()
        self._parse_slots = threading.BoundedSemaphore(max(1, int(self.limits.max_parallel_host)))
        self._cancel_lock = threading.Lock()
        self._job_cancels: dict[tuple[str, str], threading.Event] = {}

    # ------------------------------------------------------------------ upload
    def begin_upload(
        self,
        principal: Principal,
        *,
        original_filename: str,
        declared_media_type: str,
        expected_bytes: int,
        content_sha256: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        if expected_bytes < 1 or expected_bytes > self.limits.max_file_bytes:
            raise MmiError("MAX_INPUT", "declared size is outside the allowed range")
        if not _SHA.fullmatch(content_sha256):
            raise MmiError("MAX_INPUT", "contentSha256 must be lowercase hex SHA-256")
        if not idempotency_key or len(idempotency_key) > 256:
            raise MmiError("POLICY_DENIED", "idempotency key is required")
        if isinstance(self.executor, AsrWorkerOnlyParserExecutor):
            _validate_asr_only_upload_declaration(original_filename, declared_media_type)
        session = self.store.create_upload(
            principal,
            upload_id=uuid7(),
            original_filename=safe_display_name(original_filename),
            declared_media_type=declared_media_type[:128] or "application/octet-stream",
            expected_bytes=expected_bytes,
            content_sha256=content_sha256,
            idempotency_key=idempotency_key,
            expires_at=_plus(self.config.upload_ttl_seconds),
        )
        effective_chunk = min(max(self.config.chunk_bytes, 1), _CHUNK_MAX)
        return {
            "uploadId": session.id,
            "chunkBytes": effective_chunk,
            "maxChunkBytes": effective_chunk,
            "expectedBytes": session.expected_bytes,
            "receivedBytes": session.received_bytes,
            "chunkCount": session.chunk_count,
            "state": session.state,
            "expiresAt": session.expires_at,
        }

    def put_chunk(
        self,
        principal: Principal,
        upload_id: str,
        index: int,
        data: bytes,
        claimed_sha256: str | None,
    ) -> dict[str, Any]:
        session = self.store.get_upload(principal, upload_id)
        if session is None:
            raise MmiError("POLICY_DENIED", "upload not found")
        if session.state != "open" or session.expires_at < _now():
            raise MmiError("POLICY_DENIED", "upload is not open")
        if not data or len(data) > min(self.config.chunk_bytes, _CHUNK_MAX):
            raise MmiError("MAX_INPUT", "chunk size is outside the allowed range")
        digest = hashlib.sha256(data).hexdigest()
        if claimed_sha256 is not None and claimed_sha256 != digest:
            raise MmiError("SOURCE_MISMATCH", "chunk digest mismatch")
        published = False
        try:
            with self.store.chunk_transaction(principal, upload_id, index) as chunk:
                existing = chunk.get()
                if existing is not None and existing != (len(data), digest):
                    raise MmiError("CHUNK_CONFLICT", "chunk replay differs from the accepted chunk")
                if existing is None and session.received_bytes + len(data) > session.expected_bytes:
                    raise MmiError("MAX_INPUT", "upload exceeds declared size")
                self.blobs.put_chunk(principal.tenant_id, upload_id, index, data)
                published = True
                updated = chunk.append(byte_length=len(data), chunk_sha256=digest)
        except Exception:
            if published:
                try:
                    with self.store.chunk_transaction(principal, upload_id, index) as chunk:
                        if chunk.get() is None:
                            self.blobs.delete_chunk(principal.tenant_id, upload_id, index, digest)
                except Exception:
                    pass
            raise
        return {
            "uploadId": upload_id,
            "receivedBytes": updated.received_bytes,
            "chunkCount": updated.chunk_count,
            "state": updated.state,
        }

    def complete_upload(self, principal: Principal, upload_id: str) -> dict[str, Any]:
        with self._complete_lock:
            return self._complete_upload_locked(principal, upload_id)

    def _complete_upload_locked(self, principal: Principal, upload_id: str) -> dict[str, Any]:
        session = self.store.get_upload(principal, upload_id)
        if session is None:
            raise MmiError("POLICY_DENIED", "upload not found")
        if session.state == "completed" and session.artifact_id:
            artifact = self.store.get_artifact(principal, session.artifact_id)
            if artifact is None or artifact.quarantine_state == "revoked" or artifact.expires_at < _now():
                raise MmiError("POLICY_DENIED", "artifact not found or expired")
            if artifact.quarantine_state == "quarantined":
                artifact = self.store.admit_artifact(principal, artifact.id)
            if artifact.quarantine_state != "admitted":
                raise MmiError("POLICY_DENIED", "artifact is not admitted")
            return _artifact_projection(artifact)
        if session.state != "open" or session.expires_at < _now():
            raise MmiError("POLICY_DENIED", "upload is not open")
        if session.received_bytes != session.expected_bytes:
            raise MmiError("MAX_INPUT", "upload is incomplete")
        artifact_id = uuid7()
        commit_attempted = False
        stored = self.blobs.finalize(
            principal.tenant_id,
            upload_id,
            artifact_id,
            expected_sha256=session.content_sha256,
            expected_bytes=session.expected_bytes,
            chunk_count=session.chunk_count,
        )
        try:
            raw = self.blobs.read(stored.storage_key, stored.sha256, stored.byte_length)
            asr_only = isinstance(self.executor, AsrWorkerOnlyParserExecutor)
            if asr_only:
                detection = _detect(raw, session, self.limits, asr_only=True)
                if detection.format not in AUDIO_VIDEO_FORMATS:
                    raise MmiError("POLICY_DENIED", _ASR_ONLY_DENIED_MSG, http_status=403)
            else:
                detection = (
                    self.pipeline.detect(
                        raw,
                        file_name=session.original_filename,
                        declared_mime=session.declared_media_type,
                    )
                    if self.pipeline is not None
                    else _detect(raw, session, self.limits)
                )
            commit_attempted = True
            artifact = self.store.complete_upload(
                principal,
                upload_id=upload_id,
                artifact_id=artifact_id,
                detected_format=detection.format,
                storage_key=stored.storage_key,
                content_sha256=stored.sha256,
                byte_length=stored.byte_length,
                expires_at=_plus(self.config.artifact_ttl_seconds),
                metadata_encrypted=self.blobs.encrypted_at_rest,
                key_version=self.blobs.active_key_id,
                retention_expires_at=_plus(self.config.artifact_ttl_seconds),
            )
            if artifact.storage_key != stored.storage_key:
                self.blobs.delete(stored.storage_key)
            self.blobs.cleanup_upload(principal.tenant_id, upload_id)
            artifact = self.store.admit_artifact(principal, artifact.id)
            return _artifact_projection(artifact)
        except Exception:
            if not commit_attempted:
                self.blobs.delete(stored.storage_key)
            raise

    def get_artifact(self, principal: Principal, artifact_id: str) -> dict[str, Any]:
        artifact = self.store.get_artifact(principal, artifact_id)
        if artifact is None:
            raise MmiError("POLICY_DENIED", "artifact not found")
        if artifact.expires_at < _now():
            self.purge_expired(principal)
            raise MmiError("POLICY_DENIED", "artifact expired")
        if artifact.quarantine_state != "admitted":
            raise MmiError("POLICY_DENIED", "artifact not found")
        return _artifact_projection(artifact)

    def revoke_artifact(self, principal: Principal, artifact_id: str) -> dict[str, Any]:
        with self._cancel_lock:
            for (tenant, _job_id), ev in self._job_cancels.items():
                if tenant == principal.tenant_id:
                    ev.set()
        artifact = self.store.revoke_artifact(principal, artifact_id)
        self.blobs.delete(artifact.storage_key)
        self.evidence_store.revoke_evidence(
            principal.tenant_id,
            source_artifact_id=artifact_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            reason="owner_revoked",
        )
        return _artifact_projection(artifact)

    def purge_expired(self, principal: Principal) -> int:
        purged_keys = self.store.purge_expired(principal)
        for key in purged_keys:
            self.blobs.delete(key)
        return len(purged_keys)

    def ops_gc_expired_staging(self, expired_pairs: set[tuple[str, str]]) -> int:
        """Ops maintenance path: remove only DB-confirmed expired upload staging directories."""
        return self.blobs.gc_stale_staging(
            max_age_seconds=self.config.upload_ttl_seconds,
            expired_pairs=expired_pairs,
        )

    def ops_gc_orphan_blobs(self, *, tenant_id: str, min_age_seconds: int = 300) -> int:
        """DB-first orphan GC: only deletes blob objects unreferenced by any active DB row/upload."""
        active_keys, active_uploads = self.store.referenced_storage_keys(tenant_id=tenant_id)
        return self.blobs.gc_orphan_blobs(
            referenced_storage_keys=active_keys,
            active_tenant_ids={tenant_id} if active_uploads else None,
            grace_seconds=min_age_seconds,
        )

    def ops_rotate_blob_key(self, principal: Principal, artifact_id: str) -> dict[str, Any]:
        """Re-encrypt an admitted artifact blob under the active encryption key."""
        artifact = self.store.get_artifact(principal, artifact_id)
        if artifact is None or artifact.quarantine_state == "revoked" or artifact.expires_at <= _now():
            raise MmiError("POLICY_DENIED", "artifact not found")
        new_key_id = self.blobs.rotate_blob_key(artifact.storage_key, artifact.content_sha256, artifact.byte_length)
        return {"artifactId": artifact.id, "keyVersion": new_key_id}

    # --------------------------------------------------------------- parse jobs
    def start_parse(
        self,
        principal: Principal,
        artifact_id: str,
        *,
        request: MmiRequestV1,
        idempotency_key: str,
    ) -> JobRecord:
        if self.pipeline is None:
            raise MmiError(
                "POLICY_DENIED",
                "isolated parser executor is not configured; in-process fallback is disabled",
            )
        artifact = self.store.get_artifact(principal, artifact_id)
        if artifact is None or artifact.quarantine_state != "admitted":
            raise MmiError("POLICY_DENIED", "artifact not found")
        if artifact.expires_at < _now():
            raise MmiError("POLICY_DENIED", "artifact expired")
        if request.source_artifact_id != artifact.id:
            raise MmiError("SOURCE_MISMATCH", "request source does not match artifact")
        if (
            isinstance(self.executor, AsrWorkerOnlyParserExecutor)
            and artifact.detected_format not in AUDIO_VIDEO_FORMATS
        ):
            raise MmiError(
                "POLICY_DENIED",
                "MMI_PRODUCTION_NON_ASR_DISABLED: only isolated ASR audio/video ingestion is enabled in production",
                http_status=403,
            )
        parse_key = canonical_parse_key(
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            source_artifact_id=artifact.id,
            source_sha256=artifact.content_sha256,
            request=request,
            policy_revision="mmi/1",
            parser_build_digest=parser_build_digest(),
            visibility="private",
        )
        request_json = request.to_dict()
        request_sha = hashlib.sha256(
            __import__("json").dumps(request_json, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return self.store.create_job(
            principal,
            job_id=uuid7(),
            artifact_id=artifact.id,
            parse_key=parse_key,
            request_sha256=request_sha,
            request=request_json,
            expires_at=_plus(self.config.job_ttl_seconds),
        )

    def _artifact_is_active(self, principal: Principal, artifact_id: str) -> ArtifactRecord | None:
        art = self.store.get_artifact(principal, artifact_id)
        if art is None or art.quarantine_state != "admitted" or art.expires_at <= _now():
            return None
        return art

    def _finish_and_project_atomic(
        self,
        *,
        principal: Principal,
        artifact: ArtifactRecord,
        job: JobRecord,
        lease_owner: str,
        stored_outcome: dict[str, Any],
        stored_document: dict[str, Any],
        meta_encrypted: bool,
        meta_key_version: str | None,
        verification_summary: dict[str, Any],
        document: Document,
        outcome_with_prov: dict[str, Any],
        task_id: str | None = None,
        run_id: str | None = None,
    ) -> None:
        """Atomically commit job completion + canonical evidence projection (R16-03).

        Strategy A: When store and evidence_store share the same PostgreSQL Database,
        execute the job finish CAS update, projection state transitions, and all
        observation/evidence inserts in a SINGLE PostgreSQL transaction.

        Strategy B: Otherwise (e.g. in-memory store or separate DB handles), use the
        durable resumable projection state machine (pending -> projecting -> partial/failed
        -> completed) so product-level final completion never occurs without completed
        canonical evidence and interrupted projections can be resumed idempotently.
        """
        observations, evidence_items = _build_canonical_projection_items(
            principal=principal,
            artifact=artifact,
            job_id=job.id,
            document=document,
            outcome=outcome_with_prov,
            blobs=self.blobs,
            task_id=task_id,
            run_id=run_id,
        )
        now_iso = _now()
        existing_proj = self.evidence_store.get_projection_state(
            principal.tenant_id,
            job.id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
        )
        attempt_count = (existing_proj.attempt_count if existing_proj is not None else 0) + 1

        store_db = getattr(self.store, "db", None)
        shared_pg = (
            store_db is not None
            and self.evidence_store.is_postgres
            and getattr(self.evidence_store, "_db", None) is store_db
        )

        if shared_pg and store_db is not None:
            from psycopg.types.json import Jsonb

            with store_db.tx(principal.tenant_id) as c:
                row = c.execute(
                    "UPDATE agent.mmi_parse_jobs AS j SET status=%s, outcome_json=%s, document_json=%s, error_code=%s,"
                    " metadata_encrypted=%s, key_version=%s, verification_version=%s, verification_summary_json=%s,"
                    " updated_at=now() WHERE j.tenant_id=%s AND j.id=%s AND j.owner_user_id=%s AND j.workspace_id=%s"
                    " AND j.status='leased' AND j.lease_owner=%s AND j.lease_epoch=%s AND j.lease_expires_at>now()"
                    " AND j.expires_at>now() AND agent.scope_active(j.tenant_id, j.owner_user_id, j.workspace_id)"
                    " AND EXISTS (SELECT 1 FROM agent.mmi_artifacts a WHERE a.tenant_id=j.tenant_id"
                    " AND a.id=j.artifact_id AND a.owner_user_id=j.owner_user_id AND a.workspace_id=j.workspace_id"
                    " AND a.quarantine_state='admitted' AND a.expires_at>now()) RETURNING j.id",
                    (
                        "succeeded",
                        Jsonb(stored_outcome),
                        Jsonb(stored_document),
                        None,
                        bool(meta_encrypted),
                        meta_key_version,
                        "1.1.0",
                        Jsonb(verification_summary),
                        principal.tenant_id,
                        job.id,
                        principal.owner_user_id,
                        principal.workspace_id,
                        lease_owner,
                        job.lease_epoch,
                    ),
                ).fetchone()
                if row is None:
                    raise MmiError("STALE_LEASE", "lease was lost before commit")

                self.evidence_store.upsert_projection_state(
                    CanonicalProjectionStateV1(
                        tenant_id=principal.tenant_id,
                        job_id=job.id,
                        owner_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        source_artifact_id=artifact.id,
                        state="projecting",
                        lease_owner=lease_owner,
                        lease_epoch=job.lease_epoch,
                        expected_observation_count=len(observations),
                        written_observation_count=0,
                        expected_evidence_count=len(evidence_items),
                        written_evidence_count=0,
                        attempt_count=attempt_count,
                        started_at=now_iso,
                        updated_at=now_iso,
                        created_at=existing_proj.created_at if existing_proj is not None else now_iso,
                    ),
                    conn=c,
                )
                proj_auth = EvidenceAuthorityScope(
                    tenant_id=principal.tenant_id,
                    owner_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    source_artifact_id=artifact.id,
                    task_id=task_id,
                    run_id=run_id,
                    caller_role="multimodal_service",
                )
                for obs in observations:
                    self.evidence_store.record_observation(obs, authority=proj_auth, conn=c)
                for ev in evidence_items:
                    self.evidence_store.record_evidence(
                        ev,
                        authority=proj_auth,
                        verifier_authority=_local_projection_verifier_authority(ev),
                        conn=c,
                    )
                done_iso = _now()
                self.evidence_store.upsert_projection_state(
                    CanonicalProjectionStateV1(
                        tenant_id=principal.tenant_id,
                        job_id=job.id,
                        owner_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        source_artifact_id=artifact.id,
                        state="completed",
                        lease_owner=lease_owner,
                        lease_epoch=job.lease_epoch,
                        expected_observation_count=len(observations),
                        written_observation_count=len(observations),
                        expected_evidence_count=len(evidence_items),
                        written_evidence_count=len(evidence_items),
                        last_error=None,
                        attempt_count=attempt_count,
                        started_at=now_iso,
                        completed_at=done_iso,
                        updated_at=done_iso,
                        created_at=existing_proj.created_at if existing_proj is not None else now_iso,
                    ),
                    conn=c,
                )
            return

        # R17-06: In production profile, non-atomic Strategy B fallback is strictly forbidden.
        if self._profile == "production":
            raise MmiError(
                "POLICY_DENIED",
                "EVIDENCE_PROJECTION_FAILED: production profile requires single-transaction PostgreSQL evidence projection",
                retryable=False,
            )

        # Strategy B: Durable resumable state machine (non-production / in-memory tests only)
        created_at = existing_proj.created_at if existing_proj is not None else now_iso
        self.evidence_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=artifact.id,
                state="pending",
                lease_owner=lease_owner,
                lease_epoch=job.lease_epoch,
                expected_observation_count=len(observations),
                written_observation_count=0,
                expected_evidence_count=len(evidence_items),
                written_evidence_count=0,
                attempt_count=attempt_count,
                started_at=now_iso,
                updated_at=now_iso,
                created_at=created_at,
            )
        )

        # Privacy / GC race guard before projection begins
        if self._artifact_is_active(principal, artifact.id) is None:
            self.evidence_store.revoke_evidence(
                principal.tenant_id,
                source_artifact_id=artifact.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                reason="artifact_revoked_or_expired",
            )
            raise MmiError("OWNER_REVOKED", "artifact is no longer available")

        self.evidence_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=artifact.id,
                state="projecting",
                lease_owner=lease_owner,
                lease_epoch=job.lease_epoch,
                expected_observation_count=len(observations),
                written_observation_count=0,
                expected_evidence_count=len(evidence_items),
                written_evidence_count=0,
                attempt_count=attempt_count,
                started_at=now_iso,
                updated_at=_now(),
                created_at=created_at,
            )
        )

        written_obs = 0
        written_ev = 0
        proj_auth_b = EvidenceAuthorityScope(
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            source_artifact_id=artifact.id,
            caller_role="multimodal_service",
        )
        try:
            for obs in observations:
                self.evidence_store.record_observation(obs, authority=proj_auth_b)
                written_obs += 1
            for ev in evidence_items:
                self.evidence_store.record_evidence(
                    ev,
                    authority=proj_auth_b,
                    verifier_authority=_local_projection_verifier_authority(ev),
                )
                written_ev += 1
        except Exception as exc:
            err_state = "partial" if (written_obs > 0 or written_ev > 0) else "failed"
            try:
                self.evidence_store.upsert_projection_state(
                    CanonicalProjectionStateV1(
                        tenant_id=principal.tenant_id,
                        job_id=job.id,
                        owner_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        source_artifact_id=artifact.id,
                        state=err_state,
                        lease_owner=lease_owner,
                        lease_epoch=job.lease_epoch,
                        expected_observation_count=len(observations),
                        written_observation_count=written_obs,
                        expected_evidence_count=len(evidence_items),
                        written_evidence_count=written_ev,
                        last_error=f"{type(exc).__name__}: {exc}"[:500],
                        attempt_count=attempt_count,
                        started_at=now_iso,
                        updated_at=_now(),
                        created_at=created_at,
                    )
                )
            except Exception:
                pass
            raise MmiError(
                "INTERNAL",
                f"canonical evidence projection interrupted ({err_state}): {type(exc).__name__}",
                retryable=True,
            ) from exc

        # Re-verify artifact is still admitted before finalizing job (Privacy / GC race guard)
        if self._artifact_is_active(principal, artifact.id) is None:
            self.evidence_store.revoke_evidence(
                principal.tenant_id,
                source_artifact_id=artifact.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                reason="artifact_revoked_during_projection",
            )
            raise MmiError("OWNER_REVOKED", "artifact was revoked or expired before job commit")

        ok = self.store.finish_job(
            principal,
            job.id,
            lease_owner=lease_owner,
            lease_epoch=job.lease_epoch,
            outcome=stored_outcome,
            document=stored_document,
            error_code=None,
            metadata_encrypted=meta_encrypted,
            key_version=meta_key_version,
            verification_version="1.1.0",
            verification_summary=verification_summary,
        )
        if not ok:
            if self._artifact_is_active(principal, artifact.id) is None:
                self.evidence_store.revoke_evidence(
                    principal.tenant_id,
                    source_artifact_id=artifact.id,
                    owner_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    reason="artifact_revoked_on_commit",
                )
            else:
                revoke_iso = _now()
                current_job = self.store.get_job(principal, job.id)
                if current_job is None or current_job.status != "succeeded":
                    for ev in evidence_items:
                        self.evidence_store.revoke_evidence(
                            principal.tenant_id,
                            evidence_id=ev.evidence_id,
                            owner_id=principal.owner_user_id,
                            workspace_id=principal.workspace_id,
                            reason="stale_lease_uncommitted",
                        )
                    for obs in observations:
                        self.evidence_store.record_observation(
                            replace(
                                obs,
                                revoked_at=revoke_iso,
                                revocation_reason="stale_lease_uncommitted",
                            ),
                            authority=proj_auth_b,
                        )
                self.evidence_store.upsert_projection_state(
                    CanonicalProjectionStateV1(
                        tenant_id=principal.tenant_id,
                        job_id=job.id,
                        owner_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        source_artifact_id=artifact.id,
                        state="failed",
                        lease_owner=lease_owner,
                        lease_epoch=job.lease_epoch,
                        expected_observation_count=len(observations),
                        written_observation_count=0,
                        expected_evidence_count=len(evidence_items),
                        written_evidence_count=0,
                        last_error="STALE_LEASE",
                        attempt_count=attempt_count,
                        started_at=now_iso,
                        updated_at=revoke_iso,
                        created_at=created_at,
                    )
                )
            raise MmiError("STALE_LEASE", "lease was lost before commit")

        done_iso = _now()
        self.evidence_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=artifact.id,
                state="completed",
                lease_owner=lease_owner,
                lease_epoch=job.lease_epoch,
                expected_observation_count=len(observations),
                written_observation_count=written_obs,
                expected_evidence_count=len(evidence_items),
                written_evidence_count=written_ev,
                last_error=None,
                attempt_count=attempt_count,
                started_at=now_iso,
                completed_at=done_iso,
                updated_at=done_iso,
                created_at=created_at,
            )
        )

    def resume_projection(
        self,
        principal: Principal,
        job_id: str,
        *,
        task_id: str | None = None,
        run_id: str | None = None,
    ) -> CanonicalProjectionStateV1:
        """Idempotently resume an interrupted or partial canonical evidence projection (R16-03)."""
        job = self.store.get_job(principal, job_id)
        if job is None:
            raise MmiError("POLICY_DENIED", "job not found")
        artifact = self._artifact_is_active(principal, job.artifact_id)
        existing_proj = self.evidence_store.get_projection_state(
            principal.tenant_id,
            job_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
        )
        now_iso = _now()
        if artifact is None:
            self.evidence_store.revoke_evidence(
                principal.tenant_id,
                source_artifact_id=job.artifact_id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                reason="artifact_revoked_or_expired_on_resume",
            )
            revoked_state = CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=job.artifact_id,
                state="revoked",
                lease_owner=job.lease_owner,
                lease_epoch=job.lease_epoch,
                last_error="artifact_revoked_or_expired_on_resume",
                attempt_count=(existing_proj.attempt_count if existing_proj is not None else 0) + 1,
                started_at=existing_proj.started_at if existing_proj is not None else now_iso,
                updated_at=now_iso,
                created_at=existing_proj.created_at if existing_proj is not None else now_iso,
            )
            return self.evidence_store.upsert_projection_state(revoked_state)

        if existing_proj is not None and existing_proj.state == "revoked":
            return existing_proj
        if job.document is None or job.outcome is None:
            raise MmiError("POLICY_DENIED", "job has no committed parse output to project")

        raw_doc = self._unseal_job_dict(principal, job, job.document, purpose="document")
        raw_outcome = self._unseal_job_dict(principal, job, job.outcome, purpose="outcome")
        if raw_doc is None or raw_outcome is None:
            raise MmiError("PARSER_CRASH", "stored parse output is missing")
        document = Document.from_dict(raw_doc)
        observations, evidence_items = _build_canonical_projection_items(
            principal=principal,
            artifact=artifact,
            job_id=job.id,
            document=document,
            outcome=raw_outcome,
            blobs=self.blobs,
            task_id=task_id,
            run_id=run_id,
        )
        attempt_count = (existing_proj.attempt_count if existing_proj is not None else 0) + 1
        created_at = existing_proj.created_at if existing_proj is not None else now_iso
        started_at = existing_proj.started_at if existing_proj is not None else now_iso
        self.evidence_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=artifact.id,
                state="projecting",
                lease_owner=job.lease_owner,
                lease_epoch=job.lease_epoch,
                expected_observation_count=len(observations),
                written_observation_count=existing_proj.written_observation_count if existing_proj else 0,
                expected_evidence_count=len(evidence_items),
                written_evidence_count=existing_proj.written_evidence_count if existing_proj else 0,
                attempt_count=attempt_count,
                started_at=started_at,
                updated_at=now_iso,
                created_at=created_at,
            )
        )
        written_obs = 0
        written_ev = 0
        resume_auth = EvidenceAuthorityScope(
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            source_artifact_id=artifact.id,
            caller_role="multimodal_service",
        )
        for obs in observations:
            self.evidence_store.record_observation(obs, authority=resume_auth)
            written_obs += 1
        for ev in evidence_items:
            self.evidence_store.record_evidence(
                ev,
                authority=resume_auth,
                verifier_authority=_local_projection_verifier_authority(ev),
            )
            written_ev += 1

        # Re-check artifact wasn't revoked mid-resume
        if self._artifact_is_active(principal, artifact.id) is None:
            self.evidence_store.revoke_evidence(
                principal.tenant_id,
                source_artifact_id=artifact.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                reason="artifact_revoked_during_resume",
            )
            return self.evidence_store.upsert_projection_state(
                CanonicalProjectionStateV1(
                    tenant_id=principal.tenant_id,
                    job_id=job.id,
                    owner_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    source_artifact_id=artifact.id,
                    state="revoked",
                    lease_owner=job.lease_owner,
                    lease_epoch=job.lease_epoch,
                    last_error="artifact_revoked_during_resume",
                    attempt_count=attempt_count,
                    started_at=started_at,
                    updated_at=_now(),
                    created_at=created_at,
                )
            )

        done_iso = _now()
        return self.evidence_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=principal.tenant_id,
                job_id=job.id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_artifact_id=artifact.id,
                state="completed",
                lease_owner=job.lease_owner,
                lease_epoch=job.lease_epoch,
                expected_observation_count=len(observations),
                written_observation_count=written_obs,
                expected_evidence_count=len(evidence_items),
                written_evidence_count=written_ev,
                last_error=None,
                attempt_count=attempt_count,
                started_at=started_at,
                completed_at=done_iso,
                updated_at=done_iso,
                created_at=created_at,
            )
        )

    def recover_tenant_incomplete_projections(self, tenant_id: str) -> dict[str, int]:
        """R17-06: Scan incomplete projections and idempotently recover or revoke based on current artifact authority/retention."""
        if self.evidence_store is None:
            return {"scanned": 0, "recovered": 0, "revoked": 0, "skipped": 0}
        pending = self.evidence_store.list_incomplete_projections(tenant_id)
        recovered = 0
        revoked = 0
        skipped = 0
        for proj in pending:
            principal = Principal(
                tenant_id=proj.tenant_id,
                owner_user_id=proj.owner_id,
                workspace_id=proj.workspace_id,
            )
            try:
                res = self.resume_projection(principal, proj.job_id)
                if res.state == "completed":
                    recovered += 1
                elif res.state == "revoked":
                    revoked += 1
                else:
                    skipped += 1
            except Exception:
                skipped += 1
        return {"scanned": len(pending), "recovered": recovered, "revoked": revoked, "skipped": skipped}

    def recover_incomplete_projections(self, principal: Principal) -> list[CanonicalProjectionStateV1]:
        """Restart recovery sweep: resume all pending/projecting/partial/failed projections for principal."""
        incomplete = self.evidence_store.list_incomplete_projections(
            principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
        )
        recovered: list[CanonicalProjectionStateV1] = []
        for proj in incomplete:
            recovered.append(self.resume_projection(principal, proj.job_id))
        return recovered

    def run_job(
        self,
        principal: Principal,
        job_id: str,
        *,
        lease_owner: str | None = None,
        vision_consent: VisionConsent | None = None,
        vision_crops: Sequence[CropSpec | RedactedCrop] | None = None,
        vision_redaction_boxes: Sequence[tuple[float, float, float, float]] = (),
        task_id: str | None = None,
        run_id: str | None = None,
    ) -> JobRecord:
        if self.pipeline is None:
            raise MmiError("POLICY_DENIED", "isolated parser executor is unavailable")
        if self.store.count_active_jobs(principal) >= self.limits.max_parallel_per_owner:
            raise MmiError(
                "RATE_LIMITED",
                "concurrent parse limit per owner exceeded",
                retryable=True,
                http_status=429,
            )
        if not self._parse_slots.acquire(blocking=False):
            raise MmiError(
                "RATE_LIMITED",
                "parser host concurrency limit exceeded",
                retryable=True,
                http_status=429,
            )
        cancel_ev = threading.Event()
        key = (principal.tenant_id, job_id)
        try:
            owner = lease_owner or f"inprocess:{uuid7()}"
            job = self.store.claim_job(
                principal,
                job_id,
                lease_owner=owner,
                lease_seconds=self.config.lease_seconds,
                max_parallel_per_owner=self.limits.max_parallel_per_owner,
            )
            with self._cancel_lock:
                existing_ev = self._job_cancels.get(key)
                if existing_ev is not None:
                    cancel_ev = existing_ev
                else:
                    self._job_cancels[key] = cancel_ev
            artifact = self.store.get_artifact(principal, job.artifact_id)
            if artifact is None or artifact.quarantine_state != "admitted" or artifact.expires_at <= _now():
                if artifact is not None and artifact.expires_at <= _now():
                    self.purge_expired(principal)
                self.store.finish_job(
                    principal,
                    job.id,
                    lease_owner=owner,
                    lease_epoch=job.lease_epoch,
                    outcome=None,
                    document=None,
                    error_code="OWNER_REVOKED",
                )
                raise MmiError("OWNER_REVOKED", "artifact is no longer available")
            try:
                raw = self.blobs.read(artifact.storage_key, artifact.content_sha256, artifact.byte_length)
                request = MmiRequestV1.from_dict(job.request)
                remaining = _deadline_seconds(request.deadline_at)
                if remaining <= 0.0:
                    raise MmiError("PARSE_TIMEOUT", "request deadline elapsed before parsing", retryable=True)
                detection = self.pipeline.detect(
                    raw,
                    file_name=artifact.original_filename,
                    declared_mime=artifact.declared_media_type,
                )
                if detection.format != artifact.detected_format:
                    raise MmiError("MIME_MISMATCH", "format changed since quarantine admission")
                if (
                    isinstance(self.executor, AsrWorkerOnlyParserExecutor)
                    and detection.format not in AUDIO_VIDEO_FORMATS
                ):
                    raise MmiError(
                        "POLICY_DENIED",
                        "MMI_PRODUCTION_NON_ASR_DISABLED: only isolated ASR audio/video ingestion is enabled in production",
                        http_status=403,
                    )
                budget = min(float(self.limits.wall_clock_seconds), float(self.config.lease_seconds), remaining)
                deadline = time.monotonic() + max(0.001, budget)
                result = self.pipeline.process(
                    source_artifact_id=artifact.id,
                    source_sha256=artifact.content_sha256,
                    raw=raw,
                    request=request,
                    detection=detection,
                    run_ocr=request.allow_local_ocr,
                    deadline_monotonic=deadline,
                    cancel_event=cancel_ev,
                    tenant_id=principal.tenant_id,
                    user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    vision_consent=vision_consent,
                    vision_crops=vision_crops,
                    vision_redaction_boxes=vision_redaction_boxes,
                    vision_budget_key=f"{principal.tenant_id}:{artifact.id}",
                    vision_attempt_key=f"{job.id}:epoch:{job.lease_epoch}",
                )
                if _deadline_elapsed(request.deadline_at):
                    raise MmiError("PARSE_TIMEOUT", "request deadline elapsed before commit", retryable=True)
                outcome_with_prov = dict(result.outcome)
                outcome_with_prov["provenance"] = {
                    "profile": os.environ.get("AIAGENT_PROFILE", "production").strip().lower(),
                    "isolation": self.isolation_note or "unknown",
                    "sourceSha256": artifact.content_sha256,
                    "verifierVersion": "1.1.0",
                }
                if result.vision_decision is not None:
                    outcome_with_prov["visionDecision"] = result.vision_decision.to_dict()
                verification_summary = {
                    "anchored": result.verification.anchored,
                    "unverified": result.verification.unverified,
                    "contradicted": result.verification.contradicted,
                    "warnings": list(result.verification.warnings),
                }
                doc_dict = result.document.to_dict()
                if self.blobs.encrypted_at_rest:
                    stored_outcome = self.blobs.seal_json(
                        principal.tenant_id, job.id, outcome_with_prov, purpose="outcome"
                    )
                    stored_document = self.blobs.seal_json(principal.tenant_id, job.id, doc_dict, purpose="document")
                    meta_encrypted = True
                    meta_key_version = self.blobs.active_key_id
                else:
                    stored_outcome = outcome_with_prov
                    stored_document = doc_dict
                    meta_encrypted = False
                    meta_key_version = None

                self._finish_and_project_atomic(
                    principal=principal,
                    artifact=artifact,
                    job=job,
                    lease_owner=owner,
                    stored_outcome=stored_outcome,
                    stored_document=stored_document,
                    meta_encrypted=meta_encrypted,
                    meta_key_version=meta_key_version,
                    verification_summary=verification_summary,
                    document=result.document,
                    outcome_with_prov=outcome_with_prov,
                    task_id=task_id,
                    run_id=run_id,
                )
                finished = self.store.get_job(principal, job.id)
                if finished is None:
                    raise MmiError("STALE_LEASE", "job disappeared")
                return finished
            except MmiError as exc:
                self.store.finish_job(
                    principal,
                    job.id,
                    lease_owner=owner,
                    lease_epoch=job.lease_epoch,
                    outcome=None,
                    document=None,
                    error_code=exc.code,
                )
                raise
            except Exception as exc:
                self.store.finish_job(
                    principal,
                    job.id,
                    lease_owner=owner,
                    lease_epoch=job.lease_epoch,
                    outcome=None,
                    document=None,
                    error_code="PARSER_CRASH",
                )
                raise MmiError("PARSER_CRASH", f"parser fault: {type(exc).__name__}") from exc
        finally:
            with self._cancel_lock:
                self._job_cancels.pop(key, None)
            self._parse_slots.release()

    def _unseal_job_dict(
        self, principal: Principal, job: JobRecord, payload: dict[str, Any] | None, *, purpose: str
    ) -> dict[str, Any] | None:
        if payload is None:
            return None
        if "__enc__" in payload or job.metadata_encrypted:
            return self.blobs.unseal_json(principal.tenant_id, job.id, payload, purpose=purpose)
        return payload

    def get_job(self, principal: Principal, job_id: str) -> dict[str, Any]:
        job = self.store.get_job(principal, job_id)
        if job is None:
            raise MmiError("POLICY_DENIED", "job not found")
        if job.expires_at <= _now():
            raise MmiError("POLICY_DENIED", "job expired")
        artifact = self.store.get_artifact(principal, job.artifact_id)
        if artifact is None or artifact.quarantine_state == "revoked" or artifact.expires_at <= _now():
            if artifact is not None and artifact.expires_at <= _now():
                self.purge_expired(principal)
            raise MmiError("POLICY_DENIED", "job not found")
        unsealed_outcome = self._unseal_job_dict(principal, job, job.outcome, purpose="outcome")
        proj = self.evidence_store.get_projection_state(
            principal.tenant_id,
            job.id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
        )
        return _job_projection(
            job,
            artifact,
            outcome_override=unsealed_outcome,
            projection_state=proj,
        )

    def cancel_job(self, principal: Principal, job_id: str) -> dict[str, Any]:
        with self._cancel_lock:
            ev = self._job_cancels.setdefault((principal.tenant_id, job_id), threading.Event())
            ev.set()
        job = self.store.cancel_job(principal, job_id)
        artifact = self.store.get_artifact(principal, job.artifact_id)
        unsealed_outcome = self._unseal_job_dict(principal, job, job.outcome, purpose="outcome")
        proj = self.evidence_store.get_projection_state(
            principal.tenant_id,
            job.id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
        )
        return _job_projection(job, artifact, outcome_override=unsealed_outcome, projection_state=proj)

    # ---------------------------------------------------------------- retrieval
    def retrieve(self, principal: Principal, artifact_id: str, query: str, *, limit: int = 8) -> dict[str, Any]:
        job, document = self._succeeded_document(principal, artifact_id)
        chunks = retrieve(document, query, limit=limit)
        return {
            "artifactId": artifact_id,
            "jobId": job.id,
            "query": query,
            "chunks": [chunk.to_dict() for chunk in chunks],
            "untrusted": True,
        }

    def ask(self, principal: Principal, artifact_id: str, question: str) -> dict[str, Any]:
        job, document = self._succeeded_document(principal, artifact_id)
        outcome = self._unseal_job_dict(principal, job, job.outcome, purpose="outcome") or {}
        candidates = [MmiCandidate.from_dict(c) for c in outcome.get("candidates", [])]
        answer = grounded_answer(question, candidates, document=document)
        answer["artifactId"] = artifact_id
        answer["jobId"] = job.id
        answer["contextChunks"] = [chunk.to_dict() for chunk in retrieve(document, question, limit=4)]
        return answer

    def _succeeded_document(self, principal: Principal, artifact_id: str) -> tuple[JobRecord, Document]:
        artifact = self.store.get_artifact(principal, artifact_id)
        if artifact is None or artifact.quarantine_state != "admitted" or artifact.expires_at <= _now():
            raise MmiError("POLICY_DENIED", "artifact not found")
        job = self.store.latest_job(principal, artifact_id)
        if (
            job is None
            or job.status != "succeeded"
            or job.document is None
            or job.outcome is None
            or job.expires_at <= _now()
        ):
            raise MmiError("POLICY_DENIED", "no succeeded parse job for artifact")
        raw_doc = self._unseal_job_dict(principal, job, job.document, purpose="document")
        if raw_doc is None:
            raise MmiError("PARSER_CRASH", "stored document projection is missing")
        try:
            document = Document.from_dict(raw_doc)
        except (KeyError, TypeError, ValueError) as exc:
            raise MmiError("PARSER_CRASH", "stored document projection is invalid") from exc
        return job, document

    def citations(self, principal: Principal, job_id: str) -> list[dict[str, Any]]:
        job = self.store.get_job(principal, job_id)
        if job is None or job.outcome is None or job.expires_at <= _now():
            return []
        artifact = self.store.get_artifact(principal, job.artifact_id)
        if artifact is None or artifact.quarantine_state != "admitted" or artifact.expires_at <= _now():
            return []
        outcome = self._unseal_job_dict(principal, job, job.outcome, purpose="outcome")
        if outcome is None:
            return []
        return citations_from_outcome(
            outcome, fmt=artifact.detected_format, artifact_id=artifact.id, sha=artifact.content_sha256
        )


def _detect(raw: bytes, session: UploadSession, limits: MmiLimits, *, asr_only: bool = False) -> Detection:
    from .detection import DeclaredInput, detect

    return detect(
        raw,
        DeclaredInput(file_name=session.original_filename, declared_mime=session.declared_media_type),
        limits,
        asr_only=asr_only,
    )


def _artifact_projection(artifact: ArtifactRecord) -> dict[str, Any]:
    return {
        "artifactId": artifact.id,
        "displayName": artifact.original_filename,
        "declaredMediaType": artifact.declared_media_type,
        "format": artifact.detected_format,
        "sha256": artifact.content_sha256,
        "byteLength": artifact.byte_length,
        "quarantineState": artifact.quarantine_state,
        "createdAt": artifact.created_at,
        "expiresAt": artifact.expires_at,
        "revokedAt": artifact.revoked_at,
        "metadataEncrypted": artifact.metadata_encrypted,
        "keyVersion": artifact.key_version,
        "retentionExpiresAt": artifact.retention_expires_at,
    }


def _job_projection(
    job: JobRecord,
    artifact: ArtifactRecord | None,
    *,
    outcome_override: dict[str, Any] | None = None,
    projection_state: CanonicalProjectionStateV1 | None = None,
) -> dict[str, Any]:
    finalized = bool(job.status == "succeeded" and (projection_state is None or projection_state.state == "completed"))
    payload: dict[str, Any] = {
        "jobId": job.id,
        "artifactId": job.artifact_id,
        "status": job.status,
        "finalized": finalized,
        "projectionState": projection_state.state if projection_state is not None else None,
        "attempts": job.attempts,
        "errorCode": job.error_code,
        "createdAt": job.created_at,
        "updatedAt": job.updated_at,
        "leaseEpoch": job.lease_epoch,
        "metadataEncrypted": job.metadata_encrypted,
        "keyVersion": job.key_version,
        "verificationVersion": job.verification_version,
        "verificationSummary": job.verification_summary,
    }
    outcome = outcome_override if outcome_override is not None else job.outcome
    if (
        outcome is not None
        and artifact is not None
        and artifact.quarantine_state == "admitted"
        and artifact.expires_at > _now()
        and job.expires_at > _now()
    ):
        payload["outcome"] = outcome
        payload["citations"] = citations_from_outcome(
            outcome, fmt=artifact.detected_format, artifact_id=artifact.id, sha=artifact.content_sha256
        )
    return payload


def _local_projection_verifier_authority(ev: CanonicalEvidenceV1) -> str | None:
    """Return explicit verifier_authority ONLY for locally anchored non-OCR/non-vision candidates."""
    if ev.verification_status != "verified":
        return None
    prov = ev.provenance_json or {}
    source = str(prov.get("source") or "").strip().lower()
    method = str(prov.get("extractionMethod") or prov.get("extraction_method") or "").strip().lower()
    if source == "external_vision_gateway" or method in {"vision", "ocr"}:
        return None
    if prov.get("mmiVerification") != "anchored":
        return None
    return "mmi_local_verifier"


def _stable_canonical_id(prefix: str, *parts: str) -> str:
    h = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]
    return f"{prefix}_{h}"


def _build_canonical_projection_items(
    *,
    principal: Principal,
    artifact: ArtifactRecord,
    job_id: str,
    document: Document,
    outcome: dict[str, Any],
    blobs: QuarantineBlobStore | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
) -> tuple[list[CanonicalObservationV1], list[CanonicalEvidenceV1]]:
    """Deterministically build CanonicalObservationV1 and CanonicalEvidenceV1 records with confidentiality parity."""
    source_kind = "audio_video" if artifact.detected_format in AUDIO_VIDEO_FORMATS else "mmi_artifact"
    parser_version = document.parser_revision or "aiagent-multimodal/1.0.0"
    raw_ocr = document.metadata.get("ocr")
    ocr_meta: dict[str, Any] = raw_ocr if isinstance(raw_ocr, dict) else {}
    raw_qr = document.metadata.get("qualityReport")
    quality_report: dict[str, Any] = raw_qr if isinstance(raw_qr, dict) else {}
    quality_warnings = tuple(str(w) for w in (quality_report.get("warnings") or ()))
    now_iso = _now()
    confidential = bool(artifact.metadata_encrypted or (blobs is not None and blobs.encrypted_at_rest))
    can_seal = bool(blobs is not None and blobs.encrypted_at_rest)

    def _protect_obs_payload(
        obs_id: str, base_payload: dict[str, Any], secret_fields: dict[str, Any]
    ) -> dict[str, Any]:
        if not confidential:
            return {**base_payload, **secret_fields}
        out = dict(base_payload)
        out["redacted"] = True
        if can_seal and blobs is not None:
            out["confidentialityParity"] = "encrypted"
            out["keyVersion"] = blobs.active_key_id
            out["encryptedPayload"] = blobs.seal_json(
                principal.tenant_id, obs_id, secret_fields, purpose="canonical_observation"
            )
        else:
            out["confidentialityParity"] = "redacted_confidential"
        return out

    def _protect_ev_summary(ev_id: str, raw_summary: str, prov: dict[str, Any]) -> str:
        if not confidential:
            return raw_summary
        prov["metadataEncrypted"] = True
        if can_seal and blobs is not None:
            prov["confidentialityParity"] = "encrypted"
            prov["keyVersion"] = blobs.active_key_id
            prov["encryptedClaimSummary"] = blobs.seal_json(
                principal.tenant_id, ev_id, {"claimSummary": raw_summary}, purpose="canonical_evidence"
            )
            return "[ENCRYPTED_EXCERPT]"
        prov["confidentialityParity"] = "redacted_confidential"
        return "[REDACTED_CONFIDENTIAL]"

    observations: list[CanonicalObservationV1] = []
    evidence_items: list[CanonicalEvidenceV1] = []

    for idx, block in enumerate(document.blocks(), start=1):
        if block.extraction_method == "ocr":
            obs_type = "ocr_region"
        elif block.locator.kind == "media_time":
            obs_type = "audio_transcript"
        else:
            obs_type = "text_span"

        loc_dict = block.locator.to_dict()
        if obs_type == "ocr_region":
            if block.locator.normalized_bbox is not None:
                loc_dict["bbox"] = list(block.locator.normalized_bbox)
            if block.locator.source_width_px and block.locator.source_height_px:
                loc_dict["image_size"] = [block.locator.source_width_px, block.locator.source_height_px]
            if ocr_meta.get("transformId"):
                loc_dict["transform_id"] = ocr_meta["transformId"]
            if ocr_meta.get("transformMatrix"):
                loc_dict["transform_matrix"] = ocr_meta["transformMatrix"]
        elif block.locator.kind == "media_time":
            loc_dict["timestamp_ms"] = block.locator.start_ms
            loc_dict["segment_id"] = block.block_id
        elif block.locator.kind == "pdf":
            loc_dict["page"] = block.locator.page1

        if block.recognition_confidence_raw is not None:
            conf = max(0.0, min(1.0, float(block.recognition_confidence_raw) / 100.0))
        else:
            conf = 1.0 if block.extraction_method != "ocr" else 0.0

        flags = tuple(dict.fromkeys([*block.flags, *quality_warnings]))
        obs_id = _stable_canonical_id("obs", principal.tenant_id, job_id, "block", str(idx), block.block_id)
        obs_prov: dict[str, Any] = {
            "jobId": job_id,
            "format": artifact.detected_format,
            "buildDigest": document.build_digest,
            "metadataStripped": True,
        }
        if confidential:
            obs_prov["metadataEncrypted"] = True
            obs_prov["confidentialityParity"] = "encrypted" if can_seal else "redacted_confidential"
            if artifact.key_version:
                obs_prov["keyVersion"] = artifact.key_version
        obs = CanonicalObservationV1(
            observation_id=obs_id,
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            source_artifact_id=artifact.id,
            source_artifact_kind=source_kind,
            content_hash=artifact.content_sha256,
            parser_version=parser_version,
            observation_type=obs_type,
            payload_json=_protect_obs_payload(
                obs_id,
                {
                    "blockId": block.block_id,
                    "kind": block.kind,
                    "extractionMethod": block.extraction_method,
                },
                {"text": block.text[:2000]},
            ),
            locator_json=loc_dict,
            confidence=conf,
            quality_flags_json=flags,
            provenance_json=obs_prov,
            observed_at=now_iso,
            retention_until=artifact.retention_expires_at or artifact.expires_at,
            created_at=now_iso,
            task_id=task_id,
            run_id=run_id,
        )
        observations.append(obs)

        if obs_type == "ocr_region":
            # OCR regions are NEVER promoted to verified/anchored evidence.
            ev_status = "low_confidence" if (conf < 0.60 or "low_confidence" in flags) else "unverified"
            ev_id = _stable_canonical_id("evd", principal.tenant_id, job_id, "ocr", str(idx), block.block_id)
            ocr_ev_prov: dict[str, Any] = {
                "jobId": job_id,
                "extractionMethod": "ocr",
                "transformId": loc_dict.get("transform_id"),
                "transformMatrix": loc_dict.get("transform_matrix"),
            }
            summary = _protect_ev_summary(ev_id, block.text[:500], ocr_ev_prov)
            norm_val: dict[str, Any] = (
                {"extractionMethod": "ocr", "redacted": True}
                if confidential
                else {"text": block.text[:500], "extractionMethod": "ocr"}
            )
            ev = CanonicalEvidenceV1(
                evidence_id=ev_id,
                tenant_id=principal.tenant_id,
                owner_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                observation_id=obs_id,
                source_artifact_id=artifact.id,
                claim_key=f"ocr:{block.block_id}",
                claim_summary=summary,
                normalized_value_json=norm_val,
                verification_status=ev_status,
                confidence=conf,
                provenance_json=ocr_ev_prov,
                observed_at=now_iso,
                retention_until=artifact.retention_expires_at or artifact.expires_at,
                created_at=now_iso,
                task_id=task_id,
                run_id=run_id,
            )
            evidence_items.append(ev)

    for tidx, table in enumerate(document.tables(), start=1):
        obs_id = _stable_canonical_id("obs", principal.tenant_id, job_id, "table", str(tidx), table.table_id)
        obs = CanonicalObservationV1(
            observation_id=obs_id,
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            source_artifact_id=artifact.id,
            source_artifact_kind=source_kind,
            content_hash=artifact.content_sha256,
            parser_version=parser_version,
            observation_type="table",
            payload_json=_protect_obs_payload(
                obs_id,
                {
                    "tableId": table.table_id,
                    "rowCount": table.row_count,
                    "columnCount": table.column_count,
                },
                {"headers": list(table.headers)[:64]},
            ),
            locator_json=table.locator.to_dict(),
            confidence=1.0,
            quality_flags_json=tuple(table.warnings),
            provenance_json={
                "jobId": job_id,
                "format": artifact.detected_format,
                "buildDigest": document.build_digest,
                **(
                    {
                        "metadataEncrypted": True,
                        "confidentialityParity": "encrypted" if can_seal else "redacted_confidential",
                    }
                    if confidential
                    else {}
                ),
            },
            observed_at=now_iso,
            retention_until=artifact.retention_expires_at or artifact.expires_at,
            created_at=now_iso,
            task_id=task_id,
            run_id=run_id,
        )
        observations.append(obs)

    for cidx, cand in enumerate(outcome.get("candidates") or (), start=1):
        if not isinstance(cand, dict):
            continue
        field_key = str(cand.get("fieldKey") or f"candidate_{cidx}")
        extraction_method = str(cand.get("extractionMethod") or "native")
        conditions = tuple(str(x) for x in (cand.get("conditions") or ()))
        cand_prov = dict(cand.get("provenance") or {})
        raw_conf = cand.get("recognitionConfidenceRaw")
        if raw_conf is not None:
            conf = max(0.0, min(1.0, float(raw_conf) / 100.0))
        elif cand.get("verification") == "anchored":
            conf = 1.0
        else:
            conf = 0.5

        is_ocr = extraction_method == "ocr" or "ocr_unverified" in conditions
        is_vision = (
            extraction_method == "vision"
            or "vision_unverified" in conditions
            or cand_prov.get("source") == "external_vision_gateway"
        )
        # External vision and OCR outputs are NEVER auto-promoted to verified.
        if is_ocr or is_vision:
            ev_status = "low_confidence" if (conf < 0.60 or "low_confidence" in conditions) else "unverified"
        elif cand.get("verification") == "anchored":
            ev_status = "verified"
        else:
            ev_status = "unverified"

        obs_id = _stable_canonical_id("obs", principal.tenant_id, job_id, "cand", str(cidx), field_key)
        cand_loc = dict(cand.get("locator") or {})
        if is_ocr and ocr_meta.get("transformMatrix"):
            cand_loc["transform_matrix"] = ocr_meta["transformMatrix"]
        obs = CanonicalObservationV1(
            observation_id=obs_id,
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            source_artifact_id=artifact.id,
            source_artifact_kind=source_kind,
            content_hash=artifact.content_sha256,
            parser_version=parser_version,
            observation_type="claim_candidate",
            payload_json=_protect_obs_payload(
                obs_id,
                {
                    "fieldKey": field_key,
                    "valueState": cand.get("valueState"),
                    "extractionMethod": extraction_method,
                },
                {"rawText": cand.get("rawText")},
            ),
            locator_json=cand_loc,
            confidence=conf,
            quality_flags_json=conditions,
            provenance_json=cand_prov,
            observed_at=now_iso,
            retention_until=artifact.retention_expires_at or artifact.expires_at,
            created_at=now_iso,
            task_id=task_id,
            run_id=run_id,
        )
        observations.append(obs)

        ev_id = _stable_canonical_id("evd", principal.tenant_id, job_id, "cand", str(cidx), field_key)
        ev_prov = dict(cand_prov)
        ev_prov["jobId"] = job_id
        ev_prov["mmiVerification"] = cand.get("verification")
        if cand.get("verification") == "contradicted":
            ev_prov["contradicted"] = True
        raw_summary = str(cand.get("rawText") or field_key)[:500]
        summary = _protect_ev_summary(ev_id, raw_summary, ev_prov)
        norm_val = {"redacted": True} if confidential else dict(cand.get("normalized") or {})
        if confidential:
            ev_prov["normalizedRedacted"] = True
        ev = CanonicalEvidenceV1(
            evidence_id=ev_id,
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            observation_id=obs_id,
            source_artifact_id=artifact.id,
            claim_key=field_key,
            claim_summary=summary,
            normalized_value_json=norm_val,
            verification_status=ev_status,
            confidence=conf,
            provenance_json=ev_prov,
            observed_at=now_iso,
            retention_until=artifact.retention_expires_at or artifact.expires_at,
            created_at=now_iso,
            task_id=task_id,
            run_id=run_id,
        )
        evidence_items.append(ev)

    return observations, evidence_items


def project_parse_to_canonical_evidence(
    evidence_store: CanonicalEvidenceStore,
    *,
    principal: Principal,
    artifact: ArtifactRecord,
    job_id: str,
    document: Document,
    outcome: dict[str, Any],
    blobs: QuarantineBlobStore | None = None,
    conn: Any = None,
    task_id: str | None = None,
    run_id: str | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
) -> tuple[list[str], list[str]]:
    """Project committed MMI parse outputs into CanonicalEvidenceStore without duplicating raw bytes."""
    observations, evidence_items = _build_canonical_projection_items(
        principal=principal,
        artifact=artifact,
        job_id=job_id,
        document=document,
        outcome=outcome,
        blobs=blobs,
        task_id=task_id,
        run_id=run_id,
    )
    observation_ids: list[str] = []
    evidence_ids: list[str] = []
    for obs in observations:
        evidence_store.record_observation(
            obs,
            authority=EvidenceAuthorityScope(
                tenant_id=obs.tenant_id,
                owner_id=obs.owner_id,
                workspace_id=obs.workspace_id,
                source_artifact_id=obs.source_artifact_id,
                task_id=obs.task_id,
                run_id=obs.run_id,
                caller_role="multimodal_service",
            ),
            conn=conn,
        )
        observation_ids.append(obs.observation_id)
        if progress_callback is not None:
            progress_callback(len(observation_ids), len(evidence_ids))
    for ev in evidence_items:
        evidence_store.record_evidence(
            ev,
            authority=EvidenceAuthorityScope(
                tenant_id=ev.tenant_id,
                owner_id=ev.owner_id,
                workspace_id=ev.workspace_id,
                source_artifact_id=ev.source_artifact_id,
                task_id=ev.task_id,
                run_id=ev.run_id,
                caller_role="multimodal_service",
            ),
            verifier_authority=_local_projection_verifier_authority(ev),
            conn=conn,
        )
        evidence_ids.append(ev.evidence_id)
        if progress_callback is not None:
            progress_callback(len(observation_ids), len(evidence_ids))
    return observation_ids, evidence_ids
