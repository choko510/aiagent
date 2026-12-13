"""Canonical Artifact / Observation / Evidence contracts and store (SPEC-GAP-0068, EVD-001..EVD-017, R16-03/04).

Provides:
- CanonicalObservationV1: immutable, locator-anchored observation projected from an artifact without duplicating raw bytes.
- CanonicalEvidenceV1: claim-keyed evidence derived from a CanonicalObservationV1 with explicit verification status.
- EvidenceClaimEdgeV1: directed support/refutation/supersession/corroboration edges between evidence records.
- CanonicalProjectionStateV1: durable resumable projection state machine (pending/projecting/partial/completed/failed/revoked).
- CanonicalEvidenceStore: unified PostgreSQL (Database or psycopg Connection) and thread-safe in-memory store
  (in-memory strictly forbidden in production profile), enforcing tenant/owner/workspace/artifact/task/run authority,
  immutability, non-resurrection of revoked records, and verified-promotion guards.
"""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SOURCE_ARTIFACT_KINDS: Final[frozenset[str]] = frozenset(
    {
        "mmi_artifact",
        "generated_artifact",
        "web_extraction",
        "audio_video",
        "external_source",
        "tool_output",
        "connector_item",
    }
)

OBSERVATION_TYPES: Final[frozenset[str]] = frozenset(
    {
        "text_span",
        "table",
        "ocr_region",
        "audio_transcript",
        "video_keyframe",
        "claim_candidate",
        "structured_metric",
    }
)

VERIFICATION_STATUSES: Final[frozenset[str]] = frozenset(
    {
        "verified",
        "unverified",
        "low_confidence",
        "revoked",
        "superseded",
    }
)

CLAIM_RELATIONS: Final[frozenset[str]] = frozenset(
    {
        "supports",
        "refutes",
        "supersedes",
        "corroborates",
    }
)

PROJECTION_STATES: Final[frozenset[str]] = frozenset(
    {
        "pending",
        "projecting",
        "partial",
        "completed",
        "failed",
        "revoked",
    }
)

_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")


class EvidenceAuthorityError(PermissionError):
    """Raised when a caller violates tenant/owner/workspace/artifact/task/run or verifier authority."""


class EvidenceImmutabilityError(ValueError):
    """Raised when a mutation violates content_hash, source_artifact_id, revision, or revocation immutability."""


class EvidenceConfigurationError(RuntimeError):
    """Raised when CanonicalEvidenceStore is misconfigured (e.g. in-memory fallback attempted in production)."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return str(value.astimezone(UTC).isoformat().replace("+00:00", "Z"))
    return str(value)


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _clamp_confidence(value: float) -> float:
    fval = float(value)
    if fval < 0.0 or fval > 1.0:
        raise ValueError(f"confidence must be within 0.0..1.0, got {value!r}")
    return fval


def _validate_sha256(value: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError("content_hash must be 64 lowercase hex characters (SHA-256)")
    return value


def _validate_optional_id(name: str, value: str | None) -> None:
    if value is not None and (not isinstance(value, str) or not value or len(value) > 128):
        raise ValueError(f"{name} must be None or 1..128 characters")


def _ensure_json_obj(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, str):
        parsed = json.loads(value)
        return dict(parsed) if isinstance(parsed, Mapping) else {}
    if isinstance(value, Mapping):
        return dict(value)
    return {}


def _ensure_json_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        parsed = json.loads(value)
        return tuple(str(x) for x in parsed) if isinstance(parsed, list) else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(x) for x in value)
    return ()


EVIDENCE_CALLER_ROLES: Final[frozenset[str]] = frozenset(
    {
        "multimodal_service",
        "artifact_generation_service",
        "web_extraction",
        "camp_a_result_verifier",
        "result_verifier",
        "privacy_lifecycle",
        "admin_retention_worker",
    }
)

EVIDENCE_WRITE_ROLES: Final[frozenset[str]] = frozenset(
    {
        "multimodal_service",
        "artifact_generation_service",
        "web_extraction",
        "camp_a_result_verifier",
    }
)

TRUSTED_VERIFIER_AUTHORITIES: Final[frozenset[str]] = frozenset(
    {
        "camp_a:result_verifier",
        "multimodal:deterministic_anchor",
        "artifact_gen:inspector",
        "web_extraction:deterministic_anchor",
        "system:reanchor_verifier",
        "mmi_local_anchored",
        "mmi_local_verifier",
    }
)


def _is_trusted_verifier_authority(verifier_authority: str | None) -> bool:
    if not isinstance(verifier_authority, str):
        return False
    return verifier_authority.strip() in TRUSTED_VERIFIER_AUTHORITIES


@dataclass(frozen=True, slots=True)
class EvidenceAuthorityScope:
    """Explicit authority context enforced across CanonicalEvidenceStore operations (R17-05)."""

    tenant_id: str
    owner_id: str | None = None
    workspace_id: str | None = None
    source_artifact_id: str | None = None
    task_id: str | None = None
    run_id: str | None = None
    verifier_authority: str | None = None
    caller_role: str = "multimodal_service"
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise EvidenceAuthorityError("EvidenceAuthorityScope requires non-empty tenant_id")
        if self.caller_role not in EVIDENCE_CALLER_ROLES:
            raise EvidenceAuthorityError(f"unsupported evidence caller_role: {self.caller_role!r}")


@dataclass(frozen=True, slots=True)
class CanonicalObservationV1:
    observation_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    source_artifact_id: str
    source_artifact_kind: str
    content_hash: str
    parser_version: str
    observation_type: str
    payload_json: Mapping[str, Any] = field(default_factory=dict)
    locator_json: Mapping[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    quality_flags_json: tuple[str, ...] = ()
    provenance_json: Mapping[str, Any] = field(default_factory=dict)
    observed_at: str = field(default_factory=_utc_now)
    fetched_at: str | None = None
    published_at: str | None = None
    valid_until: str | None = None
    revision_number: int = 1
    superseded_by_id: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None
    retention_until: str | None = None
    access_authority: str = "owner_private"
    created_at: str = field(default_factory=_utc_now)
    task_id: str | None = None
    run_id: str | None = None

    def __post_init__(self) -> None:
        if not self.observation_id or len(self.observation_id) > 128:
            raise ValueError("observation_id must be 1..128 characters")
        if self.source_artifact_kind not in SOURCE_ARTIFACT_KINDS:
            raise ValueError(f"unsupported source_artifact_kind: {self.source_artifact_kind}")
        if self.observation_type not in OBSERVATION_TYPES:
            raise ValueError(f"unsupported observation_type: {self.observation_type}")
        _validate_sha256(self.content_hash)
        _clamp_confidence(self.confidence)
        if not self.parser_version or len(self.parser_version) > 128:
            raise ValueError("parser_version must be 1..128 characters")
        if self.revision_number < 1:
            raise ValueError("revision_number must be >= 1")
        _validate_optional_id("task_id", self.task_id)
        _validate_optional_id("run_id", self.run_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "observationId": self.observation_id,
            "tenantId": self.tenant_id,
            "ownerId": self.owner_id,
            "workspaceId": self.workspace_id,
            "sourceArtifactId": self.source_artifact_id,
            "sourceArtifactKind": self.source_artifact_kind,
            "contentHash": self.content_hash,
            "parserVersion": self.parser_version,
            "observationType": self.observation_type,
            "payload": dict(self.payload_json),
            "locator": dict(self.locator_json),
            "confidence": float(self.confidence),
            "qualityFlags": list(self.quality_flags_json),
            "provenance": dict(self.provenance_json),
            "observedAt": self.observed_at,
            "fetchedAt": self.fetched_at,
            "publishedAt": self.published_at,
            "validUntil": self.valid_until,
            "revisionNumber": self.revision_number,
            "supersededById": self.superseded_by_id,
            "revokedAt": self.revoked_at,
            "revocationReason": self.revocation_reason,
            "retentionUntil": self.retention_until,
            "accessAuthority": self.access_authority,
            "taskId": self.task_id,
            "runId": self.run_id,
            "createdAt": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> CanonicalObservationV1:
        return cls(
            observation_id=str(row["observation_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_id=str(row["owner_id"]),
            workspace_id=str(row["workspace_id"]),
            source_artifact_id=str(row["source_artifact_id"]),
            source_artifact_kind=str(row["source_artifact_kind"]),
            content_hash=str(row["content_hash"]),
            parser_version=str(row["parser_version"]),
            observation_type=str(row["observation_type"]),
            payload_json=_ensure_json_obj(row.get("payload_json")),
            locator_json=_ensure_json_obj(row.get("locator_json")),
            confidence=float(row.get("confidence", 0.0)),
            quality_flags_json=_ensure_json_list(row.get("quality_flags_json")),
            provenance_json=_ensure_json_obj(row.get("provenance_json")),
            observed_at=_iso(row.get("observed_at")) or _utc_now(),
            fetched_at=_iso(row.get("fetched_at")),
            published_at=_iso(row.get("published_at")),
            valid_until=_iso(row.get("valid_until")),
            revision_number=int(row.get("revision_number", 1)),
            superseded_by_id=str(row["superseded_by_id"]) if row.get("superseded_by_id") is not None else None,
            revoked_at=_iso(row.get("revoked_at")),
            revocation_reason=str(row["revocation_reason"]) if row.get("revocation_reason") is not None else None,
            retention_until=_iso(row.get("retention_until")),
            access_authority=str(row.get("access_authority", "owner_private")),
            created_at=_iso(row.get("created_at")) or _utc_now(),
            task_id=str(row["task_id"]) if row.get("task_id") is not None else None,
            run_id=str(row["run_id"]) if row.get("run_id") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class CanonicalEvidenceV1:
    evidence_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    observation_id: str
    source_artifact_id: str
    claim_key: str
    claim_summary: str = ""
    normalized_value_json: Mapping[str, Any] = field(default_factory=dict)
    verification_status: str = "unverified"
    confidence: float = 0.0
    provenance_json: Mapping[str, Any] = field(default_factory=dict)
    observed_at: str = field(default_factory=_utc_now)
    valid_until: str | None = None
    revision_number: int = 1
    superseded_by_id: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None
    retention_until: str | None = None
    access_authority: str = "owner_private"
    created_at: str = field(default_factory=_utc_now)
    task_id: str | None = None
    run_id: str | None = None

    def __post_init__(self) -> None:
        if not self.evidence_id or len(self.evidence_id) > 128:
            raise ValueError("evidence_id must be 1..128 characters")
        if not self.claim_key or len(self.claim_key) > 256:
            raise ValueError("claim_key must be 1..256 characters")
        if self.verification_status not in VERIFICATION_STATUSES:
            raise ValueError(f"unsupported verification_status: {self.verification_status}")
        _clamp_confidence(self.confidence)
        if self.revision_number < 1:
            raise ValueError("revision_number must be >= 1")
        if (self.verification_status == "revoked") != (self.revoked_at is not None):
            raise ValueError("revoked verification_status requires revoked_at (and vice versa)")
        if self.verification_status == "superseded" and not (
            isinstance(self.superseded_by_id, str) and self.superseded_by_id.strip()
        ):
            raise ValueError("superseded verification_status requires superseded_by_id")
        _validate_optional_id("task_id", self.task_id)
        _validate_optional_id("run_id", self.run_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidenceId": self.evidence_id,
            "tenantId": self.tenant_id,
            "ownerId": self.owner_id,
            "workspaceId": self.workspace_id,
            "observationId": self.observation_id,
            "sourceArtifactId": self.source_artifact_id,
            "claimKey": self.claim_key,
            "claimSummary": self.claim_summary,
            "normalizedValue": dict(self.normalized_value_json),
            "verificationStatus": self.verification_status,
            "confidence": float(self.confidence),
            "provenance": dict(self.provenance_json),
            "observedAt": self.observed_at,
            "validUntil": self.valid_until,
            "revisionNumber": self.revision_number,
            "supersededById": self.superseded_by_id,
            "revokedAt": self.revoked_at,
            "revocationReason": self.revocation_reason,
            "retentionUntil": self.retention_until,
            "accessAuthority": self.access_authority,
            "taskId": self.task_id,
            "runId": self.run_id,
            "createdAt": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> CanonicalEvidenceV1:
        return cls(
            evidence_id=str(row["evidence_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_id=str(row["owner_id"]),
            workspace_id=str(row["workspace_id"]),
            observation_id=str(row["observation_id"]),
            source_artifact_id=str(row["source_artifact_id"]),
            claim_key=str(row["claim_key"]),
            claim_summary=str(row.get("claim_summary", "")),
            normalized_value_json=_ensure_json_obj(row.get("normalized_value_json")),
            verification_status=str(row.get("verification_status", "unverified")),
            confidence=float(row.get("confidence", 0.0)),
            provenance_json=_ensure_json_obj(row.get("provenance_json")),
            observed_at=_iso(row.get("observed_at")) or _utc_now(),
            valid_until=_iso(row.get("valid_until")),
            revision_number=int(row.get("revision_number", 1)),
            superseded_by_id=str(row["superseded_by_id"]) if row.get("superseded_by_id") is not None else None,
            revoked_at=_iso(row.get("revoked_at")),
            revocation_reason=str(row["revocation_reason"]) if row.get("revocation_reason") is not None else None,
            retention_until=_iso(row.get("retention_until")),
            access_authority=str(row.get("access_authority", "owner_private")),
            created_at=_iso(row.get("created_at")) or _utc_now(),
            task_id=str(row["task_id"]) if row.get("task_id") is not None else None,
            run_id=str(row["run_id"]) if row.get("run_id") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class EvidenceClaimEdgeV1:
    edge_id: str
    tenant_id: str
    claim_key: str
    source_evidence_id: str
    target_evidence_id: str
    relation: str
    rationale: str = ""
    created_at: str = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not self.edge_id or len(self.edge_id) > 128:
            raise ValueError("edge_id must be 1..128 characters")
        if self.relation not in CLAIM_RELATIONS:
            raise ValueError(f"unsupported claim relation: {self.relation}")
        if self.source_evidence_id == self.target_evidence_id:
            raise ValueError("source_evidence_id and target_evidence_id must differ")

    def to_dict(self) -> dict[str, Any]:
        return {
            "edgeId": self.edge_id,
            "tenantId": self.tenant_id,
            "claimKey": self.claim_key,
            "sourceEvidenceId": self.source_evidence_id,
            "targetEvidenceId": self.target_evidence_id,
            "relation": self.relation,
            "rationale": self.rationale,
            "createdAt": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> EvidenceClaimEdgeV1:
        return cls(
            edge_id=str(row["edge_id"]),
            tenant_id=str(row["tenant_id"]),
            claim_key=str(row["claim_key"]),
            source_evidence_id=str(row["source_evidence_id"]),
            target_evidence_id=str(row["target_evidence_id"]),
            relation=str(row["relation"]),
            rationale=str(row.get("rationale", "")),
            created_at=_iso(row.get("created_at")) or _utc_now(),
        )


@dataclass(frozen=True, slots=True)
class CanonicalProjectionStateV1:
    """Durable resumable state machine for job -> canonical evidence projection (R16-03)."""

    tenant_id: str
    job_id: str
    owner_id: str
    workspace_id: str
    source_artifact_id: str
    state: str = "pending"
    lease_owner: str | None = None
    lease_epoch: int = 0
    expected_observation_count: int = 0
    written_observation_count: int = 0
    expected_evidence_count: int = 0
    written_evidence_count: int = 0
    last_error: str | None = None
    attempt_count: int = 0
    started_at: str | None = None
    completed_at: str | None = None
    updated_at: str = field(default_factory=_utc_now)
    created_at: str = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not self.job_id or len(self.job_id) > 128:
            raise ValueError("job_id must be 1..128 characters")
        if self.state not in PROJECTION_STATES:
            raise ValueError(f"unsupported projection state: {self.state}")
        if self.lease_epoch < 0 or self.attempt_count < 0:
            raise ValueError("lease_epoch and attempt_count must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenantId": self.tenant_id,
            "jobId": self.job_id,
            "ownerId": self.owner_id,
            "workspaceId": self.workspace_id,
            "sourceArtifactId": self.source_artifact_id,
            "state": self.state,
            "leaseOwner": self.lease_owner,
            "leaseEpoch": self.lease_epoch,
            "expectedObservationCount": self.expected_observation_count,
            "writtenObservationCount": self.written_observation_count,
            "expectedEvidenceCount": self.expected_evidence_count,
            "writtenEvidenceCount": self.written_evidence_count,
            "lastError": self.last_error,
            "attemptCount": self.attempt_count,
            "startedAt": self.started_at,
            "completedAt": self.completed_at,
            "updatedAt": self.updated_at,
            "createdAt": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> CanonicalProjectionStateV1:
        return cls(
            tenant_id=str(row["tenant_id"]),
            job_id=str(row["job_id"]),
            owner_id=str(row["owner_id"]),
            workspace_id=str(row["workspace_id"]),
            source_artifact_id=str(row["source_artifact_id"]),
            state=str(row["state"]),
            lease_owner=str(row["lease_owner"]) if row.get("lease_owner") is not None else None,
            lease_epoch=int(row.get("lease_epoch", 0)),
            expected_observation_count=int(row.get("expected_observation_count", 0)),
            written_observation_count=int(row.get("written_observation_count", 0)),
            expected_evidence_count=int(row.get("expected_evidence_count", 0)),
            written_evidence_count=int(row.get("written_evidence_count", 0)),
            last_error=str(row["last_error"]) if row.get("last_error") is not None else None,
            attempt_count=int(row.get("attempt_count", 0)),
            started_at=_iso(row.get("started_at")),
            completed_at=_iso(row.get("completed_at")),
            updated_at=_iso(row.get("updated_at")) or _utc_now(),
            created_at=_iso(row.get("created_at")) or _utc_now(),
        )


def _check_write_authority(
    record: CanonicalObservationV1 | CanonicalEvidenceV1,
    authority: EvidenceAuthorityScope | None,
) -> None:
    if authority is None:
        raise EvidenceAuthorityError("explicit EvidenceAuthorityScope is required for canonical evidence writes")
    if authority.revoked:
        raise EvidenceAuthorityError("revoked authority cannot write canonical evidence")
    if authority.caller_role not in EVIDENCE_WRITE_ROLES:
        raise EvidenceAuthorityError(
            f"caller_role {authority.caller_role!r} is not permitted to write canonical evidence"
        )
    if record.tenant_id != authority.tenant_id:
        raise EvidenceAuthorityError("tenant_id does not match caller authority")
    if not authority.owner_id or record.owner_id != authority.owner_id:
        raise EvidenceAuthorityError("owner_id does not match caller authority")
    if not authority.workspace_id or record.workspace_id != authority.workspace_id:
        raise EvidenceAuthorityError("workspace_id does not match caller authority")
    if authority.source_artifact_id is not None and record.source_artifact_id != authority.source_artifact_id:
        raise EvidenceAuthorityError("source_artifact_id does not match caller authority")
    if authority.task_id is not None and record.task_id != authority.task_id:
        raise EvidenceAuthorityError("task_id does not match caller authority")
    if authority.run_id is not None and record.run_id != authority.run_id:
        raise EvidenceAuthorityError("run_id does not match caller authority")


def _matches_scope(
    record: CanonicalObservationV1 | CanonicalEvidenceV1,
    *,
    owner_id: str | None = None,
    workspace_id: str | None = None,
    source_artifact_id: str | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
) -> bool:
    if owner_id is not None and record.owner_id != owner_id:
        return False
    if workspace_id is not None and record.workspace_id != workspace_id:
        return False
    if source_artifact_id is not None and record.source_artifact_id != source_artifact_id:
        return False
    if task_id is not None and record.task_id != task_id:
        return False
    return not (run_id is not None and record.run_id != run_id)


def _validate_observation_upsert(
    existing: CanonicalObservationV1,
    incoming: CanonicalObservationV1,
) -> None:
    if existing.owner_id != incoming.owner_id or existing.workspace_id != incoming.workspace_id:
        raise EvidenceAuthorityError("cross-owner or cross-workspace observation overwrite is forbidden")
    if existing.source_artifact_id != incoming.source_artifact_id:
        raise EvidenceImmutabilityError("source_artifact_id is immutable on existing observation")
    if existing.content_hash != incoming.content_hash:
        raise EvidenceImmutabilityError("content_hash is immutable on existing observation")
    if existing.task_id is not None and incoming.task_id != existing.task_id:
        raise EvidenceAuthorityError("task_id mismatch or stripping on existing observation")
    if existing.run_id is not None and incoming.run_id != existing.run_id:
        raise EvidenceAuthorityError("run_id mismatch or stripping on existing observation")
    if incoming.revision_number < existing.revision_number:
        raise EvidenceImmutabilityError(
            f"cannot overwrite observation revision {existing.revision_number} with older revision {incoming.revision_number}"
        )
    if existing.revoked_at is not None and incoming.revoked_at is None:
        raise EvidenceImmutabilityError("cannot resurrect revoked observation")


def _validate_evidence_upsert(
    existing: CanonicalEvidenceV1,
    incoming: CanonicalEvidenceV1,
    *,
    verifier_authority: str | None,
) -> None:
    if existing.owner_id != incoming.owner_id or existing.workspace_id != incoming.workspace_id:
        raise EvidenceAuthorityError("cross-owner or cross-workspace evidence overwrite is forbidden")
    if existing.source_artifact_id != incoming.source_artifact_id:
        raise EvidenceImmutabilityError("source_artifact_id is immutable on existing evidence")
    if existing.observation_id != incoming.observation_id:
        raise EvidenceImmutabilityError("observation_id is immutable on existing evidence")
    if existing.task_id is not None and incoming.task_id != existing.task_id:
        raise EvidenceAuthorityError("task_id mismatch or stripping on existing evidence")
    if existing.run_id is not None and incoming.run_id != existing.run_id:
        raise EvidenceAuthorityError("run_id mismatch or stripping on existing evidence")
    if incoming.revision_number < existing.revision_number:
        raise EvidenceImmutabilityError(
            f"cannot overwrite evidence revision {existing.revision_number} with older revision {incoming.revision_number}"
        )
    if existing.verification_status == "revoked" and incoming.verification_status != "revoked":
        raise EvidenceImmutabilityError("cannot resurrect or supersede revoked evidence")
    if incoming.verification_status == "verified" and not _is_trusted_verifier_authority(verifier_authority):
        raise EvidenceAuthorityError("writing or promoting evidence as verified requires explicit verifier_authority")


class CanonicalEvidenceStore:
    """Canonical Observation / Evidence / Claim-Edge / Projection store supporting PostgreSQL and in-memory execution."""

    def __init__(
        self,
        *,
        db: Any = None,
        conn: Any = None,
        profile: str | None = None,
        encryption_keys: Mapping[str, bytes] | None = None,
        active_key_id: str | None = None,
    ) -> None:
        if db is not None and conn is not None:
            raise ValueError("specify at most one of db or conn")
        eff_profile = (
            profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "production")
        ).strip().lower() or "production"
        if db is None and conn is None and eff_profile == "production":
            raise EvidenceConfigurationError(
                "CanonicalEvidenceStore forbids silent in-memory fallback in production profile; "
                "a PostgreSQL db or conn is required"
            )
        self._profile = eff_profile
        self._db = db
        self._conn = conn
        self._lock = threading.RLock()
        self._observations: dict[tuple[str, str], CanonicalObservationV1] = {}
        self._evidence: dict[tuple[str, str], CanonicalEvidenceV1] = {}
        self._edges: dict[tuple[str, str], EvidenceClaimEdgeV1] = {}
        self._projections: dict[tuple[str, str], CanonicalProjectionStateV1] = {}
        self._encryption_keys: dict[str, bytes] = {}
        self._active_key_id: str | None = None
        if encryption_keys:
            for kid, key in encryption_keys.items():
                if not isinstance(kid, str) or not kid.strip():
                    raise EvidenceConfigurationError("encryption key id must be non-empty")
                if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
                    raise EvidenceConfigurationError(f"encryption key {kid!r} must be 32 bytes for AES-256-GCM")
                self._encryption_keys[kid.strip()] = bytes(key)
            eff_kid = (
                active_key_id.strip()
                if isinstance(active_key_id, str) and active_key_id.strip()
                else next(iter(self._encryption_keys))
            )
            if eff_kid not in self._encryption_keys:
                raise EvidenceConfigurationError(f"active_key_id {eff_kid!r} not found in encryption_keys")
            self._active_key_id = eff_kid

    @property
    def encryption_enabled(self) -> bool:
        return bool(self._encryption_keys and self._active_key_id)

    def rotate_encryption_key(self, new_key_id: str, new_key: bytes) -> None:
        """Register a new active AES-256-GCM key while retaining prior keys for authorized decryption."""
        if not isinstance(new_key_id, str) or not new_key_id.strip():
            raise EvidenceConfigurationError("new_key_id must be non-empty")
        if not isinstance(new_key, (bytes, bytearray)) or len(new_key) != 32:
            raise EvidenceConfigurationError("new_key must be 32 bytes for AES-256-GCM")
        with self._lock:
            self._encryption_keys[new_key_id.strip()] = bytes(new_key)
            self._active_key_id = new_key_id.strip()

    def _should_encrypt_record(self, record: CanonicalObservationV1 | CanonicalEvidenceV1) -> bool:
        if not self.encryption_enabled:
            return False
        return not (record.access_authority == "public" and not record.provenance_json.get("encryptedSource"))

    def _seal_envelope(self, plaintext_obj: Mapping[str, Any], *, aad: bytes) -> dict[str, Any]:
        assert self._active_key_id is not None
        key = self._encryption_keys[self._active_key_id]
        nonce = os.urandom(12)
        raw = json.dumps(dict(plaintext_obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, raw, aad)
        return {
            "_enc": "aes-256-gcm-v1",
            "kid": self._active_key_id,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
        }

    def _open_envelope(self, stored: Mapping[str, Any], *, aad: bytes) -> dict[str, Any]:
        if stored.get("_enc") != "aes-256-gcm-v1":
            return dict(stored)
        kid = str(stored.get("kid") or "")
        key = self._encryption_keys.get(kid)
        if key is None:
            raise EvidenceAuthorityError(f"encryption key {kid!r} unavailable for authorized decryption")
        nonce = base64.b64decode(str(stored["nonce"]).encode("ascii"))
        ct = base64.b64decode(str(stored["ct"]).encode("ascii"))
        raw = AESGCM(key).decrypt(nonce, ct, aad)
        parsed = json.loads(raw.decode("utf-8"))
        return dict(parsed) if isinstance(parsed, dict) else {}

    def _obs_aad(self, obs: CanonicalObservationV1) -> bytes:
        return f"obs:{obs.tenant_id}:{obs.owner_id}:{obs.workspace_id}:{obs.observation_id}:{obs.source_artifact_id}".encode()

    def _ev_aad(self, ev: CanonicalEvidenceV1) -> bytes:
        return f"ev:{ev.tenant_id}:{ev.owner_id}:{ev.workspace_id}:{ev.evidence_id}:{ev.source_artifact_id}".encode()

    def _protect_observation(self, obs: CanonicalObservationV1) -> CanonicalObservationV1:
        if "_enc" in obs.payload_json:
            obs = replace(obs, payload_json={k: v for k, v in obs.payload_json.items() if k != "_enc"})
        if not self._should_encrypt_record(obs):
            return obs
        return replace(obs, payload_json=self._seal_envelope(obs.payload_json, aad=self._obs_aad(obs)))

    def _unprotect_observation(self, obs: CanonicalObservationV1) -> CanonicalObservationV1:
        if obs.payload_json.get("_enc") != "aes-256-gcm-v1":
            return obs
        return replace(obs, payload_json=self._open_envelope(obs.payload_json, aad=self._obs_aad(obs)))

    def _protect_evidence(self, ev: CanonicalEvidenceV1) -> CanonicalEvidenceV1:
        if "_enc" in ev.normalized_value_json:
            ev = replace(ev, normalized_value_json={k: v for k, v in ev.normalized_value_json.items() if k != "_enc"})
        if not self._should_encrypt_record(ev):
            return ev
        sealed = self._seal_envelope(
            {"claim_summary": ev.claim_summary, "normalized_value": dict(ev.normalized_value_json)},
            aad=self._ev_aad(ev),
        )
        return replace(ev, claim_summary="[ENCRYPTED]", normalized_value_json=sealed)

    def _unprotect_evidence(self, ev: CanonicalEvidenceV1) -> CanonicalEvidenceV1:
        if ev.normalized_value_json.get("_enc") != "aes-256-gcm-v1":
            return ev
        plain = self._open_envelope(ev.normalized_value_json, aad=self._ev_aad(ev))
        return replace(
            ev,
            claim_summary=str(plain.get("claim_summary", "")),
            normalized_value_json=dict(plain.get("normalized_value") or {}),
        )

    @property
    def is_postgres(self) -> bool:
        return self._db is not None or self._conn is not None

    @contextmanager
    def _pg(self, tenant_id: str, *, conn: Any = None) -> Iterator[Any]:
        if conn is not None:
            yield conn
            return
        if self._db is not None:
            with self._db.tx(tenant=tenant_id) as c:
                yield c
            return
        assert self._conn is not None
        with self._conn.transaction():
            self._conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
            yield self._conn

    # ------------------------------------------------------------- observations
    def record_observation(
        self,
        obs: CanonicalObservationV1,
        *,
        authority: EvidenceAuthorityScope | None = None,
        conn: Any = None,
    ) -> CanonicalObservationV1:
        _check_write_authority(obs, authority)
        stored_obs = self._protect_observation(obs)
        if not self.is_postgres and conn is None:
            with self._lock:
                existing = self._observations.get((obs.tenant_id, obs.observation_id))
                if existing is not None:
                    _validate_observation_upsert(existing, obs)
                self._observations[(obs.tenant_id, obs.observation_id)] = stored_obs
                return self._unprotect_observation(stored_obs)
        with self._pg(obs.tenant_id, conn=conn) as c:
            existing_row = c.execute(
                "SELECT * FROM agent.canonical_observations WHERE tenant_id=%s AND observation_id=%s FOR UPDATE",
                (obs.tenant_id, obs.observation_id),
            ).fetchone()
            if existing_row is not None:
                _validate_observation_upsert(CanonicalObservationV1.from_row(existing_row), obs)
            row = c.execute(
                """
                INSERT INTO agent.canonical_observations (
                    observation_id, tenant_id, owner_id, workspace_id,
                    source_artifact_id, source_artifact_kind, content_hash, parser_version,
                    observation_type, payload_json, locator_json, confidence,
                    quality_flags_json, provenance_json, observed_at, fetched_at,
                    published_at, valid_until, revision_number, superseded_by_id,
                    revoked_at, revocation_reason, retention_until, access_authority,
                    task_id, run_id, created_at
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s::jsonb, %s::jsonb, %s,
                    %s::jsonb, %s::jsonb, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s
                )
                ON CONFLICT (tenant_id, observation_id) DO UPDATE SET
                    payload_json = EXCLUDED.payload_json,
                    locator_json = EXCLUDED.locator_json,
                    confidence = EXCLUDED.confidence,
                    quality_flags_json = EXCLUDED.quality_flags_json,
                    provenance_json = EXCLUDED.provenance_json,
                    revision_number = EXCLUDED.revision_number,
                    superseded_by_id = EXCLUDED.superseded_by_id,
                    revoked_at = EXCLUDED.revoked_at,
                    revocation_reason = EXCLUDED.revocation_reason
                WHERE agent.canonical_observations.owner_id = EXCLUDED.owner_id
                  AND agent.canonical_observations.workspace_id = EXCLUDED.workspace_id
                  AND agent.canonical_observations.source_artifact_id = EXCLUDED.source_artifact_id
                  AND agent.canonical_observations.content_hash = EXCLUDED.content_hash
                  AND (
                      agent.canonical_observations.task_id IS NULL
                      OR agent.canonical_observations.task_id IS NOT DISTINCT FROM EXCLUDED.task_id
                  )
                  AND (
                      agent.canonical_observations.run_id IS NULL
                      OR agent.canonical_observations.run_id IS NOT DISTINCT FROM EXCLUDED.run_id
                  )
                  AND EXCLUDED.revision_number >= agent.canonical_observations.revision_number
                  AND (agent.canonical_observations.revoked_at IS NULL OR EXCLUDED.revoked_at IS NOT NULL)
                RETURNING *
                """,
                (
                    obs.observation_id,
                    obs.tenant_id,
                    obs.owner_id,
                    obs.workspace_id,
                    obs.source_artifact_id,
                    obs.source_artifact_kind,
                    obs.content_hash,
                    obs.parser_version,
                    obs.observation_type,
                    json.dumps(dict(stored_obs.payload_json), ensure_ascii=False),
                    json.dumps(dict(obs.locator_json), ensure_ascii=False),
                    float(obs.confidence),
                    json.dumps(list(obs.quality_flags_json), ensure_ascii=False),
                    json.dumps(dict(obs.provenance_json), ensure_ascii=False),
                    obs.observed_at,
                    obs.fetched_at,
                    obs.published_at,
                    obs.valid_until,
                    obs.revision_number,
                    obs.superseded_by_id,
                    obs.revoked_at,
                    obs.revocation_reason,
                    obs.retention_until,
                    obs.access_authority,
                    obs.task_id,
                    obs.run_id,
                    obs.created_at,
                ),
            ).fetchone()
            if row is None:
                raise EvidenceImmutabilityError("observation upsert rejected by immutability/authority guard")
            return self._unprotect_observation(CanonicalObservationV1.from_row(row))

    def _validate_decrypt_authority(
        self,
        tenant_id: str,
        authority: EvidenceAuthorityScope | None,
    ) -> None:
        if authority is None:
            raise EvidenceAuthorityError("decrypting confidential evidence requires an explicit EvidenceAuthorityScope")
        if authority.revoked:
            raise EvidenceAuthorityError("revoked authority cannot decrypt confidential evidence")
        if authority.tenant_id != tenant_id:
            raise EvidenceAuthorityError("tenant_id mismatch for evidence decryption")
        if authority.caller_role not in {
            "privacy_lifecycle",
            "admin_retention_worker",
            "result_verifier",
            "camp_a_result_verifier",
        }:
            raise EvidenceAuthorityError(
                f"caller_role {authority.caller_role!r} is not authorized to decrypt confidential evidence"
            )

    def get_observation(
        self,
        tenant_id: str,
        observation_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        source_artifact_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        authority: EvidenceAuthorityScope | None = None,
        decrypt: bool = False,
        conn: Any = None,
    ) -> CanonicalObservationV1 | None:
        if decrypt:
            self._validate_decrypt_authority(tenant_id, authority)
        if not self.is_postgres and conn is None:
            with self._lock:
                obs = self._observations.get((tenant_id, observation_id))
                if obs is None or not _matches_scope(
                    obs,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    source_artifact_id=source_artifact_id,
                    task_id=task_id,
                    run_id=run_id,
                ):
                    return None
                return self._unprotect_observation(obs) if (decrypt and self.encryption_enabled) else obs
        clauses = ["tenant_id=%s", "observation_id=%s"]
        params: list[Any] = [tenant_id, observation_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if source_artifact_id is not None:
            clauses.append("source_artifact_id=%s")
            params.append(source_artifact_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        sql = f"SELECT * FROM agent.canonical_observations WHERE {' AND '.join(clauses)}"
        with self._pg(tenant_id, conn=conn) as c:
            row = c.execute(sql, params).fetchone()
            if row is None:
                return None
            rec = CanonicalObservationV1.from_row(row)
            return self._unprotect_observation(rec) if (decrypt and self.encryption_enabled) else rec

    def list_observations_by_artifact(
        self,
        tenant_id: str,
        source_artifact_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        include_revoked: bool = False,
        conn: Any = None,
    ) -> list[CanonicalObservationV1]:
        if not self.is_postgres and conn is None:
            with self._lock:
                out = [
                    o
                    for (t, _), o in self._observations.items()
                    if t == tenant_id
                    and o.source_artifact_id == source_artifact_id
                    and _matches_scope(
                        o,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        task_id=task_id,
                        run_id=run_id,
                    )
                    and (include_revoked or o.revoked_at is None)
                ]
                out.sort(key=lambda o: (o.created_at, o.observation_id))
                return out
        clauses = ["tenant_id=%s", "source_artifact_id=%s"]
        params: list[Any] = [tenant_id, source_artifact_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        if not include_revoked:
            clauses.append("revoked_at IS NULL")
        sql = f"SELECT * FROM agent.canonical_observations WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, observation_id ASC"
        with self._pg(tenant_id, conn=conn) as c:
            return [CanonicalObservationV1.from_row(r) for r in c.execute(sql, params).fetchall()]

    # ----------------------------------------------------------------- evidence
    def record_evidence(
        self,
        ev: CanonicalEvidenceV1,
        *,
        authority: EvidenceAuthorityScope | None = None,
        verifier_authority: str | None = None,
        conn: Any = None,
    ) -> CanonicalEvidenceV1:
        _check_write_authority(ev, authority)
        eff_verifier = verifier_authority or (authority.verifier_authority if authority is not None else None)
        if ev.verification_status == "verified" and not _is_trusted_verifier_authority(eff_verifier):
            raise EvidenceAuthorityError("writing verified evidence requires explicit non-empty verifier_authority")

        stored_ev = self._protect_evidence(ev)
        if not self.is_postgres and conn is None:
            with self._lock:
                obs = self._observations.get((ev.tenant_id, ev.observation_id))
                if obs is None:
                    raise KeyError(f"observation_id {ev.observation_id!r} not found in tenant {ev.tenant_id!r}")
                if (
                    obs.owner_id != ev.owner_id
                    or obs.workspace_id != ev.workspace_id
                    or obs.source_artifact_id != ev.source_artifact_id
                ):
                    raise EvidenceAuthorityError(
                        "evidence owner/workspace/source_artifact_id must match parent observation"
                    )
                existing = self._evidence.get((ev.tenant_id, ev.evidence_id))
                if existing is not None:
                    _validate_evidence_upsert(existing, ev, verifier_authority=eff_verifier)
                self._evidence[(ev.tenant_id, ev.evidence_id)] = stored_ev
                return self._unprotect_evidence(stored_ev)
        with self._pg(ev.tenant_id, conn=conn) as c:
            obs_row = c.execute(
                "SELECT owner_id, workspace_id, source_artifact_id FROM agent.canonical_observations"
                " WHERE tenant_id=%s AND observation_id=%s",
                (ev.tenant_id, ev.observation_id),
            ).fetchone()
            if obs_row is None:
                raise KeyError(f"observation_id {ev.observation_id!r} not found in tenant {ev.tenant_id!r}")
            if (
                str(obs_row["owner_id"]) != ev.owner_id
                or str(obs_row["workspace_id"]) != ev.workspace_id
                or str(obs_row["source_artifact_id"]) != ev.source_artifact_id
            ):
                raise EvidenceAuthorityError(
                    "evidence owner/workspace/source_artifact_id must match parent observation"
                )
            existing_row = c.execute(
                "SELECT * FROM agent.canonical_evidence WHERE tenant_id=%s AND evidence_id=%s FOR UPDATE",
                (ev.tenant_id, ev.evidence_id),
            ).fetchone()
            if existing_row is not None:
                _validate_evidence_upsert(
                    CanonicalEvidenceV1.from_row(existing_row),
                    ev,
                    verifier_authority=eff_verifier,
                )
            row = c.execute(
                """
                INSERT INTO agent.canonical_evidence (
                    evidence_id, tenant_id, owner_id, workspace_id,
                    observation_id, source_artifact_id, claim_key, claim_summary,
                    normalized_value_json, verification_status, confidence, provenance_json,
                    observed_at, valid_until, revision_number, superseded_by_id,
                    revoked_at, revocation_reason, retention_until, access_authority,
                    task_id, run_id, created_at
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s::jsonb, %s, %s, %s::jsonb,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s
                )
                ON CONFLICT (tenant_id, evidence_id) DO UPDATE SET
                    claim_summary = EXCLUDED.claim_summary,
                    normalized_value_json = EXCLUDED.normalized_value_json,
                    verification_status = EXCLUDED.verification_status,
                    confidence = EXCLUDED.confidence,
                    provenance_json = EXCLUDED.provenance_json,
                    revision_number = EXCLUDED.revision_number,
                    superseded_by_id = EXCLUDED.superseded_by_id,
                    revoked_at = EXCLUDED.revoked_at,
                    revocation_reason = EXCLUDED.revocation_reason
                WHERE agent.canonical_evidence.owner_id = EXCLUDED.owner_id
                  AND agent.canonical_evidence.workspace_id = EXCLUDED.workspace_id
                  AND agent.canonical_evidence.source_artifact_id = EXCLUDED.source_artifact_id
                  AND agent.canonical_evidence.observation_id = EXCLUDED.observation_id
                  AND (
                      agent.canonical_evidence.task_id IS NULL
                      OR agent.canonical_evidence.task_id IS NOT DISTINCT FROM EXCLUDED.task_id
                  )
                  AND (
                      agent.canonical_evidence.run_id IS NULL
                      OR agent.canonical_evidence.run_id IS NOT DISTINCT FROM EXCLUDED.run_id
                  )
                  AND EXCLUDED.revision_number >= agent.canonical_evidence.revision_number
                  AND agent.canonical_evidence.verification_status <> 'revoked'
                RETURNING *
                """,
                (
                    ev.evidence_id,
                    ev.tenant_id,
                    ev.owner_id,
                    ev.workspace_id,
                    ev.observation_id,
                    ev.source_artifact_id,
                    ev.claim_key,
                    stored_ev.claim_summary,
                    json.dumps(dict(stored_ev.normalized_value_json), ensure_ascii=False),
                    ev.verification_status,
                    float(ev.confidence),
                    json.dumps(dict(ev.provenance_json), ensure_ascii=False),
                    ev.observed_at,
                    ev.valid_until,
                    ev.revision_number,
                    ev.superseded_by_id,
                    ev.revoked_at,
                    ev.revocation_reason,
                    ev.retention_until,
                    ev.access_authority,
                    ev.task_id,
                    ev.run_id,
                    ev.created_at,
                ),
            ).fetchone()
            if row is None:
                raise EvidenceImmutabilityError("evidence upsert rejected by immutability/authority guard")
            return self._unprotect_evidence(CanonicalEvidenceV1.from_row(row))

    def project_observation_and_evidence(
        self,
        obs: CanonicalObservationV1,
        evidence_items: CanonicalEvidenceV1 | Sequence[CanonicalEvidenceV1],
        *,
        authority: EvidenceAuthorityScope | None = None,
        verifier_authority: str | None = None,
        conn: Any = None,
    ) -> tuple[CanonicalObservationV1, tuple[CanonicalEvidenceV1, ...]]:
        """Atomically persist one CanonicalObservationV1 and its CanonicalEvidenceV1 records in a single TX."""
        items: tuple[CanonicalEvidenceV1, ...] = (
            (evidence_items,) if isinstance(evidence_items, CanonicalEvidenceV1) else tuple(evidence_items)
        )
        for ev in items:
            if ev.observation_id != obs.observation_id:
                raise EvidenceImmutabilityError(
                    f"evidence {ev.evidence_id!r} observation_id {ev.observation_id!r} does not match {obs.observation_id!r}"
                )
        if not self.is_postgres and conn is None:
            with self._lock:
                obs_snap = dict(self._observations)
                ev_snap = dict(self._evidence)
                try:
                    saved_obs = self.record_observation(obs, authority=authority)
                    saved_evs = tuple(
                        self.record_evidence(ev, authority=authority, verifier_authority=verifier_authority)
                        for ev in items
                    )
                except Exception:
                    self._observations = obs_snap
                    self._evidence = ev_snap
                    raise
                return saved_obs, saved_evs
        with self._pg(obs.tenant_id, conn=conn) as c:
            saved_obs = self.record_observation(obs, authority=authority, conn=c)
            saved_evs = tuple(
                self.record_evidence(ev, authority=authority, verifier_authority=verifier_authority, conn=c)
                for ev in items
            )
            return saved_obs, saved_evs

    def get_evidence(
        self,
        tenant_id: str,
        evidence_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        source_artifact_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        authority: EvidenceAuthorityScope | None = None,
        decrypt: bool = False,
        conn: Any = None,
    ) -> CanonicalEvidenceV1 | None:
        if decrypt:
            self._validate_decrypt_authority(tenant_id, authority)
        if not self.is_postgres and conn is None:
            with self._lock:
                ev = self._evidence.get((tenant_id, evidence_id))
                if ev is None or not _matches_scope(
                    ev,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    source_artifact_id=source_artifact_id,
                    task_id=task_id,
                    run_id=run_id,
                ):
                    return None
                return self._unprotect_evidence(ev) if (decrypt and self.encryption_enabled) else ev
        clauses = ["tenant_id=%s", "evidence_id=%s"]
        params: list[Any] = [tenant_id, evidence_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if source_artifact_id is not None:
            clauses.append("source_artifact_id=%s")
            params.append(source_artifact_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        sql = f"SELECT * FROM agent.canonical_evidence WHERE {' AND '.join(clauses)}"
        with self._pg(tenant_id, conn=conn) as c:
            row = c.execute(sql, params).fetchone()
            if row is None:
                return None
            rec = CanonicalEvidenceV1.from_row(row)
            return self._unprotect_evidence(rec) if (decrypt and self.encryption_enabled) else rec

    def query_evidence_by_artifact(
        self,
        tenant_id: str,
        source_artifact_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        include_revoked: bool = False,
        include_superseded: bool = True,
        conn: Any = None,
    ) -> list[CanonicalEvidenceV1]:
        if not self.is_postgres and conn is None:
            with self._lock:
                out = [
                    e
                    for (t, _), e in self._evidence.items()
                    if t == tenant_id
                    and e.source_artifact_id == source_artifact_id
                    and _matches_scope(
                        e,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        task_id=task_id,
                        run_id=run_id,
                    )
                    and (include_revoked or e.verification_status != "revoked")
                    and (include_superseded or e.verification_status != "superseded")
                ]
                out.sort(key=lambda e: (e.created_at, e.evidence_id))
                return out
        clauses = ["tenant_id=%s", "source_artifact_id=%s"]
        params: list[Any] = [tenant_id, source_artifact_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        if not include_revoked:
            clauses.append("verification_status <> 'revoked'")
        if not include_superseded:
            clauses.append("verification_status <> 'superseded'")
        sql = f"SELECT * FROM agent.canonical_evidence WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, evidence_id ASC"
        with self._pg(tenant_id, conn=conn) as c:
            return [CanonicalEvidenceV1.from_row(r) for r in c.execute(sql, params).fetchall()]

    def query_evidence_by_claim(
        self,
        tenant_id: str,
        claim_key: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        source_artifact_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        include_revoked: bool = False,
        include_superseded: bool = True,
        conn: Any = None,
    ) -> list[CanonicalEvidenceV1]:
        if not self.is_postgres and conn is None:
            with self._lock:
                out = [
                    e
                    for (t, _), e in self._evidence.items()
                    if t == tenant_id
                    and e.claim_key == claim_key
                    and _matches_scope(
                        e,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        source_artifact_id=source_artifact_id,
                        task_id=task_id,
                        run_id=run_id,
                    )
                    and (include_revoked or e.verification_status != "revoked")
                    and (include_superseded or e.verification_status != "superseded")
                ]
                out.sort(key=lambda e: (e.created_at, e.evidence_id))
                return out
        clauses = ["tenant_id=%s", "claim_key=%s"]
        params: list[Any] = [tenant_id, claim_key]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if source_artifact_id is not None:
            clauses.append("source_artifact_id=%s")
            params.append(source_artifact_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        if not include_revoked:
            clauses.append("verification_status <> 'revoked'")
        if not include_superseded:
            clauses.append("verification_status <> 'superseded'")
        sql = f"SELECT * FROM agent.canonical_evidence WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, evidence_id ASC"
        with self._pg(tenant_id, conn=conn) as c:
            return [CanonicalEvidenceV1.from_row(r) for r in c.execute(sql, params).fetchall()]

    # -------------------------------------------------------- claim relations
    def _validate_edge_endpoints(
        self,
        source: CanonicalEvidenceV1,
        target: CanonicalEvidenceV1,
        *,
        owner_id: str | None,
        workspace_id: str | None,
        task_id: str | None,
        run_id: str | None,
    ) -> None:
        if source.tenant_id != target.tenant_id:
            raise EvidenceAuthorityError("claim edge endpoints must belong to the same tenant")
        if source.workspace_id != target.workspace_id:
            raise EvidenceAuthorityError("claim edge endpoints must belong to the same workspace")
        if source.owner_id != target.owner_id and (
            source.access_authority == "owner_private" or target.access_authority == "owner_private"
        ):
            raise EvidenceAuthorityError("cannot link owner_private evidence across different owners")
        for endpoint in (source, target):
            if owner_id is not None and endpoint.owner_id != owner_id and endpoint.access_authority == "owner_private":
                raise EvidenceAuthorityError("caller is not authorized to link evidence owned by another user")
            if workspace_id is not None and endpoint.workspace_id != workspace_id:
                raise EvidenceAuthorityError("claim edge endpoint is outside caller workspace_id")
            if task_id is not None and endpoint.task_id != task_id:
                raise EvidenceAuthorityError("claim edge endpoint is outside caller task_id")
            if run_id is not None and endpoint.run_id != run_id:
                raise EvidenceAuthorityError("claim edge endpoint is outside caller run_id")
        if source.verification_status == "revoked" or target.verification_status == "revoked":
            raise EvidenceImmutabilityError("cannot create claim relation edge involving revoked evidence")

    def link_claim_relation(
        self,
        tenant_id: str,
        *,
        claim_key: str,
        source_evidence_id: str,
        target_evidence_id: str,
        relation: str,
        rationale: str = "",
        edge_id: str | None = None,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        conn: Any = None,
    ) -> EvidenceClaimEdgeV1:
        edge = EvidenceClaimEdgeV1(
            edge_id=edge_id or _new_id("edge"),
            tenant_id=tenant_id,
            claim_key=claim_key,
            source_evidence_id=source_evidence_id,
            target_evidence_id=target_evidence_id,
            relation=relation,
            rationale=rationale,
        )
        if not self.is_postgres and conn is None:
            with self._lock:
                source = self._evidence.get((tenant_id, source_evidence_id))
                if source is None:
                    raise KeyError(f"source_evidence_id {source_evidence_id!r} not found")
                target = self._evidence.get((tenant_id, target_evidence_id))
                if target is None:
                    raise KeyError(f"target_evidence_id {target_evidence_id!r} not found")
                self._validate_edge_endpoints(
                    source,
                    target,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    task_id=task_id,
                    run_id=run_id,
                )
                self._edges[(tenant_id, edge.edge_id)] = edge
                if relation == "supersedes" and target.verification_status != "revoked":
                    self._evidence[(tenant_id, target_evidence_id)] = replace(
                        target,
                        verification_status="superseded",
                        superseded_by_id=source_evidence_id,
                    )
                return edge
        with self._pg(tenant_id, conn=conn) as c:
            src_row = c.execute(
                "SELECT * FROM agent.canonical_evidence WHERE tenant_id=%s AND evidence_id=%s FOR UPDATE",
                (tenant_id, source_evidence_id),
            ).fetchone()
            if src_row is None:
                raise KeyError(f"source_evidence_id {source_evidence_id!r} not found")
            tgt_row = c.execute(
                "SELECT * FROM agent.canonical_evidence WHERE tenant_id=%s AND evidence_id=%s FOR UPDATE",
                (tenant_id, target_evidence_id),
            ).fetchone()
            if tgt_row is None:
                raise KeyError(f"target_evidence_id {target_evidence_id!r} not found")
            self._validate_edge_endpoints(
                CanonicalEvidenceV1.from_row(src_row),
                CanonicalEvidenceV1.from_row(tgt_row),
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
            )
            row = c.execute(
                """
                INSERT INTO agent.canonical_evidence_claim_edges (
                    edge_id, tenant_id, claim_key, source_evidence_id,
                    target_evidence_id, relation, rationale, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    edge.edge_id,
                    edge.tenant_id,
                    edge.claim_key,
                    edge.source_evidence_id,
                    edge.target_evidence_id,
                    edge.relation,
                    edge.rationale,
                    edge.created_at,
                ),
            ).fetchone()
            if relation == "supersedes":
                c.execute(
                    """
                    UPDATE agent.canonical_evidence
                    SET verification_status = 'superseded', superseded_by_id = %s
                    WHERE tenant_id = %s AND evidence_id = %s AND verification_status <> 'revoked'
                    """,
                    (source_evidence_id, tenant_id, target_evidence_id),
                )
            return EvidenceClaimEdgeV1.from_row(row) if row is not None else edge

    def list_claim_edges(
        self,
        tenant_id: str,
        *,
        claim_key: str | None = None,
        evidence_id: str | None = None,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        conn: Any = None,
    ) -> list[EvidenceClaimEdgeV1]:
        if not self.is_postgres and conn is None:
            with self._lock:
                out: list[EvidenceClaimEdgeV1] = []
                for (t, _), ed in self._edges.items():
                    if t != tenant_id:
                        continue
                    if claim_key is not None and ed.claim_key != claim_key:
                        continue
                    if evidence_id is not None and evidence_id not in (ed.source_evidence_id, ed.target_evidence_id):
                        continue
                    if owner_id is not None or workspace_id is not None:
                        src = self._evidence.get((tenant_id, ed.source_evidence_id))
                        tgt = self._evidence.get((tenant_id, ed.target_evidence_id))
                        if src is None or tgt is None:
                            continue
                        if not (
                            _matches_scope(src, owner_id=owner_id, workspace_id=workspace_id)
                            and _matches_scope(tgt, owner_id=owner_id, workspace_id=workspace_id)
                        ):
                            continue
                    out.append(ed)
                out.sort(key=lambda e: (e.created_at, e.edge_id))
                return out
        clauses = ["e.tenant_id=%s"]
        params: list[Any] = [tenant_id]
        if claim_key is not None:
            clauses.append("e.claim_key=%s")
            params.append(claim_key)
        if evidence_id is not None:
            clauses.append("(e.source_evidence_id=%s OR e.target_evidence_id=%s)")
            params.extend([evidence_id, evidence_id])
        join_sql = ""
        if owner_id is not None or workspace_id is not None:
            join_sql = (
                " JOIN agent.canonical_evidence s ON s.tenant_id=e.tenant_id AND s.evidence_id=e.source_evidence_id"
                " JOIN agent.canonical_evidence t ON t.tenant_id=e.tenant_id AND t.evidence_id=e.target_evidence_id"
            )
            if owner_id is not None:
                clauses.append("s.owner_id=%s AND t.owner_id=%s")
                params.extend([owner_id, owner_id])
            if workspace_id is not None:
                clauses.append("s.workspace_id=%s AND t.workspace_id=%s")
                params.extend([workspace_id, workspace_id])
        sql = (
            f"SELECT e.* FROM agent.canonical_evidence_claim_edges e{join_sql}"
            f" WHERE {' AND '.join(clauses)} ORDER BY e.created_at ASC, e.edge_id ASC"
        )
        with self._pg(tenant_id, conn=conn) as c:
            return [EvidenceClaimEdgeV1.from_row(r) for r in c.execute(sql, params).fetchall()]

    # --------------------------------------------------------- contradictions
    def detect_contradictions(
        self,
        tenant_id: str,
        *,
        claim_key: str | None = None,
        source_artifact_id: str | None = None,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        can_decrypt: bool = False,
        include_expired: bool = False,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Detect explicit refutations and normalized value conflicts among active evidence records."""
        if claim_key is not None:
            items = self.query_evidence_by_claim(
                tenant_id,
                claim_key,
                owner_id=owner_id,
                workspace_id=workspace_id,
                source_artifact_id=source_artifact_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
                include_superseded=False,
            )
        elif source_artifact_id is not None:
            items = self.query_evidence_by_artifact(
                tenant_id,
                source_artifact_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
                include_superseded=False,
            )
        else:
            items = self._list_all_evidence(
                tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
            )

        cur_now = now or datetime.now(UTC)
        active: list[CanonicalEvidenceV1] = []
        obs_cache: dict[str, CanonicalObservationV1 | None] = {}
        for raw_ev in items:
            if raw_ev.verification_status in {"revoked", "superseded"} or raw_ev.revoked_at is not None:
                continue
            if not include_expired:
                valid_dt = _parse_iso_utc(raw_ev.valid_until)
                if valid_dt is not None and valid_dt < cur_now:
                    continue
                ret_dt = _parse_iso_utc(raw_ev.retention_until)
                if ret_dt is not None and ret_dt < cur_now:
                    continue
            if raw_ev.observation_id not in obs_cache:
                obs_cache[raw_ev.observation_id] = self.get_observation(
                    tenant_id,
                    raw_ev.observation_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                )
            obs = obs_cache[raw_ev.observation_id]
            if obs is not None:
                if obs.revoked_at is not None:
                    continue
                if not include_expired:
                    obs_ret_dt = _parse_iso_utc(obs.retention_until)
                    if obs_ret_dt is not None and obs_ret_dt < cur_now:
                        continue
            active.append(raw_ev)

        active_by_id = {e.evidence_id: e for e in active}
        by_claim: dict[str, list[CanonicalEvidenceV1]] = {}
        for raw_ev in active:
            is_encrypted = raw_ev.normalized_value_json.get("_enc") == "aes-256-gcm-v1"
            if is_encrypted:
                if self.encryption_enabled and can_decrypt:
                    ev = self._unprotect_evidence(raw_ev)
                else:
                    # Redact confidential encrypted payloads when caller lacks decrypt authority
                    ev = replace(raw_ev, claim_summary="[ENCRYPTED]", normalized_value_json={})
            else:
                ev = raw_ev
            by_claim.setdefault(ev.claim_key, []).append(ev)

        edges = self.list_claim_edges(
            tenant_id,
            claim_key=claim_key,
            owner_id=owner_id,
            workspace_id=workspace_id,
        )
        contradictions: list[dict[str, Any]] = []

        for ckey, group in sorted(by_claim.items()):
            group_ids = {e.evidence_id for e in group}
            refute_edges = [
                ed
                for ed in edges
                if ed.relation == "refutes"
                and ed.claim_key == ckey
                and ed.source_evidence_id in active_by_id
                and ed.target_evidence_id in active_by_id
            ]
            support_edges = [
                ed
                for ed in edges
                if ed.relation in {"supports", "corroborates"}
                and ed.claim_key == ckey
                and ed.source_evidence_id in active_by_id
                and ed.target_evidence_id in active_by_id
            ]
            if refute_edges:
                involved = sorted(
                    {ed.source_evidence_id for ed in refute_edges} | {ed.target_evidence_id for ed in refute_edges}
                )
                contradictions.append(
                    {
                        "claimKey": ckey,
                        "kind": "explicit_refutation",
                        "evidenceIds": involved,
                        "refutingIds": sorted({ed.source_evidence_id for ed in refute_edges}),
                        "refutedIds": sorted({ed.target_evidence_id for ed in refute_edges}),
                        "supportingIds": sorted({ed.source_evidence_id for ed in support_edges}),
                        "edges": [ed.to_dict() for ed in refute_edges],
                    }
                )

            distinct_values: dict[str, list[str]] = {}
            for ev in group:
                if not ev.normalized_value_json:
                    continue
                canonical_val = json.dumps(dict(ev.normalized_value_json), sort_keys=True, ensure_ascii=False)
                distinct_values.setdefault(canonical_val, []).append(ev.evidence_id)
            if len(distinct_values) > 1:
                contradictions.append(
                    {
                        "claimKey": ckey,
                        "kind": "value_conflict",
                        "evidenceIds": sorted(group_ids),
                        "distinctValues": [json.loads(v) for v in sorted(distinct_values)],
                        "evidenceByValue": {k: sorted(v) for k, v in sorted(distinct_values.items())},
                        "supportingIds": sorted({ed.source_evidence_id for ed in support_edges}),
                        "refutingIds": sorted({ed.source_evidence_id for ed in refute_edges}),
                    }
                )

        return contradictions

    def _list_all_evidence(
        self,
        tenant_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        include_revoked: bool = False,
    ) -> list[CanonicalEvidenceV1]:
        if not self.is_postgres:
            with self._lock:
                out = [
                    e
                    for (t, _), e in self._evidence.items()
                    if t == tenant_id
                    and _matches_scope(
                        e,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        task_id=task_id,
                        run_id=run_id,
                    )
                    and (include_revoked or e.verification_status != "revoked")
                ]
                out.sort(key=lambda e: (e.created_at, e.evidence_id))
                return out
        clauses = ["tenant_id=%s"]
        params: list[Any] = [tenant_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        if task_id is not None:
            clauses.append("task_id=%s")
            params.append(task_id)
        if run_id is not None:
            clauses.append("run_id=%s")
            params.append(run_id)
        if not include_revoked:
            clauses.append("verification_status <> 'revoked'")
        with self._pg(tenant_id) as c:
            rows = c.execute(
                f"SELECT * FROM agent.canonical_evidence WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, evidence_id ASC",
                params,
            ).fetchall()
            return [CanonicalEvidenceV1.from_row(r) for r in rows]

    # ------------------------------------------------------------ revocation
    def revoke_evidence(
        self,
        tenant_id: str,
        *,
        evidence_id: str | None = None,
        source_artifact_id: str | None = None,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        reason: str = "owner_revoked",
        conn: Any = None,
    ) -> int:
        if evidence_id is None and source_artifact_id is None:
            raise ValueError("revoke_evidence requires evidence_id or source_artifact_id")
        now = _utc_now()
        if not self.is_postgres and conn is None:
            with self._lock:
                if evidence_id is not None:
                    target = self._evidence.get((tenant_id, evidence_id))
                    if target is not None and not _matches_scope(
                        target,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        source_artifact_id=source_artifact_id,
                        task_id=task_id,
                        run_id=run_id,
                    ):
                        raise EvidenceAuthorityError("caller is not authorized to revoke target evidence")
                count = 0
                for key, ev in list(self._evidence.items()):
                    if key[0] != tenant_id:
                        continue
                    if evidence_id is not None and ev.evidence_id != evidence_id:
                        continue
                    if source_artifact_id is not None and ev.source_artifact_id != source_artifact_id:
                        continue
                    if not _matches_scope(
                        ev,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        task_id=task_id,
                        run_id=run_id,
                    ):
                        continue
                    if ev.verification_status != "revoked":
                        self._evidence[key] = replace(
                            ev,
                            verification_status="revoked",
                            revoked_at=now,
                            revocation_reason=reason,
                        )
                        count += 1
                if source_artifact_id is not None:
                    for okey, obs in list(self._observations.items()):
                        if (
                            okey[0] == tenant_id
                            and obs.source_artifact_id == source_artifact_id
                            and _matches_scope(
                                obs,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                task_id=task_id,
                                run_id=run_id,
                            )
                            and obs.revoked_at is None
                        ):
                            self._observations[okey] = replace(obs, revoked_at=now, revocation_reason=reason)
                    for pkey, proj in list(self._projections.items()):
                        if (
                            pkey[0] == tenant_id
                            and proj.source_artifact_id == source_artifact_id
                            and (owner_id is None or proj.owner_id == owner_id)
                            and (workspace_id is None or proj.workspace_id == workspace_id)
                            and proj.state != "revoked"
                        ):
                            self._projections[pkey] = replace(
                                proj,
                                state="revoked",
                                last_error=reason,
                                updated_at=now,
                            )
                return count
        with self._pg(tenant_id, conn=conn) as c:
            if evidence_id is not None and (
                owner_id is not None or workspace_id is not None or task_id is not None or run_id is not None
            ):
                existing = c.execute(
                    "SELECT * FROM agent.canonical_evidence WHERE tenant_id=%s AND evidence_id=%s",
                    (tenant_id, evidence_id),
                ).fetchone()
                if existing is not None and not _matches_scope(
                    CanonicalEvidenceV1.from_row(existing),
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    source_artifact_id=source_artifact_id,
                    task_id=task_id,
                    run_id=run_id,
                ):
                    raise EvidenceAuthorityError("caller is not authorized to revoke target evidence")
            clauses = ["tenant_id=%s", "verification_status <> 'revoked'"]
            params: list[Any] = [now, reason, tenant_id]
            if evidence_id is not None:
                clauses.append("evidence_id=%s")
                params.append(evidence_id)
            if source_artifact_id is not None:
                clauses.append("source_artifact_id=%s")
                params.append(source_artifact_id)
            if owner_id is not None:
                clauses.append("owner_id=%s")
                params.append(owner_id)
            if workspace_id is not None:
                clauses.append("workspace_id=%s")
                params.append(workspace_id)
            if task_id is not None:
                clauses.append("task_id=%s")
                params.append(task_id)
            if run_id is not None:
                clauses.append("run_id=%s")
                params.append(run_id)
            cur = c.execute(
                f"UPDATE agent.canonical_evidence SET verification_status='revoked', revoked_at=%s, revocation_reason=%s WHERE {' AND '.join(clauses)}",
                params,
            )
            if source_artifact_id is not None:
                obs_clauses = ["tenant_id=%s", "source_artifact_id=%s", "revoked_at IS NULL"]
                obs_params: list[Any] = [now, reason, tenant_id, source_artifact_id]
                if owner_id is not None:
                    obs_clauses.append("owner_id=%s")
                    obs_params.append(owner_id)
                if workspace_id is not None:
                    obs_clauses.append("workspace_id=%s")
                    obs_params.append(workspace_id)
                if task_id is not None:
                    obs_clauses.append("task_id=%s")
                    obs_params.append(task_id)
                if run_id is not None:
                    obs_clauses.append("run_id=%s")
                    obs_params.append(run_id)
                c.execute(
                    f"UPDATE agent.canonical_observations SET revoked_at=%s, revocation_reason=%s WHERE {' AND '.join(obs_clauses)}",
                    obs_params,
                )
                proj_clauses = ["tenant_id=%s", "source_artifact_id=%s", "state <> 'revoked'"]
                proj_params: list[Any] = [reason, now, tenant_id, source_artifact_id]
                if owner_id is not None:
                    proj_clauses.append("owner_id=%s")
                    proj_params.append(owner_id)
                if workspace_id is not None:
                    proj_clauses.append("workspace_id=%s")
                    proj_params.append(workspace_id)
                c.execute(
                    f"UPDATE agent.canonical_evidence_projections SET state='revoked', last_error=%s, updated_at=%s WHERE {' AND '.join(proj_clauses)}",
                    proj_params,
                )
            return int(cur.rowcount or 0)

    # ---------------------------------------------- Projection state machine
    def upsert_projection_state(
        self,
        proj: CanonicalProjectionStateV1,
        *,
        conn: Any = None,
    ) -> CanonicalProjectionStateV1:
        if not self.is_postgres and conn is None:
            with self._lock:
                existing = self._projections.get((proj.tenant_id, proj.job_id))
                if existing is not None:
                    if existing.owner_id != proj.owner_id or existing.workspace_id != proj.workspace_id:
                        raise EvidenceAuthorityError("cross-owner projection state overwrite is forbidden")
                    if existing.source_artifact_id != proj.source_artifact_id:
                        raise EvidenceImmutabilityError("source_artifact_id is immutable on projection state")
                    if existing.state == "revoked" and proj.state != "revoked":
                        raise EvidenceImmutabilityError("cannot transition revoked projection back to active state")
                self._projections[(proj.tenant_id, proj.job_id)] = proj
                return proj
        with self._pg(proj.tenant_id, conn=conn) as c:
            existing_row = c.execute(
                "SELECT * FROM agent.canonical_evidence_projections WHERE tenant_id=%s AND job_id=%s FOR UPDATE",
                (proj.tenant_id, proj.job_id),
            ).fetchone()
            if existing_row is not None:
                existing = CanonicalProjectionStateV1.from_row(existing_row)
                if existing.owner_id != proj.owner_id or existing.workspace_id != proj.workspace_id:
                    raise EvidenceAuthorityError("cross-owner projection state overwrite is forbidden")
                if existing.source_artifact_id != proj.source_artifact_id:
                    raise EvidenceImmutabilityError("source_artifact_id is immutable on projection state")
                if existing.state == "revoked" and proj.state != "revoked":
                    raise EvidenceImmutabilityError("cannot transition revoked projection back to active state")
            row = c.execute(
                """
                INSERT INTO agent.canonical_evidence_projections (
                    tenant_id, job_id, owner_id, workspace_id, source_artifact_id,
                    state, lease_owner, lease_epoch,
                    expected_observation_count, written_observation_count,
                    expected_evidence_count, written_evidence_count,
                    last_error, attempt_count, started_at, completed_at, updated_at, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s,
                    %s, %s,
                    %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (tenant_id, job_id) DO UPDATE SET
                    state = EXCLUDED.state,
                    lease_owner = EXCLUDED.lease_owner,
                    lease_epoch = EXCLUDED.lease_epoch,
                    expected_observation_count = EXCLUDED.expected_observation_count,
                    written_observation_count = EXCLUDED.written_observation_count,
                    expected_evidence_count = EXCLUDED.expected_evidence_count,
                    written_evidence_count = EXCLUDED.written_evidence_count,
                    last_error = EXCLUDED.last_error,
                    attempt_count = EXCLUDED.attempt_count,
                    started_at = COALESCE(agent.canonical_evidence_projections.started_at, EXCLUDED.started_at),
                    completed_at = EXCLUDED.completed_at,
                    updated_at = EXCLUDED.updated_at
                WHERE agent.canonical_evidence_projections.owner_id = EXCLUDED.owner_id
                  AND agent.canonical_evidence_projections.workspace_id = EXCLUDED.workspace_id
                  AND agent.canonical_evidence_projections.source_artifact_id = EXCLUDED.source_artifact_id
                  AND (agent.canonical_evidence_projections.state <> 'revoked' OR EXCLUDED.state = 'revoked')
                RETURNING *
                """,
                (
                    proj.tenant_id,
                    proj.job_id,
                    proj.owner_id,
                    proj.workspace_id,
                    proj.source_artifact_id,
                    proj.state,
                    proj.lease_owner,
                    proj.lease_epoch,
                    proj.expected_observation_count,
                    proj.written_observation_count,
                    proj.expected_evidence_count,
                    proj.written_evidence_count,
                    proj.last_error,
                    proj.attempt_count,
                    proj.started_at,
                    proj.completed_at,
                    proj.updated_at,
                    proj.created_at,
                ),
            ).fetchone()
            if row is None:
                raise EvidenceImmutabilityError("projection state upsert rejected by authority/revocation guard")
            return CanonicalProjectionStateV1.from_row(row)

    def get_projection_state(
        self,
        tenant_id: str,
        job_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        conn: Any = None,
    ) -> CanonicalProjectionStateV1 | None:
        if not self.is_postgres and conn is None:
            with self._lock:
                proj = self._projections.get((tenant_id, job_id))
                if proj is None:
                    return None
                if owner_id is not None and proj.owner_id != owner_id:
                    return None
                if workspace_id is not None and proj.workspace_id != workspace_id:
                    return None
                return proj
        clauses = ["tenant_id=%s", "job_id=%s"]
        params: list[Any] = [tenant_id, job_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        with self._pg(tenant_id, conn=conn) as c:
            row = c.execute(
                f"SELECT * FROM agent.canonical_evidence_projections WHERE {' AND '.join(clauses)}",
                params,
            ).fetchone()
            return CanonicalProjectionStateV1.from_row(row) if row is not None else None

    def list_incomplete_projections(
        self,
        tenant_id: str,
        *,
        owner_id: str | None = None,
        workspace_id: str | None = None,
    ) -> list[CanonicalProjectionStateV1]:
        incomplete = {"pending", "projecting", "partial", "failed"}
        if not self.is_postgres:
            with self._lock:
                out = [
                    p
                    for (t, _), p in self._projections.items()
                    if t == tenant_id
                    and p.state in incomplete
                    and (owner_id is None or p.owner_id == owner_id)
                    and (workspace_id is None or p.workspace_id == workspace_id)
                ]
                out.sort(key=lambda p: (p.updated_at, p.job_id))
                return out
        clauses = ["tenant_id=%s", "state IN ('pending', 'projecting', 'partial', 'failed')"]
        params: list[Any] = [tenant_id]
        if owner_id is not None:
            clauses.append("owner_id=%s")
            params.append(owner_id)
        if workspace_id is not None:
            clauses.append("workspace_id=%s")
            params.append(workspace_id)
        with self._pg(tenant_id) as c:
            rows = c.execute(
                f"SELECT * FROM agent.canonical_evidence_projections WHERE {' AND '.join(clauses)} ORDER BY updated_at ASC, job_id ASC",
                params,
            ).fetchall()
            return [CanonicalProjectionStateV1.from_row(r) for r in rows]

    # ---------------------------------------------- CAMP-A / CAMP-D adapters
    def export_for_verifier(
        self,
        tenant_id: str,
        *,
        source_artifact_id: str | None = None,
        claim_key: str | None = None,
        owner_id: str | None = None,
        workspace_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        authority: EvidenceAuthorityScope | None = None,
        include_expired: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Export active canonical evidence + observation provenance for CAMP-A ResultVerifier."""
        if authority is None and self._profile == "production":
            raise EvidenceAuthorityError(
                "export_for_verifier requires an explicit EvidenceAuthorityScope in production"
            )
        can_decrypt = False
        if authority is not None:
            if authority.revoked:
                raise EvidenceAuthorityError("revoked authority cannot export canonical evidence")
            if authority.caller_role not in EVIDENCE_CALLER_ROLES:
                raise EvidenceAuthorityError(f"unauthorized caller_role {authority.caller_role!r} for verifier export")
            if authority.tenant_id != tenant_id:
                raise EvidenceAuthorityError("tenant_id mismatch for verifier export")
            if authority.owner_id is not None and owner_id is not None and authority.owner_id != owner_id:
                raise EvidenceAuthorityError("owner_id mismatch for verifier export")
            if (
                authority.workspace_id is not None
                and workspace_id is not None
                and authority.workspace_id != workspace_id
            ):
                raise EvidenceAuthorityError("workspace_id mismatch for verifier export")
            owner_id = owner_id or authority.owner_id
            workspace_id = workspace_id or authority.workspace_id
            source_artifact_id = source_artifact_id or authority.source_artifact_id
            task_id = task_id or authority.task_id
            run_id = run_id or authority.run_id
            can_decrypt = authority.caller_role in {
                "privacy_lifecycle",
                "admin_retention_worker",
                "result_verifier",
                "camp_a_result_verifier",
            }
        if claim_key is not None:
            evidence_list = self.query_evidence_by_claim(
                tenant_id,
                claim_key,
                owner_id=owner_id,
                workspace_id=workspace_id,
                source_artifact_id=source_artifact_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
                include_superseded=False,
            )
        elif source_artifact_id is not None:
            evidence_list = self.query_evidence_by_artifact(
                tenant_id,
                source_artifact_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
                include_superseded=False,
            )
        else:
            evidence_list = self._list_all_evidence(
                tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                include_revoked=False,
            )

        cur_now = now or datetime.now(UTC)
        active = [
            e for e in evidence_list if e.verification_status not in {"revoked", "superseded"} and e.revoked_at is None
        ]
        records: list[dict[str, Any]] = []
        counts = {"verified": 0, "unverified": 0, "low_confidence": 0}
        for raw_ev in active:
            if not include_expired:
                valid_dt = _parse_iso_utc(raw_ev.valid_until)
                if valid_dt is not None and valid_dt < cur_now:
                    continue
                ret_dt = _parse_iso_utc(raw_ev.retention_until)
                if ret_dt is not None and ret_dt < cur_now:
                    continue
            obs = self.get_observation(
                tenant_id,
                raw_ev.observation_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
            )
            if obs is not None and obs.revoked_at is not None:
                continue
            if not include_expired and obs is not None:
                obs_ret_dt = _parse_iso_utc(obs.retention_until)
                if obs_ret_dt is not None and obs_ret_dt < cur_now:
                    continue
            ev = self._unprotect_evidence(raw_ev) if (self.encryption_enabled and can_decrypt) else raw_ev
            if ev.verification_status in counts:
                counts[ev.verification_status] += 1
            records.append(
                {
                    "evidenceId": ev.evidence_id,
                    "tenantId": ev.tenant_id,
                    "ownerId": ev.owner_id,
                    "workspaceId": ev.workspace_id,
                    "observationId": ev.observation_id,
                    "sourceArtifactId": ev.source_artifact_id,
                    "claimKey": ev.claim_key,
                    "claimSummary": ev.claim_summary,
                    "normalizedValue": dict(ev.normalized_value_json),
                    "verificationStatus": ev.verification_status,
                    "confidence": float(ev.confidence),
                    "observedAt": ev.observed_at,
                    "validUntil": ev.valid_until,
                    "retentionUntil": ev.retention_until,
                    "revokedAt": ev.revoked_at,
                    "provenance": dict(ev.provenance_json),
                    "observation": {
                        "observationType": obs.observation_type,
                        "sourceArtifactKind": obs.source_artifact_kind,
                        "contentHash": obs.content_hash,
                        "parserVersion": obs.parser_version,
                        "locator": dict(obs.locator_json),
                        "qualityFlags": list(obs.quality_flags_json),
                    }
                    if obs is not None
                    else None,
                }
            )

        contradictions = self.detect_contradictions(
            tenant_id,
            claim_key=claim_key,
            source_artifact_id=source_artifact_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            task_id=task_id,
            run_id=run_id,
            can_decrypt=can_decrypt,
            include_expired=include_expired,
            now=cur_now,
        )
        return {
            "schema": "canonical.evidence.verifier_export/1",
            "tenantId": tenant_id,
            "sourceArtifactId": source_artifact_id,
            "claimKey": claim_key,
            "counts": {
                "total": len(records),
                "verified": counts["verified"],
                "unverified": counts["unverified"],
                "lowConfidence": counts["low_confidence"],
                "contradictions": len(contradictions),
            },
            "evidence": records,
            "contradictions": contradictions,
        }

    def export_for_dsar(
        self,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        *,
        authority: EvidenceAuthorityScope,
    ) -> dict[str, Any]:
        """Authorized DSAR export that decrypts owner-scoped observations and evidence."""
        if authority.caller_role not in {"privacy_lifecycle", "admin_retention_worker"}:
            raise EvidenceAuthorityError("DSAR export requires privacy_lifecycle or admin_retention_worker role")
        if authority.revoked or authority.tenant_id != tenant_id or authority.owner_id != owner_id:
            raise EvidenceAuthorityError("DSAR export requires non-revoked matching tenant/owner authority")
        if authority.workspace_id is not None and authority.workspace_id != workspace_id:
            raise EvidenceAuthorityError("DSAR export workspace_id mismatch")
        if not self.is_postgres:
            with self._lock:
                obs_list = [
                    self._unprotect_observation(o).to_dict()
                    for o in self._observations.values()
                    if o.tenant_id == tenant_id and o.owner_id == owner_id and o.workspace_id == workspace_id
                ]
                ev_list = [
                    self._unprotect_evidence(e).to_dict()
                    for e in self._evidence.values()
                    if e.tenant_id == tenant_id and e.owner_id == owner_id and e.workspace_id == workspace_id
                ]
                return {
                    "tenantId": tenant_id,
                    "ownerId": owner_id,
                    "workspaceId": workspace_id,
                    "observations": obs_list,
                    "evidence": ev_list,
                }
        with self._pg(tenant_id) as c:
            obs_rows = c.execute(
                "SELECT * FROM agent.canonical_observations WHERE tenant_id=%s AND owner_id=%s AND workspace_id=%s ORDER BY created_at ASC",
                (tenant_id, owner_id, workspace_id),
            ).fetchall()
            ev_rows = c.execute(
                "SELECT * FROM agent.canonical_evidence WHERE tenant_id=%s AND owner_id=%s AND workspace_id=%s ORDER BY created_at ASC",
                (tenant_id, owner_id, workspace_id),
            ).fetchall()
            obs_list = [self._unprotect_observation(CanonicalObservationV1.from_row(r)).to_dict() for r in obs_rows]
            ev_list = [self._unprotect_evidence(CanonicalEvidenceV1.from_row(r)).to_dict() for r in ev_rows]
            return {
                "tenantId": tenant_id,
                "ownerId": owner_id,
                "workspaceId": workspace_id,
                "observations": obs_list,
                "evidence": ev_list,
            }

    def ingest_external_observation(
        self,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        *,
        source_artifact_id: str,
        source_artifact_kind: str = "web_extraction",
        content_hash: str,
        parser_version: str,
        observation_type: str,
        payload: Mapping[str, Any],
        locator: Mapping[str, Any] | None = None,
        confidence: float = 0.5,
        quality_flags: Sequence[str] = (),
        provenance: Mapping[str, Any] | None = None,
        claim_key: str | None = None,
        claim_summary: str = "",
        normalized_value: Mapping[str, Any] | None = None,
        verification_status: str = "unverified",
        fetched_at: str | None = None,
        published_at: str | None = None,
        valid_until: str | None = None,
        retention_until: str | None = None,
        access_authority: str = "owner_private",
        observation_id: str | None = None,
        evidence_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        verifier_authority: str | None = None,
    ) -> tuple[CanonicalObservationV1, CanonicalEvidenceV1 | None]:
        """Ingestion entry point for CAMP-D Extraction Sink and external artifact producers."""
        now = _utc_now()
        obs = CanonicalObservationV1(
            observation_id=observation_id or _new_id("obs"),
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=source_artifact_id,
            source_artifact_kind=source_artifact_kind,
            content_hash=content_hash,
            parser_version=parser_version,
            observation_type=observation_type,
            payload_json=dict(payload),
            locator_json=dict(locator or {}),
            confidence=confidence,
            quality_flags_json=tuple(str(f) for f in quality_flags),
            provenance_json=dict(provenance or {}),
            observed_at=now,
            fetched_at=fetched_at,
            published_at=published_at,
            valid_until=valid_until,
            retention_until=retention_until,
            access_authority=access_authority,
            created_at=now,
            task_id=task_id,
            run_id=run_id,
        )
        ext_authority = EvidenceAuthorityScope(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=source_artifact_id,
            task_id=task_id,
            run_id=run_id,
            verifier_authority=verifier_authority,
            caller_role="web_extraction" if source_artifact_kind == "web_extraction" else "multimodal_service",
        )
        saved_obs = self.record_observation(obs, authority=ext_authority)
        if not claim_key:
            return saved_obs, None
        ev = CanonicalEvidenceV1(
            evidence_id=evidence_id or _new_id("evd"),
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            observation_id=saved_obs.observation_id,
            source_artifact_id=source_artifact_id,
            claim_key=claim_key,
            claim_summary=claim_summary,
            normalized_value_json=dict(normalized_value or {}),
            verification_status=verification_status,
            confidence=confidence,
            provenance_json=dict(provenance or {}),
            observed_at=now,
            valid_until=valid_until,
            retention_until=retention_until,
            access_authority=access_authority,
            created_at=now,
            task_id=task_id,
            run_id=run_id,
        )
        saved_ev = self.record_evidence(ev, authority=ext_authority, verifier_authority=verifier_authority)
        return saved_obs, saved_ev


__all__ = [
    "CLAIM_RELATIONS",
    "EVIDENCE_CALLER_ROLES",
    "EVIDENCE_WRITE_ROLES",
    "OBSERVATION_TYPES",
    "PROJECTION_STATES",
    "SOURCE_ARTIFACT_KINDS",
    "TRUSTED_VERIFIER_AUTHORITIES",
    "VERIFICATION_STATUSES",
    "CanonicalEvidenceStore",
    "CanonicalEvidenceV1",
    "CanonicalObservationV1",
    "CanonicalProjectionStateV1",
    "EvidenceAuthorityError",
    "EvidenceAuthorityScope",
    "EvidenceClaimEdgeV1",
    "EvidenceConfigurationError",
    "EvidenceImmutabilityError",
]
