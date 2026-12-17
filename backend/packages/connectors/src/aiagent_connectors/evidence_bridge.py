"""CAMP-F R12 Canonical Evidence Bridge for Commerce & Travel Connectors.

Connects Connector Framework observations and bounded raw-response receipts directly
to CAMP-G's single `CanonicalEvidenceStore` (`agent.canonical_evidence`), without
creating a second evidence store.

Invariants:
- Secrets (headers, query keys like Keepa `?key=` / Rakuten `?applicationId=`, cookies)
  are stripped before hashing or persisting.
- Providers with `compliance.raw_response_retention == "digest_only"` (e.g.
  `amazon_creators`) NEVER persist raw response bytes/snippets; only permitted
  metadata and SHA-256 digest are stored.
- External provider outputs are ALWAYS recorded with `verification_status="unverified"`
  and `trust_level="external_unverified"` — external self-reports are never
  auto-promoted to `verified`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    EvidenceAuthorityScope,
)
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes, sha256_hex

from .contracts import (
    ConnectorManifest,
    ConnectorOperationSpec,
    ConnectorScope,
    NormalizedObservation,
    redact_connector_text,
    redact_url_secrets,
)

MAX_BOUNDED_RAW_SNIPPET_BYTES = 16_384  # 16 KiB cap for bounded encrypted raw evidence


@dataclass(frozen=True, slots=True)
class ConnectorEvidenceReceipt:
    observation_id: str
    evidence_id: str
    source_artifact_id: str
    raw_digest_sha256: str
    raw_retained: bool
    retention_policy: str
    provider_id: str
    operation_id: str
    parser_version: str
    verification_status: str


def record_connector_evidence(
    evidence_store: CanonicalEvidenceStore,
    *,
    scope: ConnectorScope,
    manifest: ConnectorManifest,
    op: ConnectorOperationSpec,
    observation: NormalizedObservation,
    raw_body: bytes | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
    goal_revision: int | None = None,
    parser_version: str | None = None,
) -> ConnectorEvidenceReceipt:
    """Persist a connector observation & evidence record into CAMP-G CanonicalEvidenceStore."""
    retention = manifest.compliance.raw_response_retention
    raw_retained = retention == "bounded_encrypted" and raw_body is not None

    if raw_body is not None:
        redacted_raw_text = redact_connector_text(raw_body.decode("utf-8", errors="replace"))
        raw_digest = sha256_bytes(redacted_raw_text.encode("utf-8"))
        bounded_snippet = redacted_raw_text[:MAX_BOUNDED_RAW_SNIPPET_BYTES] if raw_retained else None
    else:
        raw_digest = sha256_hex(
            {
                "provider_id": manifest.provider_id,
                "operation_id": op.operation_id,
                "fetched_at": observation.fetched_at,
                "items_count": len(observation.items),
                "raw_ref": observation.evidence.raw_ref,
            }
        )
        bounded_snippet = None

    eff_parser_version = parser_version or f"{manifest.provider_id}@{manifest.version}:{manifest.release_digest[:12]}"
    obs_id = f"cobs_{uuid7()}"
    ev_id = f"cev_{uuid7()}"
    art_id = f"cart_{manifest.provider_id}_{raw_digest[:16]}"
    safe_url = redact_url_secrets(observation.evidence.source_url)

    auth_scope = EvidenceAuthorityScope(
        tenant_id=scope.tenant_id,
        owner_id=scope.owner_user_id,
        workspace_id=scope.workspace_id,
    )

    obs_payload: dict[str, Any] = {
        "providerId": manifest.provider_id,
        "operationId": op.operation_id,
        "status": observation.status,
        "claimKind": observation.claim_kind,
        "fetchedAt": observation.fetched_at,
        "eventAt": observation.event_at,
        "sourceUrl": safe_url,
        "itemsCount": len(observation.items),
        "missingFields": list(observation.missing_fields),
        "parserVersion": eff_parser_version,
        "rawDigestSha256": raw_digest,
        "rawRetained": raw_retained,
        "retentionPolicy": retention,
        "trustLevel": "external_unverified",
        "untrustedData": True,
    }
    if bounded_snippet is not None:
        obs_payload["rawSnippetRedacted"] = bounded_snippet

    obs_provenance: dict[str, Any] = {
        "providerId": manifest.provider_id,
        "manifestVersion": manifest.version,
        "manifestDigest": manifest.release_digest,
        "parserVersion": eff_parser_version,
        "sourceUrl": safe_url,
        "retentionPolicy": retention,
        "encryptedSource": True,
    }
    if goal_revision is not None:
        obs_provenance["goalRevision"] = int(goal_revision)

    locator_json: dict[str, Any] = {
        "providerId": manifest.provider_id,
        "operationId": op.operation_id,
        "sourceUrl": safe_url,
        "rawRef": observation.evidence.raw_ref,
    }

    canon_obs = CanonicalObservationV1(
        observation_id=obs_id,
        tenant_id=scope.tenant_id,
        owner_id=scope.owner_user_id,
        workspace_id=scope.workspace_id,
        source_artifact_id=art_id,
        source_artifact_kind="connector_item",
        content_hash=raw_digest,
        parser_version=eff_parser_version,
        observation_type="structured_metric",
        locator_json=locator_json,
        payload_json=obs_payload,
        provenance_json=obs_provenance,
        observed_at=observation.fetched_at,
        fetched_at=observation.fetched_at,
        access_authority="owner_private",
    )
    evidence_store.record_observation(canon_obs, authority=auth_scope)

    ev_summary = (
        f"Connector observation from {manifest.provider_id}/{op.operation_id} "
        f"(status={observation.status}, items={len(observation.items)}, retention={retention})"
    )
    canon_ev = CanonicalEvidenceV1(
        evidence_id=ev_id,
        tenant_id=scope.tenant_id,
        owner_id=scope.owner_user_id,
        workspace_id=scope.workspace_id,
        observation_id=obs_id,
        source_artifact_id=art_id,
        claim_key=f"connector:{manifest.provider_id}:{op.operation_id}:{raw_digest[:12]}",
        claim_summary=ev_summary,
        normalized_value_json={
            "providerId": manifest.provider_id,
            "operationId": op.operation_id,
            "itemsCount": len(observation.items),
            "rawDigestSha256": raw_digest,
            "rawRetained": raw_retained,
            "retentionPolicy": retention,
        },
        # External provider outputs MUST NOT be auto-promoted to "verified".
        verification_status="unverified",
        provenance_json={
            "providerId": manifest.provider_id,
            "operationId": op.operation_id,
            "parserVersion": eff_parser_version,
            "sourceUrl": safe_url,
            "obtainedAt": observation.fetched_at,
            "eventAt": observation.event_at,
            "missingFields": list(observation.missing_fields),
            "retentionPolicy": retention,
            "rawRetained": raw_retained,
            "trustLevel": "external_unverified",
            **({"goalRevision": int(goal_revision)} if goal_revision is not None else {}),
        },
        observed_at=observation.fetched_at,
        access_authority="owner_private",
        task_id=task_id,
        run_id=run_id,
    )
    evidence_store.record_evidence(canon_ev, authority=auth_scope)

    return ConnectorEvidenceReceipt(
        observation_id=obs_id,
        evidence_id=ev_id,
        source_artifact_id=art_id,
        raw_digest_sha256=raw_digest,
        raw_retained=raw_retained,
        retention_policy=retention,
        provider_id=manifest.provider_id,
        operation_id=op.operation_id,
        parser_version=eff_parser_version,
        verification_status="unverified",
    )
