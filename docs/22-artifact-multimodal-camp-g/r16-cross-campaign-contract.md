# R16-12 Cross-Campaign Contracts (CAMP-A, CAMP-D & CAMP-K)

## 1. Schema Migration Merge-Order Protocol (`0072` vs CAMP-A `#184`)
- `origin/main` (`83bcb6420d5cf6aa627fcfc6d658b2879f32feff`) is currently at **Schema v71** (`0071_camp_k_privacy_lifecycle`).
- Both **CAMP-G (PR #182)** (`0072_camp_g_canonical_evidence.{up,down}.sql`) and **CAMP-A (PR #184)** propose migration `0072`.
- **Merge-Order Rule**:
  - If **PR #182 (CAMP-G)** merges first: `0072_camp_g_canonical_evidence` stays at `0072`; CAMP-A renumbers its migration to `0073`.
  - If **PR #184 (CAMP-A)** merges first: PR #182 rebases on `main` and renumbers `0072_camp_g_canonical_evidence.{up,down}.sql` to `0073_camp_g_canonical_evidence.{up,down}.sql` with zero schema changes to `0001..0072`.
- **Strict Protection**: Neither campaign modifies `0001..0071` or `client/Cargo.lock`.

## 2. CAMP-A (PR #184) & CAMP-D (PR #183) Shared Contracts
- **Artifact Generation & Workspace API**:
  - Artifact lifecycle endpoints (`generate`, `detail`, `revisions`, `compare`, `rollback`, `download`) preserve backward-compatible JSON response envelopes consumed by `client-core`, `client-runtime`, `client-app-web`, and `client-app-desktop`.
  - Desktop `BridgeCommand::FetchArtifactDetail` and `CompareArtifactVersions` align with `client-runtime/src/artifact.rs` DTOs.
- **Canonical Evidence & Multimodal Ingestion**:
  - `CanonicalObservationV1`, `CanonicalEvidenceV1`, and `CanonicalEvidenceProjectionV1` carry explicit `tenant_id`, `owner_id`, `workspace_id`, `source_artifact_id`, `task_id`, and `run_id` fields so CAMP-A task runs and CAMP-D workspace views can query verified evidence without cross-tenant leakage.
  - Tool Gateway `ingest_file_readonly` enforces 7-dimension idempotency and forwards `workspace_id` cleanly.
- **CAMP-K Privacy & Restore Contract**:
  - All 4 `0072` canonical tables (`canonical_observations`, `canonical_evidence`, `canonical_evidence_claim_edges`, `canonical_evidence_projections`) and both blob roots (`ArtifactGenBlobStore`, `QuarantineBlobStore`) are registered in `aiagent_core.privacy` for DSAR export, erasure, retention GC, legal holds, and post-restore tombstone reconciliation.
