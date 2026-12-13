# R16-09 — Web Extraction Provenance & CAMP-G Canonical Evidence Handoff

- **Generated**: `2026-12-12T10:27:31.811199+00:00`
- **CAMP-G Integration Boundary**: PR #182 (`integration/artifact-multimodal-product-closure`) owns `aiagent_core/evidence.py` (`CanonicalObservationV1`) and Migration `0072_camp_g_canonical_evidence`.
- **Classification**: `INTERNAL_DEPENDENCY_PENDING` (zero parallel Evidence Store created in CAMP-D; zero new migrations).

## What CAMP-D Delivers in R16

1. **Durable PostgreSQL Provenance (`WebExtractionService.load_provenance_summary`)**:
   - Reads provenance metadata (`artifact_id`, `tenant_id`, `owner_user_id`, `workspace_id`, `source_url`, `source_digest`, `source_kind`, `provenance_kind`, `status_code`, `content_type`, `fetched_at`, `truncated`, `evidence_reference`, `durable_store`) directly from `PostgresWebArtifactStore`.
   - Verified across simulated worker restart in `test_r16_09_and_10_pg_provenance_restart_camp_g_projection_and_privacy_erasure`.
2. **Exact CAMP-G `CanonicalObservationV1` Projection (`WebExtractionArtifact.to_camp_g_observation_payload`)**:
   - Produces a payload matching PR #182 `CanonicalObservationV1` verbatim:
     - `source_artifact_kind = "web_extraction"`
     - `content_hash` (64-hex SHA-256)
     - `payload_json.trust_level = "UNTRUSTED_WEB_CONTENT"`
     - `payload_json.executable_instructions = False`
3. **Wave 2 Integration Step**:
   - Once PR #182 merges to `main`, Wave 2 connects `to_camp_g_observation_payload()` output directly to CAMP-G's `CanonicalEvidenceService.record_observation()`.
