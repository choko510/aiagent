# CAMP-G R0 — Artifact & Multimodal Rebaseline

- **Campaign**: `CAMP-G` (Artifact Visual Inspection, Editing, Evidence & Multimodal Product Closure)
- **Branch**: `integration/artifact-multimodal-product-closure`
- **Baseline `main` HEAD**: `83bcb6420d5cf6aa627fcfc6d658b2879f32feff` (PR #179 CAMP-K1 + PR #180 CAMP-K2 merged; `APP_SCHEMA_VERSION = 71`)
- **Audit Baseline**: `SPEC-AUDIT-01` / R17 (PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715`)
- **Parallel Campaigns (`CAMP-A` / `CAMP-D`)**: No open PRs or merged migrations beyond `0071` on `origin` as of 2026-12-12. Therefore `0072` is the contiguous candidate migration number for Canonical Evidence (`0072_camp_g_canonical_evidence`).

## 1. Baseline Components Verified on `main`

| Component | Current Location | Baseline State | CAMP-G Target |
|---|---|---|---|
| `ArtifactGenerationService` | `backend/packages/artifact_generation/src/aiagent_artifact_generation/service.py` | Real PG store + subprocess worker, but `inspect_and_repair_artifact()` is a no-op (`request.format` passed, no `repair_fn`), dead `version_store`/`deckcraft_probe` attrs | R2–R5, `SPEC-GAP-0065`, `0067`, `0072` |
| `Renderer Registry` & `DeckCraftSlotRenderer` | `backend/packages/artifact_generation/src/aiagent_artifact_generation/renderers.py` | Real `python-pptx` fallback + SHA-256 check, but custom `add_slide` schema, no `.deckcraft`/PDF/PNG, direct `Popen` bypassing Gateway | R6, `SPEC-GAP-0010`, `0070` |
| `Inspector` | `backend/packages/artifact_generation/src/aiagent_artifact_generation/inspector.py` | Re-opens DOCX/XLSX/PPTX/PDF/PNG/SVG/HTML, but `visual_qa_performed=False`, no formula-error/overlap/overflow/CJK garbling checks | R3, `SPEC-GAP-0065` |
| `MultimodalService` & `Parsers` | `backend/packages/multimodal/src/aiagent_multimodal/` | Pure-Python image header parsing, `pdfplumber` optional extra omitted in Dockerfile, `tesseract` absent from Dockerfile, EXIF OCR coords uncorrected, no quality detector | R1, R7–R10, `SPEC-GAP-0005`, `0006`, `0012`, `0068`, `0069`, `0071` |
| `Kanaria ASR / Audio-Video` | PR #175 (`0069_mmi_artifacts_audio_video_formats`, `Dockerfile.asr`) | Production-ready (`kanaria_asr_worker` live-gated); MUST be preserved without duplication or regression | R11 |
| `Capability Gate` & `Privacy Lifecycle` | `backend/packages/core/src/aiagent_core/{capability_gate,privacy}.py` (PR #179/#180) | `artifact_generation` is `unimplemented_or_pending_campaign`; `multimodal_general` is `gated_by_contract`; Privacy Inventory covers `0071` | R13, `SPEC-GAP-0066` |
| `Unified Rust Client` | `client/crates/{client-app-web,client-app-desktop,client-runtime,client-core}` | Web revision form drops instruction, no version history/diff/target page-slide-sheet UI, `<pre>`-only preview | R12, `SPEC-GAP-0067` |

## 2. Scope: 12 Official Findings

1. `SPEC-GAP-0005` (P1): Tesseract OCR binary & `jpn`/`eng` traineddata missing from production Docker images and untested.
2. `SPEC-GAP-0006` (P1): `pdfplumber` optional extra omitted from `deploy/docker/Dockerfile` `uv export`.
3. `SPEC-GAP-0010` (P2): DeckCraft MCP binary absent from Docker/Cell images; always falls back to `python-pptx`.
4. `SPEC-GAP-0012` (P3): Multimodal `Pillow` optional extra mismatch and `PyMuPDF`/`PaddleOCR` candidate-only clarity.
5. `SPEC-GAP-0065` (P1): `inspect_and_repair_artifact()` is a production no-op with zero real visual QA or re-render loop.
6. `SPEC-GAP-0066` (P1): Artifact Generation & Multimodal Ingestion hard-disabled in production profile (`ARTGEN_PRODUCTION_DISABLED` / `MMI_PRODUCTION_DISABLED`).
7. `SPEC-GAP-0067` (P1): Artifact revision silently ignores user instruction; UI lacks version history, comparison, and targeted page/slide/sheet editing.
8. `SPEC-GAP-0068` (P1): Canonical Evidence & Observation lifecycle (`EVD-001`..`015`) lacks PostgreSQL authority tables and contradiction edges.
9. `SPEC-GAP-0069` (P2): External Vision fallback (`MMI-017`) unimplemented and Agent Runtime lacks fenced `ingest_file_readonly` via Tool Gateway.
10. `SPEC-GAP-0070` (P2): DeckCraft MCP lacks upstream v0.16.0 tool-schema alignment, `.deckcraft`/PDF/PNG outputs, Gateway mediation, and live verification.
11. `SPEC-GAP-0071` (P2): Image OCR lacks EXIF orientation inverse coordinate transform (`MMI-007`) and document quality detection (`MMI-022`).
12. `SPEC-GAP-0072` (P3): Dead Wave-5 initialized-only attributes (`self.version_store`, `self.deckcraft_probe`) on `ArtifactGenerationService`.

## 3. Re-Extracted `UNCONFIRMED` Requirements (11 Total, Reconciling CAMP-K Handoff Discrepancy)

CAMP-K's `camp-a-to-j-handoff.md` listed only 1 `UNCONFIRMED` item under `CAMP-G` (`MMI-021`) and inadvertently swapped `CAMP-G` vs `CAMP-H` labels in its markdown summary table. Re-extraction from `origin/pr-174:docs/18-specification-product-audit/requirement-traceability.json` identifies **11** CAMP-G-owned `UNCONFIRMED` requirements (recorded in `unconfirmed-reconciliation.json`):

- `MMI-021` (`docs/15-multimodal/multimodal-ingestion.md`)
- `EVD-004`, `EVD-005`, `EVD-006`, `EVD-009`, `EVD-011`, `EVD-015`, `EVD-016`, `EVD-017`, `AUD-CTR-005` (`docs/01-contracts/evidence-artifact-contracts.md`)
- `AUD-DEV-002` (`docs/17-backend-completion/implementation-gap-register.md`, BE-37 DeckCraft MCP)
