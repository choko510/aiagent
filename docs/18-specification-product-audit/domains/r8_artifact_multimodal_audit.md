# R8 Product Audit Report — Artifact Generation & Multimodal

- **Domain**: `R8-artifact-multimodal`
- **Campaign**: `SPEC-AUDIT-01`
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: `backend/packages/artifact_generation/`, `backend/packages/multimodal/`, `backend/packages/api/` (`artifact_gen_routes.py`, `multimodal_api.py`), `backend/packages/gateways/` (`artifact_gen_executor.py`, `multimodal_executor.py`, `executors.py`, `tool_gateway.py`, `model_gateway.py`), `client-ui-rs/`
- **Specifications Audited**: `docs/15-multimodal/multimodal-ingestion.md`, `docs/01-contracts/evidence-artifact-contracts.md`, `docs/03-tools/deckcraft-mcp-roadmap.md`, `docs/08-interfaces/`, `docs/17-backend-completion/` (zero inheritance of historical verdicts)

## Executive Summary

The **core artifact generation and safe multimodal ingestion engines** are concretely implemented with real OSS renderers (`python-docx`, `XlsxWriter`, `openpyxl`, `python-pptx`, `reportlab`, `matplotlib`, `Jinja2`, `Pillow`), independent post-write structural re-open verification (`inspector.py`), ZIP/XML/PDF active-content security gates, PostgreSQL RLS persistence (`0032_multimodal_ingestion`, `0034_artifact_generation`), encrypted-at-rest blobs, and subprocess workers (`SubprocessArtifactWorker`, `SubprocessJailParserExecutor`).

However, four **P1 product gaps** block end-to-end production completion:
1. **`inspect_and_repair_artifact()` is a production no-op (`SPEC-GAP-R8-001`)**: `service.py:276-284` passes `[request.format]` (e.g. `["pptx"]`) because `InspectionReportV1` has no `.summary` field, omits `repair_fn`, discards `_repaired_pages`, and performs zero visual QA or re-render/re-inspect loop.
2. **Production hard-off (`SPEC-GAP-R8-002`)**: Both `artgen_availability_decision()` (`contracts.py:75-93`) and `mmi_availability_decision()` (`limits.py:16-29`) unconditionally disable both surfaces when `profile == "production"` (`ARTGEN_PRODUCTION_DISABLED` / `MMI_PRODUCTION_DISABLED`) due to unattested container/VM-level worker isolation.
3. **Broken Web UI revision & missing version comparison (`SPEC-GAP-R8-003`)**: Submitting `#v8-artifact-revise-form` sends the unchanged existing title plus `instruction`, which `apply_partial_revision()` (`contracts.py:635-665`) completely ignores — regenerating an identical copy. The Web UI also never calls `GET /v1/artifacts/generated/{id}` for version history, has no version comparison UI, and has no slide/page-level edit controls.
4. **Fragmented Evidence/Observation persistence (`SPEC-GAP-R8-004`)**: No canonical PostgreSQL `agent.observations` or `agent.evidence` tables exist (`EVD-002`, `EVD-010`); multimodal ingestion stores `MmiOutcomeV1` JSON inline inside `agent.mmi_parse_jobs`.

| Severity | Count | Finding IDs |
|---|---:|---|
| P0 | 0 | — |
| P1 | 4 | `SPEC-GAP-R8-001`, `SPEC-GAP-R8-002`, `SPEC-GAP-R8-003`, `SPEC-GAP-R8-004` |
| P2 | 3 | `SPEC-GAP-R8-005`, `SPEC-GAP-R8-006`, `SPEC-GAP-R8-007` |
| P3 | 1 | `SPEC-GAP-R8-008` |

## Mandatory Deep Check Results

### 1. Real File Generation, Persistence, Immutability on Edit, Page/Slide Editing & Japanese Fonts
- **Verified**: Real binary generation for all 7 formats (`docx`, `xlsx`, `pptx`, `pdf`, `png`, `svg`, `html`) via `renderers.py` inside `SubprocessArtifactWorker` (`worker.py:96`), followed by independent post-write re-open verification (`inspector.py:733`). Japanese/CJK font handling is explicitly wired for DOCX (`w:eastAsia`), PPTX (`a:ea`/`a:cs`), PDF (TTF embedding or `HeiseiKakuGo-W5` CID fallback), matplotlib (system CJK discovery with honest ASCII fallback warning), and HTML (Japanese CSS font stack).
- **Persistence & Immutability**: `0034_artifact_generation.up.sql` enforces RLS, `UNIQUE(tenant_id, version_group_id, version_number)`, and `parent_artifact_id` FK. `service.revise()` (`service.py:403-465`) preserves the parent artifact immutably, verifies `expectedParentSha256` CAS, enforces overwrite confirmation, and rejects in-place round-trip edits (`ROUND_TRIP_EDIT_UNSUPPORTED`).
- **Gaps**: Partial editing (`apply_partial_revision`, `contracts.py:635-665`) supports `slideUpdates` only for `pptx` (no page/block/sheet partial patch for DOCX/PDF/XLSX/HTML), ignores `revision.instruction`, and is disabled in `production` (`SPEC-GAP-R8-002`, `SPEC-GAP-R8-003`).

### 2. Visual Inspection & Automated Repair (`inspect_and_repair_artifact()`) — `SPEC-GAP-R8-001`
- **Confirmed Production No-Op**:
  - `service.py:104` binds `self._inspect_and_repair = inspect_and_repair_artifact`.
  - `service.py:278` builds `_summary_pages = [str(getattr(worker_res.inspection, "summary", None) or request.format)]`. Because `InspectionReportV1` (`contracts.py:675-698`) has **no `summary` attribute**, this always evaluates to `[request.format]` (e.g., `["pptx"]`).
  - `service.py:279` calls `_insp_fn(pages=_summary_pages)` with **`repair_fn=None`** and **discards `_repaired_pages`**.
  - `versioning_and_deckcraft.py:149-172` only checks `not page.strip()` and `len(page) > 2000`, so `[request.format]` unconditionally returns `QualityCheckReport(passed=True, issues=(), repair_rounds_used=0)`.
  - `worker_res.content` is never modified, re-rendered, or re-inspected. `visual_preview_available=False` and `visual_qa_performed=False` across DOCX, XLSX, PPTX, and PDF (`inspector.py:398,475,565,615-618`).
- **Distinction**: Post-write structural re-open checks in `inspector.py` ARE real and fail closed on missing text/shapes/formulas or active content; only the Wave-5 `inspect_and_repair_artifact()` wrapper and visual QA loop are no-op/absent.

### 3. DeckCraft Reality Check — `SPEC-GAP-R8-006`, `SPEC-GAP-R8-008`
- **What IS Implemented (Do Not Misclassify as Unimplemented)**:
  - `PythonPptxDeckRenderer` (`renderers.py:135-280`): active verified 16:9 PPTX renderer.
  - `deck_backend_status()` (`renderers.py:283-328`): real SHA-256 + non-symlink + `AIAGENT_DECKCRAFT_ISOLATED` binary gate failing closed to `python-pptx`.
  - `DeckCraftSlotRenderer` (`renderers.py:331-466`): real headless stdio JSON-RPC 2.0 client passing `--automation-read-root` and `--automation-write-root`.
- **What Is Missing / Mismatched (`PROVISIONAL` / `EXTERNAL_GATED`)**:
  - `DeckCraftSlotRenderer.render()` calls `add_slide` with a custom compound argument dict instead of upstream DeckCraft v0.16.0 MCP tools (`add_text_box`, `set_text`, `insert_table`, `insert_chart`, `insert_picture`), and never invokes `inspect_document`, `inspect_slide`, `render_slide`, or `save_presentation` (no `.deckcraft` source, `.pdf`, or PNG previews).
  - Spawns `subprocess.Popen` directly in `renderers.py:399` instead of routing through `aiagent_mcp_adapter` + `ToolGateway` (`deckcraft-mcp-roadmap.md:60`).
  - Never executed against a real upstream `deckcraft-cli` v0.16.0 binary (external gate).
  - `service.py:103` (`self.deckcraft_probe = verify_deckcraft_binary(binary_path=None, expected_sha256=None)`) is dead initialized-only code (`SPEC-GAP-R8-008`).

### 4. OCR / Vision / Audio / Video Classification — `SPEC-GAP-R8-005`, `SPEC-GAP-R8-007`
- **Local OCR (`ACTIVE_REQUIRED`: `MMI-005`, `MMI-006`, `MMI-007`)**: Implemented via fixed-arg `TesseractOcr` (`ocr/tesseract.py:29-101`) for images and scanned PDF pages, keeping OCR output `unverified` and recording language-pack SHA-256 digests (`EXTERNAL_GATED` on host `tesseract` binary). **Gap (`SPEC-GAP-R8-007`)**: `ImageParser._run_ocr()` emits `OCR_COORDINATES_EXIF_UNCORRECTED` (`parsers/image.py:222-223`) rather than inverse-transforming bboxes to source pixel space; `MMI-022` (SHOULD: skew/blur/resolution detection) is unimplemented.
- **External Vision (`ACTIVE_REQUIRED`: `MMI-017`)**: **Gap (`SPEC-GAP-R8-005`)**: `allow_external_vision` (`contracts.py:385`) and `max_vision_crops/tokens/cost_usd` (`limits.py:74-76`) are never consumed by `Pipeline.process()`; `externalVision` is hardcoded `False`.
- **Audio / Video Analysis (`NOT_APPLICABLE` — NOT a Spec Violation)**: Canonical `MmiFormat` (`docs/15-multimodal/multimodal-ingestion.md:15-22,98`) covers strictly `pdf, png, jpeg, webp, csv, tsv, xlsx, docx, pptx`. Audio and video analysis are **not required** by any active canonical spec in R8 and are classified separately under `non_violations_and_out_of_scope`.

### 5. UI Retrieval, Editing & Version Comparison Reachability — `SPEC-GAP-R8-003`
- **Reachable**: Web, iOS, and Android clients reach 3-step chunked multimodal upload (`/v1/multimodal/uploads*`) and safe artifact download (`/v1/artifacts/generated/{id}/download`). Web Console also reaches multimodal job create/run/cancel, context retrieval, grounded Q&A, artifact list, preview, and delete.
- **Broken / Missing**:
  - `#v8-artifact-revise-form` (`console.rs:637`, `lib.rs:6794-6828`, `workspace_contracts.rs:2023-2040`) sends unchanged `cur_title` + `instruction`, which backend `apply_partial_revision()` ignores, regenerating an identical copy.
  - Web UI never calls `GET /v1/artifacts/generated/{id}`, has no version history selector, no version diff/comparison UI, no slide/page-level edit controls, and renders previews only as escaped `<pre>` text (`console.rs:636`).

## Detailed Findings Table

| ID | Sev | Area | Impl Status | Reachability | Summary |
|---|---|---|---|---|---|
| `SPEC-GAP-R8-001` | P1 | Visual QA & Repair | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `inspect_and_repair_artifact()` receives `[request.format]` with `repair_fn=None`, discards output, never re-renders or runs visual QA |
| `SPEC-GAP-R8-002` | P1 | Production Isolation | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | Both Artifact Generation and Multimodal Ingestion are hard-off in `production` (`ARTGEN_PRODUCTION_DISABLED` / `MMI_PRODUCTION_DISABLED`) |
| `SPEC-GAP-R8-003` | P1 | UI Revise & Versioning | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | Web UI revise sends ignored `instruction` + unchanged title (regenerates identical copy); no version history, diff, or slide/page edit UI |
| `SPEC-GAP-R8-004` | P1 | Evidence Lifecycle | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | No canonical PostgreSQL `agent.observations` / `agent.evidence` tables; MMI stores `MmiOutcomeV1` JSON inline in `mmi_parse_jobs` |
| `SPEC-GAP-R8-005` | P2 | Vision & Tool Intake | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | External vision (`MMI-017`) unimplemented; `MultimodalToolExecutor` is read-only over pre-parsed artifacts (no `ingest_file_readonly`) |
| `SPEC-GAP-R8-006` | P2 | DeckCraft MCP | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | Real stdio JSON-RPC slot & SHA-256 gate exist, but lack upstream v0.16.0 tool alignment, `.deckcraft`/PDF/PNG outputs, Gateway mediation, and live binary verification |
| `SPEC-GAP-R8-007` | P2 | OCR EXIF & Quality | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | Image OCR emits `OCR_COORDINATES_EXIF_UNCORRECTED` instead of inverse-mapping rotated bboxes (`MMI-007`); `MMI-022` quality check absent |
| `SPEC-GAP-R8-008` | P3 | Worker/Service Hygiene | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | Dead `self.version_store` and `self.deckcraft_probe` on `ArtifactGenerationService.__init__` (`service.py:102-103`) |

## Verified Implementations (Product-Reachable in Non-Production Profile)

1. **Real Multi-Format Renderers (DOCX, XLSX, PPTX, PDF, PNG/SVG Charts, CSP-Hardened HTML) & Japanese Fonts**: `renderers.py:135,475,542,628,651,725,831` inside `SubprocessArtifactWorker` (`worker.py:96`).
2. **Independent Post-Write Structural Inspector & Active-Content Blocking**: `inspector.py:57,357,410,488,571,622,659,693,733`.
3. **Persistent Owner-Scoped Artifact Storage, Encrypted Blobs/Metadata, Immutable Version Lineage & PPTX `slideUpdates` (Backend)**: `0034_artifact_generation.up.sql`, `service.py:177,403`, `contracts.py:635`, `artifact_gen_executor.py:41`.
4. **Safe Multimodal Ingestion Pipeline (Chunked Upload, Magic/MIME, ZIP/XML Gates, Parsers, Normalization, Independent Verification, RLS Persistence & Subprocess Jail)**: `0032_multimodal_ingestion.up.sql`, `detection.py`, `archive_gate.py`, `xml_gate.py`, `parsers/*`, `normalization.py`, `verification.py`, `jail_executor.py`, `_worker.py`.
5. **DeckCraft Pinned SHA-256 Gate & Exchangeable `DeckRenderer` Fallback (`python-pptx`)**: `renderers.py:283,331,861`.
6. **Rust Client Multimodal 3-Step Upload, Artifact Download, Preview & Grounded Q&A**: `client-app-web/src/browser_executor.rs`, `client-app-ios/src/session.rs`, `client-app-android/tests/android_bridge_tests.rs`.
