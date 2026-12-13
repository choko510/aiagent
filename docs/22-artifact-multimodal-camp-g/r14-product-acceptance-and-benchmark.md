# CAMP-G R14 — Real Product Acceptance & Resource Benchmark

- **Database**: Live PostgreSQL 15.20 (`aiagent_camp_g`, Migrations `0001..0072` applied, `down --to 71` reverted, `up` to `72` re-applied, `migrate check` = `compatible`)
- **Note on Docker Daemon**: Local Linux sandbox has no Docker daemon (`docker` CLI absent); Docker image build/run smoke tests (`deploy/docker/Dockerfile`, `deploy/docker/build.sh`) are verified statically (`sh -n`, `uv export --locked`) and gated on GitHub Actions CI (`EXT-DOCKER-CI-01`). All real file generation, inspection, repair, OCR, EXIF, pdfplumber, Kanaria ASR, PostgreSQL 15 RLS, Privacy Lifecycle, and Rust Client UI paths were executed live.

## 1. 20-Point Real Product Acceptance Matrix

| # | Acceptance Item | Status | Evidence |
|---|---|---|---|
| 1 | API / Agent Tool real file generation | PASS | `packages/artifact_generation/tests/test_api_and_security.py`, `test_artifact_generation.py`, `test_wave4_artifacts_evidence.py` |
| 2 | Real PDF / DOCX / XLSX / PPTX inspection | PASS | `test_camp_g_r3_r4_r5_closure.py` (real `pypdf`, `python-docx`, `openpyxl`, `python-pptx`, `pdftoppm`, `soffice`, `PIL`) |
| 3 | Intentional layout defect detection | PASS | PPTX EMU bbox overlap, CJK garbling (`\ufffd`), XLSX `#REF!`/`#DIV/0!`/invalid chart ref, blank pages |
| 4 | Repair re-render producing modified bytes | PASS | `test_r4_pptx_overflow_auto_repair_changes_bytes_fixes_defects_and_preserves_fidelity` |
| 5 | Safe rollback on repair failure / degradation | PASS | `test_r4_degraded_or_fidelity_violating_repair_candidate_is_rejected_and_rolled_back`, `R15-ART-002` fixed |
| 6 | User Revision Instruction fidelity | PASS | `test_r5_pptx_instruction_revision_targets_slide_and_preserves_others`, `test_r5_docx_html_xlsx_targeted_revisions_preserve_untouched_parts` |
| 7 | Original Artifact immutable preservation | PASS | `test_r5_api_compare_and_rollback_preserve_immutable_versions` |
| 8 | Version History & Comparison | PASS | `GET /v1/artifacts/generated/{id}`, `GET /{id}/compare?other_id=...`, `POST /{id}/rollback` |
| 9 | DeckCraft protocol verification | PASS (External Gate `EXT-DECKCRAFT-01` for upstream binary) | `test_deckcraft_protocol.py` (6/6 passed: SHA-256 pinning, symlink rejection, 12-tool allowlist, v0.16.0 stdio JSON-RPC `.deckcraft`/`.pptx`/`.pdf`/`.png`, Gateway hook, `python-pptx` fallback) |
| 10 | Live Tesseract Japanese OCR | PASS | `test_camp_g_evidence_ocr_ingestion.py` + benchmark (`請求書 合計 12,345円` via `tesseract 5.3.0` + `jpn+eng`) |
| 11 | EXIF 1..8 inverse coordinate transform | PASS | `test_camp_g_evidence_ocr_ingestion.py` (EXIF 3, 6, 8 verified pixel-exact against raw ground-truth coords; EXIF/GPS stripped) |
| 12 | Real `pdfplumber` PDF extraction | PASS | `test_camp_g_r14_pg_acceptance.py::test_r14_pdfplumber_real_pdf_and_resource_governor_benchmark` (`pdfplumber==0.11.11` locked & exported) |
| 13 | Kanaria Audio / Video Regression & Evidence separation | PASS | `test_kanaria_asr.py` (48 passed, 0 failed) + `test_camp_g_vision_audio_video.py` (11 passed: `audio_transcript` vs `video_keyframe`) |
| 14 | Canonical Evidence PG persistence | PASS | `test_camp_g_r14_pg_acceptance.py::test_r14_canonical_evidence_pg_persistence_contradiction_revocation_and_restart` |
| 15 | Evidence Revocation | PASS | Live PG revocation persists across fresh DB connection; active claim queries exclude revoked rows |
| 16 | Privacy Erasure & Retention GC | PASS | `test_k2_privacy_lifecycle.py` (27 passed on live PG) + `test_r14_privacy_erasure_and_retention_gc_on_live_pg` (0 orphaned rows across all 3 canonical tables) |
| 17 | Restart Persistence | PASS | Fresh `Database` + `CanonicalEvidenceStore` reads persisted observations, evidence, `refutes` + `value_conflict` contradictions |
| 18 | Tenant Isolation (`FORCE RLS`) | PASS | `test_r14_pg_rls_tenant_isolation_under_least_privilege_role` (`SET LOCAL ROLE aiagent_api`, cross-tenant returns 0 rows) |
| 19 | Resource Pressure (`ResourceGovernor`) | PASS | `test_r14_pdfplumber_real_pdf_and_resource_governor_benchmark` + `test_camp_g_privacy_sandbox_security.py` |
| 20 | Unified Rust Client Web / Desktop UI | PASS | `cargo test -p client-core -p client-runtime -p client-app-web -p client-app-desktop` (272+ passed), `wasm32-unknown-unknown` check PASS, `check_no_react_product.py` PASS, `R15-ART-001` desktop live wiring remediated |

## 2. Resource Benchmark (Measured in Local Sandbox)

| Workload | Measured Latency | Output / Details | Peak RSS |
|---|---:|---|---:|
| `pdfplumber` real PDF parse | `50.2 ms` | Native text + layout extraction (`pdfplumber==0.11.11`) | `47.2 MiB` |
| Live Japanese + English Tesseract OCR | `300.7 ms` | 5 regions (`['請求', '書', '合計', '12,345', '円']`, `jpn+eng`) | `47.2 MiB` |
| PDF visual raster QA (`pdftoppm` + `PIL`) | `~50 ms` | Page rasterization + blank/clipping check | `< 80 MiB` |
| DOCX/PPTX visual raster QA (`soffice` + `pdftoppm`) | `~1700 ms` | Isolated `-env:UserInstallation` LibreOffice profile | `< 220 MiB` |
| Docker image APT delta (`api`/`gateways`/`all` only) | N/A | `+12.22 MiB` (`fonts-ipafont-gothic` vs `91.0 MiB` Noto CJK) + Tesseract/Poppler (`runtime`/`sentinel`/`migrate` untouched: `+0 MiB`) | N/A |
