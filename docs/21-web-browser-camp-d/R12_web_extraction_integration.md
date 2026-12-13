# CAMP-D R12 — Web Extraction Product Integration

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Round / Mission**: `R12` (Wave D3 Agent 3)
- **Target Findings & Requirements**: `SPEC-GAP-0039`, `EXT-001`, `EXT-002`
- **Branch**: `integration/web-browser-engine-product-closure`

## 1. Summary of Changes

### 1.1 Live Production Gate Contract (`service.py`, `extraction_routes.py`)
- Added `evaluate_web_extraction_production_gates(env=None) -> tuple[bool, str, tuple[str, ...]]` in `aiagent_web_extraction/service.py`.
- Verifies all four concrete production prerequisites (never relying on bare env self-assertion):
  1. `web_extraction_enabled`: `AIAGENT_WEB_EXTRACTION_ENABLED` is truthy (`1`, `true`, `yes`, `on`).
  2. `artifact_encryption_key_ring`: valid 256-bit AES-256-GCM key ring configured via `AIAGENT_WEB_ARTIFACT_KEYS`, `AIAGENT_WEB_ARTIFACT_KEY`, `AIAGENT_WEB_EXTRACTION_KEYS`, `AIAGENT_WEB_EXTRACTION_KEY`, or any corresponding `*_FILE` path.
  3. `isolated_subprocess_worker`: isolated `python -I` subprocess worker mode with socket/DNS blocking and POSIX rlimits is active (rejects `AIAGENT_WEB_EXTRACTION_IN_PROCESS=1` / `AIAGENT_WEB_EXTRACTION_ALLOW_IN_PROCESS=1`).
  4. `sentinel_egress_proxy`: `AIAGENT_EGRESS_PROXY` is configured with a valid `http://` or `https://` URL and hostname.
- Updated `web_extraction_availability_decision(profile=..., enabled=..., env=...)` so `production` profile delegates directly to `evaluate_web_extraction_production_gates()` (failing closed with exact unmet gates when unsatisfied, allowing when all prerequisites are met). Wave D4 R13 will wire this into `aiagent_core.capability_gate.py`.
- Updated `extraction_routes.py` `_web_extraction_runtime_probe` and `GET /v1/web-extraction/capabilities` to expose live `productionReady` and `productionUnmetGates`.

### 1.2 Web Extraction Artifact Contract & Automatic Sink (`contracts.py`, `extraction_executor.py`)
- Added `WebExtractionArtifact`, `QualityState`, `BoundedExtractionPolicy`, and `build_web_extraction_artifact()` in `contracts.py`, plus `quality_state`, `trust_level`, `executable_instructions`, `extraction_method`, and `evidence_reference` on `ExtractResult`.
- Every extracted HTTP or Browser payload produces the complete 10-field `WebExtractionArtifact`:
  - `source_url`, `retrieved_at`, `content_hash` (SHA-256), `extraction_method` (`lxml_subprocess` / `lxml_adaptive` / `browser_dom`), `structured_fields`, `tables`, `text`, `provenance` (`fetcher`, `status`, `redirect_chain`, `extraction_worker_version`), `evidence_reference`, and `quality_state` (`complete`, `partial`, `truncated_bounded`, `degraded`, `failed`).
- Added `WebExtractionArtifactSink` in `extraction_executor.py` and wired it into `WebExtractionToolExecutor` (`attach_to_http_executor`, `attach_to_browser_executor`, `record_http_response`, `record_browser_snapshot`) so fetched HTTP and Browser payloads flow automatically into encrypted artifact persistence with provenance and redirect-chain tracking.

### 1.3 Bounded Large-Content Processing & Prompt-Injection Isolation (`contracts.py`, `service.py`)
- Implemented `BoundedExtractionPolicy`, `bound_raw_bytes()`, `count_html_dom_nodes()`, `apply_extraction_bounds()`, and `WebExtractionService.extract_bounded_bytes()` enforcing `max_raw_bytes`, `max_text_chars`, `max_tables`, `max_fields`, and `max_dom_nodes` while cleanly setting `quality_state="truncated_bounded"` on truncation.
- Implemented `isolate_prompt_injection()` enforcing `trust_level="UNTRUSTED_WEB_CONTENT"` and `executable_instructions=False` on all extracted web content, detecting `"ignore previous instructions"`, `"call tool"` / tool directives, HTML comment directives, hidden CSS directives (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `hidden`, `aria-hidden="true"`), and invisible Unicode vectors (`\u200b-\u200f`, bidi overrides), flagging them in `prompt_injection_signals` and stripping invisible vectors from extracted text.

### 1.4 Privacy Lifecycle & CAMP-G Canonical Evidence Boundary (`service.py`, `adapters.py`, `extraction_routes.py`)
- Added `PrivacyErasureReport` (`store_id="pg_web_extraction_artifacts"`, `tombstone_ref`) and tenant/owner-scoped hard deletion hooks (`erase_owner_data`, `erase_tenant_data`, `erase_owner_jobs`, `delete_artifact`) across `WebExtractionService`, `PostgresWebArtifactStore`, `PostgresWebJobStore`, `InMemoryWebArtifactStore`, `InMemoryWebJobStore`, and `DELETE /v1/web-extraction/artifacts/{artifact_id}` for CAMP-K2 Privacy Lifecycle compatibility.
- Defined the **CAMP-G Canonical Evidence Boundary** in `adapters.py` (`CANONICAL_EVIDENCE_STORAGE_OWNER = "CAMP-G"`, `PARALLEL_EVIDENCE_STORE_FORBIDDEN = True`, `canonical_evidence_reference()`, `EvidenceProjection`, `project_to_camp_g_evidence()`), emitting immutable pointers bound to `artifact_id` + SHA-256 `content_hash` and forbidding parallel Evidence Store tables inside `web_extraction`.

## 2. Files Modified / Created

- `backend/packages/web_extraction/src/aiagent_web_extraction/contracts.py`
- `backend/packages/web_extraction/src/aiagent_web_extraction/service.py`
- `backend/packages/web_extraction/src/aiagent_web_extraction/adapters.py`
- `backend/packages/gateways/src/aiagent_gateways/extraction_executor.py`
- `backend/packages/api/src/aiagent_api/extraction_routes.py`
- `backend/packages/web_extraction/tests/test_camp_d_extraction_integration.py`
- `docs/21-web-browser-camp-d/R12_web_extraction_integration.md`
