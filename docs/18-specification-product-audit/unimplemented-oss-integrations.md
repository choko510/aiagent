# Unimplemented, Mocked, and Container-Missing OSS Integrations

- **Audit ID**: `SPEC-AUDIT-01-R2` (Wave 5 Agent A)
- **Pinned HEAD**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Total Concrete R2 Findings**: `12` (`P1`: 7, `P2`: 4, `P3`: 1)

## Quick Ledger

| Category | OSS | Verdict | Finding ID | Severity |
|---|---|---|---|---|
| Adapter Without Upstream | Jev Browser (`jev-browser`) | `ADAPTER_WITHOUT_UPSTREAM` | `SPEC-GAP-R2-001` | P1 |
| Adapter Without Upstream | Lightpanda (`lightpanda`) | `ADAPTER_WITHOUT_UPSTREAM` | `SPEC-GAP-R2-002` | P1 |
| Adapter Without Upstream | Scrapling (`scrapling`) | `ADAPTER_WITHOUT_UPSTREAM` | `SPEC-GAP-R2-003` | P1 |
| Unmerged Open PR | TwiFork & twscrape (PR #172) | `IN_OPEN_PR` | `SPEC-GAP-R2-004` | P1 |
| Missing in Docker Image | Tesseract OCR (`tesseract`) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-005` | P1 |
| Missing Extra in Dockerfile | `pdfplumber` (`[pdf]` extra) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-006` | P1 |
| Spec Only / Transitive API | OpenTelemetry SDK (`opentelemetry-sdk`) | `SPEC_ONLY` | `SPEC-GAP-R2-007` | P1 |
| Missing in Cell Image | SCIP (`scip-python` 0.6.8 + Node) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-008` | P2 |
| Missing in Cell + Unwired | ntlint (`noul-testlint` 0.1.1) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-009` | P2 |
| Missing Binary in Image | DeckCraft MCP (`deckcraft-mcp`) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-010` | P2 |
| Missing Compose Service | SearXNG (`searxng`) | `PARTIALLY_INTEGRATED` | `SPEC-GAP-R2-011` | P2 |
| Packaging / Candidate Drift | Pillow `[image]` extra, PyMuPDF, PaddleOCR | `PARTIALLY_INTEGRATED` / `CANDIDATE_ONLY` | `SPEC-GAP-R2-012` | P3 |

## Detailed Findings

### SPEC-GAP-R2-001 (P1) — Jev Browser (jev-browser) is an adapter without upstream binary, library, or IPC transport
- **Specification Status**: `EXPERIMENTAL` | **Implementation**: `STUB_OR_MOCK` | **Reachability**: `GATED_OFF` | **Branch**: `ON_MAIN`
- **Expected**: When Jev advisory mode is enabled, BrowserService obtains advisory action proposals from jev-browser and filters them fail-closed before execution.
- **Actual**: JevAdvisoryAdapter in backend/packages/browser/src/aiagent_browser/jev_adapter.py (87 lines) is a pure-Python allowlist filter over caller-supplied ActionProposal lists. Zero jev-browser package, binary, or IPC connection exists.
- **Evidence**: backend/packages/browser/src/aiagent_browser/jev_adapter.py:1-87, backend/packages/browser/src/aiagent_browser/service.py:35,135, deploy/docker/Dockerfile and Dockerfile.cell contain zero jev-browser packages or binaries
- **Remediation**: Either integrate and pin the real jev-browser runtime behind Sentinel/Cell isolation or formally reclassify Jev as DEFERRED/REJECTED in specs and remove the misleading adapter.

### SPEC-GAP-R2-002 (P1) — Lightpanda adapter only implements shutil.which probe with zero CDP/launch/fetch implementation and no Docker binary
- **Specification Status**: `EXPERIMENTAL` | **Implementation**: `STUB_OR_MOCK` | **Reachability**: `UNREACHABLE` | **Branch**: `ON_MAIN`
- **Expected**: LightpandaAdapter launches or connects to Lightpanda headless browser for lightweight web extraction with fallback to Playwright/httpx.
- **Actual**: LightpandaAdapter in backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py only implements probe() calling shutil.which('lightpanda'), gated by AIAGENT_LIGHTPANDA_ENABLED=0. No process launch, CDP client, or fetch path exists, and no Lightpanda binary is installed in Docker/Cell images.
- **Evidence**: backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py, deploy/docker/Dockerfile and Dockerfile.cell omit lightpanda binary
- **Remediation**: Either wire real Lightpanda CDP execution + pinned binary in Dockerfile.cell or formally mark Lightpanda DEFERRED and remove the probe-only stub.

### SPEC-GAP-R2-003 (P1) — Scrapling adapter is a static arithmetic stub with zero scrapling package dependency or import
- **Specification Status**: `ACTIVE_OPTIONAL` | **Implementation**: `STUB_OR_MOCK` | **Reachability**: `UNREACHABLE` | **Branch**: `ON_MAIN`
- **Expected**: When AIAGENT_SCRAPLING_ENABLED=1, web_extraction uses Scrapling's adaptive selector engine to survive DOM layout changes.
- **Actual**: ScraplingAdapter in backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py only exposes an enabled flag and static compare_with_baseline() arithmetic. scrapling is absent from pyproject.toml and uv.lock; zero scrapling imports exist.
- **Evidence**: backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py, backend/packages/web_extraction/pyproject.toml, backend/uv.lock contains 0 occurrences of scrapling
- **Remediation**: Add scrapling as an explicit dependency and wire its Adaptor into web_extraction behind Sentinel, or reclassify Scrapling as CANDIDATE_ONLY and delete the stub.

### SPEC-GAP-R2-004 (P1) — TwiFork and twscrape (X Connector 2.0) are absent from main HEAD and blocked in open PR #172
- **Specification Status**: `ACTIVE_OPTIONAL` | **Implementation**: `NOT_IMPLEMENTED` | **Reachability**: `UNREACHABLE` | **Branch**: `IN_OPEN_PR`
- **Expected**: X Connector 2.0 provides dual-provider read-only X/Twitter retrieval via TwiFork (primary) and twscrape (secondary) plus Official X API.
- **Actual**: 0 occurrences of twifork or twscrape exist on main HEAD 64cc9948cdb4f5ebab8084e2358809a7da663ceb. The full 92-file implementation (migration 0067) resides unmerged in Open PR #172 (head 34a20a587da021a246bdd5809fba9582cd5a64dd) with status X_CONNECTOR_BLOCKED_INTERNAL_INTEGRATION.
- **Evidence**: grep for twifork|twscrape across /tmp/aiagent-md at HEAD 64cc9948 returns 0 hits, backend/uv.lock has 0 occurrences of twscrape or twifork
- **Remediation**: Resolve internal integration blockers on PR #172 and merge with Sentinel-routed live/mock verification.

### SPEC-GAP-R2-005 (P1) — Tesseract OCR binary is missing from production Docker/Cell images and has zero automated tests
- **Specification Status**: `ACTIVE_REQUIRED` | **Implementation**: `PARTIAL` | **Reachability**: `REACHABLE_FAILS_IN_CONTAINER` | **Branch**: `ON_MAIN`
- **Expected**: Multimodal image and scanned-PDF parsers perform local offline OCR via Tesseract (including Japanese/English) inside production containers.
- **Actual**: TesseractOcr in backend/packages/multimodal/src/aiagent_multimodal/ocr/tesseract.py invokes 'tesseract' via subprocess, but neither deploy/docker/Dockerfile nor Dockerfile.cell installs tesseract-ocr or language traineddata. Every container OCR call raises TesseractUnavailable. Additionally, 0 test files in backend/ test TesseractOcr.
- **Evidence**: backend/packages/multimodal/src/aiagent_multimodal/ocr/tesseract.py:29-66, backend/packages/multimodal/src/aiagent_multimodal/parsers/image.py:209, backend/packages/multimodal/src/aiagent_multimodal/parsers/pdf.py:269, deploy/docker/Dockerfile and Dockerfile.cell contain 0 references to tesseract
- **Remediation**: Install tesseract-ocr, tesseract-ocr-eng, and tesseract-ocr-jpn in deploy/docker/Dockerfile (api/gateways/all) and add an automated OCR test using a small PNG fixture.

### SPEC-GAP-R2-006 (P1) — pdfplumber optional extra is omitted from Dockerfile uv export, disabling native PDF text/table extraction in production images
- **Specification Status**: `ACTIVE_REQUIRED` | **Implementation**: `PARTIAL` | **Reachability**: `REACHABLE_FAILS_IN_CONTAINER` | **Branch**: `ON_MAIN`
- **Expected**: Production containers extract native text and tables from PDF attachments using pdfplumber after preflight validation.
- **Actual**: backend/packages/multimodal/pyproject.toml declares pdfplumber only under [project.optional-dependencies] pdf = ['pdfplumber>=0.11.10,<0.12']. deploy/docker/Dockerfile:23 executes `uv export --locked --no-dev --no-hashes --no-editable --package ...` without `--extra pdf` (or `--all-extras`), so pdfplumber is NOT installed in production Docker images.
- **Evidence**: backend/packages/multimodal/pyproject.toml, backend/packages/multimodal/src/aiagent_multimodal/parsers/pdf.py:94,117, deploy/docker/Dockerfile:23 (`uv export --locked --no-dev --no-hashes --no-editable` omits `--extra pdf`)
- **Remediation**: Promote pdfplumber to a core dependency of aiagent-multimodal (or pass `--extra pdf` in Dockerfile) and add a `build.sh` entrypoint assertion `import pdfplumber`.

### SPEC-GAP-R2-007 (P1) — OpenTelemetry SDK and instrumentation are completely absent (opentelemetry-api is transitive-only with zero imports)
- **Specification Status**: `ACTIVE_REQUIRED` | **Implementation**: `NOT_IMPLEMENTED` | **Reachability**: `UNREACHABLE` | **Branch**: `ON_MAIN`
- **Expected**: Backend services emit OpenTelemetry traces and metrics correlating run_id/task_id across API, runtime, gateways, and Sentinel.
- **Actual**: Neither opentelemetry-api nor opentelemetry-sdk is declared in any pyproject.toml. opentelemetry-api==1.45.2 appears in backend/uv.lock solely as a transitive dependency; opentelemetry-sdk is absent; grep across backend/packages/ finds 0 imports and 0 tests.
- **Evidence**: 0 imports of opentelemetry across backend/packages/, backend/uv.lock has opentelemetry-api==1.45.2 (transitive) and 0 occurrences of opentelemetry-sdk
- **Remediation**: Add opentelemetry-api, opentelemetry-sdk, and opentelemetry-exporter-otlp to aiagent-core and instrument FastAPI, runtime worker, gateways, and Sentinel (or formally downgrade OTel to OPTIONAL/DEFERRED in specs).

### SPEC-GAP-R2-008 (P2) — SCIP indexer (scip-python 0.6.8) and Node.js runtime are absent from Dockerfile.cell
- **Specification Status**: `ACTIVE_REQUIRED` | **Implementation**: `PARTIAL` | **Reachability**: `REACHABLE_FAILS_IN_CONTAINER` | **Branch**: `ON_MAIN`
- **Expected**: Cell containers pre-provision Node.js and scip-python 0.6.8 on a read-only mount so DEV-13 can generate and decode SCIP indexes.
- **Actual**: scip_decode_worker.py and scip_pb2.py genuinely decode SCIP protobufs, and indexer_recipe.py defines fixed paths `/usr/local/bin/node` and `/usr/local/lib/scip-python/index.js` (0.6.8). However, deploy/docker/Dockerfile.cell installs ONLY Python, pydantic, jsonschema, and playwright+chromium — neither Node.js nor scip-python is provisioned.
- **Evidence**: backend/packages/development/src/aiagent_development/code_intelligence/indexer_recipe.py:19-53, deploy/docker/Dockerfile.cell contains 0 references to node or scip-python
- **Remediation**: Provision pinned Node.js + scip-python 0.6.8 on a read-only path in Dockerfile.cell (or a dedicated dev-cell target) and add a Cell container smoke test.

### SPEC-GAP-R2-009 (P2) — ntlint (noul-testlint 0.1.1) binary is absent from Dockerfile.cell and ntlint_provider is unregistered with ToolGateway and refused by Sentinel
- **Specification Status**: `ACTIVE_OPTIONAL` | **Implementation**: `LIBRARY_ONLY` | **Reachability**: `UNREACHABLE` | **Branch**: `ON_MAIN`
- **Expected**: DEV-15 test-quality linting executes pinned noul-testlint 0.1.1 inside a read-only Cell toolchain behind ToolGateway.
- **Actual**: ntlint_toolchain.py expects `/usr/local/bin/node` and `/usr/local/lib/aiagent-ntlint/node_modules/noul-testlint/dist/main.mjs` (absent from Dockerfile.cell). Furthermore, backend/packages/gateways/src/aiagent_gateways/ntlint_provider.py explicitly states: 'This internal building block is not registered with ToolGateway or a Cell... The ntlint ToolSpec currently has no egress destination, so the real Sentinel refuses this path.'
- **Evidence**: backend/packages/gateways/src/aiagent_gateways/ntlint_provider.py:1-30, backend/packages/development/src/aiagent_development/ntlint_toolchain.py:15-68, deploy/docker/Dockerfile.cell contains 0 references to noul-testlint or aiagent-ntlint
- **Remediation**: Bundle pinned noul-testlint 0.1.1 in the dev Cell image and register ntlint execution as a local Cell tool (no external egress needed) in ToolGateway.

### SPEC-GAP-R2-010 (P2) — DeckCraft MCP binary is absent from Docker/Cell images; production PPTX generation always falls back to python-pptx
- **Specification Status**: `ACTIVE_OPTIONAL` | **Implementation**: `PARTIAL` | **Reachability**: `GATED_OFF` | **Branch**: `ON_MAIN`
- **Expected**: Optional DeckCraft MCP renderer can be enabled via pinned binary for enhanced PPTX deck generation.
- **Actual**: DeckCraftSlotRenderer in renderers.py implements real SHA-256 verification and stdio JSON-RPC invocation when AIAGENT_DECKCRAFT_MCP_BIN, AIAGENT_DECKCRAFT_MCP_SHA256, and AIAGENT_DECKCRAFT_ISOLATED=1 are set. However, no DeckCraft binary is packaged in Dockerfile or Dockerfile.cell, and no live upstream DeckCraft compatibility test exists; production always uses python-pptx.
- **Evidence**: backend/packages/artifact_generation/src/aiagent_artifact_generation/renderers.py:284-465, backend/packages/artifact_generation/src/aiagent_artifact_generation/versioning_and_deckcraft.py:29-48, deploy/docker/Dockerfile and Dockerfile.cell contain 0 references to deckcraft
- **Remediation**: Either ship an optional pinned DeckCraft image target and run upstream compatibility verification, or document DeckCraft as bring-your-own-binary optional plugin.

### SPEC-GAP-R2-011 (P2) — SearXNG service container is omitted from deploy/compose/compose.yaml despite searxng being the default AIAGENT_SEARCH_BACKEND
- **Specification Status**: `ACTIVE_REQUIRED` | **Implementation**: `PARTIAL` | **Reachability**: `REQUIRES_EXTERNAL_CONFIG` | **Branch**: `ON_MAIN`
- **Expected**: Self-hosted Docker Compose deployment includes an out-of-the-box SearXNG service (or documented profile) matching the default AIAGENT_SEARCH_BACKEND=searxng.
- **Actual**: SearchRouterExecutor in web_fetch.py genuinely implements SearXNG JSON and Brave Search API over Sentinel, and executors.py defaults AIAGENT_SEARCH_BACKEND to 'searxng'. However, deploy/compose/compose.yaml defines zero searxng service, so web search does not work out of the box in Docker Compose without an external search server or Brave API key.
- **Evidence**: backend/packages/gateways/src/aiagent_gateways/web_fetch.py:589-671, backend/packages/gateways/src/aiagent_gateways/executors.py:335, deploy/compose/compose.yaml contains 0 occurrences of searxng
- **Remediation**: Add an optional `searxng` service (e.g. under `profiles: [search]` or default stack) with pinned digest and Sentinel egress allowlist in deploy/compose/compose.yaml.

### SPEC-GAP-R2-012 (P3) — Multimodal Pillow optional extra has zero direct imports in aiagent-multimodal while PyMuPDF/PaddleOCR remain spec-only candidates
- **Specification Status**: `ACTIVE_OPTIONAL` | **Implementation**: `PARTIAL` | **Reachability**: `UNUSED_EXTRA` | **Branch**: `ON_MAIN`
- **Expected**: Declared optional dependencies in aiagent-multimodal correspond to real code paths, and unchosen candidates (PyMuPDF, PaddleOCR) are clearly marked as non-adopted.
- **Actual**: backend/packages/multimodal/pyproject.toml declares `image = ['Pillow>=12.2,<14']` and `__init__.py` claims Pillow is lazily imported, yet 0 files in aiagent_multimodal/src import PIL/Pillow (image parsing uses pure-Python header inspection). PyMuPDF and PaddleOCR have 0 occurrences in code or lockfiles.
- **Evidence**: backend/packages/multimodal/pyproject.toml, backend/packages/multimodal/src/aiagent_multimodal/__init__.py:11-12, backend/uv.lock includes pillow==13.0.0 transitively via matplotlib/reportlab
- **Remediation**: Remove the unused `[image]` Pillow extra and stale docstring reference in aiagent-multimodal (or wire Pillow only if image transcoding is required), and mark PyMuPDF/PaddleOCR explicitly as CANDIDATE_ONLY in docs/15-multimodal.

