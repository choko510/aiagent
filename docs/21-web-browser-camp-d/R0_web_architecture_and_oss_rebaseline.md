# CAMP-D R0 — Web Architecture & OSS Rebaseline

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Branch**: `integration/web-browser-engine-product-closure`
- **Baseline `main` Commit**: `83bcb64` (post-CAMP-K: PR #179 K1 + PR #180 K2 + PR #177 Universal Connectivity merged)
- **Audit Reference**: `SPEC-AUDIT-01` / R17, PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Rebaseline Date**: `2026-12-12`

## 1. Upstream Baseline Verification

| Dependency | Status on `main` | Reference |
|---|---|---|
| CAMP-K Phase K1 (Capability Gate, ResourceGovernor, Observability, Security) | Merged | PR #179 (`ad77e6d`) |
| CAMP-K Phase K2 (Privacy Lifecycle, DSAR, Erasure, Legal Hold, Retention GC, Migration 0071) | Merged | PR #180 (`83bcb64`) |
| Universal Connectivity & Remote Access | Merged | PR #177 |
| X Connector 2.0 | Merged (`production_ready`, do not reimplement) | PR #172 |
| Unified Rust Client (`client-ui-rs/`) | Merged | PR #173 |
| CAMP-A / CAMP-G | Not yet merged on `main` | Shared-file boundaries observed (`executors.py`, `domain/tools.py`, `compose.yaml`, Canonical Evidence boundary) |

## 2. Scope: 14 Target Findings & 104 UNCONFIRMED Requirements

### 2.1 Target Findings (`SPEC-AUDIT-01`)

| Finding ID | Severity | Baseline Status | Target Round |
|---|---|---|---|
| `SPEC-GAP-0001` | P3 | `EXPERIMENTAL` (Jev adapter stub without upstream core/IPC) | R7 |
| `SPEC-GAP-0002` | P3 | `EXPERIMENTAL` (Lightpanda adapter `shutil.which` only, no CDP/launch) | R7 |
| `SPEC-GAP-0003` | P2 | Dead arithmetic `ScraplingAdapter` stub; offline role covered by `lxml`/`bs4` | R6 |
| `SPEC-GAP-0011` | P2 | SearXNG omitted from Docker Compose despite `searxng` default | R4 |
| `SPEC-GAP-0034` | P1 | Production search silently falls back to `MockSearchExecutor`; Compose unwired | R1, R4 |
| `SPEC-GAP-0035` | P1 | Split-brain `SearchRouter` vs single-provider `SearchRouterExecutor` | R2, R3 |
| `SPEC-GAP-0036` | P2 | Learned Browser Actions unwired in production; PG helpers bypass re-auth | R11 |
| `SPEC-GAP-0037` | P1 | Browser Live Observation unconditionally hard-disabled in `production` | R9, R13 |
| `SPEC-GAP-0038` | P1 | Human Takeover / Login Handoff lacks interactive control, tickets, UI auth | R10 |
| `SPEC-GAP-0039` | P1 | Web Extraction Engine & HTTP/Browser artifact sinks hard-disabled in `production` | R12, R13 |
| `SPEC-GAP-0040` | P2 | Browser Action Engine forces `allow_js=False`, aborts network, only 3 actions | R5, R8 |
| `SPEC-GAP-0041` | P3 | `LightpandaAdapter` experimental probe only (per `ADR-005`) | R7 |
| `SPEC-GAP-0042` | P3 | `JevAdvisoryAdapter` experimental proposal filter only (per `ADR-005`) | R7 |
| `SPEC-GAP-0043` | P3 | `ScraplingAdapter` dead helper; offline extraction replaced by `lxml`/`bs4` | R6 |

### 2.2 Assigned UNCONFIRMED Requirements (104 Total)

From `docs/19-production-foundation-camp-k/unconfirmed-requirement-inventory.json` (`handoff_campaign == "CAMP-D"`):
- `docs/04-web-browser/search-router.md`: 19
- `docs/04-web-browser/browser-session-manager.md`: 16
- `docs/04-web-browser/browser-action-engine.md`: 12
- `docs/04-web-browser/data-extraction-and-normalization.md`: 12
- `docs/04-web-browser/http-fetch.md`: 11
- `docs/04-web-browser/jev-adapter.md`: 9
- `docs/04-web-browser/login-challenges-human-handoff.md`: 9
- `docs/04-web-browser/lightpanda-adapter.md`: 8
- `docs/04-web-browser/scrapling-sidecar.md`: 8
- **Normative breakdown**: MUST=75, SHOULD=11, CONDITIONAL=18 (Total=104).

## 3. Existing Codebase Inventory (`main` @ `83bcb64`)

### 3.1 Search & HTTP Fetch
- `backend/packages/gateways/src/aiagent_gateways/web_fetch.py`: `HttpFetchExecutor` (SSRF-safe DNS vetting, IP pinning, Sentinel proxy permit, 1 MiB cap, redirect validation) and single-provider `SearchRouterExecutor`.
- `backend/packages/gateways/src/aiagent_gateways/executors.py`: `MockSearchExecutor` silently selected when `AIAGENT_SEARCH_URL` is unset (no production fail-closed guard).
- `backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py`: Unwired `SearchRouter`, `LightpandaAdapter`, `ScraplingAdapter`.

### 3.2 Browser Engine, Live Observation, Takeover & Learned Actions
- `backend/packages/browser/src/aiagent_browser/worker.py`: Sandboxed Playwright Chromium worker (`chromium_sandbox=True`), currently hard-forcing `allow_js=False` and aborting all network requests.
- `backend/packages/browser/src/aiagent_browser/lifecycle_manager.py`: Zero-idle `OnDemandBrowserManager` with reap protection.
- `backend/packages/browser/src/aiagent_browser/pg_fence.py`: PostgreSQL `SECURITY DEFINER` lease/scope fencing.
- `backend/packages/browser/src/aiagent_browser/live_observe.py`: Dual-stage `PrivacyGate`, bounded volatile frame queue, currently hard-returning `BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED` in `production`.
- `backend/packages/browser/src/aiagent_browser/takeover_controller.py`: `BrowserSessionControl` (currently dead code).
- `backend/packages/browser/src/aiagent_browser/learned_actions.py`: `LearnedBrowserActionEngine` (currently unwired).
- `backend/packages/browser/src/aiagent_browser/jev_adapter.py`: `JevAdvisoryAdapter` (experimental, unwired).
- `backend/packages/browser/src/aiagent_browser/service.py`: `BrowserSessionService` with unwired PG learned-action helpers and takeover hooks.
- `backend/packages/gateways/src/aiagent_gateways/browser_executor.py`: `BrowserSessionExecutor` with `navigate`/`click`/`submit` and `storageState` AES-GCM restore.
- `backend/packages/api/src/aiagent_api/browser_observe_routes.py` & `app.py`: Live observation WebSocket/REST and takeover endpoints.

### 3.3 Web Extraction
- `backend/packages/web_extraction/src/aiagent_web_extraction/worker.py`, `extractor.py`, `service.py`, `adapters.py`: Isolated `python -I` subprocess extractor (`lxml` + `beautifulsoup4` + `cssselect`) + AES-256-GCM `PostgresWebArtifactStore`; currently hard-disabled in `production` (`WEB_EXTRACTION_PRODUCTION_DISABLED`).
- `backend/packages/gateways/src/aiagent_gateways/extraction_executor.py` & `backend/packages/api/src/aiagent_api/extraction_routes.py`: Extraction tool executor and REST routes.

### 3.4 Capability Gate, Compose & Rust Client
- `backend/packages/core/src/aiagent_core/capability_gate.py`: `browser_live_observe` and `web_extraction` currently registered as `unimplemented_or_pending_campaign` owned by `CAMP-D`.
- `deploy/compose/compose.yaml`, `compose.core-2g.yaml`, `compose.standard-4g.yaml`, `compose.expanded-8g.yaml`: No SearXNG service or search env wiring.
- `client-ui-rs/`: Connects to live observation stream and takeover `start`/`complete`/`abort`, missing `takeover/authenticate` / interactive handoff wiring.

## 4. External OSS Rebaseline (Pinned Versions & Compatibility, 2026-12-12)

| OSS / Service | Latest Stable / Ref | License | Language | Maintenance | Est. Memory | Compatibility & Decision |
|---|---|---|---|---|---|---|
| **SearXNG** (`searxng/searxng`) | `main` @ `810901e` (2026-12) / Docker `searxng/searxng` | AGPL-3.0 | Python | Active (~40k stars; `searxng-docker` archived 2026-03) | ~150–256 MB | **Adopt (Optional Compose Profile)**: Sidecar container via HTTP JSON API; never mandatory on `core-2g`. |
| **Brave Search API** | REST v1 (`/res/v1/web/search`) | Commercial API ($5/1k req, $5/mo free credit) | HTTP/JSON | Official active API | ~0 MB local | **Adopt (Official External Provider)**: Primary official API fallback/multi-provider target. |
| **Playwright** (`microsoft/playwright`) | Installed in `backend/uv.lock` | Apache-2.0 | Python + Chromium | Active | ~250–500 MB/session (on-demand reaped) | **Retain as Required Baseline** (`ADR-004`). |
| **Scrapling** (`D4Vinci/Scrapling`) | `0.5.3` | BSD-3-Clause | Python | Active | +50–150 MB (base) / +500 MB+ (`[fetchers]`) | **Evaluate in R6**: Compare real DOM extraction & adaptive matching against existing `lxml`+`bs4`+`cssselect`; avoid anti-bot/stealth surface. |
| **Lightpanda** (`lightpanda-io/browser`) | `1.0.7` (2026-12-04) / nightly binary | **AGPL-3.0-only** | Zig | Active (~34k stars) | ~123 MB peak (upstream 100-page bench) | **EXPERIMENTAL (R7)**: Optional feature flag + CDP probe + Chromium fallback; AGPL-3.0 copyleft & incomplete JS/CDP parity prevent default adoption. |
| **Jev Browser** (`jkudish/jev-browser`) | rev `b767894987cd` | MIT | JS/V8 runtime (22+) | Active (small community) | JS/V8 runtime runtime + external TypeSafe API | **EXPERIMENTAL (R7)**: Optional feature flag only; requires JS/V8 runtime + TypeSafe credentials; no verified per-action approval middleware in upstream loop. |

## 5. Shared File & Wave Coordination Plan

- **Wave D2 (3 Parallel Subagents)**:
  - **Agent 1 (R1–R4 Search)**: `web_fetch.py`, new canonical `search_router.py` in `aiagent_gateways`, minimal search wiring in `executors.py`, `deploy/compose/compose.searxng.yaml` + optional env passthrough.
  - **Agent 2 (R5/R8 Browser)**: `aiagent_browser/worker.py`, `aiagent_browser/contracts.py`, `aiagent_gateways/browser_executor.py` (orchestration + full Browser Action Engine + safe controlled JS rendering).
  - **Agent 3 (R6/R7 OSS)**: `aiagent_web_extraction/search_and_adapters.py`, `aiagent_browser/jev_adapter.py`, real DOM Scrapling benchmark & R6/R7 reports.
- **Wave D3 (3 Parallel Subagents)**:
  - **Agent 1 (R9/R10)**: Live Observation + Human Takeover / Login Handoff + Rust Client UI wiring.
  - **Agent 2 (R11)**: Learned Browser Actions production wiring, PG replay with re-authorization & drift fallback.
  - **Agent 3 (R12)**: Web Extraction production sink, bounded processing, prompt-injection isolation, CAMP-G Evidence boundary.
- **Wave D4 (R13–R15)**: Capability Gate activation (`browser_live_observe`, `web_extraction`), ResourceGovernor + Privacy Lifecycle verification, real PostgreSQL + Playwright + local Web Fixture E2E, up to 3 independent reviewer audits & remediation, 14-Finding & 104-UNCONFIRMED closure ledger, Draft PR.
