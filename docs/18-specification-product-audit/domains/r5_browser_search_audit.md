# SPEC-AUDIT-01 — R5 Product Audit: Web, Browser, Search & Extraction

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Branch**: `audit/spec-to-product-exhaustive`
- **Scope**: Search Router, HTTP Fetch, Browser Session, Browser Action Engine, Jev, Lightpanda, Scrapling, Browser Live Observation, Human Takeover, Login Handoff, Learned Browser Actions, Web Extraction, Source Evidence.

## Executive Summary

| Severity | Count | Finding IDs |
|---|---:|---|
| **P0** | 0 | — |
| **P1** | 6 | `SPEC-GAP-R5-001` .. `SPEC-GAP-R5-006` |
| **P2** | 1 | `SPEC-GAP-R5-007` |
| **P3** | 3 | `SPEC-GAP-R5-008` .. `SPEC-GAP-R5-010` |

### Mandatory Deep Checks Verdict

1. **Lightpanda (`SPEC-GAP-R5-008`, P3 / `EXPERIMENTAL`)**: `LightpandaAdapter` (`backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py:83-116`) is **only** a `shutil.which("lightpanda")` binary probe + env flag check with zero CDP connection, capability probe, or browser execution, and is initialized as a dead attribute on `WebExtractionService` (`service.py:983`). Per `ADR-005 (EXPERIMENT)` and `docs/04-web-browser/lightpanda-adapter.md §0`, Lightpanda is explicitly **EXPERIMENTAL** (Chromium is the required baseline per `ADR-004`), so this is **not** a default-enabled MUST failure.
2. **Scrapling (`SPEC-GAP-R5-010`, P3 / `REPLACED_EQUIVALENT` + dead stub)**: `ScraplingAdapter` (`search_and_adapters.py:130-159`) is **only** an unwired arithmetic comparison helper with zero Scrapling import or RPC. However, the team explicitly evaluated `scrapling 0.5.2` and **concretely replaced** its offline parser role with `lxml(resolve_entities=False, no_network=True)` + `beautifulsoup4` + `cssselect` inside `SubprocessWebExtractionWorker` (`aiagent_web_extraction/__init__.py:3-10`) to avoid carrying `StealthyFetcher`/`Fetcher` surface. (The separate production blocker is that `SubprocessWebExtractionWorker` itself is hard-disabled in `production` profile — see `SPEC-GAP-R5-006`.)
3. **Jev (`SPEC-GAP-R5-009`, P3 / `EXPERIMENTAL`)**: `JevAdvisoryAdapter` (`backend/packages/browser/src/aiagent_browser/jev_adapter.py:32-87`) is **only** an in-memory proposal filter with zero Jev core, LLM transport, or Playwright Page integration, initialized as a dead attribute on `BrowserSessionService` (`service.py:135`). Per `ADR-005 (EXPERIMENT)` and `docs/04-web-browser/jev-adapter.md §2026-11-09`, Jev is explicitly **EXPERIMENTAL**, so this is **not** a default-enabled MUST failure.
4. **Search Router (`SPEC-GAP-R5-001`, `SPEC-GAP-R5-002`, P1 / `MAJOR_GAP`)**:
   - **Fake production fallback**: `executors.from_env()` (`executors.py:331-345`) silently falls back to `MockSearchExecutor()` (`"widget price is 42"`) whenever `AIAGENT_SEARCH_URL` is unset — with no `production` guard — and `deploy/compose/compose.yaml` does not even wire `AIAGENT_SEARCH_URL`/`AIAGENT_SEARCH_BACKEND`/`AIAGENT_SEARCH_API_KEY` on `tool-gateway` (violates `SRCH-017`, `SRCH-021`).
   - **Split-brain & missing required features**: `aiagent_web_extraction.search_and_adapters.SearchRouter` is dead/unwired (`WebExtractionService.__init__:982`). Actual production search runs through single-provider `SearchRouterExecutor` (`web_fetch.py:589-676`) with a query-only tool schema (`tools.py:147-155`), missing multi-provider failover, capability/credential/quota routing, locale/freshness/date-window filters and `filtersUnverified` reporting (`SRCH-003`), URL deduplication (`SRCH-010`), hit URL validation (`SRCH-009`), rank/date provenance (`SRCH-007`/`008`), and 429 `Retry-After` handling (`SRCH-014`).
5. **Browser Learning (`SPEC-GAP-R5-003`, P1 / `MAJOR_GAP`)**: Neither `LearnedBrowserActionEngine` (`learned_actions.py:110`, dead attribute `self._learned_actions` on `BrowserSessionService:134`) nor `save_learned_action_pg`/`replay_learned_action_pg` (`service.py:738-806`, backed by `agent.learned_browser_actions`) is called anywhere in production (`BrowserSessionExecutor`, `ToolGateway`, or `Runtime`). Moreover, the PG helper methods bypass `READ_ONLY_ACTIONS`/`FORBIDDEN_REPLAY_ACTIONS`, per-step Gateway re-authorization (`LBA-004`), postcondition verification (`LBA-006`), and actual execution.
6. **Browser Live Observation / Human Takeover / Login Handoff (`SPEC-GAP-R5-004`, `SPEC-GAP-R5-005`, P1 / `MAJOR_GAP`)**:
   - **Live Observation**: The full stack (`LiveObservationManager`, dual-stage `PrivacyGate`, cross-process `RpcLiveObservationRelay`, ToolGateway RPC handlers, WebSocket frame stream, Rust UI client) is concretely implemented and works in dev/test, **but** `browser_live_observe_availability_decision()` (`live_observe.py:34-43`) **unconditionally returns `(False, "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED")`** in `production` profile even when `AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED=1`.
   - **Human Takeover / Login Handoff**: Backend DB-fenced `takeover/start|authenticate|complete|abort` and AES-GCM `storageState` restore exist, **but** `client-ui-rs/` has zero calls to `takeover/authenticate`, `takeover/authenticate` only performs a single server-side HTTP GET/POST form request (no interactive human browser viewport for JS/OAuth/SSO/2FA/CAPTCHA per `HND-007`), one-time takeover tickets (`HND-003`) are absent, CapSolver (`HND-017..023`) is absent, and `BrowserSessionControl` (`takeover_controller.py`) is dead code.

---

## Detailed Findings

### P1 — Major Product Gaps

- **`SPEC-GAP-R5-001` (P1, CONFIRMED)**: Production search silently falls back to `MockSearchExecutor` when `AIAGENT_SEARCH_URL` is unset (`backend/packages/gateways/src/aiagent_gateways/executors.py:72,331-345`), and `deploy/compose/compose.yaml:289-309` omits search provider env/secret wiring on `tool-gateway`. Violates `SRCH-017`, `SRCH-021`.
- **`SPEC-GAP-R5-002` (P1, CONFIRMED)**: Split-brain Search Router — `aiagent_web_extraction.search_and_adapters.SearchRouter` is dead (`service.py:982`), while production `SearchRouterExecutor` (`web_fetch.py:589-676`) and `TOOLS["search"]` (`tools.py:147-155`) are single-provider, query-only, and lack `SRCH-003` capability/unverified-filter tracking, `SRCH-009` result URL validation, `SRCH-010` URL deduplication, `SRCH-007/008` provenance, and `SRCH-013/014` failover/429 retry.
- **`SPEC-GAP-R5-003` (P1, CONFIRMED)**: Learned Browser Actions (`LBA-001..014`, SC-13) are unreachable in production — `LearnedBrowserActionEngine` (`learned_actions.py:110`, `service.py:134`) and `save_learned_action_pg`/`replay_learned_action_pg` (`service.py:738-806`) have zero production callers in `BrowserSessionExecutor`, `ToolGateway`, or `Runtime`.
- **`SPEC-GAP-R5-004` (P1, CONFIRMED)**: Browser Live Observation (`BLO-001..017`, SC-23) is unconditionally hard-disabled in `production` profile (`live_observe.py:34-43` returns `BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED`), making the implemented cross-process RPC relay and WebSocket frame stream unreachable in production.
- **`SPEC-GAP-R5-005` (P1, CONFIRMED)**: Human Takeover / Login Handoff (`HND-003`, `HND-007`, `HND-008`, `HND-017..023`) lacks UI wiring for `takeover/authenticate` (`client-ui-rs/` only calls `start|complete|abort`), lacks an interactive human-operated browser channel for JS/OAuth/2FA/CAPTCHA, lacks one-time takeover tickets, and has zero CapSolver implementation.
- **`SPEC-GAP-R5-006` (P1, CONFIRMED)**: Web Extraction Engine (`SubprocessWebExtractionWorker`, `WebExtractionToolExecutor`, `/v1/web-extraction/*`) and automatic `http_fetch`/`browser_fixture` artifact sinks are unconditionally hard-disabled in `production` profile (`backend/packages/web_extraction/src/aiagent_web_extraction/service.py:40-56` returns `WEB_EXTRACTION_PRODUCTION_DISABLED`, blocking registration in `executors.py:410-425` and `extraction_routes.py:53-56`).

### P2 — Partial Feature Gaps

- **`SPEC-GAP-R5-007` (P2, CONFIRMED)**: Browser Action Engine (`worker.py:234,263,274-277`, `tools.py:210-260`, `runtime/agent.py:386-445`) runs Chromium with `allow_js=False` and all browser network requests aborted (`reject_network`), rendering only Sentinel-fetched static HTML via `page.set_content()` and exposing only `browser_navigate`, `browser_click`, and `browser_submit` (missing standalone `scroll`, `fill`, `select`, `press`, `wait`, and JS/SPA rendering).

### P3 — Experimental / Dead Stubs (Not Default-Enabled MUST Failures)

- **`SPEC-GAP-R5-008` (P3, CONFIRMED, `EXPERIMENTAL`)**: `LightpandaAdapter` (`search_and_adapters.py:83-116`, `service.py:983`) is a dead `shutil.which` probe with zero CDP/execution code. Correctly `EXPERIMENTAL` per `ADR-005` and `lightpanda-adapter.md §0`.
- **`SPEC-GAP-R5-009` (P3, CONFIRMED, `EXPERIMENTAL`)**: `JevAdvisoryAdapter` (`jev_adapter.py:32-87`, `service.py:135`) is a dead proposal filter with zero Jev core. Correctly `EXPERIMENTAL` per `ADR-005` and `jev-adapter.md §2026-11-09`.
- **`SPEC-GAP-R5-010` (P3, CONFIRMED, `REPLACED_EQUIVALENT`)**: `ScraplingAdapter` (`search_and_adapters.py:130-159`, `service.py:984`) is a dead arithmetic helper; the actual offline extraction role is concretely implemented via `lxml`+`beautifulsoup4`+`cssselect` in `SubprocessWebExtractionWorker`.

---

## Verified Implementations

1. **SSRF-Safe HTTP Fetch (`web_fetch.py:117-586`, `executors.py:345`)**: Production-reachable `HttpFetchExecutor` with DNS vetting + IP pinning (`Host`/SNI preservation), per-hop redirect validation, Sentinel forward-proxy permit enforcement, 1 MiB streaming byte cap, and secret redaction.
2. **PostgreSQL-Fenced Browser Sessions & On-Demand Chromium Lifecycle (`pg_fence.py:25-227`, `lifecycle_manager.py:61-222`, `worker.py:174-280`, `browser_executor.py:71-149`)**: Real sandboxed Chromium (`chromium_sandbox=True`), SQL `SECURITY DEFINER` lease/scope fencing, zero-idle `OnDemandBrowserManager` with takeover/live-observe reap protection, and DB-backed approval verification for `browser_submit`.
3. **Isolated Offline Web Extraction Subprocess (`web_extraction/worker.py`, `extractor.py`, `service.py`)**: `python -I` subprocess with scrubbed env, socket/DNS blocking, POSIX rlimits, process-group SIGKILL on timeout/cancel, `lxml(resolve_entities=False, no_network=True)`, JSON-LD/DOM contradiction tracking, conservative price/date/table normalization, and AES-256-GCM encrypted `PostgresWebArtifactStore` (currently gated off in `production` — see `SPEC-GAP-R5-006`).
4. **Source Evidence & Grounded Locator Verification (`web_extraction/adapters.py`, `intelligence/evidence_resolver.py:278-710`)**: SHA-256 artifact-bound evidence/observation projections and independent locator re-resolution against encrypted artifact bytes.
5. **Browser Live Observation Pipeline in Non-Production (`live_observe.py`, `browser_observe_routes.py`, `servers.py:392-476`, `tool_gateway.py:2753-2980`, `client-ui-rs`)**: Dual-stage `PrivacyGate`, volatile bounded frame queue, zero disk persistence, zero CDP exposure, cross-process API-to-ToolGateway RPC relay, WebSocket frame delivery, and Rust UI client (currently gated off in `production` — see `SPEC-GAP-R5-004`).
6. **Backend DB-Fenced Takeover State Machine & Encrypted `storageState` Restore (`api/app.py:1687-2172`, `browser_executor.py:929`)**: Owner-scoped DB CAS transitions (`AGENT`/`HUMAN`), live-observe revocation on takeover start, AES-GCM `storageState` persistence, and automatic restore on resume.
7. **Challenge Detection (`worker.py:72-84,355-365`, `service.py:347-352`)**: Fail-closed DOM detection of reCAPTCHA, hCaptcha, Turnstile, and login cues transitioning sessions to `NEEDS_LOGIN`/`CAPTCHA_CHALLENGE`.

---

## Dead Code & Test Integrity Notes

- **Dead / Initialized-Only Code**: `WebExtractionService.search_router` (`service.py:982`), `WebExtractionService.lightpanda` (`service.py:983`), `WebExtractionService.scrapling` (`service.py:984`), `BrowserSessionService._learned_actions` (`service.py:134`), `BrowserSessionService._jev_adapter` (`service.py:135`), `BrowserSessionService.register_takeover_control` / `_takeover_controls` / `BrowserSessionControl` (`service.py:724`, `takeover_controller.py:23`), and `BrowserSessionService.save_learned_action_pg` / `replay_learned_action_pg` (`service.py:738,777`).
- **Test Integrity**: `test_wave4_browser_completion.py`, `test_wave2_learning_completion.py`, `test_r7_execution_closure_pg.py`, and `test_wave9_e2e_acceptance.py` directly instantiate and pass against unwired helper classes (`JevAdvisoryAdapter`, `SearchRouter`, `LightpandaAdapter`, `ScraplingAdapter`, `BrowserSessionControl`, `LearnedBrowserActionEngine`, and PG helper methods), giving false confidence of production reachability. Meanwhile, E2E tests for Live Observation (`test_browser_observe_api.py`) and Web Extraction (`test_e2e_fetch_gateway_and_api.py`) override `profile="development"`/`"test"`, masking the unconditional `production` hard-off gates.
