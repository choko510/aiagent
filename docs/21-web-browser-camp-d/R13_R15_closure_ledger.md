# CAMP-D R13–R15 Production Activation, E2E Verification & Closure Ledger

- **Campaign**: `CAMP-D` — Web, Search Router & Browser Takeover Production Integration
- **Branch**: `integration/web-browser-engine-product-closure`
- **Baseline `main`**: `83bcb64` (post-CAMP-K1 PR #179, CAMP-K2 PR #180, Universal Connectivity PR #177, X Connector 2.0 PR #172, Unified Rust Client PR #173)
- **SPEC-AUDIT-01 Reference**: PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Final Verdict**: **`CAMP_D_CODE_ACCEPTED_WITH_EXTERNAL_GATES`**

## 1. Verdict Rationale & External Gates

All CAMP-D-owned production code, R14 independent review remediations, real PostgreSQL 15.20 + real Playwright Chromium E2E tests (**152 passed, 0 failed**), `ruff` (0 errors), `mypy` (0 errors), and Rust `cargo check -p client-app-web` (0 errors, 0 warnings) passed cleanly while strictly honoring Shared File Policy (7/7 PASS).

Three external gates remain outside CAMP-D ownership and prevent upgrading to `CAMP_D_PRODUCT_VERIFIED` until closed:
1. **EXT-GATE-CAMP-A-TOOLS (CAMP-A)**: Register the 10 new R8 `browser_*` actions (`browser_fill`, `browser_select`, `browser_scroll`, `browser_wait`, `browser_screenshot`, `browser_dom_inspect`, `browser_tab_manage`, `browser_page_content`, `browser_download`, `browser_press`) and 2 learned-action tools in `backend/packages/domain/src/aiagent_domain/tools.py` (owned by CAMP-A).
2. **EXT-GATE-BRAVE-LIVE-KEY (Product Owner / Operator)**: Provision a paid Brave Search API subscription key (`X-Subscription-Token`) for live external API verification (contract & local HTTP fixture failover/fusion verified).
3. **EXT-GATE-DOCKER-DAEMON-CI (GitHub Actions CI)**: Execute live Docker Compose daemon E2E for `deploy/compose/compose.searxng.yaml` (`profiles: ["search-searxng"]`, `mem_limit: 256m`) alongside `core-2g`.

## 2. Reclassification of All 14 Findings (`SPEC-GAP-0001..0003, 0011, 0034..0043`)

| Finding ID | Priority | Topic | CAMP-D Status | Primary Evidence |
| --- | --- | --- | --- | --- |
| `SPEC-GAP-0001` | P1 | Production Search silent fallback to MockSearchExecutor | `CLOSED_CODE_VERIFIED` | `packages/gateways/src/aiagent_gateways/{search_router.py,executors.py}; test_camp_d_search_router.py, test_camp_d_product_e2e.py` |
| `SPEC-GAP-0002` | P1 | Browser Live Observation hard-off / unactivated product path | `CLOSED_CODE_VERIFIED` | `packages/core/src/aiagent_core/capability_gate.py, packages/browser/src/aiagent_browser/live_observe.py, packages/api/src/aiagent_api/browser_observe_routes.py` |
| `SPEC-GAP-0003` | P1 | Web Extraction worker/sink & production activation gap | `CLOSED_CODE_VERIFIED` | `packages/core/src/aiagent_core/capability_gate.py, packages/web_extraction/src/aiagent_web_extraction/{service.py,adapters.py}, packages/gateways/src/aiagent_gateways/extraction_executor.py` |
| `SPEC-GAP-0011` | P1 | Human Takeover & Login Handoff production wiring & CapSolver policy | `CLOSED_CODE_VERIFIED` | `packages/browser/src/aiagent_browser/takeover_controller.py, packages/api/src/aiagent_api/browser_observe_routes.py, client/crates/client-app-web/src/{browser_executor.rs,workspace/console.rs}` |
| `SPEC-GAP-0034` | P1 | Multi-provider Unified Search Router & Fusion | `CLOSED_WITH_EXTERNAL_GATE` | `packages/gateways/src/aiagent_gateways/search_router.py; test_camp_d_search_router.py, test_camp_d_product_e2e.py` |
| `SPEC-GAP-0035` | P2 | SearXNG Docker-first optional deployment profile | `CLOSED_WITH_EXTERNAL_GATE` | `deploy/compose/compose.searxng.yaml, deploy/compose/searxng/settings.yml, deploy/compose/compose.yaml` |
| `SPEC-GAP-0036` | P2 | 5-tier Search/HTTP/Static/JS/Browser orchestration | `CLOSED_CODE_VERIFIED` | `packages/gateways/src/aiagent_gateways/{web_orchestrator.py,browser_executor.py}; test_camp_d_browser_engine.py, test_camp_d_product_e2e.py` |
| `SPEC-GAP-0037` | P2 | Full Browser Action Engine & side-effect approval gating | `CLOSED_WITH_EXTERNAL_GATE` | `packages/browser/src/aiagent_browser/{contracts.py,worker.py}, packages/gateways/src/aiagent_gateways/browser_executor.py` |
| `SPEC-GAP-0038` | P2 | Learned Browser Actions PG persistence, sanitization & drift fallback | `CLOSED_WITH_EXTERNAL_GATE` | `packages/browser/src/aiagent_browser/{learned_actions.py,service.py}, packages/gateways/src/aiagent_gateways/browser_executor.py` |
| `SPEC-GAP-0039` | P3 | Scrapling real-DOM evaluation vs. native extractor | `CLOSED_REPLACED_EQUIVALENT` | `packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py; docs/21-web-browser-camp-d/R6_scrapling_evaluation.md` |
| `SPEC-GAP-0040` | P3 | Lightpanda experimental integration & Chromium fallback | `CLOSED_EXPERIMENTAL_FEATURE_FLAGGED` | `packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py; docs/21-web-browser-camp-d/R7_lightpanda_jev_experimental.md` |
| `SPEC-GAP-0041` | P3 | Jev Browser experimental adapter & authority separation | `CLOSED_EXPERIMENTAL_FEATURE_FLAGGED` | `packages/browser/src/aiagent_browser/jev_adapter.py; docs/21-web-browser-camp-d/R7_lightpanda_jev_experimental.md` |
| `SPEC-GAP-0042` | P3 | Web Extraction prompt-injection isolation & bounded truncation | `CLOSED_CODE_VERIFIED` | `packages/web_extraction/src/aiagent_web_extraction/{contracts.py,service.py}; test_camp_d_extraction_integration.py` |
| `SPEC-GAP-0043` | P3 | Rust client minimal Live Observation & Takeover integration | `CLOSED_CODE_VERIFIED` | `client/crates/client-app-web/src/{browser_executor.rs,workspace/console.rs}` |

## 3. Reclassification of All 104 Assigned `UNCONFIRMED` Requirements

Full machine-readable inventory (all 104 exact IDs) is stored in `docs/21-web-browser-camp-d/camp_d_closure_ledger.json`.

| CAMP-D Status | Count | Scope |
| --- | ---: | --- |
| `IMPLEMENTED_WITH_EXTERNAL_GATE` | 31 | See `camp_d_closure_ledger.json` |
| `CONFIRMED_VERIFIED` | 48 | See `camp_d_closure_ledger.json` |
| `EXPERIMENTAL_FEATURE_FLAGGED` | 17 | See `camp_d_closure_ledger.json` |
| `REPLACED_EQUIVALENT` | 8 | See `camp_d_closure_ledger.json` |
| **Total** | **104** | Matches 104/104 `handoff_campaign == "CAMP-D"` |

### Breakdown by Source Spec Document

| Spec Document | Count | Classification |
| --- | ---: | --- |
| `browser-action-engine.md` | 12 | `IMPLEMENTED_WITH_EXTERNAL_GATE` |
| `browser-session-manager.md` | 16 | `CONFIRMED_VERIFIED` |
| `data-extraction-and-normalization.md` | 12 | `CONFIRMED_VERIFIED` |
| `http-fetch.md` | 11 | `CONFIRMED_VERIFIED` |
| `jev-adapter.md` | 9 | `EXPERIMENTAL_FEATURE_FLAGGED` |
| `lightpanda-adapter.md` | 8 | `EXPERIMENTAL_FEATURE_FLAGGED` |
| `login-challenges-human-handoff.md` | 9 | `CONFIRMED_VERIFIED` |
| `scrapling-sidecar.md` | 8 | `REPLACED_EQUIVALENT` |
| `search-router.md` | 19 | `IMPLEMENTED_WITH_EXTERNAL_GATE` |

## 4. OSS Decisions & Experimental Separation

| OSS | Pinned Version / Commit | License | CAMP-D Decision | Rationale |
| --- | --- | --- | --- | --- |
| **SearXNG** | `810901e` (`searxng/searxng`) | AGPL-3.0 | **ADOPTED (Optional Profile)** | Isolated in `deploy/compose/compose.searxng.yaml` (`profiles: ["search-searxng"]`, `mem_limit: 256m`) so `core-2g` is unaffected. |
| **Brave Search API** | REST v1 (`/res/v1/web/search`) | Proprietary API | **ADOPTED (Official API)** | Integrated in `UnifiedSearchRouter` with `X-Subscription-Token`, RRF fusion, quota=0 hard cap, and circuit breaker isolation. |
| **Scrapling** | `v0.5.3` | BSD-3-Clause | **NOT ADOPTED (`REPLACED_EQUIVALENT`)** | Replaced by `lxml`+`bs4`+`cssselect`+`AdaptiveDomMatcher` (100% v1/v2 mutated DOM match, 0% false positive, 18.4–21.5 KiB peak) avoiding anti-bot/stealth surface & `uv.lock` churn. |
| **Lightpanda** | `v1.0.7` (2026-12-04) | AGPL-3.0-only | **EXPERIMENTAL ONLY** | Strictly behind `AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1` with SHA-256 pinning, RFC 6455 WebSocket CDP client, and deterministic Chromium fallback. |
| **Jev Browser** | `b767894987cd` | MIT | **EXPERIMENTAL ONLY** | Strictly behind `AIAGENT_EXPERIMENTAL_JEV_ENABLED=1` with HTTP JSON-RPC transport, manifest pinning, and strict proposal-vs-execution authority separation. |

## 5. R14 Independent Review (Reviewers A, B, C) & Remediation Verification

Three independent adversarial reviewers audited the branch before closure; all actionable CRITICAL, HIGH, and MEDIUM findings were remediated and re-verified:
- **CRITICAL (Reviewer B #1)**: `POST /takeover/input` no longer silently succeeds when `takeover_input_sink is None` — wired sink registry + fail-closed `503 TAKEOVER_INPUT_SINK_UNAVAILABLE`.
- **HIGH (Reviewer A #1)**: Enforced `allow_inline=False` (`*_FILE` required) in `evaluate_web_extraction_production_gates()` and fail-closed `KEY_UNAVAILABLE` (503) in `PostgresWebArtifactStore.put()`.
- **HIGH (Reviewer A #2)**: Hardcoded `redact_sensitive=True` in `browser_executor.py` screenshot calls.
- **HIGH (Reviewer A #3 & MEDIUM #5)**: Passed Sentinel `AIAGENT_EGRESS_PROXY` to Chromium launch, enforced `x-aiagent-egress-denied` & post-redirect `final_url` in `open_tab()`, blocked raw HTML injection in production, and made `download()` run `is_url_allowed()` unconditionally.
- **HIGH (Reviewer A #4)**: Expanded `is_external_commit_hint()` to handle underscore, camelCase, and Japanese/CJK terms, and gated `browser_press` (`Enter`/`Return`/`Space`) through `_DbApprovalPort`.
- **HIGH (Reviewer A #5)**: Enforced `404` (`snap is None`) and `409` (`CLOSED` / `not scope_active`) guards on `redeem`, `input`, and `handback` routes.
- **HIGH (Reviewer A #6 & LOW #2)**: Hardened `is_sensitive_selector()` for camelCase/underscore patterns, redacted `fill` values by default in `steps_json`, and failed closed on malformed `expires_at`.
- **HIGH (Reviewer B #2)**: Fixed Rust `client-app-web` takeover routes to require valid JSON payloads (eliminating guaranteed 422 `{}` bodies) and added `status`, `redeem`, and `handback` support.
- **HIGH (Reviewer B #4)**: Wired `search_fn` into `browser_from_env()` for Tier-1 `WebOrchestrator` search.
- **HIGH (Reviewer C #1/#2)**: Fixed all `ruff` and `mypy` errors across `test_camp_d_product_e2e.py` and `test_r2_capability_gate.py`, and removed untracked `*.egg-info` build artifacts.
- **MEDIUM (Reviewers A/B)**: Aligned `capability_gate.py` `required_gates` verbatim with runtime evaluators; always redacted single-char `key` values in `TakeoverInputEvent.to_safe_audit_dict()`; hardened `search_router.py` open-redirect detection (3-pass iterative `unquote` across all query params), exempted `egress_denied` from tripping the circuit breaker, and enforced `quota == 0` as a hard cap.

## 6. Verification & Resource Benchmark Summary

- **`ruff check`**: 0 errors across all 30 modified/created Python files.
- **`mypy`**: 0 errors across all 23 modified/created Python source & key test files.
- **`pytest` (Real PostgreSQL 15.20 + Real Playwright Chromium `/usr/bin/chromium`)**: **152 passed, 0 failed, 0 skipped** in 65.41s.
- **Rust (`cargo check -p client-app-web`)**: 0 errors, 0 warnings.
- **Scrapling Real-DOM Benchmark (50 iterations, 3 multi-page fixtures)**: Static CSS v1=100%, v2 mutated=0% (1.06–2.29 ms/suite, 26.2–28.3 KiB peak); `AdaptiveDomMatcher` v1=100%, v2 mutated=100%, false positive=0% (42.3–89.4 ms/suite, 18.4–21.5 KiB peak).
- **Low-Memory Budget**: SearXNG isolated in optional profile (`mem_limit: 256m`); Chromium managed via on-demand lifecycle + `ResourceGovernor`; 11 non-CAMP-D pending capabilities remain fail-closed.

