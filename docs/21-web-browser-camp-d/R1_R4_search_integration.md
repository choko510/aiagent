# CAMP-D R1–R4 — Search Provider Authority, Unified Multi-Provider Router, Fusion & SearXNG Deployment

- **Campaign**: `CAMP-D` (Wave D2 Agent 1)
- **Branch**: `integration/web-browser-engine-product-closure`
- **Spec Findings Addressed**: `SPEC-GAP-0034` (R1), `SPEC-GAP-0035` (R2/R3), `SPEC-GAP-0011` (R4)
- **Requirements Covered**: `SRCH-001..021`, `SRCH-025`

## 1. R1 — Production Search Provider Authority (`SPEC-GAP-0034`, `SRCH-017`, `SRCH-021`)

- **Eliminated silent mock fallback**: `executors.from_env()` delegates search wiring to `search_executor_from_env()` in `aiagent_gateways.search_router`.
- **Fail-closed in non-test profiles**: When no real search provider (`AIAGENT_SEARCH_URL` or `AIAGENT_BRAVE_SEARCH_API_KEY`) is configured under `production`, `development`, or any profile other than `test`, the `"mock_search"` executor slot receives a zero-provider `SearchRouterExecutor` that raises `CapabilityUnavailableError("search_provider_unconfigured: ...")` (subclass of `ExecutorFailed`) on `execute()`. It never fabricates fake `"widget price is 42"` results and never masks total provider failure as `0` hits.
- **Strict mock confinement**: `MockSearchExecutor` is instantiated by `from_env()` only when `AIAGENT_PROFILE=test` (or explicit `allow_mock=True`), and `MockSearchExecutor.execute()` itself rejects non-test invocations unless `allow_mock=True`.

## 2. R2 — Unified Multi-Provider Search Router (`SPEC-GAP-0035`, `SRCH-001..021`)

Implemented in `backend/packages/gateways/src/aiagent_gateways/search_router.py` and wired into `SearchRouterExecutor` in `web_fetch.py`:

- **Providers & Extensibility**:
  - `SearXNGAdapter`: GET `/search?q=...&format=json`, optional `language`, `time_range`, and `Authorization: Bearer <token>`. Reports `region` and `freshness` in `filters_unverified` because SearXNG cannot guarantee upstream engines enforce them (`SRCH-003`).
  - `BraveSearchAdapter`: GET `https://api.search.brave.com/res/v1/web/search` with `X-Subscription-Token`, native `country`, `search_lang`, and `freshness` (`pd`/`pw`/`pm`/`py`).
  - Extensible adapter registry via `register_provider_adapter(kind, adapter)` for additional official APIs.
- **Common Provider Contract**:
  - Request validation (`SearchRequest`): non-empty query, max 400 chars, no control characters, validated `locale`/`region`/`freshness` (`day`/`week`/`month`/`year`), bounded `result_count` (`1..20`).
  - `ProviderConfig` / `ProviderCapabilities`: `supported_filters`, `verified_filters`, `credential_configured`, `QuotaConfig`/`QuotaTracker` (UTC daily & sliding 60-second limits), `cost_per_request_usd`, `source_provenance`, and `ProviderHealth` (`healthy`/`degraded`/`unhealthy` + circuit breaker with configurable threshold & cooldown).
  - Error classification: `auth_error`, `quota_exceeded`, `rate_limited_429` (parses `Retry-After` seconds or HTTP-date, performs bounded retry within deadline or fails over without sleeping past budget), `timeout`, `upstream_5xx`, `network_error`, `config_error` (including SearXNG HTTP 403 JSON-disabled), `egress_denied`, and `protocol_error`.
- **Priority, Authorized Fallback & Fanout**:
  - Deterministic priority ordering (`(priority, provider_id)`).
  - Skips disabled, unauthorized, unconfigured, or circuit-open providers without bypassing quota/auth/ToS limits.
  - Stops immediately on `egress_denied` — never bypasses Sentinel egress policy via secondary provider fallback (`SRCH-013`).
  - Supports optional parallel multi-provider fanout (`fanout=True` or `AIAGENT_SEARCH_FANOUT=1`).
- **Sentinel Egress & SSRF Protection**:
  - All outbound provider HTTP requests route through `web_fetch.safe_http_get()` (enforcing Sentinel proxy in production, per-destination permits via `permit_issuer`, DNS vetting, IP pinning, 1 MiB byte cap, and `max_redirects=0`).

## 3. R3 — Search Fusion & Evidence Quality (`SRCH-007..010`)

- **URL Validation (`validate_hit_url`, `SRCH-009`)**:
  - Rejects `javascript:`, `data:`, `file:`, `vbscript:`, userinfo (`user:pass@host`), control characters, private/loopback/link-local/reserved IPs, `localhost`/`.local`/`.internal` hosts, and open-redirect query traps targeting unsafe schemes or private hosts.
  - Filtered hits are counted in `rejected_url_count` and omitted from `results`.
- **Canonicalization, Dedup & RRF (`canonicalize_url`, `fuse_search_hits`, `SRCH-010`)**:
  - Lowercases scheme/host, removes default ports (`:80`, `:443`), strips fragments, strips explicit tracking parameters (`utm_*`, `fbclid`, `gclid`, `dclid`, `msclkid`, `mc_eid`, `mc_cid`, `ref`, `ref_src`, `ref_url`, `igshid`, `yclid`, `spm`, `_hsenc`, `_hsmi`, `mkt_tok`), and preserves semantic query parameters so distinct SKUs/pages are never collapsed (`SRCH-011`).
  - Merges duplicates across providers with Reciprocal Rank Fusion (`rrf_score = sum(1 / (60 + rank_p))`), `source_provider`, `source_providers`, `result_provenance`, and `source_diversity` (unique host ratio).
- **Snippet vs. Fetched Page Separation**:
  - Every result and top-level envelope explicitly marks `content_kind: "search_snippet"`, `fetched: false`, and `date_basis` (`"provider_claim"` vs `"unknown"`), separating unfetched search metadata from `HttpFetchExecutor` page bodies.

## 4. R4 — SearXNG Product Deployment (`SPEC-GAP-0011`)

- **`deploy/compose/compose.searxng.yaml`**: Optional Compose overlay using `profiles: ["search-searxng"]`, `mem_limit: 256m`, `read_only: true`, non-root user (`977:977`), `cap_drop: [ALL]`, `no-new-privileges:true`, tmpfs caches, `/healthz` healthcheck, and read-only mount of `deploy/compose/searxng/settings.yml`.
- **`deploy/compose/searxng/settings.yml`**: Minimal hardened config enabling `formats: [html, json]`, `limiter: true`, `enable_metrics: false`, `public_instance: false`, and bounded upstream timeouts.
- **`deploy/compose/compose.yaml`**: Keeps SearXNG out of default mandatory services (protecting low-memory `core-2g` deployments) and wires optional search env passthrough (`AIAGENT_SEARCH_BACKEND`, `AIAGENT_SEARCH_URL`, `AIAGENT_SEARCH_PROVIDERS`, `AIAGENT_BRAVE_SEARCH_API_KEY`, `AIAGENT_BRAVE_SEARCH_API_KEY_FILE`, `AIAGENT_SEARCH_TIMEOUT_SECONDS`) on `tool-gateway`.
- **Three Supported Deployment Modes**:
  1. **Self-hosted SearXNG**: `docker compose -f compose.yaml -f compose.searxng.yaml --profile search-searxng up -d`
  2. **External SearXNG**: set `AIAGENT_SEARCH_BACKEND=searxng` and `AIAGENT_SEARCH_URL=https://<host>/search`
  3. **Official Search API / Multi-provider**: set `AIAGENT_BRAVE_SEARCH_API_KEY_FILE=/run/secrets/brave_search_api_key` and `AIAGENT_SEARCH_PROVIDERS=brave,searxng` (or `brave`)

## 5. CAMP-A Coordination Notes

- `executors.py` edits were strictly limited to `MockSearchExecutor` (non-test guard) and the single `search_executor_from_env(...)` call in `from_env()`.
- `domain/tools.py`, `aiagent_browser/*`, `aiagent_gateways/browser_executor.py`, and `aiagent_web_extraction/search_and_adapters.py` were untouched.
- Existing `"mock_search"` tool slot key, `UNTRUSTED_SEARCH_RESULTS` trust boundary, `backend`, `observedAt`, and `results[i].{title, url, snippet}` fields remain backward-compatible with `ToolGateway` and `aiagent_intelligence/adapters.py`.
