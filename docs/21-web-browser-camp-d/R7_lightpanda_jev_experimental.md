# CAMP-D R7 — Lightpanda & Jev Experimental Integration

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Round**: `R7`
- **Target Findings**: `SPEC-GAP-0001` (P3), `SPEC-GAP-0002` (P3), `SPEC-GAP-0041` (P3), `SPEC-GAP-0042` (P3)
- **Requirement Coverage**: `LP-001`..`LP-014` (`docs/04-web-browser/lightpanda-adapter.md`), `JEV-001`..`JEV-014` (`docs/04-web-browser/jev-adapter.md`)
- **Date**: `2026-12-12`
- **Production Status**: Both adapters remain strictly **EXPERIMENTAL** behind explicit opt-in feature flags. **Playwright Chromium** remains the default production browser engine (`ADR-004`, `ADR-005`).

## 1. Feature Flag & Production Default Policy

| Adapter | Primary Feature Flag | Default | Production Engine |
|---|---|---|---|
| **Lightpanda** (`LightpandaExperimentalAdapter` / `LightpandaAdapter`) | `AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1` (legacy alias: `AIAGENT_LIGHTPANDA_ENABLED=1`) | `0` (disabled) | Playwright Chromium |
| **Jev** (`JevAdvisoryAdapter`) | `AIAGENT_EXPERIMENTAL_JEV_ENABLED=1` (legacy alias: `AIAGENT_JEV_ADAPTER_ENABLED=1`) | `0` (disabled) | Gateway + Playwright Action Engine |

Both adapters fail closed when disabled, never launch or replace the canonical Chromium `BrowserSession`, and never expose internal CDP WebSocket URLs or credentials to the model.

## 2. Lightpanda Experimental Integration (`LP-*`)

Implemented in `backend/packages/web_extraction/src/aiagent_web_extraction/search_and_adapters.py` (`LightpandaExperimentalAdapter`, backward-compatible alias `LightpandaAdapter`).

### 2.1 Capabilities Implemented
- **Binary Pinning & Verification (`LP-003`)**: `LightpandaPinConfig` supports explicit `binary_path`, `expected_version_prefix` (verified via `[binary_path, "--version"]` with a 3s timeout), and `expected_sha256` (full file SHA-256 verification). Any mismatch fails closed with `SHA256_MISMATCH` / `VERSION_MISMATCH` (`UNPINNED_BINARY`) and triggers Chromium fallback.
- **Loopback-Only CDP Policy & Egress Guards (`LP-002`, `LP-007`)**:
  - CDP HTTP (`/json/version`) and WebSocket (`ws://`) endpoints must resolve to loopback (`127.0.0.1`, `::1`, `localhost`); non-loopback endpoints are rejected (`NON_LOOPBACK_CDP_FORBIDDEN`).
  - Target URLs are checked before any engine call (`PRIVATE_IP_EGRESS_DENIED` blocks link-local/metadata/private IPs without falling back to Chromium).
  - Raw `ws://` debugger URLs are never returned in `CdpCapabilityProbe` or `LightpandaFetchOutcome` (`cdp_ws_redacted=True`).
- **Real CDP Probe & DOM Fetch (`LP-003`, `LP-004`, `LP-005`, `LP-010`)**:
  - `probe_cdp_endpoint()` issues `GET /json/version` and completes a real RFC 6455 WebSocket handshake (zero extra third-party dependencies in `aiagent-web-extraction`).
  - Explicitly marks `screenshot_jpeg`, `storage_state`, and `authenticated_session` as unsupported (`LP-004`, `LP-008`).
  - `fetch_dom_with_fallback()` executes `Page.navigate` → `DOM.getDocument` → `Runtime.evaluate` over WebSocket, classifies JS/iframe/Shadow DOM compatibility (`JsCompatibilityClass`), and attaches explicit engine provenance (`engine`, `engine_version`, `engine_sha256`, `observed_at`).
- **Resource Limits & Fail-Closed Chromium Fallback (`LP-006`, `LP-008`, `LP-009`, `LP-011`, `LP-012`)**:
  - Enforces `max_concurrent_sessions` (`asyncio.Semaphore`), `max_session_timeout_s`, and DOM byte cap proportional to `max_memory_mb`.
  - Rejects stale lease epochs (`STALE_LEASE_EPOCH`).
  - Refuses auto-fallback when `has_side_effects=True` (`READ_ONLY_ONLY_NO_AUTO_FALLBACK`, returning `outcome="uncertain"`).
  - Automatically falls back to Chromium for read-only tasks when disabled, unpinned, authenticated (`allow_authenticated=True`, never transferring cookies), requesting unsupported capabilities (`screenshot_jpeg`), encountering JS exceptions/Shadow DOM/iframe gaps, or hitting CDP timeouts/disconnects.

### 2.2 Upstream Status & AGPL-3.0-only License Implication
- **Upstream**: `lightpanda-io/browser` `v1.0.7` (Zig, ~34k GitHub stars, active development).
- **License**: **`AGPL-3.0-only`** (strong network copyleft).
- **Compliance & Deployment Implication**:
  - Lightpanda MUST NOT be statically linked, vendored, or bundled into proprietary/Apache/MIT Python packages.
  - If an operator opts in via `AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1`, Lightpanda must be deployed as an external, separately installed pinned binary or isolated sidecar container, with corresponding AGPL-3.0 source-offer obligations reviewed by legal/deployment owners before any multi-tenant network exposure.
  - Because of AGPL-3.0-only copyleft plus incomplete CDP/JS/CJK font parity (e.g. PNG-only screenshots, Shadow DOM/iframe gaps, upstream issue #3747 CJK glyph rendering), Lightpanda remains strictly **EXPERIMENTAL** and read-only.

## 3. Jev Experimental Advisory Adapter (`JEV-*`)

Implemented in `backend/packages/browser/src/aiagent_browser/jev_adapter.py` (`JevAdvisoryAdapter`, `JevTransportManifest`, `HttpJsonRpcJevTransport`, `LivePageSnapshot`, `JevJudgmentRequest`, `JevJudgmentOutcome`, `JevUsageRecord`).

### 3.1 Capabilities Implemented
- **Explicit Feature Flag Guard**: Disabled by default (`AIAGENT_EXPERIMENTAL_JEV_ENABLED=1` required); zero transport calls when disabled.
- **Pinned Transport Manifest Validation (`JEV-004`)**: `JevTransportManifest` pins `provider_id`, `version`, `allowed_versions`, loopback-by-default endpoint policy, `max_chars_per_judgment`, `max_steps`, `max_seconds`, and `max_response_bytes`. Unknown providers (`UNKNOWN_PROVIDER`) or unpinned versions (`UNPINNED_PROVIDER_VERSION`) fail closed before transport dispatch.
- **Bounded HTTP/IPC JSON-RPC 2.0 Transport (Zero JS Runtime Dependency)**: `JevTransport` protocol + `HttpJsonRpcJevTransport` communicate over bounded JSON-RPC 2.0 (`jev.propose`) using Python stdlib (`http.client` + `asyncio.wait_for`), requiring zero JS/V8 runtime runtime in core Python.
- **Live Snapshot Validation & Secret Redaction (`JEV-002`, `JEV-006`, `JEV-008`, `JEV-009`)**:
  - Verifies `schema_version == 1`, `session_id`, `tab_id`, and `expected_lease_epoch == snapshot.lease_epoch` (`STALE_LEASE_OR_SCOPE_MISMATCH`).
  - Strips `is_sensitive_input=True` and password/secret-matching selectors from the outbound snapshot payload (`LivePageSnapshot.redacted_payload()`) and rejects any proposal targeting password/secret fields or leaking secret patterns (`secret_target_forbidden`).
  - Re-validates snapshot generation via `current_snapshot_provider` after transport returns (`STALE_SNAPSHOT_GENERATION`) and verifies every proposed selector exists in the live snapshot (`target_not_in_live_snapshot` or `unsupported_iframe_or_shadow_target`).
- **Strict Authority Separation (`JEV-003`, `JEV-007`)**:
  - Every `ActionProposal` is stamped `untrusted=True`.
  - Proposals are checked against `request.allowed_actions` (`action_not_allowed`) and then unconditionally routed through `gateway_authorize(proposal)`. A confidence score of `0.999` or `1.0` NEVER bypasses Gateway denial.
- **Deadline, Cancellation & Usage Ledger (`JEV-005`, `JEV-010`, `JEV-012`)**:
  - Enforces `max_steps`, `deadline_monotonic`, `timeout_s`, and `cancel_event` before and during transport calls (`DEADLINE_EXCEEDED` / `CANCELLED_BEFORE_JUDGMENT` / `ABORTED_DURING_JUDGMENT`) with zero post-deadline retries.
  - Records every attempt in `usage_ledger` (`JevUsageRecord`: tokens, micro-USD cost, steps, latency, outcome, error code) and halts on budget exhaustion (`JEV_BUDGET_EXHAUSTED`) without auto-retry.

### 3.2 Upstream Status
- **Upstream**: `jkudish/jev-browser` (JS/V8 runtime 22+, MIT).
- **Why EXPERIMENTAL**: Upstream requires JS/V8 runtime 22+ and external model credentials and does not guarantee a per-action Gateway approval hook inside its internal navigate loop (`JEV-003`). Our Python `JevAdvisoryAdapter` isolates Jev strictly as an advisory judgment transport behind Gateway policy.

## 4. Verification

- **Lightpanda Tests** (`backend/packages/web_extraction/tests/test_camp_d_oss_adapters.py`):
  - `test_r7_lightpanda_binary_pinning_and_default_disabled`
  - `test_r7_lightpanda_cdp_probe_navigate_and_dom_fetch` (real local loopback HTTP + RFC 6455 WebSocket mock CDP server)
  - `test_r7_lightpanda_chromium_fallback_and_security_guards` (JS exception, CDP disconnect, JPEG unsupported, auth session, private-IP SSRF denial, non-loopback CDP denial, stale lease, side-effect non-fallback)
- **Jev Tests** (`backend/packages/browser/tests/test_camp_d_jev_experimental.py`):
  - `test_r7_jev_disabled_by_default_and_manifest_pinning`
  - `test_r7_jev_http_transport_validates_live_snapshot_and_redacts_passwords` (real local loopback HTTP JSON-RPC 2.0 mock server)
  - `test_r7_jev_rejects_stale_snapshot_and_high_confidence_harmful_action`
  - `test_r7_jev_deadline_abort_and_budget_enforcement`
- **Static Checks**: `uv run ruff check` and `uv run mypy` pass with 0 errors across all modified and new files.
