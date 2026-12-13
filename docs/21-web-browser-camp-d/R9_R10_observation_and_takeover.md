# CAMP-D R9 & R10 — Browser Live Observation, Human Takeover & Login Handoff

- **Campaign**: CAMP-D (Wave D3)
- **Specs / Gaps**: `SPEC-GAP-0037` (`BLO-001..017`), `SPEC-GAP-0038` (`HND-003`, `HND-007`, `HND-008`, `HND-017..023`)
- **Branch**: `integration/web-browser-engine-product-closure`

## 1. R9 — Browser Live Observation (`SPEC-GAP-0037`, `BLO-001..017`)

### Concrete Production Gate Evaluator
`aiagent_browser.live_observe.evaluate_browser_live_observe_production_gates(env=None) -> tuple[bool, str, tuple[str, ...]]` replaces the unconditional production hard-off with a fail-closed evaluator verifying four concrete isolation and transport prerequisites (no bare env self-assertion):

1. **Feature opt-in (`live_observe_enabled`)**: `AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED` is explicitly truthy (`1`, `true`, `yes`, `on`).
2. **Browser isolation (`browser_sandbox_enforced`, `egress_proxy_configured`)**:
   - `AIAGENT_BROWSER_SANDBOX_ENFORCED` is not disabled (defaults to enforced; explicit `0`/`false`/`no`/`off` fails closed).
   - `AIAGENT_EGRESS_PROXY` is configured with a valid `http`/`https`/`socks5`/`socks5h` proxy URL and host.
3. **Cross-process RPC authentication (`tool_gateway_rpc_key_valid`)**: `AIAGENT_API_TOOL_GATEWAY_RPC_KEY` (or `*_FILE`, with fallback to `AIAGENT_API_TOOL_RPC_KEY` / `*_FILE`) decodes as valid hex of at least 32 bytes (256 bits).
4. **Origin allowlist / policy (`allowed_origins_configured`)**: `AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS` contains at least one valid non-wildcard origin, or `AIAGENT_BROWSER_LIVE_OBSERVE_ORIGIN_POLICY` is set to an explicit policy (`session_origin`, `same_origin`, or `strict`).

`browser_live_observe_availability_decision(profile=..., env=...)` delegates to `evaluate_browser_live_observe_production_gates()` in `production` profile, failing closed with exact unmet gates when any prerequisite is missing and allowing live observation when all four gates are satisfied. Wave D4 (R13) wires this evaluator into `aiagent_core.capability_gate.py`.

### Preserved Security Invariants (`BLO-001..017`)
- **Dual-stage `PrivacyGate`**: Pre-capture and pre-publish DOM/URL/frame inspection with fail-closed `PRIVACY_BLOCKED` wipe on sensitive URLs, password/OTP/payment fields, cross-origin iframes, or mid-capture DOM mutation.
- **Volatile bounded queue**: `ViewerSubscription` and `RelayViewerState` cap buffered frames (`max_queue_size=2`), dropping oldest frames on backpressure with zero disk persistence and zero CDP exposure.
- **Universal Connectivity compatibility**: `browser_observe_routes.py` validates WebSocket `Origin` via `aiagent_api.connectivity.validate_same_origin`, honoring `X-Forwarded-Host` / `X-Forwarded-Proto` only from trusted proxy CIDRs and rejecting tokens in URL query parameters.

## 2. R10 — Human Takeover & Login Handoff (`SPEC-GAP-0038`, `HND-003`, `HND-007`, `HND-008`)

### One-time Handoff Ticket & Exclusive Control Lease (`TakeoverHandoffManager`)
Implemented in `backend/packages/browser/src/aiagent_browser/takeover_controller.py` and wired into `browser_observe_routes.py` and `app.py`:

- **One-time Handoff Ticket (`HND-003`)**:
  - Minted with `secrets.token_urlsafe(32)`; stored **only** as SHA-256 hex digest (`hmac.compare_digest` verification).
  - Bound strictly to `(tenant_id, owner_id, workspace_id, session_id)` and audience `"browser-takeover"`.
  - Short TTL: default `120s`, hard cap `300s` (`INVALID_TICKET_TTL` otherwise).
  - Deterministic failure codes: `TICKET_REPLAYED` (409), `TICKET_REVOKED` (410), `TICKET_EXPIRED` (410), `TICKET_OWNER_MISMATCH` (403), `TICKET_INVALID` (403).
- **Exclusive Control Lease**:
  - Redeeming a valid ticket atomically pauses the Agent (`agent_paused=True`; `assert_agent_allowed()` raises `AGENT_PAUSED_FOR_TAKEOVER`), revokes active live-observe streams (`HUMAN_TAKEOVER`), and denies concurrent takeover attempts (`CONCURRENT_TAKEOVER_DENIED`).
  - Forwards bounded human input events (`click`, `type`, `key`, `scroll`, `navigate`, `submit`) to the isolated browser session while rejecting non-HTTP(S) navigation schemes (`FORBIDDEN_NAVIGATION_SCHEME`) and enforcing per-lease input limits (`TAKEOVER_INPUT_LIMIT_EXCEEDED`).
  - Clean `handback` releases the lease (`agent_paused=False`, `mode="AGENT"`), allowing the Agent to resume inside the authorized `BrowserContext` with encrypted `storageState`.
- **Credential & Cookie Isolation**:
  - Typed text, passwords, cookies, tokens, raw tickets, and `storageState` payloads are strictly scrubbed via `scrub_takeover_audit_payload()` and `TakeoverInputEvent.to_safe_audit_dict()` — never logged in takeover audit events, never echoed in API responses, and never exposed to the LLM.
- **API & Rust Client Wiring**:
  - Routes: `POST /v1/browser/sessions/{session_id}/takeover/{ticket,redeem,input,handback}`, `GET /v1/browser/sessions/{session_id}/takeover/status`, plus surgical ticket/handback integration on `app.py`'s existing `/takeover/{start,authenticate,complete,abort}`.
  - Rust client (`client/crates/client-app-web/`): Console Browser panel and `browser_executor.rs` expose `browser_takeover_ticket`, `browser_takeover_authenticate`, `browser_takeover_input`, and `browser_takeover_complete` actions routed through `client_transport::routes::route_browser_takeover`.

## 3. CapSolver Re-evaluation (`HND-017..023`)

### Decision: **KEEP DISABLED (`CAPSOLVER_DISABLED_BY_POLICY`)**
Following safety, legal, and Terms-of-Service re-evaluation:
- **Policy rationale**: Automated third-party CAPTCHA solving introduces unresolved site-ToS / anti-abuse compliance risks, potential third-party data exfiltration of challenge context, and vendor-prohibited automation exposure.
- **Enforcement**: `evaluate_capsolver_policy()` unconditionally returns `(False, "CAPSOLVER_DISABLED_BY_POLICY")`. `classify_challenge_route()` routes all detected CAPTCHA, login, and 2FA/OTP challenges directly to manual Human Takeover (`CAPTCHA_CHALLENGE` / `NEEDS_LOGIN`) with zero automatic CAPTCHA or access-control bypass.
- **Status visibility**: `/v1/browser/sessions/{session_id}/takeover/status` and `/takeover/ticket` explicitly report `capsolverEnabled: false` and `capsolverPolicy: "CAPSOLVER_DISABLED_BY_POLICY"`.
