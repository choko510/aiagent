# CAMP-K Scope Freeze, 13 Prod-Disabled Breakdown & PR #172/#173 Reconciliation (R17-05 / R17-07 / R17-08)

- **Audit ID**: `SPEC-AUDIT-01` / R17 (`R17-05`, `R17-07`, `R17-08`)
- **Audited `main` HEAD**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Inspected Open PRs (Read-Only)**:
  - PR `#172` (`origin/integration/x-connector-v2` @ `a6b2f6760ae12a381a842321f26fe96f624a1eef`)
  - PR `#173` (`origin/integration/unified-rust-client` @ `56c641f094f6421fd7b7fc9c393f46fd257e741f`)
- **Machine-Readable Companion**: `docs/18-specification-product-audit/domains/r17_camp_k_and_prs.json`

## 1. 13 `*_PRODUCTION_DISABLED` Feature Breakdown (R17-05)

**Hard Rule**: `CAMP-K` builds the shared fail-closed **Production Capability Gate framework** (modeled on `ProductionMem0ActivationContext`) and fixes fail-open profile defaults, but **MUST NOT blanket-unlock any of the 13 features**. Each feature stays closed in production until its owning campaign satisfies its exact `activation_contract` and `acceptance_test`.

- **Classification Counts**: `INTENTIONAL_SAFETY_GATE`: **2** | `MIXED_SAFETY_AND_GAP`: **7** | `PERMANENT_UNIMPLEMENTED_DISABLEMENT`: **4**
- **Note on Non-Target Guards**: `MEMORY_SEMANTIC_PRODUCTION_DISABLED` (16-condition `ProductionMem0ActivationContext`) and `MEMORY_AUTOSAVE_PRODUCTION_DISABLED` (`AIAGENT_MEMORY_AUTOSAVE_OPT_IN=1`) already have conditional opt-ins; `FAKE_EMBEDDING_PRODUCTION_DISABLED` and `FAKE_DISABLED_IN_PRODUCTION` are permanent test-fake guards that must never be unlocked.

| # | Guard Code | Primary Location | Flag / Trigger | Classification | Owning Campaign |
|---|---|---|---|---|---|
| 1 | `ARTGEN_PRODUCTION_DISABLED` | `aiagent_artifact_generation/contracts.py:75-93` | `AIAGENT_ARTIFACT_GEN_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-G` |
| 2 | `BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED` | `aiagent_browser/live_observe.py:34-42` | `AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED` | `INTENTIONAL_SAFETY_GATE` | `CAMP-D` |
| 3 | `CHANGE_INTELLIGENCE_PRODUCTION_DISABLED` | `aiagent_api/change_routes.py:32-49` | `AIAGENT_CHANGE_INTELLIGENCE_ENABLED` | `PERMANENT_UNIMPLEMENTED_DISABLEMENT` | `CAMP-H` |
| 4 | `CONNECTORS_PRODUCTION_DISABLED` | `aiagent_connectors/service.py:51-59` | `AIAGENT_CONNECTORS_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-F` |
| 5 | `DEVICE_PRODUCTION_DISABLED` | `aiagent_gateways/device_executor.py:90-98` | `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-J` |
| 6 | `EVENT_INGESTION_PRODUCTION_DISABLED` | `aiagent_event_ingestion/contracts.py:98-112` | `AIAGENT_EVENT_INGESTION_ENABLED` | `PERMANENT_UNIMPLEMENTED_DISABLEMENT` | `CAMP-H` |
| 7 | `INTELLIGENCE_PRODUCTION_DISABLED` | `aiagent_intelligence/contracts.py:104-122` | `AIAGENT_INTELLIGENCE_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-C` |
| 8 | `MARKETPLACE_PRODUCTION_DISABLED` | `aiagent_api/marketplace_routes.py:89-101` | `AIAGENT_MARKETPLACE_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-B` |
| 9 | `MCP_VAULT_PRODUCTION_DISABLED` | `aiagent_api/mcp_registry.py:227-230` | `AIAGENT_MCP_ENABLED (when auth_mode != 'none')` | `INTENTIONAL_SAFETY_GATE` | `CAMP-F` |
| 10 | `MMI_PRODUCTION_DISABLED` | `aiagent_multimodal/limits.py:16-29` | `AIAGENT_MULTIMODAL_TOOL_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-G` |
| 11 | `PRODUCTION_DEVELOPMENT_DISABLED` | `aiagent_runtime/adapter.py:386-395` | `Task profile_code == 'development' (checked against config.profile() == 'production')` | `PERMANENT_UNIMPLEMENTED_DISABLEMENT` | `CAMP-E` |
| 12 | `WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED` | `aiagent_automation/watch_runner.py:63-75` | `AIAGENT_WATCH_AUTO_DISPATCH_ENABLED` | `PERMANENT_UNIMPLEMENTED_DISABLEMENT` | `CAMP-H` |
| 13 | `WEB_EXTRACTION_PRODUCTION_DISABLED` | `aiagent_web_extraction/service.py:40-55` | `AIAGENT_WEB_EXTRACTION_ENABLED` | `MIXED_SAFETY_AND_GAP` | `CAMP-D` |

*(Full per-feature `activation_contract`, `acceptance_test`, secondary call sites, and fail-open `AIAGENT_PROFILE` bug locations are recorded in `domains/r17_camp_k_and_prs.json`.)*

## 2. PR #172 & PR #173 Reconciliation (R17-07)

### PR #172 (`origin/integration/x-connector-v2` @ `a6b2f676`) vs. `CAMP-K` Migrations
- **Exact DDL in `0067_r17_x_connector_sentinel_authority.up.sql`**:
  1. Widens `agent.connector_control_nonces.operation` `CHECK` constraint to add `'x_connector_runtime'`.
  2. Adds RLS `SELECT` policies (`connector_credential_refs_sentinel_meta_read`, `event_subscriptions_sentinel_read`) and column-limited `GRANT SELECT` to `aiagent_sentinel` (strictly excluding `sealed_nonce`/`sealed_ciphertext` and `secret_nonce`/`secret_ciphertext`).
  3. Adds `SECURITY DEFINER` RPC `agent.browser_session_provision_handoff(...)` granted to `aiagent_api`, `aiagent_tool_gateway`, `aiagent_runtime`, `aiagent_ops`.
  4. Bumps `APP_SCHEMA_VERSION` in `backend/packages/core/src/aiagent_core/migrate.py` from `66` to `67` (`APP_MIN_READER=5`, `APP_MIN_WRITER=5`).
- **Critical `migrate.py` Contiguity Rule**: `migrate.py:85-87` enforces `versions == list(range(1, len(out) + 1))` and raises `MigrationError("migration versions must be contiguous from 0001")` on any gap. **Reserving `0068` in `CAMP-K` while `0067` is unmerged in PR #172 will crash `migrate.py` on `main`.**
- **Binding Schema Compatibility Protocol**:
  - **11 of 12 `CAMP-K` findings need ZERO DB migrations** (Phase K1: `APP_SCHEMA_VERSION` stays `66` and can merge immediately without waiting on PR #172).
  - Only `SPEC-GAP-0105` (DSAR/erasure/legal-hold, Phase K2) needs new DB tables, with **zero semantic table overlap** with `0067`.
  - Whichever of Phase K2 or PR #172 merges to `main` **first** takes `0067` (`APP_SCHEMA_VERSION = 67`); the **second** PR rebases onto `main`, renumbers its migration to `0068` (`APP_SCHEMA_VERSION = 68`), and re-runs real PG `migrate up/check/down` tests before merge.

### PR #173 (`origin/integration/unified-rust-client` @ `56c641f0`) Overlap with `CAMP-I` & `CAMP-J`
- **Status**: Draft PR with **9 R0 design/audit docs only** (`R0: COMPLETED`, `R1..R10: PENDING`). Consolidates `client-ui-rs/` (12 crates) + `device-client/` (4 core crates) into `client/`, **drops `src-tauri`** (removing 127 Windows deps & 7 MPL-2.0 crates), and introduces Windows-only `device-service` (`aiagent-device.exe`), `device-ipc` (Named Pipe), and `client-device-bridge`.
- **Overlap with `CAMP-I` (High Structural / Partial Functional)**:
  - Moves `client-ui-rs/` -> `client/crates/` (179 active path references across CI, `app.py`, `system_status.py`, `ops.py`).
  - Directly overlaps `RSK-10` (Desktop Win32 DPAPI / `PlatformSecretBridge`), `RSK-09` (Trusted Shell Bar `READ-ONLY CLIENT` mismatch), and `RSK-12` (Windows/Xcode/signing external gates).
  - Exclusive to `CAMP-I`: Browser Live Observation UI (6/6), remaining 11/28 `/v1/ui/v2/*` Customization 2.0 endpoints, mobile quarantine/marketplace, workspace hub parity.
- **Overlap with `CAMP-J` (Very High — Direct Replacement)**:
  - PR #173 replaces `device-client/src-tauri` and fixes `RSK-01..RSK-06` (`ipc_token` fallback, DPAPI key leak, unpersisted config, bricked UI, single-instance lock, `chrome_driver.rs` pipe deadlock).
  - PR #173's `dependency-matrix.md` & `RSK-07` flag backend gaps that `CAMP-J` must own: `POST /v1/devices/pair/start` missing WSS URL (`pairUrl`/`connectUrl`), `0033` DB `CHECK` constraint omitting `workspace_read_native`, and REST vs. WSS pairing protocol split.
  - Exclusive to `CAMP-J`: `rust-web-dist` Docker bundling, `device-gateway` in `compose.yaml`, `LocalCloudRouter`/`CrossDeviceHandoff` wiring, and unlocking `DEVICE_PRODUCTION_DISABLED`.
- **Rule**: `CAMP-J` MUST NOT patch `device-client/src-tauri`; `CAMP-I` and `CAMP-J` must coordinate path moves with PR #173 `R3`/`R7`. `CAMP-K` has **zero** conflict with PR #173.

## 3. `CAMP-K` Scope Freeze (R17-08)

**Frozen Findings (12)**: `SPEC-GAP-0107` (P0), `SPEC-GAP-0115` (P1), `SPEC-GAP-0106` (P1), `SPEC-GAP-0007` (P1), `SPEC-GAP-0104` (P1), `SPEC-GAP-0105` (P1), `SPEC-GAP-0103` (P2), `SPEC-GAP-0108` (P2), `SPEC-GAP-0109` (P2), `SPEC-GAP-0110` (P2), `SPEC-GAP-0111` (P2), `SPEC-GAP-0112` (P3).

### K-WS1 — P0 AIAGENT_FAULT Production Isolation (`P0`, SPEC-GAP-0107, Zero DB migration)
  - Guard fault()/_fault() in relay.py:28-30, model_gateway.py:184-186, tool_gateway.py:89-91, and runtime/agent.py:81-84 with `if config.profile() != 'test': return`.
  - Reject or fail-closed startup in config.require_production_safety() if AIAGENT_FAULT is non-empty when AIAGENT_PROFILE=production.

### K-WS2 — Production Capability Gate Framework (NO Blanket Unlock of the 13 Features) (`P1`, SPEC-GAP-0115, SPEC-GAP-0108, SPEC-GAP-0109, Zero DB migration)
  - Implement a unified fail-closed Production Capability Gate framework in aiagent_core (modeled on ProductionMem0ActivationContext) where each capability requires explicit typed preconditions (never bare env self-assertion) and reports structured denial reasons.
  - Keep all 13 *_PRODUCTION_DISABLED capabilities CLOSED by default in CAMP-K; hand off individual activation contracts to owning campaigns (CAMP-B/C/D/E/F/G/H/J).
  - Eliminate all 7 fail-open `AIAGENT_PROFILE` defaults ('development' -> config.profile() / 'production') and guard AIAGENT_WEB_FETCH_ALLOW_PRIVATE in watch_runner.py:369-371 on `prof != 'production'` (SPEC-GAP-0108).
  - Require authentication (`Depends(scope)`) on GET /v1/artifacts/generated/capabilities, GET /v1/web-extraction/capabilities, and GET /v1/multimodal/capabilities (SPEC-GAP-0109).

### K-WS3 — ResourceGovernor Pressure Refresh & Dead HostResourceGovernor Cleanup (`P1`, SPEC-GAP-0106, Zero DB migration)
  - Call `self.current_decision(max_age_s=1.0)` at the start of ResourceGovernor.admit() (resources.py:990-1059) so model_gateway and tool_gateway refresh memory/pressure state without external /readyz polling.
  - Integrate CPU/FD/queue-depth checks from HostResourceGovernor into active ResourceGovernor or remove the dead HostResourceGovernor class.

### K-WS4 — OpenTelemetry Tracing & Prometheus /metrics Observability (`P1`, SPEC-GAP-0007, SPEC-GAP-0104, Zero DB migration)
  - Declare opentelemetry-api, opentelemetry-sdk, and opentelemetry-exporter-otlp in aiagent-core (locked in uv.lock) and wire secret-redacted OTLP span propagation across API, OutboxRelay, RuntimeWorker, ModelGateway, ToolGateway, and Sentinel.
  - Expose bounded-cardinality Prometheus /metrics on internal health ports and wire or remove dead ObservabilityCostTracer (worker.py:62, recovery_observability.py:146).

### K-WS5 — Cost Guard Residual Defect Closure (Fail-Closed Missing Model Pricing) (`P2`, SPEC-GAP-0103, Zero DB migration)
  - Fail closed in ModelGateway._cost_budget_exceeded() (model_gateway.py:615-668) when a micro-USD cap is active and catalog.resolve_rate() returns None (return COST_RATE_UNKNOWN instead of False/$0).
  - Stop coercing None estimates to 0 across completion/memory/embedding paths (lines 2217, 2275, 2669, 2855, 3080, 3165) and record explicit cost_status ('ESTIMATED', 'OBSERVED', 'UNKNOWN').

### K-WS6 — Backup Integrity, Compose/Runbook Alignment & OutboxRelay RESTORE_STALE Retirement (`P2`, SPEC-GAP-0110, SPEC-GAP-0111, SPEC-GAP-0112, Zero DB migration)
  - Sign backup manifests (HMAC-SHA256 or Ed25519) and encrypt pg_dump bundles at rest with AEAD in ops.backup()/ops.restore() (SPEC-GAP-0110).
  - Reconcile compose.yaml, gen-secrets.sh, egress.json.example, cell attestation mount, and production-activation-checklist.md; remove dead recovery_observability classes (SPEC-GAP-0111).
  - Terminally retire RESTORE_STALE outbox rows in OutboxRelay (exclude in claim_batch() or set terminal retired state) so they stop looping every 300s (SPEC-GAP-0112).

### K-WS7 — DSAR Export, Durable Multi-Store Erasure, Legal Hold & Global Retention GC (Phase K2 — DDL Coordinated with PR #172) (`P1`, SPEC-GAP-0105, Requires DDL (coordinated w/ PR #172))
  - Implement durable PrivacyService with owner-authenticated DSAR export API, multi-store erasure workflow, immutable deletion manifests, bounded legal-hold records, and scheduled global retention GC worker covering DB, blobs, memory, browser storage, notifications, and outbox.

### Entry Conditions
- Baseline main HEAD 64cc9948cdb4f5ebab8084e2358809a7da663ceb verified clean with PostgreSQL 16 test instance available.
- R17-05 13-feature ownership matrix and R17-07 PR #172/#173 reconciliation rules accepted.
- Phase K1 (K-WS1..K-WS6, zero DB migrations) can start immediately in Wave 1 with zero upstream dependencies.

### Exit Acceptance Criteria
- Production-profile negative test confirms AIAGENT_FAULT=1 in relay, model_gateway, tool_gateway, and runtime/agent never calls os._exit(137) and startup fails closed on non-empty AIAGENT_FAULT.
- Production Capability Gate unit + integration tests confirm all 13 features remain closed without verified preconditions, bare env self-assertions are rejected, unset AIAGENT_PROFILE defaults to 'production' across all packages, and all 3 /capabilities endpoints return 401 unauthenticated.
- Gateway integration test verifies ResourceGovernor.admit() sheds load under synthetic memory pressure without /readyz polling.
- Integration test verifies OTLP spans (secret-redacted) and internal /metrics output with bounded cardinality.
- ModelGateway test verifies missing model pricing under an active micro-USD budget cap fails closed with COST_RATE_UNKNOWN rather than $0.
- ops.backup()/ops.restore() test verifies tampered manifest/dump rejection and encrypted-at-rest bundle verification; OutboxRelay test confirms RESTORE_STALE rows do not re-claim after first handling.
- Real PG integration test for Phase K2 (SPEC-GAP-0105) verifies DSAR export, legal-hold blocking, multi-store erasure manifest persistence, retention GC sweep, and contiguous migrate up/check/down.

### Explicit Non-Goals
- NO blanket unlock of any of the 13 *_PRODUCTION_DISABLED features — each feature remains disabled in production until its owning campaign (CAMP-B..J) satisfies its activation_contract and acceptance_test.
- NO merging, rebasing, or modifying Open PR #172 (owned by CAMP-H) or Draft PR #173 (coordinated with CAMP-I/J).
- NO unlocking FAKE_EMBEDDING_PRODUCTION_DISABLED or FAKE_DISABLED_IN_PRODUCTION (permanent test-fake guards).
- NO committing a non-contiguous migration number (e.g. 0068 without 0067) to main.
- NO client UI/mobile/device-client feature work (owned by CAMP-I and CAMP-J) or connector provider fixes (owned by CAMP-F).
