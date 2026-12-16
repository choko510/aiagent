# SPEC-AUDIT-01 — R6 Product Audit: Connectors, Commerce, Travel & External Channels

- **Domain**: `R6-connectors`
- **Fixed Audited Commit (`main`)**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Branch**: `audit/spec-to-product-exhaustive`
- **Open PR Cross-Check**: PR `#172` (`integration/x-connector-v2`, HEAD `3e4dcc9482dc0254188efbcd13eafccf99449ca8`) — X Connector 2.0 actively in-flight; all X Connector 2.0 / TwiFork / twscrape gaps are classified `branch_status: "IN_OPEN_PR"` with `existing_prs: ["#172"]` to prevent duplicate development.

## Executive Summary

Across **11 audited providers/channels**, the underlying **Connector Framework** (`aiagent_connectors`) and **MCP Adapter** (`aiagent_mcp_adapter`) have genuinely engineered security foundations (static manifest validation, AES-256-GCM vault, OAuth2 PKCE + single-flight refresh, Sentinel Forward Proxy egress, PostgreSQL RLS, and real MCP Python SDK transport). However, **production reachability and domain-specific provider implementations have major gaps**:

- **Severity Breakdown**: **0 P0**, **6 P1**, **5 P2**, **0 P3** (11 total findings: `SPEC-GAP-R6-001`..`SPEC-GAP-R6-011`, of which 1 P1 is `IN_OPEN_PR` via `#172`).
- **Production Hard-Off Gates**:
  - `connector_availability_decision()` (`service.py:51-59`) hard-disables **all 7 built-in connectors** when `profile == "production"` (`CONNECTORS_PRODUCTION_DISABLED`).
  - `mcp_from_env()` / `mcp_vault_availability_decision()` (`mcp_executor.py:694-703,731-732,780-781`) hard-disable **Vault-authenticated MCP (`auth_mode != "none"`)** and **write MCP tools** in production (only unauthenticated read-only static MCP is production-capable).
- **Missing or Broken Domain Providers**:
  - **Buyback Price Provider**: Completely absent (`SPEC_ONLY`, `SPEC-GAP-R6-006`).
  - **Amazon Creators API**: Completely absent (`SPEC_ONLY`, `SPEC-GAP-R6-005`).
  - **Amazon/Keepa**: Header-only `api_key` injection breaks real Keepa `?key=` query auth; lacks keyword search, CSV price history, condition/buybox/seller normalization, and token pre-reservation ledger (`SPEC-GAP-R6-004`).
  - **Hotel Research**: Hardcoded to Amadeus sandbox (`test.api.amadeus.com`) with a non-existent `/authorize` OAuth PKCE URL (Amadeus uses `client_credentials`); lacks city/geo lookup, non-Amadeus providers, and parking/fee/cancellation normalization (`SPEC-GAP-R6-007`).
  - **Telegram Channel**: Outbound `sendMessage` alerts work (`notifications.py:1428-1450`), but inbound lacks real Bot API webhook/`getUpdates` ingress, drops `/approve`, `/reject`, `/pause`, `/resume` with HTTP 400 (`completion_routes.py:466-481`), lacks unpair API and Rust UI, and leaves `TelegramBidirectionalAdapter` as dead test-only code (`SPEC-GAP-R6-009`).
  - **Gmail Automatic Monitoring/Polling**: `GmailReadClient` is Protocol-only with zero concrete implementation, no `/history` manifest op, and `EventWorkerSupervisor` is always instantiated with empty `connector_pollers={}` (`SPEC-GAP-R6-008`; spec `EDA-018` is `DEFERRED`).
  - **X Research**: On `main`, only compliance-gated official API v2 `search_recent` (`tos_approved=False`); full X Connector 2.0 (TwiFork + twscrape + browser handoff + stable-ID monitor) is actively implemented in **Open PR `#172`** (`SPEC-GAP-R6-010`, `IN_OPEN_PR`).

## Provider-by-Provider Audit Matrix

| Provider / Channel | Classification | Production Reachability | Auth / Egress | Key Verified Status & Gaps | Findings |
|---|---|---|---|---|---|
| Connector Framework (`https_json`, Vault, OAuth) | `MAJOR_GAP` | `PRODUCTION_DISABLED` | AES-256-GCM Vault + OAuth2 PKCE + Sentinel Forward Proxy | Hard-off in `production`; process-local `OperationRateLimiter`; UI/backend OAuth callback mismatch | `R6-001`, `R6-002`, `R6-003` |
| GitHub (`github_public`, `github_readonly`, `dev_github_pr`, webhook) | `IMPLEMENTED_WITH_EXTERNAL_GATES` | `PRODUCTION_DISABLED` (connector); `PRODUCT_REACHABLE` (`dev_github_pr`/webhook) | None / OAuth2 PKCE / project token / HMAC | 4 real read-only ops + Link pagination; blocked in prod by `R6-001` + GitHub OAuth app gate | `R6-001`, `R6-003` |
| Google Drive (`google_drive`) | `IMPLEMENTED_WITH_EXTERNAL_GATES` | `PRODUCTION_DISABLED` | OAuth2 PKCE (`drive.readonly`) | `list_files`/`get_file` metadata + `pageToken`; no body download; blocked by `R6-001` + Google OAuth gate | `R6-001`, `R6-003` |
| Google Gmail (`google_gmail` + polling) | `PARTIAL_GAP` | `PRODUCTION_DISABLED` (read); `UNREACHABLE` (polling) | OAuth2 PKCE (`gmail.readonly`) | `list_messages`/`get_message` headers+snippet; write op disabled; polling unwired (`GmailReadClient` Protocol-only) | `R6-001`, `R6-003`, `R6-008` |
| Amazon / Keepa (`amazon_keepa`) | `MAJOR_GAP` | `PRODUCTION_DISABLED` | Broken header-only `api_key` (Keepa needs `?key=`) | Only `get_product` (`stats.current[0..1]`); no search, CSV history, condition/buybox, or token ledger | `R6-001`, `R6-004` |
| Amazon Creators API | `PARTIAL_GAP` (`SPEC_ONLY`) | `UNREACHABLE` | None | Completely absent; requires implementation + Amazon Associates entitlement external gate | `R6-005` |
| Buyback Price Provider | `MAJOR_GAP` (`SPEC_ONLY`) | `UNREACHABLE` | None | Completely absent in `connectors/`; only downstream scoring exists in `intelligence/` | `R6-006` |
| Hotel Research (`hotel_research`) | `MAJOR_GAP` | `PRODUCTION_DISABLED` | Broken PKCE `/authorize` (Amadeus needs `client_credentials`) | Hardcoded `test.api.amadeus.com`, `hotelIds`-only, no non-Amadeus providers, no parking/fee/cancellation normalization | `R6-001`, `R6-007` |
| Telegram Channel | `MAJOR_GAP` | `PARTIALLY_WIRED` (outbound ok; inbound partial) | Outbound encrypted bot token; inbound internal API `Scope` | No Bot API webhook/`getUpdates`; `/approve`/`/reject`/`/pause`/`/resume` -> HTTP 400; dead `TelegramBidirectionalAdapter`; no unpair API/UI | `R6-009` |
| X Research (`x_research` / X Connector 2.0) | `IN_OPEN_PR` | `PRODUCTION_DISABLED` (on `main`) | Official OAuth2 (`tos_approved=False`) on `main`; Browser Handoff in PR `#172` | TwiFork + twscrape + handoff + stable-ID monitor actively in Open PR `#172` (163/163 PG15 tests pass); remaining UI screen + X Corp external gates | `R6-010` |
| MCP Connector (`aiagent_mcp_adapter`) | `PARTIAL_GAP` | `PRODUCTION_CONDITIONAL` (read-only `none`); `PRODUCTION_DISABLED` (Vault/write) | Sentinel + `PostgresMcpAuthority` RLS + real MCP SDK | Real Streamable HTTP SDK + Rust UI; Vault auth & write tools hard-disabled in production | `R6-011` |

## Findings Summary

| Finding ID | Severity | Status / Branch | Summary |
|---|---|---|---|
| `SPEC-GAP-R6-001` | **P1** | `PRODUCTION_DISABLED` / `ON_MAIN` | `connector_availability_decision()` hard-disables all connectors in `production` (`service.py:57-58`). |
| `SPEC-GAP-R6-002` | **P2** | `PARTIALLY_WIRED` / `ON_MAIN` | `OperationRateLimiter` (`dispatcher.py:246-297`) is process-local in-memory; no cross-worker PG quota/cooldown or cost reservation ledger. |
| `SPEC-GAP-R6-003` | **P2** | `PARTIALLY_WIRED` / `ON_MAIN` | Rust Web UI OAuth `redirectUri` (`browser_executor.rs:11450`) mismatches manifest defaults and targets POST-only `/oauth/callback` (`connector_routes.py:327`). |
| `SPEC-GAP-R6-004` | **P1** | `PARTIALLY_IMPLEMENTED` / `ON_MAIN` | Keepa header-only `api_key` breaks `?key=` auth; missing search, CSV price history, condition/buybox/seller normalization, and token pre-reservation ledger. |
| `SPEC-GAP-R6-005` | **P2** | `SPEC_ONLY` / `ABSENT` | Amazon Creators API (PA-API 5 replacement) is completely absent (`AMK-001..003,007`). |
| `SPEC-GAP-R6-006` | **P1** | `SPEC_ONLY` / `ABSENT` | Dedicated Buyback Price Provider is completely absent (`BBP-001..014`). |
| `SPEC-GAP-R6-007` | **P1** | `PARTIALLY_IMPLEMENTED` / `ON_MAIN` | Hotel Research hardcoded to Amadeus sandbox with broken OAuth PKCE grant, no city/geo lookup, no non-Amadeus providers, and no parking/fee/cancellation normalization. |
| `SPEC-GAP-R6-008` | **P2** | `LIBRARY_ONLY` / `ON_MAIN` | Gmail automatic polling is unwired (`GmailReadClient` Protocol-only, no `/history` op, empty `connector_pollers` in `EventWorkerSupervisor`; spec `EDA-018` is `DEFERRED`). |
| `SPEC-GAP-R6-009` | **P1** | `PARTIALLY_IMPLEMENTED` / `ON_MAIN` | Telegram lacks real Bot API webhook/`getUpdates`, rejects `/approve`/`/reject`/`/pause`/`/resume` with HTTP 400, lacks unpair route & UI, and leaves `TelegramBidirectionalAdapter` as dead test-only code. |
| `SPEC-GAP-R6-010` | **P1** | `IN_OPEN_PR` (`#172`) | X Connector 2.0 (TwiFork + twscrape + browser handoff + stable-ID monitor) absent on `main` but actively implemented in Open PR `#172` (do not duplicate). |
| `SPEC-GAP-R6-011` | **P2** | `PRODUCTION_DISABLED` / `ON_MAIN` | MCP Vault-authenticated providers (`auth_mode != "none"`) and write tools are hard-disabled in production (`mcp_executor.py:694-703,731-732,780-781`). |

## Test Integrity Notes

1. **`backend/packages/artifact_generation/tests/test_wave5_integrations_completion.py:24-46`** (`UNIT_ONLY_DEAD_MODULE`): Tests in-memory `TelegramBidirectionalAdapter` (`/approve`, `/reject`, `/pause`, `/resume`), which has zero production callers, while the real endpoint `completion_routes.py:436-481` returns HTTP 400 for those four commands.
2. **`backend/packages/connectors/tests/test_connectors_security_and_lifecycle.py:271-316`** (`SYNTHETIC_ADAPTER_UNIT_ONLY`): Calls `extract_page()` directly on synthetic Keepa/Amadeus dicts, masking Keepa's `?key=` auth bug and Amadeus's non-existent `/authorize` OAuth URL.
3. **`backend/packages/event_ingestion/tests/test_event_ingestion.py:427`** (`UNWIRED_POLLER_MOCK_ONLY`): Tests `GmailConnectorPollAdapter(authenticated=False)` in isolation without any concrete `GmailReadClient` or supervisor wiring.
4. **`backend/packages/connectors/tests/test_connectors_live_e2e.py`** (`GENUINE_LOCAL_E2E_WITH_NONPROD_SCOPE`): Strong real-PG + LocalSentinel + EgressProxy E2E test for non-prod connector OAuth/vault/egress, but programmatically posts to `/oauth/callback` (bypassing browser GET redirect) and asserts production is hard-off.
