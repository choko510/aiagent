# CAMP-F R0 — Connector Framework & Provider Rebaseline

- **Campaign**: Wave 3 / CAMP-F — Commerce & Travel Connectors, Credential Authority & MCP Vault
- **Branch**: `integration/commerce-travel-connectors-product-closure`
- **Base `main` HEAD (verified 2026-12-13 JST)**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (PR `#187` `hotfix/wave3-baseline-ci-gate` merged on top of Wave 2 PR `#186` `5ad4dd688f9aecc3e6a524d10183cc8c7145aaec`)
- **Audit Baseline (read-only)**: PR `#174` @ `8dacdc11a69049af098524333dccd3bba6a4b715` (`docs/18-specification-product-audit/`)
- **Schema Baseline**: `APP_SCHEMA_VERSION = 74` (`0001..0074` immutable). Provisional branch migration: `0075_camp_f_connector_quota_authority.{up,down}.sql` (`APP_SCHEMA_VERSION = 75`, candidate `0077` for final Wave 3 integration after B=`0075` and C=`0076`).
- **X Connector 2.0 Protection**: PR `#172` (`aiagent_connectors/x_v2/`) is already merged; reimplementation is forbidden and its independent gate (`x_connector_v2`) remains isolated from generic connector production gates.

## 1. Existing Built-in Providers & Gaps (Baseline Inventory)

| Provider ID | Baseline Origin | Baseline Auth | Baseline Operations | Baseline Status & Gaps | Target Finding(s) |
|---|---|---|---|---|---|
| `github_public` | `https://api.github.com` | `none` | `search_repositories`, `get_repository` | Blocked in production by `CONNECTORS_PRODUCTION_DISABLED`; process-local rate limiter | `SPEC-GAP-0044`, `SPEC-GAP-0045` |
| `github_readonly` | `https://api.github.com` | `oauth2` (PKCE) | `list_user_repos`, `list_repo_issues` | Blocked in production; OAuth redirect URI mismatch (`browser_executor.rs:11608` vs POST-only `connector_routes.py:327`) | `SPEC-GAP-0044`, `SPEC-GAP-0046` |
| `google_drive` | `https://www.googleapis.com` | `oauth2` (PKCE) | `list_files`, `get_file` | Blocked in production; OAuth callback GET landing missing | `SPEC-GAP-0044`, `SPEC-GAP-0046` |
| `google_gmail` | `https://gmail.googleapis.com` | `oauth2` (PKCE) | `list_messages`, `get_message` | Blocked in production; OAuth callback GET landing missing (polling owned by CAMP-H) | `SPEC-GAP-0044`, `SPEC-GAP-0046` |
| `amazon_keepa` | `https://api.keepa.com` | Broken header-only `api_key` | `get_product` only | Missing `?key=` query injection, keyword search, Product Finder, CSV price history parser, condition/buybox/seller normalization, token pre-reservation ledger | `SPEC-GAP-0044`, `SPEC-GAP-0045`, `SPEC-GAP-0047` |
| `amazon_creators` | *(Absent)* | *(Absent)* | *(Absent)* | `SPEC_ONLY`; PA-API 5.0 retired May 15, 2026; requires conditional Creators API (`https://creatorsapi.amazon/catalog/v1/`, OAuth2 `client_credentials` + `x-marketplace`) | `SPEC-GAP-0048` |
| `buyback_jp` | *(Absent)* | *(Absent)* | *(Absent)* | `SPEC_ONLY`; requires dedicated Japanese buyback typed provider with `up_to_advertised` vs `firm_quote`, variant integrity, selector drift quarantine, robots/ToS gate | `SPEC-GAP-0049` |
| `hotel_research` | `https://test.api.amadeus.com` (hardcoded sandbox) | Broken OAuth2 PKCE `/authorize` | `search_hotel_offers` (`hotelIds`-only) | Amadeus Self-Service decommissioned 2026-07-17 (Enterprise only); missing `client_credentials`, city/geocode lookup, secondary provider (`rakuten_travel_jp`), parking/fees/cancellation normalization | `SPEC-GAP-0044`, `SPEC-GAP-0050` |
| `x_research` / `x_v2` | `https://api.twitter.com` / `x_v2` | Official OAuth2 (`tos_approved=False`) / `x_v2` | `search_recent` / `x_v2` suite | Merged in PR `#172`; must not be reimplemented or have writes unlocked by generic gate | Guardrail |
| MCP Connector (`aiagent_mcp_adapter`) | Admin-approved HTTPS | `none`, `bearer`, `api_key_header` | Dynamic tool discovery & call | `auth_mode != "none"` and `allow_write_tools` hard-disabled in production (`mcp_executor.py:699,731,780`) | `SPEC-GAP-0054` |

## 2. Primary-Source Official API Verification (2026-12-13 JST)

| Provider | Primary Source URL | Checked Date | Verified Current API Contract & Constraints |
|---|---|---|---|
| Keepa API | `https://keepa.com/api-docs/` & `https://keepa.com/api-docs/product-search.html` | 2026-12-13 | HTTPS JSON base `https://api.keepa.com/`; `?key=` query auth required; `domain=5` for Amazon.co.jp (JPY integer scale); endpoints `/product`, `/search`, `/query`, `/token`; response returns `tokensConsumed`, `tokensLeft`, `refillIn`, `refillRate`; CSV history uses Keepa minutes (`+21564000` unix min) with `-1`/`-2` missing sentinels. |
| Amazon Creators API | `https://affiliate.amazon.co.jp/creatorsapi/docs/en-us/concepts` | 2026-12-13 | PA-API 5.0 deprecated Apr 30, 2026 and retired May 15, 2026 (returns HTTP 403 `AccessDeniedException`). Replaced by Creators API global endpoint `https://creatorsapi.amazon/catalog/v1/` with OAuth 2.0 `client_credentials` (1h Bearer token), `x-marketplace` header, lowerCamelCase payloads, `OffersV2`, `SearchItems`/`GetItems` (max 10 items). Requires enrolled Associates + 10 qualifying sales/30d. Unlimited raw response caching & image rehosting prohibited. |
| Amadeus Hotel API | `https://developers.amadeus.com/` | 2026-12-13 | **Amadeus for Developers Self-Service Portal was permanently decommissioned on July 17, 2026.** All self-service API keys are disabled; portal is **Amadeus Enterprise API Portal only** (`https://api.amadeus.com`, OAuth 2.0 `client_credentials` at `/v1/security/oauth2/token`, `/v1/reference-data/locations/hotels/by-city`, `/v1/reference-data/locations/hotels/by-geocode`, `/v3/shopping/hotel-offers`). Live execution requires Enterprise contract (`EXTERNAL_GATE`). |
| Rakuten Travel API (Secondary JP Hotel) | `https://webservice.rakuten.co.jp/documentation/vacant-hotel-search` | 2026-12-13 | Japan-focused Vacant Hotel Search (`https://app.rakuten.co.jp/services/api/Travel/VacantHotelSearch/20170426`), `applicationId` query auth, requires Rakuten Developer App ID entitlement (`EXTERNAL_GATE`). |

## 3. Target Findings & Re-extracted Requirements (8 Findings / 47 Requirements)

- `SPEC-GAP-0044` (P1): `CON-FW-002`, `CON-FW-003`, `CON-FW-007`, `CON-FW-015`, `PRD-008`, `PRD-021`
- `SPEC-GAP-0045` (P2): `CON-FW-008`, `CON-FW-009`, `CON-FW-018`, `CON-FW-025`
- `SPEC-GAP-0046` (P2): `CON-FW-005`, `CON-FW-011`, `CON-FW-019`
- `SPEC-GAP-0047` (P1): `AMK-003`, `AMK-004`, `AMK-005`, `AMK-006`, `AMK-007`, `AMK-011`, `AMK-012`, `PRD-012`
- `SPEC-GAP-0048` (P2): `AMK-001`, `AMK-002`, `AMK-003`, `AMK-007`
- `SPEC-GAP-0049` (P1): `BBP-001`..`BBP-012`, `PRD-012`
- `SPEC-GAP-0050` (P1): `HTL-001`..`HTL-007`, `HTL-014`, `PRD-012`
- `SPEC-GAP-0054` (P2): `MCP-001`, `MCP-006`, `AUD-TL-001.b`, `PRD-007`, `PRD-021`

## 4. Architecture Reuse & Non-Duplication Plan

1. **Capability Gate**: Upgrade `connectors_generic` and `mcp_vault` in `aiagent_core.capability_gate` from `unimplemented_or_pending_campaign` to `gated_by_contract` with live evaluators delegating to `aiagent_connectors.production_gate` and `aiagent_gateways.mcp_rollout`.
2. **Budget & Quota**: Reuse `run_budget:{tenant_id}:{root_run_id}` advisory lock ordering (matching `PostgresSearchBudgetReserver`) and add `0075_camp_f_connector_quota_authority` for durable PG connector quota reservations, 429 cooldowns, and erasure-resistant consumption summaries.
3. **Canonical Evidence**: Connect connector raw-response/observation receipts to CAMP-G's `CanonicalEvidenceStore` (`agent.canonical_evidence`), respecting provider retention prohibitions (e.g. `amazon_creators` stores digest/metadata only).
4. **Privacy Lifecycle**: Register new `0075` tables in `aiagent_core.privacy` (DSAR export, Erasure with anti-bypass consumption summary, Legal Hold, Retention, Reconciliation).
5. **Rust UI**: Unify OAuth redirect URI and add GET callback landing + authenticated POST completion; preserve `client/Cargo.lock` and existing desktop/web/mobile architecture (zero React).
