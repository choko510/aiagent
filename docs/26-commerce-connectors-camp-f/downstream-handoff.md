# CAMP-F Downstream Handoff (CAMP-C, CAMP-H & Wave 3 Integrator)

## 1. For CAMP-C (Research Loop Consumer)
- **Available Read-Only Commerce & Travel Providers**:
  - `amazon_keepa` (`get_product`, `search_products`, `query_products`, `get_token_status`) — JP `domain=5` JPY integer scale, `-1`/`-2` sentinels preserved as missing.
  - `amazon_creators` (`search_items`, `get_items`, `get_variations`, `get_browse_nodes`) — OAuth `client_credentials` + `x-marketplace: www.amazon.co.jp`, `digest_only` raw retention.
  - `buyback_jp` — JP JAN/model/capacity/color/region/sealed/condition, `up_to_advertised` vs `firm_quote` separation, `can_compare_buyback_quotes()` guard.
  - `hotel_research` (Amadeus Enterprise) & `rakuten_travel_jp` (JP secondary) — `parking_exists`, `parking_cost`, `cancellation_status` preserved as `"unknown"` when absent; `total_price_complete=False` when taxes/fees missing.
- **Canonical Evidence**: All connector runs record `CanonicalObservationV1` + `CanonicalEvidenceV1` via `aiagent_connectors.evidence_bridge.record_connector_evidence` with `verification_status="unverified"`. CAMP-C's verifier remains the sole authority for promoting claims.
- **Safety Boundary**: Research outputs are strictly read-only observations and MUST NEVER be treated as authorization to purchase, book, or sell.

## 2. For CAMP-H (External Events / Channels)
- `#172` X Connector 2.0 remains completely untouched and isolated (`ISOLATED_X_PROVIDERS`). Enabling `AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS` never unlocks X write operations.
- MCP Vault write rollout (`evaluate_mcp_write_rollout`) is strictly gated behind `AIAGENT_MCP_WRITE_PRODUCTION_ENABLED=1`, explicit Owner approval, independent `write_effect_verifier`, idempotency key, and RunFence epoch/revision.

## 3. For Wave 3 Final Integrator
- **Migration Renumbering**: This branch uses provisional sequential migration `0075_camp_f_connector_quota_authority.{up,down}.sql` (`APP_SCHEMA_VERSION = 75`) so there are zero numbering gaps on this independent branch. When integrating CAMP-B (`0075`), CAMP-C (`0076`), and CAMP-F (`0077`), rename `0075_camp_f_connector_quota_authority.*` -> `0077_camp_f_connector_quota_authority.*` and sync `APP_SCHEMA_VERSION = 77`, `test_combined_pg.py`, and `test_r16_privacy_restore_regression.py`.
- **Immutable Files Preserved**: `0001..0074` migrations and `client/Cargo.lock` were not modified.

## 4. Owner External Gates (Required Before Live External Traffic)
1. **Keepa API**: Paid Keepa API key + `AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS` allowlist entry.
2. **Amazon Creators API**: Enrolled Amazon Associates JP account (10 qualifying sales / 30 days) + Creators API OAuth `client_credentials` (PA-API 5.0 retired 2026-05-15).
3. **Hotel Research (ADR Candidate)**: Choose Amadeus Enterprise API contract (Self-Service Portal permanently decommissioned 2026-07-17) and/or Rakuten Travel JP Application ID.
4. **Buyback JP**: Per-merchant ToS/robots.txt approval and live merchant feed endpoints.
5. **OAuth / MCP Vault Production**: Register production `AIAGENT_PUBLIC_ORIGIN` redirect URIs on external IdPs, provision Vault keyrings (`AIAGENT_CONNECTOR_KEY` / `AIAGENT_MCP_VAULT_KEY`), and configure Sentinel egress proxy.
