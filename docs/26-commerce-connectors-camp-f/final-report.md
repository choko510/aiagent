# CAMP-F Final Report — Commerce & Travel Connectors, Credential Authority & MCP Vault

- **Campaign**: Wave 3 / CAMP-F
- **Branch**: `integration/commerce-travel-connectors-product-closure`
- **Base Main SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276` (Wave 3 Baseline Gate after PR #186/#187)
- **Audit Baseline**: PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715` (read-only)
- **Provisional Schema Version**: `v75` (`0075_camp_f_connector_quota_authority`; Wave 3 integration candidate `0077`)
- **Verdict**: **`CAMP_F_CODE_ACCEPTED_WITH_EXTERNAL_GATES`**

## Executive Summary
All 8 target Findings (`SPEC-GAP-0044`, `0045`, `0046`, `0047`, `0048`, `0049`, `0050`, `0054`) have been implemented end-to-end across the Connector Framework, PostgreSQL 15 durable quota/cooldown/erasure authority, Credential Broker & OAuth GET callback landing, Rust client contracts, Keepa / Amazon Creators / Buyback JP / Hotel Research providers, MCP Vault read/write rollout separation, and CAMP-G `CanonicalEvidenceStore` integration.

Every internal product path, migration (`0001..0075`), RLS policy, least-privilege service role, privacy lifecycle hook, and local HTTP provider fixture has been verified on real PostgreSQL 15. Remaining external gates are strictly live third-party credentials, commercial API contracts, and production IdP redirect registrations.

## Primary-Source Official API Findings (Verified 2026-12-13 JST)
1. **Amazon PA-API 5.0 -> Creators API**: PA-API 5.0 was deprecated 2026-04-30 and retired 2026-05-15 (HTTP 403 `AccessDeniedException`). Implemented `amazon_creators` (`https://creatorsapi.amazon/catalog/v1/`, OAuth 2.0 `client_credentials`, `x-marketplace: www.amazon.co.jp`, `OffersV2`, `raw_response_retention="digest_only"`).
2. **Amadeus Self-Service Portal Decommission**: Permanently shut down 2026-07-17; only Amadeus Enterprise API Portal remains active. Implemented Amadeus Enterprise OAuth `client_credentials` + Hotel v3 normalization alongside Rakuten Travel JP (`rakuten_travel_jp`) as secondary JP hotel provider.
3. **Keepa API**: Verified `?key=` query auth (injected strictly at egress transport and redacted everywhere else), JP `domain=5` JPY integer scaling, `-1`/`-2` missing-value sentinels, and token bucket reservation/settlement.

## Verification Summary
- **Real PostgreSQL 15 E2E & Regression**: **20 passed, 0 failed** (`test_camp_f_production_e2e_pg.py` 6/6, `test_connector_mcp_live_pg.py` 2/2, `test_r16_privacy_restore_regression.py` 8/8 including 0075 down/up idempotency, `test_combined_pg.py` 4/4 v28->v75 + least-privilege roles).
- **Backend Connector & CAMP-F Unit/Local E2E**: **182 passed** (`packages/connectors/tests/` + `tests/test_wave4_connectors_local.py`).
- **Rust Client Contracts (`client-app-web`)**: **13 passed, 0 failed** (`client/Cargo.lock` untouched).
- **Ruff Lint**: **All checks passed** (0 errors across all modified and new files).
- **Resource Benchmark (`core-2g`)**: PG15 quota reserve+settle **p95 = 3.76 ms**, peak RSS = **213.3 MB**, 0 extra services/models.
- **R14 Independent Review (A / B / C)**: 0 P0, 3 P1 found and **all 3 fixed and re-verified on real PG15** (`quota.py` `reason_code=NULL`, `amazon_creators_provider.py` `raw_response_retention="digest_only"`, `evidence_bridge.py` CAMP-G API alignment).
- **Pre-existing Main Failure Note**: `test_x_v2_r17_trust_boundary_and_state.py:1316` (from Wave 2 `0074` `browser_sessions` GRANT) was confirmed pre-existing on `main` and left untouched per Wave 3 baseline rules.
