# Latest-main Delta & Open PR Reconciliation (`latest-main-delta-audit.md`)

- **Initial Audit HEAD (`main`)**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Final Audited `main` HEAD (R17 Verified)**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`0` commits added to `main`)
- **R17 Reconciliation Timestamp (UTC)**: `2026-12-10T18:03:39.679409+00:00`

## Open Pull Requests Reconciled at R17

| PR | Title | Head Branch | Latest Head SHA | Files | Status | Reconciliation & Migration / Overlap Rule |
|---:|---|---|---|---:|---|---|
| [#172](https://github.com/choko510/aiagent-md/pull/172) | feat(connectors): X Connector 2.0 — Dual Provider Integration | `integration/x-connector-v2` | `a6b2f6760ae12a381a842321f26fe96f624a1eef` (updated from `3e4dcc94`) | 99 | Draft, MERGEABLE | Introduces `0067_r17_x_connector_sentinel_authority.{up,down}.sql` and bumps `APP_SCHEMA_VERSION` 66 -> 67 (`APP_MIN_READER=5`, `APP_MIN_WRITER=5`). Modifies `agent.connector_control_nonces` CHECK constraint. `CAMP-K` must NOT assume compatibility by reserving `0068`; if `CAMP-K` adds DSAR tables before PR #172 merges, `CAMP-K` takes additive `0067` and PR #172 rebases to `0068` (or vice versa), with full `migrate.py` + `test_combined_pg.py` replay verification. |
| [#173](https://github.com/choko510/aiagent-md/pull/173) | feat(client): Unified Rust Client and Windows Local Device Agent | `integration/unified-rust-client` | `56c641f094f6421fd7b7fc9c393f46fd257e741f` | 9 | Draft, MERGEABLE | Currently **R0 planning docs only** under `docs/08-interfaces/unified-client-progress/` (zero Rust/Python code changes yet). Defines unified client ADR & legacy feature ledger overlapping `CAMP-J` (Windows local device agent) and `CAMP-I` (unified Rust client parity); reconcile before starting `CAMP-J` / `CAMP-I`. |
