# SPEC-AUDIT-01 — Baseline Freeze (`baseline.md`)

- **Campaign ID**: `SPEC-AUDIT-01`
- **Repository**: `https://github.com/choko510/aiagent-md`
- **Working Branch**: `audit/spec-to-product-exhaustive`
- **Fixed Initial Audit HEAD (`main`)**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Freeze Timestamp (UTC)**: `2026-12-10T17:13:30Z` (`2026-12-11T02:13:30+09:00`)
- **APP_SCHEMA_VERSION**: `66` (`backend/packages/core/src/aiagent_core/migrate.py:27`)

## Repository Inventory Summary

| Metric | Value | Source |
|---|---:|---|
| Git Blobs (`git ls-tree -r`) | 1,684 | `repository-inventory.json` |
| Total Specification / Governance / Contract / Audit Docs | 317 | `specification-inventory.json` |
| Numbered `docs/00..17` Markdown Files | 257 | `specification-inventory.json` |
| Python Backend Production Modules | 386 | `production-module-inventory.json` |
| Rust Client & Device Production Modules | 172 | `production-module-inventory.json` |
| TS / JS Modules (non-docs) | 2 | `production-module-inventory.json` |
| FastAPI / API Routes Detected | 309 | `production-module-inventory.json` |
| Test Files (Python / Rust / TS) | 286 | `repository-inventory.json` |
| CI Workflows (`.github/workflows/`) | 12 | `repository-inventory.json` |
| Open Pull Requests | 1 | `open-pr-inventory.json` |

## Open Pull Requests at Freeze Time

| PR | Title | Head Branch | Head SHA | Draft | Mergeable |
|---:|---|---|---|---|---|
| [#172](https://github.com/choko510/aiagent-md/pull/172) | feat(connectors): X Connector 2.0 — Dual Provider Integration (TwiFork + twscrape + Official X API) | `integration/x-connector-v2` | `3e4dcc9482dc0254188efbcd13eafccf99449ca8` | Yes | MERGEABLE |

## Recent Major Merged Pull Requests (on Fixed HEAD)

| PR | Title | Merged At (UTC) | Changed Files |
|---:|---|---|---:|
| [#169](https://github.com/choko510/aiagent-md/pull/169) | feat(deploy): Docker-first lightweight self-hosting and universal deployment | 2026-12-10T16:49:49Z | 83 |
| [#170](https://github.com/choko510/aiagent-md/pull/170) | feat(device-client): selective fastsh integration & native device execution engine (Phase 0–5) | 2026-12-10T15:54:48Z | 49 |
| [#168](https://github.com/choko510/aiagent-md/pull/168) | feat(client): complete Rust-only clients with executable parity and final safety closure | 2026-12-10T15:53:33Z | 492 |
| [#171](https://github.com/choko510/aiagent-md/pull/171) | feat(customization-v2): AI Customization Platform 2.0 (Tier 0/1 Multi-Extension, Compatibility, Studio 2.0, Recovery) | 2026-12-10T11:38:15Z | 138 |
| [#162](https://github.com/choko510/aiagent-md/pull/162) | feat(backend-completion): BE Wave 0-9 full backend completion campaign | 2026-12-08T15:12:48Z | 118 |

## Backend Package Structure (Current Main)

20 workspace packages under `backend/packages/` plus `backend/marketplace/`:
`api`, `artifact_generation`, `automation`, `browser`, `connectors`, `context`, `core`, `development`, `domain`, `event_ingestion`, `gateways`, `intelligence`, `mcp_adapter`, `memory`, `multimodal`, `runtime`, `sandbox`, `sentinel`, `skills`, `web_extraction`, `marketplace`.

## Rust Workspace Structure (Current Main)

- `client-ui-rs/`: `client-app-android`, `client-app-desktop`, `client-app-ios`, `client-app-web`, `client-core`, `client-mobile-shell`, `client-render-egui`, `client-runtime`, `client-theme`, `client-transport`, `client-ui-model`, `client-view-model`
- `device-client/`: `device-core`, `device-drivers`, `device-exec`, `device-transport`, `src-tauri`

## Explicit Audit Exclusions

- `ui-experiments/`: Non-canonical experimental UI prototypes superseded by `client-ui-rs/`; verified only to confirm no production dependency.
- `docs/18-specification-product-audit/`: Output directory of this audit campaign itself.
