# Wave 5 / CAMP-I — Baseline & Shared Contract Freeze (`W5-I00`)

## 1. Frozen Baseline Identity
- **Repository**: `choko510/aiagent-md`
- **Observed `main` SHA**: `829f3d39fa65a1ff90816f5837da09481a14b831` (Merge of Wave 4 PR `#192`, schema v80)
- **Wave 4 Merged PR Head**: `5010cb2eabcaf462a0431744e9490a5092053e52` (8/8 PR workflows PASS)
- **Wave 4 Code-Verified Head**: `de4f7beeb7231fa6219b969515b8bc8ba17112a5` (8/8 PR workflows PASS + explicit 3-profile Mixed-Workload Benchmark & Optional Dev Cell Smoke Run `49337910261` PASS)
- **Main Merge Push CI (`829f3d39`)**: `Specification and contract audits` (`49461394269` PASS), `agent-runtime-conformance` (`49461394076` PASS), `Package isolation` (`49461394353` PASS), `backend` (`49461394096` PASS); `ui-spaces-v8` (`49461394258`) and `AI-06` (`49461394244`) verified at baseline.
- **Read-Only Audit Reference**: PR `#174` (`8dacdc11a69049af098524333dccd3bba6a4b715`) — historical input only, never mutated.
- **Schema Version**: `APP_SCHEMA_VERSION = 80`. Migrations `0001..0080` preserved byte-for-byte. Extension uninstall (`SPEC-GAP-0087`) is expressed atomically inside schema v80 (`ui_workspace_config_head` CAS + `ui_extension_installations` delete + `ui_extension_storage` purge + `revocation_epoch` bump + new active `ui_config_snapshots`), requiring **no** migration `0081`.
- **Client Workspace**: `client/` (Rust-first/Rust-only shared client; no `client-ui-rs/`, `device-client/`, React, Tauri, or KVM server dependency).

## 2. Live Recomputed Route Inventory (Baseline)
Recomputed directly from live mounted FastAPI `aiagent_api.app:create_app()` (see `route-contract-matrix.json`):
- **Total mounted `(method, path)` endpoints**: `432` (`379` unique paths)
- **Category breakdown**:
  - `user_facing`: `400`
  - `internal_admin_ops`: `11`
  - `platform_windows_device_agent`: `10`
  - `webhook_ingress`: `5`
  - `external_gated`: `4`
  - `obsolete_alias`: `2`
- **`client-transport` baseline wired endpoints**: `165`
- **`client-transport` baseline 404 mismatches**: `33` non-test route literals (including `/v1/auth/login`, `/v1/channels`, `/v1/privacy/erasure/{job_id}/retry`, `/v1/notifications/outbox`, `/v1/notifications/send`, `/v1/marketplace/skills/install`, `/v1/mcp/discover`, `/v1/intelligence/radar`, `/v1/web-extraction/extract`, `/v1/development/ntlint/candidates`, `/v1/approvals`, `/v1/live/sessions`, `/v1/changes/snapshots`, `/v1/events/deliveries`, `/v1/memory/items`, `/v1/extensions/skills/*`).

## 3. Campaign Ownership (`SPEC-GAP-0083..0093`)
| Finding | Severity | Workstream | Branch | Scope |
|---|---|---|---|---|
| `SPEC-GAP-0083` | P1 | **I-A** | `integration/camp-i-auth-browser-transport` | Desktop OS credential store persistence & session restore/revoke/server-switch lifecycle |
| `SPEC-GAP-0084` | P1 | **I-A** | `integration/camp-i-auth-browser-transport` | Browser live observation streaming API (create/stream/switch-tab/close/reconnect/takeover) wired to client lifecycle across platforms |
| `SPEC-GAP-0090` | P2 | **I-A** | `integration/camp-i-auth-browser-transport` | Eliminate all 33 dead/mismatched route literals in `client-transport` + automated FastAPI-to-Rust route drift gate |
| `SPEC-GAP-0085` | P1 | **I-B** | `integration/camp-i-workspace-parity` | Cross-platform native Workspace Hub parity (Desktop, Android, iOS, Web) using shared `client-view-model` |
| `SPEC-GAP-0086` | P2 | **I-B** | `integration/camp-i-workspace-parity` | Expose required user-facing backend journeys (Goal/Watch/Memory/Feedback/Telegram/Connectors/Dev Cycle/Device/Artifacts) through typed shared models without exposing internal endpoints |
| `SPEC-GAP-0091` | P2 | **I-B** | `integration/camp-i-workspace-parity` | Real image/artifact decoding & `egui::TextureHandle` rendering in `client-render-egui` (replacing crossed-line / text placeholders) |
| `SPEC-GAP-0087` | P1 | **I-C** | `integration/camp-i-customization-marketplace` | Wire all 28 `/v1/ui/v2/*` endpoints + add atomic durable `POST /v1/ui/v2/extensions/{extension_id}/uninstall` (schema v80) across clients |
| `SPEC-GAP-0088` | P1 | **I-C** | `integration/camp-i-customization-marketplace` | Mobile (Android & iOS) Customization 2.0 quarantine, rollback/LKG, and marketplace browse/install/uninstall parity |
| `SPEC-GAP-0092` | P2 | **I-C** | `integration/camp-i-customization-marketplace` | Unify standalone `backend/marketplace/` (`aiagent_marketplace`) with `marketplace_routes.py` in main FastAPI app |
| `SPEC-GAP-0093` | P2 | **I-C** | `integration/camp-i-customization-marketplace` | Desktop Customization 2.0 marketplace listing/install/uninstall + Web resolved-surface rendering (no unresolved placeholder fallback) |
| `SPEC-GAP-0089` | P2 | **Integrator** | `integration/wave5-client-product-closure` | Target platform acceptance (iOS XCFramework/simulator CI, Android emulator CI, Windows packaged GUI/credential CI, soak, full CI matrix & external gate runbooks) |

## 4. Shared Contract Freeze & Disjoint File Ownership
To prevent merge conflicts across parallel workstreams:
- **Shared Contract Rules**:
  1. Single backend authority for Task/Run/Approval/Effect/Budget/Artifact/Notification/Extension; zero client-side shadow ledgers.
  2. Every mutating request uses `Idempotency-Key` + session epoch fencing (`config_revision` / `revocation_epoch` / `session_epoch`); stale responses are rejected.
  3. All user-facing new surfaces include Japanese localization (`ja`) alongside English (`en`), accessible controls, and zero fake success.
  4. `client/Cargo.lock` and `backend/migrations/0001..0080` remain untouched unless explicitly approved by Integrator.
- **File Ownership Allocation**:
  - **I-A owns**: `client/crates/client-transport/src/{routes.rs,auth.rs,secret_store.rs,observe_ws.rs,product_http.rs,http.rs}`, `client/crates/client-runtime/src/observe.rs`, `client/crates/client-app-desktop/src/{windows_secret_store.rs,observe_panel.rs,product_bridge.rs}`, `backend/tests/test_client_route_drift.py`.
  - **I-B owns**: `client/crates/client-view-model/src/{workspace_hub.rs (new),autonomy.rs,remote_devices.rs,privacy.rs}`, `client/crates/client-render-egui/src/{v2_renderer.rs,artifact_image.rs (new),trusted_shell.rs}`, `client/crates/client-app-desktop/src/{artifact_panel.rs,device_panel.rs,activity_panel.rs}`, `client/crates/client-app-web/src/workspace_hub.rs`, `client/crates/client-mobile-shell/src/{parity.rs,navigation.rs}`.
  - **I-C owns**: `backend/packages/core/src/aiagent_core/ui_customization_v2.py`, `backend/packages/api/src/aiagent_api/{ui_customization_v2_routes.py,marketplace_routes.py}`, `backend/marketplace/`, `client/crates/client-transport/src/customization_v2.rs`, `client/crates/client-runtime/src/studio.rs`, `client/crates/client-app-desktop/src/studio_panel.rs`, `client/crates/client-app-web/src/customization_v2_ui.rs`, `client/crates/client-mobile-shell/src/customization_v2.rs`.
  - **Integrator owns (reconciled in `W5-I02`)**: `client/crates/client-app-desktop/src/{shell.rs,state.rs,main.rs,lib.rs}`, `client/crates/client-app-android/src/{jni_bridge.rs,worker.rs,render.rs}`, `client/crates/client-app-ios/src/{ffi.rs,worker.rs,parity.rs}`, `client/crates/client-app-web/src/{lib.rs,browser_executor.rs}`, `client/Cargo.toml`, `.github/workflows/*`, and `docs/32-client-product-closure-camp-i/*`.
