# R10 Product Audit Report — Rust Client, UI, Mobile & Customization

- **Audit Domain:** `R10-client-customization`
- **Audited Commit:** `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope:** `client-ui-rs/` (12 Rust crates, `android/` Gradle/Kotlin app, `ios/AiAgentSpaces/` Swift/Xcode app, `scripts/`), `backend/marketplace/`, `backend/packages/api/src/aiagent_api/*`, `docs/08-interfaces/`, `docs/14-adaptive-experience/`, `docs/17-backend-completion/`.

## 1. Executive Summary

| Metric | Value |
| --- | --- |
| **Total Findings** | **11** (`P0`: 0, `P1`: 7, `P2`: 4, `P3`: 0) |
| **Backend Routes Exposed in Any UI** | **143 / 309 (46.3%)** |
| **Backend Routes Unexposed in Any UI** | **166 / 309 (53.7%)** |
| **Per-Platform Route Coverage** | Web: **112**, Desktop: **67**, Android: **60**, iOS: **42** |
| **Customization 2.0 `/v1/ui/v2/*` UI Reachability** | **17 / 28 (60.7%)** (11 unwired across all 4 clients) |
| **Dead/Mismatched `client-transport` Route Symbols** | **20** (0 active production 404s; Web bypasses them inline) |
| **External Device / OS / Soak Gates** | **5** (`EXTERNAL_GATED`) |

## 2. Findings Register

| ID | Severity | Status (Impl / Reach / Verif) | Title |
| --- | --- | --- | --- |
| `SPEC-GAP-R10-001` | **P1** | `SKELETON_ONLY` / `UNREACHABLE` / `UNIT_TESTED` | Desktop Client Lacks OS Credential Store Persistence (WindowsCredentialStoreAdapter Unattached) |
| `SPEC-GAP-R10-002` | **P1** | `PARTIALLY_IMPLEMENTED` / `PARTIALLY_WIRED` / `UNIT_TESTED` | Browser Live Observation Streaming API (6/6 Endpoints) Disconnected From Client Subscription Lifecycle |
| `SPEC-GAP-R10-003` | **P1** | `PARTIALLY_IMPLEMENTED` / `PARTIALLY_WIRED` / `CONTRACT_TESTED` | Cross-Platform Feature Parity Deficit: Desktop, Android, and iOS Lack Native Workspace Hub Features Present on Web |
| `SPEC-GAP-R10-004` | **P1** | `PARTIALLY_IMPLEMENTED` / `UNREACHABLE` / `NOT_TESTED` | 53.7% of Backend FastAPI Endpoints (166/309 Routes) Lack Exposure in Any Client UI |
| `SPEC-GAP-R10-005` | **P1** | `PARTIALLY_IMPLEMENTED` / `PARTIALLY_WIRED` / `CONTRACT_TESTED` | Customization Platform 2.0 Leaves 11/28 /v1/ui/v2/* Endpoints Unwired in All Clients and Lacks Explicit Extension Uninstall |
| `SPEC-GAP-R10-006` | **P1** | `PARTIALLY_IMPLEMENTED` / `PARTIALLY_WIRED` / `UNIT_TESTED` | Mobile Clients (Android & iOS) Lack Customization 2.0 Quarantine and Marketplace Browse/Install Parity |
| `SPEC-GAP-R10-007` | **P1** | `CONCRETE_IMPLEMENTED` / `PRODUCTION_CONDITIONAL` / `EXTERNAL_GATED` | Unverified Physical Device, OS GUI, Xcode/iOS Build, and Release-Signing External Gates |
| `SPEC-GAP-R10-008` | **P2** | `STUB_OR_NOOP` / `UNREACHABLE` / `UNIT_TESTED` | 20 Dead/Mismatched Route Constants & ProductClient Methods in client-transport That 404 Against Backend |
| `SPEC-GAP-R10-009` | **P2** | `STUB_OR_NOOP` / `PRODUCT_REACHABLE` / `UNIT_TESTED` | Desktop Generative UI egui Renderer Renders Image/Artifact Nodes Strictly as Crossed-Line Placeholders |
| `SPEC-GAP-R10-010` | **P2** | `LIBRARY_ONLY` / `DEVELOPMENT_ONLY` / `UNIT_TESTED` | Standalone backend/marketplace/ Package Is Disconnected From Main FastAPI App and Duplicated in marketplace_routes.py |
| `SPEC-GAP-R10-011` | **P2** | `PARTIALLY_IMPLEMENTED` / `PARTIALLY_WIRED` / `UNIT_TESTED` | Desktop Customization 2.0 Unwired Marketplace Listing & Web Unresolved-Surface Placeholder Fallback |

## 3. Detailed Findings

### SPEC-GAP-R10-001 (P1) — Desktop Client Lacks OS Credential Store Persistence (WindowsCredentialStoreAdapter Unattached)
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`SKELETON_ONLY`, Reach=`UNREACHABLE`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Desktop client (client-app-desktop) must persist and restore session credentials using OS-native encrypted storage (Windows Credential Manager / DPAPI) via ProductClient::with_secret_store and wipe them on logout.
- **Actual:** WindowsCredentialStoreAdapter in client-transport/src/secret_store.rs:168-218 requires an injected Arc<dyn PlatformSecretBridge>, but zero concrete Windows DPAPI/CredWrite bridge exists anywhere in client-app-desktop or client-transport. ProductClient::with_secret_store (product_http.rs:94) and restore_credentials_from_store (product_http.rs:196) have 0 production callers; desktop credentials are held strictly in memory in product_bridge.rs.
- **Root Cause:** PlatformSecretBridge trait and policy wrapper were implemented for unit testing without implementing an OS-native Windows/Linux credential backend or wiring ProductClient::with_secret_store in client-app-desktop/src/product_bridge.rs.
- **Impact:** Desktop users lose authenticated sessions on every app restart and must re-authenticate; the external acceptance runbook's Windows Credential Manager persistence check cannot pass as currently implemented.
- **Evidence:** `client-ui-rs/crates/client-transport/src/secret_store.rs:135-218 (PlatformSecretBridge, WindowsCredentialStoreAdapter)`, `client-ui-rs/crates/client-transport/src/product_http.rs:91-94,196 (with_secret_store, restore_credentials_from_store)`, `client-ui-rs/crates/client-app-desktop/src/product_bridge.rs:646-728 (memory-only AuthCredentials)`
- **Remediation:** Implement a concrete Windows Credential Manager (CredWriteW/CredReadW/CredDeleteW or DPAPI) PlatformSecretBridge behind #[cfg(target_os = "windows")] (and Secret Service/keyring on Linux) and wire ProductClient::with_secret_store + restore_credentials_from_store in client-app-desktop/src/product_bridge.rs.

### SPEC-GAP-R10-002 (P1) — Browser Live Observation Streaming API (6/6 Endpoints) Disconnected From Client Subscription Lifecycle
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`PARTIALLY_WIRED`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Clients should create and manage live browser observation subscriptions (GET /live-observation, POST /observations, POST /observations/{id}/tab, POST /observations/{id}/close) and stream binary frames over WEBSOCKET /v1/browser/sessions/{session_id}/observations/{subscription_id}/frames.
- **Actual:** All 6 routes in backend/packages/api/src/aiagent_api/browser_observe_routes.py:1041-1397 have 0 callers across all 4 client crates. Web (browser_executor.rs:14340) only calls the text snapshot endpoint GET /v1/browser/sessions/{id}/observation (app.py:1647). Desktop (observe_panel.rs, client-runtime/src/observe.rs) and Mobile implement WS frame decoders (ObserveFrameDecoder) expecting a pre-built WS URL, without calling POST /v1/browser/sessions/{id}/observations to mint a subscription.
- **Root Cause:** The backend live-observation subscription router (browser_observe_routes.py) and client WS frame decoders (observe_ws.rs / observe.rs) were developed without wiring the HTTP subscription-creation/tab-switch/close endpoints in ProductClient or browser_executor.rs.
- **Impact:** Users cannot initiate real-time browser video/frame streaming or switch observed browser tabs from Web, Desktop, Android, or iOS UI; Web falls back to static text snapshots.
- **Evidence:** `backend/packages/api/src/aiagent_api/browser_observe_routes.py:1041,1107,1266,1309,1372,1397`, `client-ui-rs/crates/client-app-web/src/browser_executor.rs:14340 (/v1/browser/sessions/{id}/observation)`, `client-ui-rs/crates/client-runtime/src/observe.rs (prepare_observe_handshake)`, `client-ui-rs/crates/client-transport/src/routes.rs:420 (mismatched ROUTE_LIVE_SESSIONS=/v1/live/sessions)`
- **Remediation:** Wire GET /v1/browser/sessions/{id}/live-observation, POST /observations, POST /observations/{sub}/tab, and POST /observations/{sub}/close in client-transport and browser_executor.rs, and connect ObservePanel/Web Console to the returned WS frames URL.

### SPEC-GAP-R10-003 (P1) — Cross-Platform Feature Parity Deficit: Desktop, Android, and iOS Lack Native Workspace Hub Features Present on Web
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`PARTIALLY_WIRED`, Verif=`CONTRACT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Core product capabilities (Console, Marketplace/Skills/MCP, Connectors, Devices, Development/ntlint, Intelligence Radar, Web Extraction, Notifications, Browser Takeover) should achieve parity or documented progressive disclosure across Web, Desktop, Android, and iOS.
- **Actual:** Only Web (client-app-web/src/browser_executor.rs + workspace/{console,marketplace,multimodal,settings}.rs) exposes Marketplace/Skills/MCP, Connectors, Devices, Development/ntlint, Intelligence Radar, Web Extraction, Notifications, Campaigns/Events, and Browser Takeover (83 unique API paths). Desktop (55 paths) explicitly redirects Console, ntlint, Marketplace, and Device to external browser links in client-app-desktop/src/workspace_links.rs:12-56,126-184 (/?tab=marketplace, /?tab=console&sub=development, etc.). Android (48 paths) and iOS (32 paths) have zero UI for any of those modules.
- **Root Cause:** Workspace Hub panels were built directly inside client-app-web/src/browser_executor.rs (15,500+ LOC) rather than shared client-core/client-runtime view models, leaving Desktop/Android/iOS scoped primarily to Spaces/Chat/Activity/Studio.
- **Impact:** Desktop, Android, and iOS users cannot manage Skills, MCP providers, Connectors, Devices, Development cycles, Notifications, or Browser Takeover natively and must fall back to a web browser.
- **Evidence:** `client-ui-rs/crates/client-app-desktop/src/workspace_links.rs:12-56,126-184 (web-browser handoff links)`, `client-ui-rs/crates/client-app-web/src/workspace/{console.rs,marketplace.rs,multimodal.rs,settings.rs}`, `client-ui-rs/crates/client-app-android/src/worker.rs`, `client-ui-rs/crates/client-app-ios/src/worker.rs`
- **Remediation:** Either extract Workspace Hub panels (Marketplace, Skills/MCP, Notifications, Devices, Tasks/Watches full dashboard) into shared client-core/client-view-model state rendered natively on Desktop/Mobile, or formally codify Web-only scope boundaries in the canonical specification.

### SPEC-GAP-R10-004 (P1) — 53.7% of Backend FastAPI Endpoints (166/309 Routes) Lack Exposure in Any Client UI
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`UNREACHABLE`, Verif=`NOT_TESTED`, Branch=`ON_MAIN`
- **Expected:** User-facing backend capabilities implemented in aiagent_api (including PR #162 Backend Completion features: Goals, Feedback Learning, Telegram Channel adapter, Managed Memory, Watch Change Diffs) should be reachable from at least one client UI.
- **Actual:** Programmatic route analysis across all 19 FastAPI router modules shows 143/309 routes (46.3%) are referenced by at least one client UI, while 166/309 routes (53.7%) have zero UI callers. Entire modules have 0% UI exposure: completion_routes.py (0/15: /v1/goals*, /v1/feedback-learning*, /v1/channels/telegram/*, /v1/memory/managed/*, /v1/notifications/evaluate), browser_observe_routes.py (0/6), and change_routes.py (0/4: /v1/watches/{id}/changes*). Heavy partial gaps also exist in connector_routes.py (2/13), device_routes.py (2/12), event_routes.py (2/14), extraction_routes.py (2/10), and development_routes.py (7/23).
- **Root Cause:** Backend Completion (PR #162) delivered API endpoints without corresponding Rust/WASM or native client UI screens/actions.
- **Impact:** End users cannot configure Goals, view/correct Feedback Learning, link Telegram channels, inspect Managed Memory, or view Watch change diffs through any UI.
- **Evidence:** `backend/packages/api/src/aiagent_api/completion_routes.py (0/15 exposed)`, `backend/packages/api/src/aiagent_api/change_routes.py (0/4 exposed)`, `backend/packages/api/src/aiagent_api/connector_routes.py (2/13 exposed)`, `backend/packages/api/src/aiagent_api/device_routes.py (2/12 exposed)`
- **Remediation:** Prioritize UI exposure for user-facing Backend Completion modules (Goals, Feedback Learning, Watch Changes, Telegram Channel linking, Managed Memory, Connectors/Devices full lifecycle) in client-app-web and shared view-models.

### SPEC-GAP-R10-005 (P1) — Customization Platform 2.0 Leaves 11/28 /v1/ui/v2/* Endpoints Unwired in All Clients and Lacks Explicit Extension Uninstall
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`PARTIALLY_WIRED`, Verif=`CONTRACT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Customization Platform 2.0 should provide full extension lifecycle (install, update, remove/uninstall, export/import, compose preview, scoped KV storage, marketplace publish, and capability reconciliation) reachable from Studio 2.0 UI.
- **Actual:** 11 of 28 endpoints in ui_customization_v2_routes.py have zero callers across Web, Desktop, Android, and iOS: GET /v1/ui/v2/reference-extensions (L175), POST /v1/ui/v2/compose/preview (L260), GET /v1/ui/v2/releases/{id}/export (L355), POST /v1/ui/v2/releases/import (L361), all 4 KV endpoints GET/GET/PUT/DELETE /v1/ui/v2/kv/{ext}[/{key}] (L437-481), POST /v1/ui/v2/marketplace/publish (L491), GET /v1/ui/v2/capabilities/receipts/{key} (L619, superseded by /v1/idempotency/receipts/{key}), and POST /v1/ui/v2/capabilities/reconcile (L645). Additionally, no explicit DELETE/uninstall endpoint exists to remove an installed extension (only disable, quarantine, and release revoke).
- **Root Cause:** Backend API endpoints and client-transport route constants were implemented ahead of Studio 2.0 UI wiring; extension KV storage was never connected to the client ExtensionHost runtime.
- **Impact:** Users cannot export/import extension packages, preview multi-extension composition before activation, publish to the v2 marketplace, persist extension KV settings from the UI, reconcile ambiguous capability outcomes via /capabilities/reconcile, or permanently uninstall an extension.
- **Evidence:** `backend/packages/api/src/aiagent_api/ui_customization_v2_routes.py:175,260,355,361,437,448,461,480,491,619,645`, `client-ui-rs/crates/client-transport/src/customization_v2.rs:14,17-18,24,26,69,79-86`
- **Remediation:** Wire Studio 2.0 UI actions for compose/preview, release export/import, marketplace publish, extension KV storage bridge, and capability reconciliation; add an explicit uninstall/remove endpoint with tombstone cleanup.

### SPEC-GAP-R10-006 (P1) — Mobile Clients (Android & iOS) Lack Customization 2.0 Quarantine and Marketplace Browse/Install Parity
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`PARTIALLY_WIRED`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Android and iOS Studio 2.0 should support the same extension safety and installation controls as Web/Desktop, including extension quarantine and v2 marketplace package browse/install.
- **Actual:** While Android (MainActivity.kt:1185-1191, client-app-android/src/lib.rs) and iOS (SpacesWebView.swift:167-176, client-app-ios/src/session.rs) wire v2 state, generate, patch, approve, activate, revoke, disable, rollback, LKG promote, sync, and capability confirm/execute, NEITHER Android nor iOS wires POST /v1/ui/v2/extensions/{ext_id}/quarantine, GET /v1/ui/v2/marketplace/packages, or POST /v1/ui/v2/marketplace/packages/{pkg_id}/install.
- **Root Cause:** Mobile WebView bridge allowlists (MainActivity.kt allowedV2Commands and SpacesWebView.swift allowedWebActions) omitted quarantine and marketplace v2 commands.
- **Impact:** Mobile users cannot manually quarantine a misbehaving extension or browse/install v2 customization packages from the marketplace on Android or iOS.
- **Evidence:** `client-ui-rs/android/app/src/main/java/com/aiagent/spaces/MainActivity.kt:1185-1195`, `client-ui-rs/ios/AiAgentSpaces/SpacesWebView.swift:167-190`, `client-ui-rs/crates/client-app-android/src/lib.rs`, `client-ui-rs/crates/client-app-ios/src/session.rs`
- **Remediation:** Add quarantine and marketplace browse/install commands to client-mobile-shell, Android MainActivity.kt allowedV2Commands + worker, and iOS SpacesWebView.swift + session.rs.

### SPEC-GAP-R10-007 (P1) — Unverified Physical Device, OS GUI, Xcode/iOS Build, and Release-Signing External Gates
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`CONCRETE_IMPLEMENTED`, Reach=`PRODUCTION_CONDITIONAL`, Verif=`EXTERNAL_GATED`, Branch=`ON_MAIN`
- **Expected:** All 4 client platforms must pass real-target runtime acceptance: Windows 11 GUI/IME/DPI/Authenticode, macOS 15/Xcode 16 iOS XCFramework build + Simulator + physical iPhone, Android Emulator/physical device API 33+/34+ + signed AAB/APK, Docker full-stack integration, and 60-minute multi-extension soak.
- **Actual:** None of these target-OS or physical-device runtime gates have been executed. Specifically, iOS has ZERO macOS/Xcode build or link verification (only Linux Rust unit tests); Android has CI Debug APK compilation but zero Emulator/device runtime tests; Windows has CI release build smoke but zero interactive GUI/MS-IME/DPI verification; and the 60-minute multi-extension soak test has not run on a dedicated host.
- **Root Cause:** Linux x86_64 CI/sandbox environment lacks macOS/Xcode, iOS Simulator/device, Android KVM/device, Windows 11 interactive desktop, and production signing certificates.
- **Impact:** Platform-specific regressions (Xcode Swift/C-FFI link errors, WKWebView IME/scroll bugs, Android WebView JNI edge cases, Windows DPI/MS-IME glitches, long-running memory leaks) remain undetected until real-device execution.
- **Evidence:** `client-ui-rs/scripts/build-ios-xcframework.sh`, `client-ui-rs/scripts/build-android-apk.sh`, `client-ui-rs/ios/AiAgentSpaces.xcodeproj/project.pbxproj`, `client-ui-rs/android/app/build.gradle.kts`
- **Remediation:** Execute both external-acceptance-runbook.md checklists on target OS/devices (starting with macOS Xcode CI runner for iOS XCFramework build & Simulator tests) and archive signed evidence before GA.

### SPEC-GAP-R10-008 (P2) — 20 Dead/Mismatched Route Constants & ProductClient Methods in client-transport That 404 Against Backend
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`STUB_OR_NOOP`, Reach=`UNREACHABLE`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** All exported route constants, path builders, and ProductClient HTTP methods in client-transport must match live FastAPI routes in backend/packages/api/src/aiagent_api/.
- **Actual:** client-transport exports 20 route constants, path builders, and ProductClient methods that do NOT match any backend FastAPI route and would return HTTP 404 if called: ProductClient::login (POST /v1/auth/login vs /v1/auth/session), ProductClient::create_standalone_channel (POST /v1/channels vs /v1/ui/spaces/{id}/channels), plus 18 routes.rs constants/builders (ROUTE_NOTIFICATIONS_OUTBOX, ROUTE_NOTIFICATIONS_SEND, ROUTE_DEVELOPMENT_NTLINT_CANDIDATES, ROUTE_MARKETPLACE_INSTALL_SKILL, ROUTE_SKILLS_STAGE_{GITHUB,CLAWHUB,ZIP}, ROUTE_SKILLS_INGEST_JOBS, ROUTE_MCP_DISCOVER, ROUTE_APPROVALS, ROUTE_LIVE_SESSIONS, ROUTE_WEB_EXTRACTION_EXTRACT, ROUTE_INTELLIGENCE_RADAR, ROUTE_CHANGE_SNAPSHOTS, ROUTE_EVENT_DELIVERIES, ROUTE_MEMORY_ITEMS, route_connector_action, route_extension_skill_action).
- **Root Cause:** Legacy/speculative route constants were added to client-transport/src/routes.rs and product_http.rs during early waves, while client-app-web/src/browser_executor.rs bypassed them with inline hardcoded strings matching the actual backend.
- **Impact:** No immediate production 404s (0 production callers), but high latent contract-drift hazard: any future Desktop/Mobile feature adopting these exported client-transport symbols will silently fail with 404.
- **Evidence:** `client-ui-rs/crates/client-transport/src/product_http.rs:257-259,450-462`, `client-ui-rs/crates/client-transport/src/routes.rs:18,24,285,291,336,346,413-427`
- **Remediation:** Remove or align the 20 mismatched symbols in client-transport/src/{routes.rs,product_http.rs} with backend FastAPI routes and add a CI OpenAPI route-parity test that validates every exported constant in client-transport.

### SPEC-GAP-R10-009 (P2) — Desktop Generative UI egui Renderer Renders Image/Artifact Nodes Strictly as Crossed-Line Placeholders
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`STUB_OR_NOOP`, Reach=`PRODUCT_REACHABLE`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Generative UI IR Image nodes referencing authenticated artifact: refs should render decoded image previews in Desktop egui when available, matching Web/Mobile behavior.
- **Actual:** client-render-egui/src/catalog.rs:536-584 (render_image) unconditionally draws a filled rectangle with crossed diagonal lines and text '[Artifact Placeholder] {alt} ({artifact_ref})'. It never decodes or displays actual image textures from client-runtime/src/artifact.rs.
- **Root Cause:** egui image texture loading from authenticated artifact bytes was deferred to keep client-render-egui strictly synchronous and network-free without a texture cache hook.
- **Impact:** Desktop users viewing Generative UI cards or extensions containing Image nodes only see gray crossed-out placeholder boxes instead of actual images.
- **Evidence:** `client-ui-rs/crates/client-render-egui/src/catalog.rs:535-584 (render_image)`
- **Remediation:** Pass an optional pre-fetched, size-bounded egui TextureHandle map (populated via client-runtime/src/artifact.rs for validated artifact: refs) into the egui IR renderer so real images render while keeping external URLs blocked.

### SPEC-GAP-R10-010 (P2) — Standalone backend/marketplace/ Package Is Disconnected From Main FastAPI App and Duplicated in marketplace_routes.py
- **Classification:** Spec=`ACTIVE_RECOMMENDED`, Impl=`LIBRARY_ONLY`, Reach=`DEVELOPMENT_ONLY`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Marketplace catalog normalization and transport logic should live in a single canonical package wired into the main authenticated FastAPI application.
- **Actual:** backend/marketplace/src/aiagent_marketplace/{api.py,app.py,catalog.py} is an isolated MKT-1 read-only local preview (hard-gated by AIAGENT_MARKETPLACE_DEV_MODE=1) with 0 imports from backend/packages/api/. Production marketplace_routes.py (1,800+ LOC) re-implemented MarketplaceCatalogService, CachedJSONTransport, and SentinelEgressTransport inline.
- **Root Cause:** MKT-1 read-only prototype package was retained at repo root after full authenticated Marketplace + Sentinel egress + Skills/MCP staging was built inside backend/packages/api/src/aiagent_api/marketplace_routes.py.
- **Impact:** Dual-codebase maintenance hazard: bugfixes or schema changes to MCP/ClawHub catalog normalization in marketplace_routes.py do not propagate to backend/marketplace/ (and vice versa).
- **Evidence:** `backend/marketplace/src/aiagent_marketplace/{api.py:1-42,app.py:27-87,catalog.py:1-120}`, `backend/packages/api/src/aiagent_api/marketplace_routes.py:125-605`
- **Remediation:** Either retire/archive backend/marketplace/ as a superseded MKT-1 prototype or extract shared normalization into a single package imported by marketplace_routes.py.

### SPEC-GAP-R10-011 (P2) — Desktop Customization 2.0 Unwired Marketplace Listing & Web Unresolved-Surface Placeholder Fallback
- **Classification:** Spec=`ACTIVE_REQUIRED`, Impl=`PARTIALLY_IMPLEMENTED`, Reach=`PARTIALLY_WIRED`, Verif=`UNIT_TESTED`, Branch=`ON_MAIN`
- **Expected:** Desktop Studio 2.0 should allow browsing v2 marketplace packages (GET /v1/ui/v2/marketplace/packages) before installing, and Web slot rendering should provide actionable diagnostics rather than bare '[Extension: ...]' placeholders when a contribution surface is absent.
- **Actual:** CustomizationV2HttpClient::list_marketplace (customization_v2.rs:1293) has 0 callers in client-app-desktop (Desktop wires install_marketplace but cannot list packages to pick a package_id). On Web, client-app-web/src/customization_v2_ui.rs:1771 and :2482 fall back to a bare placeholder div '[Extension: {prov}]' when a registered slot contribution has no resolved surface.
- **Root Cause:** Desktop studio_panel.rs wired install_marketplace without a marketplace browse tab; Web slot renderer uses a minimal placeholder div for surface-less contributions.
- **Impact:** Desktop users cannot discover v2 marketplace package IDs inside Studio 2.0; Web users see non-interactive '[Extension: ...]' stub boxes if a contribution's surface fails to resolve.
- **Evidence:** `client-ui-rs/crates/client-transport/src/customization_v2.rs:1293 (list_marketplace — 0 callers)`, `client-ui-rs/crates/client-app-web/src/customization_v2_ui.rs:1771,2482 (v2-contrib-placeholder)`
- **Remediation:** Wire CustomizationV2HttpClient::list_marketplace into Desktop studio_panel.rs marketplace tab and surface structured error/reload affordances in Web v2 slot fallback.

## 4. Verified Implementations (Strengths Confirmed in Code)

- **Web Rust/WASM Client & Spaces/Chat/Workspace Hub** (`VERIFIED_LIVE_E2E`): client-ui-rs/crates/client-app-web/src/{lib.rs,browser_executor.rs,customization_v2_ui.rs,workspace/*.rs}; served via app.py at / and /rust-web; verified live on PG15 + Chromium with HF-01 SSE epoch/channel fencing.
- **Customization Platform 2.0 Core Engine (Extension Host, Compatibility, Capability Engine, LKG/Safe Start/Recovery)** (`CONCRETE_IMPLEMENTED`): client-core/src/{extension_host.rs,capability_engine.rs,compatibility.rs,reference_extensions.rs}, client-theme/src/{recovery.rs,safe_start.rs,snapshot.rs,storage.rs}, backend/packages/core/src/aiagent_core/ui_customization_v2.py (8,500 LOC) + ui_customization_v2_routes.py (672 LOC), wired in app.py:788-808 with resolve_studio_invoker and build_production_capability_services.
- **Human-Readable Trusted Consent & Session-Bound Confirmation (R12-01)** (`VERIFIED_LIVE_E2E`): Server-computed ConfirmationPreview + authSessionBinding HMAC check (409 CONFIRMATION_SESSION_MISMATCH) wired across Web (#v8-v2-confirm-modal inside #v8-trusted-shell), Desktop egui, Android MainActivity.kt, and iOS SpacesWebView.swift.
- **Declarative Form Inputs (Input, TextArea, Select, Toggle, Slider, Form) (R12-02)** (`VERIFIED_LIVE_E2E`): Scoped by (surface_id, extension_id, node_id, action_id, message_scope) across all 4 renderers; verified live on PG15 + Chromium + Rust/WASM.
- **Stable Operation Identity & Generic Idempotency Receipt API (R11-Final / R12-03)** (`CONCRETE_IMPLEMENTED`): backend/packages/api/src/aiagent_api/idempotency_receipt_routes.py (GET /v1/idempotency/receipts/{key}) + client-core/src/idempotency.rs (v3 scoped generation_floor) + client-transport/src/customization_v2.rs::verify_capability_receipt_json wired across all 4 clients.
- **Per-Extension Watchdog Attribution & Protected Shell Tokens (R12-05)** (`CONCRETE_IMPLEMENTED`): ExtensionRenderPhaseTiming (ir_or_html_ms, dom_apply_ms, frame_ms) with background/low-power exclusion and non-hideable ProtectedShellTokens across Web, Desktop, Android, iOS.
- **Production Skills & MCP Marketplace Backend (marketplace_routes.py & skills.py)** (`CONCRETE_IMPLEMENTED`): backend/packages/api/src/aiagent_api/{marketplace_routes.py,skills.py} with Sentinel-enforced egress, approval gating, digest pinning, and Web Marketplace UI integration.
- **Native Mobile Secret Stores (Android Keystore & iOS Keychain)** (`CONCRETE_IMPLEMENTED_EXTERNAL_GATED`): client-ui-rs/android/.../KeystoreSecretStore.kt (242 LOC) and client-ui-rs/ios/AiAgentSpaces/KeychainSecretStore.swift (207 LOC, kSecAttrSynchronizable=false); pending physical device verification.

## 5. External Gates & Test Integrity Notes

- **EXT-GATE-R10-01 (Windows 11 Desktop):** Physical Windows 11 x64 interactive GUI acceptance (MS-IME composition, DPI 125-200%, clipboard, drag-drop upload, Credential Manager persistence, Authenticode signing).
- **EXT-GATE-R10-02 (macOS / iOS):** macOS 15 + Xcode 16 XCFramework build & link (aarch64-apple-ios + sim), xcodebuild test on iOS Simulator, physical iPhone E2E (URLSession TLS, Keychain, WKWebView IME, background teardown), TestFlight/App Store signing.
- **EXT-GATE-R10-03 (Android):** Physical Android device (API 33+/34+) or KVM Emulator E2E (touch >=48dp, Keystore, background wipe, JNI stability), release keystore signed AAB/APK, Google Play review.
- **EXT-GATE-R10-04 (Full-Stack Docker):** Docker Compose full-stack integration (#169 + #171) with PG15 migration 0066 and live LLM studio_invoker + capability adapters.
- **EXT-GATE-R10-05 (Performance / Soak):** 60-minute continuous multi-extension soak test (20 active extensions + 50/s event bursts + SSE streaming, frame p95 < 16.6ms, watchdog <= 30 updates/sec).

- 424 Rust workspace tests (340 core/desktop/android/ios + 84 web) and clippy -D warnings passed on Linux host CI (acceptance-ledger.json), and Web client has genuine live PG15 + Chromium E2E proof.
- However, Desktop, Android, and iOS tests run primarily against in-process mocks or Linux host FFI harnesses rather than real OS GUI/WebView/device runtimes; iOS has zero Xcode compilation in CI.
- Backend pytest suites test all 28 /v1/ui/v2/* routes and all 15 completion_routes.py routes directly via ASGI/HTTP, creating a false sense of end-to-end feature completion where client UI wiring is absent (11/28 v2 routes and 166/309 total backend routes unexposed).
- No automated CI check validates client-transport/src/routes.rs constants against FastAPI's OpenAPI route table, allowing 20 dead/mismatched route symbols to accumulate silently.
