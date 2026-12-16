# Development Campaigns Reconstruction (`development-campaigns.md`)

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Total Campaigns**: 11 (covering all 116 findings with zero duplicate assignment)
- **Coordination Note**: Open Draft PR #172 (`integration/x-connector-v2`) is integrated under `CAMP-H`, and newly opened Draft PR #173 (`integration/unified-rust-client`) is coordinated under `CAMP-J` / `CAMP-I` to prevent duplicate development.

## CAMP-K: Security, Production Gate Closure & Observability Foundation
- **Priority**: `P0-IMMEDIATE` | **Wave**: 1 | **Complexity**: `L` | **Depends On**: None
- **Findings (12)**: {'P0': 1, 'P1': 5, 'P2': 5, 'P3': 1} — `SPEC-GAP-0007, SPEC-GAP-0103, SPEC-GAP-0104, SPEC-GAP-0105, SPEC-GAP-0106, SPEC-GAP-0107, SPEC-GAP-0108, SPEC-GAP-0109, SPEC-GAP-0110, SPEC-GAP-0111, SPEC-GAP-0112, SPEC-GAP-0115`
- **Objective**: Eliminate P0 AIAGENT_FAULT production kill switch, replace blanket *_PRODUCTION_DISABLED flags with granular capability-gated production enablement, wire OpenTelemetry/Prometheus observability, fix ResourceGovernor pressure refresh, and close DSAR/erasure/cost-guard gaps.
- **Target Packages**: `backend/packages/core, backend/packages/sentinel, backend/packages/gateways, backend/packages/api, deploy/`
- **DB Migration**: 0068 (DSAR/erasure audit & retention state if needed)
- **Shared Files**: `backend/packages/api/src/aiagent_api/app.py, deploy/compose.yaml, .github/workflows/backend.yml`

## CAMP-A: Agent Runtime Product Integration & Execution Loop Closure
- **Priority**: `P1-CRITICAL` | **Wave**: 2 | **Complexity**: `XL` | **Depends On**: CAMP-K
- **Findings (13)**: {'P1': 7, 'P2': 5, 'P3': 1} — `SPEC-GAP-0013, SPEC-GAP-0014, SPEC-GAP-0015, SPEC-GAP-0016, SPEC-GAP-0017, SPEC-GAP-0018, SPEC-GAP-0019, SPEC-GAP-0020, SPEC-GAP-0021, SPEC-GAP-0022, SPEC-GAP-0113, SPEC-GAP-0114` ...
- **Objective**: Wire initialized-only RuntimeWorker services (GoalSpec, ExecutionPlan, ExplorationLoopGuard, ResultVerifier, MiddlewareChain with real budget, SandboxToolPipeline) into live execution, and implement independent child Task/Run subagent delegation with atomic budget reservation & cancel propagation.
- **Target Packages**: `backend/packages/runtime, backend/packages/sandbox, backend/packages/context, backend/packages/api`
- **DB Migration**: 0069 (goal/plan persistence & child run budget ledger)
- **Shared Files**: `backend/packages/runtime/src/aiagent_runtime/worker.py, backend/packages/domain/src/aiagent_domain/tools.py`

## CAMP-D: Web, Search Router & Browser Takeover Production Integration
- **Priority**: `P1-CRITICAL` | **Wave**: 2 | **Complexity**: `L` | **Depends On**: CAMP-K
- **Findings (14)**: {'P1': 5, 'P2': 4, 'P3': 5} — `SPEC-GAP-0001, SPEC-GAP-0002, SPEC-GAP-0003, SPEC-GAP-0011, SPEC-GAP-0034, SPEC-GAP-0035, SPEC-GAP-0036, SPEC-GAP-0037, SPEC-GAP-0038, SPEC-GAP-0039, SPEC-GAP-0040, SPEC-GAP-0041` ...
- **Objective**: Eliminate silent MockSearchExecutor fallback in production, unify split-brain SearchRouter into production SearchExecutor with SearXNG/Brave/dedup/capability validation, enable Browser Live Observation & interactive Human Takeover/Login Handoff, and enable Web Extraction artifact sinks.
- **Target Packages**: `backend/packages/browser, backend/packages/web_extraction, backend/packages/gateways`
- **DB Migration**: None (uses existing browser_sessions/artifacts tables)
- **Shared Files**: `backend/packages/gateways/src/aiagent_gateways/executors.py`

## CAMP-G: Artifact Visual Inspection/Repair & Multimodal Pipeline Closure
- **Priority**: `P1-HIGH` | **Wave**: 2 | **Complexity**: `M` | **Depends On**: CAMP-K
- **Findings (12)**: {'P1': 6, 'P2': 4, 'P3': 2} — `SPEC-GAP-0005, SPEC-GAP-0006, SPEC-GAP-0010, SPEC-GAP-0012, SPEC-GAP-0065, SPEC-GAP-0066, SPEC-GAP-0067, SPEC-GAP-0068, SPEC-GAP-0069, SPEC-GAP-0070, SPEC-GAP-0071, SPEC-GAP-0072`
- **Objective**: Fix inspect_and_repair_artifact() to inspect real rendered pages and re-render repaired files, honor user revision instructions in Web UI artifact edit, bundle pdfplumber & Tesseract OCR in production Docker/Cell images, and persist canonical Evidence/Observation lifecycle in PostgreSQL.
- **Target Packages**: `backend/packages/artifact_generation, backend/packages/multimodal, backend/packages/intelligence, deploy/`
- **DB Migration**: 0070 (canonical observations/evidence lifecycle tables)
- **Shared Files**: `backend/pyproject.toml, backend/uv.lock, deploy/Dockerfile.api`

## CAMP-B: Self-Improving Skills, Hooks, Recipes & Plugin Lifecycle
- **Priority**: `P1-HIGH` | **Wave**: 3 | **Complexity**: `XL` | **Depends On**: CAMP-A
- **Findings (11)**: {'P1': 7, 'P2': 3, 'P3': 1} — `SPEC-GAP-0023, SPEC-GAP-0024, SPEC-GAP-0025, SPEC-GAP-0026, SPEC-GAP-0027, SPEC-GAP-0028, SPEC-GAP-0029, SPEC-GAP-0030, SPEC-GAP-0031, SPEC-GAP-0032, SPEC-GAP-0033`
- **Objective**: Persist SelfImprovingSkillEngine to PostgreSQL, wire task outcomes -> experience extraction -> replay/regression evaluation -> human review -> Skill Lifecycle promotion -> runtime reuse & rollback; wire BoundedHookDispatcher, Agent Recipes DAG execution, Plugin signature/quarantine lifecycle, and Learned Browser Actions.
- **Target Packages**: `backend/packages/skills, backend/packages/memory, backend/packages/runtime, backend/packages/browser`
- **DB Migration**: 0071 (skill_candidates, hook_registrations, recipes, plugin_quarantine)
- **Shared Files**: `backend/packages/runtime/src/aiagent_runtime/worker.py`

## CAMP-C: Autonomous Discovery, Persistent Goals & Endless Run Loop
- **Priority**: `P1-HIGH` | **Wave**: 3 | **Complexity**: `L` | **Depends On**: CAMP-A, CAMP-D
- **Findings (5)**: {'P1': 3, 'P2': 2} — `SPEC-GAP-0055, SPEC-GAP-0056, SPEC-GAP-0060, SPEC-GAP-0062, SPEC-GAP-0063`
- **Objective**: Build real autonomous discovery loop in Opportunity Radar (Goal -> Plan -> Authorized Search/Fetch -> Verify -> Rank -> Next Plan), wire LLM-free idle heartbeat & feedback reflection for Persistent Goals, and wire Endless Run multi-cycle advancement beyond Cycle 1.
- **Target Packages**: `backend/packages/automation, backend/packages/intelligence, backend/packages/api`
- **DB Migration**: 0072 (discovery_plans, endless_run_cycles)
- **Shared Files**: `backend/packages/api/src/aiagent_api/automation_routes.py`

## CAMP-F: Commerce & Travel Connectors (Keepa, Amazon Creators, Buyback, Hotels)
- **Priority**: `P1-HIGH` | **Wave**: 3 | **Complexity**: `M` | **Depends On**: CAMP-K
- **Findings (8)**: {'P1': 4, 'P2': 4} — `SPEC-GAP-0044, SPEC-GAP-0045, SPEC-GAP-0046, SPEC-GAP-0047, SPEC-GAP-0048, SPEC-GAP-0049, SPEC-GAP-0050, SPEC-GAP-0054`
- **Objective**: Fix Keepa auth (?key= query param) & keyword/history support, implement Amazon Creators API & dedicated Buyback Price Provider, fix Hotel Research Amadeus production origin/OAuth grant & parking/fees/cancellation normalization.
- **Target Packages**: `backend/packages/connectors, backend/packages/gateways`
- **DB Migration**: None
- **Shared Files**: `backend/packages/gateways/src/aiagent_gateways/connector_executor.py`

## CAMP-H: External Channels, Event Worker Wiring & PR #172 X Connector Merge
- **Priority**: `P1-HIGH` | **Wave**: 4 | **Complexity**: `L` | **Depends On**: CAMP-C, CAMP-F
- **Findings (9)**: {'P1': 5, 'P2': 4} — `SPEC-GAP-0004, SPEC-GAP-0051, SPEC-GAP-0052, SPEC-GAP-0053, SPEC-GAP-0057, SPEC-GAP-0058, SPEC-GAP-0059, SPEC-GAP-0061, SPEC-GAP-0064`
- **Objective**: Merge/reconcile Open PR #172 (X Connector 2.0: TwiFork + twscrape + X monitor) without duplicate work, wire EventWorkerSupervisor.connector_pollers & concrete Gmail poller, fix Telegram real Bot API webhook/poller + /approve|/reject|/pause|/resume routing, and complete Event -> Task -> Notification E2E.
- **Target Packages**: `backend/packages/event_ingestion, backend/packages/connectors, backend/packages/api`
- **DB Migration**: 0067 (from PR #172, coordinated before 0068+)
- **Shared Files**: `backend/packages/event_ingestion/src/aiagent_event_ingestion/service_worker.py`

## CAMP-E: Software Factory Core Pipeline & DEV-13..DEV-19 Closure
- **Priority**: `P1-MEDIUM` | **Wave**: 4 | **Complexity**: `XL` | **Depends On**: CAMP-A
- **Findings (12)**: {'P1': 3, 'P2': 9} — `SPEC-GAP-0008, SPEC-GAP-0009, SPEC-GAP-0073, SPEC-GAP-0074, SPEC-GAP-0075, SPEC-GAP-0076, SPEC-GAP-0077, SPEC-GAP-0078, SPEC-GAP-0079, SPEC-GAP-0080, SPEC-GAP-0081, SPEC-GAP-0082`
- **Objective**: Fix DEV-19 _apply_perf_guard() no-op (real pre/post independent benchmark series), wire DevelopmentCycleRunner & ToolGatewaySandboxAdapter into production, and graduate PROVISIONAL DEV-13 (SCIP), DEV-15 (real worktree tournament), DEV-16 (cross-repo DAG), DEV-17 (review preference persistence), DEV-18 (cloud env templates).
- **Target Packages**: `backend/packages/development, backend/packages/api`
- **DB Migration**: 0073 (dev_tournaments, review_preferences, cloud_env_templates)
- **Shared Files**: `backend/packages/api/src/aiagent_api/development_routes.py`

## CAMP-J: Device Client Native Execution, Cross-Device Routing & Docker Web Bundle
- **Priority**: `P1-MEDIUM` | **Wave**: 4 | **Complexity**: `L` | **Depends On**: CAMP-K
- **Findings (9)**: {'P1': 4, 'P2': 4, 'P3': 1} — `SPEC-GAP-0094, SPEC-GAP-0095, SPEC-GAP-0096, SPEC-GAP-0097, SPEC-GAP-0098, SPEC-GAP-0099, SPEC-GAP-0100, SPEC-GAP-0101, SPEC-GAP-0102`
- **Objective**: Bundle Rust/WASM Web UI (rust-web-dist) into production Docker api image & compose.yaml, wire LocalCloudRouter & CrossDeviceHandoff into production, enable production device pairing/management & live WSS GUI/CUA/Chrome/ADB write drivers (coordinate with Draft PR #173).
- **Target Packages**: `device-client/, backend/packages/api, deploy/`
- **DB Migration**: None
- **Shared Files**: `deploy/compose.yaml, deploy/Dockerfile.api`

## CAMP-I: Rust Client Parity, Live Browser UI & Customization 2.0 Surface Closure
- **Priority**: `P1-MEDIUM` | **Wave**: 5 | **Complexity**: `XL` | **Depends On**: CAMP-D, CAMP-G, CAMP-H, CAMP-J
- **Findings (11)**: {'P1': 5, 'P2': 6} — `SPEC-GAP-0083, SPEC-GAP-0084, SPEC-GAP-0085, SPEC-GAP-0086, SPEC-GAP-0087, SPEC-GAP-0088, SPEC-GAP-0089, SPEC-GAP-0090, SPEC-GAP-0091, SPEC-GAP-0092, SPEC-GAP-0093`
- **Objective**: Attach OS credential store on Desktop, connect Browser Live Observation streaming API (6/6) to client subscriptions, wire remaining 11/28 /v1/ui/v2/* Customization 2.0 endpoints & Mobile quarantine/marketplace flows, close Desktop/Android/iOS workspace hub parity, and execute hardware/Xcode/signing external verification gates.
- **Target Packages**: `client-ui-rs/, backend/marketplace/`
- **DB Migration**: None
- **Shared Files**: `client-ui-rs/Cargo.toml, client-ui-rs/Cargo.lock`

