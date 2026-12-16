# Findings by Severity (R17 Normalized) (`findings-by-severity.md`)

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Total Findings**: 116 (P0: 1, P1: 54, P2: 50, P3: 11)

## P0 (1 findings)

| Finding ID | Round | Title | Impl | Reachability | Ver | Branch | Campaign | Reviewers |
|---|---|---|---|---|---|---|---|---|
| `SPEC-GAP-0107` | R12 | Test fault-injection kill switch (AIAGENT_FAULT -> os._exit(137)) is active | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |

## P1 (54 findings)

| Finding ID | Round | Title | Impl | Reachability | Ver | Branch | Campaign | Reviewers |
|---|---|---|---|---|---|---|---|---|
| `SPEC-GAP-0005` | R2 | Tesseract OCR binary is missing from production Docker/Cell images and has  | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `NOT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-a, reviewer-c |
| `SPEC-GAP-0006` | R2 | pdfplumber optional extra is omitted from Dockerfile uv export, disabling n | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-a, reviewer-c |
| `SPEC-GAP-0007` | R2 | OpenTelemetry SDK and instrumentation are completely absent (opentelemetry- | `SPEC_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |
| `SPEC-GAP-0013` | R3 | Goal & Planner (GoalSpec, ExecutionPlan, ExplorationLoopGuard) are initiali | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-b |
| `SPEC-GAP-0014` | R3 | ResultVerifier is initialized-only; LLM final text directly transitions run | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-b |
| `SPEC-GAP-0015` | R3 | RuntimeWorker.middleware_chain is a production no-op (BudgetGuardMiddleware | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-b |
| `SPEC-GAP-0016` | R3 | Subagent delegation lacks independent child Task/Run creation, atomic budge | `PARTIALLY_IMPLEMENTED` | `INITIALIZED_ONLY` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-b |
| `SPEC-GAP-0017` | R3 | Sandboxed Tool Pipelines (SandboxToolPipeline) are initialized-only dead co | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-b |
| `SPEC-GAP-0023` | R4 | SelfImprovingSkillEngine is in-memory only and completely unreachable from  | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0024` | R4 | Self-improving skill evaluation is a trivial numeric comparison with zero r | `STUB_OR_NOOP` | `TEST_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0025` | R4 | No human review surface, formal Skill Lifecycle promotion, runtime reuse, o | `SKELETON_ONLY` | `TEST_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0026` | R4 | Agent Hooks (BoundedHookDispatcher) are initialized only with zero registra | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0027` | R4 | Agent Recipes have no persistence, schema validation, DAG executor, or Tool | `SKELETON_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0028` | R4 | Plugin Lifecycle (manifest, signature/digest verification, quarantine, appr | `SPEC_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0029` | R4 | Learned Browser Actions are unreachable in production and PG helpers bypass | `PARTIALLY_IMPLEMENTED` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a, reviewer-b |
| `SPEC-GAP-0034` | R5 | Production Search silently falls back to MockSearchExecutor returning fake  | `STUB_OR_NOOP` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0035` | R5 | Split-brain Search Router: multi-provider SearchRouter is dead/unwired; pro | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0037` | R5 | Browser Live Observation is unconditionally hard-disabled in production pro | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0038` | R5 | Human Takeover / Login Handoff lacks interactive browser control, UI-to-API | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0039` | R5 | Web Extraction Engine and automatic HTTP/Browser artifact sinks are uncondi | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0044` | R6 | Connector Framework is hard-disabled in production profile (CONNECTORS_PROD | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-a, reviewer-b |
| `SPEC-GAP-0047` | R6 | Amazon/Keepa connector fails live Keepa authentication (header vs ?key= que | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-a, reviewer-b |
| `SPEC-GAP-0049` | R6 | Dedicated Buyback Price Provider connector is completely absent (SPEC_ONLY) | `SPEC_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ABSENT` | `CAMP-F` | reviewer-a, reviewer-b |
| `SPEC-GAP-0050` | R6 | Hotel Research connector is hardcoded to Amadeus sandbox origin with broken | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-a, reviewer-b |
| `SPEC-GAP-0052` | R6 | Telegram inbound channel lacks real Bot API webhook/poller, drops /approve, | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0055` | R7 | Opportunity Radar lacks autonomous discovery loop; SearchFetchRadarAdapter  | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-C` | reviewer-a, reviewer-b |
| `SPEC-GAP-0056` | R7 | Persistent Goal loop lacks LLM-free idle heartbeat, next-action planning, a | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-C` | reviewer-a, reviewer-b |
| `SPEC-GAP-0057` | R7 | Event Ingestion, Watch Auto-Dispatch, Change Intelligence, and Notification | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0058` | R7 | X event monitoring (XConnectorPollAdapter / XReadClient) has no concrete cl | `SKELETON_ONLY` | `UNREACHABLE` | `MOCK_TESTED` | `IN_OPEN_PR` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0059` | R7 | EventWorkerSupervisor connector_pollers is never populated in any compositi | `SKELETON_ONLY` | `UNREACHABLE` | `MOCK_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0060` | R7 | Endless Run Campaign cannot advance past Cycle 1 in production; admit_cycle | `LIBRARY_ONLY` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-C` | reviewer-a, reviewer-b |
| `SPEC-GAP-0061` | R7 | External Event -> Task -> Notification E2E chain is broken: event-triggered | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0065` | R8 | inspect_and_repair_artifact() is a production no-op: passes format name str | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b, reviewer-c |
| `SPEC-GAP-0066` | R8 | Artifact Generation and Multimodal Ingestion are hard-disabled in productio | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `PRODUCT_PATH_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b, reviewer-c |
| `SPEC-GAP-0067` | R8 | Web UI artifact revision silently ignores user instruction and regenerates  | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `CONTRACT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b, reviewer-c |
| `SPEC-GAP-0068` | R8 | Unified canonical Evidence & Observation lifecycle (EVD-001..EVD-015) lacks | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b, reviewer-c |
| `SPEC-GAP-0073` | R9 | DEV-19 Performance Regression Guard (_apply_perf_guard) is a production no- | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0074` | R9 | Autonomous Development execution pipeline (DevelopmentCycleRunner, ToolGate | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0078` | R9 | DEV-18 Cloud Environment Templates is initialized-only, performs no real en | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0083` | R10 | Desktop Client Lacks OS Credential Store Persistence (WindowsCredentialStor | `SKELETON_ONLY` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0084` | R10 | Browser Live Observation Streaming API (6/6 Endpoints) Disconnected From Cl | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0085` | R10 | Cross-Platform Feature Parity Deficit: Desktop, Android, and iOS Lack Nativ | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `CONTRACT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0087` | R10 | Customization Platform 2.0 Leaves 11/28 /v1/ui/v2/* Endpoints Unwired in Al | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `CONTRACT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0088` | R10 | Mobile Clients (Android & iOS) Lack Customization 2.0 Quarantine and Market | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0094` | R11 | Local device real drivers, pairing, and management APIs are hard-disabled i | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-a, reviewer-c |
| `SPEC-GAP-0095` | R11 | Local/Cloud device routing (LocalCloudRouter) and cross-device task handoff | `LIBRARY_ONLY` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-a, reviewer-c |
| `SPEC-GAP-0096` | R11 | Interactive GUI, CUA, Chrome, Build, and ADB write drivers are unwired from | `PARTIALLY_IMPLEMENTED` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-a, reviewer-c |
| `SPEC-GAP-0097` | R11 | Production Docker api image and compose.yaml omit the Rust/WASM Web UI bund | `PARTIALLY_IMPLEMENTED` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-a, reviewer-c |
| `SPEC-GAP-0104` | R12 | No OpenTelemetry tracing or Prometheus /metrics exporter; ObservabilityCost | `SPEC_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |
| `SPEC-GAP-0105` | R12 | No user/tenant DSAR export, durable multi-store erasure workflow, legal hol | `PARTIALLY_IMPLEMENTED` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |
| `SPEC-GAP-0106` | R12 | ResourceGovernor.admit() does not refresh pressure in model/tool gateways a | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |
| `SPEC-GAP-0113` | R13 | Systemic constructor-only wiring anti-pattern: 25 initialized-only service  | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-c |
| `SPEC-GAP-0114` | R13 | Systemic production no-op & self-referential gate pattern across Runtime, A | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `MOCK_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a, reviewer-c |
| `SPEC-GAP-0115` | R13 | 13 core backend subsystems remain unconditionally hard-disabled in producti | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |

## P2 (50 findings)

| Finding ID | Round | Title | Impl | Reachability | Ver | Branch | Campaign | Reviewers |
|---|---|---|---|---|---|---|---|---|
| `SPEC-GAP-0003` | R2 | Scrapling adapter is a static arithmetic stub with zero scrapling package d | `STUB_OR_NOOP` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-a, reviewer-c |
| `SPEC-GAP-0004` | R2 | TwiFork and twscrape (X Connector 2.0) are absent from main HEAD and blocke | `SPEC_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `IN_OPEN_PR` | `CAMP-H` | reviewer-a, reviewer-c |
| `SPEC-GAP-0008` | R2 | SCIP indexer (scip-python 0.6.8) and Node.js runtime are absent from Docker | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-c |
| `SPEC-GAP-0009` | R2 | ntlint (noul-testlint 0.1.1) binary is absent from Dockerfile.cell and ntli | `LIBRARY_ONLY` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-c |
| `SPEC-GAP-0010` | R2 | DeckCraft MCP binary is absent from Docker/Cell images; production PPTX gen | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-c |
| `SPEC-GAP-0011` | R2 | SearXNG service container is omitted from deploy/compose/compose.yaml despi | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-c |
| `SPEC-GAP-0018` | R3 | Default context compaction uses unaudited free-form LLM summarization, and  | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a |
| `SPEC-GAP-0019` | R3 | Control commands (steer, cancel, pause, resume, decide_approval) omit Idemp | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a |
| `SPEC-GAP-0020` | R3 | Tool Registry is a static in-memory dictionary (TOOLS/PROFILE_TOOLS); dynam | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a |
| `SPEC-GAP-0021` | R3 | Model Router Capability metadata omits provenance (observedAt, source, vers | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a |
| `SPEC-GAP-0030` | R4 | Procedural Memory extraction (PROCEDURAL_MEMORY_SYSTEM_PROMPT and procedura | `SKELETON_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a |
| `SPEC-GAP-0031` | R4 | Background Mem0 extraction passes empty existing_entries={} (bypassing pref | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a |
| `SPEC-GAP-0032` | R4 | Feedback Learning omits PROJECT/WATCH scope validation & runtime injection, | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a |
| `SPEC-GAP-0036` | R5 | Learned Browser Actions are never selected, recorded, re-authorized, or rep | `PARTIALLY_IMPLEMENTED` | `TEST_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b, reviewer-c |
| `SPEC-GAP-0040` | R5 | Browser Action Engine runs with JavaScript disabled by default (allow_js=Fa | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b |
| `SPEC-GAP-0045` | R6 | Connector quota/rate limiting is process-local in-memory only (OperationRat | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-b |
| `SPEC-GAP-0046` | R6 | OAuth callback redirect URI mismatch between Rust Web UI and backend manife | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-b |
| `SPEC-GAP-0048` | R6 | Amazon Creators API connector (PA-API 5 replacement) is completely absent ( | `SPEC_ONLY` | `UNREACHABLE` | `NOT_TESTED` | `ABSENT` | `CAMP-F` | reviewer-b |
| `SPEC-GAP-0051` | R6 | Gmail automatic monitoring/polling is unwired (Protocol-only GmailReadClien | `LIBRARY_ONLY` | `UNREACHABLE` | `MOCK_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-b |
| `SPEC-GAP-0053` | R6 | X Connector 2.0 (TwiFork + twscrape + Browser Handoff + Stable-ID Monitorin | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `IN_OPEN_PR` | `CAMP-H` | reviewer-a, reviewer-b |
| `SPEC-GAP-0054` | R6 | MCP Connector hard-disables Vault-authenticated MCP providers (auth_mode != | `CONCRETE_IMPLEMENTED` | `PRODUCTION_DISABLED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-F` | reviewer-b |
| `SPEC-GAP-0062` | R7 | Recurring Scheduler (agent.schedules) has no HTTP API endpoints; create_sch | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | `PRODUCT_PATH_TESTED` | `ON_MAIN` | `CAMP-C` | reviewer-a |
| `SPEC-GAP-0063` | R7 | Notification Intelligence digest queue is never flushed/delivered (flush_pe | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-C` | reviewer-a |
| `SPEC-GAP-0064` | R7 | IntelligenceService.run_radar invokes in-memory EventOrderingGuard but disc | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-H` | reviewer-a |
| `SPEC-GAP-0069` | R8 | External Vision fallback (MMI-017) is unimplemented and Agent Runtime canno | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b |
| `SPEC-GAP-0070` | R8 | DeckCraft MCP backend has real stdio JSON-RPC renderer and SHA-256 binary g | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `EXTERNAL_GATED` | `ON_MAIN` | `CAMP-G` | reviewer-b |
| `SPEC-GAP-0071` | R8 | Image OCR does not inverse-transform EXIF-oriented coordinates to source pi | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b |
| `SPEC-GAP-0075` | R9 | DEV-15 Parallel Patch Tournament is initialized-only and simulation-only: n | `SIMULATION_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0076` | R9 | DEV-16 Cross-Repo Development is initialized-only with empty ACL (allowed_r | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0077` | R9 | DEV-17 Review Preference Learning is initialized-only (always 0 prefs), unp | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0079` | R9 | SCIP Code Intelligence (AuthorizedScipExecutor, SnapshotScipVerifier) is un | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | `REAL_DEPENDENCY_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b, reviewer-c |
| `SPEC-GAP-0080` | R9 | Semantic Test Quality (ntlint) is disabled in production and full LLM scan  | `PARTIALLY_IMPLEMENTED` | `DEVELOPMENT_ONLY` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b |
| `SPEC-GAP-0081` | R9 | Reproduction Lab (DEV-12), Adaptive Testing (DEV-14), Expert Advisor (DEV-0 | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b |
| `SPEC-GAP-0082` | R9 | Feature Factory (DEV-08) lacks a product-reachable continuous multi-feature | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-E` | reviewer-b |
| `SPEC-GAP-0086` | R10 | 53.7% of Backend FastAPI Endpoints (166/309 Routes) Lack Exposure in Any Cl | `PARTIALLY_IMPLEMENTED` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0089` | R10 | Unverified Physical Device, OS GUI, Xcode/iOS Build, and Release-Signing Ex | `CONCRETE_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `EXTERNAL_GATED` | `ON_MAIN` | `CAMP-I` | reviewer-a, reviewer-c |
| `SPEC-GAP-0090` | R10 | 20 Dead/Mismatched Route Constants & ProductClient Methods in client-transp | `STUB_OR_NOOP` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-c |
| `SPEC-GAP-0091` | R10 | Desktop Generative UI egui Renderer Renders Image/Artifact Nodes Strictly a | `STUB_OR_NOOP` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-c |
| `SPEC-GAP-0092` | R10 | Standalone backend/marketplace/ Package Is Disconnected From Main FastAPI A | `LIBRARY_ONLY` | `DEVELOPMENT_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-c |
| `SPEC-GAP-0093` | R10 | Desktop Customization 2.0 Unwired Marketplace Listing & Web Unresolved-Surf | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-I` | reviewer-c |
| `SPEC-GAP-0098` | R11 | Automation watch auto-dispatch and event-ingestion auto-workers are uncondi | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-c |
| `SPEC-GAP-0099` | R11 | Non-Windows (Linux and macOS) local device client lacks secure credential s | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `CONTRACT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-c |
| `SPEC-GAP-0100` | R11 | Wave 8 HostResourceGovernor (BE-56) is instantiated on ResourceGovernor._ho | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-c |
| `SPEC-GAP-0101` | R11 | Deployment documentation (deploy/README.md, docker-deployment.md) and ops.p | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | `NOT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-c |
| `SPEC-GAP-0103` | R12 | Missing model pricing metadata treated as $0/free, bypassing run and daily  | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-a, reviewer-c |
| `SPEC-GAP-0108` | R12 | Fail-open AIAGENT_PROFILE defaults ('development') across 7 newer packages  | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-c |
| `SPEC-GAP-0109` | R12 | Three /capabilities endpoints are unauthenticated and disclose runtime prof | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-c |
| `SPEC-GAP-0110` | R12 | Backup bundles lack cryptographic signature/encryption and WAL/PITR managem | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-c |
| `SPEC-GAP-0111` | R12 | Configuration and runbook contradictions across compose.yaml, gen-secrets.s | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-c |
| `SPEC-GAP-0116` | R13 | Test integrity gap: zero PG integration tests across all 13 package test su | `PARTIALLY_IMPLEMENTED` | `TEST_ONLY` | `MOCK_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-c |

## P3 (11 findings)

| Finding ID | Round | Title | Impl | Reachability | Ver | Branch | Campaign | Reviewers |
|---|---|---|---|---|---|---|---|---|
| `SPEC-GAP-0001` | R2 | Jev Browser (jev-browser) is an adapter without upstream binary, library, o | `STUB_OR_NOOP` | `PRODUCTION_DISABLED` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-a, reviewer-c |
| `SPEC-GAP-0002` | R2 | Lightpanda adapter only implements shutil.which probe with zero CDP/launch/ | `STUB_OR_NOOP` | `UNREACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-a, reviewer-c |
| `SPEC-GAP-0012` | R2 | Multimodal Pillow optional extra has zero direct imports in aiagent-multimo | `PARTIALLY_IMPLEMENTED` | `UNREACHABLE` | `NOT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-c |
| `SPEC-GAP-0022` | R3 | Dead production attributes and orphaned method on RuntimeWorker (cost_trace | `STUB_OR_NOOP` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-A` | reviewer-a |
| `SPEC-GAP-0033` | R4 | Orphaned legacy synchronous RuntimeWorker._run_post_task_memory_extraction  | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | `INTEGRATION_TESTED` | `ON_MAIN` | `CAMP-B` | reviewer-a |
| `SPEC-GAP-0041` | R5 | LightpandaAdapter is only a shutil.which binary probe with zero CDP connect | `SKELETON_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b |
| `SPEC-GAP-0042` | R5 | JevAdvisoryAdapter is only an in-memory proposal filter with zero Jev core/ | `STUB_OR_NOOP` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b |
| `SPEC-GAP-0043` | R5 | ScraplingAdapter is only a dead arithmetic comparison helper; however, func | `REPLACED_EQUIVALENT` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-D` | reviewer-b |
| `SPEC-GAP-0072` | R8 | Dead Wave-5 attributes on ArtifactGenerationService: self.version_store and | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-G` | reviewer-b |
| `SPEC-GAP-0102` | R11 | Tauri Local Device Client initializes in simulator/OnlineMock mode with moc | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_CONDITIONAL` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-J` | reviewer-c |
| `SPEC-GAP-0112` | R12 | OutboxRelay never permanently retires RESTORE_STALE rows, causing indefinit | `PARTIALLY_IMPLEMENTED` | `PRODUCT_REACHABLE` | `UNIT_TESTED` | `ON_MAIN` | `CAMP-K` | reviewer-c |

