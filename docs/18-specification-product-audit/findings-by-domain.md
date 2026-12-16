# Findings by Domain (`findings-by-domain.md`)

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Total Findings**: 116

## R2 (12 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0001` | **P3** | Jev Browser (jev-browser) is an adapter without upstream binary, library, or IPC transport | `DOWNGRADED_TO_EXPERIMENTAL` | `CAMP-D` |
| `SPEC-GAP-0002` | **P3** | Lightpanda adapter only implements shutil.which probe with zero CDP/launch/fetch implement | `DOWNGRADED_TO_EXPERIMENTAL` | `CAMP-D` |
| `SPEC-GAP-0003` | **P2** | Scrapling adapter is a static arithmetic stub with zero scrapling package dependency or im | `MODIFIED_SEVERITY` | `CAMP-D` |
| `SPEC-GAP-0004` | **P2** | TwiFork and twscrape (X Connector 2.0) are absent from main HEAD and blocked in open PR #1 | `RECLASSIFIED_IN_OPEN_PR` | `CAMP-H` |
| `SPEC-GAP-0005` | **P1** | Tesseract OCR binary is missing from production Docker/Cell images and has zero automated  | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0006` | **P1** | pdfplumber optional extra is omitted from Dockerfile uv export, disabling native PDF text/ | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0007` | **P1** | OpenTelemetry SDK and instrumentation are completely absent (opentelemetry-api is transiti | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0008` | **P2** | SCIP indexer (scip-python 0.6.8) and Node.js runtime are absent from Dockerfile.cell | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0009` | **P2** | ntlint (noul-testlint 0.1.1) binary is absent from Dockerfile.cell and ntlint_provider is  | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0010` | **P2** | DeckCraft MCP binary is absent from Docker/Cell images; production PPTX generation always  | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0011` | **P2** | SearXNG service container is omitted from deploy/compose/compose.yaml despite searxng bein | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0012` | **P3** | Multimodal Pillow optional extra has zero direct imports in aiagent-multimodal while PyMuP | `CONFIRMED` | `CAMP-G` |

## R3 (10 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0013` | **P1** | Goal & Planner (GoalSpec, ExecutionPlan, ExplorationLoopGuard) are initialized-only dead w | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0014` | **P1** | ResultVerifier is initialized-only; LLM final text directly transitions runs to SUCCEEDED  | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0015` | **P1** | RuntimeWorker.middleware_chain is a production no-op (BudgetGuardMiddleware receives budge | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0016` | **P1** | Subagent delegation lacks independent child Task/Run creation, atomic budget reservation,  | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0017` | **P1** | Sandboxed Tool Pipelines (SandboxToolPipeline) are initialized-only dead code with zero pr | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0018` | **P2** | Default context compaction uses unaudited free-form LLM summarization, and opt-in structur | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0019` | **P2** | Control commands (steer, cancel, pause, resume, decide_approval) omit Idempotency-Key and  | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0020` | **P2** | Tool Registry is a static in-memory dictionary (TOOLS/PROFILE_TOOLS); dynamic versioned pr | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0021` | **P2** | Model Router Capability metadata omits provenance (observedAt, source, version) and route_ | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0022` | **P3** | Dead production attributes and orphaned method on RuntimeWorker (cost_tracer, incarnation_ | `CONFIRMED` | `CAMP-A` |

## R4 (11 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0023` | **P1** | SelfImprovingSkillEngine is in-memory only and completely unreachable from production exec | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0024` | **P1** | Self-improving skill evaluation is a trivial numeric comparison with zero replay, regressi | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0025` | **P1** | No human review surface, formal Skill Lifecycle promotion, runtime reuse, or rollback prop | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0026` | **P1** | Agent Hooks (BoundedHookDispatcher) are initialized only with zero registration API, persi | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0027` | **P1** | Agent Recipes have no persistence, schema validation, DAG executor, or Tool Gateway execut | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0028` | **P1** | Plugin Lifecycle (manifest, signature/digest verification, quarantine, approval, enable/ro | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0029` | **P1** | Learned Browser Actions are unreachable in production and PG helpers bypass read-only allo | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0030` | **P2** | Procedural Memory extraction (PROCEDURAL_MEMORY_SYSTEM_PROMPT and procedural MemoryKinds)  | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0031` | **P2** | Background Mem0 extraction passes empty existing_entries={} (bypassing preference conflict | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0032` | **P2** | Feedback Learning omits PROJECT/WATCH scope validation & runtime injection, and lacks DB a | `CONFIRMED` | `CAMP-B` |
| `SPEC-GAP-0033` | **P3** | Orphaned legacy synchronous RuntimeWorker._run_post_task_memory_extraction method remains  | `CONFIRMED` | `CAMP-B` |

## R5 (10 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0034` | **P1** | Production Search silently falls back to MockSearchExecutor returning fake data when AIAGE | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0035` | **P1** | Split-brain Search Router: multi-provider SearchRouter is dead/unwired; production SearchR | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0036` | **P2** | Learned Browser Actions are never selected, recorded, re-authorized, or replayed in produc | `MODIFIED_SEVERITY` | `CAMP-D` |
| `SPEC-GAP-0037` | **P1** | Browser Live Observation is unconditionally hard-disabled in production profile (PRODUCTIO | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0038` | **P1** | Human Takeover / Login Handoff lacks interactive browser control, UI-to-API authenticate w | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0039` | **P1** | Web Extraction Engine and automatic HTTP/Browser artifact sinks are unconditionally hard-d | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0040` | **P2** | Browser Action Engine runs with JavaScript disabled by default (allow_js=False), aborts al | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0041` | **P3** | LightpandaAdapter is only a shutil.which binary probe with zero CDP connection, capability | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0042` | **P3** | JevAdvisoryAdapter is only an in-memory proposal filter with zero Jev core/LLM transport i | `CONFIRMED` | `CAMP-D` |
| `SPEC-GAP-0043` | **P3** | ScraplingAdapter is only a dead arithmetic comparison helper; however, functional offline  | `CONFIRMED` | `CAMP-D` |

## R6 (11 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0044` | **P1** | Connector Framework is hard-disabled in production profile (CONNECTORS_PRODUCTION_DISABLED | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0045` | **P2** | Connector quota/rate limiting is process-local in-memory only (OperationRateLimiter) with  | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0046` | **P2** | OAuth callback redirect URI mismatch between Rust Web UI and backend manifests/routes; no  | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0047` | **P1** | Amazon/Keepa connector fails live Keepa authentication (header vs ?key= query param) and l | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0048` | **P2** | Amazon Creators API connector (PA-API 5 replacement) is completely absent (SPEC_ONLY) | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0049` | **P1** | Dedicated Buyback Price Provider connector is completely absent (SPEC_ONLY) | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0050` | **P1** | Hotel Research connector is hardcoded to Amadeus sandbox origin with broken OAuth grant ty | `CONFIRMED` | `CAMP-F` |
| `SPEC-GAP-0051` | **P2** | Gmail automatic monitoring/polling is unwired (Protocol-only GmailReadClient, no History A | `CONFIRMED` | `CAMP-H` |
| `SPEC-GAP-0052` | **P1** | Telegram inbound channel lacks real Bot API webhook/poller, drops /approve, /reject, /paus | `CONFIRMED` | `CAMP-H` |
| `SPEC-GAP-0053` | **P2** | X Connector 2.0 (TwiFork + twscrape + Browser Handoff + Stable-ID Monitoring) is absent on | `RECLASSIFIED_IN_OPEN_PR` | `CAMP-H` |
| `SPEC-GAP-0054` | **P2** | MCP Connector hard-disables Vault-authenticated MCP providers (auth_mode != 'none') and ap | `CONFIRMED` | `CAMP-F` |

## R7 (10 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0055` | **P1** | Opportunity Radar lacks autonomous discovery loop; SearchFetchRadarAdapter only processes  | `CONFIRMED` | `CAMP-C` |
| `SPEC-GAP-0056` | **P1** | Persistent Goal loop lacks LLM-free idle heartbeat, next-action planning, and feedback ref | `CONFIRMED` | `CAMP-C` |
| `SPEC-GAP-0057` | **P1** | Event Ingestion, Watch Auto-Dispatch, Change Intelligence, and Notification Auto-Worker ar | `CONFIRMED` | `CAMP-H` |
| `SPEC-GAP-0058` | **P1** | X event monitoring (XConnectorPollAdapter / XReadClient) has no concrete client, credentia | `RECLASSIFIED_IN_OPEN_PR` | `CAMP-H` |
| `SPEC-GAP-0059` | **P1** | EventWorkerSupervisor connector_pollers is never populated in any composition root and Gma | `CONFIRMED` | `CAMP-H` |
| `SPEC-GAP-0060` | **P1** | Endless Run Campaign cannot advance past Cycle 1 in production; admit_cycle, complete_cycl | `CONFIRMED` | `CAMP-C` |
| `SPEC-GAP-0061` | **P1** | External Event -> Task -> Notification E2E chain is broken: event-triggered Task completio | `CONFIRMED` | `CAMP-H` |
| `SPEC-GAP-0062` | **P2** | Recurring Scheduler (agent.schedules) has no HTTP API endpoints; create_schedule and Sched | `CONFIRMED` | `CAMP-C` |
| `SPEC-GAP-0063` | **P2** | Notification Intelligence digest queue is never flushed/delivered (flush_pending_digest is | `CONFIRMED` | `CAMP-C` |
| `SPEC-GAP-0064` | **P2** | IntelligenceService.run_radar invokes in-memory EventOrderingGuard but discards its return | `CONFIRMED` | `CAMP-H` |

## R8 (8 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0065` | **P1** | inspect_and_repair_artifact() is a production no-op: passes format name string instead of  | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0066` | **P1** | Artifact Generation and Multimodal Ingestion are hard-disabled in production profile (ARTG | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0067` | **P1** | Web UI artifact revision silently ignores user instruction and regenerates an identical co | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0068` | **P1** | Unified canonical Evidence & Observation lifecycle (EVD-001..EVD-015) lacks PostgreSQL Obs | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0069` | **P2** | External Vision fallback (MMI-017) is unimplemented and Agent Runtime cannot invoke multim | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0070` | **P2** | DeckCraft MCP backend has real stdio JSON-RPC renderer and SHA-256 binary gate, but lacks  | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0071` | **P2** | Image OCR does not inverse-transform EXIF-oriented coordinates to source pixel space (MMI- | `CONFIRMED` | `CAMP-G` |
| `SPEC-GAP-0072` | **P3** | Dead Wave-5 attributes on ArtifactGenerationService: self.version_store and self.deckcraft | `CONFIRMED` | `CAMP-G` |

## R9 (10 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0073` | **P1** | DEV-19 Performance Regression Guard (_apply_perf_guard) is a production no-op: reads non-e | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0074` | **P1** | Autonomous Development execution pipeline (DevelopmentCycleRunner, ToolGatewaySandboxAdapt | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0075` | **P2** | DEV-15 Parallel Patch Tournament is initialized-only and simulation-only: no real git work | `MODIFIED_SEVERITY` | `CAMP-E` |
| `SPEC-GAP-0076` | **P2** | DEV-16 Cross-Repo Development is initialized-only with empty ACL (allowed_repos=frozenset( | `MODIFIED_SEVERITY` | `CAMP-E` |
| `SPEC-GAP-0077` | **P2** | DEV-17 Review Preference Learning is initialized-only (always 0 prefs), unpersisted, never | `MODIFIED_SEVERITY` | `CAMP-E` |
| `SPEC-GAP-0078` | **P1** | DEV-18 Cloud Environment Templates is initialized-only, performs no real environment build | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0079` | **P2** | SCIP Code Intelligence (AuthorizedScipExecutor, SnapshotScipVerifier) is unwired in produc | `MODIFIED_SEVERITY` | `CAMP-E` |
| `SPEC-GAP-0080` | **P2** | Semantic Test Quality (ntlint) is disabled in production and full LLM scan results are not | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0081` | **P2** | Reproduction Lab (DEV-12), Adaptive Testing (DEV-14), Expert Advisor (DEV-04), and Bounded | `CONFIRMED` | `CAMP-E` |
| `SPEC-GAP-0082` | **P2** | Feature Factory (DEV-08) lacks a product-reachable continuous multi-feature campaign loop  | `CONFIRMED` | `CAMP-E` |

## R10 (11 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0083` | **P1** | Desktop Client Lacks OS Credential Store Persistence (WindowsCredentialStoreAdapter Unatta | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0084` | **P1** | Browser Live Observation Streaming API (6/6 Endpoints) Disconnected From Client Subscripti | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0085` | **P1** | Cross-Platform Feature Parity Deficit: Desktop, Android, and iOS Lack Native Workspace Hub | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0086` | **P2** | 53.7% of Backend FastAPI Endpoints (166/309 Routes) Lack Exposure in Any Client UI | `MODIFIED_SEVERITY` | `CAMP-I` |
| `SPEC-GAP-0087` | **P1** | Customization Platform 2.0 Leaves 11/28 /v1/ui/v2/* Endpoints Unwired in All Clients and L | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0088` | **P1** | Mobile Clients (Android & iOS) Lack Customization 2.0 Quarantine and Marketplace Browse/In | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0089` | **P2** | Unverified Physical Device, OS GUI, Xcode/iOS Build, and Release-Signing External Gates | `MODIFIED_SEVERITY` | `CAMP-I` |
| `SPEC-GAP-0090` | **P2** | 20 Dead/Mismatched Route Constants & ProductClient Methods in client-transport That 404 Ag | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0091` | **P2** | Desktop Generative UI egui Renderer Renders Image/Artifact Nodes Strictly as Crossed-Line  | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0092` | **P2** | Standalone backend/marketplace/ Package Is Disconnected From Main FastAPI App and Duplicat | `CONFIRMED` | `CAMP-I` |
| `SPEC-GAP-0093` | **P2** | Desktop Customization 2.0 Unwired Marketplace Listing & Web Unresolved-Surface Placeholder | `CONFIRMED` | `CAMP-I` |

## R11 (9 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0094` | **P1** | Local device real drivers, pairing, and management APIs are hard-disabled in production an | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0095` | **P1** | Local/Cloud device routing (LocalCloudRouter) and cross-device task handoff (CrossDeviceHa | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0096` | **P1** | Interactive GUI, CUA, Chrome, Build, and ADB write drivers are unwired from live WSS Gatew | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0097` | **P1** | Production Docker api image and compose.yaml omit the Rust/WASM Web UI bundle (rust-web-di | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0098` | **P2** | Automation watch auto-dispatch and event-ingestion auto-workers are unconditionally hard-d | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0099` | **P2** | Non-Windows (Linux and macOS) local device client lacks secure credential storage, native  | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0100` | **P2** | Wave 8 HostResourceGovernor (BE-56) is instantiated on ResourceGovernor._host_governor but | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0101` | **P2** | Deployment documentation (deploy/README.md, docker-deployment.md) and ops.py env var name  | `CONFIRMED` | `CAMP-J` |
| `SPEC-GAP-0102` | **P3** | Tauri Local Device Client initializes in simulator/OnlineMock mode with mock build/Android | `CONFIRMED` | `CAMP-J` |

## R12 (10 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0103` | **P2** | Missing model pricing metadata treated as $0/free, bypassing run and daily micro-USD budge | `MODIFIED_SEVERITY` | `CAMP-K` |
| `SPEC-GAP-0104` | **P1** | No OpenTelemetry tracing or Prometheus /metrics exporter; ObservabilityCostTracer is dead  | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0105` | **P1** | No user/tenant DSAR export, durable multi-store erasure workflow, legal hold, or global re | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0106` | **P1** | ResourceGovernor.admit() does not refresh pressure in model/tool gateways and HostResource | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0107` | **P0** | Test fault-injection kill switch (AIAGENT_FAULT -> os._exit(137)) is active in production  | `MODIFIED_SEVERITY` | `CAMP-K` |
| `SPEC-GAP-0108` | **P2** | Fail-open AIAGENT_PROFILE defaults ('development') across 7 newer packages and unguarded A | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0109` | **P2** | Three /capabilities endpoints are unauthenticated and disclose runtime profile, isolation  | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0110` | **P2** | Backup bundles lack cryptographic signature/encryption and WAL/PITR management | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0111` | **P2** | Configuration and runbook contradictions across compose.yaml, gen-secrets.sh, cell service | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0112` | **P3** | OutboxRelay never permanently retires RESTORE_STALE rows, causing indefinite 300-second re | `CONFIRMED` | `CAMP-K` |

## R13 (4 findings)

| Finding ID | Severity | Title | Review Verdict | Campaign |
|---|---|---|---|---|
| `SPEC-GAP-0113` | **P1** | Systemic constructor-only wiring anti-pattern: 25 initialized-only service attributes acro | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0114` | **P1** | Systemic production no-op & self-referential gate pattern across Runtime, Artifact Generat | `CONFIRMED` | `CAMP-A` |
| `SPEC-GAP-0115` | **P1** | 13 core backend subsystems remain unconditionally hard-disabled in production profile (*_P | `CONFIRMED` | `CAMP-K` |
| `SPEC-GAP-0116` | **P2** | Test integrity gap: zero PG integration tests across all 13 package test suites, construct | `CONFIRMED` | `CAMP-A` |

