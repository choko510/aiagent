# Specification Conflicts & Precedence Resolution (`specification-conflicts.md`)

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Total Conflicts Recorded**: 28

## Precedence Rules Applied
1. Explicit subsequent ADR / formal spec revision
2. Approved machine contracts (`contracts/`)
3. Current Canonical Specification (`docs/00..17`)
4. Historical designs & candidate OSS comparisons (never silently delete prior MUST without explicit ADR)
5. Unresolved conflicts are classified as `AMBIGUOUS`.

## Recorded Conflicts

### 1. Intra-document REQ-ID collision for GW-017, GW-018, GW-019
- **conflict_id**: CONF-A-001
- **severity**: P0
- **sources**: ['docs/03-tools/tool-execution-gateway.md (§4 L66-68)', 'docs/03-tools/tool-execution-gateway.md (§2026-11-07 Muse移行 L341)']
- **description**: §4 defines GW-017 (SHOULD parallel read-only), GW-018 (SHOULD metadata cache), and GW-019 (EXPERIMENT batch API), whereas the 2026-11-07 Muse addendum reuses GW-017, GW-018, and GW-019 as MUST requirements for sandbox.exec, Sentinel-mediated egress, and Cell attestation.
- **resolution_status**: UNRESOLVED
- **recommended_resolution**: Renumber Muse requirements to GW-020..GW-023 (or GW-MUSE-001..004) in tool-execution-gateway.md.

### 2. Intra-document drift in TRM-002 vs §7.1 Round 3 / CL-03 / ADR-007 on terminal Task retry
- **conflict_id**: CONF-A-002
- **severity**: P0
- **sources**: ['docs/02-runtime/task-run-manager.md (§4 TRM-002 L35)', 'docs/02-runtime/task-run-manager.md (§7.1 Round 3 L112)', 'docs/01-contracts/core-domain-models.md (§5 L181)', 'governance/round6/contract-lock-candidate.md (CL-03)']
- **description**: TRM-002 in §4 states 'terminal再試行は新Run' (terminal retry creates a new Run on the same Task), contradicting §7.1 Round 3, CL-03, ADR-007, and core-domain-models.md which establish that terminal Tasks are immutable and retrying a terminal Task creates a new Task linked via retryOfTaskId.
- **resolution_status**: SUPERSEDED_IN_TEXT_NEEDS_CLEANUP
- **recommended_resolution**: Update TRM-002 table text to state terminal Task retry creates a new Task (retryOfTaskId), while new Run applies only to terminal Run under a nonterminal Task.

### 3. MCP stdio transport forbidden in ADR-042 / mcp-adapter-security.md vs required by DeckCraft MCP roadmap
- **conflict_id**: CONF-A-003
- **severity**: P1
- **sources**: ['docs/00-foundation/architecture-decisions.md (ADR-042)', 'docs/03-tools/mcp-adapter-security.md (§1.6)', 'docs/03-tools/deckcraft-mcp-roadmap.md (§2.1, §3)']
- **description**: ADR-042 and mcp-adapter-security.md strictly restrict aiagent-mcp-adapter to streamable_http and forbid stdio transport/subprocess spawning, whereas deckcraft-mcp-roadmap.md requires running deckcraft-cli mcp as a headless stdio MCP server inside an isolated Execution VM worker.
- **resolution_status**: UNRESOLVED
- **recommended_resolution**: Clarify whether DeckCraft runs via a dedicated Execution-VM-internal stdio-to-broker bridge separate from generic aiagent-mcp-adapter, or requires an HTTP wrapper inside the isolated worker.

### 4. README.md top banner claims 'no implementation code yet' while lower sections and ADR-038/042 cite implemented backend packages
- **conflict_id**: CONF-A-004
- **severity**: P1
- **sources**: ['README.md (top callout 2026-11-05 vs nihongo/Python-first sections)', 'docs/00-foundation/architecture-decisions.md (ADR-038 STEP 3, ADR-042)', 'governance/round6/README.md']
- **description**: README.md (top banner) and governance/round6/README.md state '実装コードはまだありません' (no implementation code exists), while README.md nihongo section references backend/packages/domain/src/aiagent_domain/skills/nihongo & backend/tools/sync_nihongo.py, ADR-038 STEP 3 reports backend/ implementation, and ADR-042 reports backend/packages/mcp_adapter.
- **resolution_status**: STALE_DOC_BANNER
- **recommended_resolution**: Update README.md status banner to distinguish unratified Draft specs / non-production-verified status from implemented backend packages.

### 5. All 12 shared contracts (CL-01..CL-12) and DEC-P0-01..10 remain UNRATIFIED / NOT LOCKED
- **conflict_id**: CONF-A-005
- **severity**: P0
- **sources**: ['governance/round6/contract-lock-candidate.md', 'docs/00-foundation/architecture-decisions.md (Cross-team conflict register)']
- **description**: Cross-owner shared contracts CL-01..12 and P0 blockers DEC-P0-01..10 (X receipts, storefront identity, digest UNKNOWN, multimodal confinement, SandboxExecution/Workspace IDs, Sentinel vs Gateway authority, 2-VM readiness, Adaptive Context HEAD CAS, Memory delete/dispatch linearization, Model token/cost accounting) have zero human owner signatures.
- **resolution_status**: UNRATIFIED
- **recommended_resolution**: Complete owner ratification per governance/round6/contract-lock-candidate.md and close DEC-P0-01..10.

### 6. MCP Adapter Gateway integration ordering & PostgreSQL migration 0029 blocker (ADR-042)
- **conflict_id**: CONF-A-006
- **severity**: P0
- **sources**: ['docs/00-foundation/architecture-decisions.md (ADR-042)', 'docs/03-tools/mcp-adapter-implementation.md (§4, §5)']
- **description**: Current ToolGateway resolves tools from static global TOOLS and calls destination_for_tool before injecting admitted identity into executor.context, causing McpToolExecutor to fail-closed to prevent cross-tenant leak; additionally, PostgreSQL SnapshotStore/RLS migration is blocked on PR #122 owning migration 0029, and forward proxy forbids CONNECT without a TLS-terminating Sentinel connector.
- **resolution_status**: BLOCKED
- **recommended_resolution**: Implement tenant-scoped dynamic tool resolver in ToolGateway, land reviewed TLS-terminating Sentinel connector, and add MCP PostgreSQL RLS migration after PR #122.

### 7. Legacy 'no arbitrary code' wording in 03-06 and early foundation docs vs Muse ADR-017 sandbox.exec
- **conflict_id**: CONF-A-007
- **severity**: P1
- **sources**: ['docs/03-tools/sandboxed-tool-pipelines.md (§9, PIP-X11)', 'docs/00-foundation/architecture-decisions.md (ADR-002, ADR-017)', 'docs/02-runtime/sandbox-execution.md']
- **description**: Early specs forbade all model-generated code; Muse migration (2026-11-07, ADR-017) supersedes that blanket ban for Untrusted Execution VM Runtime Cell via sandbox.exec while retaining the ban on Host/Trusted Control VM and inside declarative DAG Transform Workers.
- **resolution_status**: RESOLVED_BY_ADR_017_LEGACY_TEXT_REMAINS
- **recommended_resolution**: Interpret all legacy no-arbitrary-code clauses per system-architecture.md §13 (host/protected-service/DAG-transform prohibition only).

### 8. TypeScript monorepo + Python Sidecar + pg-boss + Better Auth + grammY legacy references vs Python-first ADR-036
- **conflict_id**: CONF-A-008
- **severity**: P1
- **sources**: ['docs/00-foundation/project-brief.md (§9)', 'docs/00-foundation/architecture-decisions.md (ADR-036..040 & Migration Ledger)', 'docs/02-runtime/agent-loop.md', 'docs/03-tools/mcp-adapter.md']
- **description**: Pre-2026-11-09 specs assumed TypeScript monorepo (Next.js/Fastify/pg-boss/Vercel AI SDK/MCP TS SDK) + Python Sidecar. ADR-036 replaced this with Python-first (FastAPI/DeepAgents+LangGraph/custom PG QueuePort/MCP Python SDK/Playwright Python) + React TS UI, leaving inline TS blocks as logical notation only and several Category-C OSS replacements (jev-browser, Crawl4AI, Tweepy, Graphiti/Mem0, Telegram client, Python AuthProvider, OpenHands SDK) open for re-verification.
- **resolution_status**: SUPERSEDED_BY_ADR_036_CATEGORY_C_OPEN
- **recommended_resolution**: Follow ADR-036..040 & Architecture Rules §E; resolve Category-C Python OSS audits before locking affected modules.

### 9. X research transport conflict: TwiFork polling vs official X API filtered_stream
- **conflict_id**: CONF-B-001
- **severity**: P0
- **files**: ['docs/05-connectors/x-research.md', 'docs/13-event-ingestion/event-driven-agent.md', 'docs/12-intelligence/trend-fusion.md']
- **description**: x-research.md Rev 0.2 (2026-11-10) replaces official X API default/filtered_stream ($0.005/Post) with TwiFork + human Broker browser login + X written permission gate, marking filtered_stream as UNSUPPORTED_TRANSPORT and proposing x_twifork_poll. However, event-driven-agent.md (13-01) and trend-fusion.md (12-03) still reference official X API x_filtered_stream / x_timeline_poll and $0.005/Post pricing.
- **resolution_status**: OPEN_CONFLICT
- **recommended_canonical**: Align 13-01 and 12-03 with x-research.md Rev 0.2 (TwiFork gated on X written permission) or explicitly gate official X API behind paid entitlement.

### 10. CapSolver opt-in (§18 HND-017..023 / BSESS-016) conflicts with ADR-009 CAPTCHA evasion prohibition
- **conflict_id**: CONF-B-002
- **severity**: P0
- **files**: ['docs/04-web-browser/login-challenges-human-handoff.md', 'docs/04-web-browser/browser-session-manager.md', 'docs/04-web-browser/jev-adapter.md']
- **description**: HND-017..023 and BSESS-016 define an opt-in CapSolver integration with exclusive SOLVING page lease, which directly conflicts with ADR-009 (prohibiting CAPTCHA evasion). Specs keep CapSolver DISABLED/PROVISIONAL pending formal ADR-009 revision by CHAT_00/03/09.
- **resolution_status**: OPEN_CONFLICT_GATED_DISABLED
- **recommended_canonical**: Keep CapSolver DISABLED until CHAT_00/03/09 formally amend ADR-009 and complete vendor/site ToS legal review.

### 11. Notification digest batching vs CHAT_07 canonical one-intent-per-semantic-event invariant
- **conflict_id**: CONF-B-003
- **severity**: P0
- **files**: ['docs/13-event-ingestion/notification-intelligence.md', 'docs/07-automation/notification-outbox.md']
- **description**: notification-intelligence.md §8/§18/§19 proposes aggregate digest envelopes (notification_digest_envelopes + notification_digest_members) covering N original intents, which requires owner reconciliation with CHAT_07's one-intent-per-semantic-event Outbox invariant (NOT-002/020). Digest batching is kept OFF by default with delayed individual sends as safe fallback.
- **resolution_status**: PROVISIONAL_RECONCILIATION_IN_PROGRESS
- **recommended_canonical**: Keep digest batching feature-flagged OFF until CHAT_07/10 lock notification_digest_envelopes + notification_intent_ownership composite FK contract.

### 12. Retailer storefront identity gap between Feedback Learning (retailer) and Entity Resolution (DomainV2)
- **conflict_id**: CONF-B-004
- **severity**: P1
- **files**: ['docs/14-adaptive-experience/feedback-learning.md', 'docs/12-intelligence/entity-resolution.md']
- **description**: Original entity-resolution.md Domain union lacked retailer/storefront, conflicting with feedback-learning.md exclude_entity class='retailer'. Round 4 proposed DomainV2 adding retailer_storefront and downgrading legacy 'retailer' to a UI alias, but canonical CHAT_01/10/12 signoff remains provisional.
- **resolution_status**: PROVISIONAL_RESOLVED_IN_ROUND4
- **recommended_canonical**: Adopt DomainV2 retailer_storefront; block permanent storefront exclusion to REVIEW_REQUIRED when storefront identity is ambiguous.

### 13. Migration numbering conflict risk (0029) in skill-lifecycle-implementation.md vs PR #122
- **conflict_id**: CONF-B-005
- **severity**: P1
- **files**: ['docs/06-memory-skills/skill-lifecycle-implementation.md']
- **description**: skill-lifecycle-implementation.md explicitly flags a DB migration numbering collision risk on migration 0029 with PR #122.
- **resolution_status**: OPEN_IMPLEMENTATION_RISK
- **recommended_canonical**: Coordinate migration sequence number with CHAT_10 before merge.

### 14. Learned browser action ReadActionV1 legacy click/fill labels vs Round 4 AutoReplayV1 restriction
- **conflict_id**: CONF-B-006
- **severity**: P1
- **files**: ['docs/14-adaptive-experience/learned-browser-actions.md', 'docs/04-web-browser/browser-action-engine.md']
- **description**: learned-browser-actions.md §5 defines ReadActionV1 including read_only_click and read_only_fill, whereas Round 4 (§18) and browser-action-engine.md Round 4 restrict automatic cached replay strictly to snapshot, scroll, and server-approved navigate due to POST/XHR/auto-save traps.
- **resolution_status**: SUPERSEDED_BY_ROUND4
- **recommended_canonical**: Enforce Round 4 AutoReplayV1 (snapshot/scroll/allowlisted navigate only); require fresh planning and Gateway approval for all click/fill actions.

### 15. Scheduler queue backend: pg-boss (Node.js) in early sections vs Python-first ADR-036/ADR-039
- **conflict_id**: CONF-B-007
- **severity**: P1
- **files**: ['docs/07-automation/scheduler-and-recurring-tasks.md', 'docs/07-automation/observations-and-trigger-evaluation.md', 'docs/13-event-ingestion/event-driven-agent.md']
- **description**: Earlier sections of scheduler-and-recurring-tasks.md, observations-and-trigger-evaluation.md, and event-driven-agent.md reference pg-boss (Node.js), whereas the 2026-11-09 ADR-036/ADR-039 addendum removes pg-boss from adoption candidates in favor of a Python queue (DBOS/Dramatiq/Celery/Temporal Python).
- **resolution_status**: SUPERSEDED_BY_ADR039
- **recommended_canonical**: Follow ADR-036/ADR-039 Python-first queue selection; treat pg-boss as design reference only.

### 16. Human handoff ticket TTL: 5m proposal in §5 vs unified 60s redeem / 10m idle / 30m absolute
- **conflict_id**: CONF-B-008
- **severity**: P2
- **files**: ['docs/04-web-browser/login-challenges-human-handoff.md']
- **description**: §5 proposed a 5-minute handoff ticket TTL, whereas the 2026-11-07 reconciliation with CHAT_08 sets unified provisional TTLs of 60s redeem, 10m idle, and 30m absolute.
- **resolution_status**: SUPERSEDED_BY_2026_11_07_ADDENDUM
- **recommended_canonical**: Use unified 60s redeem / 10m idle / 30m absolute TTLs.

### 17. PyPI jev-browser package provenance mismatch (harmanbassi/jev-agent-browser vs jkudish/jev-browser)
- **conflict_id**: CONF-B-009
- **severity**: P1
- **files**: ['docs/04-web-browser/jev-adapter.md']
- **description**: jev-adapter.md originally referenced jkudish/jev-browser (817b09e), while the 2026-11-09 Python-first audit discovered PyPI jev-browser 0.4.0 is from harmanbassi/jev-agent-browser and PyPI jev 0.3.0 is unrelated.
- **resolution_status**: HELD_AS_EXPERIMENT
- **recommended_canonical**: Hold Jev as Classification C EXPERIMENT pending STEP 2 audit; Playwright Python alone fulfills baseline.

### 18. KVM 2-VM Mandatory Isolation (ADR-018 / CELL-017..020 / SBOX-017,019 / DEP-019,021,023 / SENT-017) vs Docker-first Standard Production Deployment (ADR-043)
- **conflict_id**: CONF-C-01
- **severity**: P1
- **sources**: ['docs/09-security/runtime-cell-isolation.md', 'docs/09-security/sandbox-and-capabilities.md', 'docs/09-security/sentinel-authority.md', 'docs/10-infrastructure/docker-deployment.md', 'docs/10-infrastructure/docker-first/ADR-043-docker-first-selfhosting.md', 'docs/10-infrastructure/docker-first/threat-model.md']
- **resolution**: ADR-043 supersedes ADR-018 as the default standard production deployment (`AIAGENT_DEPLOYMENT_MODE=docker`), introducing a 15-check HMAC-signed Docker Isolation Attestation and explicit shared-kernel threat model disclosure. ADR-018 KVM 2-VM is preserved intact as the Legacy Isolation Profile (`AIAGENT_DEPLOYMENT_MODE=kvm`).

### 19. DEP-004 ('No SYS_ADMIN') vs ADR-043 Docker-first `cell` Supervisor Capabilities (`SYS_ADMIN`, `apparmor=unconfined`)
- **conflict_id**: CONF-C-02
- **severity**: P1
- **sources**: ['docs/10-infrastructure/docker-deployment.md', 'docs/10-infrastructure/docker-first/security-boundaries.md', 'docs/10-infrastructure/docker-first/known-limitations.md']
- **resolution**: Control services strictly enforce `cap_drop: [ALL]` and `no-new-privileges`. Untrusted `cell` retains 5 capabilities (`SETUID`, `SETGID`, `SYS_ADMIN`, `CHOWN`, `KILL`) and `apparmor=unconfined` solely for the trusted `supervisor` bootstrap to create per-task namespaces/cgroup v2, immediately dropping child processes to UID `10002` with `CapEff=0`, `PR_SET_NO_NEW_PRIVS`, Landlock, and `seccomp-cell.json` restricting `mount(2)` to `MS_REMOUNT`.

### 20. SBOX-015 & DEP-015 ('SHOULD support Rootless Docker') vs Docker-first Known Limitation #4 ('Rootless Docker unsupported for production cell')
- **conflict_id**: CONF-C-03
- **severity**: P2
- **sources**: ['docs/09-security/sandbox-and-capabilities.md', 'docs/10-infrastructure/docker-deployment.md', 'docs/10-infrastructure/docker-first/known-limitations.md']
- **resolution**: Security constraints are NOT weakened for Rootless Docker; `known-limitations.md` #4 explicitly rejects Rootless Docker for production `cell`.

### 21. React/Vite Web UI Specs (`web-chat-interface.md`, `extension-marketplace.md` MKT-1, `ui-implementation-progress/`) vs R10 Complete React Retirement (`check_no_react_product.py`)
- **conflict_id**: CONF-C-04
- **severity**: P1
- **sources**: ['docs/08-interfaces/web-chat-interface.md', 'docs/08-interfaces/extension-marketplace.md', 'docs/08-interfaces/ui-implementation-progress/wave-4.md', 'docs/08-interfaces/rust-mobile-progress/r10.md', 'audit/cross-contract/check_no_react_product.py']
- **resolution**: R10 (PR #168) completely retired React (`web/` deleted, 0 npm deps) and instituted CI guard `check_no_react_product.py` banning React/Vue/Svelte/Angular/Vite in product code. Functional UI requirements (`CHATUI-*`, `DASH-*`, `HITL-*`, `UX-01..06`, `MKT-1`) remain ACTIVE_REQUIRED but are fulfilled exclusively by Rust clients (`client-app-web` WASM, `client-app-desktop`, `client-app-android`, `client-app-ios`).

### 22. Duplicate Requirement ID Collisions (`EGR-016`, `EGR-017` in `network-egress-and-ssrf.md`; `SEC-CRED-014`, `SEC-CRED-015` in `secrets-and-credentials.md`)
- **conflict_id**: CONF-C-05
- **severity**: P2
- **sources**: ['docs/09-security/network-egress-and-ssrf.md', 'docs/09-security/secrets-and-credentials.md']
- **resolution**: Section 0.1 Muse migration addenda reused IDs already defined in Section 4 (`SHOULD`/`EXPERIMENT`). Disambiguated in canonical ledger as `.a` (Section 0.1 MUST) and `.b` (Section 4 SHOULD/EXPERIMENT).

### 23. PostgreSQL RLS Priority Drift (`DB-021` LATER & `AUTH-025` SHOULD vs ADR-043 / ADR-044 Mandatory FORCED RLS)
- **conflict_id**: CONF-C-06
- **severity**: P2
- **sources**: ['docs/10-infrastructure/database-schema-and-migrations.md', 'docs/09-security/authentication-and-user-isolation.md', 'docs/10-infrastructure/docker-first/ADR-043-docker-first-selfhosting.md', 'docs/08-interfaces/customization-platform-v2/adr/ADR-044-customization-platform-v2.md']
- **resolution**: PostgreSQL FORCED RLS is now ACTIVE_REQUIRED across production tables (including `0066` Customization Platform 2.0 and `idempotency_receipt_routes.py`).

### 24. API URL Prefix Drift (`/api/v1` in `rest-api.md` & `browser-live-observation.md` vs `/v1/` in `r10.md`, `r11-final.md`, `ADR-044`)
- **conflict_id**: CONF-C-07
- **severity**: P2
- **sources**: ['docs/08-interfaces/rest-api.md', 'docs/08-interfaces/browser-live-observation.md', 'docs/08-interfaces/rust-mobile-progress/r11-final.md', 'docs/08-interfaces/customization-platform-v2/architecture.md']
- **resolution**: Requires Wave 2/4 implementation verification to check whether FastAPI mounts `/v1`, `/api/v1`, or both, and reconcile route parity.

### 25. Schema Version & Parallel PR Stacking Drift (`main` Schema 62, PR `#170` Schema 62, PR `#168` Schema 65, PR `#171` Schema 66)
- **conflict_id**: CONF-C-08
- **severity**: P2
- **sources**: ['docs/10-infrastructure/docker-first/docker-runtime-contract.md', 'docs/08-interfaces/rust-mobile-progress/r11-final.md', 'docs/08-interfaces/customization-platform-v2/integration-audit.md']
- **resolution**: Migrations `0001`–`0062` are shared immutable base; `#168` adds `0063`–`0065`; `#171` adds `0066`; `#170` adds 0 migrations. Audit against fixed `main` HEAD `64cc9948` must verify actual applied schema version on `main`.

### 26. Historical Completion Claims in `docs/17-backend-completion/` & `BE-62` Spec-Index Drift vs SPEC-AUDIT-01 Zero-Inheritance Principle
- **conflict_id**: CONF-C-09
- **severity**: P2
- **sources**: ['docs/17-backend-completion/production-activation-checklist.md', 'docs/17-backend-completion/implementation-gap-register.md', 'docs/18-specification-product-audit/audit-methodology.md']
- **resolution**: Historical verdicts (`BACKEND_CODE_ACCEPTED_WITH_EXTERNAL_GATES`, `CODE_ACCEPTED`, `INTEGRATION_VERIFIED`) are recorded strictly as historical claims and NEVER inherited as current completion proof.

### 27. DEV-REQ-11 Feature Factory Counting Semantics (Branch-only `VERIFIED` vs Current-`INTEGRATED` HEAD)
- **conflict_id**: CONF-C-10
- **severity**: P2
- **sources**: ['docs/16-app-development/acceptance-and-rollout.md', 'docs/16-app-development/feature-factory.md']
- **resolution**: Explicitly reconciled by P1-03 / `DEV-REQ-16`: default 10-feature target counts only distinct `INTEGRATED` features on current integration HEAD.

### 28. Round 2 Cross-Owner Contract Drifts (`CR-01`..`CR-08` / `QA-CON-01`..`06`: UUIDv7 vs gen_random_uuid, nullable Conversation, recordVersion 1 vs 0, int64 leaseEpoch)
- **conflict_id**: CONF-C-11
- **severity**: P3
- **sources**: ['docs/08-interfaces/rest-api.md', 'docs/10-infrastructure/database-schema-and-migrations.md', 'docs/11-qa/test-harness-and-fixtures.md']
- **resolution**: Reconciled in Round 2/3 ledgers (`CR-01`..`CR-08`); enforced as `QA-BENCH-016` / `QA-E2E-014` / `QA-FT-014` / `QA-FIX-029` contract gates.

