# Wave 1 Agent B — Canonical Specification Audit Notes

- **Agent**: `wave1-agent-b`
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (branch `audit/spec-to-product-exhaustive`)
- **Output Artifact**: `docs/18-specification-product-audit/domains/r1_agent_b_requirements.json`

## 1. Document Coverage (36 Files / 7 Domains)

| Domain | Files Read | Extracted Requirements | Formal REQ Prefix(es) + Audit IDs |
|---|---:|---:|---|
| `04-web-browser` | 9 | 167 | `BACT`, `BSESS`, `EXT`, `FETCH`, `JEV`, `LP`, `HND`, `SCR`, `SRCH`, `AUD-BRW-001..008` |
| `05-connectors` | 5 | 89 | `AMK`, `BBP`, `CON-FW`, `HTL`, `XRS`, `AUD-CON-001..002` |
| `06-memory-skills` | 6 | 94 | `MEM-DATA`, `MEM-RET`, `PLG`, `SSK`, `SKL-LIFE`, `AUD-MEM-001..007` |
| `07-automation` | 6 | 118 | `GOL`, `NOT`, `OBS`, `SCH`, `WAT`, `AUD-AUT-001..006` |
| `12-intelligence` | 5 | 97 | `RISK`, `ER`, `RAD`, `SRC`, `TRND`, `AUD-INT-001..002` |
| `13-event-ingestion` | 3 | 56 | `CHG`, `EDA`, `NIR`, `AUD-EVT-001..003` |
| `14-adaptive-experience` | 2 | 36 | `FBL`, `LBA`, `AUD-ADP-001..002` |
| **Total** | **36** | **657** | **Zero missing owned REQ-IDs across all 34 formal spec files + 2 non-table docs (`skill-lifecycle-implementation.md`, `endless-run-campaign.md`)** |

**Status Distribution**: `ACTIVE_REQUIRED` (481), `CONDITIONAL_REQUIRED` (64), `ACTIVE_RECOMMENDED` (38), `PROVISIONAL` (32), `DEFERRED` (28), `EXPERIMENTAL` (14).  
**Normative Level Distribution**: `MUST` (522), `CONDITIONAL` (51), `SHOULD` (42), `OPTIONAL` (42).

## 2. Key Architectural Decisions & ADRs Affecting Scope

- **ADR-036 (Python-first Stack, 2026-11-09)**:
  - **Playwright Python `1.64.1` (Apache-2.0)** async API is the canonical browser worker runtime (`browser-session-manager.md`).
  - **Scrapling `0.5.1` (BSD-3-Clause)** runs parse-only inside a network-less Python **Extraction Worker** (superseding the TS-to-Python sidecar rationale; `Fetcher`/`StealthyFetcher`/MCP disabled). `Crawl4AI 0.9.5` (Apache-2.0) is held as a Classification C Markdown chunking candidate (`scrapling-sidecar.md`).
  - **Connector Framework** host moves from TypeScript to Python + Pydantic manifests (`connector-framework.md`).
  - **Memory Retrieval** adopts `pgvector` as primary vector candidate; `Graphiti` (`graphiti-core 0.31.2`) and `Mem0` (`mem0ai 2.2.1`) are held as Classification C pending STEP 2 evaluation (`memory-retrieval-and-update.md`).
- **ADR-039 (Python Durable Queue, 2026-11-09)**: Removes `pg-boss` (Node.js) from adoption candidates; scheduling uses Python `zoneinfo`/cron (or `APScheduler` trigger-only) plus one ADR-039 Python queue (`DBOS`, `Dramatiq`, `Celery`, or `Temporal Python`) (`scheduler-and-recurring-tasks.md`).
- **2026-11-07 Muse / Sentinel / Isolation Addenda**:
  - **Browser Broker** (Trusted Control VM) is separated from isolated **Chromium Worker**; Sandbox Exec never receives direct Browser CDP sockets; all Privsep/Browser Worker/Cell egress traverses Sentinel-bound **Enforced Egress Transport** (`browser-action-engine.md`, `browser-session-manager.md`, `connector-framework.md`).
  - **Memory Writer & Model Gateway** serialize on `dispatch_admission` DB row lock with explicit `MAY_HAVE_SENT` tracking (`memory-retrieval-and-update.md`).
  - **Trusted Package Broker** enforces offline immutable catalog refs; direct `npm`/`pip` from Runtime Cell is prohibited (`skill-lifecycle.md`).
- **Built-in Japanese Skill Exception (`2026-11-19`)**: `AnIT012/nihongo` `v3.1.1` (`eccf517`) permanently embeds `ALWAYS.md` Lite into the System Prompt while excluding `scripts/` and `WEB.md` (`skill-lifecycle.md`).
- **CAM-01 & MKT-2**: `endless-run-campaign.md` specifies 5 campaign modes, finite two-tier budgets, `CampaignV1`/`CycleReceiptV2`, `QuotaWaitReceiptV1`, immutable server-assigned `logicalWorkItemId`, and OPT-E optimizer gates (`OPT-T18..20`). `skill-lifecycle-implementation.md` specifies MKT-2 B0+B1 vertical integration behind `AIAGENT_SKILLS_ENABLED` (default-off), `agent.skill_approvals`, and `skill_read` restricted to `stream=="main"`.

## 3. Specification Conflicts (9 Identified)

1. **`CONF-B-001` (P0) — X Research Transport**: `x-research.md` Rev 0.2 (2026-11-10) supersedes official X API `filtered_stream` with **TwiFork** (`x_twifork_poll`) + human Broker browser login + mandatory X written permission (`filtered_stream` = `UNSUPPORTED_TRANSPORT`), whereas `event-driven-agent.md` (13-01) and `trend-fusion.md` (12-03) still reference official X API `x_filtered_stream` and `$0.005/Post` pricing.
2. **`CONF-B-002` (P0) — CapSolver vs ADR-009**: `login-challenges-human-handoff.md` (`HND-017..023`) and `browser-session-manager.md` (`BSESS-016`) specify opt-in CapSolver solving with exclusive `SOLVING` lease, directly conflicting with **ADR-009** (no CAPTCHA evasion). Kept `DISABLED`/`PROVISIONAL` pending formal CHAT_00/03/09 amendment.
3. **`CONF-B-003` (P0) — Digest Batching vs CHAT_07 Outbox Invariant**: `notification-intelligence.md` proposes `notification_digest_envelopes` + `notification_digest_members` (with Round 5 composite FK `notification_intent_ownership`), which requires formal reconciliation with CHAT_07's one-intent-per-semantic-event invariant (`NOT-002/020`). Default OFF; delayed individual sends are the fallback.
4. **`CONF-B-004` (P1) — Retailer Storefront Entity Gap**: Early `entity-resolution.md` lacked `retailer_storefront`, conflicting with `feedback-learning.md` `exclude_entity class='retailer'`. Round 4 added `DomainV2` `retailer_storefront` and demoted `retailer` to a UI alias, pending CHAT_01/10/12 signoff.
5. **`CONF-B-005` (P1) — Migration 0029 Numbering Risk**: `skill-lifecycle-implementation.md` flags a migration `0029` collision risk with PR #122.
6. **`CONF-B-006` (P1) — Cached Interactive Replay**: `learned-browser-actions.md` §5 `ReadActionV1` lists `read_only_click`/`read_only_fill`, superseded by Round 4 `AutoReplayV1` and `browser-action-engine.md` Round 4 restricting auto-replay strictly to `snapshot`, `scroll`, and allowlisted `navigate`.
7. **`CONF-B-007` (P1) — `pg-boss` vs ADR-039**: Early sections of `scheduler-and-recurring-tasks.md`, `observations-and-trigger-evaluation.md`, and `event-driven-agent.md` reference `pg-boss` (Node.js), superseded by 2026-11-09 ADR-036/039 Python queue selection.
8. **`CONF-B-008` (P2) — Handoff Ticket TTL**: `login-challenges-human-handoff.md` §5 proposed 5m TTL, superseded by 2026-11-07 unified provisional TTLs (60s redeem / 10m idle / 30m absolute).
9. **`CONF-B-009` (P1) — PyPI `jev-browser` Provenance Mismatch**: PyPI `jev-browser 0.4.0` is `harmanbassi/jev-agent-browser`, not `jkudish/jev-browser` (`817b09e`); held as Classification C `EXPERIMENT` pending STEP 2 audit.

## 4. Major Superseded Items (11) & External Gates

- **Superseded (11)**: DB `SELECT ... FOR UPDATE` during browser actions -> short CAS + Tab mutex; ticket consumption at release -> at takeover start; TS-to-Python Scrapling sidecar -> Python Extraction Worker; TS connector host & direct Worker->Internet arrows -> Python host + Sentinel Enforced Egress Transport; X API Rev 0.1 -> TwiFork Rev 0.2; simple pre-call memory epoch check -> `dispatch_admission` DB row lock; `(campaign, fingerprint, version)` -> server-assigned `logicalWorkItemId`; versioned notification dedupe key -> `NOT-020` semantic key; `pg-boss` + HTTP 409 -> ADR-039 Python queue + HTTP 412/428; `read_only_click`/`fill` auto-replay -> `AutoReplayV1`; legacy `retailer` canonical entity -> `retailer_storefront`.
- **External / Legal Gates**: X written permission (X ToS 2026-10-09), CapSolver ADR-009 + vendor/site ToS, Lightpanda AGPL-3.0 legal review, Keepa paid API token entitlement, Amazon Creators API eligibility (PA-API 5 deprecated), merchant-specific buyback ToS/robots, hotel partner contracts (Booking.com Demand / Expedia Rapid / Amadeus v3), and Brave Search API key.

## 5. OSS & External Provider Decisions (42 Entries)

- **Adopted**: Playwright Python `1.64.1` (Apache-2.0), Scrapling `0.5.1` parse-only (BSD-3-Clause), `scrapinghub/price-parser` lexical-only (BSD-3-Clause), `AnIT012/nihongo` `v3.1.1` built-in skill (`ALWAYS.md` Lite only).
- **Primary / Conditional Candidates**: `pgvector` (primary vector store), ADR-039 Python queues (`APScheduler` trigger-only + `DBOS`/`Dramatiq`/`Celery`/`Temporal Python`), `Crawl4AI 0.9.5` (Classification C), `Graphiti 0.31.2` & `Mem0 2.2.1` (Classification C hold), `TwiFork` (provisional default gated on X written permission), `SearXNG` (optional self-hosted external service, never forked), `Brave Search API`, `Keepa API`, `Amadeus v3`, `extruct` (JSON-LD candidate).
- **Experimental / Held**: `Lightpanda` (AGPL-3.0 feature-flagged read-only EXPERIMENT), `jev-browser` (Classification C hold due to PyPI fork mismatch), `Caveman` (OPT-C read-only AX projection gated on OPT-T08..T11/T15..T17; MCP rejected), `Stagehand v4` (isolated LATER experiment; Browserbase cloud cache rejected), `Splink`/`recordlinkage`/`dedupe`/`Evidently`/`River` (benchmark/reference candidates).
- **Rejected / Superseded**: `Open WebUI` (custom branding license), `BullMQ` (Redis/Node.js), `pg-boss` (superseded by ADR-039), `Firecrawl Monitor` (SaaS default rejected), `Caveman MCP`, `Skyvern` solver, `Deep Agents FilesystemBackend`, `Letta Code` Git CLI/Host Shell worktree.
