# Wave 1 Agent A — Canonical Specification Reconstruction Notes

- **Agent:** `wave1-agent-a`
- **Audited Commit:** `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (branch `audit/spec-to-product-exhaustive`)
- **Output JSON:** `docs/18-specification-product-audit/domains/r1_agent_a_requirements.json`

## 1. Document Coverage (78 Files Read)

| Scope Path | Files | Coverage Notes |
|---|---|---|
| `README.md`, `AGENTS.md` | 2 | Root product posture, Python-first ADR-036 summary, `nihongo` v3.1.1 vendoring/verification rules, Muse 2-VM trust boundaries, Campaign PR rules |
| `docs/00-foundation/` | 13 | Project Brief, Product Requirements (`PRD-001`..`039`), System Architecture (`§1`–`§13.2`), Architecture Rules (`§A`–`§F`), ADRs (`ADR-001`..`042`), Domain Glossary, Acceptance Scenarios (`SC-01`..`31`), Spec Index, Review Gates, Research Protocol/Targets, Feature Expansion |
| `docs/01-contracts/` | 6 | Core Domain Models (`DOM-001`..`019`), Event Envelope (`EVT-001`..`015`), Task/Run State Machines (`SM-001`..`019`), Tool I/O Schema (`TIO-001`..`017`), Evidence/Artifact Contracts (`EVD-001`..`018`), Error Taxonomy (`ERR-001`..`018`) |
| `docs/02-runtime/` | 13 | Runtime Host (`RHOST`), Task/Run Manager (`TRM`), Agent Loop (`LOOP`, `LOOP-R2`), Goal/Planner (`GPL`), Result Verifier (`RVF`), Checkpoint/Recovery (`CPR`), Steer/Pause/Resume (`STR`), Context Manager (`CTX`, `§18`–`§20`), Model Router (`MRT`), Budget/Limits (`BDG`), Middleware (`MWL`), Subagent (`SUB`), Sandbox Execution (`02-13`) |
| `docs/03-tools/` | 10 | Tool Registry (`TRD`), Tool Execution Gateway (`GW`), Approval/Policy (`APV`), Side-effect Ledger (`LED`), MCP Adapter (`MCP` + implementation/security/operations notes), Sandboxed Tool Pipelines (`PIP`), DeckCraft MCP Roadmap |
| `governance/round6/` | 5 | Unratified shared-contract lock candidates (`CL-01`..`CL-12`), PR lock readiness, 61-PR SHA manifest & validator |
| `contracts/` | 29 | 21 Domain V1 JSON Schemas, 3 Muse V1 JSON Schemas, 4 UI V1 Schemas/Catalog, 1 UI IR v2 cross-language golden fixture suite |

## 2. Extraction Counts

- **Docs read:** 78
- **Atomic requirements extracted:** 475
  - By domain: `foundation` = 56, `contracts` = 111, `runtime` = 181, `tools` = 127
  - By normative level: `MUST` = 399, `SHOULD` = 40, `OPTIONAL` = 34, `CONDITIONAL` = 2
  - By status: `ACTIVE_REQUIRED` = 358, `ACTIVE_RECOMMENDED` = 38, `PROVISIONAL` = 45, `EXPERIMENTAL` = 19, `DEFERRED` = 14, `AMBIGUOUS` = 1
- **Conflicts identified:** 8
- **Superseded items tracked:** 10
- **Provisional/deferred clusters:** 14
- **OSS candidates & decisions cataloged:** 21

## 3. Key Specification Conflicts

1. **`CONF-A-001` (P0) — REQ-ID collision (`GW-017`..`GW-019`) in `docs/03-tools/tool-execution-gateway.md`:** `§4` defines `GW-017`/`GW-018` as `SHOULD` (parallel read-only, metadata cache) and `GW-019` as `EXPERIMENT` (provider batch API), while the 2026-11-07 Muse addendum (`L341`) reuses `GW-017`..`GW-019` as `MUST` requirements for `sandbox.exec`, Sentinel egress, and Cell attestation. Disambiguated in JSON as `GW-017-MUSE`..`GW-019-MUSE`.
2. **`CONF-A-002` (P0) — Intra-document drift on terminal Task retry (`TRM-002`):** `docs/02-runtime/task-run-manager.md` `§4` (`TRM-002`) still says `terminal再試行は新Run`, contradicting `§7.1 Round 3`, `CL-03`, `ADR-007`, and `core-domain-models.md` (terminal Task is immutable; retry creates a new Task with `retryOfTaskId`).
3. **`CONF-A-003` (P1) — MCP `stdio` transport contradiction:** `ADR-042` and `mcp-adapter-security.md` forbid `stdio` transport / subprocess spawning in `aiagent-mcp-adapter` (`streamable_http` only), whereas `deckcraft-mcp-roadmap.md` assumes `deckcraft-cli mcp` via headless `stdio` inside an isolated Execution VM worker.
4. **`CONF-A-004` (P1) — Stale "no implementation code" banner:** `README.md` top callout (2026-11-05) and `governance/round6/README.md` claim no implementation code exists, while `README.md` (`nihongo` sync), `ADR-038` STEP 3 (`backend/`), and `ADR-042` (`backend/packages/mcp_adapter`) document implemented backend packages.
5. **`CONF-A-005` (P0) — Unratified governance lock:** All 12 shared contracts (`CL-01`..`CL-12`) and cross-team blockers (`DEC-P0-01`..`10`, `DEC-P1-01`..`06`) remain `UNRATIFIED` / `NOT LOCKED`.
6. **`CONF-A-006` (P0) — MCP Adapter production blockers (`ADR-042`):** `ToolGateway` static `TOOLS` lookup / `destination_for_tool` ordering causes `McpToolExecutor` to fail-closed; PostgreSQL RLS migration is `BLOCKED_ON_PR_122` (`0029`); remote HTTPS requires a reviewed TLS-terminating Sentinel connector (forward proxy forbids `CONNECT`).
7. **`CONF-A-007` (P1) — Legacy "no arbitrary code" vs Muse `ADR-017`:** Early specs (`03-06`, `00-foundation`) banned all generated code; `ADR-017` supersedes this for Untrusted Execution VM Runtime Cell (`sandbox.exec`) while preserving the ban on Host/Trusted Control VM and DAG Transform Workers.
8. **`CONF-A-008` (P1) — Pre-2026-11-09 TS monorepo vs Python-first `ADR-036`:** Legacy TS/Node references (`Next.js`/`Fastify`/`pg-boss`/`MCP TS SDK`/`Better Auth`/`grammY`) remain in older sections as historical context; several Category-C Python replacements remain pending verification.

## 4. Key Architecture Decisions (ADRs) Summary

- **`PRODUCT_FIXED`:** `ADR-001` (general personal agent, no host admin), `ADR-002`/`017`/`019` (Gateway/Sentinel authority, 2-VM Muse isolation, `sandbox.exec` in Untrusted Execution VM only), `ADR-009` (provider terms/freshness before claims), `ADR-036` (Python-first backend + React/TS UI + SQL DDL + optional Rust), `ADR-041` (Rust/Tauri 2 for user-owned local Device Client; integration `PROVISIONAL`).
- **`SELECTED` (NOT LOCKED):** `ADR-038` (DeepAgents Python `0.7.34` + LangGraph `1.2.20` inside `AgentRuntimePort`; PostgreSQL `aiagent-md` tables remain sole source of truth; PydanticAI + DBOS retained as conformance fallback).
- **`PROVISIONAL` / `PROPOSED`:** `ADR-003`/`004`/`006`–`008`/`010`–`016`/`018`/`020`/`021` (durable execution, Playwright baseline, int64 decimal string wire, 2-VM KVM kernels, Credential/Browser Brokers), `ADR-023`–`028` (Adaptive Context `§18`/`§19`), `ADR-029` (Browser Live Observation), `ADR-030`–`034` (Autonomous Dev/Endless Run), `ADR-035` (optional Context Optimization Adapter, BUSL-1.1 rejected), `ADR-037` (canonical JSON Schema → Pydantic/TS), `ADR-039` (custom PostgreSQL `QueuePort`), `ADR-040` (CPython 3.13 + `uv`/`ruff`/`mypy --strict`/`pytest`), `ADR-042` (generic MCP Adapter `mcp 2.3.0`, loopback `HOST_VERIFIED`, prod blocked).
- **`EXPERIMENT`:** `ADR-005` (Jev/Scrapling/Lightpanda optional adapters), `ADR-022` (eBPF taint / MicroVM-per-task).
