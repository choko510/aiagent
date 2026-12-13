# CAMP-A R0 — Runtime Architecture Rebaseline & Freeze

- **Campaign**: `CAMP-A` (Agent Runtime Product Integration & Execution Loop Closure)
- **Repository**: `https://github.com/choko510/aiagent-md`
- **Branch**: `integration/agent-runtime-product-closure`
- **Baseline `main` HEAD**: `83bcb6420d5cf6aa627fcfc6d658b2879f32feff` (PR #179 CAMP-K1 + PR #180 CAMP-K2 both merged)
- **Audit Baseline**: `SPEC-AUDIT-01` / R17 (PR #174 @ `8dacdc11a69049af098524333dccd3bba6a4b715`, read-only)
- **Schema Baseline**: `APP_SCHEMA_VERSION = 71` → `72` (`0072_camp_a_agent_runtime_closure.{up,down}.sql`)
- **Open PRs at Start**: Only PR #174 (`audit/spec-to-product-exhaustive`, Draft). No concurrent CAMP-D or CAMP-G PRs open.
- **Upstream Runtime Versions**:
  - `deepagents == 0.7.34`
  - `langgraph == 1.2.20`
  - `langchain == 1.4.9`
  - `langchain-core == 1.7.6`
  - `langgraph-checkpoint == 4.3.1`
  - `langgraph-checkpoint-postgres == 3.2.0`

## 1. End-to-End Runtime Execution Path Audit

| Stage | Production Entry Point | Source of Truth | Pre-CAMP-A Status | CAMP-A Integration Target |
|---|---|---|---|---|
| API Task Creation | `aiagent_api/app.py` → `commands.create_task` | `agent.tasks`, `agent.task_goal_revisions`, `agent.task_goal_specs` | Raw `goal_text` only | Persist typed `GoalSpec` + Hard Constraints (`0072`) |
| Queue & Claim | `QueuePort.dequeue` → `control.claim_run` | `agent.run_queue`, `agent.runs` (lease_epoch, restore_incarnation) | Verified (PG + SIGKILL) | Preserved intact |
| RuntimeWorker | `aiagent_runtime/worker.py` (`_handle_job`) | PostgreSQL + `ResourceGovernor` | Dead attributes & no-op `MiddlewareChain` | Wire full R1–R8 loop & clean dead attributes (R12) |
| DeepAgents / LangGraph | `adapter.py` (`DeepAgentsRuntime.run_segment`) → `agent.py` (`build_graph`) | Append-only `agent.run_checkpoints` HEAD (derived LangGraph cache) | Single execution engine; hardcoded `researcher` only; free-form summarizer | Keep as sole engine; integrate Planner, LoopGuard, Middleware, Subagents, Structured Compaction |
| Model Gateway & Router | `model_gateway.py`, `router.py`, `providers.py` | `agent.runs` budget + `Capability` metadata | Missing provenance; does not fail closed on `UNVERIFIED` | Add provenance + fail-closed `UNVERIFIED` gate (R11); typed compaction anchors (R7) |
| Tool Gateway & Registry | `tool_gateway.py`, `domain/tools.py`, `domain/tool_registry.py` | Static `TOOLS`/`PROFILE_TOOLS` | Static dict only for built-ins | Unified versioned `ToolRegistry` + CAMP-D/G registration contract (R10) |
| Sandbox & Sentinel | `sandbox/supervisor.py`, `sentinel/`, `pipelines.py` | `SandboxSupervisor` + `agent.sandbox_pipeline_runs` | `SandboxToolPipeline` dead code | Wire durable PG-checkpointed `SandboxToolPipeline` via Tool Gateway + Sentinel (R6) |
| Result Settlement | `worker.py` (`_finish`) → `control.finish_segment` | `agent.runs`, `agent.run_verifications`, `agent.persistent_goals` | `final_in_head` directly marks `SUCCEEDED` | Gate `SUCCEEDED` behind `ResultVerifier` + persist `run_verifications` (R3) |
| Control Commands | `app.py` → `commands.py` (`steer`/`cancel`/`pause`/`resume`/`decide_approval`) | `agent.control_command_receipts`, `agent.tasks`, `agent.runs` | No `Idempotency-Key` / `If-Match` receipts | Add durable receipts, `If-Match` revision fencing, parent→child propagation (R9) |

## 2. Architecture Freeze Principles

1. **Single Execution Engine**: DeepAgents (`0.7.34`) + LangGraph (`1.2.20`) remains the sole agent execution engine. Planner, Verifier, Middleware, SubagentCoordinator, and SandboxToolPipeline integrate *into* `RuntimeWorker` / `DeepAgentsRuntime` / `build_graph`—never as a parallel second runtime.
2. **PostgreSQL as Authoritative State**: `agent.tasks`, `agent.runs`, `agent.run_checkpoints` (HEAD), and the 6 new `0072` tables are authoritative. LangGraph checkpointer state remains a rebuildable derived cache.
3. **Immutable User Constraints**: `agent.task_goal_specs` and `agent.run_verifications` are DB-enforced append-only (`agent.forbid_mutation()`). LLM plans, compaction, and subagents cannot drop or weaken user Hard Constraints.
4. **CAMP-K Integration & Privacy Lifecycle**: All 6 new tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY` on `aiagent.tenant_id`, use least-privilege role grants, and are registered in `aiagent_core.privacy.PRIVACY_DATA_INVENTORY` with DSAR export, erasure/scrubbing, and retention GC support.
5. **Scope Discipline**: Cross-cutting findings (`SPEC-GAP-0113`, `SPEC-GAP-0114`, `SPEC-GAP-0116`) are closed strictly for CAMP-A runtime scope; CAMP-D/G/E/other domains remain open for their owning campaigns.
