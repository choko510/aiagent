# CAMP-A / R17 — Wave 2 Integration Handoff

- **Campaign**: CAMP-A (`Agent Runtime Product Closure`)
- **Draft PR**: [#184](https://github.com/choko510/aiagent-md/pull/184) (`integration/agent-runtime-product-closure`)
- **Baseline `main`**: `83bcb6420d5cf6aa627fcfc6d658b2879f32feff` (Schema `v71`)
- **Audit Baseline**: PR [#174](https://github.com/choko510/aiagent-md/pull/174) @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Current Schema in PR #184**: `v72` (`0072_camp_a_agent_runtime_closure`)

## 1. Proposed Migration Numbering (0072 / 0073 / 0074)

Currently three concurrent Wave 2 PRs tentatively occupy Migration `0072`:

| Merge Order | Campaign | PR | Proposed Migration | Proposed `APP_SCHEMA_VERSION` |
| --- | --- | --- | --- | --- |
| 1st (First) | **CAMP-A** (Runtime Closure) | #184 | **`0072_camp_a_agent_runtime_closure`** (keep) | `72` |
| 2nd | **CAMP-G** (Artifact / Multimodal / Canonical Evidence) | #182 | **`0073_*`** (renumber on rebase) | `73` |
| 3rd | **CAMP-D** (Web / Search / Browser Takeover) | #183 | **`0074_*`** (renumber on rebase) | `74` |

- Final numbering follows `main` and the Owner's approved merge order.
- CAMP-A has **not** modified any historical migrations (`0001..0071`), `Cargo.lock`, or UI-owned paths.

## 2. Live Cross-Campaign Integration Points

1. **CAMP-G (`CanonicalEvidenceStore` & `ingest_file_readonly`)**:
   - `PostgresEvidenceAdmissionPort.collect()` in `aiagent_runtime/outcome_check.py` queries `agent.generated_artifacts` (`status = 'verified' AND content_sha256 IS NOT NULL`, with read-only tenant RLS granted to `aiagent_runtime` in Migration `0072`) and dynamically detects `agent.canonical_evidence` via `to_regclass('agent.canonical_evidence')`.
   - Once CAMP-G merges `agent.canonical_evidence`, all 9 authority fields (`tenant_id`, `owner_user_id`, `workspace_id`, `source_artifact_id`, `content_digest`, `verification_status`, `revoked`, `valid_until`, `source_locator`, `authority_current`, `goal_revision`) are automatically enforced on `RuntimeWorker._verify_final_outcome()`.
   - `ingest_file_readonly` 14-arg surface is preserved verbatim in `aiagent_domain/tools.py` and `ToolRegistry`.
2. **CAMP-D (`Web / Search / Browser Takeover`)**:
   - All 13+2+takeover web/browser tool manifests remain aligned in `ToolRegistry` (`aiagent_domain/tools.py`).
   - `make_tools()`, `adapter.py`, `worker.py`, `build_graph()`, and `GatewayChatModel._agenerate()` dynamically resolve active tools from `get_tool_registry()` and honor revocations fail-closed.
3. **CAMP-K1 / K2 (`Capability Gate`, `ResourceGovernor`, `Cost Guard`, `Privacy Lifecycle`, `Restore-Safe Erasure`)**:
   - Preserved intact; all 6 Migration `0072` tables remain registered in `pg_camp_a_runtime_state` (`totalStores: 25`), DSAR export, erasure preview, and restore-safe erasure verification.
   - `ModelGateway`, `subagent.py`, `worker.py`, and `agent.create_delegated_child_run_records(...)` share the `agent.runs FOR UPDATE` lock and `GREATEST(reserved_micro_usd, spent_micro_usd)` budget accounting.

## 3. Evidence Classification Honesty

- **`VERIFIED_PRODUCT_PATH`**: Scenarios A (durable subagent real DeepAgents invocation), B (sandbox pipeline real DeepAgents invocation + approval pause/restart/resume), C (result verifier real PG evidence admission), D (trivial chat 1-call / 0-plan regression), R17-03 (planner step binding), and R17-05 (canonical ToolRegistry reachability).
- **`VERIFIED_LOCAL_AND_PG`**: R17-06 (concurrent `FOR UPDATE` barrier race, metered `ModelGateway`, grandchild rollup, `UNKNOWN` pin) and R17-08 (independent reviewer P0/P1 regressions).
- **`INTERNAL_DEPENDENCY_PENDING`**: Live `agent.canonical_evidence` table rows from CAMP-G (PR #182) and live external web/takeover adapters from CAMP-D (PR #183).
