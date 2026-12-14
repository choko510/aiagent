# Wave 4 Unified Integration Baseline (`W4-I00`)

## 1. Pinned Baseline & Repository State
- **Repository**: `choko510/aiagent-md`
- **Observed `main` SHA**: `939026be3ad265c5b7b3915d6ca2ad15d8c75241` (merge PR `#191`, Wave 3 unified integration)
- **Integration Branch**: `integration/wave4-unified-product-closure` (Draft PR; **do not merge to `main` without explicit owner approval**)
- **Audit Reference (read-only)**: PR `#174` (`audit/spec-to-product-exhaustive`) @ `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Schema Version**: `APP_SCHEMA_VERSION = 77` (`0001..0077` strictly immutable)
- **Wave 3 Migration SHA-256 Receipts**:
  - `0075_camp_b_self_improvement_hooks_recipes_plugins.up.sql`: `451e9d21b8f5da9746a1566ee1e63d435ea6d079da2fc7c608674c227cd70c99`
  - `0075_camp_b_self_improvement_hooks_recipes_plugins.down.sql`: `16b4e0c513f5755a5d6f4b880abd3227d7e4199052dfaf1cc5097d320b83988c`
  - `0076_camp_c_autonomy_closure.up.sql`: `727db5e430bd3eb0047e7759b3d5f610d2b06b912cd74ef7d24e6abf52f0b7d8`
  - `0076_camp_c_autonomy_closure.down.sql`: `1b06770f243c5544194529ebd87ac9fa458cd6bac2b98330391b6dc99089d6f4`
  - `0077_camp_f_connector_quota_authority.up.sql`: `8343d31fc672d05be485a8cb506612dbc96d271ca2681d3eb23cda7d42f8672d`
  - `0077_camp_f_connector_quota_authority.down.sql`: `562be265d75a8bd7ccaba0f1125eeae23b399709681ff03198ff88c508956e34`
- **`main` (`939026be`) CI Status (6/6 PASS)**:
  - `backend`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374583`)
  - `Specification and contract audits (static only)`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374500`)
  - `agent-runtime-conformance`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374749`)
  - `Package isolation (Browser, Context, Memory, Development, Automation)`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374489`)
  - `AI-06 Unified Windows Device Agent & Desktop Client`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374734`)
  - `ui-spaces-v8`: `success` (`https://github.com/choko510/aiagent-md/actions/runs/49161374549`)

## 2. Shared Baseline Security & Correctness Fixes (W4-I00)
All shared baseline fixes live in this single baseline commit on `integration/wave4-unified-product-closure`. Implementation sessions (E, H, J) MUST branch from this pinned baseline SHA and MUST NOT repeat these edits.

1. **Fail-Closed Goal Authority (`goal_authority.py`, `tool_gateway.py`, `model_gateway.py`, `connector_executor.py`)**:
   - Replaced `_has_table_select` exception-swallowing fallback in `goal_authority.py` with `_require_table_select`, raising `GoalAuthorityUnavailableError` (`GOAL_AUTHORITY_DB_ERROR`, `GOAL_AUTHORITY_SCHEMA_MISSING`, `GOAL_AUTHORITY_PRIVILEGE_DENIED`) whenever authority tables (`agent.persistent_goals`, `agent.task_goal_specs`) cannot be verified, and `RootRunUnresolvedError("ROOT_RUN_AUTHORITY_UNAVAILABLE")` if `agent.subagent_delegations` is unreadable.
   - Verified non-Goal tasks (readable authority tables, 0 matching rows) continue to return an empty `PersistentGoalPolicy()` and permit cleanly.
   - Removed silent `if not hasattr(self.db, "tx"): return True, ""` bypasses in `tool_gateway.py` (`_check_mcp_goal` / `_check_goal_chokepoint`), consolidating into a single fail-closed `_check_goal_chokepoint` with explicit test-only `test_goal_policy_resolver` injection (rejected with `ValueError` in `production` profile).
   - Fixed provider resolution so non-provider tools (`check_provider=False`) are not falsely denied when `allowed_providers` is configured, while provider/MCP tools (`connector_*`, `web_search`, `mcp_*`, `mcp.*`, or explicit `provider`/`providerId`) fail closed on unknown/missing providers (`GOAL_PROVIDER_UNKNOWN_DENIED`).
2. **Attestation Revocation Semantics Verified (`control.py`, `worker.py`, `tool_gateway.py`, `relay.py`, `scheduler.py`, `egress.py`)**:
   - Verified live revocation cancels the active segment via `segment_task.cancel()`, releases the lease (`control.release`, leaving `agent.runs.status_code = 'RUNNING'` with expired lease for safe retry after restoration), nacks the job with `ATTESTATION_REVOKED`, and exits before `worker._finish(...)` (zero external sends, zero notifications, zero learning capture during revocation).
   - Verified `control.claim_run`, `control.mark_running`, `control.heartbeat`, `control.check_current`, `relay`, `scheduler`, `browser_executor`, `sentinel_egress`, and `api` all fail closed under `ATTESTATION_REVOKED`.
   - Verified in-flight `SENDING` tool intents are NOT blindly cancelled during revocation; upon attestation restoration, re-claim increments `lease_epoch`, `tool_gateway` fences `SENDING -> UNKNOWN` (`MAY_HAVE_SENT; reconcile before any retry`), and cost accounting preserves `UNKNOWN`/`PENDING` reservations without double-counting.
3. **Wave 3 Carryover 7 P2 Items (`docs/27-wave3-unified-integration/independent-review.json`)**:
   | ID | Status | Resolution / Evidence |
   |---|---|---|
   | `A-P2-1` | **RESOLVED** | `StopPolicy.__post_init__` in `campaign.py` validates `timezone_id` via `ZoneInfo`, raising `Rejected("BAD_TIMEZONE:...")` (`ValueError`). |
   | `B-P2-1` | **RESOLVED** | Added `root_run_id: str | None = None` to `XExecutionContext` and propagated canonical `root_run_id` in `ConnectorToolExecutor._execute_x_v2`. |
   | `B-P2-2` | **RESOLVED** | In-memory `FeedbackLearningStore.resolve_deterministic` now parses ISO-8601 `expires_at` and excludes expired entries identically to PG store. |
   | `B-P2-3` | **CLASSIFIED (IMMUTABLE v75)** | Lives in immutable migration `0075.up.sql` (`0001..0077` immutable); `aiagent_relay` remains strictly tenant-RLS-scoped with no cross-tenant escalation. Deferred to next non-empty migration >= `0078` if needed. |
   | `C-P2-1` | **RESOLVED** | Synced `docs/19-production-foundation-camp-k/privacy-data-inventory.json` top-level summary counts (`totalStores=26`, `postgres=22`, `delete=7`, `stream_jsonl=19`, `restoreReappearancePreventionCount=16`) and all 5 Wave-3 `implemented_tables`/`implementedTables` entries (0 mismatches). |
   | `C-P2-2` | **CLASSIFIED (IMMUTABLE v75/v76)** | `0001..0077` are strictly immutable; `0075.up.sql` already revokes `PUBLIC` via loop + explicit statements and `test_db_migrations.py` passes 12/12 fresh/upgrade/downgrade/reupgrade checks on PG15. |
   | `C-P2-3` | **RESOLVED** | `privacy.py` now streams `agent.discovery_frontiers` under registered DSAR key `"persistent_goals"` with `"record_kind": "discovery_frontier"` (0 unregistered top-level DSAR keys). |

## 3. Parallel Ownership & Branch Contract (`W4-I01`)
| Campaign | Branch | Primary Owner | Original Findings (30 unique) | Migration Slot |
|---|---|---|---|---|
| **E** | `integration/software-factory-product-closure` | development, sandbox adapters, DEV routes, pinned dev toolchains | `0008, 0009, 0073–0082` (12) | Provisional `0078` only if needed |
| **H** | `integration/external-channels-event-closure` | event_ingestion, connector pollers, Telegram/Gmail/X events, relay notification routing, `SPEC-GAP-0098` worker semantics | `0004, 0051–0053, 0057–0059, 0061, 0064` (9) | Provisional `0078` only if needed |
| **J** | `integration/device-routing-deployment-closure` | Windows device service/bridge/IPC, device gateway, deployment, Web packaging | `0094–0102` (9; `0098` deployment verification only, no duplicate counting) | Provisional `0078` only if needed |

- **Migration Ordering**: `0001..0077` immutable. Integration assigns contiguous numbers after `v77` in `E -> H -> J` order only for actual non-empty migrations.
- **Common-File Requests**: Edits to `app.py`, `worker.py`, `tool_gateway.py`, `model_gateway.py`, `core/control.py`, `migrate.py`, `privacy.py`, `core/ops.py`, `relay_main.py`, `Dockerfile*`, `compose*.yaml`, CI workflows, and `client-transport` must be minimal patches with explicit contracts; integrator owns final semantic merge.
- **Non-Negotiable Constraints**: Docker-first / `core-2g`, Rust-only client (no React/Tauri resurrection), Windows-only local Device Agent, KVM legacy, optional expensive workloads off by default, idle LLM calls = `0`, learning-disabled extra calls = `0`.

## 4. Local PG15.20 Verification & Mixed-Workload Benchmark
- `ruff check .`: **PASS**
- `ruff format --check .`: **PASS** (841 files)
- `mypy` (`core`, `gateways`, `automation`, `memory`, `connectors`, `runtime` — 169 source files): **PASS**
- PG15.20 suite (`test_wave4_baseline_gate_pg.py`, `test_wave3_unified_product_e2e_pg.py`, `test_db_migrations.py`, `test_r16_privacy_restore_regression.py`, `test_camp_c_e2e_and_privacy_pg.py`, `test_ntlint_single_flight.py`, `test_gateways.py`, `test_device_executor_and_routes.py`): **71 passed in 27.92s**
- Mixed-Workload Benchmark (`docker-first-ci.yml` `workflow_dispatch` -> `Real Full-Stack Docker Compose Mixed-Workload Benchmark (R1-07 / R2-06)`): Dispatched against the pinned baseline commit on `integration/wave4-unified-product-closure`.

## Final Merge Gate Closure Sync (`FINAL-04`)
- **Final Code SHA**: `de4f7beeb7231fa6219b969515b8bc8ba17112a5`
- **Scoped Independent Re-Audit SHA**: `92d1067b0af4e49baf04fbf34895ef7ec3bc2600` (**PASS**, `0 P0`, `0 P1`)
- **Final Schema Version**: `APP_SCHEMA_VERSION = 80` (`0001..0077` & `client/Cargo.lock` unchanged vs `main` `939026be3ad265c5b7b3915d6ca2ad15d8c75241`)
- **Final CI Verification**: 8/8 PR workflows + explicit `workflow_dispatch` Mixed-Workload Benchmark & Optional Dev Cell Smoke (`49337910261`) **ALL PASS**.
