# R9 Product Audit Report — Advanced Software Factory & Development Intelligence

- **Domain**: `R9-software-factory`
- **Campaign**: `SPEC-AUDIT-01`
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: `backend/packages/development/`, `backend/packages/api/src/aiagent_api/development_routes.py`, `backend/packages/gateways/` (`scip_*`, `ntlint_*`, `git_*`, `command_*`, `tool_gateway.py`, `servers.py`), `backend/packages/runtime/src/aiagent_runtime/worker.py`, `deploy/`
- **Specifications Audited**: `docs/16-app-development/*`, `docs/17-backend-completion/*` (zero inheritance of historical verdicts)

## Executive Summary

The **development control-plane API and security boundaries** (`development_routes.py` wired into `app.py:3190-3193`) are genuinely implemented with strong PostgreSQL persistence, repository binding verification, `AUTO_RECOMMEND`-safe Visual Design/Demo decisions, ToolGateway-mediated PR dispatch/reconciliation/PR Guardian (`PrGuardian`), and signed `PreviewCapability` Browser Debugging (`AutonomousBrowserDebugger`). Likewise, the **SCIP B1 protobuf decoder** (`scip_pb2.py`, `scip_decode_worker.py`, `scip_navigation.py`) and **`ntlint` 0.1.1 dry-run & strict JSONL parser** (`ntlint_report.py`, `ntlint_dry_run_service.py`) are **real implementations, not stubs**.

However, **all five DEV-15..DEV-19 Advanced Software Factory capabilities (`advanced_factory.py`) are non-functional in production** — four (`DEV-15`..`DEV-18`) are `INITIALIZED_ONLY` in-memory helpers with zero production callers, and **`DEV-19` (`_apply_perf_guard()` at `orchestrator.py:661-683`) is a confirmed production no-op** that reads a non-existent `ExecutionEvidence.duration_ms` field and passes the **exact same `measured_ms` list to both `baseline_ms` and `candidate_ms`**. In addition, the autonomous coding runner (`DevelopmentCycleRunner`), SCIP verifier, `ntlint` runtime, and Git/Command adapters are **hard-disabled in `production` profile**, and `worker.build_from_env()` supplies no production `BoundaryFactory`.

| Severity | Count | Finding IDs |
|---|---:|---|
| P0 | 0 | — |
| P1 | 7 | `SPEC-GAP-R9-001`, `SPEC-GAP-R9-002`, `SPEC-GAP-R9-003`, `SPEC-GAP-R9-004`, `SPEC-GAP-R9-005`, `SPEC-GAP-R9-006`, `SPEC-GAP-R9-007` |
| P2 | 3 | `SPEC-GAP-R9-008`, `SPEC-GAP-R9-009`, `SPEC-GAP-R9-010` |
| P3 | 0 | — |

## Mandatory Focus Check Results (DEV-15..DEV-19, SCIP, ntlint)

### 1. DEV-15 Parallel Patch Tournament (`SPEC-GAP-R9-003`)
- **Status**: `SIMULATION_ONLY` / `INITIALIZED_ONLY` (`DEV-REQ-23`, `PROVISIONAL`).
- **Findings**: `ParallelPatchTournament` (`advanced_factory.py:35-91`) is instantiated in `BoundedWorkScheduler.__init__` (`orchestrator.py:413`) and `AutonomousDevelopmentOrchestrator.__init__` (`orchestrator.py:496`), and wrapped by `execute_patch_tournament()` (`orchestrator.py:685-693`), which has **0 callers** anywhere in production.
- **Checklist Gaps**: No real git worktree creation, no multi-candidate code generation, no real test execution, no independent security review, no winner integration onto current integration HEAD, no post-integration re-test/triple-review, and worktree deletion is only an optional caller callback (`cleanup_worktree=None`). Only in-memory base-SHA matching, security/test boolean filtering, composite score ranking, and all-fail return flags exist.
- **Test Integrity Note**: `backend/tests/test_r1_product_e2e_pg.py:160-206` runs `git worktree add`, writes `calc.py`, runs `pytest`, and deletes the worktree **inside the test harness itself**, passing pre-computed booleans into `ParallelPatchTournament().run()`.

### 2. DEV-16 Cross-Repo Development (`SPEC-GAP-R9-004`)
- **Status**: `LIBRARY_ONLY` / `INITIALIZED_ONLY` (`DEV-REQ-24`, `PROVISIONAL`).
- **Findings**: `CrossRepoCoordinator` (`advanced_factory.py:112-150`) is instantiated with an **empty ACL** (`allowed_repos=frozenset()`) at `orchestrator.py:414,497` and `plan_integration()` has **0 production callers**.
- **Checklist Gaps**: Performs only an in-memory Kahn topological sort + boolean `approved` check. No multi-repo auth/registration, no real multi-repo edits, no cross-repo compatibility test runner, no ordered PR creation/merge execution, and no `PARTIALLY_DELIVERED` recovery or per-repo reconciliation.

### 3. DEV-17 Review Preference Learning (`SPEC-GAP-R9-005`)
- **Status**: `SKELETON_ONLY` / `INITIALIZED_ONLY` (`DEV-REQ-25`, `PROVISIONAL`).
- **Findings**: `ReviewPreferenceLearner` (`advanced_factory.py:170-191`) is instantiated at `orchestrator.py:415,498`. Its sole production reference is `orchestrator.py:600` (`len(getattr(self.review_preferences, "_prefs", ()))`), which **always evaluates to `0`** because `record_preference()` and `active_for_repo()` are never called in production.
- **Checklist Gaps**: Pure in-memory dict (no PostgreSQL persistence), no real review history ingestion, no preference extraction, no human edit/approval workflow, no application to subsequent reviews. Furthermore, its mandatory quality gate check (`advanced_factory.py:178-180`) is a naive English substring check (`skip/disable/bypass <gate>` over 5 strings) that accepts `"ignore P0 security findings on minor PRs"` without error (reproduced on fixed HEAD).

### 4. DEV-18 Cloud Environment Templates (`SPEC-GAP-R9-006`)
- **Status**: `SKELETON_ONLY` / `INITIALIZED_ONLY` (`DEV-REQ-26`, `PROVISIONAL`).
- **Findings**: `CloudEnvironmentTemplateRegistry` (`advanced_factory.py:207-256`) is instantiated at `orchestrator.py:416,499` with **0 production callers**.
- **Checklist Gaps & Confirmed Bug**: Pure in-memory metadata dict — no real environment/container build, no snapshot creation/rebuild, no real build-cache reuse, no actual storage/image GC, and `resolve()`/`revoke_and_gc()` omit `owner_id` ACL checks. **Cross-tenant overwrite defect (`advanced_factory.py:232,241`)**: `tid = f"envtpl-{digest[:12]}"` is not tenant-scoped; when Tenant B registers the same `dependency_lock_bytes` as Tenant A, `self._templates[tid] = tpl` overwrites Tenant A's template, causing Tenant A's `resolve()` to fail with `PermissionError` (reproduced on fixed HEAD).

### 5. DEV-19 Performance Regression Guard & `_apply_perf_guard()` (`SPEC-GAP-R9-001` — CRITICAL CHECK CONFIRMED)
- **Status**: `STUB_OR_NOOP` / `PARTIALLY_WIRED` (`DEV-REQ-27`, `PROVISIONAL`).
- **Confirmed Defect on Fixed HEAD (`64cc9948cdb4f5ebab8084e2358809a7da663ceb`)**:
  1. **Non-existent field (`orchestrator.py:665`)**: `raw_ms = getattr(t, "duration_ms", None)` reads `duration_ms` from `cycle.tests` (`ExecutionEvidence`, `contracts.py:173-190`), which has **no `duration_ms` attribute**. On every real cycle, `measured_ms` is `[]` and line 668 silently returns without calling `perf_guard.evaluate()`.
  2. **Identical baseline & candidate (`orchestrator.py:670-674`)**: Even if `duration_ms` is present, `_apply_perf_guard()` passes the **exact same list** to both parameters:
     ```python
     cmp = perf_guard.evaluate(
         baseline_ms=measured_ms,
         candidate_ms=measured_ms,
         quality_tests_passed=all(t.exit_code == 0 for t in cycle.tests if t.executed),
     )
     ```
     This forces `c_mean - b_mean == 0.0` and `delta_pct == 0.0` unconditionally; regressions can never be detected or blocked.
  3. **Missing phase re-check (`orchestrator.py:622-643`)**: `run_cycle()` does not check whether `_apply_perf_guard()` transitioned `cycle.phase` to `Phase.BLOCKED` before continuing to `prepare_push_preflight`.
  4. **Missing benchmark harness & metrics**: No pre-change vs post-change independent measurement series, no paired identical-condition harness, and no CPU, RAM (RSS), or Output Size metrics.
- **Minimal Reproduction**:
  ```bash
  PYTHONPATH=backend/packages/development/src python3 -c \
    "from aiagent_development.advanced_factory import PerformanceRegressionGuard; g=PerformanceRegressionGuard(); m=[500.0,520.0,510.0]; print(g.evaluate(baseline_ms=m, candidate_ms=m, quality_tests_passed=True))"
  # Output: BenchmarkComparison(passed=True, baseline_mean_ms=510.0, candidate_mean_ms=510.0, delta_pct=0.0, quality_preserved=True, reasons=())
  ```

### 6. SCIP & `ntlint` Real Execution vs Stubs (`SPEC-GAP-R9-007`, `SPEC-GAP-R9-008`)
- **SCIP (`DEV-REQ-21`)**: **Real protobuf/binary implementation, NOT a stub** (`scip_pb2.py`, Linux rlimit-isolated `scip_decode_worker.py`, `scip_navigation.py`, `git_proof.py`, `scip_dispatch.py` `AuthorizedScipExecutor`, `scripts/scip_cell_fixture/` running `scip-python 0.6.8`). However, it has **zero wiring in `gateways/servers.py` or `tool_gateway.py`**, `SnapshotScipVerifier` refuses `production` profile (`scip_validation.py:32,42`), and it is **Python-only** (no TypeScript/Rust indexers or incremental indexing).
- **`ntlint` (`AUD-DEV-001`, `DEFERRED`)**: **Real dry-run & strict JSONL parser implementation, NOT a stub** (`ntlint_report.py:205` `parse_ntlint_jsonl`, `ntlint_dry_run_service.py`, `development_routes.py:426-600`, `servers.py:303-350,490-493,1286-1296`). However, `configured_ntlint_runtime()` refuses `production` (`ntlint_configured_runtime.py:100,787`), full LLM scans (`ntlint_scan_recipe.py` / `ntlint_artifacts.py`) have no API route, and `MultiReviewerRunner` (`orchestrator.py:494`) is never passed an `ntlint_loader`.

## Detailed Findings Table

| ID | Sev | Area | Impl Status | Reachability | Summary |
|---|---|---|---|---|---|
| `SPEC-GAP-R9-001` | P1 | DEV-19 Perf Guard | `STUB_OR_NOOP` | `PARTIALLY_WIRED` | `_apply_perf_guard()` reads non-existent `duration_ms` and passes `baseline_ms=measured_ms, candidate_ms=measured_ms` |
| `SPEC-GAP-R9-002` | P1 | Autonomous Dev Runtime | `PARTIALLY_IMPLEMENTED` | `PRODUCTION_DISABLED` | `DevelopmentCycleRunner` hard-off in production (`worker.py:865`, `model_driver.py:545`); no production `BoundaryFactory` |
| `SPEC-GAP-R9-003` | P1 | DEV-15 Patch Tournament | `SIMULATION_ONLY` | `INITIALIZED_ONLY` | In-memory scorer only; 0 callers for `execute_patch_tournament`; no worktrees, codegen, tests, security review, or integration |
| `SPEC-GAP-R9-004` | P1 | DEV-16 Cross-Repo | `LIBRARY_ONLY` | `INITIALIZED_ONLY` | `CrossRepoCoordinator(allowed_repos=frozenset())` unused; no multi-repo auth/edits/PR DAG/partial-delivery recovery |
| `SPEC-GAP-R9-005` | P1 | DEV-17 Review Prefs | `SKELETON_ONLY` | `INITIALIZED_ONLY` | Unpersisted dict (always 0 prefs logged); no ingestion/approval/application; naive substring gate check bypassed |
| `SPEC-GAP-R9-006` | P1 | DEV-18 Env Templates | `SKELETON_ONLY` | `INITIALIZED_ONLY` | In-memory dict only; no build/snapshot/GC; no `owner_id` ACL; cross-tenant overwrite on `envtpl-{digest[:12]}` |
| `SPEC-GAP-R9-007` | P1 | DEV-13 SCIP | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | Real `scip-python` decoder/executor, but unwired in `servers.py`/`tool_gateway.py`, disabled in production, Python-only |
| `SPEC-GAP-R9-008` | P2 | `ntlint` Test Quality | `PARTIALLY_IMPLEMENTED` | `DEVELOPMENT_ONLY` | Dry-run wired for dev only (refuses production); full LLM scan unexposed and `ntlint_loader` not passed to `MultiReviewerRunner` |
| `SPEC-GAP-R9-009` | P2 | DEV-04/12/14 Modules | `CONCRETE_IMPLEMENTED` | `TEST_ONLY` | `ReproductionLab`, `AdaptiveTestingGate`, `plan_adaptive_tests`, `ExpertAdvisorAdvice`, and `BoundedWorkScheduler` unwired |
| `SPEC-GAP-R9-010` | P2 | DEV-08 Feature Factory | `PARTIALLY_IMPLEMENTED` | `PARTIALLY_WIRED` | No continuous multi-feature campaign loop connecting `CampaignController` to `DevelopmentCycleRunner` / `development_routes.py` |

## Verified Implementations (Product-Reachable)

1. **Project, Cycle, Design/Demo Decision & Integration Receipt API + PostgreSQL Store**: `app.py:3190-3193`, `development_routes.py:393-1540`, `store.py`, `pg_store.py`, `design_demo.py:93`.
2. **PR Dispatch, Reconciliation & PR Guardian via ToolGateway RPC**: `development_routes.py:248-329,1260,1543,1608`, `pr_guardian.py:109,296`, `github_egress.py`.
3. **Autonomous Browser Debugger & Preview Broker Capability Routing**: `development_routes.py:974,1025,1114`, `browser_debugger.py:99,266`, `tool_gateway.py:2673`.
4. **Canonical `DevelopmentWorkflow` & `MultiReviewerRunner` (3-role same-SHA review)**: `workflow.py`, `factory.py:207`, `contracts.py` (PG-tested under non-production profile).
5. **Isolated Git Commit Worker & Confirmed Receipt Recovery (Test Profile)**: `git_commit_worker.py`, `workspace_authority.py`, `git_provider_adapter.py`.
6. **SCIP B1 Protobuf Decoder & `ntlint` 0.1.1 Dry-Run / Strict JSONL Parser (Non-Production)**: `code_intelligence/scip_decode_worker.py`, `scip_navigation.py`, `ntlint_report.py:205`, `ntlint_dry_run_service.py`.
