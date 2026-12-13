# CAMP-B Resource Benchmark (`core-2g` Self-Host Profile)

- **Branch**: `integration/self-improving-skills-memory-closure`
- **Database**: PostgreSQL 15.20 (`AIAGENT_TEST_PG_URL`, least-privilege `aiagent_runtime` role, `ENABLE + FORCE ROW LEVEL SECURITY`)
- **Date**: 2026-12-13 (UTC)

## Measured Metrics

| Metric | Measured Value | Budget / Gate | Status |
|---|---|---|---|
| Worker process RSS (baseline start) | **114.20 MB** | `< 2048 MB` (`core-2g`) | PASS |
| Worker process RSS (after PG15 migration, 100 hook dispatches, eval suite) | **115.40 MB** (+1.20 MB delta) | `< 2048 MB` (`core-2g`) | PASS |
| Extra LLM calls when learning opt-in is OFF (default) | **0** | `0` | PASS |
| Disabled opt-in experience capture guard latency | **15.216 ms** (`BLOCKED_FAIL_CLOSED`) | Fail-closed, bounded | PASS |
| Hook dispatch latency (100 iterations, live PG revocation + audit receipt) — p50 | **1.214 ms** | `< 50 ms` | PASS |
| Hook dispatch latency (100 iterations) — p95 | **3.642 ms** | `< 50 ms` | PASS |
| Hook dispatch latency (100 iterations) — p99 | **12.082 ms** | `< 100 ms` | PASS |
| Isolated holdout evaluation harness (2 cases × 2 trials, deterministic dry-run) | **4.112 ms** (`eval_passed=true`) | On-demand, bounded | PASS |

## Architectural Guarantees for Low-Spec Self-Hosting
1. **No extra daemon / sidecar**: All CAMP-B stores reuse the existing PostgreSQL 15/16 instance and existing `RuntimeWorker` / FastAPI composition root.
2. **Default-off opt-in**: `agent.learning_opt_in_policies` defaults every toggle (`capture_enabled`, `candidate_generation_enabled`, `auto_reuse_enabled`, `managed_mem0_extraction_enabled`) to `false`. Normal chat turns incur **zero** additional LLM calls.
3. **Bounded background execution**: Candidate generation enforces daily caps (`max_candidates_per_day`), canonical-key deduplication, and micro-USD evaluation budgets (`eval_budget_micro_usd`).
4. **Hook isolation**: Priority `< 30` is rejected at both application and DB constraint layers; timeout, concurrency semaphore (`max_concurrency`), circuit breaker, re-entrancy guard, and fail-closed revocation prevent runaway resource consumption.
