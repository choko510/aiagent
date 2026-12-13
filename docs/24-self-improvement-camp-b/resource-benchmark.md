# CAMP-B Resource Benchmark (`core-2g` Self-Host Profile)

Updated: `2026-12-13T09:39:20Z` (R16 Closure)

## Packaging & Container Footprint (`R16-01 / B-01`)
- Shared middleware contracts (`MiddlewarePhase`, `MiddlewareContext`, `MiddlewareDecision`) extracted to `aiagent_domain.middleware_contract`.
- Production `api` container has **zero** dependency on `aiagent_runtime`; verified via `Clean Self-hosting Docker Smoke` and `Build & Entrypoint-Verify All 8 Images`.
- **0 new resident services**, **0 new ML models**, **0 new third-party dependencies**.

## Runtime Overhead & Learning-Disabled Guarantee (`R16-03 / R16-04 / R16-07`)
- **Extra LLM Calls when learning disabled**: `0` (verified in `test_r16_03_08` and `test_r16_07`).
- **Hook Dispatch Latency (p95)**: `< 50 ms` across 20 sequential invocations on PG15 (`test_r13_02`).
- **Bounded Memory Structures**:
  - `RuntimeWorker._run_learning_pins`: bounded `OrderedDict` (max `2048` entries, popped on run exit).
  - `ManagedRuntimeHookExtension._seen_events`: bounded `OrderedDict` LRU (max `4096` entries).
- **Docker `core-2g` Profile**: Validated via `Docker Compose, Seccomp & Installer Validation`, `Docker ASR Product E2E`, and `Universal Connectivity & core-2g Benchmark`.


## R17 Resource & Budget Closure
- `core-2g` budget preserved: 0 new resident services, 0 new models, 0 new package dependencies (`pyproject.toml`, `docker-compose*`, Dockerfiles untouched).
- Learning-disabled execution path verified at **0 extra LLM calls** (procedural `memory_extract` outbox enqueue strictly gated on `capture_enabled AND managed_mem0_extraction_enabled`; payload policy downgrade rejected with 0 LLM calls).
- Evaluation cost attribution cleanly separates `fixture_cost_micro_usd` from `llm_cost_micro_usd`.
