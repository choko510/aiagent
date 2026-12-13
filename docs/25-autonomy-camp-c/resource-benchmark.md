# CAMP-C Resource Benchmark (`core-2g` Self-Hosted Profile)

- **Branch**: `integration/autonomous-discovery-persistent-goals-closure`
- **Base Main SHA**: `f7918f5f21ed9430e8892f77b889916c1a81e276`
- **Measurement Date**: `2026-12-13` (UTC)
- **Environment**: Linux x86_64 sandbox, Python 3.13.18 (`backend/.venv`), dedicated PostgreSQL 15.20 (`127.0.0.1:5439`, schema v75, `aiagent_relay` production service role).

## 1. Benchmark Methodology

1. Provisioned a fresh tenant/owner/workspace and seeded **10 active Persistent Goals** (`timezone_id = "Asia/Tokyo"`, `budget_micro_usd = 500_000`) with steady-state `last_state_fingerprint`.
2. Executed **100 consecutive unchanged heartbeat ticks** (`evaluate_due_goals_tx`, batch=50) across all 10 goals (**1,000 total goal evaluations**), measuring per-tick wall-clock latency, LLM call count, and dispatched task count.
3. Executed **20 consecutive Relay housekeeping ticks** (`_tick_camp_c_housekeeping`: `reconcile_quota_wait_campaigns`, `dispatch_pending_campaigns`, `reconcile_orphaned_campaign_tasks`, `flush_due_digests_to_outbox`).
4. Recorded `ru_maxrss` before/after and total process CPU time (`time.process_time()`).

## 2. Measured Results

| Metric | Measured Value | Target / Budget (`core-2g`) | Status |
|---|---|---|---|
| Active Goals Evaluated per Tick | 10 | Bounded batch (`<= 50`) | PASS |
| Unchanged Heartbeat Ticks | 100 (1,000 goal evaluations) | 100 unchanged ticks | PASS |
| Idle LLM Calls | **0** | **0** (LLM-free heartbeat) | PASS |
| Idle Tasks Dispatched | **0** | **0** | PASS |
| Heartbeat Tick Latency (p50) | **8.80 ms** | `< 100 ms` | PASS |
| Heartbeat Tick Latency (p95) | **10.18 ms** | `< 250 ms` | PASS |
| Heartbeat Tick Latency (max) | **11.26 ms** | `< 500 ms` | PASS |
| Relay Housekeeping Latency (p50) | **0.92 ms** | `< 100 ms` | PASS |
| Relay Housekeeping Latency (p95) | **1.47 ms** | `< 250 ms` | PASS |
| Process RSS (before -> after) | **51.88 MB -> 59.70 MB** (+7.82 MB) | `core-2g` compatible | PASS |
| Total CPU Time (1,000 evals + 20 ticks) | **0.316 s** | Low-spec self-hosted friendly | PASS |

## 3. Architectural Guarantees Preserved

- **No extra resident daemons**: Heartbeat runs inside the existing `aiagent_core.scheduler` loop; Endless Run Cycle 2+ dispatch, `QUOTA_WAIT` resume, and Digest Flush run inside the existing `aiagent_core.relay_main` loop with bounded batch sizes (`batch=25..50`).
- **On-demand LLM/Tool execution**: Unchanged heartbeat ticks execute purely deterministic SQL + SHA-256 fingerprint checks (`0` LLM calls, `0` HTTP fetches, `0` task insertions).
- **No React / extra frontend runtime**: Client autonomy controls live in native Rust crates (`client-transport`, `client-view-model`) with `goal_kind = "one_shot"` default.
