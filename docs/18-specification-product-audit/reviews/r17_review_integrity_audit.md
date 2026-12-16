# R17-05 — Independent Review Integrity & P0 `SPEC-GAP-0107` Deep Verification

- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope**: Programmatic cross-verification of all 116 findings in `findings.json` vs `review-results.json` and `reviews/reviewer_{a,b,c}.json`, plus exhaustive source verification of P0 `SPEC-GAP-0107`.

## 1. Review Integrity Verification Results

| Check | Result | Details |
|---|---|---|
| Findings reviewed | **PASS (116/116)** | 0 unreviewed findings; 184 total review records (`reviewer-a`: 57, `reviewer-b`: 58, `reviewer-c`: 69) match `review-results.json` exactly |
| `reviewer_id` matching | **PASS (0 mismatches)** | Every `reviewer_id` in `findings.json` has a matching record in `review-results.json` |
| Duplicate reviewer IDs | **PASS (0 duplicates)** | Zero duplicate reviewer IDs per finding in both ledgers |
| Self-review independence | **PASS (0 violations)** | `reviewer-a` (R9 author) reviewed 0 R9 findings; strict cross-round separation across all 3 reviewers |
| P0/P1 dual-review rule | **PASS (0 violations)** | 100% of P0 and P1 findings have >= 2 independent reviewers |
| Verdict reflection (`DOWNGRADED_TO_EXPERIMENTAL`, `RECLASSIFIED_IN_OPEN_PR`) | **PASS (0 discrepancies)** | All experimental downgrades and Open PR #172 reclassifications are accurately reflected in `specification_status` / `branch_status` |
| Counterevidence preservation | **PASS (0 failures)** | All findings with reviewer `counterevidence_checked` preserve counterevidence in `findings.json` |
| Reviewer severity splits | **6 splits (consistent primary policy)** | All 6 splits followed the PRIMARY reviewer's severity (see table below; note P0-vs-P2 split on `SPEC-GAP-0103`) |
| Controlled enum conformance | **DISCREPANCY (30 findings)** | 30 findings from R2 (11), R11 (9), and R12 (10) retain non-canonical enum strings from domain audits |

### Reviewer Severity Splits (6 Findings — All Resolved to Primary Reviewer)

| Finding ID | Round | Primary | Secondary | Final in `findings.json` | Note |
|---|---|---|---|---|---|
| `SPEC-GAP-0036` | R5 | reviewer-b (P2) | reviewer-c (P1) | **P2** | Followed primary |
| `SPEC-GAP-0058` | R7 | reviewer-a (P1) | reviewer-b (P2) | **P1** | Followed primary |
| `SPEC-GAP-0059` | R7 | reviewer-a (P1) | reviewer-b (P2) | **P1** | Followed primary |
| `SPEC-GAP-0078` | R9 | reviewer-b (P1) | reviewer-c (P2) | **P1** | Followed primary |
| `SPEC-GAP-0086` | R10 | reviewer-c (P2) | reviewer-a (P1) | **P2** | Followed primary |
| `SPEC-GAP-0103` | R12 | reviewer-c (P2) | reviewer-a (P0) | **P2** | P0-vs-P2 split (Reviewer C REPRO-C-02 falsified prod impact) |

### Non-Canonical Enum & `recommended_spec_status` Discrepancies (30 Findings)

- **R2 (11 findings)**: Uses `STUB_OR_MOCK` (canonical: `STUB_OR_NOOP`), `NOT_IMPLEMENTED` (`SPEC_ONLY`), `PARTIAL` (`PARTIALLY_IMPLEMENTED`), `GATED_OFF` (`PRODUCTION_DISABLED`), `REACHABLE_FAILS_IN_CONTAINER`, `NOT_VERIFIED` (`NOT_TESTED`).
- **R11 (9 findings)**: Uses `IMPLEMENTED_DEV_ONLY`, `UNREACHABLE_FROM_RUNTIME`, `UNREACHABLE_FROM_WSS_GATEWAY`, `MISSING_PACKAGING_WIRING`, `UNREACHABLE_IN_PROD_COMPOSE`, `UNIT_TEST_ONLY`, `INTEGRATION_TESTED_NON_PROD`.
- **R12 (10 findings, including P0 `SPEC-GAP-0107`)**: Uses `specification_status: "MUST"` (canonical: `ACTIVE_REQUIRED`, despite Reviewer A recommending `ACTIVE_REQUIRED` on `SPEC-GAP-0103` and `SPEC-GAP-0107`), `verification_status: "CONFIRMED"`, and `branch_status: "PRESENT_ON_HEAD"` (canonical: `ON_MAIN`).

## 2. Deep Verification of P0 `SPEC-GAP-0107` (`AIAGENT_FAULT -> os._exit(137)`)

**Verdict: `CONFIRMED_P0`** — Zero production guards exist anywhere in `backend/` or `deploy/`.

### All 4 Unguarded `AIAGENT_FAULT` Definitions & 13 Live Kill Points

| Daemon | Definition (`file:lines`) | Symbol | Live Call Sites (`file:line` — fault point) |
|---|---|---|---|
| `outbox-relay` | `backend/packages/core/src/aiagent_core/relay.py:28-30` | `_fault` | `relay.py:93` (`relay_after_claim`), `relay.py:102` (`relay_after_publish`) |
| `model-gateway` | `backend/packages/gateways/src/aiagent_gateways/model_gateway.py:184-186` | `fault` | `model_gateway.py:1030` (`model_after_response`), `1464` (`context_after_admit`), `1467` (`context_after_provider`) |
| `tool-gateway` | `backend/packages/gateways/src/aiagent_gateways/tool_gateway.py:89-91` | `fault` | `tool_gateway.py:2285` (`gateway_before_send`), `2312` (`gateway_after_send`) |
| `runtime-worker` | `backend/packages/runtime/src/aiagent_runtime/agent.py:81-84` | `fault` | `agent.py:204` (`runtime_after_model`), `334` (`after_tool_ack:{name}`), `adapter.py:501` (`before_segment_return`), `worker.py:223` (`worker_after_claim`), `306` (`worker_before_ack`), `773` (`worker_before_finish`) |

### Non-Fault `os._exit` Occurrences (Verified Benign)
- `docker_attestation.py:1174,1304,1483` (embedded helper script strings).
- `sandbox/supervisor.py:66..148,613..656` (forked sandbox child launcher & fail-closed namespace/seccomp child exit).
- `sandbox/tests/fixtures/serve_git_worker.py:22` (test fixture only).

### Trigger, Blast Radius & P0 Justification
- **Trigger**: Any inherited container/orchestrator/process environment setting `AIAGENT_FAULT` to any of the 13 fault names immediately calls `os._exit(137)` even under `AIAGENT_PROFILE=production`. Neither `config.py` nor `deploy/compose/compose.yaml` strips or rejects `AIAGENT_FAULT`.
- **Blast Radius**: Ungraceful SIGKILL-equivalent termination of all 4 core backend daemons across all tenants served by the process, bypassing `finally` blocks, DB pool teardown, lease release, and in-flight side-effect reconciliation (e.g., stranding `tool_gateway` intents in `SENDING`/`UNKNOWN` at `gateway_after_send`).
- **Remediation**: Guard all four `fault()`/`_fault()` helpers to no-op unless `config.profile() == "test"`, and fail startup in `config.py` if `AIAGENT_FAULT` is set under `AIAGENT_PROFILE=production`.
