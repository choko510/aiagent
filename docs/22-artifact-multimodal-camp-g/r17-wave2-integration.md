# CAMP-G / R17-07 — Wave 2 Integration & Migration Readiness

Generated: `2026-12-12T14:29:00Z`  
Base `origin/main`: `83bcb6420d5cf6aa627fcfc6d658b2879f32feff` (highest merged migration: `0071_camp_k2_privacy_lifecycle`)

## 1. Open PR Landscape & Migration Collision Matrix

All three Wave 2 product-closure Draft PRs currently branch off `main @ 83bcb6420d5cf6aa627fcfc6d658b2879f32feff` and claim migration `0072`:

| PR | Camp | Branch | Current Migration | Schema Scope |
|---|---|---|---|---|
| **#184** | CAMP-A | `integration/agent-runtime-product-closure` | `0072_camp_a_agent_runtime_closure` | Agent runtime / Model Router / parent-child budget |
| **#183** | CAMP-D | `integration/web-browser-engine-product-closure` | `0072_camp_d_durable_takeover_authority` | Durable browser takeover authority |
| **#182** | CAMP-G (this PR) | `integration/artifact-multimodal-product-closure` | `0072_camp_g_canonical_evidence` | Canonical observations/evidence, projection ledger, durable vision consent & job bindings, `background_cost_reservations` vision columns |
| **#181** | Perf | `perf/frontend-render-memory-opt` | None | Frontend rendering / heap optimization |
| **#174** | Audit | `audit/spec-to-product-exhaustive` | None | Canonical audit baseline (`8dacdc11a69049af098524333dccd3bba6a4b715`) |

## 2. Recommended Wave 2 Merge & Renumbering Order

Because `origin/main` is still at `0071_camp_k2_privacy_lifecycle`, PR `#182` keeps `0072_camp_g_canonical_evidence` so its standalone CI runs cleanly against `main`. When the Owner sequences Wave 2 merges:

1. **First merged PR** keeps `0072_*` without renumbering.
2. **Second merged PR** rebases onto updated `main` and renames its migration pair to `0073_*` (updating only its own up/down SQL filenames and migration tests; never editing `0001..0072`).
3. **Third merged PR** rebases onto updated `main` and renames its migration pair to `0074_*`.

## 3. Cross-Camp Contract Alignment

- **CAMP-A (`#184`) ↔ CAMP-G (`#182`)**:
  - **Model Gateway RPC**: CAMP-G adds `model.vision_attest` and `model.vision_invoke` directly on the canonical `ModelGateway` / `build_model_server` RPC server (`allowed_services={"api", "runtime"}`) with zero conflict against CAMP-A's text/tool Model Router routes.
  - **Parent / Child Budget Ledger**: `PostgresVisionBudgetLedger` reuses `agent.background_cost_reservations` (`purpose='vision_fallback'`) and `agent.cost_usage_records` (`metering_kind_code='vision_fallback'`), honoring `run_id` and `parent_run_budget_micro_usd` atomically.
  - **Canonical Evidence Export**: `CanonicalEvidenceStore.export_for_verifier()` requires `EvidenceAuthorityScope` (`caller_role="camp_a_result_verifier"`) in production and enforces `TRUSTED_VERIFIER_AUTHORITIES` (`camp_a:result_verifier`).
- **CAMP-K (`0071`) ↔ CAMP-G (`#182`)**:
  - Privacy lifecycle (`privacy_lifecycle` / `admin_retention_worker`) integrates directly with `CanonicalEvidenceStore` AES-256-GCM key rotation, authorized DSAR decryption, and legal-hold / erasure protection.
- **Zero File Conflicts with `#181` and `#183`**:
  - `#181` touches frontend rendering only; `#183` touches web-browser takeover authority only. No overlapping backend files except migration sequence number `0072`.

## 4. CI Skipped-Job Classification (PR #182 Baseline: 37 PASS / 0 FAIL / 0 PENDING / 7 SKIPPED)

| Classification | Count | Jobs |
|---|---:|---|
| **Opt-in `workflow_dispatch` only** | 4 | `Gated Live X Canary (Opt-In Only)`, `R12-06 60-Minute Integrated Soak Test (Opt-in / Dispatch)`, `Windows Release Build & Unified Unsigned Packaging (Opt-in / Dispatch)`, `iOS C-FFI Check & Unsigned XCFramework / Simulator Build (Opt-in / Dispatch)` |
| **Non-PR branch/tag only** | 1 | `Rust egui Windows release & unified packaging smoke` |
| **Path-gated conditional jobs** | 2 | `Real User-Facing Installer E2E (R2-05)`, `Real Full-Stack Docker Compose Mixed-Workload Benchmark (R1-07 / R2-06)` |
