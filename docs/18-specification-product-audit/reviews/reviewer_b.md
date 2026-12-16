# Independent Reviewer B (R14) — Finding Validation & Reproduction Report

- **Reviewer ID:** `reviewer-b`
- **Audited Commit:** `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope:** Primary Reviewer for **R5, R6, R8, R9** (`39` findings); Secondary Independent Reviewer for **R3, R4, R7 P0/P1** (`19` findings). Total reviewed: **`58`**.

## 1. Verdict Summary

| Verdict | Count | Findings |
| --- | ---: | --- |
| `CONFIRMED` | 50 | `SPEC-GAP-0034`, `SPEC-GAP-0035`, `SPEC-GAP-0037`, `SPEC-GAP-0038`, `SPEC-GAP-0039`, `SPEC-GAP-0040`, `SPEC-GAP-0041`, `SPEC-GAP-0042`, `SPEC-GAP-0043`, `SPEC-GAP-0044`, `SPEC-GAP-0045`, `SPEC-GAP-0046` (+38 more) |
| `MODIFIED_SEVERITY` | 6 | `SPEC-GAP-0036`, `SPEC-GAP-0075`, `SPEC-GAP-0076`, `SPEC-GAP-0077`, `SPEC-GAP-0079`, `SPEC-GAP-0059` |
| `RECLASSIFIED_IN_OPEN_PR` | 2 | `SPEC-GAP-0053`, `SPEC-GAP-0058` |

## 2. Safe Local Reproductions (`evidence/repro_reviewer_b.json`)

| Finding | Status | Reproduced Evidence |
| --- | --- | --- |
| `SPEC-GAP-0073` | `REPRODUCED_CONFIRMED` | `ExecutionEvidence` (`contracts.py`) has no `duration_ms` field; `_apply_perf_guard` (`orchestrator.py:671-672`) passes identical `measured_ms` to both `baseline_ms` and `candidate_ms` -> `passed=True, delta_pct=0.0%` (whereas 3x regression fails at `delta_pct=200.0%`). |
| `SPEC-GAP-0065` | `REPRODUCED_CONFIRMED` | `ArtifactGenerationService.generate` (`service.py:278-281`) passes `pages=['pptx']` with `repair_fn=None` and discards `_repaired_pages`; `inspect_and_repair_artifact(pages=['pptx'])` trivially returns `passed=True, issues=(), repair_rounds_used=0`. |
| `SPEC-GAP-0034` | `REPRODUCED_CONFIRMED` | `executors.py:341` falls back to `MockSearchExecutor()` when `AIAGENT_SEARCH_URL` is unset; `0` Compose files wire `AIAGENT_SEARCH_URL`. |
| `SPEC-GAP-0047` | `REPRODUCED_CONFIRMED` | `adapters.py:1046` declares `amazon_keepa` with `/product` only; `credentials.py:120` (`SecretMaterial.egress_headers`) injects HTTP headers only with zero `?key=` query-param support. |
| `SPEC-GAP-0050` | `REPRODUCED_CONFIRMED` | `adapters.py:1132` hardcodes `origin='https://test.api.amadeus.com'` sandbox URL and omits city/geo lookup & fee/parking/cancellation normalization. |
| `SPEC-GAP-0078` | `REPRODUCED_CONFIRMED` | `CloudEnvironmentTemplateRegistry.register` (`advanced_factory.py:223-248`) hashes `dependency_lock_bytes` without `tenant_id`; Tenant B registering identical lock bytes gets identical `tid='envtpl-764ab607b648'` and overwrites Tenant A so `resolve(tenant-A, tid)` raises `PermissionError`. |

## 3. Non-Confirming Verdicts (Reclassifications & Severity Adjustments)

- **`SPEC-GAP-0036` (PRIMARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed unwired in production tasks, but directly overlaps with R4 SPEC-GAP-0029 (which also documents the PG helper allowlist/RunSessionFence security bypass). Downgraded to P2 here to avoid double-counting as two independent P1s while keeping SPEC-GAP-0029 at P1.
- **`SPEC-GAP-0053` (PRIMARY) -> `RECLASSIFIED_IN_OPEN_PR` (`P2`):** Absent on main HEAD 64cc9948, but actively implemented in Open PR #172 (integration/x-connector-v2) and spec is explicitly PROVISIONAL. Reclassified to RECLASSIFIED_IN_OPEN_PR / P2.
- **`SPEC-GAP-0075` (PRIMARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed initialized-only/simulation-only, but DEV-15 is explicitly a Draft/PROVISIONAL opt-in extension in advanced-software-factory.md. Downgraded from P1 to P2 so P1 reflects ACTIVE_REQUIRED blockers or concrete security/silent-noop bugs.
- **`SPEC-GAP-0076` (PRIMARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed initialized-only with empty ACL (fail-closed), but DEV-16 is explicitly Draft/PROVISIONAL. Downgraded from P1 to P2.
- **`SPEC-GAP-0077` (PRIMARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed initialized-only and unpersisted, but DEV-17 is explicitly Draft/PROVISIONAL. Downgraded from P1 to P2.
- **`SPEC-GAP-0079` (PRIMARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed unwired and Python-only, but SCIP Code Intelligence is PROVISIONAL and fail-closed in production. Downgraded from P1 to P2.
- **`SPEC-GAP-0058` (SECONDARY) -> `RECLASSIFIED_IN_OPEN_PR` (`P2`):** X event monitoring is actively implemented in Open PR #172 (integration/x-connector-v2) and overlaps with R6 SPEC-GAP-0053. Reclassified to RECLASSIFIED_IN_OPEN_PR / P2 pending PR #172 merge.
- **`SPEC-GAP-0059` (SECONDARY) -> `MODIFIED_SEVERITY` (`P2`):** Confirmed EventWorkerSupervisor.connector_pollers is always {} on main and GmailReadClient is Protocol-only, BUT Gmail polling is explicitly LATER (DEFERRED) per EDA-018 (matching R6 SPEC-GAP-0051). Downgraded from P1 to P2 to resolve the R6/R7 spec-status contradiction.

## 4. Full Review Ledger

| Finding | Role | Verdict | Rec. Severity | Confidence | Rationale |
| --- | --- | --- | --- | --- | --- |
| `SPEC-GAP-0034` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: executors.py:341 unconditionally falls back to MockSearchExecutor() when AIAGENT_SEARCH_URL is unset, and no Compose fi |
| `SPEC-GAP-0035` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0036` | PRIMARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed unwired in production tasks, but directly overlaps with R4 SPEC-GAP-0029 (which also documents the PG helper allowlist/RunSessionF |
| `SPEC-GAP-0037` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / PRODUCTION_DIS |
| `SPEC-GAP-0038` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0039` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / PRODUCTION_DIS |
| `SPEC-GAP-0040` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCT_REACH |
| `SPEC-GAP-0041` | PRIMARY | `CONFIRMED` | **P3** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SKELETON_ONLY / INITIALIZED_ONLY with |
| `SPEC-GAP-0042` | PRIMARY | `CONFIRMED` | **P3** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports STUB_OR_NOOP / INITIALIZED_ONLY with  |
| `SPEC-GAP-0043` | PRIMARY | `CONFIRMED` | **P3** | `CONFIRMED` | Confirmed R5 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports REPLACED_EQUIVALENT / INITIALIZED_ONL |
| `SPEC-GAP-0044` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / PRODUCTION_DIS |
| `SPEC-GAP-0045` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0046` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0047` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: SecretMaterial.egress_headers() injects HTTP headers only (no ?key= query-param injection required by Keepa API), and m |
| `SPEC-GAP-0048` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SPEC_ONLY / UNREACHABLE with no hidde |
| `SPEC-GAP-0049` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SPEC_ONLY / UNREACHABLE with no hidde |
| `SPEC-GAP-0050` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: hotel_research manifest hardcodes origin='https://test.api.amadeus.com' with non-existent authorize URL and omits city/ |
| `SPEC-GAP-0051` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Accurately classified as DEFERRED / P2 per EDA-018 ('LATER: approved Gmail/Webhook provider adapter'). R7 SPEC-GAP-0059 contradicts this and |
| `SPEC-GAP-0052` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0053` | PRIMARY | `RECLASSIFIED_IN_OPEN_PR` | **P2** | `CONFIRMED` | Absent on main HEAD 64cc9948, but actively implemented in Open PR #172 (integration/x-connector-v2) and spec is explicitly PROVISIONAL. Recl |
| `SPEC-GAP-0054` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R6 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / PRODUCTION_DIS |
| `SPEC-GAP-0065` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: ArtifactGenerationService.generate passes ['pptx'] (format string) instead of rendered pages, omits repair_fn, discards |
| `SPEC-GAP-0066` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCTION_DI |
| `SPEC-GAP-0067` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCT_REACH |
| `SPEC-GAP-0068` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0069` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0070` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCTION_CO |
| `SPEC-GAP-0071` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCT_REACH |
| `SPEC-GAP-0072` | PRIMARY | `CONFIRMED` | **P3** | `CONFIRMED` | Confirmed R8 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports LIBRARY_ONLY / INITIALIZED_ONLY with  |
| `SPEC-GAP-0073` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: ExecutionEvidence has no duration_ms field, and _apply_perf_guard passes identical measured_ms to both baseline_ms and  |
| `SPEC-GAP-0074` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R9 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PRODUCTION_DI |
| `SPEC-GAP-0075` | PRIMARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed initialized-only/simulation-only, but DEV-15 is explicitly a Draft/PROVISIONAL opt-in extension in advanced-software-factory.md. D |
| `SPEC-GAP-0076` | PRIMARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed initialized-only with empty ACL (fail-closed), but DEV-16 is explicitly Draft/PROVISIONAL. Downgraded from P1 to P2. |
| `SPEC-GAP-0077` | PRIMARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed initialized-only and unpersisted, but DEV-17 is explicitly Draft/PROVISIONAL. Downgraded from P1 to P2. |
| `SPEC-GAP-0078` | PRIMARY | `CONFIRMED` | **P1** | `CONFIRMED` | Reproduced directly: tenant-A and tenant-B registering identical dependency_lock_bytes receive identical tid ('envtpl-764ab607b648'), and te |
| `SPEC-GAP-0079` | PRIMARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed unwired and Python-only, but SCIP Code Intelligence is PROVISIONAL and fail-closed in production. Downgraded from P1 to P2. |
| `SPEC-GAP-0080` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R9 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / DEVELOPMENT_O |
| `SPEC-GAP-0081` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R9 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / TEST_ONLY with |
| `SPEC-GAP-0082` | PRIMARY | `CONFIRMED` | **P2** | `CONFIRMED` | Confirmed R9 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0013` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R3 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports LIBRARY_ONLY / INITIALIZED_ONLY with  |
| `SPEC-GAP-0014` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R3 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports LIBRARY_ONLY / INITIALIZED_ONLY with  |
| `SPEC-GAP-0015` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R3 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0016` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R3 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / INITIALIZED_O |
| `SPEC-GAP-0017` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R3 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports LIBRARY_ONLY / INITIALIZED_ONLY with  |
| `SPEC-GAP-0023` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SKELETON_ONLY / INITIALIZED_ONLY with |
| `SPEC-GAP-0024` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports STUB_OR_NOOP / TEST_ONLY with no hidd |
| `SPEC-GAP-0025` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SKELETON_ONLY / TEST_ONLY with no hid |
| `SPEC-GAP-0026` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SKELETON_ONLY / INITIALIZED_ONLY with |
| `SPEC-GAP-0027` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SKELETON_ONLY / UNREACHABLE with no h |
| `SPEC-GAP-0028` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports SPEC_ONLY / UNREACHABLE with no hidde |
| `SPEC-GAP-0029` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R4 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / INITIALIZED_O |
| `SPEC-GAP-0055` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R7 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0056` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R7 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
| `SPEC-GAP-0057` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R7 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports CONCRETE_IMPLEMENTED / PRODUCTION_DIS |
| `SPEC-GAP-0058` | SECONDARY | `RECLASSIFIED_IN_OPEN_PR` | **P2** | `CONFIRMED` | X event monitoring is actively implemented in Open PR #172 (integration/x-connector-v2) and overlaps with R6 SPEC-GAP-0053. Reclassified to  |
| `SPEC-GAP-0059` | SECONDARY | `MODIFIED_SEVERITY` | **P2** | `CONFIRMED` | Confirmed EventWorkerSupervisor.connector_pollers is always {} on main and GmailReadClient is Protocol-only, BUT Gmail polling is explicitly |
| `SPEC-GAP-0060` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R7 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports LIBRARY_ONLY / PARTIALLY_WIRED with n |
| `SPEC-GAP-0061` | SECONDARY | `CONFIRMED` | **P1** | `CONFIRMED` | Confirmed R7 finding against commit 64cc9948cdb4f5ebab8084e2358809a7da663ceb: code inspection supports PARTIALLY_IMPLEMENTED / PARTIALLY_WIR |
