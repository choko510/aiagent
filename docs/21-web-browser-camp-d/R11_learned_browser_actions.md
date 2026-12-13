# CAMP-D R11 — Learned Browser Actions (Recording, Validated Replay & DOM Drift Fallback)

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Branch**: `integration/web-browser-engine-product-closure`
- **Target Findings**: `SPEC-GAP-0036`, `LBA-001..014`, `SC-13`
- **Date**: `2026-12-12`

## 1. Scope Boundary (CAMP-B vs. CAMP-D)

| Responsibility | Owner | Files / Contracts |
|---|---|---|
| Generic skill self-improvement, experience extraction, candidate skill governance & rollback | **CAMP-B** | `aiagent_skills.registry`, `SelfImprovingSkillEngine` (untouched by CAMP-D) |
| Browser Learned Action recording, sanitization, PostgreSQL persistence, live re-authorization, DOM drift detection & safe fallback product wiring | **CAMP-D** | `aiagent_browser/learned_actions.py`, `aiagent_browser/service.py`, `aiagent_gateways/browser_executor.py`, `agent.learned_browser_actions` (existing migration `0058`) |
| Network Egress / SSRF Policy, Lease Fencing & Approval Records | **Core / Sentinel / Gateway** | `aiagent_sentinel.netpolicy`, `agent.approval_records`, `PostgresFencePort` |

CAMP-D strictly owns the **Browser Learned Action** product wiring and does not overlap with CAMP-B's generic skill self-improvement pipeline.

## 2. Recording, Sanitization & Versioning (`LBA-001`, `LBA-002`)

Implemented in `backend/packages/browser/src/aiagent_browser/learned_actions.py`:

- **`LearnedActionRecord`**: Captures `action_id`, `tenant_id`, `owner_id`, `workspace_id`, `origin`, `intent`, sanitized `steps`, `preconditions` (`origin`, `url_path_pattern`, `required_selectors`, `required_landmarks`), `postconditions` (`expected_url_prefix`, `required_text_substrings`, `forbidden_text_substrings`, `required_selectors`), primary `selector`, structural SHA-256 `dom_fingerprint` and `aria_fingerprint`, monotonic `version`, `side_effect_class`, `requires_approval`, `created_at`, `updated_at`, and optional `expires_at`.
- **Secret & PII Sanitization (`sanitize_step_params`, `sanitize_and_validate_step`)**:
  - Strips sensitive parameter keys (`password`, `passwd`, `secret`, `token`, `cookie`, `authorization`, `api_key`, `csrf`, `otp`, `cvv`, `card_number`, `ssn`, `storage_state`, etc.).
  - Redacts Bearer/JWT/API tokens, session cookies, email addresses, SSNs, and payment card numbers from recorded string values (`[REDACTED]`).
  - Rejects recording steps targeting sensitive selectors (`input[type="password"]`, password/OTP/CVV/SSN inputs) with `RecipeError`.
- **`FORBIDDEN_REPLAY_ACTIONS` & Side-Effect Classification**:
  - Destructive, financial, auth, and external-commit actions (`purchase`, `checkout`, `book`, `reserve`, `post`, `submit`, `send`, `login`, `authenticate`, `grant_permission`, `delete`, `payment`, `transfer`, `wire`, `publish`, `close_account`, `change_password`) and clicks escalating to `ActionSideEffectClass.EXTERNAL_COMMIT` are blocked from auto-replay by default (`RecipeError`).
  - When explicitly recorded with `allow_approval_gated=True`, they are tagged `side_effect_class="external_commit"` and `requires_approval=True` and can never execute without fresh live approval.

## 3. PostgreSQL Persistence & Audit-Gap Closure (`LBA-003`)

Persists to the existing `agent.learned_browser_actions` table (created in migration `0058_r6_memory_and_c_closure.up.sql`, RLS-enforced — **no new DB migration required**):

- **`BrowserSessionService.save_learned_action_pg`**: Now enforces `validate_and_sanitize_steps` (closing the audit gap where `FORBIDDEN_REPLAY_ACTIONS` and secret sanitization were previously bypassed), computes monotonic `version`, and serializes record metadata cleanly inside the `steps_json` JSON array while preserving exact step array length.
- **`BrowserSessionService.load_learned_actions_pg`**: Reloads active, non-expired learned actions from `agent.learned_browser_actions` into `LearnedBrowserActionEngine`, surviving full service/executor restarts.
- **`BrowserSessionService.replay_learned_action_pg`**: Enforces expiry, DOM fingerprint drift (`DOM_DRIFT_FALLBACK`), `FORBIDDEN_REPLAY_ACTIONS` / approval gating (`REPLAY_AUTHORIZATION_DENIED`), per-step Gateway re-authorization (`authorize_step`), optional step execution (`execute_step`), and postcondition checks (`POSTCONDITION_FAILED`).

## 4. Mandatory Pre-Replay Re-Authorization, Drift Detection & Safe Fallback (`LBA-004..007`)

Wired across `LearnedBrowserActionEngine.replay_action`, `BrowserSessionService.replay_learned_action`, and `BrowserSessionExecutor.replay_learned_action`:

1. **Live Re-Authorization (`LBA-004`)**: A past successful recording NEVER grants current authorization. Before replaying and before every step, the service re-verifies:
   - Active tenant/owner/task `Authority` and `PostgresFencePort` lease epoch (plus Human Takeover state via `assert_session_agent_allowed`).
   - Current Sentinel/Egress origin policy (`_validate_url` + `FixtureGatePort.permit`).
   - Current per-action policy and fresh DB-backed `ApprovalPort` (`agent.approval_records`) for any `external_commit` or approval-required step. Missing or revoked authorization returns `LearnedReplayResult(status="denied", reason="REPLAY_AUTHORIZATION_DENIED")` with zero steps executed.
2. **Structural DOM Drift Detection & Zero-Blind-Click Fallback (`LBA-005`, `LBA-007`)**:
   - Computes a live structural SHA-256 DOM/ARIA fingerprint from `PlaywrightBrowserWorker.dom_inspect` landmarks before executing step 0.
   - If origin, URL path pattern, required landmarks/selectors, or `dom_fingerprint` have drifted, replay aborts immediately with `LearnedReplayResult(status="fallback_required", reason="dom_drift_detected", steps_executed=0, fallback_recommended=True)` so the caller falls back cleanly to standard live inspection/action execution.
3. **Postcondition Verification (`LBA-006`)**:
   - After step execution, observes the live redacted page and verifies `ActionPostcondition` (`expected_url_prefix`, `required_text_substrings`, `forbidden_text_substrings`, `required_selectors`, or custom check). Failed postconditions return `LearnedReplayResult(status="fallback_required", reason="postcondition_failed", postcondition_verified=False, fallback_recommended=True)`.

## 5. `BrowserSessionExecutor` Product Wiring

`backend/packages/gateways/src/aiagent_gateways/browser_executor.py` wires:
- `BrowserSessionExecutor.record_learned_action(...)`
- `BrowserSessionExecutor.load_learned_actions(...)`
- `BrowserSessionExecutor.replay_learned_action(...)`
- ToolGateway dispatch for `browser_record_learned_action` and `browser_replay_learned_action`

## 6. Verification Summary

Verified in real sandboxed Playwright Chromium (`/usr/bin/chromium`, `chromium_sandbox=True`) against a local HTTP fixture server (`backend/packages/browser/tests/test_camp_d_learned_actions.py`):

- Recorded real multi-step action sequences with secret/cookie/token/PII sanitization verified in persisted `agent.learned_browser_actions` rows.
- Simulated full service/engine restart and reloaded persisted records via `load_learned_actions_pg`.
- Verified live replay succeeds with valid authorization and confirms DOM postconditions (`APPLIED:widgets:pro`).
- Verified denied `AuthorityPort`, stale `FencePort` lease epoch, revoked `FixtureGatePort` egress policy, and missing/revoked `ApprovalPort` all reject replay with `REPLAY_AUTHORIZATION_DENIED` and zero clicks executed.
- Mutated fixture page DOM (`v1` → `v2`) and verified immediate `fallback_required` (`reason="dom_drift_detected"`) with zero blind clicks.
- Verified `BrowserSessionExecutor` end-to-end recording, restart reload, replay, and drift fallback.
- `AIAGENT_CHROMIUM_EXECUTABLE=/usr/bin/chromium uv run pytest packages/browser/tests/test_camp_d_learned_actions.py packages/browser/tests/ -q`: **45 passed, 0 failed**.
- `uv run ruff check` on all 4 modified/created Python files: **All checks passed**.
- `uv run mypy` on all 4 modified/created Python files: **Success: no issues found in 4 source files**.
