# R12 Product Audit — Security, Infrastructure & Production Readiness

- **Campaign:** `SPEC-AUDIT-01` (Wave 5 Agent B)
- **Domain:** `R12-security-infra`
- **Audited Commit:** `64cc9948cdb4f5ebab8084e2358809a7da663ceb` (`audit/spec-to-product-exhaustive`)
- **Scope:** Authentication, Tenant/Owner/Workspace Isolation, Credential Broker, Secrets, Network Egress/SSRF, Sentinel, Sandbox/Runtime Cell, Prompt Injection Defense, Approval/Side-Effect Ledger, RunFence/Lease, Resource Governor, Queue/Outbox, Crash Recovery, Backup/Restore, Privacy/Retention, Observability, Cost Tracking, and Production Readiness (`deploy/`).

## Executive Summary

The core security architecture of `aiagent-md` is substantially engineered and enforced in production: **150 of 158** PostgreSQL tables enable Row-Level Security (RLS), Sentinel enforces single-use HMAC-bound egress permits with in-proxy DNS vetting and IP pinning, Ed25519 Docker isolation attestation enforces live runtime admission with replay-resistant generation floors, and unattested optional features remain fail-closed in production.

However, exhaustive code-to-spec verification against fixed HEAD `64cc9948cdb4f5ebab8084e2358809a7da663ceb` identified **10 confirmed gaps (0 P0, 5 P1, 4 P2, 1 P3)**, including silent `$0` cost-budget bypasses on unpriced models, unguarded production `AIAGENT_FAULT` kill switches, stale pressure evaluation in gateway `ResourceGovernor.admit()`, missing OpenTelemetry/Prometheus instrumentation masked by external gate `BE-60`, missing user/tenant DSAR export and cross-store erasure workflows, and fail-open `AIAGENT_PROFILE` defaults across 7 newer packages.

| Severity | Count | Finding IDs |
|---|---:|---|
| **P0** | 0 | — |
| **P1** | 5 | `SPEC-GAP-R12-001`, `SPEC-GAP-R12-002`, `SPEC-GAP-R12-003`, `SPEC-GAP-R12-004`, `SPEC-GAP-R12-005` |
| **P2** | 4 | `SPEC-GAP-R12-006`, `SPEC-GAP-R12-007`, `SPEC-GAP-R12-008`, `SPEC-GAP-R12-009` |
| **P3** | 1 | `SPEC-GAP-R12-010` |

---

## Findings by Severity

### P1 — High Severity

#### `SPEC-GAP-R12-001` — Missing model pricing metadata treated as `$0`/free, bypassing run & daily micro-USD budget caps (`OBS-006`, `OBS-007`, `OBS-008`)
- **Evidence:**
  - `backend/packages/gateways/src/aiagent_gateways/model_gateway.py:628-633`: In `ModelGateway._cost_budget_exceeded()`, `if rate is None: return False` immediately exits without checking either `effective_run_limit` or `self.daily_micro_usd_limit`.
  - `model_gateway.py:633, 2217, 2275, 2669, 2855, 3080, 3165`: Missing rates or `estimate_micro_usd() -> None` are silently coerced to `0` (`or 0` / `if rate is not None else 0`), directly violating `OBS-006` (*"unknown never becomes zero"*).
  - `deploy/compose/compose.yaml:250-275`: Production `model-gateway` omits `AIAGENT_MODEL_RATES_JSON`, `AIAGENT_RUN_MAX_MICRO_USD`, and `AIAGENT_DAILY_MAX_MICRO_USD` (only `compose.prod-e2e.test.yaml:34` sets `AIAGENT_MODEL_RATES_JSON`).
- **Remediation:** Fail closed in `_cost_budget_exceeded()` when a micro-USD cap is configured and `rate is None`; store explicit `cost_status` (`ESTIMATED`, `OBSERVED`, `UNKNOWN`) instead of coercing `None` to `0`.

#### `SPEC-GAP-R12-002` — No OpenTelemetry tracing or Prometheus `/metrics`; `ObservabilityCostTracer` is dead code masked by `BE-60` (`OBS-001`, `OBS-002`, `OBS-010`, `OBS-011`, `OBS-017`)
- **Evidence:**
  - Zero OpenTelemetry SDK instrumentation or Prometheus `/metrics` endpoints exist anywhere in `backend/packages/*/src/`.
  - `ObservabilityCostTracer` (`backend/packages/core/src/aiagent_core/recovery_observability.py:146-176`) is assigned at `RuntimeWorker.__init__` (`worker.py:62`) with zero `.record()` or `.summary()` calls.
  - `docs/17-backend-completion/production-activation-checklist.md:23,29` classifies `BE-60` (*"24h/72h continuous soak test with Prometheus/RSS tracking"*) as `PARKED_EXTERNAL` and instructs operators to monitor `ObservabilityCostTracer`, masking missing production instrumentation.
- **Remediation:** Wire bounded, secret-redacted OpenTelemetry span propagation across API/Queue/Worker/Gateways, expose bounded-cardinality `/metrics` on internal health ports, and remove or wire `ObservabilityCostTracer`.

#### `SPEC-GAP-R12-003` — No user/tenant DSAR export, durable multi-store erasure workflow, legal hold, or global retention GC (`PRIV-001`, `PRIV-003`, `PRIV-004`, `PRIV-006`, `PRIV-008`, `PRIV-011`, `PRIV-012`, `PRIV-014`)
- **Evidence:**
  - While Memory tombstones (`memory_tombstones.py`, `memory_restore.py`), redacted audit logging (`audit.py`), and manual per-module artifact purges (`multimodal_api.py:391`, `artifact_generation/store.py:1285`) exist, there is no user/tenant data export API, no durable deletion operation ID + immutable manifest + multi-store sweep across DB/Blob/Browser/Memory/Evidence/Trace/Notifications/Outbox, no legal hold mechanism, and no background retention GC daemon in `compose.yaml`.
- **Remediation:** Implement a unified `PrivacyService` with owner-authenticated export/erasure APIs, durable manifests, legal-hold tracking, and a scheduled retention GC worker.

#### `SPEC-GAP-R12-004` — `ResourceGovernor.admit()` does not refresh pressure in `model-gateway`/`tool-gateway`, and `HostResourceGovernor` is dead code (`DEP-001`, `REC-016`)
- **Evidence:**
  - `ResourceGovernor.__init__` (`backend/packages/core/src/aiagent_core/resources.py:846`) instantiates `self._host_governor = HostResourceGovernor(ResourceLimits())` (`resource_governor.py:53`), which has zero callers in the repository.
  - `ResourceGovernor.admit()` (`resources.py:990-1059`) checks `self._pressure` without calling `self.evaluate()`. In `model_gateway.py` (`1937, 2695, 3114`) and `tool_gateway.py` (`2052`), `evaluate()`/`current_decision()` is never invoked on RPC admission — pressure updates depend solely on Docker's 15-second `/readyz` healthcheck (`service.py:53`, `compose.yaml:45`).
- **Remediation:** Call `self.current_decision(max_age_s=1.0)` inside `ResourceGovernor.admit()`, remove or integrate `HostResourceGovernor`, and test gateway load-shedding without `/readyz` polling.

#### `SPEC-GAP-R12-005` — Test fault-injection kill switch (`AIAGENT_FAULT` -> `os._exit(137)`) is active in `production` profile (`DEP-001`, `REC-012`)
- **Evidence:**
  - Four production modules unconditionally call `os._exit(137)` if `AIAGENT_FAULT` matches a named hook, with no `config.profile() != "production"` guard:
    - `backend/packages/core/src/aiagent_core/relay.py:28-30`
    - `backend/packages/gateways/src/aiagent_gateways/model_gateway.py:184-186`
    - `backend/packages/gateways/src/aiagent_gateways/tool_gateway.py:89-91`
    - `backend/packages/runtime/src/aiagent_runtime/agent.py:81-84`
- **Remediation:** Restrict all fault-injection helpers to `config.profile() == "test"` and fail startup in `production` if `AIAGENT_FAULT` is set.

---

### P2 — Medium Severity

#### `SPEC-GAP-R12-006` — Fail-open `AIAGENT_PROFILE` defaults (`"development"`) across 7 newer packages & unguarded `AIAGENT_WEB_FETCH_ALLOW_PRIVATE` in `watch_runner.py`
- **Evidence:** Unlike `config.profile()` (`config.py:56`, default `"production"`), `change_routes.py:36`, `artifact_generation/contracts.py:90`, `browser/live_observe.py:39`, `browser/worker.py:141`, `intelligence/contracts.py:112`, `multimodal/limits.py:22`, `multimodal/service.py:436`, and `web_extraction/service.py:48,118` default unset `AIAGENT_PROFILE` to `"development"`. `sandbox/supervisor.py:1530` disables `require_browser_cgroup` when `AIAGENT_PROFILE` is unset. `automation/watch_runner.py:369-371` parses `AIAGENT_WEB_FETCH_ALLOW_PRIVATE` without checking `profile != "production"` (mitigated downstream by Sentinel `EgressConfig.from_json(..., production=True)`).
- **Remediation:** Standardize all profile lookups on `config.profile()` and guard `AIAGENT_WEB_FETCH_ALLOW_PRIVATE` in `watch_runner.py`.

#### `SPEC-GAP-R12-007` — Three `/capabilities` endpoints are unauthenticated (`AUTH-001`, `AUTH-002`)
- **Evidence:** `GET /v1/artifacts/generated/capabilities` (`artifact_gen_routes.py:149`), `GET /v1/web-extraction/capabilities` (`extraction_routes.py:155`), and `GET /v1/multimodal/capabilities` (`multimodal_api.py:159`, also exempted in `production_gate` at line 42) omit `Depends(scope)` and expose runtime `profile`, `isolation` backend label, `deckBackends`, and parser versions without authentication.
- **Remediation:** Require `_: P` (`Depends(scope)`) on all three endpoints, matching `/v1/step4/capabilities`, `/v1/devices/capabilities`, and `/v1/events/capabilities`.

#### `SPEC-GAP-R12-008` — Backup bundles lack cryptographic signature/encryption and WAL/PITR management (`REC-001`, `REC-004`, `REC-016`)
- **Evidence:** `ops.backup()` (`ops.py:3479-3607`) and `ops.restore()` (`ops.py:3608-3730`) rely on plaintext `pg_dump` + unkeyed `manifest.sha256` checksums (no Ed25519/HMAC manifest signature or AEAD dump encryption), and `compose.yaml:120-149` configures no PostgreSQL WAL archiving or PITR restore workflow.
- **Remediation:** Add operator-keyed cryptographic manifest signing and AEAD encryption for backup bundles, plus WAL archiving/PITR verification.

#### `SPEC-GAP-R12-009` — Configuration and runbook contradictions across `compose.yaml`, `gen-secrets.sh`, `cell`, and `production-activation-checklist.md`
- **Evidence:**
  - `compose.yaml:318-347` (`cell`) omits `attestation` and `attestation_verify_key` mounts.
  - `gen-secrets.sh:215-218` generates `openai_api_key`, `gemini_api_key`, and `openai_compat_api_key`, while `compose.yaml:250-275` (`model-gateway`) mounts only `anthropic_api_key`.
  - `egress.json.example` omits `web-fetch` and non-Anthropic providers.
  - `production-activation-checklist.md:26-29` directs operators to dead/uncalled classes (`evaluate_production_preflight`, `RestoreIncarnationFence.bump_incarnation_on_restore()`, `HostResourceGovernor`, `ObservabilityCostTracer`) instead of real `aiagent-ops` / `admin.quarantine_after_restore()` / `ResourceGovernor` flows.
- **Remediation:** Reconcile `compose.yaml`, `gen-secrets.sh`, `egress.json.example`, and `production-activation-checklist.md` with actual production wiring.

---

### P3 — Low Severity

#### `SPEC-GAP-R12-010` — `OutboxRelay` never permanently retires `RESTORE_STALE` rows (`JQ-001`, `REC-007`)
- **Evidence:** `relay.py:94-96` calls `self.mark(m, error="RESTORE_STALE")` for pre-restore rows. Because `mark(..., error=...)` (`relay.py:78-84`) leaves `dispatched_at IS NULL` and sets `next_attempt_at` up to 300s later, stale rows are safely never published but are re-claimed every 5 minutes indefinitely.
- **Remediation:** Exclude `last_error_code = 'RESTORE_STALE'` in `claim_batch()` or stamp a terminal `retired_at` column.

---

## Verified Security & Infrastructure Controls (10)

1. **PostgreSQL RLS & Least-Privilege Roles:** 150/158 `agent.*` tables enable RLS (`0005_roles_grants_rls.up.sql` + per-feature migrations); `agent.api_credentials` and `agent.egress_receipts` are locked behind `SECURITY DEFINER` / `aiagent_sentinel`.
2. **Auth, Session CSRF & WS Ticket Binding:** `app.py:681-708` enforces Bearer tokens and HttpOnly/SameSite cookies with same-origin + `hmac.compare_digest` CSRF checks; `browser_observe_routes.py:1398-1455` forbids query tokens and binds WS tickets to origin and session.
3. **Sentinel Permit Authority & Trusted Egress Proxy:** `sentinel/authority.py:184-217`, `sentinel/egress.py:94-250`, and `core/egress_http.py` enforce single-use HMAC permits, in-proxy DNS resolution + IP pinning, `CONNECT` prohibition for non-model identities, and `allow_private` prohibition in production.
4. **Docker-First Isolation Attestation:** `config.py:125-633` + `gen-secrets.sh:220-340` enforce Ed25519 key separation (`attestation_signing_key` 0600 operator-only), atomic `/run/aiagent/attestation` directory mounts, generation high-water marks, and `FULL_RUNTIME_VERIFIED` admission.
5. **Untrusted Execution Cell Isolation:** `compose.yaml:318-347` + `seccomp-cell.json` isolate `cell` on `sandbox-rpc` (no DB, no Internet, no provider secrets) with read-only rootfs, private cgroup, and `mount(2)` restricted strictly to `MS_REMOUNT` flags `46`/`2097198`.
6. **Production Hard-Offs for Unattested Optional Features:** `multimodal_api.py:33-44` (`production_gate` HTTP middleware) and fail-closed production gates for Connectors, Marketplace, Watch Auto-Dispatch, Artifact Gen, Browser Live Observe, Change Intelligence, and `step4_gate.py`.
7. **Connector & MCP Credential Vaulting:** AES-256-GCM bound via canonical AAD (`connectors/credentials.py`) and strict forward-proxy framing (`mcp_adapter/egress.py`).
8. **Stream Privacy Gate & Redacted Audit Writer:** `gateways/privacy.py:38-90` drops private reasoning and masks secrets; `core/audit.py:13-92` rejects forbidden content/secret keys and secret regexes before DB insert.
9. **Transactional Outbox Fencing & Post-Restore Quarantine:** `relay.py:33-105` uses `FOR UPDATE SKIP LOCKED` + `relay_lease_epoch` + `restore_incarnation`; `ops.py:3608-3730` enforces `--ack-isolated-target`, fresh-DB checks, SHA-256 verification, and `admin.quarantine_after_restore()`.
10. **File-Mounted Secrets Enforcement:** `config.secret()` (`config.py:92-111`) rejects inline secret env vars in `production`, requiring `<NAME>_FILE`.

---

## External Gate Assessment

- **Valid External Gates:** `BE-24` (Lightpanda binary), `BE-30..32,36` (live commercial/Telegram credentials), `BE-54` (physical device drivers), `BE-55` (legacy `/dev/kvm` host; superseded by Docker-first ADR-043).
- **Invalid / Masking Missing Code:** `BE-60` (*"24h/72h continuous soak test with Prometheus/RSS tracking"*) masks the absence of any Prometheus `/metrics` endpoint or OpenTelemetry instrumentation (`SPEC-GAP-R12-002`).
