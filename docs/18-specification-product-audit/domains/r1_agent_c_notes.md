# SPEC-AUDIT-01 — Wave 1 Agent C Canonical Specification Reconstruction Notes

- **Agent**: `wave1-agent-c`
- **Repository**: `/tmp/aiagent-md` (`audit/spec-to-product-exhaustive`)
- **Audited Commit**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Primary Output**: `docs/18-specification-product-audit/domains/r1_agent_c_requirements.json`

## 1. Document Coverage (180 Markdown Files)

| Directory | MD Files | Canonical Scope & Role |
| --- | ---: | --- |
| `docs/08-interfaces/` (root + `ui-reference/`) | 11 | Core REST (`REST-001..021`), Durable SSE (`SSE-001..013`), Web Chat (`CHATUI-001..015`), Dashboard (`DASH-001..014`), HITL/Takeover (`HITL-001..014`), Browser Live Observation (`BLO-001..017`), Telegram (`TG-001..015`), Marketplace (`MKT-1..5`), Spaces V8 UX (`UX-01..06`). |
| `docs/08-interfaces/customization-platform-v2/` | 37 | `ADR-044` AI Customization Platform 2.0, 29-component UI IR v2, `ExprAst`, SemVer 2.0.0, 16 slots, `CapabilityContractV2`, `0066` schema, threat model, R01–R12 audits/reviews, external acceptance runbook. |
| `docs/08-interfaces/rust-mobile-progress/` | 31 | Rust-first/Mobile productization (`R0`–`R11-Final`), `adr-ios-transport.md`, complete React retirement (`R10`), `PersistedIdempotencyState` v3 & `GET /v1/idempotency/receipts/{operation_key}` (`R11-Final`), external acceptance runbook. |
| `docs/08-interfaces/ui-implementation-progress/` | 12 | Historical UI Wave 0–4 ledgers & benchmarks (React baseline superseded in `R10`). |
| `docs/09-security/` | 8 | Auth/Isolation (`AUTH-001..027`), Egress/SSRF (`EGR-001..019`), Privacy/Retention (`PRIV-001..019`), Prompt Injection (`INJ-001..016`), Runtime Cell (`CELL-001..021`), Sandbox (`SBOX-001..022`), Secrets (`SEC-CRED-001..016`), Sentinel (`SENT-001..022`). |
| `docs/10-infrastructure/` (root) | 5 | DB Schema/Migrations (`DB-001..022`), Job Queue/Outbox (`JQ-001..018`), Docker Deployment (`DEP-001..023`), Observability/Cost (`OBS-001..019`), Backup/Recovery (`REC-001..021`). |
| `docs/10-infrastructure/docker-first/` | 23 | `ADR-043` Docker-first Standard Deployment, 15-check HMAC attestation, internal HMAC-SHA256 RPC, 6-zone network segmentation, shared-kernel threat model, resource profiles (`core-2g`/`standard-4g`/`expanded-8g`), external gates ledger. |
| `docs/11-qa/` | 6 | Benchmarks/Release Gates (`QA-BENCH-001..019`), E2E Acceptance (`QA-E2E-001..022`, `SC-01..31`), Fault Injection (`QA-FT-001..020`), Test Harness (`QA-FIX-001..029`), MCP verification record, STEP 4 handoff. |
| `docs/15-multimodal/` | 2 | Safe Multimodal Ingestion (`MMI-001..024`) & historical implementation note. |
| `docs/16-app-development/` | 18 | Autonomous Software Factory (`DEV-01..20`, `DEV-REQ-01..27`, incl. `DEV-13`/`14` SCIP & Adaptive Testing, `DEV-15..19` Advanced Software Factory), `ntlint` (`semantic-test-quality.md`), Rust Local Device Client + Cua Driver (`LDC-REQ-01..32`). |
| `docs/17-backend-completion/` | 26 | Historical `BE-01..BE-62` gap register, traceability, wave reports, R1–R9 audits, production activation checklist (**historical claims tracked only; zero verdicts inherited**). |
| `conformance/` & `audit/` | 1 MD (+ scripts) | `conformance/agent_runtime/README.md` (`ADR-038`), `audit/cross-contract/check_no_react_product.py`, `check_python_first.py`. |
| **Total** | **180** | **594 atomic canonical requirements extracted.** |

## 2. Authoritative ADRs & Architectural Supersessions

1. **KVM 2-VM (`ADR-018`) → Docker-first Lightweight Self-hosting (`ADR-043`)**:
   - Docker Compose (`AIAGENT_DEPLOYMENT_MODE=docker`) is the formal standard production runtime. `/dev/kvm`, QEMU, libvirt, two dedicated VMs, and `AF_VSOCK` are no longer required by default (`CELL-017/018/020`, `SBOX-017/019`, `DEP-019/021/023`, `SENT-017` superseded as default; preserved intact under Legacy KVM Profile `AIAGENT_DEPLOYMENT_MODE=kvm`).
   - Replaced by 15-check live-verified HMAC-SHA256 Docker Isolation Attestation, authenticated HMAC-SHA256 internal RPC over `internal: true` `rpc`/`sandbox-rpc` networks, 6-zone network segmentation, and an explicit shared-kernel threat model disclosure (`threat-model.md`).
   - Security authority invariants (Sentinel egress, Credential Broker separation, Tool Gateway approvals/fencing, PG FORCED RLS, memory tombstones) remain zero-weakened.
2. **TypeScript/Node Backend → Python-first Backend (`ADR-036..040`)**:
   - Fastify, Better Auth (`AUTH-027`), pg-boss, Graphile, Zod, MSW, DeepAgentsJS/LangGraphJS are superseded by FastAPI/Pydantic/psycopg/pytest/Python `AgentRuntimePort` & `QueuePort`, guarded by `audit/cross-contract/check_python_first.py`.
3. **React/Vite Web UI → Rust-only Cross-Platform Clients (`R10` / `R11-Final` / `adr-ios-transport.md`)**:
   - `web/` deleted (70 files, 39,783 LOC, 7 npm deps); `CLASSIC_REACT_FALLBACK_PATH` replaced by static React-free `/recovery`; `audit/cross-contract/check_no_react_product.py` bans React/Vue/Svelte/Angular/Vite in product code and CI.
   - `client-app-web` (Rust/WASM) serves `/` by default; `client-app-desktop` (`egui`/`eframe`), `client-app-android` (`cargo-ndk`), and `client-app-ios` (Rust core + 3-function C-FFI queue to thin Swift ephemeral `URLSession` adapter per `adr-ios-transport.md`) share `client-core`/`client-ui-model`.
4. **Single-Slot Customization (`0064`) → AI Customization Platform 2.0 (`ADR-044`, `0066`)**:
   - Pure declarative Tier 0/1 only (zero Tier 2 Guest WASM, CUI-T18 enforced, zero new external crates), integer `schemaVersion: 1 | 2`, 29-component UI IR v2, 16 slots, iterative `ExprAst`, canonical `CapabilityContractV2` (direct `invoke_tool` forbidden), CSP-safe CSSOM Theme v2, shared `html_surface.rs`, Protected Shell (`protected.*` + `trusted_shell.*`), Safe Mode 3-failure LKG ring + Bisect/`ddmin`, and Logout Purge Matrix retaining scoped `revocation_tombstones.json`.
5. **Other Requirement Supersessions**:
   - `HITL-014` (Browser Live Observation): promoted from `EXPERIMENT` to Conditional `MUST` (`BLO-013..017`, privacy-gated).
   - `DEV-REQ-11` (10-feature target): branch-only `VERIFIED` superseded by `DEV-REQ-16` / P1-03 distinct current-`INTEGRATED` HEAD counting.
   - `DB-021` (`LATER`) & `AUTH-025` (`SHOULD`): PostgreSQL FORCED RLS elevated to `ACTIVE_REQUIRED` by `ADR-043`/`ADR-044`.

## 3. Key Specification Conflicts & Drifts (`CONF-C-01`..`CONF-C-11`)

- **`CONF-C-02` (`DEP-004` vs `ADR-043` `cell` capabilities)**: `DEP-004` forbids `SYS_ADMIN`, whereas Docker-first `cell` grants `[SETUID, SETGID, SYS_ADMIN, CHOWN, KILL]` + `apparmor=unconfined` solely to the trusted `supervisor` bootstrap (immediately dropping untrusted children to UID `10002`, `CapEff=0`, Landlock, and `seccomp-cell.json` restricting `mount(2)` to `MS_REMOUNT`).
- **`CONF-C-03` (`SBOX-015`/`DEP-015` vs `known-limitations.md` #4)**: Earlier specs recommend Rootless Docker (`SHOULD`), whereas Docker-first explicitly rejects Rootless Docker for production `cell` rather than weakening isolation.
- **`CONF-C-05` (Duplicate REQ-IDs)**: `EGR-016`/`EGR-017` in `network-egress-and-ssrf.md` and `SEC-CRED-014`/`SEC-CRED-015` in `secrets-and-credentials.md` are defined twice (Section 0.1 MUST vs Section 4 SHOULD/EXPERIMENT); disambiguated as `.a`/`.b` in the canonical ledger.
- **`CONF-C-07` (API Prefix Drift)**: Core specs use `/api/v1/...`, while `R10`/`R11-Final`/`ADR-044` reference `/v1/...`; Wave 2/4 must verify actual FastAPI router mounting.
- **`CONF-C-08` (Schema Version Stacking)**: `main` & PR `#170` (`fastsh`) sit at Schema 62, PR `#168` (Rust/Mobile) at Schema 65, and PR `#171` (Customization Platform 2.0) at Schema 66.

## 4. Special Topics & Non-Inherited Historical Claims

- **`DEV-15..DEV-19` (Advanced Software Factory)**: Parallel Patch Tournament, Cross-Repo Development, Review Preference Learning, Cloud Environment Templates, and Performance Regression Guard (`DEV-REQ-23..27`, `SC-36..40`) are specified as `PROVISIONAL` / `Designed only` in `docs/16-app-development/`; `docs/17-backend-completion/` lists them as `BE-45..BE-49` (historical status NOT inherited).
- **`SCIP` (`DEV-13`/`DEV-14`) & `ntlint`**: SCIP is conditional/provisional (must never omit `REQUIRED_GATE` tests); `ntlint` 0.1.1 is `DEFERRED` for runtime execution with only a strict pure-Python JSONL parser adapter specified (`AUD-DEV-001`), strictly prohibited from auto-fixing, auto-merging, or replacing `DEV-07` independent triple review.
- **`DeckCraft` & `fastsh`**: `DeckCraft` MCP (`BE-37`, `AUD-DEV-002`) appears in `docs/17-backend-completion/` (requires pinned binary + SHA-256 digest + isolated worker); `fastsh` (`AUD-DEV-003`, PR `#170`) is referenced in `customization-platform-v2/integration-audit.md` and `rust-mobile-progress/r11-final.md` for merge/schema compatibility (its primary spec resides outside Agent C's directory scope).
- **External Gates (Never Inherited as PASS)**: Physical Windows 11/WSL2, Linux ARM64, physical 2 GiB host, macOS/NAS, KVM cutover, live paid LLM/Telegram/Connector/MCP APIs, GHCR publish, 60m–72h soak, physical Android/iOS devices, Xcode XCFramework/Store signing, Lightpanda binary, and real host Cua/ADB hardware drivers remain explicitly `EXTERNAL_GATED`.
