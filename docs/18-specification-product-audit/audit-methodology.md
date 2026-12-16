# SPEC-AUDIT-01 — Audit Methodology (`audit-methodology.md`)

## Core Audit Principles

1. **Zero Inheritance of Historical Verdicts**: Labels such as `CODE_ACCEPTED`, `INTEGRATION_VERIFIED`, `MERGE_READY`, `PRODUCT_READY`, and `BACKEND_CODE_ACCEPTED_WITH_EXTERNAL_GATES` are never inherited as current completion proof. Every requirement is independently verified against fixed `main` HEAD `64cc9948cdb4f5ebab8084e2358809a7da663ceb`.
2. **Existence != Functionality**: Class definitions, imports, constructor wiring, route stubs, DB tables, feature flags, mock-passing unit tests, or passing CI do not independently prove product completion.
3. **End-to-End Product Reachability**: Every requirement is traced through:
   `Canonical Specification -> Requirement/AC -> Domain Contract -> Persistent State/Authority -> Concrete Implementation -> Production Composition Root -> API/Runtime/Scheduler/Client -> Actual Execution -> Persisted Result/Evidence/Receipt -> User-visible Outcome -> Product-path Test` (with explicit `N/A` rationale for layers not required by a given requirement).
4. **No False Negatives**: Upstream framework capabilities (e.g., DeepAgents/LangGraph), equivalent differently-named implementations, ADR-superseded architectures (e.g., Docker-first replacing KVM-mandatory), intentional safety prohibitions, experimental/deferred features, and in-flight Open PRs (`#172`) are classified accurately rather than falsely marked unimplemented.
5. **No Product Code Mutations**: This campaign produces only audit documentation, machine-readable ledgers, and verification evidence under `docs/18-specification-product-audit/`. No production source files are modified.

## Multi-Axis Classification Taxonomy

- **Specification Status**: `ACTIVE_REQUIRED`, `ACTIVE_RECOMMENDED`, `ACTIVE_OPTIONAL`, `CONDITIONAL_REQUIRED`, `EXPERIMENTAL`, `DEFERRED`, `PROVISIONAL`, `SUPERSEDED`, `REJECTED`, `AMBIGUOUS`
- **Implementation Status**: `SPEC_ONLY`, `SKELETON_ONLY`, `STUB_OR_NOOP`, `SIMULATION_ONLY`, `LIBRARY_ONLY`, `PARTIALLY_IMPLEMENTED`, `CONCRETE_IMPLEMENTED`, `UPSTREAM_PROVIDED`, `REPLACED_EQUIVALENT`, `NOT_APPLICABLE`, `UNCONFIRMED`
- **Reachability Status**: `UNREACHABLE`, `TEST_ONLY`, `MANUAL_ONLY`, `INITIALIZED_ONLY`, `PARTIALLY_WIRED`, `DEVELOPMENT_ONLY`, `PRODUCTION_DISABLED`, `PRODUCTION_CONDITIONAL`, `PRODUCT_REACHABLE`, `UNCONFIRMED`
- **Verification Status**: `NOT_TESTED`, `MOCK_TESTED`, `UNIT_TESTED`, `CONTRACT_TESTED`, `INTEGRATION_TESTED`, `PRODUCT_PATH_TESTED`, `REAL_DEPENDENCY_TESTED`, `LIVE_EXTERNAL_TESTED`, `EXTERNAL_GATED`, `VERIFICATION_FAILED`, `UNCONFIRMED`
- **Branch Status**: `ON_MAIN`, `IN_OPEN_PR`, `ON_UNMERGED_BRANCH`, `CLOSED_UNMERGED`, `ABSENT`, `UNKNOWN`
- **Final Classification**: `COMPLETE`, `IMPLEMENTED_WITH_EXTERNAL_GATES`, `IN_OPEN_PR`, `PARTIAL_GAP`, `MAJOR_GAP`, `CRITICAL_GAP`, `SUPERSEDED`, `DEFERRED`, `EXPERIMENTAL`, `REJECTED`, `AMBIGUOUS`, `NOT_APPLICABLE`, `UNCONFIRMED`

## Finding Severity & Confidence

- **Severity**: `P0` (Critical security/safety/tenant/data integrity), `P1` (Major product gap / unreachable core / mock-as-real), `P2` (Partial feature gap / provider or UI-API parity / lifecycle), `P3` (Minor / maintenance / doc drift).
- **Confidence**: `CONFIRMED`, `HIGH_CONFIDENCE`, `SUSPECTED`, `UNCONFIRMED`.

## Execution Waves

- **Wave 0 (R0)**: Baseline Freeze & Inventory
- **Wave 1 (R1)**: Canonical Specification Reconstruction (3 parallel agents + Orchestrator merge)
- **Wave 2 (R3/R4/R5)**: Core Product Audit (Runtime, Memory/Skills, Web/Browser/Search)
- **Wave 3 (R6/R7/R8)**: Functional Product Audit (Connectors, Automation/Discovery, Artifact/Multimodal)
- **Wave 4 (R9/R10/R11)**: Advanced Product Audit (Software Factory, Rust Client/UI/Customization, Device/Deployment)
- **Wave 5 (R2/R12/R13)**: Cross-cutting Audit (OSS Dependency Reality, Security/Infra, Dead Code/No-op/Test Integrity)
- **Wave 6 (R14)**: Independent Finding Validation & Reproduction (3 independent Reviewers; 2+ reviewers on P0/P1)
- **Wave 7 (R15/R16)**: Latest-main Delta Audit, Development Campaign Reconstruction, Quality Gate Validation, Draft PR
