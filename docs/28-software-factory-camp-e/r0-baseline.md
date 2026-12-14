# CAMP-E R0 Baseline & Scope Pin

- **Session**: Wave 4 Implementation Session E (`CAMP-E — Software Factory Core Pipeline & DEV-13..19 Product Closure`)
- **Repository**: `choko510/aiagent-md`
- **Branch**: `integration/software-factory-product-closure`
- **Pinned Wave 4 Integration Baseline**: `integration/wave4-unified-product-closure` (Draft PR `#192`), SHA `3931af88c080f41b1b244a11d3a5df08ca23b42c`
- **Observed `main` SHA**: `939026be3ad265c5b7b3915d6ca2ad15d8c75241`
- **Audit Reference**: Draft PR `#174`, SHA `8dacdc11a69049af098524333dccd3bba6a4b715`
- **Database Schema Baseline**: `0001..0077` strictly immutable; provisional migration `0078_camp_e_software_factory_closure.{up,down}.sql` added for DEV-16..DEV-19 durable PostgreSQL tables with RLS.
- **Target Audit Findings (12)**: `SPEC-GAP-0008`, `SPEC-GAP-0009`, `SPEC-GAP-0073`, `SPEC-GAP-0074`, `SPEC-GAP-0075`, `SPEC-GAP-0076`, `SPEC-GAP-0077`, `SPEC-GAP-0078`, `SPEC-GAP-0079`, `SPEC-GAP-0080`, `SPEC-GAP-0081`, `SPEC-GAP-0082`.
- **Target Constraints**:
  - Docker-first / `core-2g` default profile; zero always-on dev workers or idle LLM overhead when disabled.
  - Core `deploy/docker/Dockerfile.cell` kept untouched/lean (zero Node/SCIP/ntlint bloat); optional dev toolchain isolated in `deploy/docker/Dockerfile.cell-dev-toolchain` (packaging contract shared with CAMP-J).
  - Authorized local Git fixture + deterministic test models used for E2E verification; live GitHub credentials and live cloud LLM credentials are explicitly NOT claimed tested.
