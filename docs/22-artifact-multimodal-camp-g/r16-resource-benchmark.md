# R16-10 Shared Storage Alignment & `core-2g` Mixed-Workload Benchmark

## 1. Production Shared Storage Alignment
Shared storage roots are aligned across the API layer, Tool Gateway, and `PrivacyService`:
- `backend/packages/api/src/aiagent_api/artifact_gen_routes.py`
- `backend/packages/api/src/aiagent_api/multimodal_api.py`
- `backend/packages/gateways/src/aiagent_gateways/multimodal_executor.py`
- `backend/packages/core/src/aiagent_core/privacy.py`

In `production` profile:
- Unset shared storage roots or `/tmp`-rooted paths fail closed.
- `AIAGENT_MMI_BLOB_ROOT` is excluded from artifact generation fallback (remediation `R16-C-006`).
- Non-production MMI temp root is unified at `<tmp>/aiagent-mmi-quarantine`.
- `PrivacyService` discovers and erases real blobs written by both `ArtifactGenBlobStore` (`artifacts/artifacts/`) and `QuarantineBlobStore` (`mmi/quarantine/`).

## 2. Measured `core-2g` Mixed-Workload Benchmark
Executed via `backend/tests/test_r16_shared_storage_and_benchmark.py` against `RESOURCE_PROFILES["development-core-2g"]`:
- **Profile Constraints**: `total_ram_mib=2048`, `effective_budget_mib=1664`, `build.max_concurrency=1`, `parser.max_concurrency=1`.
- **Workload**: 4 concurrent `SubprocessArtifactWorker` generations (`docx`, `xlsx`, `pptx`, `pdf`) + 4 concurrent `SubprocessJailParserExecutor` parses (`pdf`, `docx`, `xlsx`, `png` OCR via Tesseract 5.3.0) + canonical evidence projection (`18` observations, `7` evidence records).

| Metric | Measured Value | Budget / Gate | Status |
| :--- | :--- | :--- | :--- |
| Total Wall Time | `3913.58 ms` | Bounded | PASS |
| Overall Job Latency (`p50` / `p95` / `max`) | `508.82 ms` / `3908.15 ms` / `3908.15 ms` | Bounded | PASS |
| Artifact Gen Latency (`p50` / `p95`) | `813.31 ms` / `878.05 ms` (`docx=878.05`, `xlsx=837.41`, `pdf=813.31`, `pptx=806.66 ms`) | Bounded | PASS |
| Multimodal Parse + Evidence Latency (`p50` / `p95`) | `134.08 ms` / `508.80 ms` (`png=508.80`, `pdf=209.14`, `xlsx=134.08`, `docx=127.07 ms`) | Bounded | PASS |
| Peak RSS (`RUSAGE_SELF` / `RUSAGE_CHILDREN` / Combined Upper Bound) | `167.50 MB` / `167.50 MB` / `335.00 MB` | `<= 1664 MiB` | PASS |
| Peak Active Leases (`build` / `parser` / `combined`) | `1/1` / `1/1` / `2` | `<= 1` per pool | PASS |
| `ResourceGovernor` Throttled Retries (`build` / `parser`) | `446` / `0` | Enforced | PASS |
