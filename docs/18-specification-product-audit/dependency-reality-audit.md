# R2 External OSS & Dependency Reality Audit

- **Audit ID**: `SPEC-AUDIT-01-R2` (Wave 5 Agent A)
- **Repository**: `/tmp/aiagent-md` (branch `audit/spec-to-product-exhaustive`)
- **Pinned HEAD**: `64cc9948cdb4f5ebab8084e2358809a7da663ceb`
- **Audited OSS Entries**: `37`
- **Verdict Breakdown**:
  - `REAL_INTEGRATED`: 16
  - `PARTIALLY_INTEGRATED`: 7
  - `REPLACED_EQUIVALENT`: 3
  - `ADAPTER_WITHOUT_UPSTREAM`: 3
  - `IN_OPEN_PR`: 2
  - `SPEC_ONLY`: 1
  - `CANDIDATE_ONLY`: 5

## 1. Executive Summary

Core runtime, persistence, browser automation, MCP transport, document generation, and Rust UI/Device Client OSS dependencies are **genuinely locked, imported, and wired into production execution paths** (`DeepAgents 0.7.34`, `LangGraph 1.2.20`, `langgraph-checkpoint-postgres 3.2.0`, `mem0ai 2.2.1`, `Playwright 1.65.0 + Chromium`, `mcp 2.3.0`, `PostgreSQL 16 + pgvector`, `APScheduler 3.11.3`, `egui/eframe 0.38.0`, `Tauri 2.12.5`, `Cua Driver` pinned MCP subprocess, `AnIT012/nihongo`, and native Rust `fastsh` derivation).

However, **four systemic reality gaps** exist between specs/adapters and shipped production containers:

1. **Adapters Without Upstream OSS (`ADAPTER_WITHOUT_UPSTREAM`)**: `Jev Browser`, `Lightpanda`, and `Scrapling` have local Python adapter classes gated off by default (`AIAGENT_*_ENABLED=0`) and tested via unit stubs, with **zero upstream packages, binaries, or IPC transports**.
2. **Docker/Cell Image Provisioning Omissions (`PARTIALLY_INTEGRATED`)**:
   - `pdfplumber==0.11.11` is locked in `backend/uv.lock` as an optional `[pdf]` extra of `aiagent-multimodal`, but `deploy/docker/Dockerfile:23` runs `uv export` without `--extra pdf`, silently disabling native PDF text/table extraction in production containers.
   - `Tesseract OCR` (`tesseract-ocr` + `jpn`/`eng` traineddata) is absent from `Dockerfile` and `Dockerfile.cell` and has **0 automated tests**.
   - `SCIP` (`scip-python 0.6.8`) and `ntlint` (`noul-testlint 0.1.1`) expect pre-provisioned `/usr/local/bin/node` and read-only JS toolchains in `Dockerfile.cell`, which installs neither Node.js nor either package (`ntlint_provider.py` is also explicitly unregistered with `ToolGateway` and refused by Sentinel).
   - `DeckCraft MCP` has a real SHA-256-pinned JSON-RPC launcher (`DeckCraftSlotRenderer`), but no DeckCraft binary is packaged; production always falls back to `python-pptx`.
   - `SearXNG` is the default `AIAGENT_SEARCH_BACKEND`, yet `deploy/compose/compose.yaml` defines no `searxng` service.
3. **Transitive-Only / Unimplemented Observability (`SPEC_ONLY`)**: `opentelemetry-api==1.45.2` appears in `backend/uv.lock` solely as a transitive dependency; `opentelemetry-sdk` is absent, and there are **0 `opentelemetry` imports** across `backend/packages/`.
4. **Unmerged Open PR (`IN_OPEN_PR`)**: `TwiFork` and `twscrape` (X Connector 2.0) have **0 occurrences** on `main` HEAD `64cc9948` and remain blocked in open PR `#172` (`X_CONNECTOR_BLOCKED_INTERNAL_INTEGRATION`).

## 2. Lockfile vs. Runtime & Container Reality

| Surface | Manifest / Lockfile Reality | Container / Runtime Reality |
|---|---|---|
| Python Backend (`backend/uv.lock`) | 22 workspace `pyproject.toml` files; exact pins for `deepagents==0.7.34`, `langgraph==1.2.20`, `langgraph-checkpoint-postgres==3.2.0`, `mem0ai==2.2.1`, `mcp==2.3.0`, `playwright==1.65.0`, `apscheduler==3.11.3`, `psycopg==3.3.8`, `protobuf==6.33.6` | `deploy/docker/Dockerfile` exports packages via `uv export --locked --no-dev` (omits optional `[pdf]` extra `pdfplumber`). `Playwright + Chromium` verified in `gateways`, `all`, and `cell` by `build.sh`. |
| Cell Sandbox (`deploy/docker/Dockerfile.cell`) | Installs `pydantic==2.14.3`, `jsonschema>=4.25.0`, `playwright==1.65.0` + Chromium | Missing `node`, `scip-python` (0.6.8), `noul-testlint` (0.1.1), `tesseract-ocr`, `lightpanda`, `deckcraft`. |
| Compose Stack (`deploy/compose/compose.yaml`) | Digest-pinned `pgvector/pgvector:pg16@sha256:e6d8e5e3...` | Includes `postgres`, `migrate`, `api`, `runtime`, `gateways`, `sentinel`, `cell`. Omits `searxng` container. |
| Rust Client UI (`client-ui-rs/Cargo.lock`) | `egui==0.38.0`, `eframe==0.38.0`, `wasm-bindgen==0.2.130`, `reqwest==0.12.28`, `jni==0.22.4` | Built with zero Node.js/React via `Dockerfile.rust-web`. |
| Rust Device Client (`device-client/Cargo.lock`) | `tauri==2.12.5`, `rusqlite==0.32.1`, `cap-std==4.0.3`, `grep-searcher==0.1.18`, `ignore==0.4.35`, `tokio-tungstenite==0.28.0` | Native `fastsh`-derived `device-exec` crate + pinned external `cua-driver mcp` subprocess (`cua-driver-sdk` intentionally excluded). |

## 3. Intentionally Excluded Upstream Features (Verified NOT Defects)

Per audit rules, deliberately excluding unsafe or redundant upstream features is **not** a defect when documented by security/architecture ADRs:

- **DeepAgents**: Disables `GeneralPurposeSubagentProfile`, host shell, and host filesystem; routes all LLM/tool calls via `GatewayChatModel` / `ToolGateway`.
- **LangGraph**: Disables runtime `setup()` DDL (migrations own schema), replaces default serde with `StrictSerializer`, and treats LangGraph checkpoints as a derived cache under canonical Checkpoint HEAD.
- **Mem0**: Blocks autonomous `add`/`update`/`delete`, `SQLiteManager`, Qdrant, direct LLM APIs, and PostHog telemetry (`MEM0_TELEMETRY=false`); uses only `EmbeddingBase`, `VectorStoreBase`, `OutputData`, and `score_and_rank` behind `AIAGENT_MEMORY_SEMANTIC_ENABLED=0` + production activation gates.
- **APScheduler**: Uses `CronTrigger` only for cron/IANA timezone math; PostgreSQL `FOR UPDATE SKIP LOCKED` + `agent.schedule_occurrences` owns scheduling per ADR-039.
- **MCP SDK**: Uses Streamable HTTP over Sentinel `EgressHttpTransport` only; intentionally excludes backend `stdio`, sampling, roots, elicitation, and untrusted server instructions.
- **Playwright**: Never exposes raw `Page`/`BrowserContext` handles to agents; Chromium only with `chromium_sandbox=True`.
- **Cua Driver**: Invokes pinned external `cua-driver mcp` subprocess rather than embedding `cua-driver-sdk`.

## 4. Complete OSS Adoption Matrix Summary

| OSS | Spec Status | Verdict | Branch | Lockfile |
|---|---|---|---|---|
| DeepAgents Python | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: deepagents==0.7.34 |
| LangGraph & langgraph-checkpoint-postgres | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: langgraph==1.2.20, langgraph-checkpoint==4. |
| Mem0 (mem0ai) | `ADOPTED_OPTIONAL` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: mem0ai==2.2.1 |
| Jev Browser (jev-browser) | `EXPERIMENTAL` | `ADAPTER_WITHOUT_UPSTREAM` | `ON_MAIN` | NONE |
| Lightpanda | `EXPERIMENTAL` | `ADAPTER_WITHOUT_UPSTREAM` | `ON_MAIN` | NONE |
| Scrapling | `ADOPTED_OPTIONAL` | `ADAPTER_WITHOUT_UPSTREAM` | `ON_MAIN` | NONE |
| SearXNG | `ADOPTED_REQUIRED` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | NONE (external service) |
| Brave Web Search API | `ADOPTED_OPTIONAL` | `REAL_INTEGRATED` | `ON_MAIN` | NONE (external API) |
| DeckCraft MCP | `ADOPTED_OPTIONAL` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | NONE |
| SCIP (Sourcegraph Code Intelligence Protocol & scip-python) | `ADOPTED_REQUIRED` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | backend/uv.lock: protobuf==6.33.6 (scip-python NOT in any lo |
| ntlint (noul-testlint 0.1.1) | `ADOPTED_OPTIONAL` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | NONE |
| fastsh (Native Device Exec — selective Rust derivation) | `ADOPTED_REQUIRED` | `REPLACED_EQUIVALENT` | `ON_MAIN` | device-client/Cargo.lock: cap-std==4.0.3, grep-searcher==0.1 |
| TwiFork (PawiX25/twifork) | `ADOPTED_OPTIONAL` | `IN_OPEN_PR` | `IN_OPEN_PR` | NONE on main HEAD 64cc9948 |
| twscrape | `ADOPTED_OPTIONAL` | `IN_OPEN_PR` | `IN_OPEN_PR` | NONE on main HEAD 64cc9948 |
| Playwright Python + Chromium | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: playwright==1.65.0 |
| Official MCP Python SDK (mcp) | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: mcp==2.3.0, httpx2==2.16.0 |
| Tesseract OCR | `ADOPTED_REQUIRED` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | NONE |
| pdfplumber | `ADOPTED_REQUIRED` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | backend/uv.lock: pdfplumber==0.11.11 |
| Pillow (PIL) | `ADOPTED_OPTIONAL` | `PARTIALLY_INTEGRATED` | `ON_MAIN` | backend/uv.lock: pillow==13.0.0 (also transitive dep of matp |
| PyMuPDF (fitz) | `CANDIDATE_EVALUATED_ONLY` | `CANDIDATE_ONLY` | `ON_MAIN` | NONE |
| PaddleOCR | `CANDIDATE_EVALUATED_ONLY` | `CANDIDATE_ONLY` | `ON_MAIN` | NONE |
| PostgreSQL 16 + pgvector + psycopg 3 | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: psycopg==3.3.8, psycopg-pool==3.3.3 |
| APScheduler | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: apscheduler==3.11.3 |
| egui / eframe (Rust Desktop & Mobile UI) | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | client-ui-rs/Cargo.lock: egui==0.38.0, eframe==0.38.0, wasm- |
| Tauri 2 | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | device-client/Cargo.lock: tauri==2.12.5, rusqlite==0.32.1, t |
| Cua Driver (cua-driver mcp) | `ADOPTED_OPTIONAL` | `REAL_INTEGRATED` | `ON_MAIN` | NONE (external binary) |
| OpenTelemetry Python (API & SDK) | `ADOPTED_REQUIRED` | `SPEC_ONLY` | `ON_MAIN` | backend/uv.lock: opentelemetry-api==1.45.2 (TRANSITIVE ONLY; |
| AnIT012/nihongo | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | N/A (prompt asset) |
| FastAPI, Uvicorn, Pydantic v2, httpx | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: fastapi==0.162.2, uvicorn==0.54.0, pydantic |
| Document Generation Stack (python-docx, python-pptx, openpyxl, XlsxWriter, ReportLab, Matplotlib, Jinja2) | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: python-docx==1.2.0, python-pptx==1.0.2, ope |
| lxml, BeautifulSoup4, cssselect | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | backend/uv.lock: lxml==6.2.1, beautifulsoup4==4.15.0, csssel |
| Keepa SDK (akaszynski/keepa) & Amadeus SDK (amadeus-python) | `ADOPTED_OPTIONAL` | `REPLACED_EQUIVALENT` | `ON_MAIN` | NONE |
| Telegram Bot Libraries (python-telegram-bot / aiogram) | `ADOPTED_OPTIONAL` | `REPLACED_EQUIVALENT` | `ON_MAIN` | NONE |
| Docker Engine + Compose v2 (superseding KVM/QEMU/libvirt/Firecracker) | `ADOPTED_REQUIRED` | `REAL_INTEGRATED` | `ON_MAIN` | N/A (infrastructure) |
| Headroom / Caveman / RTK (Context Compression & Filtering OSS) | `CANDIDATE_EVALUATED_ONLY` | `CANDIDATE_ONLY` | `ON_MAIN` | NONE |
| Crawl4AI | `CANDIDATE_EVALUATED_ONLY` | `CANDIDATE_ONLY` | `ON_MAIN` | NONE |
| Evaluated / Rejected / Superseded OSS Ecosystem (Graphiti, DBOS, Temporal, Celery, Dramatiq, pg-boss, BullMQ, Apprise, Splink, River, Evidently, React/Vite/Node UI, Fastify, Better Auth, OpenClaw, Mastra, PydanticAI, OpenHands, Letta, Hermes, Tweepy) | `REJECTED` | `CANDIDATE_ONLY` | `ON_MAIN` | NONE |
