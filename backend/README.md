# aiagent-md Backend

Python 3.12+（CI 既定 3.13）の `uv` workspace（20 パッケージ）。  
共有ドメイン型の正本は `../contracts/domain/v1/*.schema.json` で、Pydantic v2 モデルは `tools/gen_contracts.py` が生成します（CI で差分 0 を検証）。

## コアパッケージとプロセス分離

| パッケージ | 役割 | DB ロール |
|---|---|---|
| `aiagent-domain` | 生成 Pydantic モデル、UUIDv7、Tool Registry、RPC wire 認証、同梱スキル (`nihongo`, `price-research`) | - |
| `aiagent-core` | マイグレーション (`0001_initial` 以降)、Run 制御、Event+Outbox、QueuePort、Relay、Scheduler、`ResourceGovernor`、Operator CLI (`ops`) | `relay` / `ops` |
| `aiagent-runtime` | Agent Runtime Worker（DeepAgents + LangGraph、`AgentRuntimePort`） | `runtime` / `checkpointer` |
| `aiagent-gateways` | Model Gateway / Tool Gateway（スキーマ検証・ポリシー・承認・Side-Effect Ledger・MCP 実行） | `model_gateway` / `tool_gateway` |
| `aiagent-sentinel` | Sentinel 認可・Trusted Egress プロキシ | `sentinel` |
| `aiagent-api` | FastAPI 公開 API・SSE・Rust/WASM 静的配信 | `api` (Tenant RLS) |
| `aiagent-sandbox` | Untrusted Execution Cell Supervisor（rlimit / namespace / Landlock / seccomp、DB・秘密なし） | - |

その他の機能パッケージ（`aiagent-browser`, `aiagent-context`, `aiagent-memory`, `aiagent-development`, `aiagent-automation`, `aiagent-mcp-adapter`, `aiagent-skills`, `aiagent-multimodal`, `aiagent-web-extraction`, `aiagent-artifact-generation`, `aiagent-connectors`, `aiagent-intelligence`, `aiagent-event-ingestion`）および `device_gateway/`・`marketplace/` の詳細は [docs/architecture.md](../docs/architecture.md) を参照してください。

## ローカル検証

```bash
cd backend
uv sync --locked

# テスト用 PostgreSQL の起動
docker run -d --name aiagent-pg -e POSTGRES_PASSWORD=pw -p 55432:5432 postgres:16
export AIAGENT_TEST_PG_URL=postgresql://postgres:pw@127.0.0.1:55432/postgres

# テスト・契約・スキル整合性・Lint・型チェック
uv run pytest -q tests --ignore=tests/test_compose_isolation.py
uv run python tools/gen_contracts.py --check
uv run python tools/sync_nihongo.py
uv run ruff check . && uv run ruff format --check .
uv run mypy packages/*/src
```

Linux カーネル隔離試験（Landlock / seccomp）と Compose ネットワーク隔離試験は `tests/linux/test_sandbox_cell.py`・`tests/test_compose_isolation.py` を参照してください。
