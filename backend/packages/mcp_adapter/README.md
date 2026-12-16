# aiagent-mcp-adapter

aiagent-md のプロバイダ非依存 MCP クライアントアダプタ基盤です。

- MCP サーバとのツール一覧取得・実行仲介を担当します。
- 通信・認可・シークレット境界は `aiagent-gateways`（`mcp_executor`）および `aiagent-sentinel` を経由します。
- テストは `backend/` から `uv run pytest -q packages/mcp_adapter/tests` で実行できます。