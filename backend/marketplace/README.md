# Marketplace (Read-only Catalog)

拡張機能・スキルカタログの検索および閲覧 API を提供する独立パッケージです。

- 読み取り専用のカタログ検索・詳細取得を担当します（インストール・有効化・実行は `aiagent-skills` および `aiagent-api` の認証済み経路が担当）。
- テストは `backend/` から `uv run pytest -q marketplace/tests` で実行できます。
