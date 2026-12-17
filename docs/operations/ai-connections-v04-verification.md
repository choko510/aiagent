# aiagent-md v0.4 — AI接続管理・LiteLLM SDK統合・公式CLI実行 調査・検証記録

- **仕様版**: v0.4 (2026-12-17)
- **実装開始ベースSHA**: `fc72b0e2af42b6392fceca24b416e0773ecb4e4e` (`main`)
- **実装ブランチ**: `feat/ai-connection-management-v04`

## 1. P0 現行コード調査記録

### 1.1 Backend Gateways (`backend/packages/gateways/src/aiagent_gateways/`)
- **`router.py`**:
  - `ModelCatalog` (`router.py:241`): `project_providers()`, `project_for_user()`, `resolve_rate()` を提供。呼び出し元は `servers.py` (`load_model_registry_from_env`, `build_model_server` の `model.catalog` RPC) および `api/model_routes.py` (`GET /v1/models`)。
  - `RouteBreaker` (`router.py:66`): 既存は `(provider, provider_model)` 単位のサーキットブレーカー。v0.4 で接続単位 (`connection_id`) の分離に対応し、他利用者の接続障害やクールダウン波及を防止。
- **`providers.py`**:
  - `ProviderEvent` (`providers.py:141`), `ProviderError` (`providers.py:154`), `Capability` (`providers.py:117`), `OpenAIProvider` (`providers.py:1259`)。
  - `OpenAIProvider` の HTTP プール・SSE パーサーを再利用し、`openai_compatible` 経路のパス重複を防止。
- **`model_gateway.py`**:
  - `_admit()` (`model_gateway.py:1257`) による権限・予算・ツール表面検査および `_stream_with_retry()` (`model_gateway.py:2453`) による出力開始後の再試行禁止を継続利用。
- **`servers.py`**:
  - `main_model()` (`servers.py:1231`) における本番プロファイル時の「静的プロバイダーキーなし起動拒否 (`SystemExit(2)`)」を緩和し、`fake` を本番無効のまま維持しつつ、利用者登録の AI 接続モードでクリーン起動可能に変更。
- **暗号保管・認証・マイグレーション**:
  - 秘密保管は既存と同じ `cryptography` の `AESGCM` (AES-256-GCM + テナント/所有者/ワークスペース/接続ID/世代 AAD バインド) を採用。マスター鍵は DB と分離。
  - API 認証は `app.py:scope()` の Bearer / Web Cookie セッション (`aiagent_session`) + CSRF 検証 (`_same_origin_request` + `X-CSRF-Token`) を再利用。
  - マイグレーションは `0002_ai_connections.up.sql` (`APP_SCHEMA_VERSION = 2`) を forward-only で追加し、`privacy.py` および `docs/operations/privacy-data-inventory.json` を 1:1 同期。

### 1.2 Rust クライアント (`client/`)
- `fc72b0e` 時点で 4 クライアント（Windows / Web / Android / iOS）はすべて単一の Rust/WASM UI (`client-app-web`) に統合されており、Windows・Android・iOS は `client/tauri` (`aiagent-tauri`) のローカルプロキシ経由で配信される。
- `SettingsSectionId::AiConnections`（「AI接続」）および `SettingsSectionId::AiModels`（「モデル」）を `client-ui-model` と `client-app-web` に追加することで、4 環境すべてにスキーマ駆動フォームを同時展開。
- Windows 専用の Codex `auth.json` 検証および一回限りの転送は `client/tauri/src/codex_import.rs` + `proxy.rs` (`#[cfg(target_os = "windows")]`) に隔離し、秘密が WebView・クリップボード・URL・ログを経由しない構成とした。

## 2. 提供元別 検証記録表（模擬試験 vs 実接続）

未検証の提供元に動作確認済み表示は付けない。CI は模擬資格情報・模擬 CLI で検証し、実契約・実機検証は本人管理環境で実施後にのみ更新する。

| 提供元 | 経路 | 模擬試験 (CI) | 実接続 (本人管理環境) | 検証済み表示 |
|---|---|---|---|---|
| OpenAI (既存) | `native` | 既存回帰テスト通過 | 未実施（本PR外） | 既存互換維持 |
| Anthropic (既存) | `native` | 既存回帰テスト通過 | 未実施（本PR外） | 既存互換維持 |
| Gemini (既存) | `native` | 既存回帰テスト通過 | 未実施（本PR外） | 既存互換維持 |
| DeepSeek | `litellm` | 模擬応答・ストリーム・ツール分割・キャンセル・429実送信回数検証済 | 未実施（実機要確認） | 初期検証対象 |
| Groq | `litellm` | 模擬応答・ストリーム・ツール分割・キャンセル・429実送信回数検証済 | 未実施（実機要確認） | 初期検証対象 |
| Mistral | `litellm` | 模擬応答・ストリーム・ツール分割・キャンセル・429実送信回数検証済 | 未実施（実機要確認） | 初期検証対象 |
| xAI | `litellm` | 未検証（表示のみ・実行無効） | 未実施 | **未検証** |
| OpenRouter | `litellm` | 未検証（表示のみ・実行無効） | 未実施 | **未検証** |
| Cohere | `litellm` | 未検証（表示のみ・実行無効） | 未実施 | **未検証** |
| OpenAI互換カスタム | `openai_compatible` | HTTPS/SSRF/DNSリバインド/リダイレクト/パス重複/認証なし試験済 | 未実施（実機要確認） | 模擬検証済 |
| Ollama / LM Studio / vLLM | `openai_compatible` (local) | 許可リスト・メタデータ遮断・平文HTTP制限・外部フェイルオーバー禁止試験済 | 未実施（実機要確認） | 模擬検証済 |
| 公式 Codex CLI | `official_cli` | 模擬資格情報・一回券120秒・隔離0700/0600・並列1・障害マトリクス試験済 | 未実施（Windows実機・本人契約要確認） | 模擬検証済 |

## 3. P5 条件付き機能（既定無効）

| 機能 | 制御フラグ | 既定値 | 有効化前提条件 | 実機検証状態 |
|---|---|---|---|---|
| 公式 Claude Code CLI | `AIAGENT_ENABLE_CLAUDE_CODE_CLI=1` | 無効 (`0`) | 本人 Windows での `claude setup-token` 発行（`.credentials.json` 収集禁止）、無改変 CLI、子プロセス漏えい検証、同梱・ホスト条件確認 | 未検証（無効維持） |
| Sign in with ChatGPT (SIWC) | `AIAGENT_ENABLE_SIWC_OAUTH=1` | 無効 (`0`) | 独自ホストID永続化、Responses API 適格性、履歴再送・ツール・ストリーム・非対応入力の個別実機検証 | 未検証（無効維持） |

## 4. リソース・遅延読み込み検証基準 (P4)

- 起動時・モデル一覧取得時・直接接続時・CLI 実行時・カタログ同期時に `litellm` が `sys.modules` に読み込まれないことを自動テストで保証。
- LiteLLM Proxy / Router 等の常駐サービスを追加しない。
- `core-2g` (`model-gateway` 192m, `api` 224m) および `expanded-8g` (`model-gateway` 512m, `api` 512m) の既存メモリ上限を維持。
