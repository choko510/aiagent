# aiagent

Docker-First で動作する **セルフホスト型の汎用パーソナル AI エージェント基盤**です。  
Python バックエンド（FastAPI / DeepAgents + LangGraph / PostgreSQL + pgvector）と、React を使わないクロスプラットフォーム Rust/WASM + Tauri v2 クライアント（Web・Windows・macOS・Android・iOS）で構成されています。

## 主な機能

- **汎用 Agent Runtime**: DeepAgents + LangGraph によるマルチステップ実行、チェックポイント復旧、コンテキスト圧縮、サブエージェント委譲、ツール承認フロー・副作用台帳
- **AI 接続管理 & ローカル AI 対応**: LiteLLM 遅延統合によるマルチプロバイダ対応（Anthropic / OpenAI / Gemini / OpenAI 互換 / ローカル AI）、モデルカタログ自動同期、ローカル AI の SSRF ガードと許可リスト（Allowlist）管理、スキーマ駆動の接続設定 UI、Windows Codex CLI の安全な取り込み・隔離実行
- **Web 調査・ブラウザ自動化**: HTTP fetch、SearXNG 連携検索、Playwright / Camoufox ブラウザ操作、ライブ閲覧（明示トグル・マスキング付き）と Human Takeover
- **記憶・スキル・自動化**: PostgreSQL + pgvector ベースの長期記憶と削除トゥームストーン、イミュータブルなスキル管理（日本語文章支援 [`nihongo` v3.1.1](backend/packages/domain/src/aiagent_domain/skills/nihongo/SKILL.md) 同梱）、定期監視（Watch）・スケジュール管理・通知 Outbox
- **外部連携・マルチモーダル・開発支援**: MCP アダプタ、X / Amazon / Keepa / ホテル / Telegram 等のコネクタ、文書・スライド・音声（Kanaria ASR）処理、自律コード開発・テスト支援
- **Rust/WASM + Tauri v2 統合 UI & Windows ローカルデバイス連携**: Web・Windows・macOS・Android・iOS で共通の Rust/WASM UI（初期管理者セットアップ・パスワードログイン・テーマ切替対応）を提供し、Windows では専用 Local Device Agent を自動連携

## アーキテクチャ概要

| レイヤ | 技術スタック | 場所 | 役割 |
|---|---|---|---|
| **Backend** | Python 3.12+ (`uv` workspace, 20 パッケージ) | [`backend/`](backend/README.md) | FastAPI 公開 API、Agent Runtime、Model/Tool Gateway、Sentinel、Sandbox Supervisor、Browser、Memory、Skills、Automation、Connectors、Development |
| **Contracts** | JSON Schema (正本) → Pydantic v2 / 型生成 | `contracts/` | 共有ドメインモデル (`contracts/domain/v1/`)・UI IR (`contracts/ui/v1/`) |
| **Database** | PostgreSQL 16 + pgvector | `backend/migrations/` | 状態・イベント・Outbox・キュー・記憶・AI 接続・Web 認証・監査ログの永続化（`0001_initial` 〜 `0003_web_password_auth`, `APP_SCHEMA_VERSION = 3`） |
| **Clients** | Rust 2024 (WASM + Tauri v2) | `client/` | 共通 Rust/WASM UI（7 クレート）＋ Tauri v2 アプリ（`client/tauri/`：Windows・macOS・Android・iOS）＋ Windows 専用 Local Device Agent（7 クレート：`client/windows/`） |
| **Deployment** | Docker Compose / Ingress | [`deploy/`](deploy/README.md) | Docker-First 標準構成（`core-2g` / `standard-4g` / `expanded-8g` / `quickstart`）、Ingress テンプレート、Operator CLI (`aiagent-ops`) |

詳細なコンポーネント境界・信頼境界は [docs/architecture.md](docs/architecture.md) を参照してください。

## クイックスタート（Docker-First）

### 0. 最短クイックスタート（`git clone`・ローカルビルド不要）

単一イメージ（`ghcr.io/choko510/aiagent:latest`）と自動初期化コンテナ（`init`）により、`.env` に LLM の API キーを書くだけで起動できます。

```bash
# 1. Compose ファイルを 1 つだけ取得
curl -fsSLO https://raw.githubusercontent.com/choko510/aiagent/main/deploy/compose/compose.quickstart.yaml

# 2. 利用する LLM プロバイダの API キーを .env に記載（Anthropic / OpenAI / Gemini / OpenAI 互換に対応）
echo "ANTHROPIC_API_KEY=sk-ant-..." > .env

# 3. 更新トリガー用ディレクトリを作成して起動（初回は secrets・egress.json を自動生成し、DB マイグレーション後に起動）
mkdir -p .aiagent-updater
docker compose -f compose.quickstart.yaml up -d
```

起動後はブラウザで `http://127.0.0.1:8080` を開いてください。初回アクセス時はブラウザ上でそのまま初期管理者アカウントを作成してログインできます（既存の管理トークン認証も併用可能。`.env` の設定例は [`deploy/compose/.env.quickstart.example`](deploy/compose/.env.quickstart.example) を参照）。

#### ホスト側トリガー方式でのサーバー更新（コンテナ追加ゼロ・`docker.sock` 非マウント）

`compose.quickstart.yaml` を置いたディレクトリで初回に 1 コマンド実行すると、ホスト側に軽量な `systemd.path` ウォッチャーが登録され、Web UI（管理者のみ）から更新確認・適用が可能になります。

```bash
curl -fsSL https://raw.githubusercontent.com/choko510/aiagent/main/deploy/scripts/install-host-updater.sh | sh
```

`.env` に `TAG=main` を追記しておけば、`main` マージ時の自動ビルド（`ghcr.io/choko510/aiagent:main`）へそのまま追従できます。

### 1. 本番環境（厳格なホスト側シークレット管理・Linux x86_64 / arm64・Windows 11 + WSL2）

ワンラインインストーラ、または `deploy/scripts/aiagent-ops` を使用します。

```bash
# ワンライン導入（プロファイル: core-2g / standard-4g / expanded-8g）
sh deploy/scripts/install.sh --profile standard-4g
```

手動で段階実行する場合：

```bash
# 1. 前提チェックと実行計画の確認
./deploy/scripts/aiagent-ops --profile production doctor
./deploy/scripts/aiagent-ops --profile production plan

# 2. 秘密ファイル生成（deploy/compose/secrets/ へ API キーを配置し egress.json を用意）
sudo sh deploy/scripts/gen-secrets.sh
sh deploy/docker/build.sh --verify-entrypoints

# 3. Docker 隔離アテステーション発行（Ed25519 署名）
./deploy/scripts/aiagent-ops docker-attest --project aiagent

# 4. 起動・ヘルス確認
docker compose -p aiagent \
  -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.standard-4g.yaml \
  up -d --wait
./deploy/scripts/aiagent-ops --profile production status
```

Windows 11 + WSL2 での導入手順は [docs/operations/windows-wsl2-guide.md](docs/operations/windows-wsl2-guide.md)、外部公開・リバースプロキシ構成は [deploy/README.md](deploy/README.md) と `deploy/ingress/` を参照してください。

### 2. 開発環境（単一ホスト）

```bash
./deploy/scripts/aiagent-ops --profile development doctor
sudo sh deploy/scripts/gen-secrets.sh
./deploy/scripts/aiagent-ops --profile development install --yes --build-web --build-images
./deploy/scripts/aiagent-ops --profile development start --project aiagentdev
./deploy/scripts/aiagent-ops --profile development status
```

## セキュリティモデルとデフォルト設定

- **プロセス・権限分離**: Runtime Worker は LLM プロバイダ鍵・外部認証情報・ホスト Shell を保持しません。外部通信は Sentinel + Trusted Egress を経由し、各サービスは最小権限の DB ロール（API は Tenant RLS）とサービス別 RPC 鍵で分離されます。
- **Web 認証と秘密保護**: 初期管理者セットアップ・ユーザー名/パスワードログイン（`scrypt` + IP レート制限 + Tenant RLS）と管理トークン認証をサポートし、秘密情報（API キー・トークン・パスワード）はブラウザへ返却・永続化しません。
- **厳格な CSP & React-Free UI**: Web/WASM UI は厳格な CSP（`style-src 'self'`・インラインスタイル/スクリプト禁止）の下で動作し、Theme V2 トークンおよび Safe-Start 保護モードを備えています。
- **`AIAGENT_UNLOCK_ALL` の既定動作**: pytest 実行外では機能ゲートを既定で有効化（`AIAGENT_UNLOCK_ALL=1`）しつつ、WASM メモリ/Fuel 上限、自律実行の日次コスト上限・レート制限、ブラウザライブ閲覧の明示トグルと機密マスキング、Device Gateway の TLS/RPC 検証、アテステーション検証・`REVOKED` 強制などの非ブロッキングガードレールを常時適用します。厳格な fail-closed モードに戻す場合は `AIAGENT_UNLOCK_ALL=0` を指定します。
- **日本語文章品質 (`nihongo` v3.1.1)**: [AnIT012/nihongo](https://github.com/AnIT012/nihongo)（MIT）を読み取り専用パッケージデータとして同梱し、ビルド時に `backend/tools/sync_nihongo.py` で全 25 ファイルの SHA-256 を検証します。

## 開発・テスト

### Backend (Python)

```bash
cd backend
uv sync --locked

# テスト用 PostgreSQL の起動
docker run -d --name aiagent-pg -e POSTGRES_PASSWORD=pw -p 55432:5432 pgvector/pgvector:pg16
export AIAGENT_TEST_PG_URL=postgresql://postgres:pw@127.0.0.1:55432/postgres

# テスト・契約同期・静的解析
uv run pytest -q tests --ignore=tests/test_compose_isolation.py
uv run python tools/gen_contracts.py --check
uv run python tools/sync_nihongo.py
uv run ruff check . && uv run ruff format --check .
uv run mypy packages/*/src
```

### Client (Rust / WASM / Tauri v2)

```bash
cd client
cargo test --workspace --exclude aiagent-device-drivers --exclude aiagent-device-service
cargo clippy --target wasm32-unknown-unknown -p client-app-web -- -D warnings
```

Web/WASM・Windows インストーラ・macOS DMG・Android APK・iOS IPA のビルドスクリプトは `client/scripts/` にあります。タグ (`v*`) プッシュまたは手動実行で `.github/workflows/release.yml` が GHCR Docker イメージと各クライアント成果物を一括ビルド・公開します。

## 保守管理ドキュメント

| ドキュメント | 内容 |
|---|---|
| [AGENTS.md](AGENTS.md) | 保守・機能追加・バグ修正時の開発ルールと検証チェックリスト |
| [docs/architecture.md](docs/architecture.md) | 現行システム構成、パッケージ責務、信頼境界、DB スキーマ管理 |
| [deploy/README.md](deploy/README.md) | Docker-First デプロイ、環境変数、Operator CLI 契約 |
| [docs/operations/production-activation-checklist.md](docs/operations/production-activation-checklist.md) | 本番環境有効化・ヘルス/メトリクス・運用チェックリスト |
| [docs/operations/backup-and-restore.md](docs/operations/backup-and-restore.md) | バックアップ・隔離リストア・アップグレード・ロールバック手順 |
| [docs/operations/windows-wsl2-guide.md](docs/operations/windows-wsl2-guide.md) | Windows 11 + WSL2 / Docker Desktop 導入・運用ガイド |
| [docs/operations/ai-connections-v04-verification.md](docs/operations/ai-connections-v04-verification.md) | AI 接続管理（v0.4）の検証手順と契約確認 |
| [docs/operations/discovery-contract.md](docs/operations/discovery-contract.md) | `/.well-known/aiagent-md` 接続ディスカバリ契約 |
| [docs/operations/external-gates.md](docs/operations/external-gates.md) | 実機署名・外部環境でのリリース前検証ゲート一覧 |
| [backend/README.md](backend/README.md) | Backend パッケージ構成とローカルテスト詳細 |
