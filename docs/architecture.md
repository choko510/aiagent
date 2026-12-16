# Architecture Overview

aiagent-md は **Python-first Backend**、**PostgreSQL + pgvector**、**Rust-only クロスプラットフォームクライアント**、および **Docker-First セルフホスト構成**からなる汎用パーソナル AI エージェント基盤です。

## 1. システム構成と信頼境界

```text
[Clients: Rust Web/WASM, Windows Desktop, Android, iOS]
                │  HTTPS / SSE / Discovery (/.well-known/aiagent-md)
                ▼
     [Edge / Ingress (nginx / Caddy / Traefik / Cloudflare / Tailscale)]
                │
                ▼
     [aiagent-api (FastAPI, Tenant RLS)] ◄──► [Windows Device Gateway (opt-in)]
                │                                        ▲
                ▼                                        │ Signed WSS / Ed25519
     [PostgreSQL 16 + pgvector (Baseline 0001_initial)]  │
                │                                [Windows Local Device Agent]
                ▼
     [aiagent-runtime (DeepAgents + LangGraph Worker)]
       │                    │
       │ Authenticated RPC  │ Authenticated RPC
       ▼                    ▼
[Model Gateway]      [Tool Gateway (Approval / Side-Effect Ledger)]
       │                    │
       └──────────┬─────────┘
                  ▼
     [aiagent-sentinel (Authorization & Trusted Egress)]
                  │
       ┌──────────┴──────────┐
       ▼                     ▼
[Untrusted Sandbox Cell]  [Browser Worker / External APIs / MCP]
```

### 主要な分離原則

- **プロセス別 DB ロール**: `api`（Tenant RLS 適用）、`runtime` / `checkpointer`、`model_gateway`、`tool_gateway`、`sentinel`、`relay` / `ops` がそれぞれ最小権限の DB ログインを使用。
- **秘密情報の隔離**: Runtime Worker は LLM API キーや外部 OAuth トークンを保持せず、Model Gateway / Tool Gateway / Credential 層が代理使用する。
- **実行隔離**: 生成コード・シェル実行は `aiagent-sandbox`（rlimit / namespace / Landlock / seccomp による隔離 Cell、DB・秘密情報なし）で実行する。Docker-First 本番では署名付きアテステーション（`/run/aiagent/attestation`）を検証し、レガシー 2VM KVM 構成では `/etc/aiagent/isolation.json` を検証する。

## 2. Backend パッケージ構成 (`backend/packages/`)

| パッケージ | 責務 |
|---|---|
| `aiagent-domain` | 生成 Pydantic モデル (`contracts/domain/v1/` 由来)、UUIDv7、Tool Registry、RPC wire 認証、同梱スキル (`nihongo`, `price-research`) |
| `aiagent-core` | DB マイグレーション (`0001_initial` 以降)、Run/Task 制御、Event/Outbox、QueuePort、Relay、Scheduler、`ResourceGovernor`、Capability Gate、Telemetry/Metrics、Operator CLI (`ops`) |
| `aiagent-runtime` | DeepAgents + LangGraph ベースの Agent Runtime Worker、`AgentRuntimePort`、チェックポイント復旧、サブエージェント委譲 |
| `aiagent-gateways` | Model Gateway / Tool Gateway（スキーマ検証、ポリシー・予算評価、承認、Side-Effect Ledger、MCP 実行） |
| `aiagent-sentinel` | 外部操作認可・Trusted Egress プロキシ・SSRF 防御 |
| `aiagent-api` | FastAPI 公開 API、認証・セッション管理、SSE ストリーム、Rust/WASM 静的配信、Discovery (`/.well-known/aiagent-md`) |
| `aiagent-sandbox` | Untrusted Execution Cell Supervisor（Linux カーネル隔離・リソース上限） |
| `aiagent-browser` | Playwright ブラウザ操作、セッション管理、ライブ閲覧・Human Takeover |
| `aiagent-context` | コンテキスト管理・圧縮・Artifact オフロード・復旧 |
| `aiagent-memory` | pgvector 長期記憶・検索・更新・削除トゥームストーン（リストア安全な消去） |
| `aiagent-skills` | イミュータブルなスキルバンドル検証・隔離・スキャン・段階的開示 |
| `aiagent-automation` | Watch ライフサイクル、定期スケジュール、通知 Outbox、自律キャンペーン制御 |
| `aiagent-mcp-adapter` | プロバイダ非依存の MCP クライアントアダプタ |
| `aiagent-connectors` | 外部サービスコネクタ（X v2、Amazon Creators / Keepa、ホテル、Telegram 等） |
| `aiagent-intelligence` | 意思決定リスク評価、エンティティ解決、トレンド統合、Opportunity Radar |
| `aiagent-event-ingestion` | 外部イベント取り込み・変化検知・通知インテリジェンス |
| `aiagent-multimodal` | 画像・文書・音声（Kanaria ASR）取り込み処理 |
| `aiagent-web-extraction` | 検索ルータ（SearXNG 等）・Web 抽出・正規化 |
| `aiagent-artifact-generation` | レポート・スプレッドシート・スライド（DeckCraft 等）生成 |
| `aiagent-development` | 自律ソフトウェア開発ワークスペース、Git/SCIP コードインテリジェンス、レビュー/修復ゲート |

補助パッケージ:
- `backend/device_gateway/` — Windows ローカルデバイスのペアリング・Ed25519 チャレンジ認証・セッション管理
- `backend/marketplace/` — 拡張・スキル検索マーケットプレイス（Read-only）

## 3. Client ワークスペース構成 (`client/`)

- **クロスプラットフォーム UI (`client/crates/`)**:
  - コア・モデル: `client-ui-model`, `client-theme`, `client-core`, `client-view-model`, `client-transport`, `client-runtime`
  - レンダラ・シェル: `client-render-egui`, `client-mobile-shell`
  - アプリエントリ: `client-app-desktop` (Windows), `client-app-web` (WASM), `client-app-android` (JNI), `client-app-ios` (C-FFI / Swift)
- **Windows 専用 Local Device Agent (`client/windows/`)**:
  - `device-core`, `device-exec`, `device-transport`, `device-drivers`, `device-service`, `device-ipc`, `client-device-bridge`
  - Named Pipe IPC + DPAPI + 署名付き WSS によるローカル操作実行。非 Windows ビルドには含まれない。

## 4. 契約とデータベース管理

- **共有型契約**: `contracts/domain/v1/*.schema.json` が唯一の正本。変更後は `backend/tools/gen_contracts.py` を再実行し、CI で差分 0 を保証する。
- **スキーマバージョン**: `APP_SCHEMA_VERSION = 1`（ベースライン `0001_initial`）。マイグレーションは forward-only とし、ロールバックが必要な場合は [docs/operations/backup-and-restore.md](operations/backup-and-restore.md) の隔離リストア手順に従う。
- **プライバシーデータ管理**: ユーザーデータを保持する全テーブルの分類・保持期間・DSAR/消去対象は [docs/operations/privacy-data-inventory.json](operations/privacy-data-inventory.json) で管理し、テストでスキーマとの整合性を検証する。
