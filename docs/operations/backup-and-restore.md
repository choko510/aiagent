# Backup, Restore, Upgrade & Rollback Guide

無人の自動アップデートは既定で無効です。イメージのロールバックとデータベーススキーマのロールバックは厳密に分離して運用します。

## 1. バックアップ対象

| 資産 | 保存場所 | 方針 |
|---|---|---|
| PostgreSQL (`aiagent` DB) | Docker volume `pgdata` | `aiagent-ops backup`（AES-256-GCM 暗号化 + SHA-256 / `manifest.hmac`） |
| Memory Tombstones | External volume `aiagent-memory-tombstones` | **PG PITR とは独立してバックアップ**。消去済み記憶の復活を防ぐため過去へ巻き戻さない |
| Artifacts / Workspace Metadata | 設定済み artifact ディレクトリ (`--artifact-dir`) | `aiagent-ops backup` に同梱 |
| Secrets / 暗号鍵 | `deploy/compose/secrets/` | `0400`/`0440` 権限のままオフライン暗号化保管（平文コミット・ログ出力禁止） |

## 2. バックアップ手順

```bash
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn backup \
  --out-dir /var/backups/aiagent/$(date -u +%Y%m%dT%H%M%SZ) \
  --artifact-dir memory_tombstones=/var/lib/aiagent/memory-tombstones
```

## 3. 隔離リストア手順（二重実行防止）

リストアによって実行中だった副作用が自動再開されることはありません。必ず隔離された空のターゲット DB へ復元し、外部 Erasure Tombstone を再適用します。

```bash
./deploy/scripts/aiagent-ops restore \
  --backup-dir /var/backups/aiagent/<snapshot> \
  --target-dsn-file /run/secrets/quarantine_migrate_dsn \
  --tombstone-log-path /var/lib/aiagent/memory-tombstones/erasure.jsonl \
  --tombstone-hmac-key-file deploy/compose/secrets/memory_tombstone_hmac_key \
  --ack-isolated-target
```

復元後、`RestoreIncarnationFence` がインクリメントされ、リストア前の Outbox 行は `RESTORE_STALE` として安全に終端処理されます。

## 4. 安全なアップグレード手順

```bash
# 1. 事前診断・ドライラン
./deploy/scripts/aiagent-ops platform-doctor --json
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn upgrade --dry-run

# 2. アップグレード前バックアップ取得（必須）
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn backup \
  --out-dir /var/backups/aiagent/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ)

# 3. グレースフル停止と新イメージ取得
./deploy/scripts/aiagent-ops stop --project aiagent --drain-seconds 30
TAG=<new-tag-or-digest> docker compose -p aiagent \
  -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.standard-4g.yaml pull

# 4. 起動・アテステーション再発行・ヘルス確認
TAG=<new-tag-or-digest> docker compose -p aiagent \
  -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.standard-4g.yaml up -d --wait
./deploy/scripts/aiagent-ops docker-attest --project aiagent
curl -sf http://127.0.0.1:8080/readyz
```

## 5. ロールバック方針

- **ケース A（DB スキーマ変更なし）**: スタックを停止し、旧 `TAG=<previous-digest>` で `docker compose up -d` を実行後、`docker-attest` を再発行する。
- **ケース B（Forward-Only DB マイグレーション適用済み）**: 新しいスキーマに対して旧イメージを直接起動してはいけない（`aiagent_core.migrate.check_compatible()` が fail-closed で拒否する）。
  1. 全サービスを停止する（`./deploy/scripts/aiagent-ops stop`）。
  2. アップグレード前のバックアップをクリーンな DB へ隔離リストアする（`restore --ack-isolated-target`）。
  3. 旧イメージ `TAG=<previous-digest>` を起動し、`docker-attest` と `/readyz` を確認する。
