# Production Activation Checklist & Operations Runbook

## 1. Pre-Flight & Security Verification

本番環境 (`AIAGENT_PROFILE=production`) を起動・更新する前に、以下を確認します。

1. **Preflight / Doctor 検査**:
   - `./deploy/scripts/aiagent-ops --profile production doctor`
   - `aiagent_core.capability_gate.capability_matrix(profile="production")` および `aiagent_core.fault_injection.validate_fault_injection_config()` が期待する構成で通過することを確認する。
2. **秘密情報と Egress 設定**:
   - `deploy/scripts/gen-secrets.sh` で生成した秘密ファイル（`root:10001`, `0440`）がすべて非空であること。
   - `deploy/compose/egress.json` に許可宛先（`anthropic`, `openai`, `gemini`, `message-receiver` 等）が定義されていること。
   - 少なくとも 1 つの実 LLM プロバイダキーが設定されていること（`FakeModel` のみの構成は本番拒否）。
3. **隔離アテステーション**:
   - Docker-First 標準 (`AIAGENT_DEPLOYMENT_MODE=docker`): `./deploy/scripts/aiagent-ops docker-attest --project aiagent` で署名済みアテステーションを発行。
   - Legacy 2VM KVM (`AIAGENT_DEPLOYMENT_MODE=kvm`): `AIAGENT_ISOLATION_ATTESTATION_FILE`（`/etc/aiagent/isolation.json`）を `deploy/kvm/verify-topology.sh` で生成。

## 2. Feature Gates & Runtime Guardrails

- **既定動作 (`AIAGENT_UNLOCK_ALL=1`)**: pytest 外では機能ゲートが既定で有効化され、以下の非ブロッキングガードレールが常時適用されます。
  - WASM メモリ・Fuel 上限の強制
  - 自律実行の日次コスト上限・分あたりレート制限
  - ブラウザライブ閲覧の明示ユーザートグルおよび機密マスキング
  - Device Gateway の TLS / RPC 鍵検証および `REVOKED` デバイスの即時遮断
  - 設定済み隔離アテステーションの検証
- **厳格な Fail-Closed モード**: すべての機能ゲートを既定 OFF に戻す場合は `AIAGENT_UNLOCK_ALL=0` を設定します。
- **任意オプトイン機能**:
  - `AIAGENT_DEVICE_ENABLED` / `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED`: Windows Device Gateway および実ドライバ利用時のみ有効化
  - `AIAGENT_JEV_ADAPTER_ENABLED`, `AIAGENT_LIGHTPANDA_ENABLED`, `AIAGENT_SCRAPLING_ENABLED`: 必要な場合のみ明示的に有効化

## 3. Database Migrations, Backup & Restore

1. **Forward-Only マイグレーション**:
   - ベースライン `0001_initial`（現行 `APP_SCHEMA_VERSION = 1`）以降を順次適用する。適用済みマイグレーションは絶対に改変しない。
   - 実行前に `./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn upgrade --dry-run` で差分を確認する。
2. **暗号化バックアップと隔離リストア**:
   - バックアップは `aiagent_core.ops.backup()`（AES-256-GCM + `manifest.hmac`）で取得する。
   - リストアは `aiagent_core.ops.restore()` を隔離されたターゲット DB に対して実行する。復元後の `OutboxRelay` はリストア前の `RESTORE_STALE` 行を再実行せず終端処理する。
   - 詳細手順は [backup-and-restore.md](backup-and-restore.md) を参照。

## 4. Observability & Resource Governance

- **Resource Governance**: `aiagent_core.resources.ResourceGovernor` による cgroup / RSS / PSI / キュー深度の監視と admission rejection を確認する。
- **Tracing & Metrics**:
  - OpenTelemetry トレース: `aiagent_core.telemetry`
  - Prometheus メトリクス (`/metrics`): `aiagent_core.metrics`
- **Health / Readiness**: 全常駐サービスの `/healthz` と `/readyz` が `200 OK` を返すことを確認する。

## 5. Pre-GA External Gates

実機署名・外部環境での検証項目は [external-gates.md](external-gates.md) を参照してください。
