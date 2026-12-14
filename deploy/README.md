# aiagent-md Deployment & Operator Guide (ADR-043 Docker-First Default)

## 1. 信頼境界とプロファイルの区別

- **Production — Docker-First Standard (`AIAGENT_PROFILE=production`, `AIAGENT_DEPLOYMENT_MODE=docker`, ADR-043 既定)**:
  Linux (`x86_64` / `arm64`) および Windows 11 + WSL2 / Docker Desktop Linux Containers 上の標準本番構成（`deploy/compose/compose.yaml` + リソースプロファイル `compose.core-2g.yaml` / `compose.standard-4g.yaml` / `compose.expanded-8g.yaml`）。KVM / QEMU / `/dev/kvm` / `AF_VSOCK` は不要。以下のいずれかが欠落している場合は **fail-closed で起動を拒否**する:
  1. 署名付き Docker 隔離アテステーション（`aiagent-ops docker-attest` が発行する `/run/aiagent/attestation`、Ed25519 検証鍵 `/run/secrets/attestation_verify_key`）
  2. 必須の `_FILE` マウント秘密ファイル（`deploy/scripts/gen-secrets.sh` で `root:10001`・`0440` 生成、非空）
  3. `deploy/compose/egress.json`（許可宛先設定）
  4. 少なくとも 1 つの実モデルプロバイダキー（`FakeModel` のみの構成は本番拒否）
- **Legacy Isolation Profile — 2VM KVM (`AIAGENT_DEPLOYMENT_MODE=kvm`, `deploy/compose/compose.kvm-legacy.yaml`, ADR-018)**:
  Ubuntu Server 上で 2VM（Trusted Control VM + Untrusted Execution VM、NIC なし・vsock のみ）を運用するレガシー高隔離プロファイル。`/etc/aiagent/isolation.json`（`deploy/kvm/verify-topology.sh`）を要求する。
- **Development (`AIAGENT_PROFILE=development`)**:
  単一ホスト開発構成（`deploy/compose/compose.yaml` + `deploy/compose/compose.dev.yaml`）。Operator CLI / `status` / `plan` は常に開発環境であることを明示し、本番とは表示しない。

### クライアント / デバイス実行境界（Rust-Only & Windows-Only Local Device Agent）
- **Web UI**: React UI は廃止済み（R10 / ADR-043）。`api` 本番イメージはマルチステージビルドで生成されたコンパイル済み Rust/WASM バンドル（`/opt/aiagent/rust-web-dist`、`AIAGENT_RUST_WEB_DIST_DIR=/opt/aiagent/rust-web-dist`）を `/` で直接配信する（Node.js / Vite dev server 不要）。
- **Local Device Agent**: **Windows 専用**（`client/windows/device-service` + `device-drivers` + Named Pipe IPC + DPAPI + 署名付き WSS）。Android / iOS / Web / Linux / macOS はリモート UI クライアントのみであり、非 Windows プラットフォームへのローカルデバイスドライバ移植はスコープ外。

---

## 2. Operator CLI (`aiagent-ops`) および Docker-First 導入手順

標準エントリポイント:
- ワンラインインストーラ: `sh deploy/scripts/install.sh --profile standard-4g`（`core-2g` / `standard-4g` / `expanded-8g`）
- Operator CLI: `./deploy/scripts/aiagent-ops <subcommand>` （または `python -m aiagent_core.ops <subcommand>`）
- 秘密（DSN / トークン / API キー）は CLI 引数に渡さない。`--dsn-file <path>` または `AIAGENT_MIGRATE_DSN_FILE` を使用する。

### A. 本番環境（Docker-First Standard — 既定）

```bash
# 1. 前提検査・実行計画確認（read-only）
./deploy/scripts/aiagent-ops --profile production doctor
./deploy/scripts/aiagent-ops --profile production plan

# 2. 秘密生成・イメージビルド（api イメージへ Rust/WASM バンドルを自動同梱）
sudo sh deploy/scripts/gen-secrets.sh
# （deploy/compose/secrets/anthropic_api_key 等へ実プロバイダ鍵を配置、deploy/compose/egress.json を作成）
sh deploy/docker/build.sh --verify-entrypoints

# 3. Docker 隔離アテステーション発行（Ed25519 署名、/run/aiagent/attestation へマウント）
./deploy/scripts/aiagent-ops docker-attest --project aiagent

# 4. 起動・状態確認（例: standard-4g。低メモリ機は compose.core-2g.yaml を指定）
docker compose -p aiagent -f deploy/compose/compose.yaml -f deploy/compose/compose.standard-4g.yaml up -d --wait
./deploy/scripts/aiagent-ops --profile production status
```

任意オプトインプロファイル（既定 OFF）:
- **Windows Device Gateway (`--profile device`)**: `compose.edge-l7.yaml` + `compose.device-gateway.yaml` を明示指定し、`AIAGENT_DEVICE_ENABLED=1` および `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=1`（および対応する署名・認可設定）をオプトインした場合のみ有効化。
- **Cloudflare Tunnel (`--profile cloudflare`)**: `deploy/ingress/cloudflare-tunnel/compose.cloudflared.yaml`（外部公開が必要な場合のみの任意プロファイル）。

### B. 開発環境（単一ホスト Docker Compose）

```bash
./deploy/scripts/aiagent-ops --profile development doctor
sudo sh deploy/scripts/gen-secrets.sh
./deploy/scripts/aiagent-ops --profile development install --yes --build-web --build-images
./deploy/scripts/aiagent-ops --profile development start --project aiagentdev
./deploy/scripts/aiagent-ops --profile development status
./deploy/scripts/aiagent-ops --profile development stop --project aiagentdev --drain-seconds 30
```

> Note: 永続ボリューム (`pgdata`, `memory_tombstones`, `privacy_storage`) を残すため `down -v` は使わない。

### C. Legacy 2VM KVM 本番環境（任意の高隔離プロファイル）

実 KVM ホスト（`/dev/kvm` + `qemu-kvm` + `libvirt-daemon-system` + `cloud-image-utils`）でのみ実行する。

```bash
sudo BASE_SHA256=<ubuntu-cloudimg-sha256> bash deploy/kvm/provision.sh
sudo sh deploy/scripts/gen-secrets.sh
sh deploy/docker/build.sh
sudo bash deploy/kvm/verify-topology.sh   # -> /etc/aiagent/isolation.json
AIAGENT_DEPLOYMENT_MODE=kvm ./deploy/scripts/aiagent-ops --profile production start --project aiagent
```

実 KVM が存在しない環境では `python3 deploy/kvm/acceptance.py capabilities` が `BLOCKED_HOST_UNAVAILABLE` を返す。手順詳細は [deploy/kvm/ACCEPTANCE.md](kvm/ACCEPTANCE.md) を参照。

### D. Upgrade / Backup / Quarantined Restore

```bash
# スキーマアップグレード（forward-only; 本番 down 禁止）
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn upgrade --dry-run
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn upgrade --mode offline

# バックアップ（DB + 暗号化 Artifact + 非秘密 key 参照 + SHA-256 manifest; 平文秘密を含めない）
./deploy/scripts/aiagent-ops --dsn-file deploy/compose/secrets/migrate_dsn backup \
  --out-dir /var/backups/aiagent/$(date -u +%Y%m%dT%H%M%SZ) \
  --artifact-dir memory_tombstones=/var/lib/aiagent/memory-tombstones

# 隔離ターゲットへのリストア（復元後に自動 quarantine + 外部 Erasure Tombstone 検証・再適用）
./deploy/scripts/aiagent-ops restore \
  --backup-dir /var/backups/aiagent/<snapshot> \
  --target-dsn-file /run/secrets/quarantine_migrate_dsn \
  --tombstone-log-path /var/lib/aiagent/memory-tombstones/erasure.jsonl \
  --tombstone-hmac-key-file deploy/compose/secrets/memory_tombstone_hmac_key \
  --ack-isolated-target
```

---

## 3. 運用インターフェース契約・環境変数

### プロファイル・基本環境変数
- `AIAGENT_PROFILE`: `"production"` | `"development"` | `"test"`（未指定既定は `"production"`）
- `AIAGENT_DEPLOYMENT_MODE`: `"docker"`（既定） | `"kvm"`（レガシー 2VM）
- `AIAGENT_RESOURCE_PROFILE`: `"core-2g"` | `"standard-4g"`（既定） | `"expanded-8g"`
- `AIAGENT_ATTESTATION_DIR`: Docker 本番既定 `/run/aiagent/attestation`（Ed25519 検証鍵 `AIAGENT_ATTESTATION_VERIFY_KEY_FILE=/run/secrets/attestation_verify_key`）
- `AIAGENT_ISOLATION_ATTESTATION_FILE`: Legacy KVM 本番既定 `/etc/aiagent/isolation.json`（`compose.kvm-legacy.yaml` のみ）
- `AIAGENT_RUST_WEB_DIST_DIR`: 本番 `api` イメージ既定 `/opt/aiagent/rust-web-dist`
- `AIAGENT_DRAIN_S`: グレースフル停止期限秒（Compose `stop_grace_period: 30s` 整合、gateway 既定 `20` / runtime 既定 `25`）

### Health / Readiness エンドポイント契約 (`aiagent_core.service.Lifecycle`)
- Compose 全常駐サービス（`api`: `8080`、他サービス: `AIAGENT_HEALTH_HOST=0.0.0.0`, `AIAGENT_HEALTH_PORT=9100`）は以下を公開:
  - `GET /healthz` -> `200 {"status": "alive", "service": "<name>"}`
  - `GET /readyz` -> `200 {"ready": true, "checks": {...}}` または `503 {"ready": false, "checks": {...}}`
- **Resource Governance 単一権威**: `aiagent_core.resources.ResourceGovernor` が cgroup / RSS / PSI / キュー深度 / リーク回収の唯一の実行時権威（`HostResourceGovernor` は非推奨の互換シムとして `ResourceGovernor` へ委譲）。

### 機能フラグ・Default-Off / Opt-In 契約
- 無効時は SDK import や外部通信・任意ワーカー起動を行わない。`core-2g` プロファイルでは任意ワーカー（Watch / Event Ingestion / Semantic Memory）を既定で無効化する。
- 本番 (`AIAGENT_PROFILE=production`) 既定値（すべて default-off、明示オプトインと前提アテステーションが必要）:
  - `AIAGENT_DEVICE_ENABLED=0`（Windows Device Gateway / Control Plane オプトイン）
  - `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=0`（実 Windows ドライバ実行オプトイン）
  - `AIAGENT_WATCH_AUTO_DISPATCH_ENABLED=0`（CAMP-H 監視自動ディスパッチ契約に従い既定 OFF）
  - `AIAGENT_EVENT_INGESTION_ENABLED=0` / `AIAGENT_EVENT_INGESTION_AUTO_WORKER=0`（CAMP-H イベント取り込み契約に従い既定 OFF）
  - `AIAGENT_MEMORY_SEMANTIC_ENABLED=0`
  - `AIAGENT_MEMORY_AUTOSAVE_ENABLED=0`
