#!/usr/bin/env sh
# Host-side updater for aiagent Quickstart (zero extra containers, zero docker.sock in containers).
#
# Modes:
#   --process-once         Process a pending ./.aiagent-updater/update-request.json once (for systemd.path)
#   --watch                Poll ./.aiagent-updater/update-request.json in a lightweight loop (fallback without systemd)
#   --check                Check GHCR for a newer image digest and write update-status.json
#   --apply                Take pre-update pg_dump, pull new image, stop app services, up -d, wait /readyz
#
# Options:
#   -f, --file <path>      Path to compose.quickstart.yaml (auto-detected by default)
#   -t, --tag <tag>        Target image tag (overrides TAG in .env; e.g. main, latest)
#   --updater-dir <dir>    Shared trigger directory (default: <compose_dir>/.aiagent-updater)
#   --backup-dir <dir>     Pre-update PostgreSQL backup dir (default: <compose_dir>/backups)
#   --no-backup            Skip pre-update pg_dump backup
#   --drain-seconds <sec>  Graceful stop timeout (default: 30)
#   --ready-timeout <sec>  Max seconds to wait for /readyz HTTP 200 (default: 90)
#   --poll-interval <sec>  Poll interval for --watch mode (default: 2)
#   --dry-run              Print planned actions without changing anything
#   -h, --help             Show this help message
set -eu

MODE=""
COMPOSE_FILE=""
TAG_OVERRIDE=""
UPDATER_DIR=""
BACKUP_DIR=""
DO_BACKUP=1
DRAIN_SECONDS="${AIAGENT_DRAIN_S:-30}"
READY_TIMEOUT="${AIAGENT_READY_TIMEOUT:-90}"
POLL_INTERVAL="${AIAGENT_UPDATER_POLL_S:-2}"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: sh host-updater.sh [--process-once|--watch|--check|--apply] [options]

Host-side updater for aiagent Quickstart.
Watches <compose_dir>/.aiagent-updater/update-request.json (triggered from the Web UI)
or runs directly from the terminal without mounting /var/run/docker.sock into any container.

Modes:
  --process-once         Process one pending UI request file (used by systemd.path)
  --watch                Lightweight polling loop (for environments without systemd)
  --check                Check GHCR for updates and refresh update-status.json
  --apply                Run full safe update (backup -> pull -> stop -> migrate/up -> readyz)

Options:
  -f, --file <path>      Path to compose.quickstart.yaml (auto-detected)
  -t, --tag <tag>        Image tag (e.g. main, latest; validated against ^[A-Za-z0-9._-]{1,64}$)
  --updater-dir <dir>    Trigger directory (default: <compose_dir>/.aiagent-updater)
  --backup-dir <dir>     Backup directory (default: <compose_dir>/backups)
  --no-backup            Skip pre-update pg_dump backup
  --drain-seconds <sec>  Graceful stop timeout (default: 30)
  --ready-timeout <sec>  Wait timeout for /readyz (default: 90)
  --poll-interval <sec>  Poll interval for --watch (default: 2)
  --dry-run              Print planned actions without executing changes
  -h, --help             Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --process-once) MODE="process-once" ;;
    --watch) MODE="watch" ;;
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --file|-f) shift; COMPOSE_FILE="${1:-}" ;;
    --tag|-t) shift; TAG_OVERRIDE="${1:-}" ;;
    --updater-dir) shift; UPDATER_DIR="${1:-}" ;;
    --backup-dir) shift; BACKUP_DIR="${1:-}" ;;
    --no-backup) DO_BACKUP=0 ;;
    --drain-seconds) shift; DRAIN_SECONDS="${1:-}" ;;
    --ready-timeout) shift; READY_TIMEOUT="${1:-}" ;;
    --poll-interval) shift; POLL_INTERVAL="${1:-}" ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[aiagent-host-updater] ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -n "$MODE" ] || MODE="apply"

if [ -z "$COMPOSE_FILE" ]; then
  if [ -f "./compose.quickstart.yaml" ]; then
    COMPOSE_FILE="./compose.quickstart.yaml"
  elif [ -f "./deploy/compose/compose.quickstart.yaml" ]; then
    COMPOSE_FILE="./deploy/compose/compose.quickstart.yaml"
  else
    echo "[aiagent-host-updater] ERROR: compose.quickstart.yaml not found. Pass --file <path>." >&2
    exit 1
  fi
fi

if [ ! -f "$COMPOSE_FILE" ]; then
  echo "[aiagent-host-updater] ERROR: compose file not found: $COMPOSE_FILE" >&2
  exit 1
fi

COMPOSE_DIR="$(cd "$(dirname "$COMPOSE_FILE")" && pwd)"
COMPOSE_FILE="$COMPOSE_DIR/$(basename "$COMPOSE_FILE")"
ENV_FILE="$COMPOSE_DIR/.env"
[ -n "$UPDATER_DIR" ] || UPDATER_DIR="$COMPOSE_DIR/.aiagent-updater"
[ -n "$BACKUP_DIR" ] || BACKUP_DIR="$COMPOSE_DIR/backups"

REQ_FILE="$UPDATER_DIR/update-request.json"
STATUS_FILE="$UPDATER_DIR/update-status.json"
LOCK_DIR="$UPDATER_DIR/.lock"

read_env_value() {
  key="$1"
  if [ -f "$ENV_FILE" ]; then
    awk -F= -v k="$key" '
      $0 ~ "^[[:space:]]*" k "=" {
        sub("^[[:space:]]*" k "=", "", $0)
        gsub(/^["'\'']|["'\'']$/, "", $0)
        val = $0
      }
      END { if (val != "") print val }
    ' "$ENV_FILE"
  fi
}

validate_tag() {
  t="$1"
  case "$t" in
    ""|*[!A-Za-z0-9._-]*) return 1 ;;
  esac
  if [ "${#t}" -gt 64 ]; then
    return 1
  fi
  return 0
}

ENV_TAG="$(read_env_value TAG)"
ENV_PORT="$(read_env_value AIAGENT_PORT)"
ENV_BIND_HOST="$(read_env_value AIAGENT_BIND_HOST)"

DEFAULT_TAG="${TAG_OVERRIDE:-${TAG:-${ENV_TAG:-latest}}}"
if ! validate_tag "$DEFAULT_TAG"; then
  echo "[aiagent-host-updater] ERROR: invalid tag '$DEFAULT_TAG'." >&2
  exit 2
fi

PORT="${AIAGENT_PORT:-${ENV_PORT:-8080}}"
BIND_HOST="${AIAGENT_BIND_HOST:-${ENV_BIND_HOST:-127.0.0.1}}"
PROBE_HOST="$BIND_HOST"
case "$PROBE_HOST" in
  0.0.0.0|::|"[::]"|"") PROBE_HOST="127.0.0.1" ;;
esac
READYZ_URL="http://${PROBE_HOST}:${PORT}/readyz"

now_utc() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

write_status_json() {
  # Args: state step target_tag current_id latest_digest update_avail message backup_file req_id
  st_state="$1"
  st_step="$2"
  st_tag="$3"
  st_cur="$4"
  st_lat="$5"
  st_avail="$6"
  st_msg="$7"
  st_bak="$8"
  st_req="$9"
  mkdir -p "$UPDATER_DIR"
  python3 - "$STATUS_FILE" "$st_state" "$st_step" "$st_tag" "$st_cur" "$st_lat" "$st_avail" "$st_msg" "$st_bak" "$st_req" "$(now_utc)" <<'PY'
import json, os, sys
path, state, step, tag, cur, lat, avail, msg, bak, req_id, ts = sys.argv[1:12]
payload = {
    "hostReady": True,
    "state": state,
    "step": step,
    "targetTag": tag,
    "currentImageId": cur or None,
    "latestDigest": lat or None,
    "updateAvailable": True if avail == "true" else (False if avail == "false" else None),
    "message": msg,
    "backupFile": bak or None,
    "lastRequestId": req_id or None,
    "updatedAt": ts,
}
tmp = f"{path}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, ensure_ascii=False, indent=2)
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY
}

get_running_image_info() {
  target_img="$1"
  cur_id="$(docker compose -f "$COMPOSE_FILE" ps -q api 2>/dev/null | head -n 1 | xargs -r docker inspect --format '{{.Image}}' 2>/dev/null || true)"
  if [ -z "$cur_id" ]; then
    cur_id="$(docker image inspect --format '{{.Id}}' "$target_img" 2>/dev/null || true)"
  fi
  printf '%s' "$cur_id"
}

get_local_repo_digest() {
  target_img="$1"
  docker image inspect --format '{{range .RepoDigests}}{{.}}{{"\n"}}{{end}}' "$target_img" 2>/dev/null \
    | awk -F'@' '/@sha256:/ {print $2; exit}' || true
}

get_remote_manifest_digest() {
  target_img="$1"
  # Try docker manifest inspect -v (works with public GHCR without extra tools)
  raw="$(docker manifest inspect -v "$target_img" 2>/dev/null || true)"
  if [ -n "$raw" ]; then
    printf '%s' "$raw" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if isinstance(data, list) and data:
    d = data[0].get("Descriptor", {}).get("digest") or data[0].get("Ref")
    if d:
        print(d)
elif isinstance(data, dict):
    d = data.get("Descriptor", {}).get("digest")
    if d:
        print(d)
' || true
    return 0
  fi
  # Fallback: docker buildx imagetools inspect
  docker buildx imagetools inspect "$target_img" 2>/dev/null | awk '/^Digest:/ {print $2; exit}' || true
}

do_check() {
  tag="$1"
  req_id="${2:-}"
  target_img="ghcr.io/choko510/aiagent:${tag}"
  cur_id="$(get_running_image_info "$target_img")"
  local_dig="$(get_local_repo_digest "$target_img")"
  write_status_json "checking" "check" "$tag" "$cur_id" "" "" "GHCR の最新イメージを確認しています..." "" "$req_id"

  remote_dig="$(get_remote_manifest_digest "$target_img")"
  if [ -z "$remote_dig" ]; then
    write_status_json "idle" "checked" "$tag" "$cur_id" "" "" "最新イメージのダイジェスト取得に失敗しました（ネットワークまたはタグを確認してください）。" "" "$req_id"
    return 0
  fi

  if [ -n "$local_dig" ] && [ "$local_dig" = "$remote_dig" ]; then
    write_status_json "idle" "checked" "$tag" "$cur_id" "$remote_dig" "false" "最新のイメージで稼働中です。" "" "$req_id"
  else
    write_status_json "idle" "checked" "$tag" "$cur_id" "$remote_dig" "true" "新しいバージョンが利用可能です（アップデートを実行できます）。" "" "$req_id"
  fi
}

do_apply() {
  tag="$1"
  req_id="${2:-}"
  target_img="ghcr.io/choko510/aiagent:${tag}"
  cur_id="$(get_running_image_info "$target_img")"

  if [ "$DRY_RUN" = "1" ]; then
    echo "[aiagent-host-updater] [dry-run] mode=$MODE compose=$COMPOSE_FILE image=$target_img backup=$DO_BACKUP readyz=$READYZ_URL"
    return 0
  fi

  write_status_json "updating" "pull" "$tag" "$cur_id" "" "" "新イメージ ($target_img) を取得しています..." "" "$req_id"
  if ! TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" pull; then
    write_status_json "failed" "pull" "$tag" "$cur_id" "" "" "イメージの取得 (docker compose pull) に失敗しました。サービスは継続稼働中です。" "" "$req_id"
    return 1
  fi

  new_id="$(docker image inspect --format '{{.Id}}' "$target_img" 2>/dev/null || true)"
  new_dig="$(get_local_repo_digest "$target_img")"

  backup_file=""
  if [ "$DO_BACKUP" = "1" ]; then
    pg_cid="$(docker compose -f "$COMPOSE_FILE" ps -q postgres 2>/dev/null || true)"
    if [ -n "$pg_cid" ] && [ "$(docker inspect -f '{{.State.Running}}' "$pg_cid" 2>/dev/null || echo false)" = "true" ]; then
      write_status_json "updating" "backup" "$tag" "$cur_id" "$new_dig" "" "更新前の PostgreSQL バックアップを取得しています..." "" "$req_id"
      mkdir -p "$BACKUP_DIR"
      stamp="$(date -u +%Y%m%dT%H%M%SZ)"
      tmp_sql="$BACKUP_DIR/.aiagent-pre-update-${stamp}.$$.sql"
      backup_file="$BACKUP_DIR/aiagent-pre-update-${stamp}.sql.gz"
      if docker compose -f "$COMPOSE_FILE" exec -T postgres pg_dump -U postgres -d aiagent > "$tmp_sql"; then
        if command -v gzip >/dev/null 2>&1; then
          gzip -c "$tmp_sql" > "$backup_file"
          rm -f "$tmp_sql"
        else
          backup_file="$BACKUP_DIR/aiagent-pre-update-${stamp}.sql"
          mv "$tmp_sql" "$backup_file"
        fi
        chmod 600 "$backup_file" 2>/dev/null || true
      else
        rm -f "$tmp_sql" "$backup_file"
        write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "更新前 DB バックアップに失敗したため、アップデートを中断しました。" "" "$req_id"
        return 1
      fi
    fi
  fi

  write_status_json "updating" "stop" "$tag" "$cur_id" "$new_dig" "" "アプリコンテナをグレースフル停止しています..." "$backup_file" "$req_id"
  TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" \
    stop -t "$DRAIN_SECONDS" edge api runtime relay model-gateway tool-gateway sentinel cell 2>/dev/null || true

  write_status_json "updating" "migrate_and_start" "$tag" "$new_id" "$new_dig" "" "DB マイグレーションと新コンテナを起動しています..." "$backup_file" "$req_id"
  if ! TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" up -d --remove-orphans; then
    write_status_json "failed" "migrate_and_start" "$tag" "$new_id" "$new_dig" "" "コンテナの再起動 (docker compose up -d) に失敗しました。" "$backup_file" "$req_id"
    return 1
  fi

  write_status_json "updating" "readyz" "$tag" "$new_id" "$new_dig" "" "サーバーの起動完了 (/readyz) を待機しています..." "$backup_file" "$req_id"
  elapsed=0
  ready=0
  while [ "$elapsed" -lt "$READY_TIMEOUT" ]; do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --max-time 3 "$READYZ_URL" >/dev/null 2>&1; then
        ready=1
        break
      fi
    elif command -v python3 >/dev/null 2>&1; then
      if python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('$READYZ_URL', timeout=3).status == 200 else 1)" >/dev/null 2>&1; then
        ready=1
        break
      fi
    else
      ready=1
      break
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done

  if [ "$ready" != "1" ]; then
    write_status_json "failed" "readyz" "$tag" "$new_id" "$new_dig" "" "/readyz が ${READY_TIMEOUT} 秒以内に応答しませんでした。docker compose logs api migrate を確認してください。" "$backup_file" "$req_id"
    return 1
  fi

  write_status_json "succeeded" "done" "$tag" "$new_id" "$new_dig" "false" "アップデートが完了しました。" "$backup_file" "$req_id"
  return 0
}

process_pending_request() {
  [ -f "$REQ_FILE" ] || return 0
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    return 0
  fi
  trap 'rmdir "$LOCK_DIR" 2>/dev/null || true' EXIT INT TERM

  parsed="$(python3 - "$REQ_FILE" <<'PY'
import json, re, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    sys.exit(1)
action = str(data.get("action") or "").strip()
tag = str(data.get("tag") or "").strip()
req_id = str(data.get("requestId") or "").strip()
if action not in ("check", "apply"):
    sys.exit(2)
if tag and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tag):
    sys.exit(3)
print(f"{action}\t{tag}\t{req_id}")
PY
)" || {
    rm -f "$REQ_FILE"
    rmdir "$LOCK_DIR" 2>/dev/null || true
    trap - EXIT INT TERM
    return 0
  }

  rm -f "$REQ_FILE"

  req_action="$(printf '%s' "$parsed" | cut -f1)"
  req_tag="$(printf '%s' "$parsed" | cut -f2)"
  req_id="$(printf '%s' "$parsed" | cut -f3)"
  eff_tag="${req_tag:-$DEFAULT_TAG}"

  if [ "$req_action" = "check" ]; then
    do_check "$eff_tag" "$req_id" || true
  elif [ "$req_action" = "apply" ]; then
    do_apply "$eff_tag" "$req_id" || true
  fi

  rmdir "$LOCK_DIR" 2>/dev/null || true
  trap - EXIT INT TERM
}

if [ "$DRY_RUN" = "1" ]; then
  echo "[aiagent-host-updater] [dry-run] mode=$MODE compose=$COMPOSE_FILE tag=$DEFAULT_TAG updater_dir=$UPDATER_DIR readyz=$READYZ_URL"
  exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[aiagent-host-updater] ERROR: docker CLI not found." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "[aiagent-host-updater] ERROR: python3 is required." >&2
  exit 1
fi

mkdir -p "$UPDATER_DIR"

case "$MODE" in
  check)
    do_check "$DEFAULT_TAG" "cli-check"
    ;;
  apply)
    do_apply "$DEFAULT_TAG" "cli-apply"
    ;;
  process-once)
    if [ ! -f "$STATUS_FILE" ]; then
      cur_id="$(get_running_image_info "ghcr.io/choko510/aiagent:${DEFAULT_TAG}")"
      write_status_json "idle" "ready" "$DEFAULT_TAG" "$cur_id" "" "" "ホスト側アップデーター待機中" "" ""
    fi
    process_pending_request
    ;;
  watch)
    cur_id="$(get_running_image_info "ghcr.io/choko510/aiagent:${DEFAULT_TAG}")"
    write_status_json "idle" "ready" "$DEFAULT_TAG" "$cur_id" "" "" "ホスト側アップデーター待機中 (watch)" "" ""
    echo "[aiagent-host-updater] watching $REQ_FILE (poll=${POLL_INTERVAL}s)..."
    while true; do
      process_pending_request
      sleep "$POLL_INTERVAL"
    done
    ;;
esac
