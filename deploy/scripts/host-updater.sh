#!/usr/bin/env sh
# Host-side updater for aiagent Quickstart (zero extra containers, zero docker.sock in containers).
#
# Modes:
#   --process-once         Process a pending ./.aiagent-updater/update-request.json once (for systemd.path)
#   --watch                Poll ./.aiagent-updater/update-request.json in a lightweight loop (fallback without systemd)
#   --check                Check GHCR for a newer image digest and write update-status.json
#   --apply                Take pre-update pg_dump, pull new image, stop app services, up -d, wait /readyz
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
  -t, --tag <tag>        Image tag (e.g. main, latest; validated against ^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$)
  --updater-dir <dir>    Trigger directory (default: <compose_dir>/.aiagent-updater)
  --backup-dir <dir>     Backup directory (default: <compose_dir>/backups)
  --no-backup            Skip pre-update pg_dump backup
  --drain-seconds <sec>  Graceful stop timeout (default: 30)
  --ready-timeout <sec>  Wait timeout for /readyz (default: 90)
  --poll-interval <sec>  Poll interval for --watch (default: 2)
  --dry-run              Print planned actions without executing changes
  -h, --help             Show this help message
EOF
}

require_opt_arg() {
  if [ "$2" -lt 2 ]; then
    echo "[aiagent-host-updater] ERROR: option $1 requires an argument." >&2
    exit 2
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --process-once) MODE="process-once" ;;
    --watch) MODE="watch" ;;
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --file|-f) require_opt_arg "$1" "$#"; shift; COMPOSE_FILE="$1" ;;
    --tag|-t) require_opt_arg "$1" "$#"; shift; TAG_OVERRIDE="$1" ;;
    --updater-dir) require_opt_arg "$1" "$#"; shift; UPDATER_DIR="$1" ;;
    --backup-dir) require_opt_arg "$1" "$#"; shift; BACKUP_DIR="$1" ;;
    --no-backup) DO_BACKUP=0 ;;
    --drain-seconds) require_opt_arg "$1" "$#"; shift; DRAIN_SECONDS="$1" ;;
    --ready-timeout) require_opt_arg "$1" "$#"; shift; READY_TIMEOUT="$1" ;;
    --poll-interval) require_opt_arg "$1" "$#"; shift; POLL_INTERVAL="$1" ;;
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

# Place lock file OUTSIDE the container-writable shared directory so an untrusted
# container process can never create or tamper with the host lock.
LOCK_KEY="$(printf '%s' "$COMPOSE_FILE" | cksum | awk '{print $1}')"
if [ "$(id -u)" -eq 0 ] && [ -d "/run" ]; then
  LOCK_BASE="/run"
elif [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "${XDG_RUNTIME_DIR}" ]; then
  LOCK_BASE="${XDG_RUNTIME_DIR}"
else
  LOCK_BASE="/tmp"
fi
LOCK_FILE="${AIAGENT_UPDATER_LOCK_FILE:-${LOCK_BASE}/aiagent-updater-${LOCK_KEY}.lock}"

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
    ""|[.-]*|*[!A-Za-z0-9._-]*) return 1 ;;
  esac
  if [ "${#t}" -gt 64 ]; then
    return 1
  fi
  return 0
}

validate_uint() {
  case "$1" in
    ""|*[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

validate_host() {
  case "$1" in
    ""|*[!A-Za-z0-9.:-]*) return 1 ;;
    *) return 0 ;;
  esac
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
if ! validate_uint "$PORT"; then
  PORT="8080"
fi
BIND_HOST="${AIAGENT_BIND_HOST:-${ENV_BIND_HOST:-127.0.0.1}}"
PROBE_HOST="$BIND_HOST"
case "$PROBE_HOST" in
  0.0.0.0|::|"[::]"|"") PROBE_HOST="127.0.0.1" ;;
esac
if ! validate_host "$PROBE_HOST"; then
  PROBE_HOST="127.0.0.1"
fi
READYZ_URL="http://${PROBE_HOST}:${PORT}/readyz"

now_utc() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

host_oci_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64' ;;
    aarch64|arm64) printf 'arm64' ;;
    armv7l) printf 'arm' ;;
    *) uname -m ;;
  esac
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
import json, os, sys, tempfile

path, state, step, tag, cur, lat, avail, msg, bak, req_id, ts = sys.argv[1:12]
bak_name = os.path.basename(bak) if bak else None
payload = {
    "hostReady": True,
    "state": state,
    "step": step,
    "targetTag": tag,
    "currentImageId": cur or None,
    "latestDigest": lat or None,
    "updateAvailable": True if avail == "true" else (False if avail == "false" else None),
    "message": msg,
    "backupFile": bak_name,
    "lastRequestId": req_id or None,
    "updatedAt": ts,
}
parent = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(prefix=".update-status.", suffix=".tmp", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

get_running_image_info() {
  target_img="$1"
  cid="$(docker compose -f "$COMPOSE_FILE" ps -q api 2>/dev/null | head -n 1 || true)"
  cur_id=""
  if [ -n "$cid" ]; then
    cur_id="$(docker inspect --format '{{.Image}}' "$cid" 2>/dev/null || true)"
  fi
  if [ -z "$cur_id" ]; then
    cur_id="$(docker image inspect --format '{{.Id}}' "$target_img" 2>/dev/null || true)"
  fi
  printf '%s' "$cur_id"
}

get_local_repo_digests() {
  ref="$1"
  docker image inspect --format '{{range .RepoDigests}}{{.}}{{"\n"}}{{end}}' "$ref" 2>/dev/null \
    | awk -F'@' '/@sha256:/ {print $2}' || true
}

get_remote_manifest_digests() {
  target_img="$1"
  arch="$(host_oci_arch)"
  # Prefer buildx imagetools inspect --raw or manifest inspect -v and emit both index & arch digests.
  index_dig="$(docker buildx imagetools inspect "$target_img" 2>/dev/null | awk '/^Digest:/ {print $2; exit}' || true)"
  raw="$(docker manifest inspect -v "$target_img" 2>/dev/null || true)"
  REMOTE_MANIFEST_RAW="$raw" python3 - "$arch" "$index_dig" <<'PY'
import json, os, sys

arch = sys.argv[1]
index_dig = sys.argv[2].strip()
raw = os.environ.get("REMOTE_MANIFEST_RAW", "").strip()
digests = []
if index_dig:
    digests.append(index_dig)
if raw:
    try:
        data = json.loads(raw)
    except Exception:
        data = None
    items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for item in items:
        desc = item.get("Descriptor") if isinstance(item, dict) else None
        if not isinstance(desc, dict):
            continue
        plat = desc.get("platform") or {}
        if not plat or (plat.get("architecture") == arch and plat.get("os", "linux") == "linux"):
            d = desc.get("digest")
            if d and d not in digests:
                digests.append(d)
    if not digests and items:
        d = (items[0].get("Descriptor") or {}).get("digest")
        if d:
            digests.append(d)
for d in digests:
    print(d)
PY
}

probe_readyz() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "$READYZ_URL" >/dev/null 2>&1
    return $?
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$READYZ_URL" <<'PY' >/dev/null 2>&1
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=3) as resp:
    sys.exit(0 if resp.status == 200 else 1)
PY
    return $?
  fi
  return 0
}

do_check() {
  tag="$1"
  req_id="${2:-}"
  target_img="ghcr.io/choko510/aiagent:${tag}"
  cur_id="$(get_running_image_info "$target_img")"
  local_ref="${cur_id:-$target_img}"
  local_digs="$(get_local_repo_digests "$local_ref")"
  write_status_json "checking" "check" "$tag" "$cur_id" "" "" "GHCR の最新イメージを確認しています..." "" "$req_id" || return 1

  remote_digs="$(get_remote_manifest_digests "$target_img" || true)"
  primary_remote="$(printf '%s\n' "$remote_digs" | head -n 1)"
  if [ -z "$primary_remote" ]; then
    write_status_json "idle" "checked" "$tag" "$cur_id" "" "" "最新イメージのダイジェスト取得に失敗しました（ネットワークまたはタグを確認してください）。" "" "$req_id" || true
    return 0
  fi

  matched=0
  for ld in $local_digs; do
    for rd in $remote_digs; do
      if [ "$ld" = "$rd" ]; then
        matched=1
        break
      fi
    done
    [ "$matched" = "1" ] && break
  done

  if [ "$matched" = "1" ]; then
    write_status_json "idle" "checked" "$tag" "$cur_id" "$primary_remote" "false" "最新のイメージで稼働中です。" "" "$req_id" || true
  else
    write_status_json "idle" "checked" "$tag" "$cur_id" "$primary_remote" "true" "新しいバージョンが利用可能です（アップデートを実行できます）。" "" "$req_id" || true
  fi
  return 0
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

  write_status_json "updating" "pull" "$tag" "$cur_id" "" "" "新イメージ ($target_img) を取得しています..." "" "$req_id" || return 1
  if ! TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" pull; then
    write_status_json "failed" "pull" "$tag" "$cur_id" "" "" "イメージの取得 (docker compose pull) に失敗しました。サービスは継続稼働中です。" "" "$req_id" || true
    return 1
  fi

  new_id="$(docker image inspect --format '{{.Id}}' "$target_img" 2>/dev/null || true)"
  new_dig="$(get_local_repo_digests "$target_img" | head -n 1)"

  backup_file=""
  if [ "$DO_BACKUP" = "1" ]; then
    pg_cid="$(docker compose -f "$COMPOSE_FILE" ps -q postgres 2>/dev/null | head -n 1 || true)"
    pg_running="false"
    if [ -n "$pg_cid" ]; then
      pg_running="$(docker inspect -f '{{.State.Running}}' "$pg_cid" 2>/dev/null || echo false)"
    fi
    if [ "$pg_running" != "true" ]; then
      write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "PostgreSQL コンテナが稼働していないため更新前バックアップを取得できず中断しました。" "" "$req_id" || true
      return 1
    fi

    write_status_json "updating" "backup" "$tag" "$cur_id" "$new_dig" "" "更新前の PostgreSQL バックアップを取得しています..." "" "$req_id" || return 1
    if ! mkdir -p "$BACKUP_DIR"; then
      write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "バックアップディレクトリの作成に失敗しました。" "" "$req_id" || true
      return 1
    fi
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    tmp_sql="$BACKUP_DIR/.aiagent-pre-update-${stamp}.$$.sql"
    backup_file="$BACKUP_DIR/aiagent-pre-update-${stamp}.sql.gz"
    if ! (umask 077 && docker compose -f "$COMPOSE_FILE" exec -T postgres pg_dump -U postgres -d aiagent > "$tmp_sql"); then
      rm -f "$tmp_sql" "$backup_file"
      write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "更新前 DB バックアップに失敗したため、アップデートを中断しました。" "" "$req_id" || true
      return 1
    fi
    if command -v gzip >/dev/null 2>&1; then
      if (umask 077 && gzip -c "$tmp_sql" > "$backup_file"); then
        rm -f "$tmp_sql"
      else
        rm -f "$backup_file"
        write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "バックアップの圧縮に失敗したためアップデートを中断しました（非圧縮ダンプは保持されています）。" "$tmp_sql" "$req_id" || true
        return 1
      fi
    else
      backup_file="$BACKUP_DIR/aiagent-pre-update-${stamp}.sql"
      if ! mv "$tmp_sql" "$backup_file"; then
        write_status_json "failed" "backup" "$tag" "$cur_id" "$new_dig" "" "バックアップファイルの保存に失敗したためアップデートを中断しました。" "" "$req_id" || true
        return 1
      fi
    fi
    chmod 600 "$backup_file" 2>/dev/null || true
  fi

  write_status_json "updating" "stop" "$tag" "$cur_id" "$new_dig" "" "アプリコンテナをグレースフル停止しています..." "$backup_file" "$req_id" || true
  TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" \
    stop -t "$DRAIN_SECONDS" edge api runtime relay model-gateway tool-gateway sentinel cell 2>/dev/null || true

  write_status_json "updating" "migrate_and_start" "$tag" "$new_id" "$new_dig" "" "DB マイグレーションと新コンテナを起動しています..." "$backup_file" "$req_id" || true
  if ! TAG="$tag" AIAGENT_IMAGE="$target_img" docker compose -f "$COMPOSE_FILE" up -d --remove-orphans; then
    if [ -n "$cur_id" ]; then
      AIAGENT_IMAGE="$cur_id" docker compose -f "$COMPOSE_FILE" up -d 2>/dev/null || true
    fi
    write_status_json "failed" "migrate_and_start" "$tag" "$cur_id" "$new_dig" "" "コンテナの再起動に失敗したため旧イメージでの復旧を試行しました。" "$backup_file" "$req_id" || true
    return 1
  fi

  write_status_json "updating" "readyz" "$tag" "$new_id" "$new_dig" "" "サーバーの起動完了 (/readyz) を待機しています..." "$backup_file" "$req_id" || true
  elapsed=0
  ready=0
  while [ "$elapsed" -lt "$READY_TIMEOUT" ]; do
    if probe_readyz; then
      ready=1
      break
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done

  if [ "$ready" != "1" ]; then
    if [ -n "$cur_id" ]; then
      AIAGENT_IMAGE="$cur_id" docker compose -f "$COMPOSE_FILE" up -d 2>/dev/null || true
    fi
    write_status_json "failed" "readyz" "$tag" "$new_id" "$new_dig" "" "/readyz が ${READY_TIMEOUT} 秒以内に応答しませんでした。docker compose logs api migrate を確認してください。" "$backup_file" "$req_id" || true
    return 1
  fi

  write_status_json "succeeded" "done" "$tag" "$new_id" "$new_dig" "false" "アップデートが完了しました。" "$backup_file" "$req_id" || true
  return 0
}

run_pending_request_locked() {
  [ -e "$REQ_FILE" ] || [ -L "$REQ_FILE" ] || return 0

  # Safely inspect & parse request file using O_NOFOLLOW + regular-file + 16 KiB size cap.
  parsed=""
  if ! parsed="$(python3 - "$REQ_FILE" <<'PY'
import json, os, re, stat, sys

path = sys.argv[1]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    fd = os.open(path, flags)
except OSError:
    sys.exit(1)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
        sys.exit(1)
    raw = os.read(fd, 16385)
    if len(raw) > 16384:
        sys.exit(1)
    data = json.loads(raw.decode("utf-8"))
finally:
    os.close(fd)

if not isinstance(data, dict):
    sys.exit(1)
action = str(data.get("action") or "").strip()
tag = str(data.get("tag") or "").strip()
req_id = str(data.get("requestId") or "").strip()
if action not in ("check", "apply"):
    sys.exit(2)
if tag and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", tag):
    sys.exit(3)
if req_id and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", req_id):
    sys.exit(4)
print(f"{action}\t{tag}\t{req_id}")
PY
)"; then
    rm -f "$REQ_FILE"
    return 0
  fi

  rm -f "$REQ_FILE"

  req_action="$(printf '%s' "$parsed" | cut -f1)"
  req_tag="$(printf '%s' "$parsed" | cut -f2)"
  req_id="$(printf '%s' "$parsed" | cut -f3)"
  eff_tag="${req_tag:-$DEFAULT_TAG}"

  if [ "$req_action" = "check" ]; then
    if ! do_check "$eff_tag" "$req_id"; then
      return 0
    fi
  elif [ "$req_action" = "apply" ]; then
    if ! do_apply "$eff_tag" "$req_id"; then
      return 0
    fi
  fi
  return 0
}

process_pending_request() {
  [ -e "$REQ_FILE" ] || [ -L "$REQ_FILE" ] || return 0
  if command -v flock >/dev/null 2>&1; then
    (
      flock -n 9 || exit 0
      run_pending_request_locked
    ) 9>"$LOCK_FILE"
  else
    # Fallback when flock is unavailable: PID-aware lock directory outside UPDATER_DIR.
    fb_lock="${LOCK_FILE}.d"
    if ! mkdir "$fb_lock" 2>/dev/null; then
      old_pid="$(cat "$fb_lock/pid" 2>/dev/null || true)"
      if [ -n "$old_pid" ] && ! kill -0 "$old_pid" 2>/dev/null; then
        rm -rf "$fb_lock"
        mkdir "$fb_lock" 2>/dev/null || return 0
      else
        return 0
      fi
    fi
    printf '%s' "$$" > "$fb_lock/pid" 2>/dev/null || true
    trap 'rm -rf "$fb_lock" 2>/dev/null || true' EXIT INT TERM
    run_pending_request_locked
    rm -rf "$fb_lock" 2>/dev/null || true
    trap - EXIT INT TERM
  fi
}

if [ "$DRY_RUN" = "1" ]; then
  echo "[aiagent-host-updater] [dry-run] mode=$MODE compose=$COMPOSE_FILE tag=$DEFAULT_TAG updater_dir=$UPDATER_DIR lock=$LOCK_FILE readyz=$READYZ_URL"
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
    write_status_json "idle" "ready" "$DEFAULT_TAG" "$cur_id" "" "" "ホスト側アップデーター稼働中 (--watch)" "" ""
    echo "[aiagent-host-updater] watching $REQ_FILE (poll=${POLL_INTERVAL}s, compose=$COMPOSE_FILE)"
    while true; do
      process_pending_request
      sleep "$POLL_INTERVAL"
    done
    ;;
  *)
    echo "[aiagent-host-updater] ERROR: invalid mode: $MODE" >&2
    exit 2
    ;;
esac
