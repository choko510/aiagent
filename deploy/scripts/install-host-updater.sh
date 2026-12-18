#!/usr/bin/env sh
# One-command installer for the host-side aiagent Quickstart updater (systemd.path).
#
# Usage:
#   sh install-host-updater.sh [--file ./compose.quickstart.yaml] [--system] [--uninstall]
#   curl -fsSL https://raw.githubusercontent.com/choko510/aiagent/main/deploy/scripts/install-host-updater.sh | sh
set -eu

COMPOSE_FILE=""
USE_SYSTEM=0
UNINSTALL=0
BRANCH="${AIAGENT_UPDATE_BRANCH:-main}"

while [ $# -gt 0 ]; do
  case "$1" in
    --file|-f) shift; COMPOSE_FILE="${1:-}" ;;
    --system) USE_SYSTEM=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --branch) shift; BRANCH="${1:-}" ;;
    -h|--help)
      cat <<'EOF'
Usage: sh install-host-updater.sh [options]

Registers a lightweight host-side systemd.path watcher so the aiagent Web UI
can trigger server updates with zero extra containers and zero docker.sock mounts.

Options:
  -f, --file <path>  Path to compose.quickstart.yaml (auto-detected)
  --system           Install into /etc/systemd/system (default: user systemd ~/.config/systemd/user)
  --uninstall        Stop and remove the systemd units
  --branch <branch>  GitHub branch when downloading host-updater.sh (default: main)
EOF
      exit 0
      ;;
    *) echo "[aiagent-updater-install] ERROR: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$COMPOSE_FILE" ]; then
  if [ -f "./compose.quickstart.yaml" ]; then
    COMPOSE_FILE="./compose.quickstart.yaml"
  elif [ -f "./deploy/compose/compose.quickstart.yaml" ]; then
    COMPOSE_FILE="./deploy/compose/compose.quickstart.yaml"
  else
    echo "[aiagent-updater-install] ERROR: compose.quickstart.yaml not found in current directory." >&2
    exit 1
  fi
fi

COMPOSE_DIR="$(cd "$(dirname "$COMPOSE_FILE")" && pwd)"
COMPOSE_PATH="$COMPOSE_DIR/$(basename "$COMPOSE_FILE")"
UPDATER_DIR="$COMPOSE_DIR/.aiagent-updater"
HOST_SCRIPT="$COMPOSE_DIR/host-updater.sh"

if [ "$USE_SYSTEM" = "1" ]; then
  UNIT_DIR="/etc/systemd/system"
  SYSTEMCTL="systemctl"
else
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  SYSTEMCTL="systemctl --user"
fi

if [ "$UNINSTALL" = "1" ]; then
  $SYSTEMCTL disable --now aiagent-updater.path 2>/dev/null || true
  $SYSTEMCTL stop aiagent-updater.service 2>/dev/null || true
  rm -f "$UNIT_DIR/aiagent-updater.path" "$UNIT_DIR/aiagent-updater.service"
  $SYSTEMCTL daemon-reload 2>/dev/null || true
  echo "[aiagent-updater-install] uninstalled aiagent-updater systemd units."
  exit 0
fi

# Ensure host-updater.sh is available next to compose.quickstart.yaml
SCRIPT_SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
if [ -n "$SCRIPT_SELF_DIR" ] && [ -f "$SCRIPT_SELF_DIR/host-updater.sh" ]; then
  cp "$SCRIPT_SELF_DIR/host-updater.sh" "$HOST_SCRIPT"
elif [ ! -f "$HOST_SCRIPT" ]; then
  echo "[aiagent-updater-install] downloading host-updater.sh from GitHub ($BRANCH)..."
  curl -fsSL "https://raw.githubusercontent.com/choko510/aiagent/${BRANCH}/deploy/scripts/host-updater.sh" -o "$HOST_SCRIPT"
fi
chmod +x "$HOST_SCRIPT"

# Prepare shared trigger directory (sticky bit 1777 so container UID 10001 and host user can exchange JSON safely)
mkdir -p "$UPDATER_DIR"
chmod 1777 "$UPDATER_DIR"

# Initialize status file so Web UI immediately sees hostReady=true
sh "$HOST_SCRIPT" --file "$COMPOSE_PATH" --process-once

if ! command -v systemctl >/dev/null 2>&1 || ! $SYSTEMCTL status >/dev/null 2>&1; then
  echo "[aiagent-updater-install] WARN: systemd is not active in this environment."
  echo "[aiagent-updater-install] Run the lightweight fallback watcher instead:"
  echo "  nohup sh \"$HOST_SCRIPT\" --file \"$COMPOSE_PATH\" --watch >/tmp/aiagent-updater.log 2>&1 &"
  exit 0
fi

mkdir -p "$UNIT_DIR"

cat > "$UNIT_DIR/aiagent-updater.service" <<EOF
[Unit]
Description=aiagent Quickstart Host Updater
After=docker.service

[Service]
Type=oneshot
WorkingDirectory=$COMPOSE_DIR
ExecStart=/bin/sh $HOST_SCRIPT --file $COMPOSE_PATH --process-once
EOF

cat > "$UNIT_DIR/aiagent-updater.path" <<EOF
[Unit]
Description=Watch aiagent Web UI update trigger

[Path]
PathExists=$UPDATER_DIR/update-request.json
PathChanged=$UPDATER_DIR/update-request.json
Unit=aiagent-updater.service

[Install]
WantedBy=default.target
EOF

$SYSTEMCTL daemon-reload
$SYSTEMCTL enable --now aiagent-updater.path

echo "[aiagent-updater-install] OK: aiagent-updater.path is active."
echo "[aiagent-updater-install] Trigger dir : $UPDATER_DIR"
echo "[aiagent-updater-install] You can now check and apply updates directly from Settings -> General in the Web UI."
