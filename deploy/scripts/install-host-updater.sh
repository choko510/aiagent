#!/usr/bin/env sh
# One-command installer for the host-side aiagent Quickstart updater (systemd.path).
#
# Usage:
#   sh install-host-updater.sh [--file ./compose.quickstart.yaml] [--system] [--uninstall]
#   curl -fsSL https://raw.githubusercontent.com/choko510/aiagent/main/deploy/scripts/install-host-updater.sh | sh
set -eu

systemd_escape() {
  printf '%s' "$1" | sed 's/%/%%/g'
}

require_opt_arg() {
  if [ "$2" -lt 2 ]; then
    echo "[aiagent-updater-install] ERROR: option $1 requires an argument." >&2
    exit 2
  fi
}

main() {
  COMPOSE_FILE=""
  USE_SYSTEM=0
  UNINSTALL=0
  BRANCH="${AIAGENT_UPDATE_BRANCH:-main}"

  while [ $# -gt 0 ]; do
    case "$1" in
      --file|-f) require_opt_arg "$1" "$#"; shift; COMPOSE_FILE="$1" ;;
      --system) USE_SYSTEM=1 ;;
      --uninstall) UNINSTALL=1 ;;
      --branch) require_opt_arg "$1" "$#"; shift; BRANCH="$1" ;;
      -h|--help)
        cat <<'EOF'
Usage: sh install-host-updater.sh [options]

Registers a lightweight host-side systemd.path watcher so the aiagent Web UI
can trigger server updates with zero extra containers and zero docker.sock mounts.

Options:
  -f, --file <path>  Path to compose.quickstart.yaml (auto-detected)
  --system           Install into /etc/systemd/system (default: user systemd ~/.config/systemd/user)
  --uninstall        Stop and remove the systemd units and clear status files
  --branch <branch>  GitHub branch when downloading host-updater.sh (default: main)
EOF
        exit 0
        ;;
      *) echo "[aiagent-updater-install] ERROR: unknown option: $1" >&2; exit 2 ;;
    esac
    shift
  done

  case "$BRANCH" in
    ""|*..*|*[!A-Za-z0-9._/-]*)
      echo "[aiagent-updater-install] ERROR: invalid branch name: $BRANCH" >&2
      exit 2
      ;;
  esac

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
    rm -f "$UPDATER_DIR/update-status.json" "$UPDATER_DIR/update-request.json"
    echo "[aiagent-updater-install] uninstalled aiagent-updater systemd units and cleared updater status."
    exit 0
  fi

  # Ensure host-updater.sh is available next to compose.quickstart.yaml without same-file cp errors.
  SCRIPT_SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
  if [ -n "$SCRIPT_SELF_DIR" ] && [ -f "$SCRIPT_SELF_DIR/host-updater.sh" ]; then
    SRC_SCRIPT="$SCRIPT_SELF_DIR/host-updater.sh"
    if [ "$SRC_SCRIPT" != "$HOST_SCRIPT" ]; then
      cp "$SRC_SCRIPT" "$HOST_SCRIPT"
    fi
  else
    echo "[aiagent-updater-install] downloading host-updater.sh from GitHub ($BRANCH)..."
    curl -fsSL "https://raw.githubusercontent.com/choko510/aiagent/${BRANCH}/deploy/scripts/host-updater.sh" -o "$HOST_SCRIPT"
  fi
  chmod 755 "$HOST_SCRIPT"

  # Prepare shared trigger directory without world-writable 1777 permissions.
  if [ -d "$UPDATER_DIR" ] && [ ! -w "$UPDATER_DIR" ]; then
    echo "[aiagent-updater-install] ERROR: $UPDATER_DIR is not writable by $(id -un) (likely auto-created as root by Docker)." >&2
    echo "[aiagent-updater-install] Run once to fix ownership, then re-run this script:" >&2
    echo "  sudo chown -R \"\$(id -u):\$(id -g)\" \"$UPDATER_DIR\"" >&2
    exit 1
  fi
  mkdir -p "$UPDATER_DIR"
  chmod 750 "$UPDATER_DIR"
  if command -v setfacl >/dev/null 2>&1; then
    setfacl -m u:10001:rwx "$UPDATER_DIR"
    setfacl -d -m u:10001:rwX "$UPDATER_DIR" 2>/dev/null || true
  elif [ "$(id -u)" -eq 0 ]; then
    chown 10001:0 "$UPDATER_DIR"
    chmod 770 "$UPDATER_DIR"
  else
    echo "[aiagent-updater-install] WARN: setfacl not found; container UID 10001 needs write access to $UPDATER_DIR." >&2
    echo "[aiagent-updater-install] Install acl (setfacl) or run: sudo setfacl -m u:10001:rwx \"$UPDATER_DIR\"" >&2
  fi

  # Initialize status file so Web UI immediately sees hostReady=true
  sh "$HOST_SCRIPT" --file "$COMPOSE_PATH" --process-once

  if ! command -v systemctl >/dev/null 2>&1 || ! $SYSTEMCTL status >/dev/null 2>&1; then
    echo "[aiagent-updater-install] WARN: systemd is not active in this environment."
    echo "[aiagent-updater-install] Run the lightweight fallback watcher instead:"
    echo "  nohup sh \"$HOST_SCRIPT\" --file \"$COMPOSE_PATH\" --watch >/tmp/aiagent-updater.log 2>&1 &"
    exit 0
  fi

  mkdir -p "$UNIT_DIR"

  ESC_COMPOSE_DIR="$(systemd_escape "$COMPOSE_DIR")"
  ESC_HOST_SCRIPT="$(systemd_escape "$HOST_SCRIPT")"
  ESC_COMPOSE_PATH="$(systemd_escape "$COMPOSE_PATH")"
  ESC_UPDATER_DIR="$(systemd_escape "$UPDATER_DIR")"

  AFTER_LINE=""
  if [ "$USE_SYSTEM" = "1" ]; then
    AFTER_LINE="After=docker.service"
  fi

  cat > "$UNIT_DIR/aiagent-updater.service" <<EOF
[Unit]
Description=aiagent Quickstart Host Updater
$AFTER_LINE

[Service]
Type=oneshot
TimeoutStartSec=900
WorkingDirectory="$ESC_COMPOSE_DIR"
ExecStart=/bin/sh "$ESC_HOST_SCRIPT" --file "$ESC_COMPOSE_PATH" --process-once
EOF

  cat > "$UNIT_DIR/aiagent-updater.path" <<EOF
[Unit]
Description=Watch aiagent Web UI update trigger

[Path]
PathExists=$ESC_UPDATER_DIR/update-request.json
PathChanged=$ESC_UPDATER_DIR/update-request.json
Unit=aiagent-updater.service

[Install]
WantedBy=default.target
EOF

  $SYSTEMCTL daemon-reload
  $SYSTEMCTL enable --now aiagent-updater.path

  if [ "$USE_SYSTEM" = "0" ] && command -v loginctl >/dev/null 2>&1; then
    linger_state="$(loginctl show-user "${USER:-$(id -un)}" -p Linger 2>/dev/null | awk -F= '{print $2}' || true)"
    if [ "$linger_state" != "yes" ]; then
      echo "[aiagent-updater-install] NOTE: systemd user linger is disabled (watcher stops after SSH logout)."
      echo "[aiagent-updater-install] To keep it active after logout, run: sudo loginctl enable-linger \"${USER:-$(id -un)}\""
    fi
  fi

  echo "[aiagent-updater-install] OK: aiagent-updater.path is active."
  echo "[aiagent-updater-install] Trigger dir : $UPDATER_DIR"
  echo "[aiagent-updater-install] You can now check and apply updates directly from Settings -> General in the Web UI."
}

main "$@"
