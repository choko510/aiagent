#!/usr/bin/env sh
# Resolve a supported host interpreter; only an explicit --install permits provisioning.
# Stdout is reserved for the executable path. Diagnostics go to stderr.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
MANAGED_ENV="$REPO_ROOT/backend/.ops-venv"

supported() {
  [ -x "$1" ] && "$1" -c 'import sys; raise SystemExit(not ((3, 12) <= sys.version_info[:2] < (3, 14)))' >/dev/null 2>&1
}

MODE="${1:-}"
BASE_PYTHON=""
ready() {
  "$1" "$HERE/ops-host-probe.py" >/dev/null 2>&1
}

select_candidate() {
  candidate="$1"
  if supported "$candidate"; then
    if [ -z "$BASE_PYTHON" ]; then
      BASE_PYTHON="$candidate"
    fi
    if ready "$candidate"; then
      printf '%s\n' "$candidate"
      exit 0
    fi
  fi
}

for candidate in "$REPO_ROOT/backend/.venv/bin/python" "$MANAGED_ENV/bin/python"; do
  select_candidate "$candidate"
done
for name in python3.12 python3.13 python3 python; do
  candidate=$(command -v "$name" || true)
  if [ -n "$candidate" ]; then
    select_candidate "$candidate"
  fi
done

if [ "$MODE" = "--version-only" ] && [ -n "$BASE_PYTHON" ]; then
  printf '%s\n' "$BASE_PYTHON"
  exit 0
fi

if [ "$MODE" != "--install" ] || [ "${AIAGENT_AUTO_PYTHON:-1}" = "0" ]; then
  if [ -z "$BASE_PYTHON" ]; then
    echo "aiagent-ops: ERROR: Python 3.12 or 3.13 is required. Run install.sh to provision it or install a supported Python first." >&2
  else
    echo "aiagent-ops: ERROR: no supported Python has the pinned cryptography/Ed25519 dependency. Run install.sh to provision it." >&2
  fi
  exit 2
fi

# Repair a compatible managed environment in place, but never replace a broken
# interpreter or install dependencies into the system or developer environment.
if [ -L "$MANAGED_ENV" ] || { [ -e "$MANAGED_ENV" ] && ! supported "$MANAGED_ENV/bin/python"; }; then
  echo "aiagent-ops: ERROR: $MANAGED_ENV exists but has no supported Python or is a symlink; inspect it before removing or repairing it." >&2
  exit 2
fi

UV=$(command -v uv || true)
if [ -z "$UV" ] && [ -n "${HOME:-}" ] && [ -x "$HOME/.local/bin/uv" ]; then
  UV="$HOME/.local/bin/uv"
fi
if [ -z "$UV" ]; then
  if ! command -v curl >/dev/null 2>&1 || [ -z "${HOME:-}" ]; then
    echo "aiagent-ops: ERROR: install curl and uv (https://docs.astral.sh/uv/) or Python 3.12/3.13, then retry." >&2
    exit 2
  fi
  echo "aiagent-ops: no ready host environment or uv found; installing uv for the current user." >&2
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  # Match the uv version used by Docker-first CI. No sudo or shell profile modifications.
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
    https://astral.sh/uv/0.12.3/install.sh -o "$tmp"
  UV_INSTALL_DIR="$HOME/.local/bin" UV_NO_MODIFY_PATH=1 sh "$tmp" >&2
  UV="$HOME/.local/bin/uv"
fi
if ! supported "$MANAGED_ENV/bin/python"; then
  echo "aiagent-ops: provisioning Python at $MANAGED_ENV (system Python is unchanged)." >&2
  "$UV" venv --python "${BASE_PYTHON:-3.12}" "$MANAGED_ENV" >&2
fi
if ! supported "$MANAGED_ENV/bin/python"; then
  echo "aiagent-ops: ERROR: provisioning did not produce a supported interpreter." >&2
  exit 2
fi
REQUIREMENT=$("$MANAGED_ENV/bin/python" "$HERE/ops-host-probe.py" --requirement)
echo "aiagent-ops: installing $REQUIREMENT into $MANAGED_ENV." >&2
"$UV" pip install --python "$MANAGED_ENV/bin/python" "$REQUIREMENT" >&2
if ! ready "$MANAGED_ENV/bin/python"; then
  echo "aiagent-ops: ERROR: Ed25519 signing/verification preflight failed; refusing to start Docker." >&2
  "$MANAGED_ENV/bin/python" "$HERE/ops-host-probe.py" >&2 || true
  exit 2
fi
printf '%s\n' "$MANAGED_ENV/bin/python"
