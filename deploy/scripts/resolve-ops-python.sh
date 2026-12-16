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

for candidate in "$REPO_ROOT/backend/.venv/bin/python" "$MANAGED_ENV/bin/python"; do
  if supported "$candidate"; then
    printf '%s\n' "$candidate"
    exit 0
  fi
done
for name in python3.12 python3.13 python3 python; do
  candidate=$(command -v "$name" || true)
  if [ -n "$candidate" ] && supported "$candidate"; then
    printf '%s\n' "$candidate"
    exit 0
  fi
done

if [ "${1:-}" != "--install" ] || [ "${AIAGENT_AUTO_PYTHON:-1}" = "0" ]; then
  echo "aiagent-ops: ERROR: Python 3.12 or 3.13 is required. Run install.sh to provision it or install a supported Python first." >&2
  exit 2
fi

# Do not replace an existing environment, even if it is unusable.
if [ -e "$MANAGED_ENV" ] || [ -L "$MANAGED_ENV" ]; then
  echo "aiagent-ops: ERROR: $MANAGED_ENV exists but has no supported Python; inspect it before removing or repairing it." >&2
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
  echo "aiagent-ops: no supported Python or uv found; installing uv for the current user." >&2
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  # Match the uv version used by Docker-first CI. No sudo or shell profile modifications.
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
    https://astral.sh/uv/0.12.3/install.sh -o "$tmp"
  UV_INSTALL_DIR="$HOME/.local/bin" UV_NO_MODIFY_PATH=1 sh "$tmp" >&2
  UV="$HOME/.local/bin/uv"
fi
echo "aiagent-ops: provisioning Python 3.12 at $MANAGED_ENV (system Python is unchanged)." >&2
"$UV" venv --python 3.12 "$MANAGED_ENV" >&2
if ! supported "$MANAGED_ENV/bin/python"; then
  echo "aiagent-ops: ERROR: provisioning did not produce a supported interpreter." >&2
  exit 2
fi
printf '%s\n' "$MANAGED_ENV/bin/python"
