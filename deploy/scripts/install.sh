#!/usr/bin/env sh
# Idempotent Docker-first Cold Bootstrap Installer for aiagent-md (Linux & WSL2) — D5-A, R1-03, R1-08, R2-05, R2-07.
#
# Usage:
#   sh deploy/scripts/install.sh \
#     [--profile core-2g|standard-4g|expanded-8g] \
#     [--port 8080] \
#     [--mode docker] \
#     [--project aiagent] \
#     [--docker-context default] \
#     [--image-prefix aiagent] \
#     [--tag dev] \
#     [--build-local] \
#     [--dry-run] \
#     [--no-start] \
#     [--no-auto-renew]
#
# Safety invariants:
# - Never overwrites existing secrets, egress.json, or PostgreSQL data.
# - Runs secret generation cleanly without mismatched sudo/non-root privilege conflicts.
# - Eliminates circular attestation dependency: runs probe-only isolation verification on `cell`
#   and atomically writes signed `isolation.json` BEFORE starting any control service.
# - Never writes `{}` to `isolation.json` and starts production control services with it.
# - Persists deployment parameters in `deploy/compose/.aiagent-deploy.json` for lifecycle consistency.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_DIR="$REPO_ROOT/deploy/compose"
SECRETS_DIR="$COMPOSE_DIR/secrets"

PROFILE="standard-4g"
MODE="docker"
PROJECT="${AIAGENT_COMPOSE_PROJECT:-aiagent}"
DOCKER_CONTEXT_ARG="${AIAGENT_DOCKER_CONTEXT:-${DOCKER_CONTEXT:-}}"
IMAGE_PREFIX="${AIAGENT_IMAGE_PREFIX:-aiagent}"
TAG_VAL="${TAG:-dev}"
PORT="${AIAGENT_PORT:-8080}"
BUILD_LOCAL=0
DRY_RUN=0
NO_START=0
NO_AUTO_RENEW=0
INGRESS=""
PUBLIC_ORIGIN=""
INTERACTIVE=0
NON_INTERACTIVE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) shift; PROFILE="$1" ;;
    --port) shift; PORT="$1" ;;
    --mode) shift; MODE="$1" ;;
    --project) shift; PROJECT="$1" ;;
    --docker-context) shift; DOCKER_CONTEXT_ARG="$1" ;;
    --image-prefix) shift; IMAGE_PREFIX="$1" ;;
    --tag) shift; TAG_VAL="$1" ;;
    --build-local) BUILD_LOCAL=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --no-start) NO_START=1 ;;
    --no-auto-renew) NO_AUTO_RENEW=1 ;;
    --ingress) shift; INGRESS="$1" ;;
    --public-origin) shift; PUBLIC_ORIGIN="$1" ;;
    --interactive) INTERACTIVE=1 ;;
    --non-interactive) NON_INTERACTIVE=1 ;;
    -h|--help)
      echo "Usage: sh deploy/scripts/install.sh [--profile core-2g|standard-4g|expanded-8g] [--port 8080] [--mode docker] [--project aiagent] [--docker-context ctx] [--image-prefix aiagent] [--tag dev] [--build-local] [--dry-run] [--no-start] [--no-auto-renew]"
      exit 0
      ;;
    *) echo "install.sh: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

case "$PROFILE" in
  core-2g|standard-4g|expanded-8g) ;;
  *) echo "install.sh: invalid --profile '$PROFILE' (expected core-2g, standard-4g, or expanded-8g)" >&2; exit 2 ;;
esac

case "$MODE" in
  docker) ;;
  *) echo "install.sh: invalid --mode '$MODE' (expected docker)" >&2; exit 2 ;;
esac

echo "[aiagent-install] repo: $REPO_ROOT"
echo "[aiagent-install] mode: $MODE | resource profile: $PROFILE | project: $PROJECT | port: $PORT"

# 1. PRECHECK: Required host tools, Docker CLI, Compose v2, DOCKER_HOST/CONTEXT conflict, isolation.json not a directory
if ! command -v docker >/dev/null 2>&1; then
  echo "[aiagent-install] ERROR: docker CLI not found. Install Docker Engine + Compose v2 first." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
  echo "[aiagent-install] ERROR: python3 is required to run aiagent-ops. Install Python 3.10+ first." >&2
  exit 1
fi

if [ -n "${DOCKER_HOST:-}" ] && [ -n "$DOCKER_CONTEXT_ARG" ] && [ "$DOCKER_CONTEXT_ARG" != "default" ]; then
  echo "[aiagent-install] ERROR: both DOCKER_HOST and DOCKER_CONTEXT ($DOCKER_CONTEXT_ARG) are set; unset one to avoid targeting the wrong Docker daemon." >&2
  exit 2
fi

if [ -n "$DOCKER_CONTEXT_ARG" ] && [ "$DOCKER_CONTEXT_ARG" != "default" ]; then
  if ! docker --context "$DOCKER_CONTEXT_ARG" compose version >/dev/null 2>&1; then
    echo "[aiagent-install] ERROR: docker compose v2 plugin not available for context '$DOCKER_CONTEXT_ARG'." >&2
    exit 1
  fi
  ACTIVE_DOCKER_CONTEXT="$DOCKER_CONTEXT_ARG"
else
  if ! docker compose version >/dev/null 2>&1; then
    echo "[aiagent-install] ERROR: docker compose v2 plugin not available." >&2
    exit 1
  fi
  ACTIVE_DOCKER_CONTEXT="$(docker context show 2>/dev/null || echo default)"
fi
echo "[aiagent-install] active docker context: $ACTIVE_DOCKER_CONTEXT"

if [ -d "$COMPOSE_DIR/isolation.json" ]; then
  echo "[aiagent-install] ERROR: $COMPOSE_DIR/isolation.json is a directory. Remove it and re-run." >&2
  exit 1
fi
if [ "$DRY_RUN" != "1" ]; then
  mkdir -p "$COMPOSE_DIR/attestation"
fi

# 2. SECRETS_READY (unified non-root-safe & upgrade-safe; avoids sudo/non-root mismatch with cold_bootstrap)
if [ "$DRY_RUN" = "1" ]; then
  echo "[aiagent-install] [dry-run] would run upgrade-safe deploy/scripts/gen-secrets.sh for $SECRETS_DIR"
else
  echo "[aiagent-install] ensuring secret set at $SECRETS_DIR (existing secrets preserved byte-for-byte)..."
  if [ "${AIAGENT_USE_SUDO_SECRETS:-0}" = "1" ] && [ "$(uname -s)" = "Linux" ] && [ "$(id -u)" != "0" ]; then
    sudo AIAGENT_SECRETS_DIR="$SECRETS_DIR" sh "$SCRIPT_DIR/gen-secrets.sh"
  else
    AIAGENT_SECRETS_DIR="$SECRETS_DIR" sh "$SCRIPT_DIR/gen-secrets.sh"
  fi
fi

# 3. Egress config (idempotent)
if [ ! -f "$COMPOSE_DIR/egress.json" ]; then
  if [ "$DRY_RUN" = "1" ]; then
    echo "[aiagent-install] [dry-run] would copy $COMPOSE_DIR/egress.json.example -> $COMPOSE_DIR/egress.json"
  else
    cp "$COMPOSE_DIR/egress.json.example" "$COMPOSE_DIR/egress.json"
    echo "[aiagent-install] created $COMPOSE_DIR/egress.json from example"
  fi
else
  echo "[aiagent-install] preserving existing $COMPOSE_DIR/egress.json"
fi

# 4. Delegate Cold Bootstrap state machine to aiagent-ops bootstrap
#    Passes --skip-secrets-if-present so cold_bootstrap does not double-run gen-secrets.sh with mismatched privileges.
OPS_CLI="$SCRIPT_DIR/aiagent-ops"
if [ -x "$OPS_CLI" ] || [ -f "$SCRIPT_DIR/aiagent-ops.py" ]; then
  set -- \
    bootstrap \
    --mode "$MODE" \
    --resource-profile "$PROFILE" \
    --project "$PROJECT" \
    --docker-context "$ACTIVE_DOCKER_CONTEXT" \
    --image-prefix "$IMAGE_PREFIX" \
    --tag "$TAG_VAL" \
    --port "$PORT" \
    --skip-secrets-if-present
  if [ "$BUILD_LOCAL" = "1" ]; then
    set -- "$@" --build-local
  fi
  if [ "$DRY_RUN" = "1" ]; then
    set -- "$@" --dry-run
  fi
  if [ "$NO_START" = "1" ]; then
    set -- "$@" --no-start
  fi
  if [ "$NO_AUTO_RENEW" = "1" ]; then
    set -- "$@" --no-auto-renew
  fi
  if [ -n "$INGRESS" ]; then
    set -- "$@" --ingress "$INGRESS"
  fi
  if [ -n "$PUBLIC_ORIGIN" ]; then
    set -- "$@" --public-origin "$PUBLIC_ORIGIN"
  fi
  if [ "$INTERACTIVE" = "1" ]; then
    set -- "$@" --interactive
  fi
  if [ "$NON_INTERACTIVE" = "1" ]; then
    set -- "$@" --non-interactive
  fi

  echo "[aiagent-install] executing Cold Bootstrap state machine via aiagent-ops..."
  if [ -x "$OPS_CLI" ]; then
    "$OPS_CLI" "$@"
  else
    python3 "$SCRIPT_DIR/aiagent-ops.py" "$@"
  fi
  exit $?
fi

echo "[aiagent-install] ERROR: deploy/scripts/aiagent-ops not found; refusing to start unattested control services." >&2
exit 1
