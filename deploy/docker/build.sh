#!/usr/bin/env sh
# Build aiagent-md Docker images (D3-F, D4-D, D5-B, R1-01, R1-09, R2-07, CAMP-G R1).
#
# Usage:
#   sh deploy/docker/build.sh [--dev] [--all] [--with-asr]
#                             [--prefix aiagent|ghcr.io/choko510/aiagent]
#                             [--tag dev] [--platform linux/amd64,linux/arm64]
#                             [--docker-context default]
#                             [--verify-entrypoints] [--push]
#
# Image naming contract (unified across local builds, GHCR, and deploy/compose/compose.yaml):
#   ${AIAGENT_IMAGE_PREFIX:-aiagent}/<service>:${TAG:-dev}
#   Services (8 default): api, runtime, gateways, sentinel, migrate, cell, device-gateway, all
#   Optional (--with-asr): asr (Kanaria Native ASR CPU-only worker)
#
# Respects DOCKER_CONTEXT / AIAGENT_DOCKER_CONTEXT / --docker-context consistently.
# Never pushes to any remote registry unless --push is explicitly passed by an operator.
set -eu
cd "$(dirname "$0")/../.."
TAG=${TAG:-dev}
IMAGE_PREFIX=${AIAGENT_IMAGE_PREFIX:-aiagent}
PLATFORM=${PLATFORM:-}
DOCKER_CTX=${DOCKER_CONTEXT:-${AIAGENT_DOCKER_CONTEXT:-}}
BUILD_DEV=0
BUILD_ALL=${BUILD_ALL:-0}
BUILD_ASR=${BUILD_ASR:-0}
VERIFY_ENTRYPOINTS=0
PUSH=0
REV=$(git rev-parse --short HEAD 2>/dev/null || echo dev)
CREATED=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

while [ $# -gt 0 ]; do
  case "$1" in
    --dev) BUILD_DEV=1 ;;
    --all) BUILD_ALL=1 ;;
    --with-asr) BUILD_ASR=1 ;;
    --prefix) shift; IMAGE_PREFIX="$1" ;;
    --registry) shift; IMAGE_PREFIX="${1%/}/aiagent" ;;
    --tag) shift; TAG="$1" ;;
    --platform) shift; PLATFORM="$1" ;;
    --docker-context) shift; DOCKER_CTX="$1" ;;
    --verify-entrypoints) VERIFY_ENTRYPOINTS=1 ;;
    --push) PUSH=1 ;;
    -h|--help)
      echo "Usage: sh deploy/docker/build.sh [--dev] [--all] [--with-asr] [--prefix aiagent] [--tag dev] [--platform linux/amd64,linux/arm64] [--docker-context ctx] [--verify-entrypoints] [--push]"
      exit 0
      ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -n "${DOCKER_HOST:-}" ] && [ -n "$DOCKER_CTX" ] && [ "$DOCKER_CTX" != "default" ]; then
  echo "build.sh: ERROR: both DOCKER_HOST and DOCKER_CONTEXT ($DOCKER_CTX) are set; unset one to avoid targeting the wrong Docker daemon" >&2
  exit 2
fi

img_name() {
  printf '%s/%s:%s' "${IMAGE_PREFIX%/}" "$1" "$TAG"
}

run_docker() {
  if [ -n "$DOCKER_CTX" ] && [ "$DOCKER_CTX" != "default" ]; then
    docker --context "$DOCKER_CTX" "$@"
  else
    docker "$@"
  fi
}

run_build() {
  dockerfile="$1"; target="$2"; name="$3"; packages="$4"; install_browser="$5"
  tag_ref=$(img_name "$name")
  if [ -n "$PLATFORM" ]; then
    set -- buildx build --platform "$PLATFORM" -f "$dockerfile" \
      --build-arg OCI_REVISION="$REV" \
      --build-arg OCI_CREATED="$CREATED" \
      -t "$tag_ref"
    if [ -n "$target" ]; then set -- "$@" --target "$target"; fi
    if [ -n "$packages" ]; then set -- "$@" --build-arg PACKAGES="$packages" --build-arg INSTALL_BROWSER="$install_browser"; fi
    if [ -n "${GITHUB_TOKEN:-}" ]; then set -- "$@" --secret id=github_token,env=GITHUB_TOKEN; fi
    if [ "$PUSH" = "1" ]; then
      set -- "$@" --push
    elif echo "$PLATFORM" | grep -q ","; then
      : # multi-arch local build without push (builds & verifies cache/export without publishing)
    else
      set -- "$@" --load
    fi
    run_docker "$@" .
  else
    set -- build -f "$dockerfile" \
      --build-arg OCI_REVISION="$REV" \
      --build-arg OCI_CREATED="$CREATED" \
      -t "$tag_ref"
    if [ -n "$target" ]; then set -- "$@" --target "$target"; fi
    if [ -n "$packages" ]; then set -- "$@" --build-arg PACKAGES="$packages" --build-arg INSTALL_BROWSER="$install_browser"; fi
    if [ -n "${GITHUB_TOKEN:-}" ]; then set -- "$@" --secret id=github_token,env=GITHUB_TOKEN; fi
    run_docker "$@" .
  fi
}

verify_entrypoint() {
  svc="$1"; check_cmd="$2"
  tag_ref=$(img_name "$svc")
  echo "[verify-entrypoint] $tag_ref"
  run_docker run --rm --network none --entrypoint python "$tag_ref" -c "$check_cmd"
}

# Post-build smoke assertion shared by multimodal / artifact-generation images (CAMP-G R1).
MMI_ARTGEN_SMOKE="import os, shutil, subprocess, pdfplumber, PIL, pypdfium2, docx, openpyxl, pptx, reportlab; assert shutil.which('tesseract') is not None, 'tesseract missing'; langs = set(subprocess.check_output(['tesseract', '--list-langs'], text=True).split()); assert {'eng', 'jpn'}.issubset(langs), f'missing tesseract langs: {langs}'; assert shutil.which('pdftoppm') is not None, 'pdftoppm missing'; assert os.path.isfile('/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf'), 'ipag.ttf missing'"

if [ "$BUILD_DEV" = "1" ]; then
  run_build deploy/docker/Dockerfile api-runtime all "aiagent-gateways aiagent-sentinel aiagent-api aiagent-runtime aiagent-core" auto
else
  run_build deploy/docker/Dockerfile api-runtime api      "aiagent-api aiagent-browser aiagent-memory aiagent-mcp-adapter aiagent-gateways" 0
  run_build deploy/docker/Dockerfile runtime-base runtime  "aiagent-runtime aiagent-development aiagent-memory aiagent-skills aiagent-automation" 0
  run_build deploy/docker/Dockerfile runtime-base gateways "aiagent-gateways aiagent-automation aiagent-sentinel" auto
  run_build deploy/docker/Dockerfile runtime-base sentinel "aiagent-sentinel" 0
  run_build deploy/docker/Dockerfile runtime-base migrate  "aiagent-core aiagent-automation aiagent-event-ingestion aiagent-memory aiagent-connectors" 0
  if [ "$BUILD_ALL" = "1" ]; then
    run_build deploy/docker/Dockerfile api-runtime all "aiagent-gateways aiagent-sentinel aiagent-api aiagent-runtime aiagent-core" auto
  fi
fi
run_build deploy/docker/Dockerfile.cell cell-runtime cell "" 1
run_build deploy/docker/Dockerfile.device-gateway runtime device-gateway "" 0
if [ "$BUILD_ASR" = "1" ]; then
  run_build deploy/docker/Dockerfile.asr asr-runtime asr "" 0
fi

if [ "$VERIFY_ENTRYPOINTS" = "1" ]; then
  if [ "$BUILD_DEV" != "1" ]; then
    verify_entrypoint api      "import os, aiagent_api.app; assert not os.path.isdir('/opt/camoufox') and not os.path.isdir('/opt/pw-browsers'); assert os.path.isfile('/opt/aiagent/rust-web-dist/index.html') and os.path.isfile('/opt/aiagent/rust-web-dist/pkg/client_app_web_bg.wasm'); ${MMI_ARTGEN_SMOKE}"
    verify_entrypoint runtime  "import shutil, aiagent_runtime.worker, aiagent_skills.self_improvement, aiagent_automation.campaign, importlib.util; assert importlib.util.find_spec('playwright') is None and shutil.which('tesseract') is None"
    verify_entrypoint gateways "import os, aiagent_gateways.servers, playwright.async_api, camoucat.async_api; assert os.path.isdir('/opt/camoufox'); ${MMI_ARTGEN_SMOKE}"
    verify_entrypoint sentinel "import shutil, aiagent_sentinel.main, importlib.util; assert importlib.util.find_spec('playwright') is None and shutil.which('tesseract') is None"
    verify_entrypoint migrate  "import shutil, aiagent_core.migrate, aiagent_core.relay_main, aiagent_core.tcpforward, aiagent_memory.feedback_learning, aiagent_connectors.quota, importlib.util; assert importlib.util.find_spec('playwright') is None and shutil.which('tesseract') is None"
  fi
  if [ "$BUILD_DEV" = "1" ] || [ "$BUILD_ALL" = "1" ]; then
    verify_entrypoint all      "import os, aiagent_api.app, aiagent_runtime.worker, aiagent_gateways.servers, aiagent_sentinel.main, playwright.async_api, camoucat.async_api; assert os.path.isdir('/opt/camoufox'); assert os.path.isfile('/opt/aiagent/rust-web-dist/index.html') and os.path.isfile('/opt/aiagent/rust-web-dist/pkg/client_app_web_bg.wasm'); ${MMI_ARTGEN_SMOKE}"
  fi
  verify_entrypoint cell       "import os, aiagent_sandbox.supervisor, aiagent_sandbox.browser_debug_worker, playwright.async_api, importlib.util; assert importlib.util.find_spec('psycopg') is None and os.path.isdir('/opt/pw-browsers')"
  verify_entrypoint device-gateway "import os, importlib.resources, importlib.util, json, device_gateway.server, device_gateway.wss, nacl, websockets, psycopg, jsonschema; assert os.getuid() == 10001; assert importlib.util.find_spec('playwright') is None; files = importlib.resources.files('device_gateway.schemas'); assert json.loads((files / 'device-connection-v1.schema.json').read_text(encoding='utf-8')) and json.loads((files / 'device-pairing-v3.schema.json').read_text(encoding='utf-8'))"
  echo "[verify-entrypoint] $(img_name device-gateway) (read-only + production gates & AIAGENT_UNLOCK_ALL=0 default-off)"
  set +e
  dg_out=$(run_docker run --rm --read-only --tmpfs /tmp --network none "$(img_name device-gateway)" 2>&1)
  dg_rc=$?
  set -e
  if [ "$dg_rc" -ne 2 ] || ! echo "$dg_out" | grep -Eq "DEVICE_PRODUCTION_DISABLED|production gates unmet"; then
    echo "ERROR: device-gateway production gate verification failed (rc=$dg_rc, out=$dg_out)" >&2
    exit 1
  fi
  set +e
  dg_off_out=$(run_docker run --rm --read-only --tmpfs /tmp --network none -e AIAGENT_UNLOCK_ALL=0 "$(img_name device-gateway)" 2>&1)
  dg_off_rc=$?
  set -e
  if [ "$dg_off_rc" -ne 2 ] || ! echo "$dg_off_out" | grep -q "DEVICE_PRODUCTION_DISABLED"; then
    echo "ERROR: device-gateway default-off verification failed (rc=$dg_off_rc, out=$dg_off_out)" >&2
    exit 1
  fi
  if [ "$BUILD_ASR" = "1" ]; then
    verify_entrypoint asr      "import importlib.util, shutil, aiagent_multimodal.asr.worker; assert shutil.which('ffmpeg') is not None and importlib.util.find_spec('torch') is None and importlib.util.find_spec('playwright') is None"
  fi
fi
