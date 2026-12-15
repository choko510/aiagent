#!/usr/bin/env bash
set -euo pipefail

# Build client-app-web for wasm32-unknown-unknown (release), run wasm-bindgen to generate
# pkg/client_app_web.js and pkg/client_app_web_bg.wasm, stage web-shell assets into OUT_DIR
# (default: client/dist/rust-web), and report raw/gzip sizes + SHA-256.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${WORKSPACE_ROOT}/Cargo.toml"
LOCKFILE_PATH="${WORKSPACE_ROOT}/Cargo.lock"

TARGET="wasm32-unknown-unknown"
PACKAGE="client-app-web"
TARGET_DIR="${CARGO_TARGET_DIR:-${WORKSPACE_ROOT}/target}"
OUT_DIR="${AIAGENT_RUST_WEB_OUT_DIR:-${WORKSPACE_ROOT}/dist/rust-web}"
WEB_SHELL_DIR="${AIAGENT_RUST_WEB_SHELL_DIR:-}"
SKIP_BUILD=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS] [OUT_DIR]

Options:
  --out-dir DIR       Output bundle directory (default: ${WORKSPACE_ROOT}/dist/rust-web)
  --web-shell DIR     Path to web-shell directory (default: auto-detect under client)
  --skip-build        Skip cargo build and package existing release .wasm artifact
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --web-shell)
      WEB_SHELL_DIR="$2"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "[build-web-wasm] Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      OUT_DIR="$1"
      shift
      ;;
  esac
done

if [[ -z "${WEB_SHELL_DIR}" ]]; then
  if [[ -d "${WORKSPACE_ROOT}/crates/${PACKAGE}/web-shell" ]]; then
    WEB_SHELL_DIR="${WORKSPACE_ROOT}/crates/${PACKAGE}/web-shell"
  elif [[ -d "${WORKSPACE_ROOT}/web-shell" ]]; then
    WEB_SHELL_DIR="${WORKSPACE_ROOT}/web-shell"
  else
    WEB_SHELL_DIR="${WORKSPACE_ROOT}/crates/${PACKAGE}/web-shell"
  fi
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  echo "[build-web-wasm] Building ${PACKAGE} for ${TARGET} (release)..."
  cargo build \
    --locked \
    --manifest-path "${MANIFEST_PATH}" \
    --target "${TARGET}" \
    --release \
    -p "${PACKAGE}"
fi

WASM_RELEASE_DIR="${TARGET_DIR}/${TARGET}/release"
WASM_CRATE_NAME="${PACKAGE//-/_}"
WASM_FILE="${WASM_RELEASE_DIR}/${WASM_CRATE_NAME}.wasm"

if [[ ! -f "${WASM_FILE}" ]]; then
  WASM_FILE="$(find "${WASM_RELEASE_DIR}" -maxdepth 1 -type f -name "${WASM_CRATE_NAME}*.wasm" 2>/dev/null | head -n 1 || true)"
fi

if [[ -z "${WASM_FILE}" || ! -f "${WASM_FILE}" ]]; then
  echo "[build-web-wasm] ERROR: Built .wasm artifact not found in ${WASM_RELEASE_DIR}" >&2
  exit 1
fi

if [[ ! -d "${WEB_SHELL_DIR}" ]]; then
  echo "[build-web-wasm] ERROR: web-shell directory not found: ${WEB_SHELL_DIR}" >&2
  exit 1
fi

# Verify wasm-bindgen CLI availability and Cargo.lock version alignment
EXPECTED_WBG_VER="$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/"/, "", $3); print $3; exit}' "${LOCKFILE_PATH}" 2>/dev/null || true)"
if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "[build-web-wasm] ERROR: wasm-bindgen CLI not found in PATH." >&2
  if [[ -n "${EXPECTED_WBG_VER}" ]]; then
    echo "[build-web-wasm] Install matching version: cargo install --locked wasm-bindgen-cli --version ${EXPECTED_WBG_VER}" >&2
  fi
  exit 1
fi

ACTUAL_WBG_VER="$(wasm-bindgen --version | awk '{print $2}')"
if [[ -n "${EXPECTED_WBG_VER}" && "${ACTUAL_WBG_VER}" != "${EXPECTED_WBG_VER}" ]]; then
  echo "[build-web-wasm] ERROR: wasm-bindgen CLI version mismatch (CLI=${ACTUAL_WBG_VER}, Cargo.lock=${EXPECTED_WBG_VER})." >&2
  echo "[build-web-wasm] Install matching version: cargo install --locked wasm-bindgen-cli --version ${EXPECTED_WBG_VER}" >&2
  exit 1
fi

echo "[build-web-wasm] Staging bundle into ${OUT_DIR}..."
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/pkg"

cp -R "${WEB_SHELL_DIR}/." "${OUT_DIR}/"

echo "[build-web-wasm] Running wasm-bindgen (${ACTUAL_WBG_VER}) -> ${OUT_DIR}/pkg..."
wasm-bindgen \
  --target web \
  --no-typescript \
  --out-dir "${OUT_DIR}/pkg" \
  "${WASM_FILE}"

STAGED_WASM="${OUT_DIR}/pkg/${WASM_CRATE_NAME}_bg.wasm"
STAGED_JS="${OUT_DIR}/pkg/${WASM_CRATE_NAME}.js"

for required in \
  "${OUT_DIR}/index.html" \
  "${OUT_DIR}/app.css" \
  "${OUT_DIR}/bootstrap.mjs" \
  "${OUT_DIR}/fallback-nomodule.js" \
  "${STAGED_JS}" \
  "${STAGED_WASM}"; do
  if [[ ! -f "${required}" ]]; then
    echo "[build-web-wasm] ERROR: Required deliverable missing: ${required}" >&2
    exit 1
  fi
done

sha256_of() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    echo "ERROR: sha256sum/shasum required" >&2; exit 1
  fi
}

format_mib() {
  local bytes="$1"
  awk -v b="${bytes}" 'BEGIN { printf "%.3f MiB (%.1f KiB)", b / 1048576.0, b / 1024.0 }'
}

RAW_BYTES="$(wc -c < "${STAGED_WASM}" | tr -d '[:space:]')"
GZIP_BYTES="$(gzip -9 -c "${STAGED_WASM}" | wc -c | tr -d '[:space:]')"
WASM_SHA256="$(sha256_of "${STAGED_WASM}")"
JS_SHA256="$(sha256_of "${STAGED_JS}")"
WASM_SHORT="${WASM_SHA256:0:12}"
JS_SHORT="${JS_SHA256:0:12}"
BUILD_REVISION="${WASM_SHORT}-${JS_SHORT}"

VERSIONED_JS_REL="pkg/${WASM_CRATE_NAME}.${JS_SHORT}.js"
VERSIONED_WASM_REL="pkg/${WASM_CRATE_NAME}_bg.${WASM_SHORT}.wasm"
cp "${STAGED_JS}" "${OUT_DIR}/${VERSIONED_JS_REL}"
cp "${STAGED_WASM}" "${OUT_DIR}/${VERSIONED_WASM_REL}"

cat > "${OUT_DIR}/asset-manifest.json" <<MANIFEST_EOF
{
  "schemaVersion": "rust-web-assets/1",
  "buildRevision": "${BUILD_REVISION}",
  "wasmBindgenVersion": "${ACTUAL_WBG_VER}",
  "jsPath": "./${VERSIONED_JS_REL}",
  "wasmPath": "./${VERSIONED_WASM_REL}",
  "jsSha256": "${JS_SHA256}",
  "wasmSha256": "${WASM_SHA256}"
}
MANIFEST_EOF

echo "[build-web-wasm] Bundle ready: ${OUT_DIR}"
echo "[build-web-wasm] WASM artifact : pkg/$(basename "${STAGED_WASM}")"
echo "[build-web-wasm]   raw size    : ${RAW_BYTES} bytes ($(format_mib "${RAW_BYTES}"))"
echo "[build-web-wasm]   gzip size   : ${GZIP_BYTES} bytes ($(format_mib "${GZIP_BYTES}"))"
echo "[build-web-wasm]   sha256      : ${WASM_SHA256}"

echo "[build-web-wasm] Staged files (SHA-256):"
while IFS= read -r -d '' file; do
  rel="${file#"${OUT_DIR}/"}"
  f_sha="$(sha256_of "${file}")"
  f_bytes="$(wc -c < "${file}" | tr -d '[:space:]')"
  printf '  %s  %10s bytes  %s\n' "${f_sha}" "${f_bytes}" "${rel}"
done < <(find "${OUT_DIR}" -type f -print0 | sort -z)
