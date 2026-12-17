#!/usr/bin/env bash
set -euo pipefail

# Build the single-source-of-truth Rust/WASM Web UI bundle into client/tauri/dist
# for Windows, Linux, and macOS CI/release jobs (aligns wasm-bindgen-cli with client/Cargo.lock).

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
LOCKFILE="${CLIENT_DIR}/Cargo.lock"
DIST_DIR="${CLIENT_DIR}/tauri/dist"

WBG_VER="$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/"/, "", $3); print $3; exit}' "${LOCKFILE}")"
if [[ -z "${WBG_VER}" ]]; then
  echo "[ci-build-tauri-web-dist] ERROR: Could not resolve wasm-bindgen version from ${LOCKFILE}" >&2
  exit 1
fi

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"
WBG_BIN="wasm-bindgen"
WBG_TARGET=""
case "${UNAME_S}" in
  MINGW*|MSYS*|CYGWIN*)
    WBG_BIN="wasm-bindgen.exe"
    WBG_TARGET="x86_64-pc-windows-msvc"
    ;;
  Linux)
    case "${UNAME_M}" in
      x86_64|amd64) WBG_TARGET="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) WBG_TARGET="aarch64-unknown-linux-musl" ;;
    esac
    ;;
  Darwin)
    case "${UNAME_M}" in
      arm64|aarch64) WBG_TARGET="aarch64-apple-darwin" ;;
      x86_64) WBG_TARGET="x86_64-apple-darwin" ;;
    esac
    ;;
esac

CACHE_DIR="${HOME}/.cache/wasm-bindgen-${WBG_VER}"
mkdir -p "${CACHE_DIR}"

PREINSTALLED_VER=""
if command -v wasm-bindgen >/dev/null 2>&1; then
  PREINSTALLED_VER="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)"
fi

if [[ "${PREINSTALLED_VER}" == "${WBG_VER}" ]]; then
  echo "[ci-build-tauri-web-dist] Using preinstalled $(wasm-bindgen --version)"
else
  if [[ ! -x "${CACHE_DIR}/${WBG_BIN}" ]]; then
    echo "[ci-build-tauri-web-dist] Installing wasm-bindgen-cli ${WBG_VER} (${WBG_TARGET:-cargo})..."
    TMP_EXTRACT="$(mktemp -d)"
    trap 'rm -rf "${TMP_EXTRACT}"' EXIT
    if [[ -n "${WBG_TARGET}" ]] && curl -fsSL \
      "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WBG_VER}/wasm-bindgen-${WBG_VER}-${WBG_TARGET}.tar.gz" \
      | tar -xz -C "${TMP_EXTRACT}"; then
      mv "${TMP_EXTRACT}/wasm-bindgen-${WBG_VER}-${WBG_TARGET}/${WBG_BIN}" "${CACHE_DIR}/${WBG_BIN}"
      chmod +x "${CACHE_DIR}/${WBG_BIN}"
    else
      cargo install --locked wasm-bindgen-cli --version "${WBG_VER}" --root "${CACHE_DIR}/cargo-root"
      cp "${CACHE_DIR}/cargo-root/bin/${WBG_BIN}" "${CACHE_DIR}/${WBG_BIN}"
      chmod +x "${CACHE_DIR}/${WBG_BIN}"
    fi
    rm -rf "${TMP_EXTRACT}"
    trap - EXIT
  fi
  export PATH="${CACHE_DIR}:${PATH}"
fi

wasm-bindgen --version
"${SCRIPT_DIR}/build-web-wasm.sh" --out-dir "${DIST_DIR}"
test -f "${DIST_DIR}/index.html"
test -f "${DIST_DIR}/asset-manifest.json"
