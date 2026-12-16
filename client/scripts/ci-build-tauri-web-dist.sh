#!/usr/bin/env bash
set -euo pipefail

# Build the single-source-of-truth Rust/WASM Web UI bundle into client/tauri/dist
# for Windows CI/release packaging jobs (automatically aligns wasm-bindgen-cli with client/Cargo.lock).

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
LOCKFILE="${CLIENT_DIR}/Cargo.lock"
DIST_DIR="${CLIENT_DIR}/tauri/dist"

WBG_VER="$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/"/, "", $3); print $3; exit}' "${LOCKFILE}")"
if [[ -z "${WBG_VER}" ]]; then
  echo "[ci-build-tauri-web-dist] ERROR: Could not resolve wasm-bindgen version from ${LOCKFILE}" >&2
  exit 1
fi

CACHE_DIR="${HOME}/.cache/wasm-bindgen-${WBG_VER}"
mkdir -p "${CACHE_DIR}"

if [[ ! -f "${CACHE_DIR}/wasm-bindgen.exe" ]]; then
  echo "[ci-build-tauri-web-dist] Installing wasm-bindgen-cli ${WBG_VER}..."
  if curl -fsSL "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WBG_VER}/wasm-bindgen-${WBG_VER}-x86_64-pc-windows-msvc.tar.gz" | tar -xz -C /tmp; then
    mv "/tmp/wasm-bindgen-${WBG_VER}-x86_64-pc-windows-msvc/wasm-bindgen.exe" "${CACHE_DIR}/wasm-bindgen.exe"
  else
    cargo install --locked wasm-bindgen-cli --version "${WBG_VER}" --root "${CACHE_DIR}/cargo-root"
    cp "${CACHE_DIR}/cargo-root/bin/wasm-bindgen.exe" "${CACHE_DIR}/wasm-bindgen.exe"
  fi
fi

export PATH="${CACHE_DIR}:${PATH}"
wasm-bindgen --version
"${SCRIPT_DIR}/build-web-wasm.sh" --out-dir "${DIST_DIR}"
test -f "${DIST_DIR}/index.html"
test -f "${DIST_DIR}/asset-manifest.json"
