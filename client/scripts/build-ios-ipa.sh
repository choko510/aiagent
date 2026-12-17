#!/usr/bin/env bash
set -euo pipefail

# Build unified Tauri v2 + Web/WASM unsigned arm64 iOS IPA for sideloading / self-signing
# (e.g. LiveContainer, AltStore). Uses the single-source-of-truth Japanese Spaces V8 Web UI.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${WORKSPACE_DIR}/.." && pwd)"
TAURI_DIR="${WORKSPACE_DIR}/tauri"
IPA_OUT="${1:-${WORKSPACE_DIR}/dist/aiagent-ios-unsigned.ipa}"
if [[ "${IPA_OUT}" != /* ]]; then
  IPA_OUT="${PWD}/${IPA_OUT}"
fi

if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcodebuild >/dev/null 2>&1; then
  echo "[PARKED_EXTERNAL] macOS + Xcode (xcodebuild) is required to build unsigned iOS IPA." >&2
  exit 2
fi

if ! command -v cargo-tauri >/dev/null 2>&1; then
  echo "[build-ios-ipa] ERROR: cargo-tauri (tauri-cli >= 2.11) is not installed." >&2
  echo "[build-ios-ipa] Install with: cargo install --locked tauri-cli --version ^2.11" >&2
  exit 1
fi

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "[build-ios-ipa] ERROR: xcodegen is not installed (required by cargo tauri ios init)." >&2
  echo "[build-ios-ipa] Install with: brew install xcodegen" >&2
  exit 1
fi

echo "==> 1. Ensuring Rust iOS device target is installed..."
rustup target add aarch64-apple-ios

echo "==> 2. Building Web/WASM UI bundle into client/tauri/dist..."
(cd "${REPO_ROOT}" && bash client/scripts/ci-build-tauri-web-dist.sh)

cd "${TAURI_DIR}"

if [[ ! -d "${TAURI_DIR}/gen/apple" ]]; then
  echo "==> 3. Initializing Tauri v2 iOS project..."
  cargo tauri ios init --ci
fi

echo "==> 4. Configuring ATS NSAllowsLocalNetworking in Info.plist..."
INFO_PLIST="$(find "${TAURI_DIR}/gen/apple" -maxdepth 2 -name "Info.plist" -path "*_iOS/*" | head -n 1 || true)"
if [[ -z "${INFO_PLIST}" || ! -f "${INFO_PLIST}" ]]; then
  echo "ERROR: Could not locate generated iOS Info.plist under ${TAURI_DIR}/gen/apple" >&2
  exit 1
fi
/usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity dict" "${INFO_PLIST}" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Delete :NSAppTransportSecurity:NSAllowsLocalNetworking" "${INFO_PLIST}" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :NSAppTransportSecurity:NSAllowsLocalNetworking bool true" "${INFO_PLIST}"

echo "==> 5. Building unsigned Release iOS IPA via cargo tauri ios build --no-sign..."
rm -rf "${TAURI_DIR}/gen/apple/build"
cargo tauri ios build --ci --no-sign --target aarch64 -- --locked

mkdir -p "$(dirname "${IPA_OUT}")"
rm -f "${IPA_OUT}"

BUILT_IPA="$(find "${TAURI_DIR}/gen/apple/build" -type f -name "*.ipa" | head -n 1 || true)"
if [[ -n "${BUILT_IPA}" && -f "${BUILT_IPA}" ]]; then
  cp "${BUILT_IPA}" "${IPA_OUT}"
else
  APP_PATH="$(find "${TAURI_DIR}/gen/apple/build" -type d -path "*.xcarchive/Products/Applications/*.app" | head -n 1 || true)"
  if [[ -z "${APP_PATH}" || ! -d "${APP_PATH}" ]]; then
    echo "ERROR: Expected unsigned .ipa or .xcarchive .app bundle missing under ${TAURI_DIR}/gen/apple/build" >&2
    exit 1
  fi
  STAGE_DIR="${WORKSPACE_DIR}/build/ipa-stage"
  rm -rf "${STAGE_DIR}"
  mkdir -p "${STAGE_DIR}/Payload"
  cp -R "${APP_PATH}" "${STAGE_DIR}/Payload/"
  (
    cd "${STAGE_DIR}"
    zip -r -y -9 "${IPA_OUT}" Payload
  )
fi

echo "==> 6. Verifying unsigned iOS IPA contents..."
python3 - "${IPA_OUT}" <<'PYEOF'
import sys
import zipfile

ipa_path = sys.argv[1]
with zipfile.ZipFile(ipa_path, "r") as zf:
    names = zf.namelist()

info_plists = [n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist")]
if not info_plists:
    print(f"[build-ios-ipa] ERROR: IPA missing Payload/*.app/Info.plist: {ipa_path}", file=sys.stderr)
    sys.exit(1)
print(f"[build-ios-ipa] Verified IPA entry: {info_plists[0]}")
PYEOF

ls -lh "${IPA_OUT}"
echo "==> Unsigned Tauri v2 iOS IPA ready: ${IPA_OUT}"
