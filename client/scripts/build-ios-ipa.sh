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
  echo "[build-ios-ipa] ERROR: cargo-tauri (tauri-cli v2) is not installed." >&2
  echo "[build-ios-ipa] Install with: cargo install --locked tauri-cli --version ^2.0" >&2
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

XCODEPROJ="$(find "${TAURI_DIR}/gen/apple" -maxdepth 1 -name "*.xcodeproj" | head -n 1 || true)"
if [[ -z "${XCODEPROJ}" ]]; then
  echo "ERROR: Could not locate generated .xcodeproj under ${TAURI_DIR}/gen/apple" >&2
  exit 1
fi

SCHEME="$(xcodebuild -list -json -project "${XCODEPROJ}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["project"]["schemes"]; print(next((s for s in d if s.endswith("_iOS")), d[0]))')"
echo "==> 5. Building unsigned Release iOS app (project=${XCODEPROJ}, scheme=${SCHEME})..."

BUILD_DIR="${WORKSPACE_DIR}/build/ios-device-tauri"
rm -rf "${BUILD_DIR}"
xcodebuild \
  -project "${XCODEPROJ}" \
  -scheme "${SCHEME}" \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  ARCHS=arm64 \
  ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CONFIGURATION_BUILD_DIR="${BUILD_DIR}" \
  build

APP_PATH="$(find "${BUILD_DIR}" -maxdepth 1 -name "*.app" | head -n 1 || true)"
if [[ -z "${APP_PATH}" || ! -d "${APP_PATH}" ]]; then
  echo "ERROR: Expected .app bundle missing under ${BUILD_DIR}" >&2
  exit 1
fi

STAGE_DIR="${WORKSPACE_DIR}/build/ipa-stage"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/Payload" "$(dirname "${IPA_OUT}")"
cp -R "${APP_PATH}" "${STAGE_DIR}/Payload/"
rm -f "${IPA_OUT}"
(
  cd "${STAGE_DIR}"
  zip -r -y -9 "${IPA_OUT}" Payload
)
ls -lh "${IPA_OUT}"
echo "==> Unsigned Tauri v2 iOS IPA ready: ${IPA_OUT}"
