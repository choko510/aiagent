#!/usr/bin/env bash
set -euo pipefail

# Build unified Tauri v2 + Web/WASM macOS .app bundle and compressed .dmg installer
# (arm64 / x86_64 / universal). Uses the single-source-of-truth Spaces V8 Web UI.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${WORKSPACE_DIR}/.." && pwd)"
TAURI_DIR="${WORKSPACE_DIR}/tauri"

TARGET=""
DMG_OUT=""
APP_VERSION=""

usage() {
  cat <<'EOF'
Usage: build-macos-dmg.sh [options]

Options:
  --target <triple>   Rust target triple (aarch64-apple-darwin, x86_64-apple-darwin, universal-apple-darwin).
                      Defaults to the current macOS host architecture.
  --version <semver>  Optional SemVer override for tauri.conf.json (ignored if not valid SemVer).
  --out <path.dmg>    Output DMG path (defaults to client/dist/aiagent-macos-<arch>.dmg).
  -h, --help          Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="${2:-}"
      shift 2
      ;;
    --version)
      APP_VERSION="${2:-}"
      shift 2
      ;;
    --out)
      DMG_OUT="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[build-macos-dmg] ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${TARGET}" ]]; then
  case "$(uname -m)" in
    arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
    x86_64)        TARGET="x86_64-apple-darwin" ;;
    *)
      echo "[build-macos-dmg] ERROR: Unsupported host architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
fi

CMAKE_ARCH=""
case "${TARGET}" in
  aarch64-apple-darwin)
    ARCH_LABEL="arm64"
    CMAKE_ARCH="arm64"
    RUST_TARGETS=("aarch64-apple-darwin")
    ;;
  x86_64-apple-darwin)
    ARCH_LABEL="x86_64"
    CMAKE_ARCH="x86_64"
    RUST_TARGETS=("x86_64-apple-darwin")
    ;;
  universal-apple-darwin)
    ARCH_LABEL="universal"
    RUST_TARGETS=("aarch64-apple-darwin" "x86_64-apple-darwin")
    ;;
  *)
    echo "[build-macos-dmg] ERROR: Unsupported target '${TARGET}'. Expected aarch64-apple-darwin, x86_64-apple-darwin, or universal-apple-darwin." >&2
    exit 1
    ;;
esac

if [[ -z "${DMG_OUT}" ]]; then
  DMG_OUT="${WORKSPACE_DIR}/dist/aiagent-macos-${ARCH_LABEL}.dmg"
elif [[ "${DMG_OUT}" != /* ]]; then
  DMG_OUT="${PWD}/${DMG_OUT}"
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[PARKED_EXTERNAL] macOS (Darwin) is required to build the macOS .app/.dmg bundle." >&2
  exit 2
fi

if ! command -v cargo-tauri >/dev/null 2>&1; then
  echo "[build-macos-dmg] ERROR: cargo-tauri (tauri-cli >= 2.11) is not installed." >&2
  echo "[build-macos-dmg] Install with: cargo install --locked tauri-cli --version ^2.11" >&2
  exit 1
fi

if ! command -v hdiutil >/dev/null 2>&1; then
  echo "[build-macos-dmg] ERROR: hdiutil is required to create the macOS DMG." >&2
  exit 1
fi

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
if [[ -n "${CMAKE_ARCH}" ]]; then
  export CMAKE_OSX_ARCHITECTURES="${CMAKE_OSX_ARCHITECTURES:-${CMAKE_ARCH}}"
fi

echo "==> 1. Ensuring Rust macOS target(s) are installed: ${RUST_TARGETS[*]}..."
for t in "${RUST_TARGETS[@]}"; do
  rustup target add "${t}"
done

echo "==> 2. Building Web/WASM UI bundle into client/tauri/dist..."
(cd "${REPO_ROOT}" && bash client/scripts/ci-build-tauri-web-dist.sh)

cd "${TAURI_DIR}"

TAURI_ARGS=(tauri build --ci --bundles app --target "${TARGET}")
if [[ -n "${APP_VERSION}" ]]; then
  if [[ "${APP_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    TAURI_ARGS+=(--config "{\"version\":\"${APP_VERSION}\"}")
  else
    echo "[build-macos-dmg] Note: '${APP_VERSION}' is not SemVer; keeping version from tauri.conf.json."
  fi
fi

echo "==> 3. Building Tauri v2 macOS .app bundle (${TARGET})..."
cargo "${TAURI_ARGS[@]}" -- --locked

TARGET_ROOT="${CARGO_TARGET_DIR:-${TAURI_DIR}/target}"
BUNDLE_DIR="${TARGET_ROOT}/${TARGET}/release/bundle/macos"
if [[ ! -d "${BUNDLE_DIR}" ]]; then
  BUNDLE_DIR="${TARGET_ROOT}/release/bundle/macos"
fi

APP_PATH="$(find "${BUNDLE_DIR}" -maxdepth 1 -type d -name "*.app" | head -n 1 || true)"
if [[ -z "${APP_PATH}" || ! -d "${APP_PATH}" ]]; then
  echo "[build-macos-dmg] ERROR: Expected .app bundle missing under ${BUNDLE_DIR}" >&2
  exit 1
fi

INFO_PLIST="${APP_PATH}/Contents/Info.plist"
if [[ ! -f "${INFO_PLIST}" ]]; then
  echo "[build-macos-dmg] ERROR: Missing Info.plist at ${INFO_PLIST}" >&2
  exit 1
fi

echo "==> 4. Verifying ATS NSAllowsLocalNetworking in merged Info.plist..."
LOCAL_NET="$(/usr/libexec/PlistBuddy -c "Print :NSAppTransportSecurity:NSAllowsLocalNetworking" "${INFO_PLIST}" 2>/dev/null || true)"
if [[ "${LOCAL_NET}" != "true" ]]; then
  echo "[build-macos-dmg] ERROR: NSAllowsLocalNetworking is not true in ${INFO_PLIST} (got '${LOCAL_NET}')" >&2
  exit 1
fi

if [[ -z "${APPLE_SIGNING_IDENTITY:-}" || "${APPLE_SIGNING_IDENTITY}" == "-" ]]; then
  echo "==> 5. Applying ad-hoc code signature to $(basename "${APP_PATH}")..."
  codesign --force --deep --sign - "${APP_PATH}"
else
  echo "==> 5. Using Tauri-applied signature for configured APPLE_SIGNING_IDENTITY..."
fi
codesign --verify --deep --strict --verbose=2 "${APP_PATH}"

echo "==> 6. Packaging compressed DMG (UDZO) with Applications symlink..."
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aiagent-macos-dmg.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT
cp -R "${APP_PATH}" "${STAGE_DIR}/"
ln -s /Applications "${STAGE_DIR}/Applications"

mkdir -p "$(dirname "${DMG_OUT}")"
rm -f "${DMG_OUT}"
DMG_CREATED=0
for attempt in 1 2 3; do
  if hdiutil create \
    -volname "aiagent-md" \
    -srcfolder "${STAGE_DIR}" \
    -ov \
    -format UDZO \
    "${DMG_OUT}"; then
    DMG_CREATED=1
    break
  fi
  echo "[build-macos-dmg] WARN: hdiutil create attempt ${attempt} failed; retrying in 3s..." >&2
  rm -f "${DMG_OUT}"
  sleep 3
done
if [[ "${DMG_CREATED}" -ne 1 ]]; then
  echo "[build-macos-dmg] ERROR: hdiutil create failed after 3 attempts." >&2
  exit 1
fi

echo "==> 7. Verifying DMG integrity..."
hdiutil verify "${DMG_OUT}"

ls -lh "${DMG_OUT}"
echo "==> Unified Tauri v2 macOS DMG ready: ${DMG_OUT}"
