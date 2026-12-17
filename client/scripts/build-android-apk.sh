#!/usr/bin/env bash
set -euo pipefail

# Build unified Tauri v2 + Web/WASM Android APK (arm64-v8a + x86_64).
# Uses the single-source-of-truth Japanese Spaces V8 Web UI (`client-app-web`).

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd -- "${WORKSPACE_ROOT}/.." && pwd)"
TAURI_DIR="${WORKSPACE_ROOT}/tauri"

export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
if [[ ! -d "${ANDROID_HOME}" && -d "${HOME}/Android/Sdk" ]]; then
  export ANDROID_HOME="${HOME}/Android/Sdk"
fi
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  export ANDROID_NDK_HOME="${ANDROID_NDK_LATEST_HOME:-$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)}"
fi
export NDK_HOME="${ANDROID_NDK_HOME}"

RELEASE=0
SKIP_WASM=0
OUT_APK=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --release      Build release APK (signs with ANDROID_KEYSTORE_PATH if set)
  --debug        Build debug APK (default)
  --skip-wasm    Skip rebuilding client/tauri/dist if index.html already exists
  --out <path>   Copy final APK to <path>
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      RELEASE=1
      shift
      ;;
    --debug)
      RELEASE=0
      shift
      ;;
    --skip-wasm)
      SKIP_WASM=1
      shift
      ;;
    --out)
      OUT_APK="${2:-}"
      if [[ -z "${OUT_APK}" ]]; then
        echo "[build-android-apk] ERROR: --out requires a file path" >&2
        exit 2
      fi
      if [[ "${OUT_APK}" != /* ]]; then
        OUT_APK="${PWD}/${OUT_APK}"
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[build-android-apk] Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v cargo-tauri >/dev/null 2>&1; then
  echo "[build-android-apk] ERROR: cargo-tauri (tauri-cli v2) is not installed." >&2
  echo "[build-android-apk] Install with: cargo install --locked tauri-cli --version ^2.0" >&2
  exit 1
fi

if [[ -z "${ANDROID_NDK_HOME}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
  echo "[build-android-apk] ERROR: ANDROID_NDK_HOME not found: ${ANDROID_NDK_HOME}" >&2
  exit 1
fi

echo "[build-android-apk] ANDROID_HOME=${ANDROID_HOME}"
echo "[build-android-apk] NDK_HOME=${NDK_HOME}"

if [[ "${SKIP_WASM}" -eq 0 || ! -f "${TAURI_DIR}/dist/index.html" ]]; then
  echo "[build-android-apk] 1. Building Web/WASM UI bundle into client/tauri/dist..."
  (cd "${REPO_ROOT}" && bash client/scripts/ci-build-tauri-web-dist.sh)
fi

cd "${TAURI_DIR}"

if [[ ! -d "${TAURI_DIR}/gen/android" ]]; then
  echo "[build-android-apk] 2. Initializing Tauri v2 Android project..."
  cargo tauri android init --ci
fi

echo "[build-android-apk] 3. Configuring loopback-only network_security_config & manifest..."
mkdir -p "${TAURI_DIR}/gen/android/app/src/main/res/xml"
cat > "${TAURI_DIR}/gen/android/app/src/main/res/xml/network_security_config.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="false">127.0.0.1</domain>
        <domain includeSubdomains="false">localhost</domain>
    </domain-config>
</network-security-config>
XML

python3 - "${TAURI_DIR}/gen/android/app/src/main/AndroidManifest.xml" <<'PYEOF'
import re
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
text = manifest_path.read_text(encoding="utf-8")

# Remove broad usesCleartextTraffic="true" in favor of loopback-only networkSecurityConfig
text = re.sub(r'\s+android:usesCleartextTraffic="[^"]*"', "", text)
if 'android:networkSecurityConfig=' not in text:
    text = text.replace(
        "<application",
        '<application\n        android:networkSecurityConfig="@xml/network_security_config"',
        1,
    )
if 'android:windowSoftInputMode=' not in text:
    text = text.replace(
        "<activity",
        '<activity\n            android:windowSoftInputMode="adjustResize"',
        1,
    )

manifest_path.write_text(text, encoding="utf-8")
PYEOF

if [[ -n "${ANDROID_VERSION_NAME:-}" || -n "${ANDROID_VERSION_CODE:-}" ]]; then
  PROPS_FILE="${TAURI_DIR}/gen/android/app/tauri.properties"
  python3 - "${PROPS_FILE}" "${ANDROID_VERSION_NAME:-}" "${ANDROID_VERSION_CODE:-}" <<'PYEOF'
import sys
from pathlib import Path

props_path = Path(sys.argv[1])
ver_name = sys.argv[2]
ver_code = sys.argv[3]

lines = props_path.read_text(encoding="utf-8").splitlines() if props_path.exists() else []
kv = {}
for line in lines:
    if "=" in line and not line.strip().startswith("#"):
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()

if ver_name:
    kv["tauri.android.versionName"] = ver_name
if ver_code:
    kv["tauri.android.versionCode"] = ver_code

props_path.write_text("".join(f"{k}={v}\n" for k, v in kv.items()), encoding="utf-8")
PYEOF
fi

echo "[build-android-apk] 4. Building Tauri v2 Android APK (arm64-v8a + x86_64)..."
if [[ "${RELEASE}" -eq 1 ]]; then
  cargo tauri android build --apk --target aarch64 --target x86_64 -- --locked
  RAW_APK="$(find "${TAURI_DIR}/gen/android/app/build/outputs/apk" -type f -name '*universal*release*.apk' | head -n 1 || true)"
  if [[ -z "${RAW_APK}" ]]; then
    RAW_APK="$(find "${TAURI_DIR}/gen/android/app/build/outputs/apk" -type f -name '*release*.apk' | head -n 1 || true)"
  fi
else
  cargo tauri android build --apk --debug --target aarch64 --target x86_64 -- --locked
  RAW_APK="$(find "${TAURI_DIR}/gen/android/app/build/outputs/apk" -type f -name '*universal*debug*.apk' | head -n 1 || true)"
  if [[ -z "${RAW_APK}" ]]; then
    RAW_APK="$(find "${TAURI_DIR}/gen/android/app/build/outputs/apk" -type f -name '*debug*.apk' | head -n 1 || true)"
  fi
fi

if [[ -z "${RAW_APK}" || ! -f "${RAW_APK}" ]]; then
  echo "[build-android-apk] ERROR: Built APK not found under gen/android/app/build/outputs/apk" >&2
  exit 1
fi

FINAL_APK="${RAW_APK}"
if [[ "${RELEASE}" -eq 1 && -n "${ANDROID_KEYSTORE_PATH:-}" ]]; then
  echo "[build-android-apk] 5. Aligning & signing release APK..."
  BUILD_TOOLS_DIR="$(ls -d "${ANDROID_HOME}"/build-tools/* 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -z "${BUILD_TOOLS_DIR}" || ! -x "${BUILD_TOOLS_DIR}/apksigner" ]]; then
    echo "[build-android-apk] ERROR: Android build-tools (zipalign/apksigner) not found under ${ANDROID_HOME}/build-tools" >&2
    exit 1
  fi
  ALIGNED_APK="${TAURI_DIR}/gen/android/app/build/outputs/apk/app-aligned.apk"
  SIGNED_APK="${TAURI_DIR}/gen/android/app/build/outputs/apk/app-signed-release.apk"
  "${BUILD_TOOLS_DIR}/zipalign" -f -p 4 "${RAW_APK}" "${ALIGNED_APK}"
  "${BUILD_TOOLS_DIR}/apksigner" sign \
    --ks "${ANDROID_KEYSTORE_PATH}" \
    --ks-pass "env:ANDROID_KEYSTORE_PASSWORD" \
    --ks-key-alias "${ANDROID_KEY_ALIAS}" \
    --key-pass "env:ANDROID_KEY_PASSWORD" \
    --out "${SIGNED_APK}" \
    "${ALIGNED_APK}"
  "${BUILD_TOOLS_DIR}/apksigner" verify "${SIGNED_APK}"
  rm -f "${ALIGNED_APK}"
  FINAL_APK="${SIGNED_APK}"
fi

echo "[build-android-apk] Verifying APK contents..."
python3 - "${FINAL_APK}" <<'PYEOF'
import sys
import zipfile

apk_path = sys.argv[1]
required = [
    "AndroidManifest.xml",
    "lib/arm64-v8a/libaiagent_tauri_lib.so",
    "lib/x86_64/libaiagent_tauri_lib.so",
]
with zipfile.ZipFile(apk_path, "r") as zf:
    names = set(zf.namelist())
missing = [r for r in required if r not in names]
if missing:
    print(f"[build-android-apk] ERROR: APK missing required entries: {missing}", file=sys.stderr)
    sys.exit(1)
print(f"[build-android-apk] Verified required APK entries: {required}")
PYEOF

if [[ -n "${OUT_APK}" ]]; then
  mkdir -p "$(dirname "${OUT_APK}")"
  cp "${FINAL_APK}" "${OUT_APK}"
  FINAL_APK="${OUT_APK}"
fi

ls -lh "${FINAL_APK}"
echo "[build-android-apk] APK ready: ${FINAL_APK}"
