#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAURI_DIR="$ROOT_DIR/tauri"
DIST_DIR="$TAURI_DIR/dist"
MODE="${1:-windows}"

echo "[unified-tauri] 1. Building Web/WASM UI (single source of truth)..."
"$ROOT_DIR/scripts/build-web-wasm.sh" --out-dir "$DIST_DIR"

case "$MODE" in
  windows)
    echo "[unified-tauri] 2. Building Windows x86_64 (x86_64-pc-windows-gnu)..."
    cargo build --manifest-path "$TAURI_DIR/Cargo.toml" --release --target x86_64-pc-windows-gnu
    ;;
  linux)
    echo "[unified-tauri] 2. Building Linux native..."
    cargo build --manifest-path "$TAURI_DIR/Cargo.toml" --release
    ;;
  macos)
    echo "[unified-tauri] 2. Building macOS bundle (run on macOS)..."
    (cd "$TAURI_DIR" && cargo tauri build)
    ;;
  android)
    echo "[unified-tauri] 2. Building Android APK (requires cargo-tauri & Android SDK/NDK)..."
    (cd "$TAURI_DIR" && cargo tauri android build)
    ;;
  ios)
    echo "[unified-tauri] 2. Building iOS IPA (requires macOS + Xcode)..."
    (cd "$TAURI_DIR" && cargo tauri ios build)
    ;;
  *)
    echo "Usage: $0 [windows|linux|macos|android|ios]"
    exit 1
    ;;
esac
