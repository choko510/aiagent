#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAURI_DIR="$ROOT_DIR/tauri"
DIST_DIR="$TAURI_DIR/dist"
MODE="${1:-windows}"

echo "[unified-tauri] 1. Building Web/WASM UI (single source of truth)..."
"$ROOT_DIR/scripts/build-web-wasm.sh" --out-dir "$DIST_DIR"

case "$MODE" in
  windows|windows-msvc)
    echo "[unified-tauri] 2. Building Windows x86_64 (x86_64-pc-windows-msvc)..."
    cargo build --manifest-path "$TAURI_DIR/Cargo.toml" --release --locked --bin aiagent-tauri --target x86_64-pc-windows-msvc
    ;;
  windows-gnu)
    echo "[unified-tauri] 2. Building Windows x86_64 cross-compile (x86_64-pc-windows-gnu)..."
    cargo build --manifest-path "$TAURI_DIR/Cargo.toml" --release --locked --bin aiagent-tauri --target x86_64-pc-windows-gnu
    ;;
  linux)
    echo "[unified-tauri] 2. Building Linux native..."
    cargo build --manifest-path "$TAURI_DIR/Cargo.toml" --release --locked --bin aiagent-tauri
    ;;
  macos)
    echo "[unified-tauri] 2. Building macOS bundle (run on macOS)..."
    (cd "$TAURI_DIR" && cargo tauri build -- --locked)
    ;;
  android)
    echo "[unified-tauri] 2. Building Android APK (requires cargo-tauri & Android SDK/NDK)..."
    (cd "$TAURI_DIR" && cargo tauri android build -- --locked)
    ;;
  ios)
    echo "[unified-tauri] 2. Building iOS IPA (requires macOS + Xcode)..."
    (cd "$TAURI_DIR" && cargo tauri ios build -- --locked)
    ;;
  *)
    echo "Usage: $0 [windows|windows-msvc|windows-gnu|linux|macos|android|ios]"
    exit 1
    ;;
esac
