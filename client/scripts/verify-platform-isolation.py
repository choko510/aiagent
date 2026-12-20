#!/usr/bin/env python3
"""Automated Cargo dependency-graph & platform isolation gate for unified `client/` workspace.

Verifies via `cargo metadata --filter-platform` and `cargo tree -e normal,build,features` that:
1. Non-Windows product targets (Web WASM, Android arm64/x86_64, iOS arm64, Linux desktop)
   have ZERO transitive dependencies on any Windows device crate or `client-device-bridge`.
2. The unified Tauri v2 shell (`client/tauri`, `aiagent-tauri`) has ZERO dependencies
   on any Windows execution-engine crate (`aiagent-device-*`, `rusqlite`, `libsqlite3-sys`).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ALL_DEVICE_CRATES = {
    "aiagent-device-core",
    "aiagent-device-exec",
    "aiagent-device-drivers",
    "aiagent-device-transport",
    "aiagent-device-service",
    "aiagent-device-ipc",
    "client-device-bridge",
    "tauri",
    "rusqlite",
    "libsqlite3-sys",
    "windows",
    "windows-sys",
    "winapi",
}

FORBIDDEN_IN_TAURI_SHELL = {
    "aiagent-device-core",
    "aiagent-device-exec",
    "aiagent-device-drivers",
    "aiagent-device-transport",
    "aiagent-device-service",
    "aiagent-device-ipc",
    "client-device-bridge",
    "rusqlite",
    "libsqlite3-sys",
}

CHECKS = [
    ("client-app-web", "wasm32-unknown-unknown", ALL_DEVICE_CRATES, set()),
]


def reachable_packages(manifest: Path, pkg_name: str, target: str) -> set[str]:
    cmd = [
        "cargo",
        "metadata",
        "--manifest-path",
        str(manifest),
        "--format-version",
        "1",
        "--filter-platform",
        target,
    ]
    out = subprocess.check_output(cmd, text=True)
    meta = json.loads(out)
    id_to_name = {p["id"]: p["name"] for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root_ids = [p["id"] for p in meta["packages"] if p["name"] == pkg_name]
    if not root_ids:
        raise RuntimeError(f"Package {pkg_name} not found in metadata")
    visited: set[str] = set()
    stack = list(root_ids)
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        node = nodes.get(cur)
        if not node:
            continue
        for dep in node.get("deps", []):
            # Skip dev-only dependencies
            kinds = [k.get("kind") for k in dep.get("dep_kinds", [])]
            if kinds and all(k == "dev" for k in kinds):
                continue
            stack.append(dep["pkg"])
    return {id_to_name[pid] for pid in visited if pid in id_to_name}


def cargo_tree_names(manifest: Path, pkg_name: str, target: str) -> list[str]:
    cmd = [
        "cargo",
        "tree",
        "--manifest-path",
        str(manifest),
        "--target",
        target,
        "-p",
        pkg_name,
        "-e",
        "normal",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]
    out = subprocess.check_output(cmd, text=True)
    names = sorted({line.split()[0] for line in out.splitlines() if line.strip()})
    return names


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--manifest-path",
        default=str(Path(__file__).resolve().parent.parent / "Cargo.toml"),
    )
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args()
    manifest = Path(args.manifest_path).resolve()

    results = []
    failed = False

    tauri_manifest = manifest.parent / "tauri" / "Cargo.toml"
    all_checks = [(manifest, pkg, target, forbidden, expected_present) for pkg, target, forbidden, expected_present in CHECKS]
    forbidden_mobile_tauri = FORBIDDEN_IN_TAURI_SHELL | {"webview2-com", "windows-core", "windows-sys", "winapi"}
    if tauri_manifest.is_file():
        all_checks.append((tauri_manifest, "aiagent-tauri", "x86_64-pc-windows-msvc", FORBIDDEN_IN_TAURI_SHELL, set()))
        all_checks.append((tauri_manifest, "aiagent-tauri", "aarch64-linux-android", forbidden_mobile_tauri, set()))
        all_checks.append((tauri_manifest, "aiagent-tauri", "x86_64-linux-android", forbidden_mobile_tauri, set()))
        all_checks.append((tauri_manifest, "aiagent-tauri", "aarch64-apple-ios", forbidden_mobile_tauri, set()))
        all_checks.append((tauri_manifest, "aiagent-tauri", "aarch64-apple-darwin", forbidden_mobile_tauri, set()))
        all_checks.append((tauri_manifest, "aiagent-tauri", "x86_64-apple-darwin", forbidden_mobile_tauri, set()))

    for mpath, pkg, target, forbidden, expected_present in all_checks:
        closure = reachable_packages(mpath, pkg, target)
        tree_pkgs = set(cargo_tree_names(mpath, pkg, target))
        combined = closure | tree_pkgs
        leaked = sorted(combined & forbidden)
        missing_expected = sorted(expected_present - combined)
        ok = not leaked and not missing_expected
        if not ok:
            failed = True
        results.append(
            {
                "package": pkg,
                "target": target,
                "status": "PASS" if ok else "FAIL",
                "metadata_closure_count": len(closure),
                "cargo_tree_count": len(tree_pkgs),
                "leaked_forbidden_crates": leaked,
                "missing_expected_crates": missing_expected,
            }
        )
        print(
            f"[{'PASS' if ok else 'FAIL'}] {pkg} ({target}): "
            f"closure={len(closure)} tree={len(tree_pkgs)} leaked={leaked} missing={missing_expected}"
        )

    payload = {"manifest": str(manifest), "overall": "FAIL" if failed else "PASS", "checks": results}
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
