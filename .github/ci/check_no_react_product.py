#!/usr/bin/env python3
"""R10 CI Guard: Prevents re-introduction of React or competing heavy JS UI frameworks in product code.

Checks:
1. `web/` directory must not exist.
2. No product `package.json` may declare react, react-dom, vue, svelte, @angular/core, next, nuxt, or vite.
3. No `.tsx` / `.jsx` files in product directories (`client/`, `backend/packages/`, `deploy/`).
4. No React fallback strings (`CLASSIC_FALLBACK_PATH`, `FallbackToClassicReact`, `classic-fallback`)
   in `client/crates/`.
5. No `npm run build` / `working-directory: web` / `web/package-lock.json` in `.github/workflows/`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_JS_FRAMEWORKS = {
    "react",
    "react-dom",
    "@vitejs/plugin-react",
    "vite",
    "vue",
    "svelte",
    "@angular/core",
    "next",
    "nuxt",
}
FORBIDDEN_RUST_FALLBACK_MARKERS = (
    "CLASSIC_FALLBACK_PATH",
    "FallbackToClassicReact",
    "CLASSIC_REACT_FALLBACK_PATH",
    'id="classic-fallback"',
)
FORBIDDEN_WORKFLOW_MARKERS = (
    "web/package-lock.json",
    "working-directory: web",
    "npm --prefix web",
    "npm run build",
)


def main() -> int:
    violations: list[str] = []

    if (ROOT / "web").exists():
        violations.append("Forbidden legacy React directory still exists: web/")

    for pkg_json in ROOT.rglob("package.json"):
        rel = pkg_json.relative_to(ROOT).as_posix()
        if "node_modules/" in rel or rel.startswith(
            "backend/packages/development/scripts/ntlint_cell_fixture/"
        ):
            continue
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            violations.append(f"Unreadable package.json {rel}: {exc}")
            continue
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            deps = data.get(section)
            if isinstance(deps, dict):
                for name in deps:
                    if name in FORBIDDEN_JS_FRAMEWORKS:
                        violations.append(
                            f"Forbidden UI framework dependency {name!r} in {rel} ({section})"
                        )

    for prod_dir in ("client", "backend/packages", "deploy"):
        base = ROOT / prod_dir
        if not base.exists():
            continue
        for ext in ("*.tsx", "*.jsx"):
            for found in base.rglob(ext):
                rel = found.relative_to(ROOT).as_posix()
                if "ntlint_cell_fixture/" in rel:
                    continue
                violations.append(f"Forbidden JSX/TSX product source file: {rel}")

    crates_dir = ROOT / "client" / "crates"
    if crates_dir.exists():
        for p in crates_dir.rglob("*"):
            if not p.is_file() or p.suffix not in {".rs", ".html", ".mjs", ".js"}:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            rel = p.relative_to(ROOT).as_posix()
            for marker in FORBIDDEN_RUST_FALLBACK_MARKERS:
                if marker in text:
                    violations.append(
                        f"Forbidden React fallback marker {marker!r} in {rel}"
                    )

    wf_dir = ROOT / ".github" / "workflows"
    if wf_dir.exists():
        for wf in wf_dir.glob("*.yml"):
            text = wf.read_text(encoding="utf-8", errors="ignore")
            rel = wf.relative_to(ROOT).as_posix()
            for marker in FORBIDDEN_WORKFLOW_MARKERS:
                if marker in text:
                    violations.append(
                        f"Forbidden React CI build reference {marker!r} in {rel}"
                    )

    if violations:
        print("FAIL: React re-introduction guard detected violations:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(
        "PASS: Zero React product code, dependencies, fallbacks, or CI builds detected."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
