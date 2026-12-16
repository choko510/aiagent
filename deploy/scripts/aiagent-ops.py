#!/usr/bin/env python3
"""Operator CLI wrapper for aiagent-md (`aiagent_core.ops`).

Resolves the backend workspace packages using the selected interpreter and delegates
to `aiagent_core.ops.main`. Works with standard system Python 3.12/3.13 as well as
`backend/.venv`, and surfaces clear host-tool diagnostics when required tools are missing.
Never passes secrets via CLI arguments.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

_DOCKER_REQUIRED_CMDS = frozenset({"bootstrap", "start", "stop", "restart", "logs", "docker-attest", "attest-renew"})


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _check_host_prerequisites(args: list[str]) -> str | None:
    if not (3, 12) <= sys.version_info[:2] < (3, 14):
        return f"aiagent-ops: ERROR: Python 3.12/3.13 is required (detected {sys.version.split()[0]})."
    if "--dry-run" in args or "-h" in args or "--help" in args:
        return None
    subcmd = next((a for a in args if not a.startswith("-")), "")
    if subcmd in _DOCKER_REQUIRED_CMDS and shutil.which("docker") is None:
        return (
            f"aiagent-ops: ERROR: 'docker' CLI not found in PATH (required for '{subcmd}'). "
            "Install Docker Engine + Docker Compose v2 first."
        )
    return None


def main(argv: list[str] | None = None) -> int:
    root = _repo_root()
    args = list(sys.argv[1:] if argv is None else argv)

    prereq_err = _check_host_prerequisites(args)
    if prereq_err is not None:
        print(prereq_err, file=sys.stderr)
        return 2

    # The installer/launcher has already selected an interpreter. Never switch
    # to a different venv here, as it may be missing the required dependency.
    if not any(flag in args for flag in ("--dry-run", "-h", "--help")) and any(
        cmd in args
        for cmd in ("install", "bootstrap", "start", "restart", "docker-attest", "attest-renew", "attest-drift-check", "update", "repair")
    ):
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("ops-host-probe.py"))],
            check=False,
        )
        if proc.returncode:
            print("aiagent-ops: ERROR: run the installer to prepare the pinned Ed25519 dependency.", file=sys.stderr)
            return 2

    pkg_dir = root / "backend" / "packages"
    if pkg_dir.is_dir():
        for p in sorted(pkg_dir.iterdir()):
            src = p / "src"
            if src.is_dir() and str(src) not in sys.path:
                sys.path.insert(0, str(src))

    try:
        from aiagent_core.ops import main as ops_main
    except ImportError as exc:
        print(
            f"aiagent-ops: ERROR: failed to import aiagent_core.ops ({exc}). "
            "Ensure you are running from a complete aiagent-md checkout.",
            file=sys.stderr,
        )
        return 2

    return int(ops_main(["--repo-root", str(root), *args]))


if __name__ == "__main__":
    raise SystemExit(main())
