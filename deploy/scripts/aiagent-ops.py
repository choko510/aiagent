#!/usr/bin/env python3
"""Operator CLI wrapper for aiagent-md (`aiagent_core.ops`).

Resolves the backend workspace packages (or backend/.venv interpreter) and delegates
to `aiagent_core.ops.main`. Works with standard system Python 3.12/3.13 as well as
`backend/.venv`, and surfaces clear host-tool diagnostics when required tools are missing.
Never passes secrets via CLI arguments.
"""

from __future__ import annotations

import os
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


def _supports_python(executable: Path) -> bool:
    """Do not hand execution back to an incompatible or broken developer venv."""
    try:
        proc = subprocess.run(
            [str(executable), "-c", "import sys; raise SystemExit(not ((3, 12) <= sys.version_info[:2] < (3, 14)))"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def main(argv: list[str] | None = None) -> int:
    root = _repo_root()
    args = list(sys.argv[1:] if argv is None else argv)

    prereq_err = _check_host_prerequisites(args)
    if prereq_err is not None:
        print(prereq_err, file=sys.stderr)
        return 2

    # Prefer the locked backend venv if running outside it.
    venv_py_candidates = (
        root / "backend" / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"),
    )
    current_exe = os.path.normcase(os.path.abspath(sys.executable))
    for vpy in venv_py_candidates:
        if vpy.is_file() and os.path.normcase(os.path.abspath(vpy)) != current_exe and _supports_python(vpy):
            env = dict(os.environ)
            pkg_paths = [
                str((p / "src").resolve())
                for p in sorted((root / "backend" / "packages").iterdir())
                if (p / "src").is_dir()
            ]
            existing_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = os.pathsep.join(pkg_paths + ([existing_pp] if existing_pp else []))
            proc = subprocess.run(  # noqa: S603
                [str(vpy), "-m", "aiagent_core.ops", "--repo-root", str(root), *args],
                env=env,
                check=False,
            )
            return int(proc.returncode)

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
