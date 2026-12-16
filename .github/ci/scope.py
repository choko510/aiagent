"""CI scope policy. Missing/empty diffs never narrow the required gates."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import PurePosixPath

GROUPS = {
    "browser": ("browser",),
    "context_memory": ("context", "memory"),
    "development": ("development",),
    "automation": ("automation",),
}
# Domain is the declared local dependency of Development.
SMOKE_GROUPS = {**GROUPS, "development": ("development", "domain")}

MARKETPLACE_PREFIXES = (
    "backend/marketplace/",
    "backend/packages/core/src/aiagent_core/marketplace_catalog.py",
)

X_CONNECTOR_PREFIXES = (
    "backend/packages/connectors/",
    "backend/packages/event_ingestion/src/aiagent_event_ingestion/x_v2_monitor.py",
    "backend/packages/event_ingestion/tests/test_x_v2_r6_monitoring.py",
    "backend/packages/intelligence/src/aiagent_intelligence/x_research.py",
    "backend/packages/api/src/aiagent_api/x_connector_routes.py",
    "backend/packages/api/tests/test_x_v2_",
    "backend/uv.lock",
)

PACKAGE_ISOLATION_NAMES = {"pyproject.toml", "uv.lock", "conftest.py", "action.yml"}

CELL_AND_COMPOSE_PREFIXES = (
    "backend/packages/sandbox/",
    "backend/packages/development/",
    "backend/packages/domain/",
    "backend/packages/core/",
    "backend/packages/gateways/",
    "backend/tests/linux/",
    "backend/tests/test_cell_e2e.py",
    "backend/tests/test_scip_production_e2e.py",
    "backend/tests/test_command_",
    "backend/tests/test_git_",
    "deploy/docker/Dockerfile.cell",
)

RUNTIME_FAULTS_PREFIXES = (
    "backend/packages/runtime/",
    "backend/packages/gateways/",
    "backend/packages/sentinel/",
    "backend/packages/core/",
    "backend/packages/domain/",
    "backend/tests/test_runtime_faults.py",
)


def changed_paths(base: str) -> list[str] | None:
    if not base:
        return None
    try:
        raw = subprocess.check_output(
            ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"]
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return [os.fsdecode(p) for p in raw.split(b"\0") if p]


def ci_change(path: str) -> bool:
    return path.startswith((".github/workflows/", ".github/ci/"))


def dependency_change(path: str) -> bool:
    name = PurePosixPath(path).name
    return path.startswith("backend/") and (
        name in {"pyproject.toml", "uv.lock", ".python-version"}
        or name.startswith("requirements")
        or name.endswith(".lock")
    )


def _matches_any(paths: list[str], prefixes: tuple[str, ...]) -> bool:
    return any(p.startswith(prefixes) or p in prefixes for p in paths)


def _package_isolation_triggered(paths: list[str]) -> bool:
    for p in paths:
        if ci_change(p) or p in {"backend/pyproject.toml", "backend/uv.lock", "backend/.python-version"}:
            return True
        if p.startswith(("backend/packages/browser/", "backend/packages/context/", "backend/packages/memory/", "backend/packages/development/", "backend/packages/automation/")):
            name = PurePosixPath(p).name
            if name in PACKAGE_ISOLATION_NAMES or name.startswith("requirements") or "/scripts/" in p:
                return True
    return False


def group_scope(event: str, paths: list[str] | None, *, smoke: bool = False) -> dict[str, bool]:
    groups = SMOKE_GROUPS if smoke else GROUPS
    all_groups = (
        event == "workflow_dispatch"
        or not paths
        or any(
            ci_change(p) or p in {"backend/pyproject.toml", "backend/uv.lock", "backend/.python-version"}
            for p in paths
        )
    )
    return {
        group: all_groups
        or any(
            p.startswith(tuple(f"backend/packages/{name}/" for name in packages))
            for p in paths or []
        )
        for group, packages in groups.items()
    }


def backend_scope(
    event: str,
    paths: list[str] | None,
    *,
    force_full_matrix: bool = False,
) -> dict[str, object]:
    unknown_or_manual = event == "workflow_dispatch" or not paths
    has_ci_or_dep = not unknown_or_manual and any(dependency_change(p) or ci_change(p) for p in paths or [])

    # Python 3.12 + 3.13 dual matrix only runs when dependencies/CI change, diff is unknown,
    # or explicitly requested via workflow_dispatch (full_matrix=true).
    dual = force_full_matrix or (not paths) or has_ci_or_dep
    versions = ["3.13", "3.12"] if dual else ["3.13"]

    pkg_groups = group_scope(event, paths, smoke=False)
    run_pkg_isolation = unknown_or_manual or _package_isolation_triggered(paths or [])
    run_marketplace = unknown_or_manual or has_ci_or_dep or _matches_any(paths or [], MARKETPLACE_PREFIXES)
    run_x_connector = unknown_or_manual or has_ci_or_dep or _matches_any(paths or [], X_CONNECTOR_PREFIXES)
    run_cell_and_compose = unknown_or_manual or has_ci_or_dep or _matches_any(paths or [], CELL_AND_COMPOSE_PREFIXES)
    run_runtime_faults = unknown_or_manual or has_ci_or_dep or _matches_any(paths or [], RUNTIME_FAULTS_PREFIXES)

    return {
        "full": True,
        "python_versions": versions,
        "matrix": [{"python": v, "suite": s} for v in versions for s in ("core", "e2e")],
        "compat_smoke": not dual,
        "smoke_groups": [g for g, run in group_scope(event, paths, smoke=True).items() if run],
        "run_package_isolation": run_pkg_isolation and any(pkg_groups.values()),
        "pkg_browser": pkg_groups["browser"],
        "pkg_context_memory": pkg_groups["context_memory"],
        "pkg_development": pkg_groups["development"],
        "pkg_automation": pkg_groups["automation"],
        "run_marketplace": run_marketplace,
        "run_x_connector": run_x_connector,
        "run_cell_and_compose": run_cell_and_compose,
        "run_runtime_faults": run_runtime_faults,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=("backend", "packages"))
    parser.add_argument("--base", default="")
    args = parser.parse_args()
    event = os.environ["GITHUB_EVENT_NAME"]
    force_full_matrix = os.environ.get("CI_FULL_MATRIX", "false").lower() == "true"
    paths = changed_paths(args.base) if event != "workflow_dispatch" else None
    if not paths:
        print("::warning::Missing or empty change scope; running conservative validation")
    if args.kind == "backend":
        result = backend_scope(event, paths, force_full_matrix=force_full_matrix)
    else:
        result = group_scope(event, paths)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        for key, value in result.items():
            print(f"{key}={json.dumps(value)}", file=out)
    print(result)


if __name__ == "__main__":
    main()
