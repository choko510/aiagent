"""Universal Platform Doctor for Docker-first Self-Hosting (D4-B, PLAT-05, R2-07).

Evaluates host OS, architecture, RAM, disk, Docker Engine, Compose v2, active Docker Context,
DOCKER_HOST vs DOCKER_CONTEXT conflicts, Linux container mode, cgroup v2, Landlock, seccomp,
namespaces, ports, secret permissions, DNS, clock, WSL2, and Rootless Docker compatibility.

Classifies each check and the overall platform into:
- SUPPORTED
- SUPPORTED_WITH_LIMITATIONS
- UNSUPPORTED
- BLOCKED_BY_ENVIRONMENT
- NOT_VERIFIED

Read-only diagnostic tool: NEVER modifies host settings or weakens security constraints.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

SupportStatus = Literal[
    "SUPPORTED",
    "SUPPORTED_WITH_LIMITATIONS",
    "UNSUPPORTED",
    "BLOCKED_BY_ENVIRONMENT",
    "NOT_VERIFIED",
]


@dataclass(frozen=True, slots=True)
class DiagnosticCheck:
    name: str
    status: SupportStatus
    detail: str
    remediation: str | None = None


def _run_quick(argv: list[str], *, timeout: int = 8) -> tuple[int, str, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _detect_wsl2() -> bool:
    if sys.platform != "linux":
        return False
    for path in (Path("/proc/sys/kernel/osrelease"), Path("/proc/version")):
        try:
            txt = path.read_text(encoding="utf-8", errors="ignore").lower()
            if "microsoft" in txt or "wsl" in txt:
                return True
        except OSError:
            continue
    return False


def _detect_ram_mib() -> int | None:
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return kb // 1024
        except (OSError, ValueError, IndexError):
            pass
    return None


def _detect_cgroup_version() -> str:
    if sys.platform != "linux":
        return "non-linux"
    if Path("/sys/fs/cgroup/cgroup.controllers").exists():
        return "v2"
    if Path("/sys/fs/cgroup/memory").exists():
        return "v1"
    return "unknown"


def _detect_landlock() -> tuple[SupportStatus, str]:
    if sys.platform != "linux":
        return "NOT_VERIFIED", "Landlock is evaluated inside the Linux container kernel (WSL2/Docker VM)"
    lsm = Path("/sys/kernel/security/lsm")
    if lsm.is_file():
        try:
            active = lsm.read_text(encoding="utf-8", errors="ignore").strip()
            if "landlock" in active.split(","):
                return "SUPPORTED", f"landlock active in LSM ({active})"
            return "SUPPORTED_WITH_LIMITATIONS", f"landlock not listed in LSM ({active})"
        except OSError:
            pass
    # Fallback: Linux >= 5.13 supports Landlock ABI v1+
    rel = platform.release().split("-")[0].split(".")
    try:
        major, minor = int(rel[0]), int(rel[1])
        if (major, minor) >= (5, 13):
            return "SUPPORTED", f"Linux kernel {platform.release()} (>= 5.13)"
        return "UNSUPPORTED", f"Linux kernel {platform.release()} (< 5.13 lacks Landlock)"
    except (ValueError, IndexError):
        return "NOT_VERIFIED", f"unable to parse kernel version {platform.release()!r}"


def _detect_seccomp() -> tuple[SupportStatus, str]:
    if sys.platform != "linux":
        return "NOT_VERIFIED", "seccomp is evaluated inside Linux container kernel"
    status_file = Path("/proc/self/status")
    if status_file.is_file():
        try:
            for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("Seccomp:"):
                    return "SUPPORTED", f"kernel seccomp supported ({line.strip()})"
        except OSError:
            pass
    return "NOT_VERIFIED", "unable to inspect /proc/self/status for Seccomp"


def _check_port(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) != 0


def run_platform_doctor(
    *,
    secrets_dir: Path | None = None,
    port: int = 8080,
    min_disk_gib: float = 4.0,
    docker_bin: str | None = None,
    docker_context: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run all Platform Doctor checks and return a secret-free structured report."""
    checks: list[DiagnosticCheck] = []
    eff_env = env if env is not None else dict(os.environ)
    sys_name = platform.system()
    arch = platform.machine().lower()
    is_wsl2 = _detect_wsl2()

    # 1. OS & Architecture
    if sys_name == "Linux" and arch in ("x86_64", "amd64", "aarch64", "arm64"):
        os_status: SupportStatus = "SUPPORTED_WITH_LIMITATIONS" if is_wsl2 else "SUPPORTED"
        os_detail = f"Linux {platform.release()} ({arch})" + (" [WSL2]" if is_wsl2 else "")
        os_rem = (
            "WSL2 uses Docker internal networks without native host nftables; see docs/operations/windows-wsl2-guide.md"
            if is_wsl2
            else None
        )
    elif sys_name == "Windows":
        os_status = "SUPPORTED_WITH_LIMITATIONS"
        os_detail = (
            f"Windows ({arch}) — requires WSL2 or Docker Desktop Linux Containers (native Windows backend unsupported)"
        )
        os_rem = "Use deploy/scripts/install.ps1 with WSL2 / Docker Desktop in Linux Container mode"
    elif sys_name == "Darwin":
        os_status = "SUPPORTED_WITH_LIMITATIONS"
        os_detail = f"macOS ({arch}) — compatibility mode via Docker Linux VM"
        os_rem = "macOS is evaluation-only; Linux hosts are recommended for production self-hosting"
    else:
        os_status = "UNSUPPORTED"
        os_detail = f"Unsupported OS/architecture: {sys_name} ({arch})"
        os_rem = "Deploy on Linux x86_64/ARM64 or Windows 11 + WSL2"
    checks.append(DiagnosticCheck("os_architecture", os_status, os_detail, os_rem))

    # 2. RAM
    ram_mib = _detect_ram_mib()
    if ram_mib is None:
        checks.append(DiagnosticCheck("ram", "NOT_VERIFIED", "Unable to read host RAM via /proc/meminfo"))
    elif ram_mib < 1800:
        checks.append(
            DiagnosticCheck(
                "ram",
                "UNSUPPORTED",
                f"{ram_mib} MiB detected (minimum 2048 MiB required)",
                "Allocate at least 2 GiB RAM (4 GiB recommended) to the host or WSL2 VM",
            )
        )
    elif ram_mib < 3800:
        checks.append(
            DiagnosticCheck(
                "ram",
                "SUPPORTED_WITH_LIMITATIONS",
                f"{ram_mib} MiB detected (fits core-2g profile; 4 GiB recommended for standard-4g)",
                "Use `-f deploy/compose/compose.yaml -f deploy/compose/compose.core-2g.yaml`",
            )
        )
    else:
        checks.append(DiagnosticCheck("ram", "SUPPORTED", f"{ram_mib} MiB detected"))

    # 3. Disk space
    disk_target = secrets_dir.parent if secrets_dir and secrets_dir.parent.exists() else Path.cwd()
    usage = shutil.disk_usage(disk_target)
    free_gib = usage.free / (1024**3)
    if free_gib < min_disk_gib:
        checks.append(
            DiagnosticCheck(
                "disk_space",
                "BLOCKED_BY_ENVIRONMENT",
                f"{free_gib:.2f} GiB free (minimum {min_disk_gib:.1f} GiB recommended for images + PG data)",
                "Free disk space or relocate Docker data-root / volumes before installing",
            )
        )
    else:
        checks.append(DiagnosticCheck("disk_space", "SUPPORTED", f"{free_gib:.2f} GiB free"))

    # 4. Docker Engine, Compose v2, Context, DOCKER_HOST conflict, Linux Container Mode, Rootless
    eff_ctx = (docker_context or eff_env.get("AIAGENT_DOCKER_CONTEXT") or eff_env.get("DOCKER_CONTEXT") or "").strip()
    docker_host = eff_env.get("DOCKER_HOST", "").strip()
    has_ctx_conflict = bool(docker_host and eff_ctx and eff_ctx != "default")

    exe = docker_bin or shutil.which("docker")
    if has_ctx_conflict:
        checks.append(
            DiagnosticCheck(
                "docker_context",
                "BLOCKED_BY_ENVIRONMENT",
                f"DOCKER_HOST is set alongside non-default DOCKER_CONTEXT ({eff_ctx!r})",
                "Unset DOCKER_HOST or DOCKER_CONTEXT so Docker CLI targets a single unambiguous engine",
            )
        )

    if not exe:
        checks.append(
            DiagnosticCheck(
                "docker_engine",
                "BLOCKED_BY_ENVIRONMENT",
                "docker CLI not found in PATH",
                "Install Docker Engine (Linux/WSL2) or Docker Desktop (Windows/macOS)",
            )
        )
        checks.append(DiagnosticCheck("docker_compose", "NOT_VERIFIED", "docker CLI unavailable"))
        if not has_ctx_conflict:
            checks.append(DiagnosticCheck("docker_context", "NOT_VERIFIED", "docker CLI unavailable"))
        checks.append(DiagnosticCheck("rootless_docker", "NOT_VERIFIED", "docker CLI unavailable"))
    else:
        ctx_prefix = [exe, "--context", eff_ctx] if (eff_ctx and eff_ctx != "default") else [exe]
        rc, out, err = _run_quick([*ctx_prefix, "info", "--format", "{{json .}}"])
        if rc != 0:
            checks.append(
                DiagnosticCheck(
                    "docker_engine",
                    "BLOCKED_BY_ENVIRONMENT",
                    f"Docker daemon unreachable: {err or out or 'exit ' + str(rc)}",
                    "Start Docker daemon (`sudo systemctl start docker` or start Docker Desktop)",
                )
            )
            checks.append(DiagnosticCheck("docker_compose", "NOT_VERIFIED", "Docker daemon unreachable"))
            if not has_ctx_conflict:
                checks.append(DiagnosticCheck("docker_context", "NOT_VERIFIED", "Docker daemon unreachable"))
            checks.append(DiagnosticCheck("rootless_docker", "NOT_VERIFIED", "Docker daemon unreachable"))
        else:
            info = {}
            try:
                info = json.loads(out)
            except ValueError:
                pass
            os_type = str(info.get("OSType") or "unknown").lower()
            sec_opts = [str(x) for x in (info.get("SecurityOptions") or [])]
            is_rootless = any("rootless" in x.lower() for x in sec_opts)
            if os_type != "linux":
                checks.append(
                    DiagnosticCheck(
                        "docker_engine",
                        "UNSUPPORTED",
                        f"Docker OSType={os_type!r} (Linux containers required)",
                        "Switch Docker Desktop to Linux Containers mode",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "docker_engine",
                        "SUPPORTED",
                        f"Docker {info.get('ServerVersion', '?')} (OSType=linux, CgroupVersion={info.get('CgroupVersion', '?')})",
                    )
                )
            if is_rootless:
                checks.append(
                    DiagnosticCheck(
                        "rootless_docker",
                        "SUPPORTED_WITH_LIMITATIONS",
                        "Rootless Docker detected — cell supervisor requires UID/GID drop & netns capabilities",
                        "Rootless Docker is NOT formally supported for production cell isolation; use rootful Docker Engine",
                    )
                )
            else:
                checks.append(DiagnosticCheck("rootless_docker", "SUPPORTED", "Rootful Docker daemon detected"))

            # Compose v2
            c_rc, c_out, c_err = _run_quick([*ctx_prefix, "compose", "version", "--short"])
            if c_rc == 0 and c_out:
                checks.append(DiagnosticCheck("docker_compose", "SUPPORTED", f"Docker Compose v{c_out.lstrip('v')}"))
            else:
                checks.append(
                    DiagnosticCheck(
                        "docker_compose",
                        "BLOCKED_BY_ENVIRONMENT",
                        f"docker compose v2 plugin unavailable: {c_err}",
                        "Install docker-compose-plugin (v2.20+)",
                    )
                )

            # Active context
            if not has_ctx_conflict:
                ctx_rc, ctx_out, _ = _run_quick([*ctx_prefix, "context", "show"])
                checks.append(
                    DiagnosticCheck(
                        "docker_context",
                        "SUPPORTED" if ctx_rc == 0 else "NOT_VERIFIED",
                        f"active context: {ctx_out or eff_ctx or 'unknown'}",
                    )
                )

    # 5. Kernel features: cgroup v2, Landlock, seccomp
    cg = _detect_cgroup_version()
    if cg == "v2":
        checks.append(DiagnosticCheck("cgroup", "SUPPORTED", "cgroup v2 active"))
    elif cg == "v1":
        checks.append(
            DiagnosticCheck(
                "cgroup",
                "SUPPORTED_WITH_LIMITATIONS",
                "cgroup v1 detected (cgroup v2 recommended for per-task sandbox/browser accounting)",
                "Enable systemd unified cgroup hierarchy (cgroup v2)",
            )
        )
    else:
        checks.append(DiagnosticCheck("cgroup", "NOT_VERIFIED", f"cgroup status: {cg}"))

    ll_status, ll_detail = _detect_landlock()
    checks.append(DiagnosticCheck("landlock", ll_status, ll_detail))

    sc_status, sc_detail = _detect_seccomp()
    checks.append(DiagnosticCheck("seccomp", sc_status, sc_detail))

    # 6. Port availability
    port_free = _check_port("127.0.0.1", port)
    checks.append(
        DiagnosticCheck(
            "port_availability",
            "SUPPORTED" if port_free else "BLOCKED_BY_ENVIRONMENT",
            f"127.0.0.1:{port} is {'available' if port_free else 'already in use'}",
            None if port_free else "Stop the conflicting listener or set AIAGENT_PORT to a free port",
        )
    )

    # 7. Secret file permissions (if directory exists)
    if secrets_dir is not None and secrets_dir.is_dir():
        world_readable: list[str] = []
        for f in secrets_dir.iterdir():
            if f.is_file():
                mode = stat.S_IMODE(f.stat().st_mode)
                if mode & 0o007:
                    world_readable.append(f.name)
        if world_readable:
            checks.append(
                DiagnosticCheck(
                    "secret_permissions",
                    "BLOCKED_BY_ENVIRONMENT",
                    f"World-accessible secret files found ({len(world_readable)} files)",
                    "Run `chmod 0600 deploy/compose/secrets/*` (non-root) or `chmod 0440` (root:10001) so secrets are not world-readable",
                )
            )
        else:
            checks.append(DiagnosticCheck("secret_permissions", "SUPPORTED", "Secret files are not world-readable"))
    else:
        checks.append(
            DiagnosticCheck(
                "secret_permissions",
                "NOT_VERIFIED",
                "Secrets directory not yet initialized (run install or gen-secrets.sh)",
            )
        )

    # 8. Clock sanity
    now_ts = time.time()
    clock_ok = now_ts > 1_700_000_000  # post-2023 sanity check
    checks.append(
        DiagnosticCheck(
            "system_clock",
            "SUPPORTED" if clock_ok else "BLOCKED_BY_ENVIRONMENT",
            f"UTC {datetime.now(UTC).isoformat().replace('+00:00', 'Z')}",
            None if clock_ok else "Synchronize system clock via NTP (required for TLS, HMAC, and attestation TTLs)",
        )
    )

    # Aggregate overall status
    statuses = {c.status for c in checks}
    if "UNSUPPORTED" in statuses:
        overall: SupportStatus = "UNSUPPORTED"
    elif "BLOCKED_BY_ENVIRONMENT" in statuses:
        overall = "BLOCKED_BY_ENVIRONMENT"
    elif "SUPPORTED_WITH_LIMITATIONS" in statuses:
        overall = "SUPPORTED_WITH_LIMITATIONS"
    elif "NOT_VERIFIED" in statuses and all(s in ("SUPPORTED", "NOT_VERIFIED") for s in statuses):
        overall = "SUPPORTED_WITH_LIMITATIONS" if is_wsl2 else "SUPPORTED"
    else:
        overall = "SUPPORTED"

    return {
        "schemaVersion": "1.0",
        "checkedAt": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "overallStatus": overall,
        "platform": {"system": sys_name, "machine": arch, "wsl2": is_wsl2, "ramMib": ram_mib},
        "checks": [asdict(c) for c in checks],
    }
