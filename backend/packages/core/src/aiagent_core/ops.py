"""Operator lifecycle CLI & deployment orchestration (W4-AI-01: DEP-01..DEP-07).

Provides secret-free host/dependency diagnostics (`doctor`), read-only execution planning (`plan`),
idempotent installation/bootstrap (`install`), fail-closed start/graceful stop (`start`/`stop`),
aggregated readiness & feature status (`status`), forward-only schema upgrades (`upgrade`),
and manifest-verified backup/quarantined restore (`backup`/`restore`).

Security invariants:
- Never exposes secrets in stdout, JSON reports, audit logs, or subprocess CLI argv.
- Never overwrites or deletes existing VMs, disks, secrets, or tenants by name collision.
- Never labels development single-host deployments as production-safe.
- Enforces production fail-closed checks (KVM isolation attestation, _FILE secrets, real model provider).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import inspect
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid as _uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

from . import config, connectivity_setup, docker_attestation, platform_doctor

try:
    from aiagent_domain import uuid7
except ImportError:  # pragma: no cover - bare-host operator CLI without pydantic venv

    def uuid7() -> str:
        return str(_uuid.uuid4())


try:
    from psycopg import sql

    from . import admin, memory_tombstones, migrate
    from .db import connect
except ImportError:  # pragma: no cover - bare-host operator CLI without psycopg venv
    sql = None  # type: ignore[assignment]
    admin = None  # type: ignore[assignment]
    memory_tombstones = None  # type: ignore[assignment]
    migrate = None  # type: ignore[assignment]
    connect = None  # type: ignore[assignment]

APP_VERSION = "0.3.0"
DEFAULT_DRAIN_SECONDS = 30
DEFAULT_SETUP_TOKEN_TTL_SECONDS = 900
DEFAULT_MIN_DISK_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
_TRUTHY = frozenset({"1", "true", "yes", "on"})

_SECRET_SUBSTRINGS = (
    "aiag_",
    "sk-ant-",
    "sk-proj-",
    "-----BEGIN ",
)

_SENSITIVE_DSN_RE = re.compile(r"postgres(?:ql)?://[^:\s/]+:[^@\s/]+@", re.IGNORECASE)

REQUIRED_PROD_SECRET_FILES = (
    "pg_superuser_password",
    "migrate_dsn",
    "api_dsn",
    "runtime_dsn",
    "checkpointer_dsn",
    "model_gateway_dsn",
    "tool_gateway_dsn",
    "relay_dsn",
    "sentinel_dsn",
    "login_passwords.env",
    "model_gateway_rpc_keys",
    "api_model_rpc_key",
    "api_tool_rpc_key",
    "api_sentinel_rpc_key",
    "tool_gateway_rpc_keys",
    "sentinel_rpc_keys",
    "runtime_model_rpc_key",
    "runtime_tool_rpc_key",
    "tool_sentinel_client_key",
    "sentinel_permit_key",
    "sandbox_rpc_key",
    "sandbox_grant_key",
    "context_artifact_keys",
    "browser_storage_keys",
    "notification_secret_keys",
    "memory_tombstone_hmac_key",
    "preview_capability_key",
    "preview_attestation_key",
    "egress_model_token",
    "egress_static_tokens",
)

OPTIONAL_PROVIDER_SECRET_FILES = (
    "anthropic_api_key",
    "openai_api_key",
    "gemini_api_key",
    "openai_compat_api_key",
)

DEFAULT_SERVICE_HEALTH_TARGETS: tuple[tuple[str, str], ...] = (
    ("api", "http://127.0.0.1:8080"),
    ("model_gateway", "http://127.0.0.1:9101"),
    ("tool_gateway", "http://127.0.0.1:9102"),
    ("sentinel", "http://127.0.0.1:9103"),
    ("runtime", "http://127.0.0.1:9104"),
    ("relay", "http://127.0.0.1:9105"),
)


VALID_DEPLOYMENT_MODES: tuple[str, ...] = ("docker", "kvm")
VALID_RESOURCE_PROFILES: tuple[str, ...] = ("core-2g", "standard-4g", "expanded-8g")
BOOTSTRAP_STATES: tuple[str, ...] = (
    "UNINITIALIZED",
    "PRECHECK",
    "IMAGES_VERIFIED",
    "SECRETS_READY",
    "ISOLATION_PROBE_RUNNING",
    "ISOLATION_VERIFIED",
    "DATABASE_READY",
    "CONTROL_SERVICES_STARTING",
    "FULL_RUNTIME_VERIFIED",
    "SETUP_REQUIRED",
    "READY",
    "DEGRADED",
    "BLOCKED",
    "FAILED",
)
BOOTSTRAP_FAILURE_STATES: frozenset[str] = frozenset({"DEGRADED", "BLOCKED", "FAILED"})
CONTROL_PLANE_SERVICES: tuple[str, ...] = (
    "sentinel",
    "model-gateway",
    "tool-gateway",
    "runtime",
    "relay",
    "api",
    "edge",
)
REQUIRED_RUNTIME_CONTAINERS: tuple[str, ...] = (
    "postgres",
    "sentinel",
    "model-gateway",
    "tool-gateway",
    "runtime",
    "relay",
    "api",
    "cell",
)
BOOTSTRAP_REQUIRED_IMAGES: tuple[str, ...] = (
    "migrate",
    "api",
    "runtime",
    "gateways",
    "sentinel",
    "cell",
)

_PROJECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_VOLUME_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_DOCKER_CONTEXT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_DEPLOY_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

BootstrapRunner = Callable[[list[str], dict[str, str] | None, int], subprocess.CompletedProcess[str]]


class OpsError(RuntimeError):
    """Fail-closed operator error (safe to surface without secret leakage)."""


def validate_project_name(project: str) -> str:
    val = (project or "").strip()
    if not val or ".." in val or "/" in val or "\\" in val or not _PROJECT_NAME_RE.match(val):
        raise OpsError(
            f"invalid composeProject {project!r}: must match ^[a-z0-9][a-z0-9_-]{{0,62}}$ without path traversal"
        )
    return val


def validate_volume_name(volume: str) -> str:
    val = (volume or "").strip()
    if not val or ".." in val or "/" in val or "\\" in val or not _VOLUME_NAME_RE.match(val):
        raise OpsError(
            f"invalid dataVolume {volume!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{{0,127}}$ without path traversal"
        )
    return val


def validate_docker_context(context: str) -> str:
    val = (context or "").strip() or "default"
    if ".." in val or "/" in val or "\\" in val or not _DOCKER_CONTEXT_RE.match(val):
        raise OpsError(f"invalid dockerContext {context!r}: contains disallowed characters")
    return val


def _validate_safe_path_str(raw: str, *, field_name: str, allow_absolute: bool = True) -> str:
    val = (raw or "").strip()
    if not val or "\x00" in val:
        raise OpsError(f"invalid {field_name}: empty or contains null byte")
    p = Path(val)
    if ".." in p.parts:
        raise OpsError(f"invalid {field_name} {raw!r}: path traversal ('..') is forbidden")
    if not allow_absolute and p.is_absolute():
        raise OpsError(f"invalid {field_name} {raw!r}: absolute path is not allowed")
    return val


def check_docker_host_context_conflict(
    docker_context: str | None,
    env: dict[str, str] | None = None,
) -> None:
    """Fail closed when DOCKER_HOST is set alongside a non-default DOCKER_CONTEXT (R2-07)."""
    eff_env = env if env is not None else dict(os.environ)
    docker_host = eff_env.get("DOCKER_HOST", "").strip()
    ctx = (
        (docker_context or "").strip()
        or eff_env.get("AIAGENT_DOCKER_CONTEXT", "").strip()
        or eff_env.get("DOCKER_CONTEXT", "").strip()
    )
    if docker_host and ctx and ctx != "default":
        raise OpsError(
            f"DOCKER_HOST ({docker_host!r}) conflicts with DOCKER_CONTEXT ({ctx!r}): "
            "Docker CLI ignores DOCKER_CONTEXT when DOCKER_HOST is set; unset one to avoid targeting the wrong daemon."
        )


@dataclass(frozen=True, slots=True)
class DeploymentState:
    """Persisted deployment state (`deploy/compose/.aiagent-deploy.json`) for operator lifecycle consistency (R1-08, R2-07, R3-03)."""

    deploymentIdentity: str
    deploymentMode: str = "docker"
    resourceProfile: str = "standard-4g"
    composeProject: str = "aiagent"
    composeOverlays: tuple[str, ...] = ("compose.standard-4g.yaml",)
    dockerContext: str = "default"
    imagePrefix: str = "aiagent"
    imageTag: str = "dev"
    port: int = 8080
    dataVolume: str = "pgdata"
    isolationAttestationPath: str = "./isolation.json"
    bootstrapState: str = "UNINITIALIZED"
    updatedAt: str = ""
    profile: str = "production"
    dockerEngineId: str = ""
    deploymentGeneration: int = 1
    attestationGeneration: int = 0
    autoRenewEnabled: bool = True
    autoRenewBackend: str = ""
    autoRenewIntervalHours: int = 6

    def validate(self) -> None:
        if not self.deploymentIdentity or not _DEPLOY_ID_RE.match(self.deploymentIdentity):
            raise OpsError(f"invalid deploymentIdentity: {self.deploymentIdentity!r}")
        if self.deploymentMode not in VALID_DEPLOYMENT_MODES:
            raise OpsError(f"invalid deploymentMode: {self.deploymentMode!r}")
        if self.resourceProfile not in VALID_RESOURCE_PROFILES:
            raise OpsError(f"invalid resourceProfile: {self.resourceProfile!r}")
        if self.bootstrapState not in BOOTSTRAP_STATES:
            raise OpsError(f"invalid bootstrapState: {self.bootstrapState!r}")
        if self.profile not in ("production", "development", "test"):
            raise OpsError(f"invalid profile: {self.profile!r}")
        validate_project_name(self.composeProject)
        validate_volume_name(self.dataVolume)
        validate_docker_context(self.dockerContext)
        if not (1 <= int(self.port) <= 65535):
            raise OpsError(f"invalid port: {self.port!r} (expected 1..65535)")
        if int(self.deploymentGeneration) < 1:
            raise OpsError(f"invalid deploymentGeneration: {self.deploymentGeneration!r} (expected >= 1)")
        if int(self.attestationGeneration) < 0:
            raise OpsError(f"invalid attestationGeneration: {self.attestationGeneration!r} (expected >= 0)")
        if not (1 <= int(self.autoRenewIntervalHours) <= 24):
            raise OpsError(f"invalid autoRenewIntervalHours: {self.autoRenewIntervalHours!r} (expected 1..24)")
        for ov in self.composeOverlays:
            _validate_safe_path_str(ov, field_name="composeOverlays", allow_absolute=False)
        _validate_safe_path_str(
            self.isolationAttestationPath, field_name="isolationAttestationPath", allow_absolute=True
        )

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        out: dict[str, Any] = {
            "schemaVersion": "1.0",
            "deploymentIdentity": self.deploymentIdentity,
            "deploymentMode": self.deploymentMode,
            "resourceProfile": self.resourceProfile,
            "composeProject": self.composeProject,
            "composeOverlays": list(self.composeOverlays),
            "dockerContext": self.dockerContext,
            "imagePrefix": self.imagePrefix,
            "imageTag": self.imageTag,
            "port": int(self.port),
            "dataVolume": self.dataVolume,
            "isolationAttestationPath": self.isolationAttestationPath,
            "bootstrapState": self.bootstrapState,
            "updatedAt": self.updatedAt or datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "profile": self.profile,
            "deploymentGeneration": int(self.deploymentGeneration),
            "attestationGeneration": int(self.attestationGeneration),
            "autoRenewEnabled": bool(self.autoRenewEnabled),
            "autoRenewBackend": self.autoRenewBackend,
            "autoRenewIntervalHours": int(self.autoRenewIntervalHours),
        }
        if self.dockerEngineId:
            out["dockerEngineId"] = self.dockerEngineId
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DeploymentState:
        schema_ver = data.get("schemaVersion")
        if schema_ver is not None and str(schema_ver) != "1.0":
            raise OpsError(f"unsupported deployment state schemaVersion: {schema_ver!r}")
        mode = str(data.get("deploymentMode") or "docker").strip().lower()
        if mode not in VALID_DEPLOYMENT_MODES:
            raise OpsError(f"invalid deploymentMode in state file: {mode!r}")
        res_prof = str(data.get("resourceProfile") or "standard-4g").strip().lower()
        if res_prof not in VALID_RESOURCE_PROFILES:
            raise OpsError(f"invalid resourceProfile in state file: {res_prof!r}")
        boot_state = str(data.get("bootstrapState") or "UNINITIALIZED").strip().upper()
        if boot_state not in BOOTSTRAP_STATES:
            raise OpsError(f"invalid bootstrapState in state file: {boot_state!r}")
        prof = str(data.get("profile") or "production").strip().lower()
        if prof not in ("production", "development", "test"):
            raise OpsError(f"invalid profile in state file: {prof!r}")
        overlays_raw = data.get("composeOverlays")
        if overlays_raw is not None and not isinstance(overlays_raw, list):
            raise OpsError("invalid composeOverlays in state file: expected list")
        overlays = (
            tuple(str(x).strip() for x in overlays_raw if str(x).strip())
            if isinstance(overlays_raw, list)
            else resolve_compose_overlays(profile=prof, deployment_mode=mode, resource_profile=res_prof)
        )
        try:
            raw_port = data.get("port")
            port_val = int(raw_port) if raw_port is not None else 8080
        except (TypeError, ValueError) as exc:
            raise OpsError(f"invalid port in state file: {data.get('port')!r}") from exc
        try:
            raw_dep_gen = data.get("deploymentGeneration")
            dep_gen = int(raw_dep_gen) if raw_dep_gen is not None else 1
        except (TypeError, ValueError) as exc:
            raise OpsError(f"invalid deploymentGeneration in state file: {data.get('deploymentGeneration')!r}") from exc
        try:
            raw_att_gen = data.get("attestationGeneration")
            att_gen = int(raw_att_gen) if raw_att_gen is not None else 0
        except (TypeError, ValueError) as exc:
            raise OpsError(
                f"invalid attestationGeneration in state file: {data.get('attestationGeneration')!r}"
            ) from exc
        try:
            raw_interval = data.get("autoRenewIntervalHours")
            interval_val = int(raw_interval) if raw_interval is not None else 6
        except (TypeError, ValueError) as exc:
            raise OpsError(
                f"invalid autoRenewIntervalHours in state file: {data.get('autoRenewIntervalHours')!r}"
            ) from exc
        raw_auto_renew = data.get("autoRenewEnabled")
        auto_renew_enabled = True if raw_auto_renew is None else bool(raw_auto_renew)
        state = cls(
            deploymentIdentity=str(data.get("deploymentIdentity") or uuid7()).strip(),
            deploymentMode=mode,
            resourceProfile=res_prof,
            composeProject=str(data.get("composeProject") or "aiagent").strip(),
            composeOverlays=overlays,
            dockerContext=str(data.get("dockerContext") or "default").strip() or "default",
            imagePrefix=str(data.get("imagePrefix") or "aiagent").strip() or "aiagent",
            imageTag=str(data.get("imageTag") or "dev").strip() or "dev",
            port=port_val,
            dataVolume=str(data.get("dataVolume") or "pgdata").strip(),
            isolationAttestationPath=str(
                data.get("isolationAttestationPath")
                or ("/etc/aiagent/isolation.json" if mode == "kvm" else "./isolation.json")
            ).strip(),
            bootstrapState=boot_state,
            updatedAt=str(data.get("updatedAt") or ""),
            profile=prof,
            dockerEngineId=str(data.get("dockerEngineId") or "").strip(),
            deploymentGeneration=dep_gen,
            attestationGeneration=att_gen,
            autoRenewEnabled=auto_renew_enabled,
            autoRenewBackend=str(data.get("autoRenewBackend") or "").strip(),
            autoRenewIntervalHours=interval_val,
        )
        state.validate()
        return state


def resolve_compose_overlays(
    *,
    profile: str = "production",
    deployment_mode: str = "docker",
    resource_profile: str = "standard-4g",
) -> tuple[str, ...]:
    """Derive canonical Compose overlay filenames for a given profile, mode, and resource tier."""
    if deployment_mode == "kvm":
        return ("compose.kvm-legacy.yaml",)
    if profile != "production":
        return ("compose.dev.yaml",)
    if resource_profile not in VALID_RESOURCE_PROFILES:
        raise OpsError(f"invalid resource profile {resource_profile!r}; expected one of {VALID_RESOURCE_PROFILES}")
    return (f"compose.{resource_profile}.yaml",)


@contextlib.contextmanager
def _state_file_lock(path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory POSIX flock on a sidecar lockfile to serialize concurrent writes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        yield
        return
    lock_path = path.parent / f".{path.name}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_write_json(path: Path, payload: dict[str, Any], *, mode: int = 0o600) -> Path:
    assert_secret_free_payload(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    with _state_file_lock(path):
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
            os.replace(tmp_path, path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            raise
    return path


def load_deployment_state(path: Path) -> DeploymentState | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OpsError(f"corrupted deployment state file {path}: {type(exc).__name__}") from exc
    if not isinstance(raw, dict):
        raise OpsError(f"invalid deployment state format in {path}")
    return DeploymentState.from_dict(raw)


def save_deployment_state(path: Path, state: DeploymentState) -> Path:
    state.validate()
    stamped = replace(state, updatedAt=datetime.now(UTC).isoformat().replace("+00:00", "Z"))
    return _atomic_write_json(path, stamped.to_dict(), mode=0o600)


def resolve_effective_deployment_config(
    *,
    saved_state: DeploymentState | None = None,
    env: dict[str, str] | None = None,
    cli_profile: str | None = None,
    cli_project: str | None = None,
    cli_docker_context: str | None = None,
    cli_deployment_mode: str | None = None,
    cli_resource_profile: str | None = None,
    cli_image_prefix: str | None = None,
    cli_image_tag: str | None = None,
    cli_port: int | None = None,
    cli_data_volume: str | None = None,
    default_profile: str = "development",
    allow_switch: bool = False,
) -> dict[str, Any]:
    """Resolve deployment parameters with strict precedence: CLI > saved state > env > defaults (R2-07).

    Never lets a default or env var downgrade a saved `production` deployment to `development`,
    and refuses to silently switch `project`, `dataVolume`, or `profile` on an existing deployment
    unless `allow_switch=True`.
    """
    eff_env = env if env is not None else dict(os.environ)

    if saved_state is not None and not allow_switch:
        if cli_project is not None and cli_project.strip() and cli_project.strip() != saved_state.composeProject:
            raise OpsError(
                f"refusing to silently switch composeProject from {saved_state.composeProject!r} "
                f"to {cli_project!r} on existing deployment {saved_state.deploymentIdentity!r} "
                "(pass --allow-switch to override explicitly)"
            )
        if (
            cli_data_volume is not None
            and cli_data_volume.strip()
            and cli_data_volume.strip() != saved_state.dataVolume
        ):
            raise OpsError(
                f"refusing to silently switch dataVolume from {saved_state.dataVolume!r} "
                f"to {cli_data_volume!r} on existing deployment {saved_state.deploymentIdentity!r} "
                "(pass --allow-switch to override explicitly)"
            )
        if cli_profile is not None and cli_profile.strip().lower() != saved_state.profile:
            raise OpsError(
                f"refusing to silently switch profile from {saved_state.profile!r} "
                f"to {cli_profile!r} on existing deployment {saved_state.deploymentIdentity!r} "
                "(pass --allow-switch to override explicitly)"
            )

    def _pick(cli_val: str | None, state_val: str | None, env_keys: tuple[str, ...], default_val: str) -> str:
        if cli_val is not None and str(cli_val).strip():
            return str(cli_val).strip()
        if state_val is not None and str(state_val).strip():
            return str(state_val).strip()
        for k in env_keys:
            v = eff_env.get(k, "").strip()
            if v:
                return v
        return default_val

    eff_profile = resolve_profile(
        _pick(cli_profile, saved_state.profile if saved_state else None, ("AIAGENT_PROFILE",), default_profile)
    )
    eff_project = validate_project_name(
        _pick(cli_project, saved_state.composeProject if saved_state else None, ("AIAGENT_COMPOSE_PROJECT",), "aiagent")
    )
    eff_ctx = validate_docker_context(
        _pick(
            cli_docker_context,
            saved_state.dockerContext if saved_state else None,
            ("AIAGENT_DOCKER_CONTEXT", "DOCKER_CONTEXT"),
            "default",
        )
    )
    eff_mode = _pick(
        cli_deployment_mode,
        saved_state.deploymentMode if saved_state else None,
        ("AIAGENT_DEPLOYMENT_MODE",),
        "docker",
    ).lower()
    if eff_mode not in VALID_DEPLOYMENT_MODES:
        raise OpsError(f"invalid deploymentMode {eff_mode!r}; expected one of {VALID_DEPLOYMENT_MODES}")
    eff_res = _pick(
        cli_resource_profile,
        saved_state.resourceProfile if saved_state else None,
        ("AIAGENT_RESOURCE_PROFILE",),
        "standard-4g",
    ).lower()
    if eff_res not in VALID_RESOURCE_PROFILES:
        raise OpsError(f"invalid resourceProfile {eff_res!r}; expected one of {VALID_RESOURCE_PROFILES}")
    eff_prefix = _pick(
        cli_image_prefix,
        saved_state.imagePrefix if saved_state else None,
        ("AIAGENT_IMAGE_PREFIX",),
        "aiagent",
    )
    eff_tag = _pick(cli_image_tag, saved_state.imageTag if saved_state else None, ("TAG",), "dev")
    eff_vol = validate_volume_name(
        _pick(cli_data_volume, saved_state.dataVolume if saved_state else None, ("AIAGENT_DATA_VOLUME",), "pgdata")
    )
    if cli_port is not None:
        eff_port = int(cli_port)
    elif saved_state is not None:
        eff_port = int(saved_state.port)
    elif eff_env.get("AIAGENT_PORT", "").strip():
        eff_port = int(eff_env["AIAGENT_PORT"].strip())
    else:
        eff_port = 8080
    if not (1 <= eff_port <= 65535):
        raise OpsError(f"invalid port {eff_port!r}; expected 1..65535")

    return {
        "profile": eff_profile,
        "project": eff_project,
        "dockerContext": eff_ctx,
        "deploymentMode": eff_mode,
        "resourceProfile": eff_res,
        "imagePrefix": eff_prefix,
        "imageTag": eff_tag,
        "dataVolume": eff_vol,
        "port": eff_port,
    }


@dataclass(frozen=True, slots=True)
class DockerCommandBuilder:
    """Single canonical Docker & Docker Compose command builder enforcing `--context` everywhere (R2-07)."""

    docker_bin: str = "docker"
    docker_context: str = "default"
    project: str = "aiagent"
    compose_files: tuple[Path, ...] = ()

    @classmethod
    def from_state(
        cls,
        paths: DeployPaths,
        profile: str,
        *,
        project: str | None = None,
        docker_context: str | None = None,
        state: DeploymentState | None = None,
        docker_bin: str = "docker",
    ) -> DockerCommandBuilder:
        eff_project = validate_project_name(project or (state.composeProject if state is not None else "aiagent"))
        eff_ctx = validate_docker_context(
            docker_context if docker_context is not None else (state.dockerContext if state is not None else "default")
        )
        files = _compose_files_for(paths, profile, state=state)
        return cls(docker_bin=docker_bin, docker_context=eff_ctx, project=eff_project, compose_files=files)

    def _base(self) -> list[str]:
        cmd = [self.docker_bin]
        if self.docker_context and self.docker_context != "default":
            cmd.extend(["--context", self.docker_context])
        return cmd

    def docker(self, *args: str) -> list[str]:
        return [*self._base(), *args]

    def compose(self, *args: str) -> list[str]:
        cmd = [*self._base(), "compose", "-p", self.project]
        for cf in self.compose_files:
            cmd.extend(["-f", str(cf)])
        cmd.extend(args)
        return cmd

    def image_inspect(self, image_ref: str, *extra: str) -> list[str]:
        return self.docker("image", "inspect", *extra, image_ref)

    def volume_create(self, volume_name: str, *extra: str) -> list[str]:
        return self.docker("volume", "create", *extra, volume_name)

    def build(self, *args: str) -> list[str]:
        return self.docker("build", *args)

    def pull(self, *args: str) -> list[str]:
        return self.docker("pull", *args)

    def inspect(self, *args: str) -> list[str]:
        return self.docker("inspect", *args)

    def network_inspect(self, *args: str) -> list[str]:
        return self.docker("network", "inspect", *args)

    def stats(self, *args: str) -> list[str]:
        return self.docker("stats", *args)

    def logs(self, *args: str) -> list[str]:
        return self.docker("logs", *args)

    def info(self, *args: str) -> list[str]:
        return self.docker("info", *args)

    def ps(self, *args: str) -> list[str]:
        return self.docker("ps", *args)

    def check_context_conflict(self, env: dict[str, str] | None = None) -> None:
        check_docker_host_context_conflict(self.docker_context, env=env)

    def build_env(self, base_env: dict[str, str] | None = None) -> dict[str, str]:
        eff = dict(os.environ if base_env is None else base_env)
        self.check_context_conflict(eff)
        if self.docker_context and self.docker_context != "default":
            eff["DOCKER_CONTEXT"] = self.docker_context
        return eff


def verify_docker_engine_identity(
    builder: DockerCommandBuilder,
    *,
    expected_engine_id: str | None = None,
    runner: BootstrapRunner | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Verify target Docker Engine identity before destructive/lifecycle operations (R2-07)."""
    eff_env = builder.build_env(env)
    cmd = builder.info("--format", "{{json .}}")
    res = runner(cmd, eff_env, 15) if runner is not None else _run_cmd(cmd, env=eff_env, timeout=15)
    if res.returncode != 0:
        raise OpsError(
            f"unable to verify Docker Engine identity for context {builder.docker_context!r}: "
            f"{res.stderr.strip() or res.stdout.strip() or f'exit {res.returncode}'}"
        )
    try:
        info = json.loads(res.stdout)
    except ValueError as exc:
        raise OpsError(f"invalid JSON from docker info for context {builder.docker_context!r}") from exc
    if not isinstance(info, dict):
        raise OpsError("unexpected docker info payload")
    engine_id = str(info.get("ID") or "").strip()
    if not engine_id:
        raise OpsError(f"Docker Engine identity (ID) missing for context {builder.docker_context!r}")
    if expected_engine_id and engine_id != expected_engine_id:
        raise OpsError(
            f"Docker Engine identity mismatch for context {builder.docker_context!r}: "
            f"expected {expected_engine_id!r}, got {engine_id!r} (refusing destructive operation)"
        )
    return {
        "engineId": engine_id,
        "name": str(info.get("Name") or ""),
        "osType": str(info.get("OSType") or ""),
        "dockerContext": builder.docker_context,
    }


def load_bootstrap_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"state": "UNINITIALIZED", "history": []}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": "UNINITIALIZED", "history": []}
    return raw if isinstance(raw, dict) else {"state": "UNINITIALIZED", "history": []}


def save_bootstrap_state(path: Path, record: dict[str, Any]) -> Path:
    return _atomic_write_json(path, record)


@dataclass(frozen=True, slots=True)
class DeployPaths:
    repo_root: Path
    compose_file: Path
    compose_dev_file: Path
    secrets_dir: Path
    egress_file: Path
    egress_dev_file: Path
    isolation_file: Path
    web_dist_dir: Path
    audit_log_file: Path
    deploy_state_file: Path | None = None
    bootstrap_state_file: Path | None = None

    @property
    def effective_deploy_state_file(self) -> Path:
        return self.deploy_state_file or (self.compose_file.parent / ".aiagent-deploy.json")

    @property
    def effective_bootstrap_state_file(self) -> Path:
        return self.bootstrap_state_file or (self.compose_file.parent / ".aiagent-bootstrap.json")

    @classmethod
    def from_repo(
        cls,
        repo_root: Path,
        *,
        secrets_dir: Path | None = None,
        isolation_file: Path | None = None,
        web_dist_dir: Path | None = None,
        audit_log_file: Path | None = None,
        deploy_state_file: Path | None = None,
        bootstrap_state_file: Path | None = None,
    ) -> DeployPaths:
        root = repo_root.resolve()
        compose_dir = root / "deploy" / "compose"
        sec_dir = (secrets_dir or (compose_dir / "secrets")).resolve()
        state_file = (deploy_state_file or (compose_dir / ".aiagent-deploy.json")).resolve()
        boot_file = (bootstrap_state_file or (compose_dir / ".aiagent-bootstrap.json")).resolve()

        iso_env = os.environ.get("AIAGENT_ISOLATION_ATTESTATION_FILE", "").strip()
        if isolation_file is not None:
            iso = isolation_file.resolve()
        elif iso_env:
            iso = Path(iso_env).resolve()
        else:
            saved = load_deployment_state(state_file) if state_file.is_file() else None
            if saved is not None and saved.isolationAttestationPath:
                cand = Path(saved.isolationAttestationPath)
                iso = cand.resolve() if cand.is_absolute() else (compose_dir / cand).resolve()
            else:
                iso = Path("/etc/aiagent/isolation.json").resolve()
        dist = (web_dist_dir or (root / "client" / "dist" / "rust-web")).resolve()
        audit = (audit_log_file or (compose_dir / ".ops-audit.jsonl")).resolve()
        return cls(
            repo_root=root,
            compose_file=compose_dir / "compose.yaml",
            compose_dev_file=compose_dir / "compose.dev.yaml",
            secrets_dir=sec_dir,
            egress_file=compose_dir / "egress.json",
            egress_dev_file=compose_dir / "egress.dev.json",
            isolation_file=iso,
            web_dist_dir=dist,
            audit_log_file=audit,
            deploy_state_file=state_file,
            bootstrap_state_file=boot_file,
        )


def resolve_profile(explicit: str | None = None) -> str:
    raw = (explicit if explicit is not None else os.environ.get("AIAGENT_PROFILE", "production")).strip().lower()
    if raw not in ("development", "production", "test"):
        raise OpsError(f"unknown deployment profile {raw!r}; expected 'development' or 'production'")
    return raw


def environment_label(profile: str, *, deployment_mode: str | None = None) -> str:
    mode = (deployment_mode or config.deployment_mode()).strip().lower()
    if profile == "production":
        if mode == "kvm":
            return "production (Legacy two-VM KVM isolation profile)"
        return "production (Docker-first self-hosting; real Docker isolation attestation required)"
    if profile == "test":
        return "test (automated test harness, NOT production)"
    return "development (single-host Docker, NOT equivalent to production safety)"


def _truthy(env: dict[str, str], name: str, default: str = "0") -> bool:
    return env.get(name, default).strip().lower() in _TRUTHY


def redact_dsn(dsn: str) -> str:
    """Return a secret-free representation of a PostgreSQL DSN."""
    try:
        u = urlsplit(dsn)
        host = u.hostname or ""
        port = f":{u.port}" if u.port else ""
        user = u.username or ""
        netloc = f"{user}@{host}{port}" if user else f"{host}{port}"
        return urlunsplit((u.scheme, netloc, u.path, "", ""))
    except ValueError:
        return "<invalid-dsn>"


def assert_secret_free_payload(payload: Any, *, forbidden_values: tuple[str, ...] = ()) -> None:
    """Ensure serialized manifests/status outputs contain no plaintext secrets or DSN credentials."""
    raw = json.dumps(payload, ensure_ascii=False, default=str)
    if _SENSITIVE_DSN_RE.search(raw):
        raise OpsError("secret-leak guard triggered: DSN password detected in output")
    for marker in _SECRET_SUBSTRINGS:
        if marker in raw:
            raise OpsError(f"secret-leak guard triggered: marker {marker!r} detected in output")
    for val in forbidden_values:
        if val and len(val) >= 8 and val in raw:
            raise OpsError("secret-leak guard triggered: secret material detected in output")


def _record_ops_audit(paths: DeployPaths, action: str, detail: dict[str, Any]) -> None:
    assert_secret_free_payload(detail)
    entry = {
        "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "action": action,
        "operator": os.environ.get("AIAGENT_OPERATOR", os.environ.get("USER", os.environ.get("USERNAME", "operator"))),
        "detail": detail,
    }
    paths.audit_log_file.parent.mkdir(parents=True, exist_ok=True)
    with paths.audit_log_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def _run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    merged_env = {**os.environ, **(env or {})}
    return subprocess.run(  # noqa: S603
        argv,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _pg_env_from_dsn(dsn: str) -> dict[str, str]:
    u = urlsplit(dsn)
    if u.scheme not in ("postgresql", "postgres") or not u.hostname:
        raise OpsError("invalid PostgreSQL DSN")
    env: dict[str, str] = {
        "PGHOST": u.hostname,
        "PGPORT": str(u.port or 5432),
        "PGDATABASE": u.path.lstrip("/") or "postgres",
    }
    if u.username:
        env["PGUSER"] = u.username
    if u.password:
        env["PGPASSWORD"] = u.password
    return env


def _read_isolation_attestation(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _attestation_field_presence_verified(att: Mapping[str, Any]) -> bool:
    if not isinstance(att, Mapping) or not att:
        return False
    str_fields = (
        "deploymentIdentity",
        "composeProject",
        "engineIdentity",
        "effectiveComposeSha256",
        "networkSecurityConfigSha256",
    )
    if not all(isinstance(att.get(k), str) and str(att.get(k)).strip() for k in str_fields):
        return False
    cids = att.get("containerIds")
    imgs = att.get("imageDigests")
    return isinstance(cids, Mapping) and bool(cids) and isinstance(imgs, Mapping) and bool(imgs)


def verify_attestation_file(path: Path, *, secrets_dir: Path | None = None) -> dict[str, Any]:
    data = _read_isolation_attestation(path)
    att_mode = str(data.get("mode") or "").strip().lower()
    if att_mode == "docker":
        verify_key = docker_attestation.load_attestation_verify_key()
        if verify_key is None and secrets_dir is not None:
            for candidate_name in ("attestation_verify_key", "attestation_hmac_key"):
                cand = secrets_dir / candidate_name
                if cand.is_file():
                    verify_key = docker_attestation._read_key_file(str(cand))
                    if verify_key is not None:
                        break
        ok, failures = docker_attestation.validate_docker_attestation(data, hmac_key=verify_key)
        checks = {k: (k not in failures) for k in docker_attestation.REQUIRED_DOCKER_ATTESTATION}
        for f in failures:
            if f not in checks:
                checks[f] = False
        status = "VERIFIED" if ok else ("MISSING" if not path.exists() else "INCOMPLETE")
        return {
            "status": status,
            "mode": "docker",
            "path": str(path),
            "complete": ok,
            "checks": checks,
            "bindingVerification": {
                "fieldPresenceVerified": _attestation_field_presence_verified(data),
                "liveEnvironmentMatched": False,
                "verificationScope": "file_only",
            },
            "verifiedAt": data.get("verifiedAt") or data.get("verified_at"),
            "expiresAt": data.get("expiresAt"),
            "verifier": data.get("verifier"),
            "attestationPhase": data.get("attestationPhase"),
            "deploymentIdentity": data.get("deploymentIdentity"),
        }
    checks = {k: data.get(k) is True for k in config.REQUIRED_ATTESTATION}
    complete = bool(data) and all(checks.values())
    status = "VERIFIED" if complete else ("MISSING" if not path.exists() else "INCOMPLETE")
    return {
        "status": status,
        "mode": "kvm" if data else config.deployment_mode(),
        "path": str(path),
        "complete": complete,
        "checks": checks,
        "verifiedAt": data.get("verified_at") or data.get("verifiedAt"),
        "verifier": data.get("verifier"),
    }


def _check_secret_file(path: Path) -> tuple[bool, str]:
    if not path.is_file():
        return False, "missing"
    try:
        content = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        return False, f"unreadable:{type(exc).__name__}"
    if not content:
        return False, "empty"
    return True, "present"


def _configured_providers(paths: DeployPaths, env: dict[str, str]) -> dict[str, Any]:
    """Detect provider configuration without revealing keys or importing optional SDKs."""
    configured: list[str] = []
    for name, env_var, sec_name in (
        ("anthropic", "AIAGENT_ANTHROPIC_API_KEY", "anthropic_api_key"),
        ("openai", "AIAGENT_OPENAI_API_KEY", "openai_api_key"),
        ("gemini", "AIAGENT_GEMINI_API_KEY", "gemini_api_key"),
        ("openai_compat", "AIAGENT_OPENAI_COMPAT_API_KEY", "openai_compat_api_key"),
    ):
        file_env = env.get(f"{env_var}_FILE", "").strip()
        candidate = Path(file_env) if file_env else (paths.secrets_dir / sec_name)
        ok, _ = _check_secret_file(candidate)
        if ok or env.get(env_var, "").strip():
            configured.append(name)
    if env.get("AIAGENT_OPENAI_COMPAT_URL", "").strip() and "openai_compat" not in configured:
        configured.append("openai_compat")
    return {
        "configuredProviders": configured,
        "realProviderConfigured": len(configured) > 0,
        "fakeFallbackAllowed": resolve_profile(env.get("AIAGENT_PROFILE")) != "production",
        "egressModelProxyConfigured": bool(env.get("AIAGENT_EGRESS_PROXY_MODEL", "").strip()),
    }


def evaluate_features(
    profile: str,
    env: dict[str, str] | None = None,
    *,
    paths: DeployPaths | None = None,
) -> list[dict[str, Any]]:
    """Compute secret-free feature flag & wiring states (W4-C10, DEP-07).

    Does NOT import disabled SDKs or perform network calls. Display never grants authority.
    """
    eff_env = env if env is not None else dict(os.environ)
    is_prod = profile == "production"
    results: list[dict[str, Any]] = []

    def add(
        name: str,
        *,
        enabled: bool,
        state: str,
        reason: str,
        production_allowed: bool,
        env_flag: str,
    ) -> None:
        results.append(
            {
                "feature": name,
                "envFlag": env_flag,
                "enabled": enabled,
                "state": state,
                "reason": reason,
                "productionAllowed": production_allowed,
                "authorizesExecution": False,
            }
        )

    sem_ok, sem_reason = config.semantic_memory_availability_decision(profile=profile, env=eff_env)
    sem_state = "READY_CONDITIONAL_PRODUCTION" if (sem_ok and is_prod) else ("READY_DEV" if sem_ok else "DISABLED")
    add(
        "semantic_memory",
        enabled=sem_ok,
        state=sem_state,
        reason=sem_reason,
        production_allowed=(sem_ok and is_prod),
        env_flag="AIAGENT_MEMORY_SEMANTIC_ENABLED",
    )

    auto_ok, auto_reason = config.semantic_autosave_availability_decision(profile=profile, env=eff_env)
    add(
        "semantic_autosave",
        enabled=auto_ok,
        state="READY_DEV" if auto_ok else "DISABLED",
        reason=auto_reason,
        production_allowed=False,
        env_flag="AIAGENT_MEMORY_AUTOSAVE_ENABLED",
    )

    res_profile_raw = eff_env.get("AIAGENT_RESOURCE_PROFILE", "core-2g").strip().lower()
    core_2g_restricted = res_profile_raw in ("core-2g", "development-core-2g") and not _truthy(
        eff_env, "AIAGENT_ALLOW_OPTIONAL_WORKERS"
    )
    watch_flag = _truthy(eff_env, "AIAGENT_WATCH_AUTO_DISPATCH_ENABLED")
    if not watch_flag:
        add(
            "watch_auto_dispatch",
            enabled=False,
            state="DISABLED",
            reason="WATCH_AUTO_DISPATCH_DISABLED",
            production_allowed=False,
            env_flag="AIAGENT_WATCH_AUTO_DISPATCH_ENABLED",
        )
    elif core_2g_restricted and is_prod:
        add(
            "watch_auto_dispatch",
            enabled=False,
            state="DISABLED",
            reason="WATCH_AUTO_DISPATCH_CORE_2G_DISABLED",
            production_allowed=False,
            env_flag="AIAGENT_WATCH_AUTO_DISPATCH_ENABLED",
        )
    else:
        watch_ok = not is_prod
        watch_reason = "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED" if is_prod else "OK"
        try:
            from aiagent_automation.watch_runner import watch_auto_dispatch_availability_decision

            watch_ok, watch_reason = watch_auto_dispatch_availability_decision(profile=profile)
        except Exception:
            pass
        add(
            "watch_auto_dispatch",
            enabled=bool(watch_ok),
            state=("READY_FOR_ACTIVATION" if is_prod else "READY_DEV") if watch_ok else "DISABLED",
            reason="OK" if watch_ok else watch_reason,
            production_allowed=bool(watch_ok) if is_prod else False,
            env_flag="AIAGENT_WATCH_AUTO_DISPATCH_ENABLED",
        )

    ev_enabled = _truthy(eff_env, "AIAGENT_EVENT_INGESTION_ENABLED")
    ev_worker = _truthy(eff_env, "AIAGENT_EVENT_INGESTION_AUTO_WORKER")
    if not ev_enabled:
        add(
            "event_ingestion",
            enabled=False,
            state="DISABLED",
            reason="EVENT_INGESTION_DISABLED",
            production_allowed=False,
            env_flag="AIAGENT_EVENT_INGESTION_ENABLED",
        )
    elif core_2g_restricted and is_prod:
        add(
            "event_ingestion",
            enabled=False,
            state="DISABLED",
            reason="EVENT_INGESTION_CORE_2G_DISABLED",
            production_allowed=False,
            env_flag="AIAGENT_EVENT_INGESTION_ENABLED",
        )
    else:
        ev_ok = not is_prod
        ev_reason = "EVENT_INGESTION_PRODUCTION_DISABLED" if is_prod else "OK"
        try:
            from aiagent_event_ingestion.contracts import event_ingestion_availability_decision

            ev_ok, ev_reason = event_ingestion_availability_decision(profile=profile)
        except Exception:
            pass
        if not ev_ok:
            add(
                "event_ingestion",
                enabled=False,
                state="DISABLED",
                reason=ev_reason,
                production_allowed=False,
                env_flag="AIAGENT_EVENT_INGESTION_ENABLED",
            )
        elif not ev_worker:
            add(
                "event_ingestion",
                enabled=True,
                state="READY_FOR_ACTIVATION" if is_prod else "READY_DEV",
                reason="EVENT_INGESTION_API_ONLY_WORKER_OFF",
                production_allowed=is_prod,
                env_flag="AIAGENT_EVENT_INGESTION_ENABLED",
            )
        else:
            add(
                "event_ingestion",
                enabled=True,
                state="READY_FOR_ACTIVATION" if is_prod else "READY_DEV",
                reason="OK",
                production_allowed=is_prod,
                env_flag="AIAGENT_EVENT_INGESTION_ENABLED",
            )

    mcp_on = eff_env.get("AIAGENT_MCP_ENABLED", "").strip() == "1"
    mcp_adapter_on = eff_env.get("MCP_ADAPTER_ENABLED", "").strip() == "1"
    if not mcp_on:
        add(
            "mcp_adapter",
            enabled=False,
            state="DISABLED",
            reason="MCP_DISABLED",
            production_allowed=True,
            env_flag="AIAGENT_MCP_ENABLED",
        )
    elif not mcp_adapter_on:
        add(
            "mcp_adapter",
            enabled=False,
            state="UNWIRED",
            reason="MCP_ADAPTER_ENABLED_REQUIRED",
            production_allowed=True,
            env_flag="AIAGENT_MCP_ENABLED",
        )
    else:
        add(
            "mcp_adapter",
            enabled=True,
            state="READY_FOR_ACTIVATION" if is_prod else "READY_DEV",
            reason="OK",
            production_allowed=True,
            env_flag="AIAGENT_MCP_ENABLED",
        )

    skill_on = eff_env.get("AIAGENT_SKILL_LIFECYCLE_ENABLED", "1").strip().lower() in _TRUTHY
    add(
        "skill_lifecycle",
        enabled=skill_on,
        state=("READY_FOR_ACTIVATION" if is_prod else "READY_DEV") if skill_on else "DISABLED",
        reason="OK" if skill_on else "SKILL_LIFECYCLE_DISABLED",
        production_allowed=True,
        env_flag="AIAGENT_SKILL_LIFECYCLE_ENABLED",
    )

    browser_hosts = eff_env.get("AIAGENT_BROWSER_ALLOWED_WEB_HOSTS", "").strip()
    sandbox_ep = eff_env.get("AIAGENT_SANDBOX_ENDPOINT", "").strip()
    if not sandbox_ep:
        add(
            "browser_sandbox",
            enabled=False,
            state="UNWIRED",
            reason="SANDBOX_ENDPOINT_UNSET",
            production_allowed=True,
            env_flag="AIAGENT_SANDBOX_ENDPOINT",
        )
    elif is_prod and not browser_hosts:
        add(
            "browser_sandbox",
            enabled=True,
            state="DISABLED",
            reason="BROWSER_ALLOWED_WEB_HOSTS_EMPTY",
            production_allowed=True,
            env_flag="AIAGENT_BROWSER_ALLOWED_WEB_HOSTS",
        )
    else:
        add(
            "browser_sandbox",
            enabled=True,
            state="READY_FOR_ACTIVATION" if is_prod else "READY_DEV",
            reason="OK",
            production_allowed=True,
            env_flag="AIAGENT_SANDBOX_ENDPOINT",
        )

    dev_enabled = _truthy(eff_env, "AIAGENT_DEVICE_ENABLED")
    dev_real = _truthy(eff_env, "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED")
    if is_prod:
        dev_prod_ok = False
        dev_reason = "DEVICE_PRODUCTION_DISABLED" if (dev_enabled or dev_real) else "DEVICE_DISABLED"
        if dev_enabled and dev_real:
            try:
                from aiagent_gateways.device_gates import evaluate_device_production_gates

                gate_status = evaluate_device_production_gates(profile=profile, env=eff_env, service_role="all")
                dev_prod_ok = bool(gate_status.allowed)
                dev_reason = (
                    "OK" if dev_prod_ok else f"DEVICE_PRODUCTION_GATES_UNMET:{','.join(gate_status.remaining_gates)}"
                )
            except Exception:
                dev_prod_ok = False
        add(
            "device_relay",
            enabled=dev_prod_ok,
            state="READY_FOR_ACTIVATION" if dev_prod_ok else "DISABLED",
            reason=dev_reason,
            production_allowed=True,
            env_flag="AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        )
    else:
        dev_any = dev_enabled or dev_real
        add(
            "device_relay",
            enabled=dev_any,
            state="READY_DEV" if dev_any else "DISABLED",
            reason="OK" if dev_any else "DEVICE_DISABLED",
            production_allowed=True,
            env_flag="AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        )

    if paths is not None:
        web_ready = (paths.web_dist_dir / "index.html").is_file()
        add(
            "web_console_dist",
            enabled=web_ready,
            state=("READY_FOR_ACTIVATION" if is_prod else "READY_DEV") if web_ready else "UNWIRED",
            reason="OK" if web_ready else "WEB_DIST_NOT_BUILT",
            production_allowed=True,
            env_flag="AIAGENT_RUST_WEB_DIST_DIR",
        )

    return results


@contextlib.contextmanager
def _attestation_lifecycle_lock(
    paths: DeployPaths,
    *,
    blocking: bool = True,
) -> Iterator[bool]:
    """Serialize lifecycle operations (bootstrap/start/stop/restart/update) against periodic drift/renewal timers."""
    if fcntl is None:
        yield True
        return
    lock_path = paths.effective_deploy_state_file.parent / ".aiagent-attest.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, flags)
            acquired = True
        except BlockingIOError:
            acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def verify_production_preflight(
    paths: DeployPaths,
    *,
    env: dict[str, str] | None = None,
    owner_dsn: str | None = None,
    skip_attestation: bool = False,
) -> dict[str, Any]:
    """Fail-closed validation for production start-up (DEP-02, DEP-T03)."""
    eff_env = env if env is not None else dict(os.environ)
    failures: list[str] = []

    att: dict[str, Any] | None = None
    if not skip_attestation:
        att = verify_attestation_file(paths.isolation_file, secrets_dir=paths.secrets_dir)
        if not att["complete"]:
            missing_att = [k for k, ok in att["checks"].items() if not ok]
            failures.append(f"isolation attestation invalid ({att['status']}): {', '.join(missing_att)}")

    missing_secrets: list[str] = []
    for name in REQUIRED_PROD_SECRET_FILES:
        ok, status = _check_secret_file(paths.secrets_dir / name)
        if not ok:
            missing_secrets.append(f"{name}({status})")
    if missing_secrets:
        failures.append(f"required secret files unavailable: {', '.join(missing_secrets)}")

    if not paths.egress_file.is_file():
        failures.append(f"egress configuration missing: {paths.egress_file}")
    else:
        try:
            egress_cfg = json.loads(paths.egress_file.read_text(encoding="utf-8"))
            dests = egress_cfg.get("destinations") if isinstance(egress_cfg, dict) else None
            if not isinstance(dests, dict) or not dests:
                failures.append("egress configuration has no destinations")
        except (OSError, ValueError) as exc:
            failures.append(f"egress configuration unreadable: {type(exc).__name__}")

    prov = _configured_providers(paths, {**eff_env, "AIAGENT_PROFILE": "production"})
    if not prov["realProviderConfigured"]:
        failures.append("no real model provider API key configured (FakeModel-only is blocked in production)")

    if owner_dsn:
        try:
            with connect(owner_dsn) as c:
                migrate.check_compatible(c, writer=True)
        except Exception as exc:
            failures.append(f"database schema readiness failed: {type(exc).__name__}")

    if failures:
        raise OpsError("production preflight failed (fail-closed): " + "; ".join(failures))
    return {"ok": True, "attestation": att, "providers": prov}


def _check_port_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) != 0


def _kvm_device_exists() -> bool:
    return Path("/dev/kvm").exists()


def _read_cpu_virtualization() -> tuple[bool, str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False, "procfs unavailable (non-Linux host)"
    try:
        text = cpuinfo.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return False, f"unreadable:{type(exc).__name__}"
    has_vmx = " vmx" in text or "\tvmx" in text
    has_svm = " svm" in text or "\tsvm" in text
    if has_vmx or has_svm:
        return True, "vmx" if has_vmx else "svm"
    return False, "neither vmx nor svm found in /proc/cpuinfo"


def doctor(
    paths: DeployPaths,
    *,
    profile: str = "development",
    owner_dsn: str | None = None,
    min_disk_bytes: int = DEFAULT_MIN_DISK_BYTES,
    check_ports: tuple[int, ...] = (8080,),
) -> dict[str, Any]:
    """Inspect OS, arch, KVM/virtualization, disk, ports, toolchains, secrets, and DB readiness."""
    prof = resolve_profile(profile)
    is_prod = prof == "production"
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, severity: str, detail: str, remediation: str = "") -> None:
        checks.append(
            {
                "name": name,
                "ok": ok,
                "severity": severity,
                "detail": detail,
                "remediation": remediation,
            }
        )

    sys_name = platform.system()
    arch = platform.machine().lower()
    add(
        "os_linux",
        sys_name == "Linux",
        "error" if is_prod else "warn",
        f"system={sys_name} release={platform.release()}",
        "Ubuntu Server 24.04 LTS (Linux) is required for KVM/Cell isolation.",
    )
    add(
        "cpu_arch",
        arch in ("x86_64", "amd64", "aarch64", "arm64"),
        "error" if is_prod else "warn",
        f"arch={arch}",
        "Use x86_64/amd64 or arm64 host.",
    )

    if sys_name == "Linux":
        virt_ok, virt_detail = _read_cpu_virtualization()
        add(
            "cpu_virtualization",
            virt_ok,
            "error" if is_prod else "warn",
            virt_detail,
            "Enable Intel VT-x / AMD-V in BIOS/UEFI.",
        )
        kvm_exists = _kvm_device_exists()
        add(
            "kvm_device",
            kvm_exists,
            "error" if is_prod else "warn",
            "/dev/kvm present" if kvm_exists else "/dev/kvm missing (BLOCKED_HOST_UNAVAILABLE)",
            "Install qemu-kvm and ensure /dev/kvm is accessible.",
        )
    else:
        add(
            "kvm_device",
            False,
            "error" if is_prod else "warn",
            f"KVM unavailable on {sys_name} (BLOCKED_HOST_UNAVAILABLE)",
            "Run production deployment on Ubuntu Server with KVM.",
        )

    usage = shutil.disk_usage(paths.repo_root)
    add(
        "disk_free",
        usage.free >= min_disk_bytes,
        "error",
        f"free_bytes={usage.free} required_min_bytes={min_disk_bytes}",
        "Free disk space on deployment volume.",
    )

    for port in check_ports:
        free = _check_port_available("127.0.0.1", port)
        add(
            f"port_{port}_free",
            free,
            "warn",
            f"127.0.0.1:{port} {'available' if free else 'in use (service may already be running)'}",
            f"Stop conflicting listener on 127.0.0.1:{port} before fresh start.",
        )

    for tool, req_prod in (("docker", True), ("python3", True), ("virsh", True), ("qemu-img", True), ("nft", True)):
        found = shutil.which(tool)
        if tool == "python3" and not found:
            found = shutil.which("python")
        sev = "error" if (is_prod and req_prod) else "warn"
        add(f"tool_{tool}", found is not None, sev, found or "not found", f"Install {tool}.")

    if shutil.which("docker"):
        comp = _run_cmd(["docker", "compose", "version"], timeout=10)
        add(
            "docker_compose_v2",
            comp.returncode == 0,
            "error" if is_prod else "warn",
            comp.stdout.strip() or comp.stderr.strip() or "unavailable",
            "Install docker-compose-v2.",
        )

    att = verify_attestation_file(paths.isolation_file, secrets_dir=paths.secrets_dir)
    add(
        "isolation_attestation",
        att["complete"] if is_prod else True,
        "error" if is_prod else "info",
        f"status={att['status']} path={att['path']}",
        "Run deploy/kvm/verify-topology.sh inside the Trusted Control VM.",
    )

    if owner_dsn:
        try:
            with connect(owner_dsn) as c:
                statuses = migrate.status(owner_dsn)
                pending = [v for v, _, st in statuses if st == "pending"]
                mismatch = [v for v, _, st in statuses if st == "CHECKSUM_MISMATCH"]
                compat_ok = True
                compat_detail = "ok"
                try:
                    migrate.check_compatible(c, writer=True)
                except Exception as exc:
                    compat_ok = False
                    compat_detail = str(exc)
                add(
                    "database_migrations",
                    not mismatch and not pending and compat_ok,
                    "error" if mismatch else "warn",
                    f"pending={len(pending)} mismatch={len(mismatch)} compat={compat_detail}",
                    "Run `aiagent-ops upgrade` before starting services.",
                )
        except Exception as exc:
            add(
                "database_connectivity",
                False,
                "error",
                f"failed: {type(exc).__name__}",
                "Verify PostgreSQL is running and DSN is valid.",
            )

    ok = not any(c["severity"] == "error" and not c["ok"] for c in checks)
    report = {
        "kind": "ops_doctor",
        "profile": prof,
        "environmentLabel": environment_label(prof),
        "isProduction": is_prod,
        "ok": ok,
        "checks": checks,
        "features": evaluate_features(prof, paths=paths),
    }
    assert_secret_free_payload(report)
    return report


def plan(
    paths: DeployPaths,
    *,
    profile: str = "development",
    owner_dsn: str | None = None,
) -> dict[str, Any]:
    """Read-only execution plan. Makes zero filesystem, database, or container changes."""
    prof = resolve_profile(profile)
    is_prod = prof == "production"

    secrets_present = (paths.secrets_dir / "migrate_dsn").is_file()
    web_built = (paths.web_dist_dir / "index.html").is_file()
    att = verify_attestation_file(paths.isolation_file, secrets_dir=paths.secrets_dir)

    pending_migrations: list[int] | None = None
    db_initialized = False
    existing_tenants: int | None = None
    if owner_dsn:
        try:
            statuses = migrate.status(owner_dsn)
            pending_migrations = [v for v, _, st in statuses if st == "pending"]
            db_initialized = not pending_migrations
            with connect(owner_dsn) as c:
                if c.execute("SELECT to_regclass('agent.tenants') AS t").fetchone()["t"] is not None:  # type: ignore[index]
                    row = c.execute("SELECT count(*) AS n FROM agent.tenants").fetchone()
                    existing_tenants = int(row["n"]) if row is not None else 0
                else:
                    existing_tenants = 0
        except Exception:
            db_initialized = False
            pending_migrations = None
            existing_tenants = None

    steps: list[dict[str, Any]] = []
    if is_prod:
        steps.append(
            {
                "step": "provision_kvm_2vm",
                "action": "verify_no_collision_and_provision" if not att["complete"] else "already_attested",
                "command": "sudo bash deploy/kvm/provision.sh",
                "note": "Refuses to overwrite existing aiagent-control / aiagent-exec VMs or disks.",
            }
        )
        steps.append(
            {
                "step": "verify_topology",
                "action": "required_before_start" if not att["complete"] else "verified",
                "command": "sudo bash deploy/kvm/verify-topology.sh",
            }
        )
    steps.extend(
        [
            {
                "step": "generate_secrets",
                "action": "skip_existing_immutable" if secrets_present else "create_secret_files",
                "secretsDir": str(paths.secrets_dir),
            },
            {
                "step": "build_web_dist",
                "action": "already_built" if web_built else "build_rust_web_wasm",
                "webDistDir": str(paths.web_dist_dir),
            },
            {
                "step": "migrate_database",
                "action": (
                    "noop_up_to_date"
                    if db_initialized
                    else (
                        f"apply_{len(pending_migrations)}_migrations"
                        if pending_migrations is not None
                        else "check_and_apply_pending"
                    )
                ),
                "pendingCount": len(pending_migrations) if pending_migrations is not None else None,
            },
            {
                "step": "bootstrap_initial_tenant",
                "action": (
                    "skip_existing_tenant"
                    if (existing_tenants is not None and existing_tenants > 0)
                    else (
                        "create_initial_admin_and_short_token" if existing_tenants == 0 else "check_and_create_if_empty"
                    )
                ),
                "existingTenants": existing_tenants,
            },
        ]
    )

    compose_files = [str(paths.compose_file)] if is_prod else [str(paths.compose_file), str(paths.compose_dev_file)]
    out = {
        "kind": "ops_plan",
        "readOnly": True,
        "profile": prof,
        "environmentLabel": environment_label(prof),
        "isProduction": is_prod,
        "composeFiles": compose_files,
        "attestation": att,
        "secretsInitialized": secrets_present,
        "webDistBuilt": web_built,
        "existingTenants": existing_tenants,
        "steps": steps,
        "features": evaluate_features(prof, paths=paths),
    }
    assert_secret_free_payload(out)
    return out


def _compose_files_for(
    paths: DeployPaths,
    profile: str,
    *,
    state: DeploymentState | None = None,
) -> tuple[Path, ...]:
    files: list[Path] = [paths.compose_file]
    compose_dir = paths.compose_file.parent
    if state is not None and state.composeOverlays:
        for overlay in state.composeOverlays:
            p = Path(overlay)
            files.append(p if p.is_absolute() else (compose_dir / p))
    elif profile != "production":
        files.append(paths.compose_dev_file)
    try:
        conn_cfg = connectivity_setup.load_connectivity_config(compose_dir)
    except connectivity_setup.ConnectivityConfigError as exc:
        raise OpsError(f"corrupted connectivity configuration: {exc}") from exc
    if conn_cfg is not None:
        try:
            plan = connectivity_setup.resolve_connectivity_compose_plan(
                conn_cfg,
                repo_root=paths.repo_root,
                require_existing_overlays=True,
            )
        except connectivity_setup.ConnectivityConfigError as exc:
            raise OpsError(str(exc)) from exc
        for ov_path_str in plan["resolvedOverlayPaths"]:
            ov_path = Path(ov_path_str)
            if ov_path not in files:
                files.append(ov_path)
    return tuple(files)


def _compose_env_for(
    paths: DeployPaths,
    profile: str,
    *,
    state: DeploymentState | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    eff_env = dict(os.environ)
    if state is not None:
        eff_env["AIAGENT_DEPLOYMENT_MODE"] = state.deploymentMode
        eff_env["AIAGENT_RESOURCE_PROFILE"] = state.resourceProfile
        eff_env["AIAGENT_IMAGE_PREFIX"] = state.imagePrefix
        eff_env["TAG"] = state.imageTag
        eff_env["AIAGENT_PORT"] = str(state.port)
        eff_env["AIAGENT_DEPLOYMENT_IDENTITY"] = state.deploymentIdentity
        eff_env["AIAGENT_COMPOSE_PROJECT"] = state.composeProject
        if state.dockerContext and state.dockerContext != "default":
            eff_env["DOCKER_CONTEXT"] = state.dockerContext
        if state.dockerEngineId:
            eff_env["AIAGENT_ENGINE_IDENTITY"] = state.dockerEngineId
        eff_env["AIAGENT_MIN_ATTESTATION_GENERATION"] = str(max(1, int(state.attestationGeneration)))
        iso_path = Path(state.isolationAttestationPath)
        eff_iso = iso_path if iso_path.is_absolute() else (paths.compose_file.parent / iso_path).resolve()
        eff_env["AIAGENT_ISOLATION_HOST_FILE"] = str(eff_iso)
        if eff_iso.name == "isolation.json" and eff_iso.parent.name != "attestation":
            att_host_dir = eff_iso.parent / "attestation"
            att_host_dir.mkdir(parents=True, exist_ok=True)
            eff_env.setdefault("AIAGENT_ATTESTATION_HOST_DIR", str(att_host_dir))
        elif eff_iso.parent.name == "attestation":
            eff_iso.parent.mkdir(parents=True, exist_ok=True)
            eff_env.setdefault("AIAGENT_ATTESTATION_HOST_DIR", str(eff_iso.parent))
        att_candidate = (
            Path(eff_env["AIAGENT_ATTESTATION_HOST_DIR"]) / "isolation.json"
            if eff_env.get("AIAGENT_ATTESTATION_HOST_DIR")
            else eff_iso
        )
        att_src = att_candidate if att_candidate.is_file() else eff_iso
        if att_src.is_file():
            att_data = _read_isolation_attestation(att_src)
            if not eff_env.get("AIAGENT_EFFECTIVE_COMPOSE_SHA256"):
                att_sha = str(att_data.get("effectiveComposeSha256") or "").strip()
                if att_sha:
                    eff_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = att_sha
            if not eff_env.get("AIAGENT_ENGINE_IDENTITY"):
                att_eng = str(att_data.get("engineIdentity") or "").strip()
                if att_eng:
                    eff_env["AIAGENT_ENGINE_IDENTITY"] = att_eng
    eff_env["AIAGENT_PROFILE"] = profile
    try:
        conn_cfg = connectivity_setup.load_connectivity_config(paths.compose_file.parent)
    except connectivity_setup.ConnectivityConfigError as exc:
        raise OpsError(f"corrupted connectivity configuration: {exc}") from exc
    if conn_cfg is not None:
        conn_plan = connectivity_setup.resolve_connectivity_compose_plan(conn_cfg, repo_root=paths.repo_root)
        for k_conn, v_conn in conn_plan["env"].items():
            eff_env.setdefault(k_conn, v_conn)
    if extra_env:
        eff_env.update(extra_env)
    return eff_env


def _compose_cmd(
    paths: DeployPaths,
    profile: str,
    project: str,
    *args: str,
    state: DeploymentState | None = None,
    docker_bin: str = "docker",
) -> list[str]:
    builder = DockerCommandBuilder.from_state(
        paths,
        profile,
        project=project or None,
        state=state,
        docker_bin=docker_bin,
    )
    return builder.compose(*args)


def apply_connectivity_lifecycle(
    paths: DeployPaths,
    cfg: connectivity_setup.ConnectivityConfig,
    *,
    profile: str = "production",
    state: DeploymentState | None = None,
    project: str | None = None,
    docker_context: str | None = None,
    runner: BootstrapRunner | None = None,
    stop_managed_tunnels: bool = False,
    docker_bin: str = "docker",
    readiness_timeout_s: float = 45.0,
    attestation_callback: Any | None = None,
    is_rollback: bool = False,
) -> dict[str, Any]:
    """Transactionally apply ConnectivityConfig to live Docker Compose overlays, profiles, and containers (R11-03/HF-04)."""
    compose_dir = paths.compose_file.parent
    try:
        plan = connectivity_setup.resolve_connectivity_compose_plan(
            cfg,
            repo_root=paths.repo_root,
            require_existing_overlays=True,
        )
    except connectivity_setup.ConnectivityConfigError as exc:
        raise OpsError(str(exc)) from exc

    builder = DockerCommandBuilder.from_state(
        paths,
        profile,
        project=project,
        docker_context=docker_context,
        state=state,
        docker_bin=docker_bin,
    )
    eff_env = _compose_env_for(paths, profile, state=state, extra_env=plan["env"])
    eff_env = builder.build_env(eff_env)

    def _exec(cmd: list[str], timeout: int = 90) -> subprocess.CompletedProcess[str]:
        return runner(cmd, eff_env, timeout) if runner is not None else _run_cmd(cmd, env=eff_env, timeout=timeout)

    def _stop_and_remove_sidecar(
        overlay_path: Path,
        profile_name: str,
        service_name: str,
        *,
        prerequisite_overlays: tuple[Path, ...] = (),
    ) -> bool:
        if not overlay_path.is_file():
            return False
        stop_files = list(builder.compose_files)
        for pre in prerequisite_overlays:
            if pre.is_file() and pre not in stop_files:
                stop_files.append(pre)
        if overlay_path not in stop_files:
            stop_files.append(overlay_path)
        stop_builder = DockerCommandBuilder(
            docker_bin=builder.docker_bin,
            docker_context=builder.docker_context,
            project=builder.project,
            compose_files=tuple(stop_files),
        )
        stop_res = _exec(stop_builder.compose("--profile", profile_name, "stop", service_name), timeout=30)
        if stop_res.returncode != 0:
            err_msg = (stop_res.stderr or stop_res.stdout or f"exit {stop_res.returncode}").strip()
            if "no such service" not in err_msg.lower() and "not found" not in err_msg.lower():
                raise OpsError(f"failed to stop managed sidecar {service_name}: {err_msg}")
            return False
        rm_res = _exec(stop_builder.compose("--profile", profile_name, "rm", "-f", service_name), timeout=30)
        if rm_res.returncode != 0:
            err_msg = (rm_res.stderr or rm_res.stdout or f"exit {rm_res.returncode}").strip()
            raise OpsError(f"failed to remove managed sidecar {service_name}: {err_msg}")
        return True

    # 1. Fail-closed Compose config validation before mutating live containers
    cfg_check = _exec(builder.compose("config", "--quiet"), timeout=30)
    if cfg_check.returncode != 0:
        raise OpsError(
            f"rendered Compose configuration invalid: {cfg_check.stderr.strip() or cfg_check.stdout.strip() or f'exit {cfg_check.returncode}'}"
        )

    stopped_services: list[str] = []
    # 2. Explicitly stop & remove managed tunnel sidecar using canonical `cloudflare` profile (HF-04)
    if stop_managed_tunnels or cfg.ingressMode != "cloudflare_tunnel":
        cf_overlay = paths.repo_root / "deploy" / "ingress" / "cloudflare-tunnel" / "compose.cloudflared.yaml"
        edge_l7_overlay = paths.compose_file.parent / "compose.edge-l7.yaml"
        if _stop_and_remove_sidecar(
            cf_overlay,
            "cloudflare",
            "cloudflared",
            prerequisite_overlays=(edge_l7_overlay,),
        ):
            stopped_services.append("cloudflared")

    # 3. Explicitly stop & remove device-gateway when disabled
    if not cfg.deviceGatewayEnabled:
        dg_overlay = paths.compose_file.parent / "compose.device-gateway.yaml"
        if _stop_and_remove_sidecar(dg_overlay, "device", "device-gateway"):
            stopped_services.append("device-gateway")

    # 4. Apply live Compose topology with explicit profiles
    up_args: list[str] = []
    for prof_name in plan["profiles"]:
        up_args.extend(["--profile", prof_name])
    up_args.extend(["up", "-d", "--remove-orphans"])
    up_res = _exec(builder.compose(*up_args), timeout=120)
    if up_res.returncode != 0:
        raise OpsError(
            f"docker compose up failed while applying connectivity config: "
            f"{up_res.stderr.strip() or up_res.stdout.strip() or f'exit {up_res.returncode}'}"
        )

    # 5. Wait for live service readiness & inspect running services to enforce zero drift (HF-04)
    deadline = time.monotonic() + max(0.0, float(readiness_timeout_s))
    running_services: list[str] | None = None
    drift: dict[str, Any] = {"inSync": False, "drifts": ["PS_NOT_RUN"]}
    while True:
        ps_res = _exec(builder.compose("ps", "--services", "--status", "running"), timeout=30)
        if ps_res.returncode != 0:
            raise OpsError(
                f"docker compose ps failed while verifying connectivity state: "
                f"{ps_res.stderr.strip() or ps_res.stdout.strip() or f'exit {ps_res.returncode}'}"
            )
        running_services = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
        drift = connectivity_setup.detect_connectivity_drift(compose_dir, running_services=running_services)
        if drift["inSync"] or runner is not None or time.monotonic() >= deadline:
            break
        time.sleep(1.0)

    if not drift["inSync"]:
        raise OpsError(f"connectivity drift detected after live apply: {', '.join(drift['drifts'])}")

    # 6. Regenerate / re-verify canonical isolation attestation when topology changed
    attestation_result: Any = None
    if attestation_callback is not None:
        attestation_result = attestation_callback(cfg, plan)

    return {
        "applied": True,
        "isRollback": is_rollback,
        "proxyManagement": plan["proxyManagement"],
        "composeFiles": [str(f) for f in builder.compose_files],
        "profiles": plan["profiles"],
        "stoppedServices": stopped_services,
        "runningServices": running_services,
        "drift": drift,
        "attestation": attestation_result,
    }


def _resolve_signing_and_verify_keys(
    paths: DeployPaths,
    env: dict[str, str] | None = None,
) -> tuple[bytes | None, bytes | None]:
    sign_key = docker_attestation.load_attestation_signing_key(env)
    if sign_key is None:
        for fname in ("attestation_signing_key", "attestation_hmac_key"):
            cand = paths.secrets_dir / fname
            if cand.is_file():
                sign_key = docker_attestation._read_key_file(str(cand))
                if sign_key is not None:
                    break
    verify_key = docker_attestation.load_attestation_verify_key(env)
    if verify_key is None:
        for fname in ("attestation_verify_key", "attestation_hmac_key"):
            cand = paths.secrets_dir / fname
            if cand.is_file():
                verify_key = docker_attestation._read_key_file(str(cand))
                if verify_key is not None:
                    break
    if verify_key is None and sign_key is not None and not docker_attestation._is_pem_key(sign_key):
        verify_key = sign_key
    return sign_key, verify_key


def _filter_supported_kwargs(fn: Callable[..., Any], kwargs: dict[str, Any]) -> dict[str, Any]:
    """Return only keyword arguments accepted by `fn` (enables forward-compatible Agent A/B contract evolution)."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(kwargs)
    return {k: v for k, v in kwargs.items() if k in params}


def _query_live_engine_id(
    builder: DockerCommandBuilder,
    *,
    runner: docker_attestation.CommandRunner,
    strict: bool = False,
) -> str:
    """Query live Docker Engine ID via `docker info --format {{json .}}`."""
    res = runner(builder.info("--format", "{{json .}}"), 15)
    if res.returncode != 0:
        if strict:
            raise RuntimeError(
                f"docker info failed for context {builder.docker_context!r}: "
                f"{res.stderr.strip() or res.stdout.strip() or f'exit {res.returncode}'}"
            )
        return ""
    raw = res.stdout.strip()
    if not raw:
        if strict:
            raise RuntimeError(f"docker info returned empty output for context {builder.docker_context!r}")
        return ""
    try:
        info = json.loads(raw)
    except ValueError as exc:
        if strict:
            raise RuntimeError(f"invalid JSON from docker info for context {builder.docker_context!r}") from exc
        return ""
    if not isinstance(info, dict):
        if strict:
            raise RuntimeError("unexpected docker info payload")
        return ""
    engine_id = str(info.get("ID") or "").strip()
    if not engine_id and strict:
        raise RuntimeError(f"Docker Engine ID missing from docker info for context {builder.docker_context!r}")
    return engine_id


def run_docker_attest(
    paths: DeployPaths,
    *,
    project: str = "aiagent",
    compose_files: tuple[Path, ...] | None = None,
    target: Path | None = None,
    phase: str = "full-runtime",
    state: DeploymentState | None = None,
    ttl_seconds: int = docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS,
    docker_bin: str | None = None,
    runner: docker_attestation.CommandRunner | None = None,
    probe_fn: Callable[..., dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute Docker isolation attestation (bootstrap-probe or full-runtime) with atomic fail-closed writes (R1-03, R1-05, R3-03)."""
    if phase not in docker_attestation.VALID_ATTESTATION_PHASES:
        raise OpsError(
            f"invalid attestation phase {phase!r}; expected one of {docker_attestation.VALID_ATTESTATION_PHASES}"
        )

    eff_target = target or paths.isolation_file
    if eff_target.is_dir():
        raise OpsError(
            f"attestation path {eff_target} is a directory (remove it before running bootstrap or docker-attest)"
        )

    eff_files = compose_files or _compose_files_for(paths, state.profile if state else "production", state=state)
    eff_project = state.composeProject if state is not None and not project else project
    docker_ctx = state.dockerContext if state is not None else "default"
    deploy_id = state.deploymentIdentity if state is not None else ""
    dep_gen = int(state.deploymentGeneration) if state is not None else 1
    state_gen = int(state.attestationGeneration) if state is not None else 0
    existing_att = _read_isolation_attestation(eff_target)
    raw_exist_gen = existing_att.get("attestationGeneration")
    existing_att_gen = (
        raw_exist_gen
        if (isinstance(raw_exist_gen, int) and not isinstance(raw_exist_gen, bool) and raw_exist_gen >= 1)
        else 0
    )
    floor_gen = docker_attestation.read_generation_floor_raw(eff_target.parent)
    mirror_target = docker_attestation._mirror_attestation_target(eff_target)
    if mirror_target is not None and mirror_target.parent.is_dir():
        floor_gen = max(floor_gen, docker_attestation.read_generation_floor_raw(mirror_target.parent))
    next_att_gen = max(state_gen, existing_att_gen, floor_gen) + 1
    engine_id = state.dockerEngineId if state is not None else ""
    cmd_runner = runner or docker_attestation._default_runner
    sign_key, verify_key = _resolve_signing_and_verify_keys(paths, env)

    builder = DockerCommandBuilder(
        docker_bin=docker_bin or "docker",
        docker_context=docker_ctx,
        project=eff_project,
        compose_files=eff_files,
    )

    try:
        if not engine_id:
            engine_id = _query_live_engine_id(builder, runner=cmd_runner, strict=False)
        effective_sha, cfg_containers, cfg_internal_nets = docker_attestation.inspect_effective_compose_config(
            eff_project,
            compose_files=eff_files,
            docker_bin=docker_bin,
            docker_context=docker_ctx,
            runner=cmd_runner,
        )
        live_containers, live_internal_nets = docker_attestation.inspect_running_compose_project(
            eff_project,
            compose_files=eff_files,
            docker_bin=docker_bin,
            docker_context=docker_ctx,
            runner=cmd_runner,
        )
    except Exception as exc:
        failure_info = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=verify_key,
            signing_key=sign_key,
            reason=docker_attestation.AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE,
            failures=[f"inspection_failed:{type(exc).__name__}"],
            diagnostic_summary=str(exc),
        )
        return {
            "kind": "ops_docker_attest",
            "ok": False,
            "phase": phase,
            "failures": [f"inspection_failed:{type(exc).__name__}"],
            "error": str(exc),
            "path": str(eff_target),
            **failure_info,
        }

    if phase == "bootstrap-probe":
        live_by_svc = {c.service: c for c in live_containers}
        cfg_by_svc = {c.service: c for c in cfg_containers}
        merged: list[docker_attestation.ContainerInspection] = []
        for svc in docker_attestation.CONTROL_SERVICES:
            if svc in live_by_svc:
                merged.append(live_by_svc[svc])
            elif svc in cfg_by_svc:
                merged.append(cfg_by_svc[svc])
        for svc in docker_attestation.UNTRUSTED_SERVICES:
            if svc in live_by_svc:
                merged.append(live_by_svc[svc])
        if "edge" in live_by_svc:
            merged.append(live_by_svc["edge"])
        elif "edge" in cfg_by_svc:
            merged.append(cfg_by_svc["edge"])
        eval_containers = merged
        # Require live inspected internal networks for running cell container; config networks cover unstarted services.
        eval_internal_nets = live_internal_nets if live_internal_nets else set()
        if live_internal_nets:
            eval_internal_nets = live_internal_nets | cfg_internal_nets
    else:
        eval_containers = live_containers
        eval_internal_nets = live_internal_nets

    if probe_fn is not None:
        probes = probe_fn(
            eff_project,
            containers=eval_containers,
            internal_networks=eval_internal_nets,
            compose_files=eff_files,
            docker_bin=docker_bin,
            docker_context=docker_ctx,
            phase=phase,
        )
    else:
        probes = docker_attestation.probe_live_compose_isolation(
            eff_project,
            containers=eval_containers,
            internal_networks=eval_internal_nets,
            compose_files=eff_files,
            docker_bin=docker_bin,
            docker_context=docker_ctx,
            runner=cmd_runner,
            run_live_rpc_probe=(phase == "full-runtime"),
        )

    extra_posture_kwargs = _filter_supported_kwargs(
        docker_attestation.evaluate_container_posture,
        {
            "deployment_generation": dep_gen,
            "attestation_generation": next_att_gen,
        },
    )
    att = docker_attestation.evaluate_container_posture(
        eval_containers,
        internal_networks=eval_internal_nets,
        direct_egress_blocked=bool(probes.get("direct_egress_blocked")),
        rpc_authenticated=bool(probes.get("rpc_authenticated")),
        landlock_enforced=bool(probes.get("landlock_enforced")),
        cgroup_enforced=bool(probes.get("cgroup_enforced")),
        workspace_isolated=bool(probes.get("workspace_isolated")),
        ttl_seconds=ttl_seconds,
        deployment_identity=deploy_id,
        docker_context=docker_ctx,
        engine_identity=engine_id,
        compose_project=eff_project,
        effective_compose_sha256=effective_sha,
        attestation_phase=phase,
        probe_details=probes.get("details") if isinstance(probes.get("details"), dict) else None,
        **extra_posture_kwargs,
    )

    if sign_key is not None:
        att = docker_attestation.sign_docker_attestation(att, sign_key)

    if verify_key is None:
        failure_info = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=None,
            signing_key=sign_key,
            reason=docker_attestation.AttestationFailureReason.INVALID_SIGNATURE,
            failures=["attestation_hmac_key_missing"],
        )
        return {
            "kind": "ops_docker_attest",
            "ok": False,
            "phase": phase,
            "failures": ["attestation_hmac_key_missing"],
            "path": str(eff_target),
            **failure_info,
        }

    ok, failures = docker_attestation.write_attestation_atomically(eff_target, att, verify_key=verify_key)
    if not ok:
        failure_info = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=verify_key,
            signing_key=sign_key,
            failures=failures,
        )
        rev_gen = failure_info.get("attestationGeneration")
        if (
            state is not None
            and paths.effective_deploy_state_file.is_file()
            and isinstance(rev_gen, int)
            and not isinstance(rev_gen, bool)
            and rev_gen > int(state.attestationGeneration)
        ):
            save_deployment_state(paths.effective_deploy_state_file, replace(state, attestationGeneration=rev_gen))
        return {
            "kind": "ops_docker_attest",
            "ok": False,
            "phase": phase,
            "failures": list(failures),
            "path": str(eff_target),
            **failure_info,
        }

    if sign_key is not None:
        try:
            docker_attestation.write_generation_floor_atomically(
                eff_target.parent,
                next_att_gen,
                deployment_identity=deploy_id,
                signing_key=sign_key,
            )
            if mirror_target is not None and mirror_target.parent.is_dir():
                docker_attestation.write_generation_floor_atomically(
                    mirror_target.parent,
                    next_att_gen,
                    deployment_identity=deploy_id,
                    signing_key=sign_key,
                )
        except (OSError, ValueError):
            pass

    if state is not None:
        updated_state = replace(
            state,
            attestationGeneration=next_att_gen,
            dockerEngineId=engine_id or state.dockerEngineId,
        )
        save_deployment_state(paths.effective_deploy_state_file, updated_state)

    result = {
        "kind": "ops_docker_attest",
        "ok": True,
        "phase": phase,
        "failures": [],
        "path": str(eff_target),
        "deploymentIdentity": deploy_id,
        "composeProject": eff_project,
        "dockerContext": docker_ctx,
        "engineIdentity": engine_id or docker_ctx,
        "deploymentGeneration": dep_gen,
        "attestationGeneration": next_att_gen,
        "effectiveComposeSha256": effective_sha,
        "verifiedAt": att["verifiedAt"],
        "expiresAt": att["expiresAt"],
    }
    _record_ops_audit(paths, "docker_attest", result)
    assert_secret_free_payload(result)
    return result


def _all_required_secrets_present(secrets_dir: Path, *, mode: str = "docker") -> tuple[bool, list[str]]:
    """Return (all_present, missing_names) checking existence of all required secret files without reading root-owned files."""
    required = list(REQUIRED_PROD_SECRET_FILES)
    if mode == "docker" and "attestation_hmac_key" not in required:
        required.append("attestation_hmac_key")
    missing = [name for name in required if not (secrets_dir / name).is_file()]
    return (len(missing) == 0), missing


def inspect_compose_container_health(
    builder: DockerCommandBuilder,
    *,
    runner: BootstrapRunner | None = None,
    env: dict[str, str] | None = None,
    required_services: tuple[str, ...] = REQUIRED_RUNTIME_CONTAINERS,
) -> dict[str, Any]:
    """Inspect compose container health/running state using DockerCommandBuilder (R2-04, R2-07)."""
    eff_env = builder.build_env(env)
    ps_cmd = builder.compose("ps", "-a", "--format", "json")
    res = runner(ps_cmd, eff_env, 20) if runner is not None else _run_cmd(ps_cmd, env=eff_env, timeout=20)
    if res.returncode != 0 or not res.stdout.strip():
        return {
            "checked": False,
            "healthy": True,
            "unhealthy": [],
            "stopped": [],
            "missing": [],
            "services": {},
            "note": "ps_json_unavailable",
        }
    rows: list[dict[str, Any]] = []
    raw = res.stdout.strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            rows = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            rows = [parsed]
    except ValueError:
        for raw_line in raw.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    rows.append(obj)
            except ValueError:
                continue
    if not rows:
        return {
            "checked": False,
            "healthy": True,
            "unhealthy": [],
            "stopped": [],
            "missing": [],
            "services": {},
            "note": "no_ps_rows",
        }
    by_service: dict[str, dict[str, Any]] = {}
    for row in rows:
        svc = str(row.get("Service") or row.get("Name") or "").strip()
        if not svc:
            continue
        st = str(row.get("State") or "").strip().lower()
        hlth = str(row.get("Health") or "").strip().lower()
        by_service[svc] = {"state": st, "health": hlth, "status": str(row.get("Status") or "")}

    stopped: list[str] = []
    unhealthy: list[str] = []
    missing: list[str] = []
    for req in required_services:
        info = by_service.get(req)
        if info is None:
            missing.append(req)
        elif info["state"] not in ("running", "up"):
            stopped.append(req)
        elif info["health"] in ("unhealthy", "starting"):
            unhealthy.append(req)

    return {
        "checked": True,
        "healthy": not stopped and not unhealthy and not missing,
        "unhealthy": unhealthy,
        "stopped": stopped,
        "missing": missing,
        "services": by_service,
    }


def wait_for_readiness(
    url: str,
    *,
    timeout_s: float = 60.0,
    initial_backoff_s: float = 0.5,
    max_backoff_s: float = 5.0,
    max_attempts: int | None = None,
    probe_fn: Callable[[str], tuple[int | None, dict[str, Any] | None, str | None]] | None = None,
    inspect_containers_fn: Callable[[], dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Bounded exponential-backoff readiness wait helper with structured diagnostics (R2-04).

    Succeeds ONLY when `/readyz` returns HTTP 200 with valid JSON containing `ready: true`
    (or explicit `setupRequired: true` for initial setup). Never treats non-200, invalid JSON,
    `ready: false`, connection refused, or timeout as ready.
    """
    probe = probe_fn or _probe_http_json
    start_t = monotonic_fn()
    deadline = start_t + max(0.0, float(timeout_s))
    backoff = max(0.01, float(initial_backoff_s))
    cap_backoff = max(backoff, float(max_backoff_s))

    attempts = 0
    last_code: int | None = None
    last_body: dict[str, Any] | None = None
    last_err: str | None = None
    timed_out = False

    while True:
        attempts += 1
        code, body, err = probe(url)
        last_code, last_body, last_err = code, body, err

        is_ready = code == 200 and isinstance(body, dict) and err is None and body.get("ready") is True
        is_setup_req = code == 200 and isinstance(body, dict) and err is None and body.get("setupRequired") is True
        if is_ready or is_setup_req:
            break

        now = monotonic_fn()
        if (max_attempts is not None and attempts >= max_attempts) or now >= deadline:
            timed_out = True
            break

        sleep_dur = min(backoff, max(0.0, deadline - now))
        if sleep_dur > 0:
            sleep_fn(sleep_dur)
        backoff = min(backoff * 2.0, cap_backoff)

    elapsed = max(0.0, monotonic_fn() - start_t)
    containers = inspect_containers_fn() if inspect_containers_fn is not None else {"checked": False, "healthy": True}
    containers_healthy = bool(containers.get("healthy", True))

    http_ready = (
        last_code == 200 and isinstance(last_body, dict) and last_err is None and last_body.get("ready") is True
    )
    http_setup_req = (
        last_code == 200 and isinstance(last_body, dict) and last_err is None and last_body.get("setupRequired") is True
    )

    failure_reason: str | None = None
    if not containers_healthy:
        failure_reason = "CONTAINERS_UNHEALTHY"
    elif http_ready or http_setup_req:
        failure_reason = None
    elif last_err:
        failure_reason = last_err
    elif last_code is None:
        failure_reason = "CONNECTION_FAILED"
    elif last_code != 200:
        failure_reason = f"HTTP_{last_code}"
    elif not isinstance(last_body, dict):
        failure_reason = "INVALID_JSON"
    elif last_body.get("ready") is False:
        failure_reason = "READYZ_FALSE"
    elif timed_out:
        failure_reason = "TIMEOUT"
    else:
        failure_reason = "NOT_READY"

    return {
        "ready": bool(http_ready and containers_healthy),
        "setupRequired": bool(http_setup_req and containers_healthy),
        "url": url,
        "attempts": attempts,
        "elapsedSeconds": round(elapsed, 3),
        "timedOut": timed_out,
        "lastStatus": last_code,
        "lastError": last_err,
        "lastBody": last_body,
        "failureReason": failure_reason,
        "containers": containers,
    }


def cold_bootstrap(
    paths: DeployPaths,
    *,
    deployment_mode: str = "docker",
    resource_profile: str = "standard-4g",
    profile: str = "production",
    project: str = "aiagent",
    docker_context: str = "default",
    image_prefix: str = "aiagent",
    image_tag: str = "dev",
    port: int = 8080,
    build_local: bool = False,
    dry_run: bool = False,
    no_start: bool = False,
    skip_secrets_if_present: bool = True,
    allow_switch: bool = False,
    auto_renew: bool = True,
    auto_renew_interval_hours: int = 6,
    schedule_install_fn: Callable[..., dict[str, Any]] | None = None,
    min_disk_bytes: int = DEFAULT_MIN_DISK_BYTES,
    readiness_timeout_s: float = 60.0,
    readiness_initial_backoff_s: float = 0.5,
    readiness_max_backoff_s: float = 5.0,
    readiness_max_attempts: int | None = None,
    runner: BootstrapRunner | None = None,
    attest_fn: Callable[..., dict[str, Any]] | None = None,
    readyz_probe_fn: Callable[[str], tuple[int | None, dict[str, Any] | None, str | None]] | None = None,
    container_health_fn: Callable[[], dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Non-circular Cold Bootstrap state machine with strict readiness verification (R1-03, R1-08, R2-04, R2-05, R2-07).

    States:
      UNINITIALIZED -> PRECHECK -> IMAGES_VERIFIED -> SECRETS_READY ->
      ISOLATION_PROBE_RUNNING -> ISOLATION_VERIFIED -> DATABASE_READY ->
      CONTROL_SERVICES_STARTING -> FULL_RUNTIME_VERIFIED -> (SETUP_REQUIRED | READY)
      Error/Terminal states: DEGRADED, BLOCKED, FAILED.
    """
    mode = deployment_mode.strip().lower()
    if mode not in VALID_DEPLOYMENT_MODES:
        raise OpsError(f"invalid deployment_mode {mode!r}; expected one of {VALID_DEPLOYMENT_MODES}")
    res_prof = resource_profile.strip().lower()
    if res_prof not in VALID_RESOURCE_PROFILES:
        raise OpsError(f"invalid resource_profile {res_prof!r}; expected one of {VALID_RESOURCE_PROFILES}")
    prof = resolve_profile(profile)
    eff_project = validate_project_name(project)
    eff_ctx = validate_docker_context(docker_context or "default")
    if not (1 <= int(port) <= 65535):
        raise OpsError(f"invalid port {port!r}; expected 1..65535")

    overlays = resolve_compose_overlays(profile=prof, deployment_mode=mode, resource_profile=res_prof)
    existing_state = load_deployment_state(paths.effective_deploy_state_file)
    if existing_state is not None and not allow_switch:
        if eff_project != existing_state.composeProject:
            raise OpsError(
                f"refusing to silently switch composeProject from {existing_state.composeProject!r} "
                f"to {eff_project!r} on existing deployment {existing_state.deploymentIdentity!r}"
            )
        if prof != existing_state.profile:
            raise OpsError(
                f"refusing to silently switch profile from {existing_state.profile!r} "
                f"to {prof!r} on existing deployment {existing_state.deploymentIdentity!r}"
            )

    deploy_id = existing_state.deploymentIdentity if existing_state is not None else uuid7()
    iso_rel = "/etc/aiagent/isolation.json" if mode == "kvm" else "./isolation.json"
    iso_target = Path(iso_rel) if Path(iso_rel).is_absolute() else (paths.compose_file.parent / iso_rel).resolve()
    if paths.isolation_file != Path("/etc/aiagent/isolation.json").resolve() and mode == "docker":
        iso_target = paths.isolation_file
        iso_rel = str(iso_target)

    state = DeploymentState(
        deploymentIdentity=deploy_id,
        deploymentMode=mode,
        resourceProfile=res_prof,
        composeProject=eff_project,
        composeOverlays=overlays,
        dockerContext=eff_ctx,
        imagePrefix=image_prefix,
        imageTag=image_tag,
        port=int(port),
        dataVolume=existing_state.dataVolume if existing_state else "pgdata",
        isolationAttestationPath=iso_rel,
        bootstrapState="UNINITIALIZED",
        profile=prof,
        dockerEngineId=existing_state.dockerEngineId if existing_state else "",
        deploymentGeneration=existing_state.deploymentGeneration if existing_state else 1,
        attestationGeneration=existing_state.attestationGeneration if existing_state else 0,
        autoRenewEnabled=bool(auto_renew),
        autoRenewBackend="" if auto_renew else "disabled",
        autoRenewIntervalHours=int(auto_renew_interval_hours),
    )

    if dry_run:
        return {
            "kind": "ops_bootstrap",
            "dryRun": True,
            "ok": True,
            "state": "UNINITIALIZED",
            "plannedStates": list(BOOTSTRAP_STATES),
            "deploymentState": state.to_dict(),
            "composeFiles": [str(p) for p in _compose_files_for(paths, prof, state=state)],
        }

    with _attestation_lifecycle_lock(paths, blocking=True):
        history: list[dict[str, Any]] = []

        def transition(new_state: str, detail: dict[str, Any] | None = None) -> None:
            nonlocal state
            assert new_state in BOOTSTRAP_STATES
            state = replace(state, bootstrapState=new_state)
            ts = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            history.append({"state": new_state, "ts": ts, "detail": detail or {}})
            save_deployment_state(paths.effective_deploy_state_file, state)
            save_bootstrap_state(
                paths.effective_bootstrap_state_file,
                {
                    "schemaVersion": "1.0",
                    "deploymentIdentity": state.deploymentIdentity,
                    "state": new_state,
                    "updatedAt": ts,
                    "history": history,
                },
            )

        def exec_cmd(
            cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 120
        ) -> subprocess.CompletedProcess[str]:
            if runner is not None:
                return runner(cmd, cmd_env, timeout)
            return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

        builder = DockerCommandBuilder.from_state(
            paths,
            prof,
            project=eff_project,
            docker_context=eff_ctx,
            state=state,
        )
        base_env = _compose_env_for(paths, prof, state=state, extra_env=env)
        try:
            eff_env = builder.build_env(base_env)
        except OpsError as exc:
            transition("BLOCKED", {"stage": "PRECHECK", "reason": str(exc)})
            raise
        compose_files = builder.compose_files

        # 1. PRECHECK
        if iso_target.is_dir():
            msg = f"PRECHECK failed: {iso_target} is a directory; remove it and retry"
            transition("BLOCKED", {"stage": "PRECHECK", "reason": msg})
            raise OpsError(msg)
        docker_ver = exec_cmd(builder.docker("compose", "version"), eff_env, 15)
        if docker_ver.returncode != 0:
            msg = f"PRECHECK failed: docker compose v2 unavailable: {docker_ver.stderr.strip()}"
            transition("BLOCKED", {"stage": "PRECHECK", "reason": msg})
            raise OpsError(msg)
        usage = shutil.disk_usage(paths.repo_root)
        if usage.free < min_disk_bytes:
            msg = f"PRECHECK failed: insufficient free disk ({usage.free} < {min_disk_bytes})"
            transition("BLOCKED", {"stage": "PRECHECK", "reason": msg})
            raise OpsError(msg)
        if not paths.egress_file.is_file():
            example_egress = paths.compose_file.parent / "egress.json.example"
            if example_egress.is_file():
                shutil.copy2(example_egress, paths.egress_file)
        transition(
            "PRECHECK",
            {
                "diskFreeBytes": usage.free,
                "composeVersion": docker_ver.stdout.strip(),
                "dockerContext": eff_ctx,
            },
        )

        # 2. IMAGES_VERIFIED
        if build_local:
            build_script = paths.repo_root / "deploy" / "docker" / "build.sh"
            sh_bin = shutil.which("sh") or shutil.which("bash") or "sh"
            bld_cmd = [sh_bin, str(build_script)]
            if prof != "production":
                bld_cmd.append("--dev")
            if eff_ctx and eff_ctx != "default":
                bld_cmd.extend(["--docker-context", eff_ctx])
            bld_res = exec_cmd(bld_cmd, eff_env, 900)
            if bld_res.returncode != 0:
                msg = f"IMAGES_VERIFIED failed: local build failed: {bld_res.stderr.strip()[-400:]}"
                transition("FAILED", {"stage": "IMAGES_VERIFIED", "reason": msg})
                raise OpsError(msg)
            img_detail: dict[str, Any] = {"mode": "build_local"}
        else:
            missing_imgs: list[str] = []
            for svc_img in BOOTSTRAP_REQUIRED_IMAGES:
                full_ref = f"{image_prefix}/{svc_img}:{image_tag}"
                insp = exec_cmd(builder.image_inspect(full_ref), eff_env, 20)
                if insp.returncode != 0:
                    missing_imgs.append(full_ref)
            if missing_imgs:
                pull_cmd = builder.compose("pull")
                pull_res = exec_cmd(pull_cmd, eff_env, 600)
                if pull_res.returncode != 0:
                    msg = (
                        f"IMAGES_VERIFIED failed: missing local images ({', '.join(missing_imgs)}) and pull failed: "
                        f"{pull_res.stderr.strip()[-400:]}"
                    )
                    transition("FAILED", {"stage": "IMAGES_VERIFIED", "reason": msg})
                    raise OpsError(msg)
            img_detail = {"mode": "verified_or_pulled", "pulledCount": len(missing_imgs)}
        transition("IMAGES_VERIFIED", img_detail)

        # 3. SECRETS_READY (R2-05: unified, non-root-safe, upgrade-safe, avoids double-run privilege conflicts)
        secrets_complete, missing_sec = _all_required_secrets_present(paths.secrets_dir, mode=mode)
        sec_action = "preserved_existing"
        gen_script = paths.repo_root / "deploy" / "scripts" / "gen-secrets.sh"
        if not (skip_secrets_if_present and secrets_complete) and gen_script.is_file():
            sh_bin = shutil.which("sh") or shutil.which("bash") or "sh"
            sec_env = {**eff_env, "AIAGENT_SECRETS_DIR": str(paths.secrets_dir)}
            sec_res = exec_cmd([sh_bin, str(gen_script)], sec_env, 60)
            if sec_res.returncode != 0:
                msg = f"SECRETS_READY failed: gen-secrets.sh exited {sec_res.returncode}: {sec_res.stderr.strip()}"
                transition("FAILED", {"stage": "SECRETS_READY", "reason": msg})
                raise OpsError(msg)
            sec_action = "generated_or_repaired"
        if mode == "docker":
            sign_key, verify_key = _resolve_signing_and_verify_keys(paths, eff_env)
            if sign_key is None or verify_key is None:
                msg = "SECRETS_READY failed: attestation_hmac_key (or signing/verify key pair) missing"
                transition("BLOCKED", {"stage": "SECRETS_READY", "reason": msg})
                raise OpsError(msg)
        transition(
            "SECRETS_READY",
            {"secretsDir": str(paths.secrets_dir), "action": sec_action, "missingBefore": len(missing_sec)},
        )

        # 4. ISOLATION_PROBE_RUNNING (probe-only: start ONLY cell + networks, NEVER control APIs)
        transition("ISOLATION_PROBE_RUNNING", {"mode": mode, "phase": "bootstrap-probe"})
        if mode == "docker":
            (paths.compose_file.parent / "attestation").mkdir(parents=True, exist_ok=True)
            probe_up = builder.compose("up", "-d", "--no-deps", "cell")
            up_res = exec_cmd(probe_up, eff_env, 120)
            if up_res.returncode != 0:
                msg = f"ISOLATION_PROBE_RUNNING failed: could not start probe cell: {up_res.stderr.strip()[-400:]}"
                transition("FAILED", {"stage": "ISOLATION_PROBE_RUNNING", "reason": msg})
                raise OpsError(msg)

            if attest_fn is not None:
                att_res = attest_fn(
                    paths,
                    project=eff_project,
                    compose_files=compose_files,
                    target=iso_target,
                    phase="bootstrap-probe",
                    state=state,
                    env=eff_env,
                )
            else:
                att_res = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=compose_files,
                    target=iso_target,
                    phase="bootstrap-probe",
                    state=state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
            if not att_res.get("ok"):
                msg = (
                    f"ISOLATION_PROBE_RUNNING failed (fail-closed): bootstrap-probe attestation failed: "
                    f"{', '.join(att_res.get('failures') or [])}"
                )
                transition("BLOCKED", {"stage": "ISOLATION_PROBE_RUNNING", "failures": att_res.get("failures") or []})
                raise OpsError(msg)
            if isinstance(att_res.get("attestationGeneration"), int):
                state = replace(state, attestationGeneration=int(att_res["attestationGeneration"]))
            if (
                isinstance(att_res.get("engineIdentity"), str)
                and att_res["engineIdentity"]
                and not state.dockerEngineId
                and att_res["engineIdentity"] != state.dockerContext
            ):
                state = replace(state, dockerEngineId=att_res["engineIdentity"])
            if isinstance(att_res.get("effectiveComposeSha256"), str) and att_res["effectiveComposeSha256"]:
                eff_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = att_res["effectiveComposeSha256"]
            if isinstance(att_res.get("engineIdentity"), str) and att_res["engineIdentity"]:
                eff_env["AIAGENT_ENGINE_IDENTITY"] = att_res["engineIdentity"]

        # 5. ISOLATION_VERIFIED (strict fail-closed verification via config.verify_isolation_attestation)
        verify_env = {
            **eff_env,
            "AIAGENT_ISOLATION_ATTESTATION_FILE": str(iso_target),
            "AIAGENT_DEPLOYMENT_MODE": mode,
            "AIAGENT_DEPLOYMENT_IDENTITY": state.deploymentIdentity,
            "AIAGENT_COMPOSE_PROJECT": state.composeProject,
        }
        if state.dockerEngineId:
            verify_env["AIAGENT_ENGINE_IDENTITY"] = state.dockerEngineId
        if not verify_env.get("AIAGENT_ATTESTATION_VERIFY_KEY_FILE") and not verify_env.get(
            "AIAGENT_ATTESTATION_HMAC_KEY_FILE"
        ):
            verify_cand = paths.secrets_dir / "attestation_verify_key"
            hmac_cand = paths.secrets_dir / "attestation_hmac_key"
            if verify_cand.is_file():
                verify_env["AIAGENT_ATTESTATION_VERIFY_KEY_FILE"] = str(verify_cand)
            elif hmac_cand.is_file():
                verify_env["AIAGENT_ATTESTATION_HMAC_KEY_FILE"] = str(hmac_cand)
        iso_ok, iso_failures = config.verify_isolation_attestation(verify_env, require_signature=True)
        if not iso_ok:
            msg = f"ISOLATION_VERIFIED failed (fail-closed): {', '.join(iso_failures)}"
            transition("BLOCKED", {"stage": "ISOLATION_VERIFIED", "failures": list(iso_failures)})
            raise OpsError(msg)
        transition(
            "ISOLATION_VERIFIED",
            {"isolationFile": str(iso_target), "phase": "bootstrap-probe" if mode == "docker" else "kvm"},
        )

        if no_start:
            result = {
                "kind": "ops_bootstrap",
                "ok": True,
                "state": state.bootstrapState,
                "noStart": True,
                "deploymentState": state.to_dict(),
                "history": history,
            }
            _record_ops_audit(paths, "bootstrap", result)
            assert_secret_free_payload(result)
            return result

        # 6. DATABASE_READY (start postgres + run migrate)
        pg_up = builder.compose("up", "-d", "--wait", "postgres")
        pg_res = exec_cmd(pg_up, eff_env, 180)
        if pg_res.returncode != 0:
            msg = f"DATABASE_READY failed: postgres failed to become healthy: {pg_res.stderr.strip()[-400:]}"
            transition("FAILED", {"stage": "DATABASE_READY", "reason": msg})
            raise OpsError(msg)
        mig_up = builder.compose("up", "--exit-code-from", "migrate", "migrate")
        mig_res = exec_cmd(mig_up, eff_env, 180)
        if mig_res.returncode != 0:
            msg = f"DATABASE_READY failed: migrate exited {mig_res.returncode}: {mig_res.stderr.strip()[-400:]}"
            transition("FAILED", {"stage": "DATABASE_READY", "reason": msg})
            raise OpsError(msg)
        transition("DATABASE_READY", {"postgres": "healthy", "migrate": "completed"})

        # 7. CONTROL_SERVICES_STARTING
        transition("CONTROL_SERVICES_STARTING", {"services": list(CONTROL_PLANE_SERVICES)})
        ctrl_up = builder.compose("up", "-d", *CONTROL_PLANE_SERVICES)
        ctrl_res = exec_cmd(ctrl_up, eff_env, 240)
        if ctrl_res.returncode != 0:
            diag_logs = exec_cmd(
                builder.compose("logs", "--tail", "25", "model-gateway", "tool-gateway"),
                eff_env,
                20,
            )
            diag_tail = (diag_logs.stdout or diag_logs.stderr or "").strip()[-800:]
            msg = f"CONTROL_SERVICES_STARTING failed: {ctrl_res.stderr.strip()[-400:]}" + (
                f" | gateway_logs: {diag_tail}" if diag_tail else ""
            )
            transition("FAILED", {"stage": "CONTROL_SERVICES_STARTING", "reason": msg})
            raise OpsError(msg)

        # 8. FULL_RUNTIME_VERIFIED
        full_att_res: dict[str, Any] | None = None
        if mode == "docker":
            if attest_fn is not None:
                full_att_res = attest_fn(
                    paths,
                    project=eff_project,
                    compose_files=compose_files,
                    target=iso_target,
                    phase="full-runtime",
                    state=state,
                    env=eff_env,
                )
            else:
                full_att_res = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=compose_files,
                    target=iso_target,
                    phase="full-runtime",
                    state=state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
            if not full_att_res.get("ok"):
                msg = (
                    f"FULL_RUNTIME_VERIFIED failed (fail-closed): full-runtime attestation failed: "
                    f"{', '.join(full_att_res.get('failures') or [])}"
                )
                transition(
                    "BLOCKED", {"stage": "FULL_RUNTIME_VERIFIED", "failures": full_att_res.get("failures") or []}
                )
                raise OpsError(msg)
            if isinstance(full_att_res.get("attestationGeneration"), int):
                state = replace(state, attestationGeneration=int(full_att_res["attestationGeneration"]))
            if (
                isinstance(full_att_res.get("engineIdentity"), str)
                and full_att_res["engineIdentity"]
                and not state.dockerEngineId
                and full_att_res["engineIdentity"] != state.dockerContext
            ):
                state = replace(state, dockerEngineId=full_att_res["engineIdentity"])
        transition(
            "FULL_RUNTIME_VERIFIED",
            {"phase": "full-runtime" if mode == "docker" else "kvm", "attested": True},
        )

        warnings: list[str] = []
        auto_renew_info: dict[str, Any] | None = None
        if mode == "docker":
            if auto_renew:
                if schedule_install_fn is not None:
                    auto_renew_info = schedule_install_fn(
                        paths,
                        state=state,
                        fmt="auto",
                        interval_hours=auto_renew_interval_hours,
                        project=eff_project,
                        docker_context=eff_ctx,
                        runner=exec_cmd,
                        env=eff_env,
                    )
                else:
                    auto_renew_info = install_renewal_schedule(
                        paths,
                        state=state,
                        fmt="auto",
                        interval_hours=auto_renew_interval_hours,
                        project=eff_project,
                        docker_context=eff_ctx,
                        runner=exec_cmd,
                        env=eff_env,
                    )
                if auto_renew_info.get("ok"):
                    state = replace(
                        state,
                        autoRenewEnabled=True,
                        autoRenewBackend=str(auto_renew_info.get("backend") or "unknown"),
                        autoRenewIntervalHours=int(auto_renew_interval_hours),
                    )
                else:
                    state = replace(
                        state,
                        autoRenewEnabled=False,
                        autoRenewBackend="unavailable",
                        autoRenewIntervalHours=int(auto_renew_interval_hours),
                    )
                    warnings.append(
                        "WARNING: could not install automatic attestation renewal schedule; "
                        "isolation.json expires in 24h and runtime will fail closed unless renewed via "
                        "'aiagent-ops attest-renew' or 'aiagent-ops renew-schedule --install'."
                    )
                save_deployment_state(paths.effective_deploy_state_file, state)
            else:
                state = replace(
                    state,
                    autoRenewEnabled=False,
                    autoRenewBackend="disabled",
                    autoRenewIntervalHours=int(auto_renew_interval_hours),
                )
                save_deployment_state(paths.effective_deploy_state_file, state)
                warnings.append(
                    "WARNING: automatic attestation renewal is disabled (--no-auto-renew); "
                    "isolation.json expires in 24h and runtime will fail closed unless renewed via "
                    "'aiagent-ops attest-renew' or 'aiagent-ops renew-schedule --install'."
                )
                auto_renew_info = {
                    "ok": True,
                    "enabled": False,
                    "backend": "disabled",
                    "warning": warnings[-1],
                }

        # 9. Bounded readiness verification -> READY | SETUP_REQUIRED | DEGRADED | FAILED
        ready_url = f"http://127.0.0.1:{int(port)}/readyz"
        inspect_fn = container_health_fn or (
            lambda: inspect_compose_container_health(builder, runner=exec_cmd, env=eff_env)
        )
        readiness = wait_for_readiness(
            ready_url,
            timeout_s=readiness_timeout_s,
            initial_backoff_s=readiness_initial_backoff_s,
            max_backoff_s=readiness_max_backoff_s,
            max_attempts=readiness_max_attempts,
            probe_fn=readyz_probe_fn,
            inspect_containers_fn=inspect_fn,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        prov = _configured_providers(paths, eff_env)
        raw_last_body = readiness.get("lastBody")
        last_body: dict[str, Any] = raw_last_body if isinstance(raw_last_body, dict) else {}
        raw_containers_diag = readiness.get("containers")
        containers_diag: dict[str, Any] = raw_containers_diag if isinstance(raw_containers_diag, dict) else {}
        containers_healthy = bool(containers_diag.get("healthy", True))

        next_steps: list[str] = []
        if not containers_healthy or (not readiness["ready"] and not readiness["setupRequired"]):
            # NEVER transition to READY or return ok: true when /readyz or container health fails!
            is_http_200_degraded = (
                readiness["lastStatus"] == 200
                and isinstance(readiness.get("lastBody"), dict)
                and readiness["lastBody"].get("ready") is False
                and containers_healthy
            )
            final_state = "DEGRADED" if is_http_200_degraded else "FAILED"
            next_steps.append(
                f"Inspect container logs (`aiagent-ops logs`) and resolve readiness failure "
                f"(reason={readiness['failureReason']}, status={readiness['lastStatus']}, err={readiness['lastError']})."
            )
            transition(
                final_state,
                {
                    "readyzStatus": readiness["lastStatus"],
                    "readyzReady": False,
                    "failureReason": readiness["failureReason"],
                    "containersHealthy": containers_healthy,
                },
            )
            result = {
                "kind": "ops_bootstrap",
                "ok": False,
                "ready": False,
                "setupRequired": False,
                "state": state.bootstrapState,
                "deploymentState": state.to_dict(),
                "readyzUrl": ready_url,
                "readyzStatus": readiness["lastStatus"],
                "readiness": readiness,
                "realProviderConfigured": prov["realProviderConfigured"],
                "nextSteps": next_steps,
                "warnings": warnings,
                "autoRenew": auto_renew_info,
                "fullRuntimeAttestation": full_att_res,
                "history": history,
            }
            _record_ops_audit(paths, "bootstrap", result)
            assert_secret_free_payload(result)
            return result

        owner_unregistered = last_body.get("ownerRegistered") is False
        needs_setup = readiness["setupRequired"] or not prov["realProviderConfigured"] or owner_unregistered
        if needs_setup:
            if not prov["realProviderConfigured"]:
                next_steps.append(
                    f"Populate an LLM API key file (e.g. {paths.secrets_dir / 'anthropic_api_key'}) and restart model-gateway."
                )
            if owner_unregistered:
                next_steps.append("Complete initial owner registration via the setup console or `aiagent-admin`.")
            transition(
                "SETUP_REQUIRED",
                {
                    "readyzStatus": readiness["lastStatus"],
                    "readyzReady": readiness["ready"],
                    "realProviderConfigured": prov["realProviderConfigured"],
                    "ownerRegistered": not owner_unregistered,
                },
            )
            result = {
                "kind": "ops_bootstrap",
                "ok": True,
                "ready": False,
                "setupRequired": True,
                "state": state.bootstrapState,
                "deploymentState": state.to_dict(),
                "readyzUrl": ready_url,
                "readyzStatus": readiness["lastStatus"],
                "readiness": readiness,
                "realProviderConfigured": prov["realProviderConfigured"],
                "nextSteps": next_steps,
                "warnings": warnings,
                "autoRenew": auto_renew_info,
                "fullRuntimeAttestation": full_att_res,
                "history": history,
            }
            _record_ops_audit(paths, "bootstrap", result)
            assert_secret_free_payload(result)
            return result

        transition(
            "READY",
            {
                "readyzStatus": readiness["lastStatus"],
                "readyzReady": True,
                "realProviderConfigured": prov["realProviderConfigured"],
            },
        )
        result = {
            "kind": "ops_bootstrap",
            "ok": True,
            "ready": True,
            "setupRequired": False,
            "state": state.bootstrapState,
            "deploymentState": state.to_dict(),
            "readyzUrl": ready_url,
            "readyzStatus": readiness["lastStatus"],
            "readiness": readiness,
            "realProviderConfigured": prov["realProviderConfigured"],
            "nextSteps": next_steps,
            "warnings": warnings,
            "autoRenew": auto_renew_info,
            "fullRuntimeAttestation": full_att_res,
            "history": history,
        }
        _record_ops_audit(paths, "bootstrap", result)
        assert_secret_free_payload(result)
        return result


def _ensure_dev_secrets(paths: DeployPaths) -> dict[str, Any]:
    """Idempotently generate development secret files without rotating existing ones."""
    if (paths.secrets_dir / "migrate_dsn").is_file():
        return {"action": "kept_existing", "secretsDir": str(paths.secrets_dir)}
    script = paths.repo_root / "deploy" / "scripts" / "gen-secrets.sh"
    if not script.is_file():
        raise OpsError(f"gen-secrets.sh not found at {script}")
    sh = shutil.which("sh") or shutil.which("bash")
    if not sh:
        raise OpsError("POSIX shell (sh/bash) required to run gen-secrets.sh")
    res = _run_cmd([sh, str(script)], cwd=paths.repo_root, timeout=60)
    if res.returncode not in (0, 2):
        raise OpsError(f"gen-secrets.sh failed (rc={res.returncode}): {res.stderr.strip()}")
    return {"action": "generated" if res.returncode == 0 else "kept_existing", "secretsDir": str(paths.secrets_dir)}


def install(
    paths: DeployPaths,
    *,
    profile: str = "development",
    ack: bool = False,
    owner_dsn: str | None = None,
    build_web: bool = False,
    build_images: bool = False,
    setup_token_ttl_seconds: int = DEFAULT_SETUP_TOKEN_TTL_SECONDS,
    token_out_file: Path | None = None,
    tombstone_log_path: Path | None = None,
    tombstone_hmac_key_hex: str | None = None,
) -> dict[str, Any]:
    """Perform explicit, idempotent installation & initial setup (DEP-01, DEP-02, DEP-03)."""
    if not ack:
        raise OpsError("install requires explicit acknowledgement (--yes)")
    prof = resolve_profile(profile)
    is_prod = prof == "production"

    if is_prod:
        doc = doctor(paths, profile="production", owner_dsn=owner_dsn)
        if not doc["ok"]:
            failed = [c["name"] for c in doc["checks"] if c["severity"] == "error" and not c["ok"]]
            raise OpsError(f"production install blocked by doctor checks: {', '.join(failed)}")
        verify_production_preflight(paths, owner_dsn=owner_dsn)

    steps: dict[str, Any] = {}
    if not is_prod:
        steps["secrets"] = _ensure_dev_secrets(paths)
    else:
        steps["secrets"] = {"action": "verified_existing", "secretsDir": str(paths.secrets_dir)}

    if build_web:
        bash_bin = shutil.which("bash")
        if not bash_bin:
            raise OpsError("bash is required to build Rust/WASM web dist")
        build_script = paths.repo_root / "client" / "scripts" / "build-web-wasm.sh"
        bld_res = _run_cmd(
            [bash_bin, str(build_script), "--out-dir", str(paths.web_dist_dir)],
            cwd=paths.repo_root / "client",
            timeout=600,
        )
        if bld_res.returncode != 0:
            raise OpsError(f"build-web-wasm.sh failed: {bld_res.stderr.strip()[-500:]}")
        steps["webDist"] = {"built": True, "path": str(paths.web_dist_dir)}
    else:
        steps["webDist"] = {
            "built": (paths.web_dist_dir / "index.html").is_file(),
            "path": str(paths.web_dist_dir),
        }

    if build_images:
        sh = shutil.which("sh") or shutil.which("bash")
        if not sh:
            raise OpsError("POSIX shell required to run deploy/docker/build.sh")
        args = [sh, str(paths.repo_root / "deploy" / "docker" / "build.sh")]
        if not is_prod:
            args.append("--dev")
        img_res = _run_cmd(args, cwd=paths.repo_root, timeout=900)
        if img_res.returncode != 0:
            raise OpsError(f"docker build failed: {img_res.stderr.strip()[-500:]}")
        steps["images"] = {"built": True}

    issued_token: str | None = None
    if owner_dsn:
        applied = migrate.up(owner_dsn)
        with connect(owner_dsn) as c:
            migrate.check_compatible(c, writer=True)
        pw_env_file = paths.secrets_dir / "login_passwords.env"
        logins_created: list[str] = []
        if pw_env_file.is_file():
            passwords = _parse_login_passwords_env(pw_env_file)
            logins_created = list(admin.create_logins(owner_dsn, passwords).values())
        if tombstone_log_path is not None and tombstone_hmac_key_hex is not None:
            tlog = memory_tombstones.TombstoneLog(
                tombstone_log_path,
                integrity_key=bytes.fromhex(tombstone_hmac_key_hex),
            )
            if not tombstone_log_path.exists():
                tlog.initialize()
        boot = admin.bootstrap_initial_tenant(owner_dsn, token_ttl_seconds=setup_token_ttl_seconds)
        issued_token = boot.pop("token", None)
        if issued_token and token_out_file is not None:
            token_out_file.parent.mkdir(parents=True, exist_ok=True)
            token_out_file.write_text(issued_token + "\n", encoding="utf-8")
            try:
                os.chmod(token_out_file, 0o600)
            except OSError:
                pass
        steps["database"] = {
            "appliedMigrations": applied,
            "loginsConfigured": len(logins_created),
            "bootstrap": boot,
            "tokenWrittenToFile": str(token_out_file) if (issued_token and token_out_file) else None,
        }

    audit_detail = {
        "profile": prof,
        "environmentLabel": environment_label(prof),
        "isProduction": is_prod,
        "steps": steps,
    }
    _record_ops_audit(paths, "install", audit_detail)
    result = {"kind": "ops_install", "ok": True, **audit_detail}
    assert_secret_free_payload(result, forbidden_values=(issued_token,) if issued_token else ())
    # Return the one-time token in a separate non-logged field only when not persisted to file.
    if issued_token and token_out_file is None:
        result["_oneTimeSetupToken"] = issued_token
    return result


def _parse_login_passwords_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        prefix = "AIAGENT_LOGIN_"
        suffix = "_PASSWORD"
        if k.startswith(prefix) and k.endswith(suffix):
            short = k[len(prefix) : -len(suffix)].lower()
            if short in admin.GROUPS and v:
                out[short] = v
    return out


def start_services(
    paths: DeployPaths,
    *,
    profile: str | None = None,
    project: str | None = None,
    owner_dsn: str | None = None,
    wait: bool = True,
    env: dict[str, str] | None = None,
    state: DeploymentState | None = None,
) -> dict[str, Any]:
    """Start compose stack after enforcing fail-closed production preflight (DEP-02, DEP-07, R1-08)."""
    with _attestation_lifecycle_lock(paths, blocking=True):
        eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
        prof = resolve_profile(profile if profile is not None else (eff_state.profile if eff_state else "development"))
        eff_project = project if project is not None else (eff_state.composeProject if eff_state else "aiagent")
        is_prod = prof == "production"
        eff_env = _compose_env_for(paths, prof, state=eff_state, extra_env=env)
        mode = eff_state.deploymentMode if eff_state is not None else config.deployment_mode(eff_env)

        if owner_dsn is not None:
            try:
                admin.assert_erasure_reconciliation_complete(owner_dsn)
            except RuntimeError as exc:
                raise OpsError(f"start refused: {exc}") from exc

        builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=eff_state)
        eff_env = builder.build_env(eff_env)

        if is_prod:
            if eff_state is not None and mode == "docker":
                verify_production_preflight(paths, env=eff_env, owner_dsn=owner_dsn, skip_attestation=True)
                probe_up = _run_cmd(
                    builder.compose("up", "-d", "--no-deps", "cell"),
                    cwd=paths.repo_root,
                    env=eff_env,
                    timeout=120,
                )
                if probe_up.returncode != 0:
                    raise OpsError(
                        f"compose start probe cell failed (rc={probe_up.returncode}): {probe_up.stderr.strip()[-600:]}"
                    )
                probe_att = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="bootstrap-probe",
                    state=eff_state,
                    env=eff_env,
                )
                if not probe_att.get("ok"):
                    raise OpsError(
                        f"start bootstrap-probe attestation failed: {', '.join(probe_att.get('failures') or [])}"
                    )
                if isinstance(probe_att.get("attestationGeneration"), int):
                    eff_state = replace(eff_state, attestationGeneration=int(probe_att["attestationGeneration"]))
                if isinstance(probe_att.get("effectiveComposeSha256"), str) and probe_att["effectiveComposeSha256"]:
                    eff_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = probe_att["effectiveComposeSha256"]
            verify_production_preflight(paths, env=eff_env, owner_dsn=owner_dsn)
            # Ensure production hard-offs are never overridden via compose env (R6-A A-05: semantic_memory is conditional on opt-in + verified preconditions).
            sem_ok, _ = config.semantic_memory_availability_decision(profile=prof, env=eff_env)
            if not sem_ok:
                eff_env["AIAGENT_MEMORY_SEMANTIC_ENABLED"] = "0"
            auto_ok, _ = config.semantic_autosave_availability_decision(profile=prof, env=eff_env)
            if not auto_ok:
                eff_env["AIAGENT_MEMORY_AUTOSAVE_ENABLED"] = "0"
            feat_check = {f["feature"]: f for f in evaluate_features(prof, eff_env, paths=paths)}
            if not feat_check.get("watch_auto_dispatch", {}).get("enabled", False):
                eff_env["AIAGENT_WATCH_AUTO_DISPATCH_ENABLED"] = "0"
            if not feat_check.get("event_ingestion", {}).get("enabled", False):
                eff_env["AIAGENT_EVENT_INGESTION_ENABLED"] = "0"
                eff_env["AIAGENT_EVENT_INGESTION_AUTO_WORKER"] = "0"
            if not feat_check.get("device_relay", {}).get("enabled", False):
                eff_env["AIAGENT_DEVICE_ENABLED"] = "0"
                eff_env["AIAGENT_DEVICE_REAL_DRIVERS_ENABLED"] = "0"

        vol_name = eff_env.get("AIAGENT_MEMORY_TOMBSTONE_VOLUME", "aiagent-memory-tombstones")
        _run_cmd(builder.volume_create(vol_name), env=eff_env, timeout=30)

        args = ["up", "-d"]
        if wait:
            args.append("--wait")
        cmd = builder.compose(*args)
        res = _run_cmd(cmd, cwd=paths.repo_root, env=eff_env, timeout=300)
        if res.returncode != 0:
            raise OpsError(f"compose start failed (rc={res.returncode}): {res.stderr.strip()[-600:]}")
        if is_prod and eff_state is not None and mode == "docker" and wait:
            full_att = run_docker_attest(
                paths,
                project=eff_project,
                compose_files=builder.compose_files,
                target=paths.isolation_file,
                phase="full-runtime",
                state=eff_state,
                env=eff_env,
            )
            if not full_att.get("ok"):
                raise OpsError(
                    f"start failed (fail-closed): full-runtime attestation failed: "
                    f"{', '.join(full_att.get('failures') or [])}"
                )
        report = {
            "kind": "ops_start",
            "ok": True,
            "profile": prof,
            "environmentLabel": environment_label(
                prof, deployment_mode=eff_state.deploymentMode if eff_state else None
            ),
            "isProduction": is_prod,
            "project": eff_project,
            "resourceProfile": eff_state.resourceProfile if eff_state else None,
            "deploymentMode": mode,
            "composeFiles": [str(p) for p in _compose_files_for(paths, prof, state=eff_state)],
            "features": evaluate_features(prof, eff_env, paths=paths),
        }
        _record_ops_audit(paths, "start", report)
        return report


def stop_services(
    paths: DeployPaths,
    *,
    profile: str | None = None,
    project: str | None = None,
    drain_seconds: int = DEFAULT_DRAIN_SECONDS,
    state: DeploymentState | None = None,
) -> dict[str, Any]:
    """Graceful drain & stop without removing persistent volumes (DEP-06, R1-08)."""
    if drain_seconds < 1 or drain_seconds > 600:
        raise OpsError("drain_seconds must be between 1 and 600")
    with _attestation_lifecycle_lock(paths, blocking=True):
        eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
        prof = resolve_profile(profile if profile is not None else (eff_state.profile if eff_state else "development"))
        eff_project = project if project is not None else (eff_state.composeProject if eff_state else "aiagent")
        builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=eff_state)
        stop_env = builder.build_env(_compose_env_for(paths, prof, state=eff_state))
        cmd = builder.compose("stop", "-t", str(drain_seconds))
        res = _run_cmd(cmd, cwd=paths.repo_root, env=stop_env, timeout=drain_seconds + 60)
        if res.returncode != 0:
            raise OpsError(f"compose stop failed (rc={res.returncode}): {res.stderr.strip()[-500:]}")
        report = {
            "kind": "ops_stop",
            "ok": True,
            "profile": prof,
            "project": eff_project,
            "resourceProfile": eff_state.resourceProfile if eff_state else None,
            "drainSeconds": drain_seconds,
            "volumesPreserved": True,
        }
        _record_ops_audit(paths, "stop", report)
        return report


def _probe_http_json(url: str, *, timeout: float = 2.5) -> tuple[int | None, dict[str, Any] | None, str | None]:
    # Never route local/internal health probes through an HTTP_PROXY.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET")  # noqa: S310
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except ValueError:
                return int(resp.status), None, "INVALID_JSON"
            if not isinstance(data, dict):
                return int(resp.status), None, "INVALID_JSON_OBJECT"
            return int(resp.status), data, None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        return int(exc.code), data if isinstance(data, dict) else None, f"HTTP_{exc.code}"
    except Exception as exc:
        return None, None, type(exc).__name__


def probe_service_health(targets: tuple[tuple[str, str], ...] = DEFAULT_SERVICE_HEALTH_TARGETS) -> dict[str, Any]:
    """Probe /healthz and /readyz on configured services and aggregate dependency/resource/provider checks."""
    services: dict[str, Any] = {}
    checked_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    for name, base_url in targets:
        base = base_url.rstrip("/")
        h_code, _h_body, h_err = _probe_http_json(f"{base}/healthz")
        r_code, r_body, r_err = _probe_http_json(f"{base}/readyz")
        ready = r_code == 200 and bool(r_body and r_body.get("ready") is True)
        alive = h_code == 200
        if h_code is None and r_code is None:
            state = "UNREACHABLE"
        elif ready:
            state = "READY"
        else:
            state = "DEGRADED"
        services[name] = {
            "state": state,
            "alive": alive,
            "ready": ready,
            "healthStatus": h_code,
            "readyStatus": r_code,
            "checks": r_body.get("checks", {}) if isinstance(r_body, dict) else {},
            "error": r_err or h_err,
            "lastHealthAt": checked_at,
        }
    return services


def status(
    paths: DeployPaths,
    *,
    profile: str = "development",
    owner_dsn: str | None = None,
    service_targets: tuple[tuple[str, str], ...] = DEFAULT_SERVICE_HEALTH_TARGETS,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Secret-free aggregated system readiness, schema, attestation, dependency, and feature report (DEP-06)."""
    eff_env = env if env is not None else dict(os.environ)
    prof = resolve_profile(profile)
    is_prod = prof == "production"
    att = verify_attestation_file(paths.isolation_file, secrets_dir=paths.secrets_dir)

    schema_info: dict[str, Any] = {
        "dbReachable": False,
        "appSchemaVersion": migrate.APP_SCHEMA_VERSION,
        "compatible": False,
    }
    queue_info: dict[str, Any] = {}
    if owner_dsn:
        try:
            with connect(owner_dsn) as c:
                ctrl = c.execute(
                    "SELECT schema_version, min_compatible_reader, min_compatible_writer,"
                    " restore_incarnation, dispatch_paused, changed_at FROM agent.schema_control WHERE singleton"
                ).fetchone()
                pending = [v for v, _, st in migrate.status(owner_dsn) if st == "pending"]
                compat_ok = True
                compat_reason = "ok"
                try:
                    migrate.check_compatible(c, writer=True)
                except Exception as exc:
                    compat_ok = False
                    compat_reason = str(exc)
                schema_info = {
                    "dbReachable": True,
                    "appSchemaVersion": migrate.APP_SCHEMA_VERSION,
                    "schemaVersion": int(ctrl["schema_version"]) if ctrl else None,
                    "minCompatibleReader": int(ctrl["min_compatible_reader"]) if ctrl else None,
                    "minCompatibleWriter": int(ctrl["min_compatible_writer"]) if ctrl else None,
                    "restoreIncarnation": int(ctrl["restore_incarnation"]) if ctrl else None,
                    "dispatchPaused": bool(ctrl["dispatch_paused"]) if ctrl else None,
                    "pendingMigrations": len(pending),
                    "compatible": compat_ok,
                    "compatibilityReason": compat_reason,
                }
                q_row = c.execute(
                    "SELECT paused, global_active_limit, per_tenant_active_limit FROM queue.queues WHERE name='run'"
                ).fetchone()
                job_counts = c.execute("SELECT status, count(*) AS n FROM queue.jobs GROUP BY status").fetchall()
                queue_info = {
                    "paused": bool(q_row["paused"]) if q_row else None,
                    "globalActiveLimit": int(q_row["global_active_limit"]) if q_row else None,
                    "perTenantActiveLimit": int(q_row["per_tenant_active_limit"]) if q_row else None,
                    "jobsByStatus": {str(r["status"]): int(r["n"]) for r in job_counts},
                }
        except Exception as exc:
            schema_info["error"] = type(exc).__name__

    svc_health = probe_service_health(service_targets)
    providers = _configured_providers(paths, {**eff_env, "AIAGENT_PROFILE": prof})
    mgw_checks = svc_health.get("model_gateway", {}).get("checks", {})
    rt_checks = svc_health.get("runtime", {}).get("checks", {})

    report = {
        "kind": "ops_status",
        "version": APP_VERSION,
        "profile": prof,
        "environmentLabel": environment_label(prof),
        "isProduction": is_prod,
        "attestation": att,
        "schema": schema_info,
        "services": svc_health,
        "dependencies": {
            "database": {
                "ready": bool(schema_info.get("dbReachable") and schema_info.get("compatible")),
                "reason": schema_info.get("error") or schema_info.get("compatibilityReason") or "UNCONFIGURED",
            },
            "providers": {
                **providers,
                "gatewayCheck": mgw_checks.get("providers", "unknown"),
            },
            "resources": {
                "runtimeCheck": rt_checks.get("resources", "unknown"),
                "queue": queue_info,
            },
        },
        "features": evaluate_features(prof, eff_env, paths=paths),
        "authorizesExecution": False,
        "note": "Status projection is secret-free and read-only; it never grants execution or production approval.",
    }
    assert_secret_free_payload(report)
    return report


def upgrade(
    paths: DeployPaths,
    owner_dsn: str,
    *,
    mode: str = "offline",
    dry_run: bool = False,
    migrations_dir: Path | None = None,
    passwords_env_file: Path | None = None,
) -> dict[str, Any]:
    """Forward-only schema upgrade with rolling/offline compatibility checks (DEP-04)."""
    if mode not in ("offline", "rolling"):
        raise OpsError("upgrade mode must be 'offline' or 'rolling'")
    mdir = migrations_dir or migrate.default_dir()
    statuses = migrate.status(owner_dsn, mdir)
    mismatches = [f"{v:04d}_{n}" for v, n, st in statuses if st == "CHECKSUM_MISMATCH"]
    if mismatches:
        raise OpsError(f"upgrade refused: checksum mismatch in applied migrations: {', '.join(mismatches)}")
    pending = [(v, n) for v, n, st in statuses if st == "pending"]

    with connect(owner_dsn) as c:
        has_ctrl = c.execute("SELECT to_regclass('agent.schema_control') AS t").fetchone()["t"] is not None  # type: ignore[index]
        ctrl = (
            c.execute(
                "SELECT schema_version, min_compatible_reader, min_compatible_writer, dispatch_paused"
                " FROM agent.schema_control WHERE singleton"
            ).fetchone()
            if has_ctrl
            else None
        )
        max_applied = c.execute("SELECT coalesce(max(version), 0) AS v FROM aiagent_meta.schema_migrations").fetchone()
        current_ver = int(max_applied["v"]) if max_applied else 0
        if current_ver > len(migrate.discover(mdir)):
            raise OpsError(
                f"upgrade refused: database has version {current_ver} unknown to this application (downgrade forbidden)"
            )
        if mode == "rolling":
            if ctrl is None or current_ver == 0:
                raise OpsError("rolling upgrade requires an already-initialized database; use mode='offline'")
            if int(ctrl["min_compatible_writer"]) > migrate.APP_SCHEMA_VERSION:
                raise OpsError("rolling upgrade refused: running schema is incompatible with this writer")

    if dry_run:
        plan_out = {
            "kind": "ops_upgrade",
            "dryRun": True,
            "mode": mode,
            "currentVersion": current_ver,
            "targetVersion": len(migrate.discover(mdir)),
            "pending": [f"{v:04d}_{n}" for v, n in pending],
            "readyToStartServices": False,
        }
        assert_secret_free_payload(plan_out)
        return plan_out

    try:
        applied = migrate.up(owner_dsn, mdir)
        with connect(owner_dsn) as c:
            migrate.check_compatible(c, writer=True)
        pw_path = passwords_env_file or (paths.secrets_dir / "login_passwords.env")
        logins: list[str] = []
        if pw_path.is_file():
            logins = list(admin.create_logins(owner_dsn, _parse_login_passwords_env(pw_path)).values())
    except Exception as exc:
        raise OpsError(
            f"upgrade failed ({type(exc).__name__}: {exc}); services MUST NOT start. "
            "Inspect failed migration transaction, keep services stopped, and fix before retrying."
        ) from exc

    out = {
        "kind": "ops_upgrade",
        "dryRun": False,
        "mode": mode,
        "applied": applied,
        "schemaVersion": len(migrate.discover(mdir)),
        "loginsUpdated": len(logins),
        "readyToStartServices": True,
    }
    _record_ops_audit(paths, "upgrade", out)
    assert_secret_free_payload(out)
    return out


# ------------------------------------------------------------------ Backup & Quarantined Restore (DEP-05)
_LOGICAL_SCHEMAS = ("agent", "queue", "lg_checkpoint")


def _encode_cell(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__type__": "bytes_b64", "b64": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, datetime):
        return {"__type__": "datetime_iso", "iso": value.isoformat()}
    if isinstance(value, (dict, list)):
        return {"__type__": "json_val", "val": value}
    return str(value)


def _decode_cell(value: Any, data_type: str = "") -> Any:
    if isinstance(value, dict) and "__type__" in value:
        kind = value["__type__"]
        if kind == "bytes_b64":
            return base64.b64decode(value["b64"])
        if kind == "datetime_iso":
            return datetime.fromisoformat(value["iso"])
        if kind == "json_val":
            inner = value["val"]
            if data_type == "ARRAY" and isinstance(inner, list):
                return inner
            return json.dumps(inner, ensure_ascii=False)
    if isinstance(value, list) and data_type == "ARRAY":
        return value
    if data_type in ("json", "jsonb") and value is not None:
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _logical_dump_db(owner_dsn: str, out_file: Path) -> dict[str, Any]:
    """Transactionally consistent logical snapshot across agent/queue/lg_checkpoint schemas."""
    tables: dict[str, Any] = {}
    sequences: dict[str, tuple[int, bool]] = {}
    with connect(owner_dsn) as c:
        c.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        try:
            tbl_rows = c.execute(
                "SELECT table_schema, table_name FROM information_schema.tables"
                " WHERE table_schema = ANY(%s) AND table_type = 'BASE TABLE'"
                " ORDER BY table_schema, table_name",
                (list(_LOGICAL_SCHEMAS),),
            ).fetchall()
            for r in tbl_rows:
                schema_name = str(r["table_schema"])
                table_name = str(r["table_name"])
                fq = f"{schema_name}.{table_name}"
                cols_rows = c.execute(
                    "SELECT column_name, data_type FROM information_schema.columns"
                    " WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position",
                    (schema_name, table_name),
                ).fetchall()
                col_names = [str(cr["column_name"]) for cr in cols_rows]
                col_types = {str(cr["column_name"]): str(cr["data_type"]) for cr in cols_rows}
                rows = c.execute(
                    sql.SQL("SELECT * FROM {}.{}").format(sql.Identifier(schema_name), sql.Identifier(table_name))
                ).fetchall()
                encoded_rows = [[_encode_cell(row[col]) for col in col_names] for row in rows]
                tables[fq] = {"columns": col_names, "types": col_types, "rows": encoded_rows}

            seq_rows = c.execute(
                "SELECT sequence_schema, sequence_name FROM information_schema.sequences"
                " WHERE sequence_schema = ANY(%s) ORDER BY sequence_schema, sequence_name",
                (list(_LOGICAL_SCHEMAS),),
            ).fetchall()
            for sr in seq_rows:
                ss = str(sr["sequence_schema"])
                sn = str(sr["sequence_name"])
                sval = c.execute(
                    sql.SQL("SELECT last_value, is_called FROM {}.{}").format(sql.Identifier(ss), sql.Identifier(sn))
                ).fetchone()
                if sval is not None:
                    sequences[f"{ss}.{sn}"] = (int(sval["last_value"]), bool(sval["is_called"]))
        finally:
            c.execute("ROLLBACK")
    snapshot = {"format": "logical-json-v1", "tables": tables, "sequences": sequences}
    out_file.write_text(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return {"format": "logical-json-v1", "tableCount": len(tables), "sequenceCount": len(sequences)}


def _logical_restore_db(target_dsn: str, dump_file: Path) -> None:
    snapshot = json.loads(dump_file.read_text(encoding="utf-8"))
    if not isinstance(snapshot, dict) or snapshot.get("format") != "logical-json-v1":
        raise OpsError("unsupported logical dump format")
    migrate.up(target_dsn)
    tables: dict[str, Any] = snapshot["tables"]
    sequences: dict[str, Any] = snapshot.get("sequences", {})
    with connect(target_dsn) as c, c.transaction():
        c.execute("SET LOCAL session_replication_role = 'replica'")
        for fq in tables:
            schema_name, table_name = fq.split(".", 1)
            c.execute(
                sql.SQL("TRUNCATE TABLE {}.{} CASCADE").format(sql.Identifier(schema_name), sql.Identifier(table_name))
            )
        for fq, tdata in tables.items():
            schema_name, table_name = fq.split(".", 1)
            cols: list[str] = tdata["columns"]
            col_types: dict[str, str] = tdata.get("types", {})
            rows: list[list[Any]] = tdata["rows"]
            if not rows or not cols:
                continue
            col_idents = sql.SQL(", ").join(sql.Identifier(col) for col in cols)
            placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in cols)
            stmt = sql.SQL("INSERT INTO {}.{} ({}) OVERRIDING SYSTEM VALUE VALUES ({})").format(
                sql.Identifier(schema_name),
                sql.Identifier(table_name),
                col_idents,
                placeholders,
            )
            for row in rows:
                c.execute(stmt, [_decode_cell(v, col_types.get(col, "")) for col, v in zip(cols, row, strict=True)])
        for s_fq, pair in sequences.items():
            ss, sn = s_fq.split(".", 1)
            last_val, is_called = int(pair[0]), bool(pair[1])
            c.execute("SELECT setval(%s, %s, %s)", (f"{ss}.{sn}", last_val, is_called))


_BACKUP_STREAM_CHUNK_BYTES = 65536
_BACKUP_CIPHER_NAME = "AES-256-GCM"


def _safe_bundle_subpath(root: Path, rel_path: str, *, field_name: str) -> Path:
    """Resolve a relative path strictly inside `root`, rejecting traversal or absolute paths."""
    raw = (rel_path or "").strip()
    if not raw or "\x00" in raw:
        raise OpsError(f"restore refused: invalid {field_name} (empty or contains null byte)")
    rel = Path(raw)
    if rel.is_absolute() or ".." in rel.parts:
        raise OpsError(f"restore refused: unsafe {field_name} {rel_path!r} (path traversal forbidden)")
    root_resolved = root.resolve()
    candidate = (root_resolved / rel).resolve()
    if not candidate.is_relative_to(root_resolved):
        raise OpsError(f"restore refused: {field_name} {rel_path!r} escapes target directory")
    return candidate


def _stream_copy_file(src_path: Path, dst_path: Path) -> int:
    """Copy a file in bounded 64 KiB chunks without loading it into memory."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    try:
        with src_path.open("rb") as src_fh, dst_path.open("wb") as dst_fh:
            while True:
                chunk = src_fh.read(_BACKUP_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                dst_fh.write(chunk)
                total += len(chunk)
            dst_fh.flush()
    except Exception:
        dst_path.unlink(missing_ok=True)
        raise
    return total


def _load_backup_keyring(
    *,
    encryption_key: bytes | None = None,
    keyring: dict[str, bytes] | None = None,
    active_key_id: str = "k1",
    require_active: bool = True,
) -> tuple[str | None, dict[str, bytes]]:
    """Resolve backup AEAD/HMAC keyring from explicit args or env.

    Supports `AIAGENT_BACKUP_KEYS` (JSON keyring), `AIAGENT_BACKUP_ENCRYPTION_KEY` / `_FILE`,
    and `AIAGENT_BACKUP_KEY` / `_FILE`. Fails closed with `OpsError` on malformed keys.
    """
    if keyring is not None:
        for k, v in keyring.items():
            if not isinstance(v, (bytes, bytearray)) or len(v) != 32:
                raise OpsError(f"backup key {k!r} must be exactly 32 bytes (AES-256)")
        if require_active and active_key_id not in keyring:
            raise OpsError(f"active backup key id {active_key_id!r} not in keyring")
        return (active_key_id if active_key_id in keyring else next(iter(keyring), None)), {
            str(k): bytes(v) for k, v in keyring.items()
        }
    if encryption_key is not None:
        if not isinstance(encryption_key, (bytes, bytearray)) or len(encryption_key) != 32:
            raise OpsError("backup encryption_key must be exactly 32 bytes (AES-256)")
        return active_key_id, {active_key_id: bytes(encryption_key)}

    raw_keys = os.environ.get("AIAGENT_BACKUP_KEYS", "").strip()
    if raw_keys:
        try:
            parsed = json.loads(raw_keys)
            if not isinstance(parsed, dict) or "active" not in parsed or not isinstance(parsed.get("keys"), dict):
                raise OpsError("invalid AIAGENT_BACKUP_KEYS JSON: expected {'active': ..., 'keys': {...}}")
            act = str(parsed["active"])
            resolved = {str(k): bytes.fromhex(str(v).strip()) for k, v in parsed["keys"].items()}
        except OpsError:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            raise OpsError(f"invalid AIAGENT_BACKUP_KEYS format: {type(exc).__name__}") from exc
        for k, v in resolved.items():
            if len(v) != 32:
                raise OpsError(f"backup key {k!r} must be 32 bytes")
        if require_active and act not in resolved:
            raise OpsError(f"active backup key {act!r} missing from AIAGENT_BACKUP_KEYS")
        return (act if act in resolved else next(iter(resolved), None)), resolved

    raw_single = (
        os.environ.get("AIAGENT_BACKUP_ENCRYPTION_KEY", "").strip() or os.environ.get("AIAGENT_BACKUP_KEY", "").strip()
    )
    if not raw_single:
        key_file = (
            os.environ.get("AIAGENT_BACKUP_ENCRYPTION_KEY_FILE", "").strip()
            or os.environ.get("AIAGENT_BACKUP_KEY_FILE", "").strip()
        )
        if key_file:
            kf_path = Path(key_file)
            if not kf_path.is_file():
                raise OpsError(f"backup encryption key file not found: {key_file}")
            raw_single = kf_path.read_text(encoding="utf-8").strip()
            if not raw_single:
                raise OpsError(f"backup encryption key file is empty: {key_file}")
    if raw_single:
        if len(raw_single) == 64:
            try:
                key_bytes = bytes.fromhex(raw_single)
            except ValueError as exc:
                raise OpsError("invalid 64-char hex backup encryption key") from exc
        else:
            key_bytes = hashlib.sha256(raw_single.encode("utf-8")).digest()
        return "env-k1", {"env-k1": key_bytes}
    return None, {}


def _backup_aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """In-memory NIST SP 800-38D AES-256-GCM helper for small payloads (nonce || ct || tag)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(aad)
    ct = encryptor.update(plaintext) + encryptor.finalize()
    return nonce + ct + encryptor.tag


def _backup_aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """In-memory NIST SP 800-38D AES-256-GCM helper for small payloads (nonce || ct || tag)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if len(blob) < 28:
        raise OpsError("restore refused: encrypted backup payload too short")
    nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(aad)
    try:
        return decryptor.update(ct) + decryptor.finalize()
    except Exception as exc:
        raise OpsError("restore refused: AEAD decryption/authentication failed (wrong key or tampered dump)") from exc


def _backup_aead_encrypt_file(
    key: bytes,
    src_path: Path,
    dst_path: Path,
    aad: bytes,
) -> dict[str, Any]:
    """Stream-encrypt `src_path` to `dst_path` using NIST SP 800-38D AES-256-GCM in 64 KiB chunks.

    Wire format: 12-byte random nonce || ciphertext || 16-byte GCM authentication tag.
    Byte-for-byte compatible with `AESGCM(key).encrypt(nonce, plaintext, aad)`.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(aad)

    pt_hasher = hashlib.sha256()
    enc_hasher = hashlib.sha256()
    pt_bytes = 0
    enc_bytes = 0

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with src_path.open("rb") as src_fh, dst_path.open("wb") as dst_fh:
            dst_fh.write(nonce)
            enc_hasher.update(nonce)
            enc_bytes += len(nonce)
            while True:
                chunk = src_fh.read(_BACKUP_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                pt_hasher.update(chunk)
                pt_bytes += len(chunk)
                ct_chunk = encryptor.update(chunk)
                if ct_chunk:
                    dst_fh.write(ct_chunk)
                    enc_hasher.update(ct_chunk)
                    enc_bytes += len(ct_chunk)
            final_chunk = encryptor.finalize()
            if final_chunk:
                dst_fh.write(final_chunk)
                enc_hasher.update(final_chunk)
                enc_bytes += len(final_chunk)
            tag = encryptor.tag
            dst_fh.write(tag)
            enc_hasher.update(tag)
            enc_bytes += len(tag)
            dst_fh.flush()
    except Exception:
        dst_path.unlink(missing_ok=True)
        raise

    return {
        "nonce": nonce.hex(),
        "sha256": pt_hasher.hexdigest(),
        "encryptedSha256": enc_hasher.hexdigest(),
        "bytes": pt_bytes,
        "encryptedBytes": enc_bytes,
        "cipher": _BACKUP_CIPHER_NAME,
    }


def _backup_aead_decrypt_file(
    key: bytes,
    src_path: Path,
    dst_path: Path | None,
    aad: bytes,
    *,
    expected_nonce_hex: str | None = None,
    expected_encrypted_sha256: str | None = None,
    expected_plaintext_sha256: str | None = None,
    label: str = "dump",
) -> dict[str, Any]:
    """Stream-decrypt and authenticate `src_path` in 64 KiB chunks using NIST SP 800-38D AES-256-GCM.

    When `dst_path` is provided, writes plaintext to a private 0o600 file and verifies the 16-byte
    GCM authentication tag via `decryptor.finalize()` BEFORE returning; on ANY failure or tag
    mismatch, `dst_path` is immediately unlinked so unverified plaintext never remains on disk.
    When `dst_path` is None, verifies ciphertext integrity, GCM tag, and plaintext SHA-256 without
    materializing plaintext on disk.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    file_size = src_path.stat().st_size
    if file_size < 28:
        raise OpsError(f"restore refused: encrypted backup {label} payload too short")

    if expected_encrypted_sha256 is not None:
        actual_enc_sha = _sha256_file(src_path)
        if not hmac.compare_digest(actual_enc_sha, expected_encrypted_sha256):
            raise OpsError(f"restore refused: encrypted {label} checksum mismatch")

    ct_len = file_size - 28
    with src_path.open("rb") as src_fh:
        nonce = src_fh.read(12)
        if len(nonce) != 12:
            raise OpsError(f"restore refused: encrypted backup {label} missing nonce")
        if expected_nonce_hex is not None:
            try:
                expected_nonce = bytes.fromhex(expected_nonce_hex)
            except ValueError as exc:
                raise OpsError(f"restore refused: malformed nonce in manifest for {label}") from exc
            if len(expected_nonce) != 12 or not hmac.compare_digest(nonce, expected_nonce):
                raise OpsError(f"restore refused: nonce mismatch for encrypted {label}")
        src_fh.seek(file_size - 16)
        tag = src_fh.read(16)
        if len(tag) != 16:
            raise OpsError(f"restore refused: encrypted backup {label} missing GCM tag")
        src_fh.seek(12)

        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(aad)

        pt_hasher = hashlib.sha256()
        pt_bytes = 0
        dst_fh = None
        try:
            if dst_path is not None:
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(dst_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                dst_fh = os.fdopen(fd, "wb")
            remaining = ct_len
            while remaining > 0:
                chunk = src_fh.read(min(_BACKUP_STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    raise OpsError(f"restore refused: unexpected EOF reading encrypted {label}")
                remaining -= len(chunk)
                pt_chunk = decryptor.update(chunk)
                if pt_chunk:
                    pt_hasher.update(pt_chunk)
                    pt_bytes += len(pt_chunk)
                    if dst_fh is not None:
                        dst_fh.write(pt_chunk)
            try:
                final_chunk = decryptor.finalize()
            except Exception as exc:
                raise OpsError(
                    f"restore refused: AEAD decryption/authentication failed (wrong key or tampered {label})"
                ) from exc
            if final_chunk:
                pt_hasher.update(final_chunk)
                pt_bytes += len(final_chunk)
                if dst_fh is not None:
                    dst_fh.write(final_chunk)
            if dst_fh is not None:
                dst_fh.flush()
        except Exception:
            if dst_fh is not None:
                with contextlib.suppress(OSError):
                    dst_fh.close()
                dst_fh = None
            if dst_path is not None:
                dst_path.unlink(missing_ok=True)
            raise
        finally:
            if dst_fh is not None:
                dst_fh.close()

    actual_pt_sha = pt_hasher.hexdigest()
    if expected_plaintext_sha256 is not None and not hmac.compare_digest(actual_pt_sha, expected_plaintext_sha256):
        if dst_path is not None:
            dst_path.unlink(missing_ok=True)
        raise OpsError(f"restore refused: decrypted {label} checksum mismatch")

    return {"sha256": actual_pt_sha, "bytes": pt_bytes, "nonce": nonce.hex()}


def _backup_manifest_hmac(key: bytes, manifest_bytes: bytes) -> str:
    return hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()


def _load_verified_reuse_bundle(
    reuse_backup_dir: Path,
    resolved_keyring: dict[str, bytes],
) -> tuple[str, dict[tuple[str, str], dict[str, Any]]]:
    """Pre-flight verify a prior encrypted backup bundle before reusing any encrypted artifacts."""
    if not resolved_keyring:
        raise OpsError("backup refused: reusing encrypted artifacts requires an active backup keyring")
    manifest_path = reuse_backup_dir / "manifest.json"
    manifest_sha_path = reuse_backup_dir / "manifest.sha256"
    manifest_hmac_path = reuse_backup_dir / "manifest.hmac"
    if not manifest_path.is_file() or not manifest_sha_path.is_file() or not manifest_hmac_path.is_file():
        raise OpsError("backup refused: reuse_backup_dir missing manifest.json, manifest.sha256, or manifest.hmac")
    expected_sha = manifest_sha_path.read_text(encoding="utf-8").strip().split()[0]
    if not hmac.compare_digest(expected_sha, _sha256_file(manifest_path)):
        raise OpsError("backup refused: reuse_backup_dir manifest.sha256 mismatch")
    manifest_bytes = manifest_path.read_bytes()
    hmac_line = manifest_hmac_path.read_text(encoding="utf-8").strip()
    if ":" not in hmac_line:
        raise OpsError("backup refused: malformed reuse_backup_dir manifest.hmac")
    hmac_kid, expected_mac = hmac_line.split(":", 1)
    hmac_secret = resolved_keyring.get(hmac_kid)
    if hmac_secret is None:
        raise OpsError(f"backup refused: missing key {hmac_kid!r} to verify reuse_backup_dir manifest.hmac")
    if not hmac.compare_digest(expected_mac, _backup_manifest_hmac(hmac_secret, manifest_bytes)):
        raise OpsError("backup refused: reuse_backup_dir manifest.hmac mismatch")
    prior_manifest = json.loads(manifest_bytes.decode("utf-8"))
    if not isinstance(prior_manifest, dict) or not isinstance(prior_manifest.get("encryption"), dict):
        raise OpsError("backup refused: reuse_backup_dir is not an encrypted backup bundle")
    prior_backup_id = str(prior_manifest.get("backupId", "")).strip()
    if not prior_backup_id:
        raise OpsError("backup refused: reuse_backup_dir missing backupId")
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for item in prior_manifest.get("artifacts", []):
        if isinstance(item, dict) and "label" in item and "relativePath" in item:
            index[(str(item["label"]), str(item["relativePath"]))] = item
    return prior_backup_id, index


def _verify_reusable_encrypted_artifact(
    reuse_backup_dir: Path,
    prior_item: dict[str, Any],
    resolved_keyring: dict[str, bytes],
    prior_backup_id: str,
    *,
    expected_plaintext_sha256: str,
    expected_plaintext_bytes: int,
) -> tuple[Path, dict[str, Any]]:
    """Verify confidentiality envelope and AEAD/SHA-256 integrity of a pre-encrypted artifact before reuse."""
    bundle_path_str = str(prior_item.get("bundlePath", ""))
    if prior_item.get("cipher") != _BACKUP_CIPHER_NAME:
        raise OpsError(
            f"backup refused: reusable artifact {bundle_path_str!r} is not encrypted with {_BACKUP_CIPHER_NAME}"
        )
    art_kid = str(prior_item.get("keyId", "")).strip()
    art_key = resolved_keyring.get(art_kid)
    if art_key is None:
        raise OpsError(f"backup refused: missing key {art_kid!r} to verify reusable artifact {bundle_path_str!r}")
    nonce_hex = str(prior_item.get("nonce", "")).strip()
    enc_sha = str(prior_item.get("encryptedSha256", "")).strip()
    if len(nonce_hex) != 24 or len(enc_sha) != 64:
        raise OpsError(f"backup refused: reusable artifact {bundle_path_str!r} has invalid confidentiality envelope")
    prior_file = _safe_bundle_subpath(reuse_backup_dir, bundle_path_str, field_name="reuse artifact.bundlePath")
    if not prior_file.is_file():
        raise OpsError(f"backup refused: reusable artifact file missing: {bundle_path_str!r}")
    if prior_file.stat().st_size != expected_plaintext_bytes + 28:
        raise OpsError(
            f"backup refused: reusable artifact {bundle_path_str!r} envelope size mismatch "
            "(raw plaintext or truncated container)"
        )
    aad_str = str(
        prior_item.get("aad")
        or f"aiagent-backup-artifact-v1:{prior_backup_id}:{prior_item['label']}/{prior_item['relativePath']}:{art_kid}"
    )
    # Cryptographically authenticate ciphertext (SHA-256 + nonce + AES-256-GCM tag + plaintext SHA-256)
    # in bounded 64 KiB streaming chunks without writing plaintext to disk.
    try:
        _backup_aead_decrypt_file(
            art_key,
            prior_file,
            None,
            aad_str.encode("utf-8"),
            expected_nonce_hex=nonce_hex,
            expected_encrypted_sha256=enc_sha,
            expected_plaintext_sha256=expected_plaintext_sha256,
            label=f"reusable artifact {bundle_path_str}",
        )
    except OpsError as exc:
        raise OpsError(f"backup refused: reusable artifact verification failed ({exc})") from exc
    return prior_file, {
        "nonce": nonce_hex,
        "keyId": art_kid,
        "encryptedSha256": enc_sha,
        "encryptedBytes": prior_file.stat().st_size,
        "cipher": _BACKUP_CIPHER_NAME,
        "aad": aad_str,
    }


def backup(
    paths: DeployPaths,
    owner_dsn: str,
    backup_dir: Path,
    *,
    artifact_dirs: dict[str, Path] | None = None,
    key_ref_files: dict[str, Path] | None = None,
    db_format: str = "auto",
    encryption_key: bytes | None = None,
    keyring: dict[str, bytes] | None = None,
    active_key_id: str = "k1",
    reuse_backup_dir: Path | None = None,
) -> dict[str, Any]:
    """Create a manifest-verified, secret-free backup bundle (DB + encrypted artifacts + key references).

    Backup success is reported separately from restore verification (`restoreVerified=False`).
    """
    if db_format not in ("auto", "pg_custom", "logical"):
        raise OpsError("db_format must be 'auto', 'pg_custom', or 'logical'")
    if backup_dir.exists() and any(backup_dir.iterdir()):
        raise OpsError(f"backup target directory is not empty: {backup_dir}")

    # Pre-flight key validation BEFORE creating any directory, connecting to DB, dumping, or writing files.
    eff_key_id, resolved_keyring = _load_backup_keyring(
        encryption_key=encryption_key, keyring=keyring, active_key_id=active_key_id
    )
    if eff_key_id is None and resolve_profile() == "production":
        raise OpsError(
            "backup refused: production profile requires "
            "AIAGENT_BACKUP_ENCRYPTION_KEY/AIAGENT_BACKUP_KEY/AIAGENT_BACKUP_KEYS or encryption_key"
        )

    reuse_prior_id: str | None = None
    reuse_index: dict[tuple[str, str], dict[str, Any]] = {}
    if reuse_backup_dir is not None:
        reuse_prior_id, reuse_index = _load_verified_reuse_bundle(reuse_backup_dir, resolved_keyring)

    use_pg_dump = db_format == "pg_custom" or (db_format == "auto" and shutil.which("pg_dump") is not None)
    pg_dump_bin: str | None = None
    if use_pg_dump:
        pg_dump_bin = shutil.which("pg_dump")
        if not pg_dump_bin:
            raise OpsError("pg_dump binary not found")

    with connect(owner_dsn) as c:
        ctrl = c.execute(
            "SELECT schema_version, min_compatible_reader, min_compatible_writer, restore_incarnation"
            " FROM agent.schema_control WHERE singleton"
        ).fetchone()
        if ctrl is None:
            raise OpsError("schema_control missing; cannot back up uninitialized database")
        pg_ver_row = c.execute("SELECT current_setting('server_version') AS v").fetchone()

    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_id = uuid7()

    _temp_stage_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if eff_key_id is not None:
            _temp_stage_dir = tempfile.TemporaryDirectory(prefix="aiagent-backup-stage-")
            os.chmod(_temp_stage_dir.name, 0o700)
            stage_root = Path(_temp_stage_dir.name)
        else:
            stage_root = backup_dir

        if use_pg_dump:
            assert pg_dump_bin is not None
            dump_name = "db.dump"
            dump_path = stage_root / dump_name
            res = _run_cmd(
                [pg_dump_bin, "--format=custom", "--no-owner", "--no-privileges", "-f", str(dump_path)],
                env=_pg_env_from_dsn(owner_dsn),
                timeout=600,
            )
            if res.returncode != 0:
                raise OpsError(f"pg_dump failed (rc={res.returncode}): {res.stderr.strip()}")
            actual_format = "pg_custom"
        else:
            dump_name = "db.logical.json"
            dump_path = stage_root / dump_name
            _logical_dump_db(owner_dsn, dump_path)
            actual_format = "logical-json-v1"

        encryption_meta: dict[str, Any] | None = None
        if eff_key_id is not None:
            enc_key = resolved_keyring[eff_key_id]
            enc_name = f"{dump_name}.enc"
            enc_path = backup_dir / enc_name
            aad = f"aiagent-backup-v1:{backup_id}:{dump_name}:{eff_key_id}".encode()
            dump_enc_info = _backup_aead_encrypt_file(enc_key, dump_path, enc_path, aad)
            dump_path.unlink(missing_ok=True)
            plaintext_dump_sha = dump_enc_info["sha256"]
            encryption_meta = {
                "algorithm": _BACKUP_CIPHER_NAME,
                "cipher": _BACKUP_CIPHER_NAME,
                "keyId": eff_key_id,
                "nonce": dump_enc_info["nonce"],
                "encryptedDumpFile": enc_name,
                "encryptedDumpSha256": dump_enc_info["encryptedSha256"],
                "artifactsEncrypted": True,
            }
        else:
            plaintext_dump_sha = _sha256_file(dump_path)

        artifacts_manifest: list[dict[str, Any]] = []
        art_root = backup_dir / "artifacts"
        for label, src_dir in sorted((artifact_dirs or {}).items()):
            _validate_safe_path_str(label, field_name="artifact label", allow_absolute=False)
            if not src_dir.is_dir():
                continue
            for src_file in sorted(p for p in src_dir.rglob("*") if p.is_file()):
                rel = src_file.relative_to(src_dir).as_posix()
                if eff_key_id is not None:
                    enc_key = resolved_keyring[eff_key_id]
                    bundle_rel = f"artifacts/{label}/{rel}.enc"
                    dest = art_root / label / f"{rel}.enc"
                    prior_item = reuse_index.get((label, rel))
                    reused = False
                    if prior_item is not None and reuse_backup_dir is not None and reuse_prior_id is not None:
                        src_sha = _sha256_file(src_file)
                        src_size = src_file.stat().st_size
                        if prior_item.get("sha256") == src_sha and int(prior_item.get("bytes", -1)) == src_size:
                            prior_file, verified_meta = _verify_reusable_encrypted_artifact(
                                reuse_backup_dir,
                                prior_item,
                                resolved_keyring,
                                reuse_prior_id,
                                expected_plaintext_sha256=src_sha,
                                expected_plaintext_bytes=src_size,
                            )
                            _stream_copy_file(prior_file, dest)
                            artifacts_manifest.append(
                                {
                                    "label": label,
                                    "relativePath": rel,
                                    "bundlePath": bundle_rel,
                                    "bytes": src_size,
                                    "encryptedBytes": verified_meta["encryptedBytes"],
                                    "sha256": src_sha,
                                    "encryptedSha256": verified_meta["encryptedSha256"],
                                    "nonce": verified_meta["nonce"],
                                    "keyId": verified_meta["keyId"],
                                    "cipher": verified_meta["cipher"],
                                    "aad": verified_meta["aad"],
                                    "reusedFromBackupId": reuse_prior_id,
                                }
                            )
                            reused = True
                    if not reused:
                        art_aad_str = f"aiagent-backup-artifact-v1:{backup_id}:{label}/{rel}:{eff_key_id}"
                        art_enc_info = _backup_aead_encrypt_file(enc_key, src_file, dest, art_aad_str.encode("utf-8"))
                        artifacts_manifest.append(
                            {
                                "label": label,
                                "relativePath": rel,
                                "bundlePath": bundle_rel,
                                "bytes": art_enc_info["bytes"],
                                "encryptedBytes": art_enc_info["encryptedBytes"],
                                "sha256": art_enc_info["sha256"],
                                "encryptedSha256": art_enc_info["encryptedSha256"],
                                "nonce": art_enc_info["nonce"],
                                "keyId": eff_key_id,
                                "cipher": _BACKUP_CIPHER_NAME,
                                "aad": art_aad_str,
                            }
                        )
                else:
                    dest = art_root / label / rel
                    _stream_copy_file(src_file, dest)
                    artifacts_manifest.append(
                        {
                            "label": label,
                            "relativePath": rel,
                            "bundlePath": f"artifacts/{label}/{rel}",
                            "bytes": dest.stat().st_size,
                            "sha256": _sha256_file(dest),
                        }
                    )

        key_refs: dict[str, Any] = {}
        forbidden_secrets: list[str] = []
        for kname, kpath in sorted((key_ref_files or {}).items()):
            if kpath.is_file():
                raw_bytes = kpath.read_bytes()
                raw_text = raw_bytes.decode("utf-8", errors="ignore").strip()
                if raw_text:
                    forbidden_secrets.append(raw_text)
                key_refs[kname] = {
                    "present": True,
                    "sha256Prefix": hashlib.sha256(raw_bytes).hexdigest()[:16],
                }
            else:
                key_refs[kname] = {"present": False}

        manifest: dict[str, Any] = {
            "schemaVersion": 2 if encryption_meta is not None else 1,
            "backupId": backup_id,
            "createdAt": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "dbVersion": str(pg_ver_row["v"]) if pg_ver_row else "unknown",
            "appSchemaVersion": int(ctrl["schema_version"]),
            "minCompatibleReader": int(ctrl["min_compatible_reader"]),
            "minCompatibleWriter": int(ctrl["min_compatible_writer"]),
            "restoreIncarnation": int(ctrl["restore_incarnation"]),
            "dbDumpFile": dump_name,
            "dbDumpFormat": actual_format,
            "dbDumpSha256": plaintext_dump_sha,
            "artifacts": artifacts_manifest,
            "keyRefs": key_refs,
            "containsPlaintextSecrets": False,
            "state": "SEALED",
            "restoreVerified": False,
        }
        if encryption_meta is not None:
            manifest["encryption"] = encryption_meta
        assert_secret_free_payload(manifest, forbidden_values=tuple(forbidden_secrets))

        manifest_path = backup_dir / "manifest.json"
        manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        manifest_path.write_bytes(manifest_bytes)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        (backup_dir / "manifest.sha256").write_text(f"{manifest_sha}  manifest.json\n", encoding="utf-8")
        if eff_key_id is not None:
            mac = _backup_manifest_hmac(resolved_keyring[eff_key_id], manifest_bytes)
            (backup_dir / "manifest.hmac").write_text(f"{eff_key_id}:{mac}\n", encoding="utf-8")

        summary = {
            "kind": "ops_backup",
            "backupId": backup_id,
            "backupSucceeded": True,
            "restoreVerified": False,
            "backupDir": str(backup_dir),
            "manifestPath": str(manifest_path),
            "manifestSha256": manifest_sha,
            "dbDumpFormat": actual_format,
            "dbDumpSha256": manifest["dbDumpSha256"],
            "appSchemaVersion": manifest["appSchemaVersion"],
            "restoreIncarnation": manifest["restoreIncarnation"],
            "artifactCount": len(artifacts_manifest),
        }
        _record_ops_audit(paths, "backup", summary)
        return summary
    finally:
        if _temp_stage_dir is not None:
            _temp_stage_dir.cleanup()


def restore(
    paths: DeployPaths,
    backup_dir: Path,
    *,
    target_dsn: str,
    artifact_restore_dir: Path | None = None,
    ack_isolated_target: bool = False,
    encryption_key: bytes | None = None,
    keyring: dict[str, bytes] | None = None,
    active_key_id: str = "k1",
    tombstone_log_path: Path | None = None,
    tombstone_hmac_key: bytes | str | None = None,
    blob_root: Path | None = None,
    restore_artifact_dirs: Mapping[str, Path] | list[Path] | None = None,
    require_tombstone_log: bool | None = None,
) -> dict[str, Any]:
    """Verify manifest integrity, restore into an isolated target DB, and force post-restore quarantine (DEP-05)."""
    if not ack_isolated_target:
        raise OpsError("restore refused: requires explicit isolated target confirmation (--ack-isolated-target)")

    manifest_path = backup_dir / "manifest.json"
    manifest_sha_path = backup_dir / "manifest.sha256"
    if not manifest_path.is_file() or not manifest_sha_path.is_file():
        raise OpsError("restore refused: manifest.json or manifest.sha256 missing")

    expected_manifest_sha = manifest_sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual_manifest_sha = _sha256_file(manifest_path)
    if not hmac.compare_digest(expected_manifest_sha, actual_manifest_sha):
        raise OpsError("restore refused: manifest.sha256 mismatch (tampered or corrupted backup)")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("containsPlaintextSecrets") is not False:
        raise OpsError("restore refused: unexpected manifest plaintext secret flag")

    _, resolved_keyring = _load_backup_keyring(
        encryption_key=encryption_key, keyring=keyring, active_key_id=active_key_id, require_active=False
    )
    enc_meta = manifest.get("encryption")
    is_prod = resolve_profile() == "production"
    manifest_hmac_path = backup_dir / "manifest.hmac"
    manifest_raw_bytes = manifest_path.read_bytes()
    require_hmac = bool(enc_meta is not None or is_prod or resolved_keyring)
    if require_hmac and not manifest_hmac_path.is_file():
        raise OpsError("restore refused: manifest.hmac missing (required for encrypted/production backups)")
    if (is_prod or resolved_keyring) and not isinstance(enc_meta, dict):
        raise OpsError("restore refused: plaintext backup bundle rejected when encryption is required")
    if manifest_hmac_path.is_file():
        hmac_line = manifest_hmac_path.read_text(encoding="utf-8").strip()
        if ":" not in hmac_line:
            raise OpsError("restore refused: malformed manifest.hmac")
        hmac_kid, expected_mac = hmac_line.split(":", 1)
        hmac_secret = resolved_keyring.get(hmac_kid)
        if hmac_secret is None:
            raise OpsError(f"restore refused: missing backup key {hmac_kid!r} for manifest.hmac verification")
        actual_mac = _backup_manifest_hmac(hmac_secret, manifest_raw_bytes)
        if not hmac.compare_digest(expected_mac, actual_mac):
            raise OpsError("restore refused: manifest.hmac mismatch (tampered manifest or wrong key)")

    # R17-03: Pre-flight verification of external erasure tombstone ledger (fail-closed before mutating target DB)
    if is_prod and require_tombstone_log is False:
        raise OpsError("restore refused: require_tombstone_log=False is forbidden in production profile")
    eff_require_tombstone_log = True if is_prod else bool(require_tombstone_log)
    env_tomb_log = os.environ.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip()
    eff_tombstone_log: Path | None = (
        Path(tombstone_log_path) if tombstone_log_path is not None else (Path(env_tomb_log) if env_tomb_log else None)
    )
    eff_tombstone_hmac_key: bytes | str | Mapping[str, bytes] | None = (
        tombstone_hmac_key if tombstone_hmac_key is not None else (resolved_keyring if resolved_keyring else None)
    )
    preflight_tombstone_gen = 0
    preflight_tombstone_head = "0" * 64
    if eff_tombstone_log is not None or eff_require_tombstone_log:
        from . import privacy as _privacy

        if eff_tombstone_log is None:
            raise OpsError("restore refused: external erasure tombstone log is required but not configured")
        try:
            snap = _privacy.ErasureTombstoneLog(
                eff_tombstone_log, hmac_key=eff_tombstone_hmac_key
            ).read_verified_snapshot(
                require_exists=eff_require_tombstone_log,
                require_head=eff_require_tombstone_log,
            )
            preflight_tombstone_gen = int(snap["generation"])
            preflight_tombstone_head = str(snap["chainHead"])
        except _privacy.PrivacyError as exc:
            raise OpsError(f"restore refused: erasure tombstone log verification failed: {exc.message}") from exc

    _temp_decrypt_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if isinstance(enc_meta, dict):
            enc_algo = str(enc_meta.get("cipher") or enc_meta.get("algorithm") or "")
            if enc_algo != _BACKUP_CIPHER_NAME:
                raise OpsError(f"restore refused: unsupported encryption cipher {enc_algo!r}")
            enc_kid = str(enc_meta.get("keyId", ""))
            dec_key = resolved_keyring.get(enc_kid)
            if dec_key is None:
                raise OpsError(f"restore refused: missing decryption key {enc_kid!r}")
            enc_path = _safe_bundle_subpath(
                backup_dir, str(enc_meta["encryptedDumpFile"]), field_name="encryptedDumpFile"
            )
            if not enc_path.is_file():
                raise OpsError(f"restore refused: missing encrypted DB dump file {enc_path.name}")
            _temp_decrypt_dir = tempfile.TemporaryDirectory(prefix="aiagent-restore-")
            os.chmod(_temp_decrypt_dir.name, 0o700)
            dump_path = _safe_bundle_subpath(
                Path(_temp_decrypt_dir.name), str(manifest["dbDumpFile"]), field_name="dbDumpFile"
            )
            aad = f"aiagent-backup-v1:{manifest['backupId']}:{manifest['dbDumpFile']}:{enc_kid}".encode()
            _backup_aead_decrypt_file(
                dec_key,
                enc_path,
                dump_path,
                aad,
                expected_nonce_hex=str(enc_meta["nonce"]) if enc_meta.get("nonce") else None,
                expected_encrypted_sha256=str(enc_meta["encryptedDumpSha256"]),
                expected_plaintext_sha256=str(manifest["dbDumpSha256"]),
                label="DB dump",
            )
        else:
            dump_path = _safe_bundle_subpath(backup_dir, str(manifest["dbDumpFile"]), field_name="dbDumpFile")
            if not dump_path.is_file():
                raise OpsError(f"restore refused: missing DB dump file {dump_path.name}")
            if not hmac.compare_digest(_sha256_file(dump_path), str(manifest["dbDumpSha256"])):
                raise OpsError("restore refused: DB dump checksum mismatch")

        require_encrypted_artifacts = bool(isinstance(enc_meta, dict) or is_prod or resolved_keyring)
        staged_artifacts: list[tuple[Path, str, str, str]] = []
        for item in manifest.get("artifacts", []):
            art_bundle_path = str(item["bundlePath"])
            art_file = _safe_bundle_subpath(backup_dir, art_bundle_path, field_name="artifact.bundlePath")
            if not art_file.is_file():
                raise OpsError(f"restore refused: missing artifact {art_bundle_path}")
            if require_encrypted_artifacts:
                if item.get("cipher") != _BACKUP_CIPHER_NAME:
                    raise OpsError(
                        f"restore refused: plaintext or unsupported artifact {art_bundle_path!r} "
                        f"rejected in encrypted backup (expected {_BACKUP_CIPHER_NAME})"
                    )
                art_kid = str(item.get("keyId", "")).strip()
                art_key = resolved_keyring.get(art_kid)
                if art_key is None:
                    raise OpsError(
                        f"restore refused: missing decryption key {art_kid!r} for artifact {art_bundle_path}"
                    )
                art_nonce = str(item.get("nonce", "")).strip()
                art_enc_sha = str(item.get("encryptedSha256", "")).strip()
                if len(art_nonce) != 24 or len(art_enc_sha) != 64:
                    raise OpsError(f"restore refused: malformed encryption metadata for artifact {art_bundle_path}")
                art_aad = str(
                    item.get("aad")
                    or f"aiagent-backup-artifact-v1:{manifest['backupId']}:{item['label']}/{item['relativePath']}:{art_kid}"
                ).encode("utf-8")
                staged_dest: Path | None = None
                if artifact_restore_dir is not None:
                    if _temp_decrypt_dir is None:
                        _temp_decrypt_dir = tempfile.TemporaryDirectory(prefix="aiagent-restore-")
                        os.chmod(_temp_decrypt_dir.name, 0o700)
                    staged_dest = _safe_bundle_subpath(
                        Path(_temp_decrypt_dir.name) / "artifacts",
                        f"{item['label']}/{item['relativePath']}",
                        field_name="artifact.relativePath",
                    )
                _backup_aead_decrypt_file(
                    art_key,
                    art_file,
                    staged_dest,
                    art_aad,
                    expected_nonce_hex=art_nonce,
                    expected_encrypted_sha256=art_enc_sha,
                    expected_plaintext_sha256=str(item["sha256"]),
                    label=f"artifact {art_bundle_path}",
                )
                if staged_dest is not None:
                    staged_artifacts.append(
                        (staged_dest, str(item["label"]), str(item["relativePath"]), str(item["sha256"]))
                    )
            elif not hmac.compare_digest(_sha256_file(art_file), str(item["sha256"])):
                raise OpsError(f"restore refused: artifact checksum mismatch for {art_bundle_path}")

        # Refuse restoring directly over a live non-empty database unless it is empty/freshly created.
        with connect(target_dsn) as c:
            has_agent = c.execute("SELECT to_regclass('agent.tenants') AS t").fetchone()["t"] is not None  # type: ignore[index]
            if has_agent:
                raise OpsError(
                    "restore refused: target database already contains schema; restore into a fresh isolated DB"
                )

        if artifact_restore_dir is not None:
            if artifact_restore_dir.exists() and any(artifact_restore_dir.iterdir()):
                raise OpsError(f"restore refused: artifact target directory is not empty: {artifact_restore_dir}")
            artifact_restore_dir.mkdir(parents=True, exist_ok=True)
            if require_encrypted_artifacts:
                for staged_path, art_label, art_rel, expected_sha in staged_artifacts:
                    dest = _safe_bundle_subpath(
                        artifact_restore_dir, f"{art_label}/{art_rel}", field_name="artifact.relativePath"
                    )
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(staged_path), str(dest))
                    if not hmac.compare_digest(_sha256_file(dest), expected_sha):
                        raise OpsError(f"restore verification failed on restored artifact {art_rel}")
            else:
                for item in manifest.get("artifacts", []):
                    src = _safe_bundle_subpath(backup_dir, str(item["bundlePath"]), field_name="artifact.bundlePath")
                    dest = _safe_bundle_subpath(
                        artifact_restore_dir,
                        f"{item['label']}/{item['relativePath']}",
                        field_name="artifact.relativePath",
                    )
                    _stream_copy_file(src, dest)
                    if not hmac.compare_digest(_sha256_file(dest), str(item["sha256"])):
                        raise OpsError(f"restore verification failed on restored artifact {item['relativePath']}")

        fmt = manifest.get("dbDumpFormat")
        if fmt == "pg_custom":
            pg_restore_bin = shutil.which("pg_restore")
            if not pg_restore_bin:
                raise OpsError("pg_restore binary not found for pg_custom dump")
            pg_env = _pg_env_from_dsn(target_dsn)
            res = _run_cmd(
                [
                    pg_restore_bin,
                    "--clean",
                    "--if-exists",
                    "--no-owner",
                    "--no-privileges",
                    "-d",
                    pg_env["PGDATABASE"],
                    str(dump_path),
                ],
                env=pg_env,
                timeout=600,
            )
            if res.returncode != 0:
                raise OpsError(f"pg_restore failed (rc={res.returncode}): {res.stderr.strip()}")
        elif fmt == "logical-json-v1":
            _logical_restore_db(target_dsn, dump_path)
        else:
            raise OpsError(f"unsupported backup dump format: {fmt!r}")

        quarantine = admin.quarantine_after_restore(target_dsn)
        with connect(target_dsn) as c:
            migrate.check_compatible(c, writer=True)
            unknown_effects = c.execute(
                "SELECT count(*) AS n FROM agent.side_effect_records WHERE outcome_code = 'UNKNOWN'"
            ).fetchone()
            unknown_cnt = int(unknown_effects["n"]) if unknown_effects else 0
            has_privacy_restore_state = (
                c.execute("SELECT to_regclass('agent.privacy_restore_state') AS t").fetchone() or {}
            ).get("t") is not None
            if has_privacy_restore_state and (eff_tombstone_log is not None or eff_require_tombstone_log):
                with c.transaction():
                    c.execute(
                        """
                        INSERT INTO agent.privacy_restore_state (
                            restore_incarnation, status, external_generation, tombstone_chain_head,
                            tombstones_processed, conflict_count, conflicts_json,
                            reconciled_at, reconciled_by, updated_at
                        )
                        VALUES (%s, 'pending', %s, %s, 0, 0, '[]'::jsonb, NULL, 'ops-restore', now())
                        ON CONFLICT (restore_incarnation) DO UPDATE
                        SET status = 'pending',
                            external_generation = EXCLUDED.external_generation,
                            tombstone_chain_head = EXCLUDED.tombstone_chain_head,
                            tombstones_processed = 0,
                            conflict_count = 0,
                            conflicts_json = '[]'::jsonb,
                            reconciled_at = NULL,
                            reconciled_by = 'ops-restore',
                            updated_at = now()
                        """,
                        (quarantine["incarnation"], preflight_tombstone_gen, preflight_tombstone_head),
                    )

        # R17-03: Post-restore erasure tombstone reconciliation BEFORE service resume (fail-closed)
        erasure_reconciliation: dict[str, Any] | None = None
        if eff_tombstone_log is not None or eff_require_tombstone_log:
            from . import privacy as _privacy

            recon_blob_roots: list[Path] = []
            if blob_root is not None:
                recon_blob_roots.append(Path(blob_root))
            if restore_artifact_dirs is not None:
                if isinstance(restore_artifact_dirs, Mapping):
                    recon_blob_roots.extend(Path(p) for p in restore_artifact_dirs.values())
                else:
                    recon_blob_roots.extend(Path(p) for p in restore_artifact_dirs)
            if artifact_restore_dir is not None and artifact_restore_dir.is_dir():
                recon_blob_roots.append(artifact_restore_dir)
                for child in sorted(artifact_restore_dir.iterdir()):
                    if child.is_dir():
                        recon_blob_roots.append(child)
            try:
                erasure_reconciliation = _privacy.reapply_erasure_tombstones(
                    target_dsn,
                    tombstone_log_path=eff_tombstone_log,
                    hmac_key=eff_tombstone_hmac_key,
                    blob_root=recon_blob_roots or None,
                    require_log=eff_require_tombstone_log,
                    reconciled_by="ops-restore",
                )
            except Exception as exc:
                raise OpsError(f"restore refused: erasure tombstone reconciliation failed: {exc}") from exc

        erasure_complete = (
            bool(erasure_reconciliation["reconciled"])
            if erasure_reconciliation is not None
            else (not eff_require_tombstone_log)
        )
        next_step = (
            "Reconcile UNKNOWN side effects and run `aiagent-admin memory-reconcile` before `aiagent-admin adopt-runs`."
            if erasure_complete
            else (
                "Erasure reconciliation has unresolved Legal Hold conflict(s); resolve Legal Holds and run "
                "`aiagent-ops erasure-reconcile` before `aiagent-ops adopt-runs`."
            )
        )
        report = {
            "kind": "ops_restore",
            "backupId": manifest["backupId"],
            "restoreSucceeded": True,
            "quarantined": True,
            "dispatchPaused": True,
            "incarnation": quarantine["incarnation"],
            "quarantineDetails": quarantine,
            "unknownEffectsCount": unknown_cnt,
            "erasureReconciliationComplete": erasure_complete,
            "targetDatabase": redact_dsn(target_dsn),
            "nextStep": next_step,
        }
        if erasure_reconciliation is not None:
            report["erasureReconciliation"] = erasure_reconciliation
        _record_ops_audit(paths, "restore", report)
        assert_secret_free_payload(report)
        return report
    finally:
        if _temp_decrypt_dir is not None:
            _temp_decrypt_dir.cleanup()


# ------------------------------------------------------------------ R2-08 Attestation Renewal, Restart & Update Lifecycle


def attestation_remaining_seconds(path: Path, *, now: datetime | None = None) -> float | None:
    """Return remaining seconds until attestation `expiresAt`, or None if missing/unparseable."""
    data = _read_isolation_attestation(path)
    raw_exp = str(data.get("expiresAt") or "").strip()
    if not raw_exp:
        return None
    try:
        exp_dt = datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=UTC)
    except ValueError:
        return None
    ref_now = now or datetime.now(UTC)
    return (exp_dt - ref_now).total_seconds()


def check_docker_attestation_drift(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    project: str | None = None,
    docker_context: str | None = None,
    expected_deployment_identity: str | None = None,
    target: Path | None = None,
    docker_bin: str | None = None,
    runner: docker_attestation.CommandRunner | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Stage A live drift check comparing current signed `isolation.json` against live Docker runtime state (R3-03)."""
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    prof = eff_state.profile if eff_state is not None else "production"
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))
    eff_ctx = validate_docker_context(
        docker_context if docker_context is not None else (eff_state.dockerContext if eff_state else "default")
    )
    eff_target = target or paths.isolation_file
    eff_deploy_id = (
        expected_deployment_identity.strip()
        if expected_deployment_identity
        else (eff_state.deploymentIdentity if eff_state is not None else "")
    )
    if (
        expected_deployment_identity
        and eff_state is not None
        and expected_deployment_identity.strip() != eff_state.deploymentIdentity
    ):
        return {
            "ok": False,
            "inspectionError": False,
            "driftDetected": True,
            "reasons": ["deployment_identity_mismatch"],
            "bindingVerification": {
                "fieldPresenceVerified": False,
                "liveEnvironmentMatched": False,
                "verificationScope": "live_docker_inspection",
            },
            "composeProject": eff_project,
            "dockerContext": eff_ctx,
            "deploymentIdentity": eff_state.deploymentIdentity,
            "expectedDeploymentIdentity": expected_deployment_identity.strip(),
        }

    builder = DockerCommandBuilder.from_state(
        paths,
        prof,
        project=eff_project,
        docker_context=eff_ctx,
        state=eff_state,
        docker_bin=docker_bin or "docker",
    )
    builder.check_context_conflict(env)
    eff_env = _compose_env_for(paths, prof, state=eff_state)
    if env:
        eff_env.update(env)
    cmd_runner = runner or (lambda c, t: _run_cmd(c, env=eff_env, timeout=t))
    _, verify_key = _resolve_signing_and_verify_keys(paths, eff_env)

    att = _read_isolation_attestation(eff_target)
    if not att:
        return {
            "ok": True,
            "inspectionError": False,
            "driftDetected": True,
            "reasons": ["attestation_missing"],
            "bindingVerification": {
                "fieldPresenceVerified": False,
                "liveEnvironmentMatched": False,
                "verificationScope": "live_docker_inspection",
            },
            "composeProject": eff_project,
            "dockerContext": eff_ctx,
            "deploymentIdentity": eff_deploy_id,
        }

    try:
        live_engine_id = _query_live_engine_id(builder, runner=cmd_runner, strict=True)
        effective_sha, _, _ = docker_attestation.inspect_effective_compose_config(
            eff_project,
            compose_files=builder.compose_files,
            docker_bin=docker_bin,
            docker_context=eff_ctx,
            runner=cmd_runner,
        )
        live_containers, live_internal_nets = docker_attestation.inspect_running_compose_project(
            eff_project,
            compose_files=builder.compose_files,
            docker_bin=docker_bin,
            docker_context=eff_ctx,
            runner=cmd_runner,
        )
    except Exception as exc:
        return {
            "ok": False,
            "inspectionError": True,
            "driftDetected": False,
            "reasons": [f"inspection_failed:{type(exc).__name__}"],
            "error": str(exc),
            "bindingVerification": {
                "fieldPresenceVerified": _attestation_field_presence_verified(att),
                "liveEnvironmentMatched": False,
                "verificationScope": "live_docker_inspection",
            },
            "composeProject": eff_project,
            "dockerContext": eff_ctx,
            "deploymentIdentity": eff_deploy_id,
        }

    required_svcs = (*docker_attestation.CONTROL_SERVICES, *docker_attestation.UNTRUSTED_SERVICES)
    checked_live = [c for c in live_containers if c.service in required_svcs]
    live_by_svc = {c.service: c for c in checked_live}
    live_cids = {svc: c.container_id for svc, c in live_by_svc.items()}
    live_imgs = {svc: c.image_id for svc, c in live_by_svc.items()}
    live_net_sec_sha = docker_attestation.compute_network_security_config_sha256(checked_live, live_internal_nets)
    expected_dep_gen = int(eff_state.deploymentGeneration) if eff_state is not None else None

    extra_val_kwargs = _filter_supported_kwargs(
        docker_attestation.validate_docker_attestation,
        {
            "expected_engine_identity": live_engine_id or None,
            "expected_network_security_config_sha256": live_net_sec_sha or None,
            "expected_deployment_generation": expected_dep_gen,
        },
    )
    ok, val_failures = docker_attestation.validate_docker_attestation(
        att,
        hmac_key=verify_key,
        require_signature=True,
        expected_deployment_identity=eff_deploy_id or None,
        expected_compose_project=eff_project,
        expected_effective_compose_sha256=effective_sha or None,
        expected_phase="full-runtime",
        expected_container_ids=live_cids or None,
        expected_image_digests=live_imgs or None,
        **extra_val_kwargs,
    )
    reasons: list[str] = list(val_failures)

    for svc in required_svcs:
        if svc not in live_by_svc:
            reasons.append(f"missing_live_container:{svc}")

    if str(att.get("dockerContext") or "default") != eff_ctx and "docker_context_mismatch" not in reasons:
        reasons.append("docker_context_mismatch")

    if (
        live_engine_id
        and str(att.get("engineIdentity") or "") != live_engine_id
        and not any("engine_identity" in r for r in reasons)
    ):
        reasons.append("engine_identity_mismatch")

    if (
        live_net_sec_sha
        and str(att.get("networkSecurityConfigSha256") or "") != live_net_sec_sha
        and not any("network_security_config" in r for r in reasons)
    ):
        reasons.append("network_security_config_sha256_mismatch")

    if expected_dep_gen is not None:
        raw_att_gen = att.get("deploymentGeneration")
        att_dep_gen = int(raw_att_gen) if isinstance(raw_att_gen, int) else 1
        if att_dep_gen != expected_dep_gen and not any("deployment_generation" in r for r in reasons):
            reasons.append("deployment_generation_mismatch")

    field_presence_ok = _attestation_field_presence_verified(att)
    drift_detected = (not ok) or bool(reasons)
    return {
        "ok": True,
        "inspectionError": False,
        "driftDetected": drift_detected,
        "reasons": reasons,
        "bindingVerification": {
            "fieldPresenceVerified": field_presence_ok,
            "liveEnvironmentMatched": bool(ok and not reasons),
            "verificationScope": "live_docker_inspection",
            "checks": {
                "containerIdsMatched": not any(
                    r.startswith("container_id_mismatch") or r.startswith("missing_live_container") for r in reasons
                ),
                "imageDigestsMatched": not any(r.startswith("image_digest_mismatch") for r in reasons),
                "networkSecurityConfigMatched": not any("network_security_config" in r for r in reasons),
                "engineIdentityMatched": not any("engine_identity" in r for r in reasons),
                "effectiveComposeSha256Matched": not any("effective_compose_sha256" in r for r in reasons),
            },
        },
        "engineId": live_engine_id,
        "composeProject": eff_project,
        "dockerContext": eff_ctx,
        "deploymentIdentity": eff_deploy_id,
        "deploymentGeneration": expected_dep_gen,
        "effectiveComposeSha256": effective_sha,
        "networkSecurityConfigSha256": live_net_sec_sha,
        "liveContainerCount": len(live_cids),
    }


def renew_docker_attestation(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    project: str | None = None,
    docker_context: str | None = None,
    expected_deployment_identity: str | None = None,
    ttl_seconds: int = docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS,
    min_remaining_seconds: int = 0,
    target: Path | None = None,
    dry_run: bool = False,
    docker_bin: str | None = None,
    runner: docker_attestation.CommandRunner | None = None,
    probe_fn: Callable[..., dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Two-stage attestation renewal: Stage A live drift check (always) + Stage B full-runtime re-attestation (R2-08, R3-03)."""
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    prof = eff_state.profile if eff_state is not None else "production"
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))
    eff_ctx = validate_docker_context(
        docker_context if docker_context is not None else (eff_state.dockerContext if eff_state else "default")
    )
    eff_target = target or paths.isolation_file
    builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, docker_context=eff_ctx, state=eff_state)
    builder.check_context_conflict(env)

    if (
        expected_deployment_identity
        and eff_state is not None
        and expected_deployment_identity.strip() != eff_state.deploymentIdentity
    ):
        return {
            "kind": "ops_attest_renew",
            "ok": False,
            "renewed": False,
            "driftDetected": True,
            "reason": "deployment_identity_mismatch",
            "failures": ["deployment_identity_mismatch"],
            "expectedDeploymentIdentity": expected_deployment_identity.strip(),
            "actualDeploymentIdentity": eff_state.deploymentIdentity,
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
        }

    remaining = attestation_remaining_seconds(eff_target)
    if dry_run:
        return {
            "kind": "ops_attest_renew",
            "ok": True,
            "dryRun": True,
            "renewed": False,
            "wouldRenew": True,
            "remainingSeconds": round(remaining, 1) if remaining is not None else None,
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "composeFiles": [str(p) for p in builder.compose_files],
            "targetPath": str(eff_target),
        }

    with _attestation_lifecycle_lock(paths, blocking=False) as lock_acquired:
        if not lock_acquired:
            return {
                "kind": "ops_attest_renew",
                "ok": True,
                "skipped": True,
                "reason": "lifecycle_operation_in_progress",
                "renewed": False,
                "driftDetected": False,
                "path": str(eff_target),
                "dockerContext": builder.docker_context,
            }
        return _renew_docker_attestation_locked(
            paths=paths,
            eff_state=eff_state,
            prof=prof,
            eff_project=eff_project,
            builder=builder,
            eff_target=eff_target,
            expected_deployment_identity=expected_deployment_identity,
            ttl_seconds=ttl_seconds,
            min_remaining_seconds=min_remaining_seconds,
            remaining=remaining,
            docker_bin=docker_bin,
            runner=runner,
            probe_fn=probe_fn,
            env=env,
        )


def _renew_docker_attestation_locked(
    *,
    paths: DeployPaths,
    eff_state: DeploymentState | None,
    prof: str,
    eff_project: str,
    builder: DockerCommandBuilder,
    eff_target: Path,
    expected_deployment_identity: str | None,
    ttl_seconds: int,
    min_remaining_seconds: int,
    remaining: float | None,
    docker_bin: str | None,
    runner: docker_attestation.CommandRunner | None,
    probe_fn: Callable[..., dict[str, Any]] | None,
    env: dict[str, str] | None,
) -> dict[str, Any]:
    # Stage A: ALWAYS run live drift check when not dry_run (never short-circuit solely on TTL!)
    drift = check_docker_attestation_drift(
        paths,
        state=eff_state,
        project=eff_project,
        docker_context=builder.docker_context,
        expected_deployment_identity=expected_deployment_identity,
        target=eff_target,
        docker_bin=docker_bin,
        runner=runner,
        env=env,
    )

    if not drift.get("ok") or drift.get("inspectionError"):
        sign_key, verify_key = _resolve_signing_and_verify_keys(paths, env)
        failure_info = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=verify_key,
            signing_key=sign_key,
            reason=docker_attestation.AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE,
            failures=drift.get("reasons") or ["inspection_failed"],
            diagnostic_summary=str(drift.get("error") or "live drift inspection failed"),
        )
        out_err = {
            "kind": "ops_attest_renew",
            "ok": False,
            "renewed": False,
            "driftDetected": False,
            "reason": "inspection_failed",
            "error": drift.get("error"),
            "drift": drift,
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
            **failure_info,
        }
        assert_secret_free_payload(out_err)
        return out_err

    if (
        drift.get("ok")
        and not drift.get("driftDetected")
        and min_remaining_seconds > 0
        and remaining is not None
        and remaining >= float(min_remaining_seconds)
    ):
        return {
            "kind": "ops_attest_renew",
            "ok": True,
            "renewed": False,
            "driftDetected": False,
            "reason": "no_drift_and_ttl_sufficient",
            "remainingSeconds": round(remaining, 1),
            "minRemainingSeconds": int(min_remaining_seconds),
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
            "drift": drift,
        }

    # Item 3: When Stage A detects drift, IMMEDIATELY revoke the old attestation BEFORE running Stage B
    # so untrusted execution is rejected throughout Stage B re-verification.
    revoked_before_reattest = False
    pre_revocation: dict[str, Any] | None = None
    if drift.get("driftDetected"):
        sign_key, verify_key = _resolve_signing_and_verify_keys(paths, env)
        drift_reasons = list(drift.get("reasons") or ())
        pre_revocation = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=verify_key,
            signing_key=sign_key,
            reason=docker_attestation.classify_attestation_failures(drift_reasons),
            failures=drift_reasons,
            diagnostic_summary="drift detected during renewal; revoking prior attestation before Stage B",
        )
        revoked_before_reattest = bool(pre_revocation.get("revoked"))
        rev_gen = pre_revocation.get("attestationGeneration")
        if (
            eff_state is not None
            and isinstance(rev_gen, int)
            and not isinstance(rev_gen, bool)
            and rev_gen > int(eff_state.attestationGeneration)
        ):
            eff_state = replace(eff_state, attestationGeneration=rev_gen)
            if paths.effective_deploy_state_file.is_file():
                save_deployment_state(paths.effective_deploy_state_file, eff_state)

    # Stage B: full-runtime re-attestation (drift detected OR low TTL OR invalid attestation)
    eff_env = _compose_env_for(paths, prof, state=eff_state)
    if env:
        eff_env.update(env)
    eff_runner = runner or (lambda c, t: _run_cmd(c, env=eff_env, timeout=t))
    att = run_docker_attest(
        paths,
        project=eff_project,
        compose_files=builder.compose_files,
        target=eff_target,
        phase="full-runtime",
        state=eff_state,
        ttl_seconds=ttl_seconds,
        docker_bin=docker_bin,
        runner=eff_runner,
        probe_fn=probe_fn,
        env=eff_env,
    )
    out: dict[str, Any] = {
        "kind": "ops_attest_renew",
        "ok": bool(att.get("ok")),
        "renewed": bool(att.get("ok")),
        "driftDetected": bool(drift.get("driftDetected")),
        "revokedBeforeReattest": revoked_before_reattest,
        "reason": "drift_detected" if drift.get("driftDetected") else "ttl_below_threshold",
        "previousRemainingSeconds": round(remaining, 1) if remaining is not None else None,
        "drift": drift,
        "attestation": att,
    }
    if pre_revocation is not None:
        out["preRevocation"] = pre_revocation
    if out["ok"]:
        _record_ops_audit(paths, "attest_renew", out)
    assert_secret_free_payload(out)
    return out


def run_drift_check(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    project: str | None = None,
    docker_context: str | None = None,
    expected_deployment_identity: str | None = None,
    ttl_seconds: int = docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS,
    re_attest_on_drift: bool = True,
    target: Path | None = None,
    dry_run: bool = False,
    docker_bin: str | None = None,
    runner: docker_attestation.CommandRunner | None = None,
    probe_fn: Callable[..., dict[str, Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Lightweight high-frequency Stage A drift check with immediate fail-closed revocation on drift."""
    t0 = time.monotonic()
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    prof = eff_state.profile if eff_state is not None else "production"
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))
    eff_ctx = validate_docker_context(
        docker_context if docker_context is not None else (eff_state.dockerContext if eff_state else "default")
    )
    eff_target = target or paths.isolation_file
    builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, docker_context=eff_ctx, state=eff_state)
    builder.check_context_conflict(env)

    if dry_run:
        return {
            "kind": "ops_attest_drift_check",
            "ok": True,
            "dryRun": True,
            "driftDetected": False,
            "revoked": False,
            "renewed": False,
            "reAttestOnDrift": bool(re_attest_on_drift),
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "targetPath": str(eff_target),
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
        }

    with _attestation_lifecycle_lock(paths, blocking=False) as lock_acquired:
        if not lock_acquired:
            return {
                "kind": "ops_attest_drift_check",
                "ok": True,
                "skipped": True,
                "reason": "lifecycle_operation_in_progress",
                "driftDetected": False,
                "revoked": False,
                "renewed": False,
                "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
                "path": str(eff_target),
                "dockerContext": builder.docker_context,
            }
        return _run_drift_check_locked(
            paths=paths,
            t0=t0,
            eff_state=eff_state,
            prof=prof,
            eff_project=eff_project,
            builder=builder,
            eff_target=eff_target,
            expected_deployment_identity=expected_deployment_identity,
            ttl_seconds=ttl_seconds,
            re_attest_on_drift=re_attest_on_drift,
            docker_bin=docker_bin,
            runner=runner,
            probe_fn=probe_fn,
            env=env,
        )


def _run_drift_check_locked(
    *,
    paths: DeployPaths,
    t0: float,
    eff_state: DeploymentState | None,
    prof: str,
    eff_project: str,
    builder: DockerCommandBuilder,
    eff_target: Path,
    expected_deployment_identity: str | None,
    ttl_seconds: int,
    re_attest_on_drift: bool,
    docker_bin: str | None,
    runner: docker_attestation.CommandRunner | None,
    probe_fn: Callable[..., dict[str, Any]] | None,
    env: dict[str, str] | None,
) -> dict[str, Any]:
    drift = check_docker_attestation_drift(
        paths,
        state=eff_state,
        project=eff_project,
        docker_context=builder.docker_context,
        expected_deployment_identity=expected_deployment_identity,
        target=eff_target,
        docker_bin=docker_bin,
        runner=runner,
        env=env,
    )

    if not drift.get("ok") or drift.get("inspectionError"):
        sign_key, verify_key = _resolve_signing_and_verify_keys(paths, env)
        reasons = list(drift.get("reasons") or ["inspection_failed"])
        reason_enum = (
            docker_attestation.AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE
            if drift.get("inspectionError")
            else docker_attestation.classify_attestation_failures(reasons)
        )
        failure_info = docker_attestation.handle_attestation_failure(
            eff_target,
            verify_key=verify_key,
            signing_key=sign_key,
            reason=reason_enum,
            failures=reasons,
            diagnostic_summary=str(drift.get("error") or "lightweight drift check failed"),
        )
        out_err = {
            "kind": "ops_attest_drift_check",
            "ok": False,
            "driftDetected": bool(drift.get("driftDetected")),
            "revoked": bool(failure_info.get("revoked")),
            "renewed": False,
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
            "drift": drift,
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
            **failure_info,
        }
        assert_secret_free_payload(out_err)
        return out_err

    if not drift.get("driftDetected"):
        out_clean = {
            "kind": "ops_attest_drift_check",
            "ok": True,
            "driftDetected": False,
            "revoked": False,
            "renewed": False,
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
            "drift": drift,
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
        }
        assert_secret_free_payload(out_clean)
        return out_clean

    # Drift detected -> IMMEDIATELY revoke old attestation before optional Stage B re-attestation.
    sign_key, verify_key = _resolve_signing_and_verify_keys(paths, env)
    drift_reasons = list(drift.get("reasons") or ())
    revoke_info = docker_attestation.handle_attestation_failure(
        eff_target,
        verify_key=verify_key,
        signing_key=sign_key,
        reason=docker_attestation.classify_attestation_failures(drift_reasons),
        failures=drift_reasons,
        diagnostic_summary="drift detected during lightweight drift check; revoking prior attestation immediately",
    )
    rev_gen = revoke_info.get("attestationGeneration")
    if (
        eff_state is not None
        and isinstance(rev_gen, int)
        and not isinstance(rev_gen, bool)
        and rev_gen > int(eff_state.attestationGeneration)
    ):
        eff_state = replace(eff_state, attestationGeneration=rev_gen)
        if paths.effective_deploy_state_file.is_file():
            save_deployment_state(paths.effective_deploy_state_file, eff_state)

    if not re_attest_on_drift:
        out_rev = {
            "kind": "ops_attest_drift_check",
            "ok": False,
            "driftDetected": True,
            "revoked": bool(revoke_info.get("revoked")),
            "revokedBeforeReattest": bool(revoke_info.get("revoked")),
            "renewed": False,
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
            "drift": drift,
            "revocation": revoke_info,
            "path": str(eff_target),
            "dockerContext": builder.docker_context,
        }
        assert_secret_free_payload(out_rev)
        return out_rev

    eff_env = _compose_env_for(paths, prof, state=eff_state)
    if env:
        eff_env.update(env)
    eff_runner = runner or (lambda c, t: _run_cmd(c, env=eff_env, timeout=t))
    att = run_docker_attest(
        paths,
        project=eff_project,
        compose_files=builder.compose_files,
        target=eff_target,
        phase="full-runtime",
        state=eff_state,
        ttl_seconds=ttl_seconds,
        docker_bin=docker_bin,
        runner=eff_runner,
        probe_fn=probe_fn,
        env=eff_env,
    )
    out_reattest = {
        "kind": "ops_attest_drift_check",
        "ok": bool(att.get("ok")),
        "driftDetected": True,
        "revoked": bool(revoke_info.get("revoked")),
        "revokedBeforeReattest": bool(revoke_info.get("revoked")),
        "renewed": bool(att.get("ok")),
        "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
        "drift": drift,
        "revocation": revoke_info,
        "attestation": att,
        "path": str(eff_target),
        "dockerContext": builder.docker_context,
    }
    if out_reattest["ok"]:
        _record_ops_audit(paths, "attest_drift_check_reattest", out_reattest)
    assert_secret_free_payload(out_reattest)
    return out_reattest


def _renewal_log_path(paths: DeployPaths, project: str) -> Path:
    return (paths.compose_file.parent / f".attest-renew-{project}.log").resolve()


def _drift_log_path(paths: DeployPaths, project: str) -> Path:
    return (paths.compose_file.parent / f".attest-drift-{project}.log").resolve()


def _systemd_user_base_dir(env: dict[str, str] | None = None) -> Path:
    eff_env = env if env is not None else dict(os.environ)
    xdg = eff_env.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg) / "systemd" / "user"
    home_raw = eff_env.get("HOME", "").strip()
    home_dir = Path(home_raw) if home_raw else Path.home()
    return home_dir / ".config" / "systemd" / "user"


def _systemd_user_unit_paths(project: str, env: dict[str, str] | None = None) -> tuple[Path, Path, str]:
    base_dir = _systemd_user_base_dir(env)
    unit_name = f"aiagent-attest-renew-{project}"
    return base_dir / f"{unit_name}.service", base_dir / f"{unit_name}.timer", unit_name


def _systemd_drift_unit_paths(project: str, env: dict[str, str] | None = None) -> tuple[Path, Path, str]:
    base_dir = _systemd_user_base_dir(env)
    unit_name = f"aiagent-attest-drift-{project}"
    return base_dir / f"{unit_name}.service", base_dir / f"{unit_name}.timer", unit_name


def _cron_marker_for(project: str) -> str:
    return f"# aiagent-attest-renew:{project}"


def _cron_drift_marker_for(project: str) -> str:
    return f"# aiagent-attest-drift:{project}"


def _build_locked_renew_command(
    paths: DeployPaths,
    *,
    project: str,
    docker_context: str,
    deployment_identity: str = "",
    min_remaining_seconds: int = 7200,
) -> tuple[str, str]:
    """Build POSIX and Windows renewal commands locked to repo-root, project, context, identity, and TTL threshold."""
    ops_bin = paths.repo_root / "deploy" / "scripts" / "aiagent-ops"
    ops_py = paths.repo_root / "deploy" / "scripts" / "aiagent-ops.py"

    posix_parts = [
        shlex.quote(str(ops_bin)),
        "attest-renew",
        "--repo-root",
        shlex.quote(str(paths.repo_root)),
        "--project",
        shlex.quote(project),
        "--docker-context",
        shlex.quote(docker_context),
    ]
    if deployment_identity:
        posix_parts.extend(["--expected-deployment-identity", shlex.quote(deployment_identity)])
    posix_parts.extend(["--min-remaining-seconds", str(int(min_remaining_seconds))])
    posix_cmd = " ".join(posix_parts)

    win_parts = [
        f'"{ops_py}"',
        "attest-renew",
        "--repo-root",
        f'"{paths.repo_root}"',
        "--project",
        project,
        "--docker-context",
        docker_context,
    ]
    if deployment_identity:
        win_parts.extend(["--expected-deployment-identity", deployment_identity])
    win_parts.extend(["--min-remaining-seconds", str(int(min_remaining_seconds))])
    win_args = " ".join(win_parts)
    return posix_cmd, win_args


def _build_locked_drift_command(
    paths: DeployPaths,
    *,
    project: str,
    docker_context: str,
    deployment_identity: str = "",
) -> tuple[str, str]:
    """Build POSIX and Windows lightweight drift-check commands locked to repo-root, project, context, and identity."""
    ops_bin = paths.repo_root / "deploy" / "scripts" / "aiagent-ops"
    ops_py = paths.repo_root / "deploy" / "scripts" / "aiagent-ops.py"

    posix_parts = [
        shlex.quote(str(ops_bin)),
        "attest-drift-check",
        "--repo-root",
        shlex.quote(str(paths.repo_root)),
        "--project",
        shlex.quote(project),
        "--docker-context",
        shlex.quote(docker_context),
    ]
    if deployment_identity:
        posix_parts.extend(["--expected-deployment-identity", shlex.quote(deployment_identity)])
    posix_cmd = " ".join(posix_parts)

    win_parts = [
        f'"{ops_py}"',
        "attest-drift-check",
        "--repo-root",
        f'"{paths.repo_root}"',
        "--project",
        project,
        "--docker-context",
        docker_context,
    ]
    if deployment_identity:
        win_parts.extend(["--expected-deployment-identity", deployment_identity])
    win_args = " ".join(win_parts)
    return posix_cmd, win_args


def _drift_cron_expr(drift_interval_minutes: int) -> str:
    if drift_interval_minutes == 1:
        return "* * * * *"
    if drift_interval_minutes == 60:
        return "0 * * * *"
    return f"*/{int(drift_interval_minutes)} * * * *"


def generate_renewal_schedule(
    paths: DeployPaths,
    *,
    fmt: str = "auto",
    interval_hours: int = 6,
    drift_interval_minutes: int = 1,
    min_remaining_seconds: int = 7200,
    state: DeploymentState | None = None,
    project: str | None = None,
    docker_context: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Generate lightweight host-side attestation renewal + fast drift-check schedule snippets (R2-08, R3-03).

    Separates high-frequency lightweight drift detection (~1 min) from full attestation renewal (~6h).
    Never adds a daemon and never grants the AI agent Docker permissions.
    """
    if fmt not in ("auto", "systemd", "cron", "windows", "all"):
        raise OpsError(f"invalid schedule format {fmt!r}; expected auto, systemd, cron, windows, or all")
    if interval_hours < 1 or interval_hours > 24:
        raise OpsError("interval_hours must be between 1 and 24")
    if drift_interval_minutes < 1 or drift_interval_minutes > 60:
        raise OpsError("drift_interval_minutes must be between 1 and 60")

    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))
    eff_ctx = validate_docker_context(
        docker_context if docker_context is not None else (eff_state.dockerContext if eff_state else "default")
    )
    eff_deploy_id = eff_state.deploymentIdentity if eff_state is not None else ""
    log_path = _renewal_log_path(paths, eff_project)
    drift_log_path = _drift_log_path(paths, eff_project)
    service_path, timer_path, unit_name = _systemd_user_unit_paths(eff_project, env=env)
    drift_service_path, drift_timer_path, drift_unit_name = _systemd_drift_unit_paths(eff_project, env=env)
    cron_marker = _cron_marker_for(eff_project)
    drift_cron_marker = _cron_drift_marker_for(eff_project)

    renew_cmd, win_args = _build_locked_renew_command(
        paths,
        project=eff_project,
        docker_context=eff_ctx,
        deployment_identity=eff_deploy_id,
        min_remaining_seconds=min_remaining_seconds,
    )
    drift_cmd, drift_win_args = _build_locked_drift_command(
        paths,
        project=eff_project,
        docker_context=eff_ctx,
        deployment_identity=eff_deploy_id,
    )

    systemd_service = (
        "[Unit]\n"
        f"Description=Renew aiagent-md Docker isolation attestation ({eff_project})\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"WorkingDirectory={paths.repo_root}\n"
        f"ExecStart={renew_cmd}\n"
    )
    systemd_timer = (
        "[Unit]\n"
        f"Description=Periodic aiagent-md Docker isolation attestation renewal ({eff_project})\n\n"
        "[Timer]\n"
        "OnBootSec=10min\n"
        f"OnUnitActiveSec={int(interval_hours)}h\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    drift_systemd_service = (
        "[Unit]\n"
        f"Description=Lightweight drift check for aiagent-md Docker isolation attestation ({eff_project})\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"WorkingDirectory={paths.repo_root}\n"
        f"ExecStart={drift_cmd}\n"
    )
    drift_systemd_timer = (
        "[Unit]\n"
        f"Description=High-frequency aiagent-md Docker attestation drift check ({eff_project})\n\n"
        "[Timer]\n"
        "OnBootSec=1min\n"
        f"OnUnitActiveSec={int(drift_interval_minutes)}min\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    cron_line = (
        f"0 */{int(interval_hours)} * * * cd {shlex.quote(str(paths.repo_root))} && "
        f"{renew_cmd} >> {shlex.quote(str(log_path))} 2>&1 {cron_marker}"
    )
    drift_cron_line = (
        f"{_drift_cron_expr(int(drift_interval_minutes))} cd {shlex.quote(str(paths.repo_root))} && "
        f"{drift_cmd} >> {shlex.quote(str(drift_log_path))} 2>&1 {drift_cron_marker}"
    )
    task_name = f"AIAgentAttestationRenew-{eff_project}"
    drift_task_name = f"AIAgentAttestationDrift-{eff_project}"
    windows_ps = (
        "$action = New-ScheduledTaskAction -Execute 'python' "
        f"-Argument '{win_args}' "
        f"-WorkingDirectory '{paths.repo_root}'; "
        "$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) "
        f"-RepetitionInterval (New-TimeSpan -Hours {int(interval_hours)}); "
        f"Register-ScheduledTask -TaskName '{task_name}' -Action $action -Trigger $trigger -Force"
    )
    drift_windows_ps = (
        "$action = New-ScheduledTaskAction -Execute 'python' "
        f"-Argument '{drift_win_args}' "
        f"-WorkingDirectory '{paths.repo_root}'; "
        "$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) "
        f"-RepetitionInterval (New-TimeSpan -Minutes {int(drift_interval_minutes)}); "
        f"Register-ScheduledTask -TaskName '{drift_task_name}' -Action $action -Trigger $trigger -Force"
    )

    resolved_fmt = fmt
    if fmt == "auto":
        resolved_fmt = "windows" if platform.system().lower() == "windows" else "all"

    snippets: dict[str, Any] = {}
    if resolved_fmt in ("systemd", "all"):
        snippets["systemd"] = {
            "unitName": unit_name,
            "servicePath": str(service_path),
            "timerPath": str(timer_path),
            "serviceUnit": systemd_service,
            "timerUnit": systemd_timer,
            "driftUnitName": drift_unit_name,
            "driftServicePath": str(drift_service_path),
            "driftTimerPath": str(drift_timer_path),
            "driftServiceUnit": drift_systemd_service,
            "driftTimerUnit": drift_systemd_timer,
            "drift": {
                "unitName": drift_unit_name,
                "servicePath": str(drift_service_path),
                "timerPath": str(drift_timer_path),
                "serviceUnit": drift_systemd_service,
                "timerUnit": drift_systemd_timer,
            },
        }
    if resolved_fmt in ("cron", "all"):
        snippets["cron"] = {
            "entry": cron_line,
            "marker": cron_marker,
            "logPath": str(log_path),
            "driftEntry": drift_cron_line,
            "driftMarker": drift_cron_marker,
            "driftLogPath": str(drift_log_path),
            "drift": {
                "entry": drift_cron_line,
                "marker": drift_cron_marker,
                "logPath": str(drift_log_path),
            },
        }
    if resolved_fmt in ("windows", "all"):
        snippets["windows"] = {
            "taskName": task_name,
            "powershell": windows_ps,
            "driftTaskName": drift_task_name,
            "driftPowershell": drift_windows_ps,
            "drift": {
                "taskName": drift_task_name,
                "powershell": drift_windows_ps,
            },
        }

    out = {
        "kind": "ops_renew_schedule",
        "ok": True,
        "format": fmt,
        "project": eff_project,
        "dockerContext": eff_ctx,
        "deploymentIdentity": eff_deploy_id,
        "intervalHours": int(interval_hours),
        "driftIntervalMinutes": int(drift_interval_minutes),
        "minRemainingSeconds": int(min_remaining_seconds),
        "logPath": str(log_path),
        "driftLogPath": str(drift_log_path),
        "agentDockerAccessGranted": False,
        "snippets": snippets,
    }
    assert_secret_free_payload(out)
    return out


def _detect_renewal_backend(
    fmt: str,
    *,
    exec_cmd: Callable[[list[str], dict[str, str] | None, int], subprocess.CompletedProcess[str]],
    env: dict[str, str],
    use_host_which: bool,
) -> str:
    if fmt == "systemd":
        return "systemd-user"
    if fmt == "cron":
        return "crontab"
    if fmt == "windows":
        return "windows-task-scheduler"
    if platform.system().lower() == "windows":
        return "windows-task-scheduler"
    if not use_host_which or shutil.which("systemctl"):
        res = exec_cmd(["systemctl", "--user", "show-environment"], env, 10)
        if res.returncode == 0 and "=" in res.stdout:
            return "systemd-user"
    if not use_host_which or shutil.which("crontab"):
        return "crontab"
    return "none"


def _read_user_crontab(
    exec_cmd: Callable[[list[str], dict[str, str] | None, int], subprocess.CompletedProcess[str]],
    env: dict[str, str],
) -> tuple[bool, list[str], str]:
    res = exec_cmd(["crontab", "-l"], env, 15)
    if res.returncode == 0:
        return True, res.stdout.splitlines(), ""
    err = (res.stderr or res.stdout or "").strip()
    if "no crontab" in err.lower():
        return True, [], ""
    return False, [], err or f"crontab -l exited {res.returncode}"


def _write_user_crontab(
    lines: list[str],
    exec_cmd: Callable[[list[str], dict[str, str] | None, int], subprocess.CompletedProcess[str]],
    env: dict[str, str],
) -> tuple[bool, str]:
    payload = ("\n".join(lines).rstrip("\n") + "\n") if any(line.strip() for line in lines) else ""
    fd, tmp_name = tempfile.mkstemp(prefix=".aiagent-crontab-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
        res = exec_cmd(["crontab", str(tmp_path)], env, 15)
        if res.returncode != 0:
            return False, (res.stderr or res.stdout or f"crontab exited {res.returncode}").strip()
        return True, ""
    finally:
        tmp_path.unlink(missing_ok=True)


def install_renewal_schedule(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    fmt: str = "auto",
    interval_hours: int = 6,
    drift_interval_minutes: int = 1,
    min_remaining_seconds: int = 7200,
    project: str | None = None,
    docker_context: str | None = None,
    dry_run: bool = False,
    runner: BootstrapRunner | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Install host-side automatic attestation renewal + drift-check schedules (`systemd --user` preferred, `crontab` fallback)."""
    if fmt not in ("auto", "systemd", "cron", "windows"):
        raise OpsError(f"invalid install schedule format {fmt!r}; expected auto, systemd, cron, or windows")
    if interval_hours < 1 or interval_hours > 24:
        raise OpsError("interval_hours must be between 1 and 24")
    if drift_interval_minutes < 1 or drift_interval_minutes > 60:
        raise OpsError("drift_interval_minutes must be between 1 and 60")

    eff_env = dict(os.environ if env is None else env)
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))
    eff_ctx = validate_docker_context(
        docker_context if docker_context is not None else (eff_state.dockerContext if eff_state else "default")
    )

    def exec_cmd(
        cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 30
    ) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(cmd, cmd_env, timeout)
        return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

    sched = generate_renewal_schedule(
        paths,
        fmt="all",
        interval_hours=interval_hours,
        drift_interval_minutes=drift_interval_minutes,
        min_remaining_seconds=min_remaining_seconds,
        state=eff_state,
        project=eff_project,
        docker_context=eff_ctx,
        env=eff_env,
    )
    backend = _detect_renewal_backend(fmt, exec_cmd=exec_cmd, env=eff_env, use_host_which=(runner is None))
    log_path = _renewal_log_path(paths, eff_project)
    drift_log_path = _drift_log_path(paths, eff_project)

    if backend == "none":
        return {
            "kind": "ops_renew_schedule_install",
            "ok": False,
            "installed": False,
            "backend": "none",
            "project": eff_project,
            "error": "no supported scheduler (systemd --user or crontab) available",
        }

    if backend == "windows-task-scheduler":
        win_snip = sched["snippets"]["windows"]
        if dry_run:
            return {
                "kind": "ops_renew_schedule_install",
                "ok": True,
                "dryRun": True,
                "installed": False,
                "backend": backend,
                "project": eff_project,
                "taskName": win_snip["taskName"],
                "powershell": win_snip["powershell"],
                "driftTaskName": win_snip["driftTaskName"],
                "driftPowershell": win_snip["driftPowershell"],
                "intervalHours": int(interval_hours),
                "driftIntervalMinutes": int(drift_interval_minutes),
            }
        ps_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell"
        combined_ps = f"{win_snip['powershell']}; {win_snip['driftPowershell']}"
        res = exec_cmd([ps_bin, "-NoProfile", "-Command", combined_ps], eff_env, 30)
        ok = res.returncode == 0
        if ok and eff_state is not None and paths.effective_deploy_state_file.is_file():
            save_deployment_state(
                paths.effective_deploy_state_file,
                replace(
                    eff_state,
                    autoRenewEnabled=True,
                    autoRenewBackend=backend,
                    autoRenewIntervalHours=int(interval_hours),
                ),
            )
        return {
            "kind": "ops_renew_schedule_install",
            "ok": ok,
            "installed": ok,
            "backend": backend,
            "project": eff_project,
            "taskName": win_snip["taskName"],
            "driftTaskName": win_snip["driftTaskName"],
            "intervalHours": int(interval_hours),
            "driftIntervalMinutes": int(drift_interval_minutes),
            "error": None if ok else (res.stderr or res.stdout).strip(),
        }

    if backend == "systemd-user":
        sys_snip = sched["snippets"]["systemd"]
        svc_path = Path(sys_snip["servicePath"])
        tmr_path = Path(sys_snip["timerPath"])
        unit_name = sys_snip["unitName"]
        drift_svc_path = Path(sys_snip["driftServicePath"])
        drift_tmr_path = Path(sys_snip["driftTimerPath"])
        drift_unit_name = sys_snip["driftUnitName"]
        if dry_run:
            return {
                "kind": "ops_renew_schedule_install",
                "ok": True,
                "dryRun": True,
                "installed": False,
                "backend": "systemd-user",
                "project": eff_project,
                "servicePath": str(svc_path),
                "timerPath": str(tmr_path),
                "unitName": unit_name,
                "driftServicePath": str(drift_svc_path),
                "driftTimerPath": str(drift_tmr_path),
                "driftUnitName": drift_unit_name,
                "intervalHours": int(interval_hours),
                "driftIntervalMinutes": int(drift_interval_minutes),
            }
        svc_path.parent.mkdir(parents=True, exist_ok=True)
        svc_path.write_text(sys_snip["serviceUnit"], encoding="utf-8")
        tmr_path.write_text(sys_snip["timerUnit"], encoding="utf-8")
        drift_svc_path.write_text(sys_snip["driftServiceUnit"], encoding="utf-8")
        drift_tmr_path.write_text(sys_snip["driftTimerUnit"], encoding="utf-8")
        r_reload = exec_cmd(["systemctl", "--user", "daemon-reload"], eff_env, 15)
        r_enable = (
            exec_cmd(["systemctl", "--user", "enable", "--now", f"{unit_name}.timer"], eff_env, 15)
            if r_reload.returncode == 0
            else r_reload
        )
        r_enable_drift = (
            exec_cmd(["systemctl", "--user", "enable", "--now", f"{drift_unit_name}.timer"], eff_env, 15)
            if r_reload.returncode == 0 and r_enable.returncode == 0
            else r_enable
        )
        if r_reload.returncode == 0 and r_enable.returncode == 0 and r_enable_drift.returncode == 0:
            if eff_state is not None and paths.effective_deploy_state_file.is_file():
                save_deployment_state(
                    paths.effective_deploy_state_file,
                    replace(
                        eff_state,
                        autoRenewEnabled=True,
                        autoRenewBackend="systemd-user",
                        autoRenewIntervalHours=int(interval_hours),
                    ),
                )
            out = {
                "kind": "ops_renew_schedule_install",
                "ok": True,
                "installed": True,
                "backend": "systemd-user",
                "project": eff_project,
                "unitName": unit_name,
                "servicePath": str(svc_path),
                "timerPath": str(tmr_path),
                "driftUnitName": drift_unit_name,
                "driftServicePath": str(drift_svc_path),
                "driftTimerPath": str(drift_tmr_path),
                "intervalHours": int(interval_hours),
                "driftIntervalMinutes": int(drift_interval_minutes),
                "minRemainingSeconds": int(min_remaining_seconds),
                "logPath": str(log_path),
                "driftLogPath": str(drift_log_path),
            }
            _record_ops_audit(paths, "renew_schedule_install", out)
            assert_secret_free_payload(out)
            return out
        # Cleanup written units on failure; fall back to crontab if fmt == "auto"
        svc_path.unlink(missing_ok=True)
        tmr_path.unlink(missing_ok=True)
        drift_svc_path.unlink(missing_ok=True)
        drift_tmr_path.unlink(missing_ok=True)
        if fmt != "auto":
            return {
                "kind": "ops_renew_schedule_install",
                "ok": False,
                "installed": False,
                "backend": "systemd-user",
                "project": eff_project,
                "error": (r_enable_drift.stderr or r_enable_drift.stdout or "systemctl --user enable failed").strip(),
            }
        backend = "crontab"

    # crontab backend (idempotent: strip existing renewal & drift marker lines before appending -> ZERO duplicates)
    cron_snip = sched["snippets"]["cron"]
    cron_entry = cron_snip["entry"]
    cron_marker = cron_snip["marker"]
    drift_cron_entry = cron_snip["driftEntry"]
    drift_cron_marker = cron_snip["driftMarker"]
    if dry_run:
        return {
            "kind": "ops_renew_schedule_install",
            "ok": True,
            "dryRun": True,
            "installed": False,
            "backend": "crontab",
            "project": eff_project,
            "marker": cron_marker,
            "entry": cron_entry,
            "driftMarker": drift_cron_marker,
            "driftEntry": drift_cron_entry,
            "intervalHours": int(interval_hours),
            "driftIntervalMinutes": int(drift_interval_minutes),
            "logPath": str(log_path),
            "driftLogPath": str(drift_log_path),
        }
    ok_read, existing_lines, read_err = _read_user_crontab(exec_cmd, eff_env)
    if not ok_read:
        return {
            "kind": "ops_renew_schedule_install",
            "ok": False,
            "installed": False,
            "backend": "crontab",
            "project": eff_project,
            "error": read_err,
        }
    filtered_lines = [line for line in existing_lines if (cron_marker not in line and drift_cron_marker not in line)]
    filtered_lines.append(cron_entry)
    filtered_lines.append(drift_cron_entry)
    ok_write, write_err = _write_user_crontab(filtered_lines, exec_cmd, eff_env)
    if not ok_write:
        return {
            "kind": "ops_renew_schedule_install",
            "ok": False,
            "installed": False,
            "backend": "crontab",
            "project": eff_project,
            "error": write_err,
        }
    if eff_state is not None and paths.effective_deploy_state_file.is_file():
        save_deployment_state(
            paths.effective_deploy_state_file,
            replace(
                eff_state,
                autoRenewEnabled=True,
                autoRenewBackend="crontab",
                autoRenewIntervalHours=int(interval_hours),
            ),
        )
    out = {
        "kind": "ops_renew_schedule_install",
        "ok": True,
        "installed": True,
        "backend": "crontab",
        "project": eff_project,
        "marker": cron_marker,
        "entry": cron_entry,
        "driftMarker": drift_cron_marker,
        "driftEntry": drift_cron_entry,
        "intervalHours": int(interval_hours),
        "driftIntervalMinutes": int(drift_interval_minutes),
        "minRemainingSeconds": int(min_remaining_seconds),
        "logPath": str(log_path),
        "driftLogPath": str(drift_log_path),
    }
    _record_ops_audit(paths, "renew_schedule_install", out)
    assert_secret_free_payload(out)
    return out


def uninstall_renewal_schedule(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    fmt: str = "auto",
    project: str | None = None,
    dry_run: bool = False,
    runner: BootstrapRunner | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Uninstall project-scoped attestation renewal & drift-check schedules (`systemd --user` and/or `crontab`)."""
    if fmt not in ("auto", "systemd", "cron", "windows", "all"):
        raise OpsError(f"invalid uninstall schedule format {fmt!r}")
    eff_env = dict(os.environ if env is None else env)
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))

    def exec_cmd(
        cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 30
    ) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(cmd, cmd_env, timeout)
        return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

    svc_path, tmr_path, unit_name = _systemd_user_unit_paths(eff_project, env=eff_env)
    drift_svc_path, drift_tmr_path, drift_unit_name = _systemd_drift_unit_paths(eff_project, env=eff_env)
    cron_marker = _cron_marker_for(eff_project)
    drift_cron_marker = _cron_drift_marker_for(eff_project)
    removed: list[str] = []

    if dry_run:
        return {
            "kind": "ops_renew_schedule_uninstall",
            "ok": True,
            "dryRun": True,
            "project": eff_project,
            "systemdPaths": [str(svc_path), str(tmr_path), str(drift_svc_path), str(drift_tmr_path)],
            "cronMarker": cron_marker,
            "driftCronMarker": drift_cron_marker,
        }

    if fmt in ("auto", "systemd", "all"):
        had_units = svc_path.exists() or tmr_path.exists() or drift_svc_path.exists() or drift_tmr_path.exists()
        if had_units or fmt == "systemd":
            if runner is not None or shutil.which("systemctl"):
                exec_cmd(["systemctl", "--user", "disable", "--now", f"{unit_name}.timer"], eff_env, 15)
                exec_cmd(["systemctl", "--user", "disable", "--now", f"{drift_unit_name}.timer"], eff_env, 15)
            svc_path.unlink(missing_ok=True)
            tmr_path.unlink(missing_ok=True)
            drift_svc_path.unlink(missing_ok=True)
            drift_tmr_path.unlink(missing_ok=True)
            if runner is not None or shutil.which("systemctl"):
                exec_cmd(["systemctl", "--user", "daemon-reload"], eff_env, 15)
            if had_units:
                removed.append("systemd-user")

    if fmt in ("auto", "cron", "all") and (runner is not None or shutil.which("crontab")):
        ok_read, existing_lines, _ = _read_user_crontab(exec_cmd, eff_env)
        if ok_read:
            kept = [line for line in existing_lines if (cron_marker not in line and drift_cron_marker not in line)]
            if len(kept) != len(existing_lines):
                ok_write, write_err = _write_user_crontab(kept, exec_cmd, eff_env)
                if not ok_write:
                    return {
                        "kind": "ops_renew_schedule_uninstall",
                        "ok": False,
                        "project": eff_project,
                        "removed": removed,
                        "error": write_err,
                    }
                removed.append("crontab")

    if eff_state is not None and paths.effective_deploy_state_file.is_file():
        save_deployment_state(
            paths.effective_deploy_state_file,
            replace(eff_state, autoRenewEnabled=False, autoRenewBackend="disabled"),
        )

    out = {
        "kind": "ops_renew_schedule_uninstall",
        "ok": True,
        "project": eff_project,
        "removed": removed,
        "uninstalled": bool(removed),
    }
    _record_ops_audit(paths, "renew_schedule_uninstall", out)
    assert_secret_free_payload(out)
    return out


def renewal_schedule_status(
    paths: DeployPaths,
    *,
    state: DeploymentState | None = None,
    project: str | None = None,
    runner: BootstrapRunner | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Inspect whether project-scoped attestation renewal & drift-check schedules are installed and active."""
    eff_env = dict(os.environ if env is None else env)
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    eff_project = validate_project_name(project or (eff_state.composeProject if eff_state else "aiagent"))

    def exec_cmd(
        cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 15
    ) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(cmd, cmd_env, timeout)
        return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

    svc_path, tmr_path, unit_name = _systemd_user_unit_paths(eff_project, env=eff_env)
    drift_svc_path, drift_tmr_path, drift_unit_name = _systemd_drift_unit_paths(eff_project, env=eff_env)
    cron_marker = _cron_marker_for(eff_project)
    drift_cron_marker = _cron_drift_marker_for(eff_project)
    log_path = _renewal_log_path(paths, eff_project)
    drift_log_path = _drift_log_path(paths, eff_project)

    systemd_installed = svc_path.is_file() and tmr_path.is_file()
    drift_systemd_installed = drift_svc_path.is_file() and drift_tmr_path.is_file()
    systemd_active = False
    drift_systemd_active = False
    if systemd_installed and (runner is not None or shutil.which("systemctl")):
        res = exec_cmd(["systemctl", "--user", "is-active", f"{unit_name}.timer"], eff_env, 10)
        systemd_active = res.returncode == 0 and res.stdout.strip() == "active"
    if drift_systemd_installed and (runner is not None or shutil.which("systemctl")):
        res_d = exec_cmd(["systemctl", "--user", "is-active", f"{drift_unit_name}.timer"], eff_env, 10)
        drift_systemd_active = res_d.returncode == 0 and res_d.stdout.strip() == "active"

    cron_matches: list[str] = []
    drift_cron_matches: list[str] = []
    if runner is not None or shutil.which("crontab"):
        ok_read, existing_lines, _ = _read_user_crontab(exec_cmd, eff_env)
        if ok_read:
            cron_matches = [line for line in existing_lines if cron_marker in line]
            drift_cron_matches = [line for line in existing_lines if drift_cron_marker in line]
    cron_installed = len(cron_matches) > 0
    drift_cron_installed = len(drift_cron_matches) > 0

    backend = (
        "systemd-user"
        if (systemd_installed or drift_systemd_installed)
        else ("crontab" if (cron_installed or drift_cron_installed) else "none")
    )
    out = {
        "kind": "ops_renew_schedule_status",
        "ok": True,
        "installed": bool(systemd_installed or cron_installed),
        "driftInstalled": bool(drift_systemd_installed or drift_cron_installed),
        "backend": backend,
        "project": eff_project,
        "systemd": {
            "installed": systemd_installed,
            "active": systemd_active,
            "unitName": unit_name,
            "servicePath": str(svc_path),
            "timerPath": str(tmr_path),
            "driftInstalled": drift_systemd_installed,
            "driftActive": drift_systemd_active,
            "driftUnitName": drift_unit_name,
            "driftServicePath": str(drift_svc_path),
            "driftTimerPath": str(drift_tmr_path),
        },
        "crontab": {
            "installed": cron_installed,
            "entryCount": len(cron_matches),
            "marker": cron_marker,
            "driftInstalled": drift_cron_installed,
            "driftEntryCount": len(drift_cron_matches),
            "driftMarker": drift_cron_marker,
        },
        "logPath": str(log_path),
        "driftLogPath": str(drift_log_path),
    }
    assert_secret_free_payload(out)
    return out


def restart_services(
    paths: DeployPaths,
    *,
    profile: str | None = None,
    project: str | None = None,
    owner_dsn: str | None = None,
    drain_seconds: int = DEFAULT_DRAIN_SECONDS,
    state: DeploymentState | None = None,
    dry_run: bool = False,
    runner: BootstrapRunner | None = None,
    attest_fn: Callable[..., dict[str, Any]] | None = None,
    readyz_probe_fn: Callable[[str], tuple[int | None, dict[str, Any] | None, str | None]] | None = None,
    readiness_timeout_s: float = 60.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Gracefully stop, start, re-attest live containers, and verify readiness (R2-08)."""
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    prof = resolve_profile(profile if profile is not None else (eff_state.profile if eff_state else "development"))
    eff_project = validate_project_name(
        project if project is not None else (eff_state.composeProject if eff_state else "aiagent")
    )
    builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=eff_state)
    eff_env = builder.build_env(_compose_env_for(paths, prof, state=eff_state, extra_env=env))

    if dry_run:
        return {
            "kind": "ops_restart",
            "ok": True,
            "dryRun": True,
            "profile": prof,
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "resourceProfile": eff_state.resourceProfile if eff_state else None,
            "composeFiles": [str(p) for p in builder.compose_files],
            "renewsAttestation": (eff_state.deploymentMode if eff_state else "docker") == "docker",
        }

    with _attestation_lifecycle_lock(paths, blocking=True):
        if owner_dsn is not None:
            try:
                admin.assert_erasure_reconciliation_complete(owner_dsn)
            except RuntimeError as exc:
                raise OpsError(f"restart refused: {exc}") from exc

        def exec_cmd(
            cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 120
        ) -> subprocess.CompletedProcess[str]:
            if runner is not None:
                return runner(cmd, cmd_env, timeout)
            return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

        stop_res = exec_cmd(builder.compose("stop", "-t", str(drain_seconds)), eff_env, drain_seconds + 60)
        if stop_res.returncode != 0:
            raise OpsError(f"restart stop failed (rc={stop_res.returncode}): {stop_res.stderr.strip()[-400:]}")

        mode = eff_state.deploymentMode if eff_state is not None else "docker"
        if eff_state is not None:
            eff_state = replace(eff_state, deploymentGeneration=int(eff_state.deploymentGeneration) + 1)
            save_deployment_state(paths.effective_deploy_state_file, eff_state)
        if mode == "docker":
            sign_key, verify_key = _resolve_signing_and_verify_keys(paths, eff_env)
            docker_attestation.handle_attestation_failure(
                paths.isolation_file,
                verify_key=verify_key,
                signing_key=sign_key,
                reason=docker_attestation.AttestationFailureReason.CONTAINER_RECREATED,
                diagnostic_summary="containers recreated during restart",
            )
            # Re-establish bootstrap-probe (still denies all untrusted admission) so control services can boot cleanly
            # before upgrading to full-runtime attestation.
            if attest_fn is None:
                probe_up = exec_cmd(builder.compose("up", "-d", "--no-deps", "cell"), eff_env, 120)
                if probe_up.returncode != 0:
                    raise OpsError(
                        f"restart probe cell start failed (rc={probe_up.returncode}): {probe_up.stderr.strip()[-400:]}"
                    )
                probe_att = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="bootstrap-probe",
                    state=eff_state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
                if not probe_att.get("ok"):
                    raise OpsError(
                        f"restart bootstrap-probe attestation failed: {', '.join(probe_att.get('failures') or [])}"
                    )
                if eff_state is not None and isinstance(probe_att.get("attestationGeneration"), int):
                    eff_state = replace(eff_state, attestationGeneration=int(probe_att["attestationGeneration"]))
                if isinstance(probe_att.get("effectiveComposeSha256"), str) and probe_att["effectiveComposeSha256"]:
                    eff_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = probe_att["effectiveComposeSha256"]

        start_res = exec_cmd(builder.compose("up", "-d", "--wait"), eff_env, 240)
        if start_res.returncode != 0:
            raise OpsError(f"restart start failed (rc={start_res.returncode}): {start_res.stderr.strip()[-400:]}")

        att_res: dict[str, Any] | None = None
        if mode == "docker":
            if attest_fn is not None:
                att_res = attest_fn(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="full-runtime",
                    state=eff_state,
                    env=eff_env,
                )
            else:
                att_res = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="full-runtime",
                    state=eff_state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
            if not att_res.get("ok"):
                raise OpsError(
                    f"restart failed (fail-closed): attestation renewal failed: {', '.join(att_res.get('failures') or [])}"
                )
            if eff_state is not None and isinstance(att_res.get("attestationGeneration"), int):
                eff_state = replace(eff_state, attestationGeneration=int(att_res["attestationGeneration"]))

        port = eff_state.port if eff_state is not None else 8080
        ready_url = f"http://127.0.0.1:{int(port)}/readyz"
        readiness = wait_for_readiness(
            ready_url,
            timeout_s=readiness_timeout_s,
            probe_fn=readyz_probe_fn,
            inspect_containers_fn=lambda: inspect_compose_container_health(builder, runner=exec_cmd, env=eff_env),
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        ok = bool(readiness["ready"] or readiness["setupRequired"])
        report = {
            "kind": "ops_restart",
            "ok": ok,
            "state": "READY" if readiness["ready"] else ("SETUP_REQUIRED" if readiness["setupRequired"] else "FAILED"),
            "profile": prof,
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "resourceProfile": eff_state.resourceProfile if eff_state else None,
            "composeFiles": [str(p) for p in builder.compose_files],
            "deploymentGeneration": eff_state.deploymentGeneration if eff_state else None,
            "attestation": att_res,
            "readiness": readiness,
        }
        _record_ops_audit(paths, "restart", report)
        assert_secret_free_payload(report)
        return report


def update_deployment(
    paths: DeployPaths,
    *,
    owner_dsn: str | None = None,
    mode: str = "offline",
    backup_dir: Path | None = None,
    drain_seconds: int = DEFAULT_DRAIN_SECONDS,
    state: DeploymentState | None = None,
    dry_run: bool = False,
    skip_pull: bool = False,
    runner: BootstrapRunner | None = None,
    attest_fn: Callable[..., dict[str, Any]] | None = None,
    upgrade_fn: Callable[..., dict[str, Any]] | None = None,
    backup_fn: Callable[..., dict[str, Any]] | None = None,
    readyz_probe_fn: Callable[[str], tuple[int | None, dict[str, Any] | None, str | None]] | None = None,
    readiness_timeout_s: float = 60.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Operator-controlled update lifecycle with fail-closed schema & attestation verification (R2-08).

    Sequence:
      1. Check deployment metadata & Docker Engine identity
      2. Optional backup (when backup_dir + owner_dsn provided)
      3. Pull & verify image identity (image digests via DockerCommandBuilder)
      4. Graceful drain
      5. Forward-only schema upgrade (fail closed if schema incompatible; NO unsafe auto-rollback)
      6. Invalidate stale attestation & recreate containers
      7. Re-verify live containers & issue fresh full-runtime attestation
      8. Wait for readiness (fail closed on failure)
    """
    eff_state = state if state is not None else load_deployment_state(paths.effective_deploy_state_file)
    prof = eff_state.profile if eff_state is not None else "production"
    eff_project = validate_project_name(eff_state.composeProject if eff_state is not None else "aiagent")
    deploy_mode = eff_state.deploymentMode if eff_state is not None else "docker"
    builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=eff_state)
    eff_env = builder.build_env(_compose_env_for(paths, prof, state=eff_state, extra_env=env))

    if dry_run:
        schema_plan = None
        if owner_dsn:
            upg = upgrade_fn or upgrade
            schema_plan = upg(paths, owner_dsn, mode=mode, dry_run=True)
        return {
            "kind": "ops_update",
            "ok": True,
            "dryRun": True,
            "mode": mode,
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "composeFiles": [str(p) for p in builder.compose_files],
            "deploymentState": eff_state.to_dict() if eff_state else None,
            "schemaPlan": schema_plan,
            "steps": [
                "verify_metadata_and_engine",
                "backup",
                "verify_image_identity",
                "graceful_drain",
                "schema_upgrade_fail_closed",
                "invalidate_attestation_and_recreate",
                "reverify_full_runtime_attestation",
                "wait_for_readiness",
            ],
            "autoRollback": False,
        }

    with _attestation_lifecycle_lock(paths, blocking=True):

        def exec_cmd(
            cmd: list[str], cmd_env: dict[str, str] | None = None, timeout: int = 120
        ) -> subprocess.CompletedProcess[str]:
            if runner is not None:
                return runner(cmd, cmd_env, timeout)
            return _run_cmd(cmd, cwd=paths.repo_root, env=cmd_env, timeout=timeout)

        # 1. Verify Docker Engine identity
        engine_info = verify_docker_engine_identity(
            builder,
            expected_engine_id=eff_state.dockerEngineId if eff_state and eff_state.dockerEngineId else None,
            runner=exec_cmd,
            env=eff_env,
        )

        # 2. Backup (when requested)
        backup_info: dict[str, Any] | None = None
        if backup_dir is not None and owner_dsn is not None:
            bak = backup_fn or backup
            backup_info = bak(paths, owner_dsn, backup_dir)

        # 3. Pull & verify image identity
        if not skip_pull:
            pull_res = exec_cmd(builder.compose("pull"), eff_env, 600)
            if pull_res.returncode != 0:
                raise OpsError(f"update image pull failed: {pull_res.stderr.strip()[-400:]}")
        image_prefix = eff_state.imagePrefix if eff_state else "aiagent"
        image_tag = eff_state.imageTag if eff_state else "dev"
        image_digests: dict[str, str] = {}
        for svc_img in BOOTSTRAP_REQUIRED_IMAGES:
            ref = f"{image_prefix}/{svc_img}:{image_tag}"
            insp = exec_cmd(builder.image_inspect(ref, "--format", "{{.Id}}"), eff_env, 20)
            if insp.returncode != 0:
                raise OpsError(f"update image identity verification failed for {ref}: {insp.stderr.strip()}")
            image_digests[ref] = insp.stdout.strip()

        # 4. Graceful drain
        stop_res = exec_cmd(builder.compose("stop", "-t", str(drain_seconds)), eff_env, drain_seconds + 60)
        if stop_res.returncode != 0:
            raise OpsError(f"update graceful drain failed: {stop_res.stderr.strip()[-400:]}")

        # 5. Forward-only schema upgrade (fail closed if schema incompatible; NO unsafe auto-rollback)
        schema_out: dict[str, Any] | None = None
        if owner_dsn is not None:
            upg = upgrade_fn or upgrade
            schema_out = upg(paths, owner_dsn, mode=mode, dry_run=False)

        # 6. Bump deploymentGeneration, revoke stale attestation (CONTAINER_RECREATED) & recreate containers
        if eff_state is not None:
            eff_state = replace(eff_state, deploymentGeneration=int(eff_state.deploymentGeneration) + 1)
            save_deployment_state(paths.effective_deploy_state_file, eff_state)
        if deploy_mode == "docker":
            sign_key, verify_key = _resolve_signing_and_verify_keys(paths, eff_env)
            docker_attestation.handle_attestation_failure(
                paths.isolation_file,
                verify_key=verify_key,
                signing_key=sign_key,
                reason=docker_attestation.AttestationFailureReason.CONTAINER_RECREATED,
                diagnostic_summary="containers recreated during update",
            )
            if attest_fn is None:
                probe_up = exec_cmd(builder.compose("up", "-d", "--no-deps", "cell"), eff_env, 120)
                if probe_up.returncode != 0:
                    raise OpsError(
                        f"update probe cell start failed (rc={probe_up.returncode}): {probe_up.stderr.strip()[-400:]}"
                    )
                probe_att = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="bootstrap-probe",
                    state=eff_state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
                if not probe_att.get("ok"):
                    raise OpsError(
                        f"update bootstrap-probe attestation failed: {', '.join(probe_att.get('failures') or [])}"
                    )
                if eff_state is not None and isinstance(probe_att.get("attestationGeneration"), int):
                    eff_state = replace(eff_state, attestationGeneration=int(probe_att["attestationGeneration"]))
                if isinstance(probe_att.get("effectiveComposeSha256"), str) and probe_att["effectiveComposeSha256"]:
                    eff_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = probe_att["effectiveComposeSha256"]

        up_res = exec_cmd(builder.compose("up", "-d"), eff_env, 240)
        if up_res.returncode != 0:
            raise OpsError(f"update container recreate failed: {up_res.stderr.strip()[-400:]}")

        # 7. Re-verify live containers & issue fresh full-runtime attestation
        att_res: dict[str, Any] | None = None
        if deploy_mode == "docker":
            if attest_fn is not None:
                att_res = attest_fn(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="full-runtime",
                    state=eff_state,
                    env=eff_env,
                )
            else:
                att_res = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=builder.compose_files,
                    target=paths.isolation_file,
                    phase="full-runtime",
                    state=eff_state,
                    docker_bin="docker" if runner is not None else None,
                    runner=(lambda c, t: exec_cmd(c, eff_env, t)),
                    env=eff_env,
                )
            if not att_res.get("ok"):
                raise OpsError(
                    f"update failed (fail-closed): post-update attestation failed: "
                    f"{', '.join(att_res.get('failures') or [])}"
                )
            if eff_state is not None and isinstance(att_res.get("attestationGeneration"), int):
                eff_state = replace(eff_state, attestationGeneration=int(att_res["attestationGeneration"]))

        # 8. Wait for readiness (fail closed; no unsafe auto-rollback)
        port = eff_state.port if eff_state is not None else 8080
        ready_url = f"http://127.0.0.1:{int(port)}/readyz"
        readiness = wait_for_readiness(
            ready_url,
            timeout_s=readiness_timeout_s,
            probe_fn=readyz_probe_fn,
            inspect_containers_fn=lambda: inspect_compose_container_health(builder, runner=exec_cmd, env=eff_env),
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        ok = bool(readiness["ready"] or readiness["setupRequired"])
        out = {
            "kind": "ops_update",
            "ok": ok,
            "state": "READY" if readiness["ready"] else ("SETUP_REQUIRED" if readiness["setupRequired"] else "FAILED"),
            "mode": mode,
            "project": eff_project,
            "dockerContext": builder.docker_context,
            "engine": engine_info,
            "backup": backup_info,
            "imageDigests": image_digests,
            "schemaUpgrade": schema_out,
            "attestation": att_res,
            "readiness": readiness,
            "autoRollback": False,
            "deploymentState": eff_state.to_dict() if eff_state else None,
        }
        _record_ops_audit(paths, "update", out)
        assert_secret_free_payload(out)
        return out


def _default_repo_root() -> Path:
    here = Path(__file__).resolve()
    for p in here.parents:
        if (p / "deploy" / "compose" / "compose.yaml").is_file():
            return p
    return Path.cwd()


def _resolve_dsn(dsn_file: Path | None, *, required: bool = False) -> str | None:
    if dsn_file is not None:
        try:
            val = dsn_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OpsError(f"cannot read DSN file: {dsn_file}") from exc
        if not val:
            raise OpsError(f"DSN file is empty: {dsn_file}")
        return val
    try:
        sec = config.secret("AIAGENT_MIGRATE_DSN", required=required)
    except config.ConfigError as exc:
        raise OpsError(str(exc)) from exc
    return sec.reveal() if sec is not None else None


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo-root", type=Path, default=argparse.SUPPRESS)
    common.add_argument("--secrets-dir", type=Path, default=argparse.SUPPRESS)
    common.add_argument("--isolation-file", type=Path, default=argparse.SUPPRESS)
    common.add_argument("--dsn-file", type=Path, default=argparse.SUPPRESS)
    common.add_argument("--profile", default=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    ap = argparse.ArgumentParser(prog="aiagent-ops")
    ap.add_argument("--repo-root", type=Path, default=None)
    ap.add_argument("--secrets-dir", type=Path, default=None)
    ap.add_argument("--isolation-file", type=Path, default=None)
    ap.add_argument("--dsn-file", type=Path, default=None)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--json", action="store_true", dest="as_json")

    sub = ap.add_subparsers(dest="cmd", required=True)

    p_doc = sub.add_parser("doctor", parents=[common])
    p_doc.add_argument("--min-disk-gb", type=float, default=2.0)

    sub.add_parser("plan", parents=[common])

    p_inst = sub.add_parser("install", parents=[common])
    p_inst.add_argument("--yes", action="store_true", help="Explicitly acknowledge host/DB changes")
    p_inst.add_argument("--build-web", action="store_true")
    p_inst.add_argument("--build-images", action="store_true")
    p_inst.add_argument("--setup-token-ttl", type=int, default=DEFAULT_SETUP_TOKEN_TTL_SECONDS)
    p_inst.add_argument("--token-out", type=Path, default=None)

    p_boot = sub.add_parser("bootstrap", parents=[common])
    p_boot.add_argument("--mode", choices=list(VALID_DEPLOYMENT_MODES), default=None)
    p_boot.add_argument("--resource-profile", choices=list(VALID_RESOURCE_PROFILES), default=None)
    p_boot.add_argument("--project", default=None)
    p_boot.add_argument("--docker-context", default=None)
    p_boot.add_argument("--image-prefix", default=None)
    p_boot.add_argument("--tag", default=None)
    p_boot.add_argument("--port", type=int, default=None)
    p_boot.add_argument("--build-local", action="store_true")
    p_boot.add_argument("--dry-run", action="store_true")
    p_boot.add_argument("--no-start", action="store_true")
    p_boot.add_argument("--skip-secrets-if-present", action="store_true", default=True)
    p_boot.add_argument("--force-gen-secrets", action="store_true")
    p_boot.add_argument("--allow-switch", action="store_true")
    p_boot.add_argument("--no-auto-renew", action="store_true")
    p_boot.add_argument("--readiness-timeout", type=float, default=60.0)
    p_boot.add_argument("--ingress", choices=list(connectivity_setup.VALID_INGRESS_MODES), default=None)
    p_boot.add_argument("--public-origin", default=None)
    p_boot.add_argument("--interactive", action="store_true")
    p_boot.add_argument("--non-interactive", action="store_true")

    p_conn = sub.add_parser("connectivity", parents=[common])
    p_conn.add_argument("conn_action", choices=["setup", "status", "diagnose", "unpublish", "validate"])
    p_conn.add_argument("--ingress", choices=list(connectivity_setup.VALID_INGRESS_MODES), default=None)
    p_conn.add_argument("--public-origin", default=None)
    p_conn.add_argument("--bind-host", default="127.0.0.1")
    p_conn.add_argument("--trusted-proxy-cidrs", default=None)
    p_conn.add_argument("--edge-trusted-proxy-cidr", default=None)
    p_conn.add_argument("--enable-device-gateway", action="store_true")
    p_conn.add_argument("--disable-device-gateway", action="store_true")
    p_conn.add_argument("--apply", action="store_true")
    p_conn.add_argument("--interactive", action="store_true")
    p_conn.add_argument("--non-interactive", action="store_true")
    p_conn.add_argument("--dry-run", action="store_true")

    p_start = sub.add_parser("start", parents=[common])
    p_start.add_argument("--project", default=None)
    p_start.add_argument("--no-wait", action="store_true")
    p_start.add_argument("--allow-switch", action="store_true")

    p_stop = sub.add_parser("stop", parents=[common])
    p_stop.add_argument("--project", default=None)
    p_stop.add_argument("--drain-seconds", type=int, default=DEFAULT_DRAIN_SECONDS)
    p_stop.add_argument("--allow-switch", action="store_true")

    sub.add_parser("status", parents=[common])

    p_upg = sub.add_parser("upgrade", parents=[common])
    p_upg.add_argument("--mode", choices=["offline", "rolling"], default="offline")
    p_upg.add_argument("--dry-run", action="store_true")

    p_bak = sub.add_parser("backup", parents=[common])
    p_bak.add_argument("--out-dir", type=Path, required=True)
    p_bak.add_argument("--db-format", choices=["auto", "pg_custom", "logical"], default="auto")
    p_bak.add_argument("--artifact-dir", action="append", default=[], metavar="LABEL=PATH")

    p_res = sub.add_parser("restore", parents=[common])
    p_res.add_argument("--backup-dir", type=Path, required=True)
    p_res.add_argument("--target-dsn-file", type=Path, default=None)
    p_res.add_argument("--artifact-restore-dir", type=Path, default=None)
    p_res.add_argument("--ack-isolated-target", action="store_true")
    p_res.add_argument("--tombstone-log-path", type=Path, default=None)
    p_res.add_argument("--tombstone-hmac-key-file", type=Path, default=None)
    p_res.add_argument("--blob-root", type=Path, default=None)

    sub.add_parser("quarantine-restore", parents=[common])
    sub.add_parser("adopt-runs", parents=[common])

    p_et_init = sub.add_parser("erasure-tombstone-init", parents=[common])
    p_et_init.add_argument("--tombstone-log-path", type=Path, default=None)
    p_et_init.add_argument("--tombstone-hmac-key-file", type=Path, default=None)

    p_et_rec = sub.add_parser("erasure-reconcile", parents=[common])
    p_et_rec.add_argument("--tombstone-log-path", type=Path, default=None)
    p_et_rec.add_argument("--tombstone-hmac-key-file", type=Path, default=None)
    p_et_rec.add_argument("--blob-root", type=Path, default=None)

    p_pdoc = sub.add_parser("platform-doctor", parents=[common])
    p_pdoc.add_argument("--port", type=int, default=None)
    p_pdoc.add_argument("--min-disk-gb", type=float, default=4.0)
    p_pdoc.add_argument("--docker-context", default=None)

    p_att = sub.add_parser("docker-attest", parents=[common])
    p_att.add_argument("--project", default=None)
    p_att.add_argument("--phase", choices=list(docker_attestation.VALID_ATTESTATION_PHASES), default="full-runtime")
    p_att.add_argument("--ttl-seconds", type=int, default=docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS)
    p_att.add_argument("--out", type=Path, default=None)
    p_att.add_argument("--dry-run", action="store_true")
    p_att.add_argument("--allow-switch", action="store_true")

    p_ar = sub.add_parser("attest-renew", parents=[common])
    p_ar.add_argument("--project", default=None)
    p_ar.add_argument("--docker-context", default=None)
    p_ar.add_argument("--expected-deployment-identity", default=None)
    p_ar.add_argument("--ttl-seconds", type=int, default=docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS)
    p_ar.add_argument("--min-remaining-seconds", type=int, default=0)
    p_ar.add_argument("--out", type=Path, default=None)
    p_ar.add_argument("--dry-run", action="store_true")

    p_adc = sub.add_parser("attest-drift-check", parents=[common])
    p_adc.add_argument("--project", default=None)
    p_adc.add_argument("--docker-context", default=None)
    p_adc.add_argument("--expected-deployment-identity", default=None)
    p_adc.add_argument("--ttl-seconds", type=int, default=docker_attestation.DEFAULT_ATTESTATION_TTL_SECONDS)
    p_adc.add_argument("--no-re-attest", action="store_true")
    p_adc.add_argument("--out", type=Path, default=None)
    p_adc.add_argument("--dry-run", action="store_true")

    p_rs = sub.add_parser("renew-schedule", parents=[common])
    rs_mode = p_rs.add_mutually_exclusive_group()
    rs_mode.add_argument("--install", action="store_true", dest="sched_install")
    rs_mode.add_argument("--uninstall", action="store_true", dest="sched_uninstall")
    rs_mode.add_argument("--status", action="store_true", dest="sched_status")
    rs_mode.add_argument("--print", action="store_true", dest="print_snippets")
    p_rs.add_argument(
        "--format",
        choices=["auto", "systemd", "cron", "windows", "all"],
        default="auto",
        dest="sched_format",
    )
    p_rs.add_argument("--interval-hours", type=int, default=6)
    p_rs.add_argument("--drift-interval-minutes", type=int, default=1)
    p_rs.add_argument("--min-remaining-seconds", type=int, default=7200)
    p_rs.add_argument("--project", default=None)
    p_rs.add_argument("--docker-context", default=None)
    p_rs.add_argument("--dry-run", action="store_true")

    p_rst = sub.add_parser("restart", parents=[common])
    p_rst.add_argument("--project", default=None)
    p_rst.add_argument("--drain-seconds", type=int, default=DEFAULT_DRAIN_SECONDS)
    p_rst.add_argument("--readiness-timeout", type=float, default=60.0)
    p_rst.add_argument("--dry-run", action="store_true")
    p_rst.add_argument("--allow-switch", action="store_true")

    p_logs = sub.add_parser("logs", parents=[common])
    p_logs.add_argument("--project", default=None)
    p_logs.add_argument("--service", default=None)
    p_logs.add_argument("--tail", type=int, default=100)

    p_upd = sub.add_parser("update", parents=[common])
    p_upd.add_argument("--mode", choices=["offline", "rolling"], default="offline")
    p_upd.add_argument("--backup-dir", type=Path, default=None)
    p_upd.add_argument("--drain-seconds", type=int, default=DEFAULT_DRAIN_SECONDS)
    p_upd.add_argument("--skip-pull", action="store_true")
    p_upd.add_argument("--readiness-timeout", type=float, default=60.0)
    p_upd.add_argument("--dry-run", action="store_true")

    p_rep = sub.add_parser("repair", parents=[common])
    p_rep.add_argument("--dry-run", action="store_true")

    p_uni = sub.add_parser("uninstall", parents=[common])
    p_uni.add_argument("--project", default=None)
    p_uni.add_argument("--confirm", action="store_true")
    p_uni.add_argument("--purge-data", action="store_true")
    p_uni.add_argument("--dry-run", action="store_true")
    p_uni.add_argument("--allow-switch", action="store_true")

    args = ap.parse_args(argv)
    root = args.repo_root or _default_repo_root()
    paths = DeployPaths.from_repo(
        root,
        secrets_dir=args.secrets_dir,
        isolation_file=args.isolation_file,
    )
    try:
        saved_state = load_deployment_state(paths.effective_deploy_state_file)
        allow_switch = bool(getattr(args, "allow_switch", False))
        eff_cfg = resolve_effective_deployment_config(
            saved_state=saved_state,
            cli_profile=args.profile,
            cli_project=getattr(args, "project", None),
            cli_docker_context=getattr(args, "docker_context", None),
            cli_deployment_mode=getattr(args, "mode", None) if args.cmd == "bootstrap" else None,
            cli_resource_profile=getattr(args, "resource_profile", None),
            cli_image_prefix=getattr(args, "image_prefix", None),
            cli_image_tag=getattr(args, "tag", None),
            cli_port=getattr(args, "port", None) if args.cmd == "bootstrap" else None,
            default_profile="production" if args.cmd == "bootstrap" else "development",
            allow_switch=allow_switch,
        )
        prof = eff_cfg["profile"]
        eff_project = eff_cfg["project"]
        dsn = _resolve_dsn(args.dsn_file, required=False)
        out: dict[str, Any]
        exit_code = 0

        if args.cmd == "bootstrap":
            compose_dir = paths.compose_file.parent
            existing_conn = connectivity_setup.load_connectivity_config(compose_dir)
            if not bool(args.dry_run):
                if args.ingress is not None or args.public_origin is not None:
                    mode_val = args.ingress or (existing_conn.ingressMode if existing_conn else "local_only")
                    new_conn = connectivity_setup.ConnectivityConfig(
                        ingressMode=mode_val,
                        externalExposureEnabled=(mode_val != "local_only"),
                        bindHost=existing_conn.bindHost if existing_conn else "127.0.0.1",
                        publicOrigin=args.public_origin
                        if args.public_origin is not None
                        else (existing_conn.publicOrigin if existing_conn else None),
                    )
                    connectivity_setup.save_connectivity_config_with_rollback(compose_dir, new_conn)
                elif (
                    bool(args.interactive)
                    and not bool(args.non_interactive)
                    and sys.stdin.isatty()
                    and existing_conn is None
                ):
                    chosen = connectivity_setup.interactive_connectivity_prompt(existing_conn)
                    connectivity_setup.save_connectivity_config_with_rollback(compose_dir, chosen)
                elif existing_conn is None:
                    connectivity_setup.save_connectivity_config_with_rollback(
                        compose_dir, connectivity_setup.ConnectivityConfig(ingressMode="local_only")
                    )
            out = cold_bootstrap(
                paths,
                deployment_mode=eff_cfg["deploymentMode"],
                resource_profile=eff_cfg["resourceProfile"],
                profile=prof,
                project=eff_project,
                docker_context=eff_cfg["dockerContext"],
                image_prefix=eff_cfg["imagePrefix"],
                image_tag=eff_cfg["imageTag"],
                port=eff_cfg["port"],
                build_local=bool(args.build_local),
                dry_run=bool(args.dry_run),
                no_start=bool(args.no_start),
                skip_secrets_if_present=bool(args.skip_secrets_if_present and not args.force_gen_secrets),
                allow_switch=allow_switch,
                auto_renew=not bool(args.no_auto_renew),
                readiness_timeout_s=float(args.readiness_timeout),
            )
            if not out.get("ok") or out.get("state") in BOOTSTRAP_FAILURE_STATES:
                exit_code = 2
        elif args.cmd == "connectivity":
            compose_dir = paths.compose_file.parent
            existing_conn = connectivity_setup.load_connectivity_config(compose_dir)
            if args.conn_action == "status":
                eff_conn = existing_conn or connectivity_setup.ConnectivityConfig()
                drift = connectivity_setup.detect_connectivity_drift(compose_dir)
                out = {
                    "kind": "ops_connectivity_status",
                    "configured": existing_conn is not None,
                    "config": eff_conn.to_dict(),
                    "composePlan": connectivity_setup.resolve_connectivity_compose_plan(
                        eff_conn, repo_root=paths.repo_root
                    ),
                    "drift": drift,
                }
            elif args.conn_action == "validate":
                cfg = existing_conn or connectivity_setup.ConnectivityConfig()
                if args.ingress is not None:
                    cfg.ingressMode = args.ingress
                if args.public_origin is not None:
                    cfg.publicOrigin = args.public_origin
                if args.edge_trusted_proxy_cidr is not None:
                    cfg.edgeTrustedProxyCidr = args.edge_trusted_proxy_cidr
                validated = connectivity_setup.validate_connectivity_config(cfg)
                out = {
                    "kind": "ops_connectivity_validate",
                    "ok": True,
                    "config": validated.to_dict(),
                    "composePlan": connectivity_setup.resolve_connectivity_compose_plan(
                        validated, repo_root=paths.repo_root
                    ),
                }
            elif args.conn_action == "diagnose":
                target = args.public_origin or (existing_conn.publicOrigin if existing_conn else None)
                port_val = saved_state.port if saved_state else 8080
                out = {
                    "kind": "ops_connectivity_diagnose",
                    **connectivity_setup.run_connectivity_diagnostics(target, local_port=port_val),
                }
                if not out.get("overallOk"):
                    exit_code = 2
            elif args.conn_action == "unpublish":
                if args.dry_run:
                    out = {"kind": "ops_connectivity_unpublish", "dryRun": True, "ingressMode": "local_only"}
                else:
                    apply_cb = (
                        (
                            lambda c: apply_connectivity_lifecycle(
                                paths,
                                c,
                                profile=prof,
                                state=saved_state,
                                project=eff_project,
                                docker_context=eff_cfg["dockerContext"],
                                stop_managed_tunnels=True,
                            )
                        )
                        if bool(args.apply)
                        else None
                    )
                    rollback_cb = (
                        (
                            lambda prev_c: apply_connectivity_lifecycle(
                                paths,
                                prev_c,
                                profile=prof,
                                state=saved_state,
                                project=eff_project,
                                docker_context=eff_cfg["dockerContext"],
                                is_rollback=True,
                            )
                        )
                        if bool(args.apply)
                        else None
                    )
                    out = {
                        "kind": "ops_connectivity_unpublish",
                        **connectivity_setup.unpublish_connectivity(
                            compose_dir,
                            apply_fn=apply_cb,
                            rollback_fn=rollback_cb,
                        ),
                    }
            else:  # setup
                if (
                    bool(args.interactive)
                    and not bool(args.non_interactive)
                    and sys.stdin.isatty()
                    and args.ingress is None
                ):
                    cfg = connectivity_setup.interactive_connectivity_prompt(existing_conn)
                else:
                    mode_val = args.ingress or (existing_conn.ingressMode if existing_conn else "local_only")
                    cidrs_val = (
                        [c.strip() for c in args.trusted_proxy_cidrs.split(",") if c.strip()]
                        if args.trusted_proxy_cidrs is not None
                        else (
                            existing_conn.trustedProxyCidrs
                            if existing_conn
                            else connectivity_setup.ConnectivityConfig().trustedProxyCidrs
                        )
                    )
                    if bool(args.enable_device_gateway):
                        dg_enabled = True
                    elif bool(args.disable_device_gateway):
                        dg_enabled = False
                    else:
                        dg_enabled = existing_conn.deviceGatewayEnabled if existing_conn else False
                    mode_changed = existing_conn is not None and mode_val != existing_conn.ingressMode
                    eff_edge_cidr = (
                        args.edge_trusted_proxy_cidr
                        if args.edge_trusted_proxy_cidr is not None
                        else (None if mode_changed else (existing_conn.edgeTrustedProxyCidr if existing_conn else None))
                    )
                    cfg = connectivity_setup.ConnectivityConfig(
                        ingressMode=mode_val,
                        externalExposureEnabled=(mode_val != "local_only"),
                        bindHost=args.bind_host,
                        publicOrigin=args.public_origin
                        if args.public_origin is not None
                        else (existing_conn.publicOrigin if existing_conn else None),
                        trustedProxyCidrs=cidrs_val,
                        edgeTrustedProxyCidr=eff_edge_cidr,
                        deviceGatewayEnabled=dg_enabled,
                    )
                if args.dry_run:
                    validated = connectivity_setup.validate_connectivity_config(cfg)
                    out = {
                        "kind": "ops_connectivity_setup",
                        "dryRun": True,
                        "config": validated.to_dict(),
                        "composePlan": connectivity_setup.resolve_connectivity_compose_plan(
                            validated, repo_root=paths.repo_root
                        ),
                    }
                else:
                    apply_cb = (
                        (
                            lambda c: apply_connectivity_lifecycle(
                                paths,
                                c,
                                profile=prof,
                                state=saved_state,
                                project=eff_project,
                                docker_context=eff_cfg["dockerContext"],
                            )
                        )
                        if bool(args.apply)
                        else None
                    )
                    rollback_cb = (
                        (
                            lambda prev_c: apply_connectivity_lifecycle(
                                paths,
                                prev_c,
                                profile=prof,
                                state=saved_state,
                                project=eff_project,
                                docker_context=eff_cfg["dockerContext"],
                                is_rollback=True,
                            )
                        )
                        if bool(args.apply)
                        else None
                    )
                    out = {
                        "kind": "ops_connectivity_setup",
                        **connectivity_setup.save_connectivity_config_with_rollback(
                            compose_dir,
                            cfg,
                            apply_fn=apply_cb,
                            rollback_fn=rollback_cb,
                        ),
                    }
        elif args.cmd == "doctor":
            out = doctor(paths, profile=prof, owner_dsn=dsn, min_disk_bytes=int(args.min_disk_gb * (1024**3)))
            if saved_state is not None:
                out["deploymentState"] = saved_state.to_dict()
            if not out["ok"]:
                exit_code = 2
        elif args.cmd == "plan":
            out = plan(paths, profile=prof, owner_dsn=dsn)
            if saved_state is not None:
                out["deploymentState"] = saved_state.to_dict()
        elif args.cmd == "install":
            ack = bool(args.yes)
            if not ack and sys.stdin.isatty():
                reply = input(f"Proceed with install for profile '{prof}'? [yes/NO]: ").strip().lower()
                ack = reply == "yes"
            out = install(
                paths,
                profile=prof,
                ack=ack,
                owner_dsn=dsn,
                build_web=bool(args.build_web),
                build_images=bool(args.build_images),
                setup_token_ttl_seconds=args.setup_token_ttl,
                token_out_file=args.token_out,
            )
        elif args.cmd == "start":
            out = start_services(
                paths,
                profile=prof,
                project=eff_project,
                owner_dsn=dsn,
                wait=not args.no_wait,
                state=saved_state,
            )
        elif args.cmd == "stop":
            out = stop_services(
                paths,
                profile=prof,
                project=eff_project,
                drain_seconds=args.drain_seconds,
                state=saved_state,
            )
        elif args.cmd == "status":
            out = status(paths, profile=prof, owner_dsn=dsn)
            if saved_state is not None:
                out["deploymentState"] = saved_state.to_dict()
        elif args.cmd == "upgrade":
            req_dsn = dsn or _resolve_dsn(args.dsn_file, required=True)
            assert req_dsn is not None
            out = upgrade(paths, req_dsn, mode=args.mode, dry_run=bool(args.dry_run))
        elif args.cmd == "backup":
            req_dsn = dsn or _resolve_dsn(args.dsn_file, required=True)
            assert req_dsn is not None
            art_map: dict[str, Path] = {}
            for spec in args.artifact_dir:
                if "=" not in spec:
                    raise OpsError(f"invalid --artifact-dir {spec!r}; expected LABEL=PATH")
                lbl, pstr = spec.split("=", 1)
                art_map[lbl.strip()] = Path(pstr.strip())
            out = backup(paths, req_dsn, args.out_dir, artifact_dirs=art_map, db_format=args.db_format)
            if saved_state is not None:
                out["deploymentIdentity"] = saved_state.deploymentIdentity
        elif args.cmd == "restore":
            target_dsn = _resolve_dsn(args.target_dsn_file or args.dsn_file, required=True)
            assert target_dsn is not None
            tomb_key: str | None = None
            if args.tombstone_hmac_key_file is not None:
                tomb_key = args.tombstone_hmac_key_file.read_text(encoding="utf-8").strip()
            out = restore(
                paths,
                args.backup_dir,
                target_dsn=target_dsn,
                artifact_restore_dir=args.artifact_restore_dir,
                ack_isolated_target=bool(args.ack_isolated_target),
                tombstone_log_path=args.tombstone_log_path,
                tombstone_hmac_key=tomb_key,
                blob_root=args.blob_root,
            )
        elif args.cmd == "quarantine-restore":
            req_dsn = dsn or _resolve_dsn(args.dsn_file, required=True)
            assert req_dsn is not None
            out = {"kind": "ops_quarantine_restore", **admin.quarantine_after_restore(req_dsn)}
        elif args.cmd == "adopt-runs":
            req_dsn = dsn or _resolve_dsn(args.dsn_file, required=True)
            assert req_dsn is not None
            try:
                adopted = admin.adopt_runs_after_restore(req_dsn)
            except RuntimeError as exc:
                raise OpsError(f"adopt-runs refused: {exc}") from exc
            out = {"kind": "ops_adopt_runs", "adoptedRuns": adopted, "dispatchPaused": False}
        elif args.cmd == "erasure-tombstone-init":
            from . import privacy as _privacy

            eff_log = args.tombstone_log_path or _privacy._resolve_tombstone_log_path()
            if eff_log is None:
                raise OpsError("erasure-tombstone-init requires --tombstone-log-path or AIAGENT_ERASURE_TOMBSTONE_LOG")
            tomb_key = None
            if args.tombstone_hmac_key_file is not None:
                tomb_key = args.tombstone_hmac_key_file.read_text(encoding="utf-8").strip()
            try:
                init_res = _privacy.ErasureTombstoneLog(eff_log, hmac_key=tomb_key).initialize()
            except _privacy.PrivacyError as exc:
                raise OpsError(f"erasure-tombstone-init failed: {exc.message}") from exc
            out = {"kind": "ops_erasure_tombstone_init", **init_res}
        elif args.cmd == "erasure-reconcile":
            from . import privacy as _privacy

            req_dsn = dsn or _resolve_dsn(args.dsn_file, required=True)
            assert req_dsn is not None
            tomb_key = None
            if args.tombstone_hmac_key_file is not None:
                tomb_key = args.tombstone_hmac_key_file.read_text(encoding="utf-8").strip()
            is_prod_cli = resolve_profile() == "production"
            try:
                rec = _privacy.reapply_erasure_tombstones(
                    req_dsn,
                    tombstone_log_path=args.tombstone_log_path,
                    hmac_key=tomb_key,
                    blob_root=args.blob_root,
                    require_log=(
                        is_prod_cli
                        or args.tombstone_log_path is not None
                        or bool(os.environ.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip())
                    ),
                    reconciled_by=os.environ.get("AIAGENT_OPERATOR", "ops-reconcile"),
                )
            except _privacy.PrivacyError as exc:
                raise OpsError(f"erasure-reconcile failed: {exc.message}") from exc
            out = {"kind": "ops_erasure_reconcile", **rec}
            if not rec.get("reconciled"):
                exit_code = 2
        elif args.cmd == "platform-doctor":
            eff_port = args.port if args.port is not None else (saved_state.port if saved_state else 8080)
            out = platform_doctor.run_platform_doctor(
                secrets_dir=paths.secrets_dir,
                port=eff_port,
                min_disk_gib=args.min_disk_gb,
                docker_context=eff_cfg["dockerContext"],
            )
            if out["overallStatus"] in ("UNSUPPORTED", "BLOCKED_BY_ENVIRONMENT"):
                exit_code = 2
        elif args.cmd == "docker-attest":
            if args.dry_run:
                out = {
                    "kind": "ops_docker_attest",
                    "dryRun": True,
                    "phase": args.phase,
                    "project": eff_project,
                    "dockerContext": eff_cfg["dockerContext"],
                    "composeFiles": [str(p) for p in _compose_files_for(paths, prof, state=saved_state)],
                    "targetPath": str(args.out or paths.isolation_file),
                }
            else:
                out = run_docker_attest(
                    paths,
                    project=eff_project,
                    compose_files=_compose_files_for(paths, prof, state=saved_state),
                    target=args.out or paths.isolation_file,
                    phase=args.phase,
                    state=saved_state,
                    ttl_seconds=args.ttl_seconds,
                )
                if not out.get("ok"):
                    exit_code = 2
        elif args.cmd == "attest-renew":
            out = renew_docker_attestation(
                paths,
                state=saved_state,
                project=eff_project,
                docker_context=eff_cfg["dockerContext"],
                expected_deployment_identity=args.expected_deployment_identity,
                ttl_seconds=args.ttl_seconds,
                min_remaining_seconds=args.min_remaining_seconds,
                target=args.out,
                dry_run=bool(args.dry_run),
            )
            if not out.get("ok"):
                exit_code = 2
        elif args.cmd == "attest-drift-check":
            out = run_drift_check(
                paths,
                state=saved_state,
                project=eff_project,
                docker_context=eff_cfg["dockerContext"],
                expected_deployment_identity=args.expected_deployment_identity,
                ttl_seconds=args.ttl_seconds,
                re_attest_on_drift=not bool(args.no_re_attest),
                target=args.out,
                dry_run=bool(args.dry_run),
            )
            if not out.get("ok"):
                exit_code = 2
        elif args.cmd == "renew-schedule":
            if args.sched_install:
                out = install_renewal_schedule(
                    paths,
                    state=saved_state,
                    fmt=args.sched_format if args.sched_format != "all" else "auto",
                    interval_hours=args.interval_hours,
                    drift_interval_minutes=args.drift_interval_minutes,
                    min_remaining_seconds=args.min_remaining_seconds,
                    project=eff_project,
                    docker_context=eff_cfg["dockerContext"],
                    dry_run=bool(args.dry_run),
                )
                if not out.get("ok"):
                    exit_code = 2
            elif args.sched_uninstall:
                out = uninstall_renewal_schedule(
                    paths,
                    state=saved_state,
                    fmt=args.sched_format,
                    project=eff_project,
                    dry_run=bool(args.dry_run),
                )
                if not out.get("ok"):
                    exit_code = 2
            elif args.sched_status:
                out = renewal_schedule_status(
                    paths,
                    state=saved_state,
                    project=eff_project,
                )
            else:
                out = generate_renewal_schedule(
                    paths,
                    fmt=args.sched_format,
                    interval_hours=args.interval_hours,
                    drift_interval_minutes=args.drift_interval_minutes,
                    min_remaining_seconds=args.min_remaining_seconds,
                    state=saved_state,
                    project=eff_project,
                    docker_context=eff_cfg["dockerContext"],
                )
                if args.print_snippets and not args.as_json:
                    snippets = out["snippets"]
                    if "systemd" in snippets:
                        print("# --- " + snippets["systemd"]["servicePath"] + " ---")
                        print(snippets["systemd"]["serviceUnit"])
                        print("# --- " + snippets["systemd"]["timerPath"] + " ---")
                        print(snippets["systemd"]["timerUnit"])
                        print("# --- " + snippets["systemd"]["driftServicePath"] + " ---")
                        print(snippets["systemd"]["driftServiceUnit"])
                        print("# --- " + snippets["systemd"]["driftTimerPath"] + " ---")
                        print(snippets["systemd"]["driftTimerUnit"])
                    if "cron" in snippets:
                        print("# --- crontab ---")
                        print(snippets["cron"]["entry"])
                        print(snippets["cron"]["driftEntry"])
                    if "windows" in snippets:
                        print("# --- PowerShell Scheduled Task ---")
                        print(snippets["windows"]["powershell"])
                        print(snippets["windows"]["driftPowershell"])
                    return 0
        elif args.cmd == "restart":
            out = restart_services(
                paths,
                profile=prof,
                project=eff_project,
                owner_dsn=dsn,
                drain_seconds=args.drain_seconds,
                state=saved_state,
                dry_run=bool(args.dry_run),
                readiness_timeout_s=float(args.readiness_timeout),
            )
            if not out.get("ok"):
                exit_code = 2
        elif args.cmd == "logs":
            builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=saved_state)
            log_env = builder.build_env(_compose_env_for(paths, prof, state=saved_state))
            cmd = builder.compose("logs", f"--tail={args.tail}")
            if args.service:
                cmd.append(args.service)
            res = _run_cmd(cmd, env=log_env, timeout=30)
            redacted = _SENSITIVE_DSN_RE.sub("postgresql://<redacted>@", res.stdout[-8000:])
            for marker in _SECRET_SUBSTRINGS:
                redacted = redacted.replace(marker, "<redacted>")
            out = {
                "kind": "ops_logs",
                "returncode": res.returncode,
                "project": eff_project,
                "dockerContext": builder.docker_context,
                "output": redacted,
            }
            if res.returncode != 0:
                exit_code = 2
        elif args.cmd == "update":
            out = update_deployment(
                paths,
                owner_dsn=dsn,
                mode=args.mode,
                backup_dir=args.backup_dir,
                drain_seconds=args.drain_seconds,
                state=saved_state,
                dry_run=bool(args.dry_run),
                skip_pull=bool(args.skip_pull),
                readiness_timeout_s=float(args.readiness_timeout),
            )
            if not out.get("ok"):
                exit_code = 2
        elif args.cmd == "repair":
            pdoc = platform_doctor.run_platform_doctor(
                secrets_dir=paths.secrets_dir,
                port=saved_state.port if saved_state else 8080,
                docker_context=eff_cfg["dockerContext"],
            )
            renew_info: dict[str, Any] | None = None
            if not args.dry_run and (saved_state is None or saved_state.deploymentMode == "docker"):
                renew_info = renew_docker_attestation(
                    paths,
                    state=saved_state,
                    project=eff_project,
                    docker_context=eff_cfg["dockerContext"],
                    expected_deployment_identity=saved_state.deploymentIdentity if saved_state else None,
                )
                if not renew_info.get("ok"):
                    exit_code = 2
            out = {
                "kind": "ops_repair",
                "dryRun": bool(args.dry_run),
                "platformStatus": pdoc["overallStatus"],
                "deploymentState": saved_state.to_dict() if saved_state else None,
                "attestationRenewal": renew_info,
                "remediations": [c["remediation"] for c in pdoc["checks"] if c.get("remediation")],
            }
        else:  # uninstall
            if not args.confirm and not args.dry_run:
                raise OpsError("uninstall requires --confirm (or --dry-run) to protect existing data")
            builder = DockerCommandBuilder.from_state(paths, prof, project=eff_project, state=saved_state)
            uni_env = builder.build_env(_compose_env_for(paths, prof, state=saved_state))
            out = {
                "kind": "ops_uninstall",
                "dryRun": bool(args.dry_run),
                "profile": prof,
                "project": eff_project,
                "dockerContext": builder.docker_context,
                "composeFiles": [str(p) for p in builder.compose_files],
                "purgeData": bool(args.purge_data),
                "dataProtected": not bool(args.purge_data),
            }
            if not args.dry_run:
                verify_docker_engine_identity(
                    builder,
                    expected_engine_id=saved_state.dockerEngineId
                    if saved_state and saved_state.dockerEngineId
                    else None,
                    env=uni_env,
                )
                try:
                    out["renewalSchedule"] = uninstall_renewal_schedule(
                        paths,
                        state=saved_state,
                        fmt="auto",
                        project=eff_project,
                        env=uni_env,
                    )
                except Exception as exc:
                    out["renewalSchedule"] = {"ok": False, "error": str(exc)}
                if saved_state is None or saved_state.deploymentMode == "docker":
                    sign_key, verify_key = _resolve_signing_and_verify_keys(paths, uni_env)
                    out["attestationRevocation"] = docker_attestation.handle_attestation_failure(
                        paths.isolation_file,
                        verify_key=verify_key,
                        signing_key=sign_key,
                        reason=docker_attestation.AttestationFailureReason.CONTAINER_RECREATED,
                        diagnostic_summary="deployment uninstalled via aiagent-ops uninstall",
                    )
                down_args = ["down", "-v"] if args.purge_data else ["down"]
                cmd = builder.compose(*down_args)
                res = _run_cmd(cmd, env=uni_env, timeout=60)
                out["returncode"] = res.returncode
                if res.returncode != 0:
                    exit_code = 2

        # Print one-time setup token separately to stdout without persisting to audit log.
        one_time = out.pop("_oneTimeSetupToken", None)
        if args.as_json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        if one_time:
            print(f"ONE-TIME SETUP TOKEN (shown once, short-lived): {one_time}")
        return exit_code
    except OpsError as exc:
        print(f"ops error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
