#!/usr/bin/env python3
"""Real User-Facing Installer & Operator Lifecycle E2E Harness (Campaign R2-05).

Tests the actual user-facing installation and operator lifecycle path in a clean,
isolated temporary copy of the repository (zero existing data, secrets, or
attestation, running as a non-root user):

1. Verify clean isolated repo state (no secrets, no isolation.json, no deploy state).
2. Run `deploy/scripts/install.sh` (pointing to pre-built local `TAG=ci` images
   with `AIAGENT_PROFILE=production`; first `--no-start` to bootstrap secrets +
   signed isolation attestation, populate local test fixture `anthropic_api_key`,
   then full `install.sh` to start PG16, Schema 62 migrations, and services).
3. Verify secret generation, cold bootstrap isolation attestation, PG16 init,
   Schema 62 migrations, production service startup, and `/healthz` + `/readyz`.
4. Verify Owner registration, authenticated API call (plus task creation),
   Sandbox execution (`tool-gateway -> cell`), and Browser execution (`preview.debug`
   with `cgroupEnforced=True`).
5. Re-run `deploy/scripts/install.sh` idempotently and verify existing secrets
   (SHA-256 byte-for-byte) and DB data are preserved unchanged.
6. Run `deploy/scripts/aiagent-ops stop`, `start`, and `restart` and verify
   `/readyz` and DB data persistence after restart.
7. Clean teardown (`docker compose down -v --remove-orphans` + temp repo removal).

HONESTY GUARANTEE:
Every emitted report explicitly declares:
- `"providerMode": "local_test_fixture_key_only"`
- `"liveExternalProviderVerified": false`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROVIDER_MODE = "local_test_fixture_key_only"
LIVE_EXTERNAL_PROVIDER_VERIFIED = False
_MIGRATION_PREFIX_RE = re.compile(r"^(\d+)_.*\.up\.sql$")


def discover_expected_schema_version(repo_root: Path | None = None, *, fallback: int = 1) -> int:
    """Dynamically discover the highest migration integer in `backend/migrations/*.up.sql` (R3-05)."""
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    mig_dir = root / "backend" / "migrations"
    if not mig_dir.is_dir():
        return fallback
    versions: list[int] = []
    for entry in mig_dir.iterdir():
        if not entry.is_file():
            continue
        m = _MIGRATION_PREFIX_RE.match(entry.name)
        if m:
            versions.append(int(m.group(1)))
    return max(versions) if versions else fallback


EXPECTED_SCHEMA_VERSION = discover_expected_schema_version()

REQUIRED_BINDING_ENV_VARS: tuple[str, ...] = (
    "AIAGENT_DEPLOYMENT_IDENTITY",
    "AIAGENT_COMPOSE_PROJECT",
    "AIAGENT_ENGINE_IDENTITY",
    "AIAGENT_EFFECTIVE_COMPOSE_SHA256",
)

CLEAN_STATE_FORBIDDEN_PATHS: tuple[str, ...] = (
    "deploy/compose/secrets",
    "deploy/compose/attestation",
    "deploy/compose/isolation.json",
    "deploy/compose/egress.json",
    "deploy/compose/.aiagent-deploy.json",
    "deploy/compose/.aiagent-bootstrap.json",
)

INSTALLER_STEP_MANIFEST: tuple[tuple[int, str], ...] = (
    (1, "verify_clean_isolated_repo"),
    (2, "run_user_facing_installer"),
    (3, "verify_bootstrap_schema_and_health"),
    (4, "verify_owner_api_sandbox_browser"),
    (5, "verify_idempotent_installer_rerun"),
    (6, "verify_ops_lifecycle_stop_start_restart"),
    (7, "clean_teardown"),
)


@dataclass
class InstallerStepResult:
    step: int
    name: str
    status: str  # "PASS" | "FAIL"
    duration_s: float
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "name": self.name,
            "status": self.status,
            "durationS": round(self.duration_s, 4),
            "evidence": self.evidence,
        }


# ---------------------------------------------------------------------------
# Pure-Python invariant validators & report builders (unit-testable)
# ---------------------------------------------------------------------------


def verify_clean_repo_state(repo_dir: Path) -> dict[str, Any]:
    """Assert an isolated repo copy has zero pre-existing secrets, attestation, or deploy state."""
    found: list[str] = []
    for rel in CLEAN_STATE_FORBIDDEN_PATHS:
        target = repo_dir / rel
        if target.exists():
            found.append(rel)
    if found:
        raise ValueError(f"isolated repo is NOT clean; pre-existing paths found: {', '.join(found)}")
    return {
        "cleanStateVerified": True,
        "checkedPaths": list(CLEAN_STATE_FORBIDDEN_PATHS),
        "preExistingFound": [],
    }


def hash_secrets_directory(secrets_dir: Path, *, use_sudo: bool = False) -> dict[str, str]:
    """Compute SHA-256 digests of every regular file inside `secrets_dir` (never returning secret values)."""
    if not secrets_dir.is_dir():
        raise ValueError(f"secrets directory does not exist: {secrets_dir}")
    digests: dict[str, str] = {}
    for entry in sorted(secrets_dir.iterdir()):
        if not entry.is_file():
            continue
        if use_sudo:
            proc = subprocess.run(  # noqa: S603
                ["sudo", "sha256sum", str(entry)],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"failed hashing secret {entry.name}: {proc.stderr.strip()}")
            digests[entry.name] = proc.stdout.strip().split()[0]
        else:
            digests[entry.name] = hashlib.sha256(entry.read_bytes()).hexdigest()
    return digests


def verify_secret_hashes_unchanged(before: dict[str, str], after: dict[str, str]) -> dict[str, Any]:
    """Verify idempotent installer re-run preserved all existing secret files byte-for-byte."""
    if not before:
        raise ValueError("before secret hash map must not be empty")
    missing = sorted(set(before.keys()) - set(after.keys()))
    changed = sorted(k for k in before if k in after and before[k] != after[k])
    added = sorted(set(after.keys()) - set(before.keys()))
    if missing or changed:
        raise ValueError(f"secrets mutated across idempotent rerun: missing={missing}, changed={changed}")
    return {
        "secretsPreservedCount": len(before),
        "addedSecrets": added,
        "changedSecrets": [],
        "missingSecrets": [],
        "idempotent": True,
    }


def build_installer_e2e_report(
    *,
    steps: list[InstallerStepResult],
    profile: str,
    image_prefix: str,
    tag: str,
    project: str,
    started_at: str,
    finished_at: str,
    duration_s: float,
) -> dict[str, Any]:
    """Build the canonical R2-05 User-Facing Installer E2E JSON report."""
    passed = sum(1 for s in steps if s.status == "PASS")
    failed = sum(1 for s in steps if s.status != "PASS")
    all_present = [s.step for s in steps] == [n for n, _ in INSTALLER_STEP_MANIFEST]
    return {
        "schemaVersion": "1.0",
        "campaign": "R2-05",
        "installerEntrypoint": "deploy/scripts/install.sh",
        "opsEntrypoint": "deploy/scripts/aiagent-ops",
        "startedAt": started_at,
        "finishedAt": finished_at,
        "durationS": round(duration_s, 4),
        "profile": profile,
        "imagePrefix": image_prefix,
        "tag": tag,
        "project": project,
        "providerMode": PROVIDER_MODE,
        "liveExternalProviderVerified": LIVE_EXTERNAL_PROVIDER_VERIFIED,
        "ok": failed == 0 and all_present,
        "passedCount": passed,
        "failedCount": failed,
        "steps": [s.to_dict() for s in steps],
    }


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = 15.0,
) -> tuple[int, bytes]:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"unsupported URL scheme: {url!r}")
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read()


def _wait_for_readyz(base_url: str, *, timeout_s: float = 120.0) -> tuple[int, dict[str, Any]]:
    deadline = time.monotonic() + timeout_s
    last_code = 0
    last_body = b""
    while time.monotonic() < deadline:
        try:
            code, body = _http_request(f"{base_url}/readyz", timeout_s=5.0)
            last_code, last_body = code, body
            if code == 200:
                data = json.loads(body.decode("utf-8"))
                if data.get("ready") is True:
                    return code, data
        except Exception:
            pass
        time.sleep(1.5)
    raise RuntimeError(f"/readyz did not become ready (last={last_code}): {last_body.decode('utf-8', 'replace')[:300]}")


# ---------------------------------------------------------------------------
# Live User-Facing Installer E2E Harness
# ---------------------------------------------------------------------------


class UserFacingInstallerE2EHarness:
    """Runs all 7 R2-05 checks against `deploy/scripts/install.sh` + `deploy/scripts/aiagent-ops`."""

    def __init__(
        self,
        *,
        repo_root: Path,
        profile: str = "core-2g",
        image_prefix: str = "aiagent",
        tag: str = "ci",
        port: int = 18081,
        project: str | None = None,
        docker_bin: str | None = None,
        keep_on_failure: bool = False,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.profile = profile
        self.image_prefix = image_prefix
        self.tag = tag
        self.port = port
        self.project = project or f"aiagent-r2inst-{secrets.token_hex(4)}"
        self.docker_bin = docker_bin or shutil.which("docker") or "docker"
        self.keep_on_failure = keep_on_failure

        self.workdir: Path | None = None
        self.bearer_token: str | None = None
        self.task_id: str | None = None
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._deployment_identity: str | None = None
        self._engine_identity: str | None = None
        self._effective_compose_sha: str | None = None

    def _query_engine_identity(self) -> str:
        if self._engine_identity:
            return self._engine_identity
        proc = self._run([self.docker_bin, "info", "--format", "{{.ID}}"], timeout_s=15)
        if proc.returncode == 0 and proc.stdout.strip():
            self._engine_identity = proc.stdout.strip().splitlines()[0].strip()
        else:
            self._engine_identity = "installer-local-engine"
        return self._engine_identity

    def _sync_binding_metadata_from_workdir(self) -> None:
        """Load deploymentIdentity, engineIdentity, and effectiveComposeSha256 from installer state/attestation."""
        if self.workdir is None:
            return
        compose_dir = self.workdir / "deploy" / "compose"
        deploy_state_path = compose_dir / ".aiagent-deploy.json"
        if deploy_state_path.is_file():
            try:
                state = json.loads(deploy_state_path.read_text(encoding="utf-8"))
                if isinstance(state, dict):
                    dep_id = str(state.get("deploymentIdentity") or "").strip()
                    if dep_id:
                        self._deployment_identity = dep_id
                    eng_id = str(state.get("dockerEngineId") or "").strip()
                    if eng_id:
                        self._engine_identity = eng_id
            except ValueError:
                pass
        for cand in (compose_dir / "attestation" / "isolation.json", compose_dir / "isolation.json"):
            if cand.is_file():
                try:
                    att = json.loads(cand.read_text(encoding="utf-8"))
                    if isinstance(att, dict):
                        dep_id = str(att.get("deploymentIdentity") or "").strip()
                        if dep_id:
                            self._deployment_identity = dep_id
                        eng_id = str(att.get("engineIdentity") or "").strip()
                        if eng_id:
                            self._engine_identity = eng_id
                        sha = str(att.get("effectiveComposeSha256") or "").strip()
                        if sha:
                            self._effective_compose_sha = sha
                        break
                except ValueError:
                    pass

    def _base_env(self) -> dict[str, str]:
        self._sync_binding_metadata_from_workdir()
        env = dict(os.environ)
        att_host_dir = str(self.workdir / "deploy" / "compose" / "attestation") if self.workdir is not None else ""
        env.update(
            {
                "AIAGENT_PROFILE": "production",
                "AIAGENT_DEPLOYMENT_MODE": "docker",
                "AIAGENT_RESOURCE_PROFILE": self.profile,
                "AIAGENT_IMAGE_PREFIX": self.image_prefix,
                "TAG": self.tag,
                "AIAGENT_PORT": str(self.port),
                "AIAGENT_BIND_HOST": "127.0.0.1",
                "AIAGENT_DEPLOYMENT_IDENTITY": self._deployment_identity or f"inst-{self.project}",
                "AIAGENT_COMPOSE_PROJECT": self.project,
                "AIAGENT_ENGINE_IDENTITY": self._engine_identity or "",
                "AIAGENT_EFFECTIVE_COMPOSE_SHA256": self._effective_compose_sha or "",
                "AIAGENT_ATTESTATION_HOST_DIR": att_host_dir,
            }
        )
        return env

    def _run(
        self,
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout_s: int = 240,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )

    def _dc(self, *args: str, timeout_s: int = 180) -> subprocess.CompletedProcess[str]:
        assert self.workdir is not None
        compose_dir = self.workdir / "deploy" / "compose"
        cmd = [
            self.docker_bin,
            "compose",
            "-p",
            self.project,
            "-f",
            str(compose_dir / "compose.yaml"),
            "-f",
            str(compose_dir / f"compose.{self.profile}.yaml"),
            *args,
        ]
        return self._run(cmd, cwd=compose_dir, env=self._base_env(), timeout_s=timeout_s)

    def _install_cmd(self, *extra_args: str) -> list[str]:
        assert self.workdir is not None
        return [
            "sh",
            str(self.workdir / "deploy" / "scripts" / "install.sh"),
            "--profile",
            self.profile,
            "--port",
            str(self.port),
            "--project",
            self.project,
            "--image-prefix",
            self.image_prefix,
            "--tag",
            self.tag,
            *extra_args,
        ]

    # ------------------------------------------------------------------ Steps 1..7

    def step_01_verify_clean_isolated_repo(self) -> dict[str, Any]:
        tmp = Path(tempfile.mkdtemp(prefix="aiagent-r2-installer-e2e-"))
        os.chmod(tmp, 0o755)  # noqa: S103
        self.workdir = tmp

        # Copy deploy/ and backend/packages + backend/migrations (excluding any pre-existing secrets/state).
        shutil.copytree(
            self.repo_root / "deploy",
            tmp / "deploy",
            ignore=shutil.ignore_patterns(
                "secrets",
                "attestation",
                "isolation.json",
                "egress.json",
                ".aiagent-deploy.json",
                ".aiagent-bootstrap.json",
                ".ops-audit.jsonl",
            ),
        )
        (tmp / "backend").mkdir(parents=True, exist_ok=True)
        shutil.copytree(self.repo_root / "backend" / "packages", tmp / "backend" / "packages")
        if (self.repo_root / "backend" / "migrations").is_dir():
            shutil.copytree(self.repo_root / "backend" / "migrations", tmp / "backend" / "migrations")
        # Symlink existing backend/.venv so aiagent-ops uses the locked workspace dependencies.
        src_venv = self.repo_root / "backend" / ".venv"
        if src_venv.is_dir():
            os.symlink(src_venv, tmp / "backend" / ".venv")

        clean_evidence = verify_clean_repo_state(tmp)
        clean_evidence["workdir"] = str(tmp)
        clean_evidence["runningUid"] = os.geteuid() if hasattr(os, "geteuid") else None
        return clean_evidence

    def step_02_run_user_facing_installer(self) -> dict[str, Any]:
        assert self.workdir is not None
        env = self._base_env()

        # Phase A: Cold bootstrap with --no-start so install.sh generates secrets & signed isolation.json.
        no_start_proc = self._run(self._install_cmd("--no-start"), cwd=self.workdir, env=env, timeout_s=240)
        if no_start_proc.returncode != 0:
            raise RuntimeError(
                f"install.sh --no-start failed (rc={no_start_proc.returncode}): "
                f"{no_start_proc.stderr.strip()[-500:]}\n{no_start_proc.stdout.strip()[-500:]}"
            )

        # Populate local test fixture anthropic_api_key (required non-empty for production model-gateway).
        secrets_dir = self.workdir / "deploy" / "compose" / "secrets"
        anth_path = secrets_dir / "anthropic_api_key"
        anth_key = f"sk-ant-r2-installer-fixture-{secrets.token_hex(16)}"
        # Preserve the owner and least-privilege POSIX ACLs set by gen-secrets.sh
        # so both the non-root operator (aiagent-ops) and container services can read it.
        if anth_path.exists() and not os.access(anth_path, os.W_OK) and os.name == "posix" and os.geteuid() == 0:
            os.chmod(anth_path, 0o640)
            anth_path.write_text(anth_key, encoding="utf-8")
            os.chmod(anth_path, 0o440)
        else:
            anth_path.write_text(anth_key, encoding="utf-8")

        # Phase B: Run full user-facing install.sh (preserves secrets, runs PG16 + Schema 62 + control services).
        full_proc = self._run(self._install_cmd(), cwd=self.workdir, env=env, timeout_s=360)
        if full_proc.returncode != 0:
            raise RuntimeError(
                f"install.sh full bootstrap failed (rc={full_proc.returncode}): "
                f"{full_proc.stderr.strip()[-500:]}\n{full_proc.stdout.strip()[-500:]}"
            )

        self._sync_binding_metadata_from_workdir()
        compose_dir = self.workdir / "deploy" / "compose"
        return {
            "noStartRc": no_start_proc.returncode,
            "fullInstallRc": full_proc.returncode,
            "deployStateExists": (compose_dir / ".aiagent-deploy.json").is_file(),
            "attestationDirIsolationJsonExists": (compose_dir / "attestation" / "isolation.json").is_file(),
            "isolationJsonExists": (compose_dir / "isolation.json").is_file(),
        }

    def step_03_verify_bootstrap_schema_and_health(self) -> dict[str, Any]:
        assert self.workdir is not None
        compose_dir = self.workdir / "deploy" / "compose"
        att_dir_iso = compose_dir / "attestation" / "isolation.json"
        if not att_dir_iso.is_file():
            raise RuntimeError("attestation/isolation.json was not created by install.sh")
        iso_data = json.loads(att_dir_iso.read_text(encoding="utf-8"))
        if not iso_data.get("signature"):
            raise RuntimeError("attestation/isolation.json is missing cryptographic signature")
        self._sync_binding_metadata_from_workdir()

        # Verify running production `api` container received all 4 mandatory binding env vars.
        env_proc = self._dc(
            "exec",
            "-T",
            "api",
            "python",
            "-c",
            (
                "import json, os; "
                "keys = ('AIAGENT_DEPLOYMENT_IDENTITY', 'AIAGENT_COMPOSE_PROJECT', "
                "'AIAGENT_ENGINE_IDENTITY', 'AIAGENT_EFFECTIVE_COMPOSE_SHA256'); "
                "print(json.dumps({k: os.environ.get(k, '') for k in keys}))"
            ),
            timeout_s=20,
        )
        if env_proc.returncode != 0:
            raise RuntimeError(f"failed inspecting api binding env vars: {env_proc.stderr.strip()}")
        api_binding_env = json.loads(env_proc.stdout.strip().splitlines()[-1])
        missing_bindings = [k for k in REQUIRED_BINDING_ENV_VARS if not str(api_binding_env.get(k) or "").strip()]
        if missing_bindings:
            raise RuntimeError(f"api container missing mandatory binding env vars: {', '.join(missing_bindings)}")

        # Verify PostgreSQL 16 + Schema 62
        ver = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            "SHOW server_version;",
            timeout_s=30,
        )
        if ver.returncode != 0 or not ver.stdout.strip().startswith("16."):
            raise RuntimeError(f"expected PostgreSQL 16.x, got {ver.stdout.strip()!r} ({ver.stderr.strip()})")

        mig = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            "SELECT COALESCE(MAX(version), 0) FROM aiagent_meta.schema_migrations;",
            timeout_s=30,
        )
        expected_ver = discover_expected_schema_version(self.workdir or self.repo_root)
        if mig.returncode != 0 or int(mig.stdout.strip()) != expected_ver:
            raise RuntimeError(f"expected schema version {expected_ver}, got {mig.stdout.strip()!r}")

        # Verify /healthz and /readyz return HTTP 200
        h_code, h_body = _http_request(f"{self.base_url}/healthz")
        if h_code != 200:
            raise RuntimeError(f"/healthz returned HTTP {h_code}: {h_body.decode('utf-8', 'replace')}")
        r_code, r_json = _wait_for_readyz(self.base_url, timeout_s=120.0)

        return {
            "postgresVersion": ver.stdout.strip(),
            "schemaVersion": int(mig.stdout.strip()),
            "isolationSigned": True,
            "attestationDirVerified": True,
            "bindingEnvVarsVerified": True,
            "healthzStatus": h_code,
            "readyzStatus": r_code,
            "readyz": r_json,
        }

    def step_04_verify_owner_api_sandbox_browser(self) -> dict[str, Any]:
        # 4a. Unauthenticated /v1/tasks must return 401
        unauth_code, _ = _http_request(f"{self.base_url}/v1/tasks")
        if unauth_code != 401:
            raise RuntimeError(f"unauthenticated GET /v1/tasks returned {unauth_code}, expected 401")

        # 4b. Provision Owner/Tenant via migrate container
        prov = self._dc(
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "python",
            "migrate",
            "-m",
            "aiagent_core.admin",
            "tenant",
            timeout_s=60,
        )
        if prov.returncode != 0:
            raise RuntimeError(f"admin tenant failed: {prov.stderr.strip()}")
        token_line = next((ln for ln in prov.stdout.splitlines() if ln.startswith("token=")), "")
        if not token_line:
            raise RuntimeError("admin tenant did not emit token=")
        token = token_line.split("=", 1)[1].split()[0].strip()
        self.bearer_token = token

        auth_headers = {"Authorization": f"Bearer {token}"}
        tasks_code, _ = _http_request(f"{self.base_url}/v1/tasks", headers=auth_headers)
        if tasks_code != 200:
            raise RuntimeError(f"authenticated GET /v1/tasks returned {tasks_code}")

        # Create a persisted task to validate idempotency & restart persistence in Steps 5 and 6.
        t_code, t_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers={**auth_headers, "Content-Type": "application/json"},
            body=json.dumps({"schemaVersion": "1.0", "goal": "R2-05 installer persistence check"}).encode("utf-8"),
        )
        if t_code not in (200, 201):
            diag = ""
            if t_code == 503:
                try:
                    d_proc = self._dc(
                        "exec",
                        "-T",
                        "api",
                        "python",
                        "-c",
                        (
                            "import json, os; from aiagent_core import config; "
                            "dec = config.check_untrusted_admission_allowed('diag'); "
                            "print(json.dumps({'decision': dec.to_audit_record(), "
                            "'path': config.resolve_attestation_file_path(), "
                            "'expectedComposeSha': os.environ.get('AIAGENT_EFFECTIVE_COMPOSE_SHA256', ''), "
                            "'expectedEngineId': os.environ.get('AIAGENT_ENGINE_IDENTITY', ''), "
                            "'expectedDeployId': os.environ.get('AIAGENT_DEPLOYMENT_IDENTITY', ''), "
                            "'expectedProject': os.environ.get('AIAGENT_COMPOSE_PROJECT', '')}))"
                        ),
                        timeout_s=20,
                    )
                    if d_proc.returncode == 0:
                        diag = f" | api_diag={d_proc.stdout.strip()}"
                except Exception:
                    pass
            raise RuntimeError(f"POST /v1/tasks returned {t_code}: {t_body.decode('utf-8', 'replace')}{diag}")
        self.task_id = str(json.loads(t_body.decode("utf-8"))["taskId"])

        # 4c. Real Sandbox execution inside cell
        sb_script = (
            "import asyncio, json, os, secrets, time\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain import uuid7\n"
            "from aiagent_sandbox.grant import Grant, sign\n"
            "gk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_GRANT_KEY_FILE']).read_text().strip())\n"
            "rk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_RPC_KEY_FILE']).read_text().strip())\n"
            "ep = os.environ['AIAGENT_SANDBOX_ENDPOINT']\n"
            "argv = ('python', '-c', 'import json, os; print(json.dumps({\"uid\": os.getuid(), \"ok\": True}))')\n"
            "g = Grant(\n"
            "  grant_id=f'grt-{secrets.token_hex(8)}',\n"
            "  tenant_id=uuid7(), task_id=uuid7(), run_id=uuid7(), intent_id=uuid7(),\n"
            "  lease_epoch=1, argv=argv, cwd='.',\n"
            "  wall_ms=15000, memory_bytes=256*1024*1024, expires=int(time.time())+60,\n"
            "  attempt_id=f'att-{secrets.token_hex(6)}', attempt_binding_version=1,\n"
            ")\n"
            "signed = sign(gk, g)\n"
            "async def run():\n"
            "  cli = RpcClient(ep, 'tool_gateway', rk, timeout_s=30.0)\n"
            "  return await cli.call('exec.run', {'grant': signed, 'argv': list(argv), 'cwdRelative': '.'})\n"
            "print(json.dumps(asyncio.run(run())))\n"
        )
        sb_proc = self._dc("exec", "-T", "tool-gateway", "python", "-c", sb_script, timeout_s=60)
        if sb_proc.returncode != 0:
            raise RuntimeError(f"sandbox exec.run failed: {sb_proc.stderr.strip()}")
        sb_res = json.loads(sb_proc.stdout.strip().splitlines()[-1])
        sb_inner = json.loads(sb_res["stdout"].strip().splitlines()[-1])
        if sb_res.get("exitCode") != 0 or sb_inner.get("uid") not in (10002, 65534):
            raise RuntimeError(f"sandbox invariant failed: {sb_res}")

        # 4d. Real Browser execution inside cell with cgroup v2
        sock_path = f"/var/lib/aiagent/cells/prv-r2inst-{secrets.token_hex(4)}.sock"
        start_prv = self._dc(
            "exec",
            "-T",
            "cell",
            "python",
            "-c",
            (
                "import json, os, subprocess, sys, time\n"
                "from pathlib import Path\n"
                f"sock = Path({sock_path!r})\n"
                "sock.unlink(missing_ok=True)\n"
                "code = '''\n"
                "import asyncio, os\n"
                "from pathlib import Path\n"
                f"sock = Path({sock_path!r})\n"
                "async def handle(r, w):\n"
                "  try:\n"
                "    await asyncio.wait_for(r.readuntil(b'\\\\r\\\\n\\\\r\\\\n'), timeout=5.0)\n"
                "    html = b'<!doctype html><html><body><div>r2-05-installer</div></body></html>'\n"
                "    w.write(b'HTTP/1.1 200 OK\\\\r\\\\nContent-Type: text/html\\\\r\\\\nContent-Length: %d\\\\r\\\\nConnection: close\\\\r\\\\n\\\\r\\\\n%s' % (len(html), html))\n"
                "    await w.drain()\n"
                "  finally:\n"
                "    w.close()\n"
                "async def main():\n"
                "  srv = await asyncio.start_unix_server(handle, path=str(sock))\n"
                "  os.chmod(sock, 0o600)\n"
                "  await asyncio.sleep(60)\n"
                "  srv.close()\n"
                "asyncio.run(main())\n"
                "'''\n"
                "p = subprocess.Popen([sys.executable, '-c', code], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "for _ in range(50):\n"
                "  if sock.exists(): break\n"
                "  time.sleep(0.1)\n"
                "st = os.lstat(sock)\n"
                "print(json.dumps({'pid': p.pid, 'ino': st.st_ino, 'sock': str(sock)}))\n"
            ),
            timeout_s=30,
        )
        if start_prv.returncode != 0:
            raise RuntimeError(f"failed starting preview server: {start_prv.stderr.strip()}")
        prv_meta = json.loads(start_prv.stdout.strip().splitlines()[-1])
        endpoint_ref = f"unix://{prv_meta['sock']}?ino={prv_meta['ino']}&pid={prv_meta['pid']}"

        try:
            dbg_proc = self._dc(
                "exec",
                "-T",
                "tool-gateway",
                "python",
                "-c",
                (
                    "import asyncio, json, os, secrets, time\n"
                    "from pathlib import Path\n"
                    "from aiagent_core.rpc import RpcClient\n"
                    "from aiagent_domain import uuid7\n"
                    "from aiagent_sandbox.grant import PreviewCapability, sign_preview_capability\n"
                    "pk = bytes.fromhex(Path(os.environ['AIAGENT_PREVIEW_CAPABILITY_KEY_FILE']).read_text().strip())\n"
                    "rk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_RPC_KEY_FILE']).read_text().strip())\n"
                    "ep = os.environ['AIAGENT_SANDBOX_ENDPOINT']\n"
                    f"endpoint_ref = {endpoint_ref!r}\n"
                    "cap = PreviewCapability(\n"
                    "  capability_id=f'prvcap-{secrets.token_hex(12)}',\n"
                    "  tenant_id=uuid7(), owner_user_id=uuid7(), project_id='inst-p1', cycle_id='inst-c1',\n"
                    "  workspace_id=uuid7(), task_id=uuid7(), run_id=uuid7(), lease_id=uuid7(),\n"
                    "  preview_instance_id=uuid7(), instance_generation=1, target_port=4173,\n"
                    "  target_url='http://127.0.0.1:4173/', endpoint_ref=endpoint_ref, commit_sha='c'*40,\n"
                    "  wall_ms=30000, memory_bytes=384*1024*1024, pids_max=256, cpu_quota_us=100000,\n"
                    "  expires=int(time.time())+45, attempt_id='r2-inst-dbg',\n"
                    ")\n"
                    "signed = sign_preview_capability(pk, cap)\n"
                    "async def run():\n"
                    "  cli = RpcClient(ep, 'tool_gateway', rk, timeout_s=60.0)\n"
                    "  return await cli.call('preview.debug', {'capability': signed})\n"
                    "print(json.dumps(asyncio.run(run())))\n"
                ),
                timeout_s=90,
            )
            if dbg_proc.returncode != 0:
                raise RuntimeError(f"browser preview.debug failed: {dbg_proc.stderr.strip()}")
            dbg = json.loads(dbg_proc.stdout.strip().splitlines()[-1])
            if dbg.get("status") != "EXITED" or dbg.get("exitCode") != 0 or dbg.get("cgroupEnforced") is not True:
                raise RuntimeError(f"browser cgroup v2 invariant failed: {dbg}")
        finally:
            self._dc(
                "exec",
                "-T",
                "cell",
                "python",
                "-c",
                f"import os, signal; from pathlib import Path\ntry:\n os.kill({int(prv_meta['pid'])}, signal.SIGKILL)\nexcept OSError:\n pass\nPath({prv_meta['sock']!r}).unlink(missing_ok=True)\n",
                timeout_s=15,
            )

        return {
            "unauthenticatedStatus": unauth_code,
            "authenticatedTasksStatus": tasks_code,
            "taskId": self.task_id,
            "sandboxUid": sb_inner.get("uid"),
            "browserCgroupEnforced": dbg.get("cgroupEnforced"),
        }

    def step_05_verify_idempotent_installer_rerun(self) -> dict[str, Any]:
        assert self.workdir is not None and self.bearer_token is not None and self.task_id is not None
        secrets_dir = self.workdir / "deploy" / "compose" / "secrets"
        use_sudo = os.name == "posix" and os.geteuid() != 0 and shutil.which("sudo") is not None

        before_hashes = hash_secrets_directory(secrets_dir, use_sudo=use_sudo)
        rerun_proc = self._run(self._install_cmd(), cwd=self.workdir, env=self._base_env(), timeout_s=300)
        if rerun_proc.returncode != 0:
            raise RuntimeError(
                f"idempotent install.sh rerun failed (rc={rerun_proc.returncode}): {rerun_proc.stderr.strip()[-500:]}"
            )
        after_hashes = hash_secrets_directory(secrets_dir, use_sudo=use_sudo)
        idempotency = verify_secret_hashes_unchanged(before_hashes, after_hashes)

        _wait_for_readyz(self.base_url, timeout_s=120.0)
        t_code, _ = _http_request(
            f"{self.base_url}/v1/tasks/{self.task_id}",
            headers={"Authorization": f"Bearer {self.bearer_token}"},
        )
        if t_code != 200:
            raise RuntimeError(f"task {self.task_id} not readable after idempotent install.sh rerun (HTTP {t_code})")

        return {
            **idempotency,
            "rerunRc": rerun_proc.returncode,
            "taskPreservedAfterRerun": True,
        }

    def step_06_verify_ops_lifecycle_stop_start_restart(self) -> dict[str, Any]:
        assert self.workdir is not None and self.bearer_token is not None and self.task_id is not None
        ops_bin = str(self.workdir / "deploy" / "scripts" / "aiagent-ops")
        env = self._base_env()

        # stop
        stop_proc = self._run([ops_bin, "stop", "--project", self.project], cwd=self.workdir, env=env, timeout_s=180)
        if stop_proc.returncode != 0:
            raise RuntimeError(f"aiagent-ops stop failed: {stop_proc.stderr.strip()[-400:]}")

        # start
        start_proc = self._run([ops_bin, "start", "--project", self.project], cwd=self.workdir, env=env, timeout_s=240)
        if start_proc.returncode != 0:
            raise RuntimeError(f"aiagent-ops start failed: {start_proc.stderr.strip()[-400:]}")
        _wait_for_readyz(self.base_url, timeout_s=120.0)

        # restart
        rst_proc = self._run([ops_bin, "restart", "--project", self.project], cwd=self.workdir, env=env, timeout_s=240)
        if rst_proc.returncode != 0:
            raise RuntimeError(f"aiagent-ops restart failed: {rst_proc.stderr.strip()[-400:]}")
        r_code, _ = _wait_for_readyz(self.base_url, timeout_s=120.0)

        # Verify persisted task still readable after stop -> start -> restart
        t_code, _ = _http_request(
            f"{self.base_url}/v1/tasks/{self.task_id}",
            headers={"Authorization": f"Bearer {self.bearer_token}"},
        )
        if t_code != 200:
            raise RuntimeError(f"task {self.task_id} missing after aiagent-ops restart (HTTP {t_code})")

        # renew-schedule --status (R3-02/R3-03 lifecycle verification)
        sched_status_proc = self._run(
            [ops_bin, "renew-schedule", "--status", "--project", self.project],
            cwd=self.workdir,
            env=env,
            timeout_s=60,
        )
        if sched_status_proc.returncode != 0:
            raise RuntimeError(f"aiagent-ops renew-schedule --status failed: {sched_status_proc.stderr.strip()[-400:]}")

        return {
            "opsStopRc": stop_proc.returncode,
            "opsStartRc": start_proc.returncode,
            "opsRestartRc": rst_proc.returncode,
            "opsRenewScheduleStatusRc": sched_status_proc.returncode,
            "readyzStatusAfterRestart": r_code,
            "taskReadableAfterRestart": True,
            "taskId": self.task_id,
        }

    def step_07_clean_teardown(self) -> dict[str, Any]:
        uninstall_rc: int | None = None
        if self.workdir is not None:
            ops_path = self.workdir / "deploy" / "scripts" / "aiagent-ops"
            if ops_path.is_file():
                uninst = self._run(
                    [str(ops_path), "renew-schedule", "--uninstall", "--project", self.project],
                    cwd=self.workdir,
                    env=self._base_env(),
                    timeout_s=60,
                )
                uninstall_rc = uninst.returncode
                if uninstall_rc != 0:
                    raise RuntimeError(f"aiagent-ops renew-schedule --uninstall failed: {uninst.stderr.strip()[-400:]}")

        down_rc = 0
        if self.workdir is not None and (self.workdir / "deploy" / "compose" / "compose.yaml").is_file():
            down = self._dc("down", "-v", "--remove-orphans", timeout_s=180)
            down_rc = down.returncode
            if down_rc != 0:
                raise RuntimeError(f"docker compose down -v failed: {down.stderr.strip()}")

        removed_dir = False
        if self.workdir is not None and self.workdir.exists():
            use_sudo = os.name == "posix" and os.geteuid() != 0 and shutil.which("sudo") is not None
            try:
                shutil.rmtree(self.workdir)
                removed_dir = True
            except PermissionError:
                if use_sudo:
                    rm = self._run(["sudo", "rm", "-rf", str(self.workdir)], timeout_s=30)
                    removed_dir = rm.returncode == 0
                if not removed_dir:
                    raise
        return {"opsRenewScheduleUninstallRc": uninstall_rc, "composeDownRc": down_rc, "workdirRemoved": removed_dir}

    def _step_dispatch(self) -> list[tuple[int, str, Any]]:
        return [
            (1, "verify_clean_isolated_repo", self.step_01_verify_clean_isolated_repo),
            (2, "run_user_facing_installer", self.step_02_run_user_facing_installer),
            (3, "verify_bootstrap_schema_and_health", self.step_03_verify_bootstrap_schema_and_health),
            (4, "verify_owner_api_sandbox_browser", self.step_04_verify_owner_api_sandbox_browser),
            (5, "verify_idempotent_installer_rerun", self.step_05_verify_idempotent_installer_rerun),
            (6, "verify_ops_lifecycle_stop_start_restart", self.step_06_verify_ops_lifecycle_stop_start_restart),
            (7, "clean_teardown", self.step_07_clean_teardown),
        ]

    def run_all(self) -> dict[str, Any]:
        started_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        t_all = time.monotonic()
        results: list[InstallerStepResult] = []
        aborted_by: str | None = None

        for step_num, step_name, fn in self._step_dispatch():
            if aborted_by is not None and step_num != 7:
                results.append(
                    InstallerStepResult(
                        step=step_num,
                        name=step_name,
                        status="FAIL",
                        duration_s=0.0,
                        evidence={"skippedAfterFailure": aborted_by},
                    )
                )
                continue
            if aborted_by is not None and step_num == 7 and self.keep_on_failure:
                results.append(
                    InstallerStepResult(
                        step=step_num,
                        name=step_name,
                        status="FAIL",
                        duration_s=0.0,
                        evidence={"keptForDebugging": True, "workdir": str(self.workdir)},
                    )
                )
                continue

            t0 = time.monotonic()
            try:
                evidence = fn()
                results.append(
                    InstallerStepResult(
                        step=step_num,
                        name=step_name,
                        status="PASS",
                        duration_s=time.monotonic() - t0,
                        evidence=evidence,
                    )
                )
            except Exception as exc:
                results.append(
                    InstallerStepResult(
                        step=step_num,
                        name=step_name,
                        status="FAIL",
                        duration_s=time.monotonic() - t0,
                        evidence={"error": f"{type(exc).__name__}: {exc}"},
                    )
                )
                if aborted_by is None:
                    aborted_by = f"step {step_num} ({step_name})"

        finished_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        return build_installer_e2e_report(
            steps=results,
            profile=self.profile,
            image_prefix=self.image_prefix,
            tag=self.tag,
            project=self.project,
            started_at=started_at,
            finished_at=finished_at,
            duration_s=time.monotonic() - t_all,
        )


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Real User-Facing Installer E2E Harness (Campaign R2-05)")
    parser.add_argument("--profile", default="core-2g", choices=["core-2g", "standard-4g", "expanded-8g"])
    parser.add_argument("--image-prefix", default="aiagent")
    parser.add_argument("--tag", default="ci")
    parser.add_argument("--port", type=int, default=18081)
    parser.add_argument("--project", default=None)
    parser.add_argument("--repo-root", type=Path, default=_default_repo_root())
    parser.add_argument("--out", type=Path, default=None, help="Write structured JSON report to this path")
    parser.add_argument("--keep-on-failure", action="store_true")
    ns = parser.parse_args(argv)

    harness = UserFacingInstallerE2EHarness(
        repo_root=ns.repo_root,
        profile=ns.profile,
        image_prefix=ns.image_prefix,
        tag=ns.tag,
        port=ns.port,
        project=ns.project,
        keep_on_failure=ns.keep_on_failure,
    )
    report = harness.run_all()
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if ns.out is not None:
        ns.out.parent.mkdir(parents=True, exist_ok=True)
        ns.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
