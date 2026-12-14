#!/usr/bin/env python3
"""Real Production Compose E2E Harness (Campaign R1-04).

Executes and records a structured JSON report for all 20 mandatory R1-04
production Compose checks on a real Docker host (e.g. GitHub Actions `ubuntu-latest`):

1.  Verify all required production images exist (`api`, `runtime`, `gateways`, `sentinel`, `migrate`, `cell`).
2.  Create isolated temp working directory with production `compose.yaml` + profile overlay + test-only `compose.prod-e2e.test.yaml`.
3.  Generate fresh production secrets via `deploy/scripts/gen-secrets.sh`.
4.  Create and verify production networks (`db`, `rpc`, `sandbox-rpc`, `web` all `Internal: true`; `egress` ONLY on `sentinel`).
5.  Run non-circular Cold Bootstrap isolation probe & generate signed `isolation.json` (plus prove fail-closed on `{}`).
6.  Start PostgreSQL 16 (`pgvector/pgvector:pg16`) and verify healthy.
7.  Run `migrate` one-shot container and verify Schema Version 62 applied + per-process login roles created.
8.  Start all production services with `AIAGENT_PROFILE=production`.
9.  Verify `/healthz` and `/readyz` on `http://127.0.0.1:${PORT}` return HTTP 200.
10. Initial Owner/Tenant registration & authenticated API call (`GET /v1/tasks` 200 with Bearer token; 401 without).
11. Internal HMAC-SHA256 RPC verification (`api -> tool-gateway`, `tool-gateway -> cell`, `api -> model-gateway`) + invalid RPC rejection.
12. Gateway authorization & secret separation check (`api`, `cell`, `edge`).
13. Sandbox execution inside `cell` (signed grant + UID 10002 + Landlock + no internet route).
14. Browser execution & Browser Cell cgroup v2 verification (`preview.debug` with `require_browser_cgroup=True` / `cgroupEnforced=True`).
15. Sentinel egress allow/deny check (allowed host via Sentinel succeeds; denied host returns 403; direct internet fails).
16. Memory / Automation main path check (task + encrypted memory artifact + memory record + PostgreSQL + relay healthy).
17. Graceful stop (`docker compose stop` without `-v`).
18. Restart (`docker compose up -d --wait`) and verify `/readyz` returns HTTP 200 again.
19. Data persistence verification (previously created tenant/task/memory still readable after restart).
20. Clean teardown (`docker compose down -v --remove-orphans`) and temp dir cleanup.

HONESTY GUARANTEE:
Every emitted report explicitly declares:
- `"providerMode": "local_test_fixture_via_sentinel"`
- `"liveExternalProviderVerified": false`
so this local-fixture production Compose run is never confused with a live external provider E2E.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

REQUIRED_BINDING_ENV_VARS: tuple[str, ...] = (
    "AIAGENT_DEPLOYMENT_IDENTITY",
    "AIAGENT_COMPOSE_PROJECT",
    "AIAGENT_ENGINE_IDENTITY",
    "AIAGENT_EFFECTIVE_COMPOSE_SHA256",
)

STEP_20_REQUIRED_EVIDENCE_KEYS: tuple[str, ...] = (
    "revokedPostTasksStatus",
    "revokedPostTasksErrorCode",
    "revokedHealthzStatus",
    "revokedReadyzStatus",
    "revokedSystemStatusCode",
    "revokedGetTaskStatus",
    "cancelledTaskId",
    "cancelledRunId",
    "cancelledRunStatus",
    "revocationAuditCode",
    "cancelElapsedS",
    "schedulerRejectedWhileRevoked",
    "schedulerOccurrencesWhileRevoked",
    "toolGatewayBrowserCapRejectedCode",
    "toolGatewaySandboxSubmitRejectedCode",
    "cellActiveBrowserProcs",
    "cellOrphanedSandboxProcs",
    "e2eWorldRequestsBefore",
    "e2eWorldRequestsAtRevoke",
    "e2eWorldRequestsAfterRevoked",
    "noDuplicateExternalSideEffects",
    "legacyFallbackBlockedStatus",
    "legacyFallbackProhibited",
    "recoveredPostTasksStatus",
    "recoveredTaskId",
    "recoveredRunStatus",
    "recoveredTaskCompleted",
    "driftDetected",
    "driftCheckElapsedMs",
    "signingKeyAbsentInApi",
    "signingKeyAbsentInCell",
    "verifyKeyPresentInApi",
    "usedEd25519",
)

PROVIDER_MODE = "local_test_fixture_via_sentinel"
LIVE_EXTERNAL_PROVIDER_VERIFIED = False
REQUIRED_IMAGES: tuple[str, ...] = ("api", "runtime", "gateways", "sentinel", "migrate", "cell")
_MIGRATION_PREFIX_RE = re.compile(r"^(\d+)_.*\.up\.sql$")


def discover_expected_schema_version(repo_root: Path | None = None, *, fallback: int = 62) -> int:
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
EXPECTED_LOGIN_ROLES: tuple[str, ...] = (
    "aiagent_login_api",
    "aiagent_login_runtime",
    "aiagent_login_checkpointer",
    "aiagent_login_model_gateway",
    "aiagent_login_tool_gateway",
    "aiagent_login_relay",
    "aiagent_login_sentinel",
)
CONTROL_SERVICES: tuple[str, ...] = ("api", "runtime", "model-gateway", "tool-gateway", "sentinel", "relay")
ALL_RUNTIME_SERVICES: tuple[str, ...] = (
    "e2e-world",
    "sentinel",
    "model-gateway",
    "tool-gateway",
    "runtime",
    "relay",
    "api",
    "edge",
    "cell",
)

STEP_MANIFEST: tuple[tuple[int, str], ...] = (
    (1, "verify_production_images"),
    (2, "prepare_isolated_workdir"),
    (3, "generate_production_secrets"),
    (4, "verify_production_networks"),
    (5, "cold_bootstrap_isolation_attestation"),
    (6, "start_postgres_16"),
    (7, "run_migrations_schema_62"),
    (8, "start_production_services"),
    (9, "verify_healthz_and_readyz"),
    (10, "owner_registration_and_auth"),
    (11, "internal_hmac_rpc_verification"),
    (12, "gateway_authz_and_secret_separation"),
    (13, "sandbox_execution_in_cell"),
    (14, "browser_execution_and_cgroup_v2"),
    (15, "sentinel_egress_allow_deny"),
    (16, "memory_and_automation_main_path"),
    (17, "graceful_stop"),
    (18, "restart_and_readyz"),
    (19, "data_persistence_after_restart"),
    (20, "verify_live_revocation_and_recovery"),
    (21, "clean_teardown"),
)


@dataclass
class StepResult:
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


def validate_overlay_production_invariants(overlay_path: Path) -> dict[str, Any]:
    """Validate that the test-only E2E overlay preserves all production security invariants."""
    raw = overlay_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict):
        raise ValueError("overlay YAML must be a mapping")

    services = doc.get("services") or {}
    networks = doc.get("networks") or {}
    if not isinstance(services, dict) or not isinstance(networks, dict):
        raise ValueError("overlay YAML must contain services and networks mappings")

    # 1. Never set AIAGENT_PROFILE=development/test or FakeModel anywhere in the overlay.
    lower_doc = json.dumps(doc).lower()
    if "fake-gateway" in lower_doc or "fakemodel" in lower_doc:
        raise ValueError("overlay must never enable FakeModel / fake-gateway")
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        env = svc_cfg.get("environment") or {}
        if isinstance(env, dict):
            prof = str(env.get("AIAGENT_PROFILE", "")).strip().lower()
            if prof and prof != "production":
                raise ValueError(f"service {svc_name} sets forbidden AIAGENT_PROFILE={prof!r}")
            model = str(env.get("AIAGENT_MODEL", "")).strip().lower()
            if "fake" in model:
                raise ValueError(f"service {svc_name} sets forbidden AIAGENT_MODEL={model!r}")
        elif isinstance(env, list):
            for entry in env:
                s = str(entry).strip().lower()
                if s.startswith("aiagent_profile=") and s != "aiagent_profile=production":
                    raise ValueError(f"service {svc_name} sets forbidden {entry!r}")
                if s.startswith("aiagent_model=") and "fake" in s:
                    raise ValueError(f"service {svc_name} sets forbidden {entry!r}")
        sec_opt = svc_cfg.get("security_opt") or []
        if isinstance(sec_opt, list):
            for opt in sec_opt:
                if "seccomp=unconfined" in str(opt).lower() or "apparmor=unconfined" in str(opt).lower():
                    raise ValueError(f"service {svc_name} disables seccomp/apparmor: {opt!r}")

    # 2. `e2e-egress` must be internal and attached ONLY to `sentinel` and `e2e-world`.
    e2e_net = networks.get("e2e-egress")
    if not isinstance(e2e_net, dict) or e2e_net.get("internal") is not True:
        raise ValueError("e2e-egress network must have internal: true")

    attached_to_e2e: list[str] = []
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        svc_nets = svc_cfg.get("networks")
        if isinstance(svc_nets, (list, dict)) and "e2e-egress" in svc_nets:
            attached_to_e2e.append(svc_name)
    if set(attached_to_e2e) != {"sentinel", "e2e-world"}:
        raise ValueError(f"e2e-egress must be attached ONLY to sentinel and e2e-world, got {sorted(attached_to_e2e)}")

    # 3. `model-gateway` must target HTTPS endpoint on `e2e-world`.
    mg_env = (services.get("model-gateway") or {}).get("environment") or {}
    anth_url = str(mg_env.get("AIAGENT_ANTHROPIC_URL", "")) if isinstance(mg_env, dict) else ""
    if not anth_url.startswith("https://e2e-world:"):
        raise ValueError(f"model-gateway AIAGENT_ANTHROPIC_URL must use https://e2e-world:..., got {anth_url!r}")

    # 4. `cell` must not be modified/weakened in the overlay.
    if "cell" in services:
        raise ValueError("overlay must not override hardened production cell service")

    return {
        "overlayPath": str(overlay_path),
        "e2eNetworkInternal": True,
        "e2eNetworkServices": sorted(attached_to_e2e),
        "anthropicUrl": anth_url,
        "fakeModelEnabled": False,
        "profilePreserved": "production",
    }


def build_report(
    *,
    steps: list[StepResult],
    profile: str,
    image_prefix: str,
    tag: str,
    project: str,
    started_at: str,
    finished_at: str,
    duration_s: float,
) -> dict[str, Any]:
    """Build the canonical R1-04 JSON report with explicit honesty fields."""
    passed = sum(1 for s in steps if s.status == "PASS")
    failed = sum(1 for s in steps if s.status != "PASS")
    all_20_present = [s.step for s in steps] == [n for n, _ in STEP_MANIFEST]
    return {
        "schemaVersion": "1.0",
        "campaign": "R1-04",
        "startedAt": started_at,
        "finishedAt": finished_at,
        "durationS": round(duration_s, 4),
        "profile": profile,
        "imagePrefix": image_prefix,
        "tag": tag,
        "project": project,
        "providerMode": PROVIDER_MODE,
        "liveExternalProviderVerified": LIVE_EXTERNAL_PROVIDER_VERIFIED,
        "ok": failed == 0 and all_20_present,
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
) -> tuple[int, dict[str, str], bytes]:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"unsupported URL scheme: {url!r}")
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return int(exc.code), hdrs, exc.read()


class ProdComposeE2EHarness:
    """Runs all 20 R1-04 real production Docker Compose E2E checks."""

    def __init__(
        self,
        *,
        repo_root: Path,
        profile: str = "core-2g",
        image_prefix: str = "aiagent",
        tag: str = "dev",
        port: int = 18080,
        project: str | None = None,
        docker_bin: str | None = None,
        keep_on_failure: bool = False,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.profile = profile
        self.image_prefix = image_prefix
        self.tag = tag
        self.port = port
        self.project = project or f"aiagent-r1e2e-{secrets.token_hex(4)}"
        self.docker_bin = docker_bin or shutil.which("docker") or "docker"
        self.keep_on_failure = keep_on_failure

        self.workdir: Path | None = None
        self.compose_dir: Path | None = None
        self.compose_files: tuple[Path, ...] = ()
        self.certifi_path: str = "/opt/venv/lib/python3.13/site-packages/certifi/cacert.pem"
        self.bearer_token: str | None = None
        self.task_id: str | None = None
        self.memory_id: str | None = None
        self.privacy_dsar_job_id: str | None = None
        self.privacy_dsar_sha256: str | None = None
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._torn_down = False
        self._engine_identity: str | None = None
        self._effective_compose_sha: str | None = None

    def _compose_env(self) -> dict[str, str]:
        assert self.compose_dir is not None
        env = dict(os.environ)
        env.update(
            {
                "AIAGENT_PROFILE": "production",
                "AIAGENT_DEPLOYMENT_MODE": "docker",
                "AIAGENT_RESOURCE_PROFILE": self.profile,
                "AIAGENT_IMAGE_PREFIX": self.image_prefix,
                "TAG": self.tag,
                "AIAGENT_BIND_HOST": "127.0.0.1",
                "AIAGENT_PORT": str(self.port),
                "AIAGENT_DEPLOYMENT_IDENTITY": f"e2e-{self.project}",
                "AIAGENT_COMPOSE_PROJECT": self.project,
                "AIAGENT_ENGINE_IDENTITY": self._engine_identity or "",
                "AIAGENT_EFFECTIVE_COMPOSE_SHA256": self._effective_compose_sha or "",
                "AIAGENT_ATTESTATION_HOST_DIR": str(self.compose_dir / "attestation"),
                "AIAGENT_ISOLATION_HOST_FILE": str(self.compose_dir / "isolation.json"),
                "AIAGENT_MEMORY_TOMBSTONE_VOLUME": f"{self.project}-memory-tombstones",
                "AIAGENT_PRIVACY_STORAGE_VOLUME": f"{self.project}-privacy-storage",
                "AIAGENT_E2E_CA_BUNDLE_FILE": str(self.compose_dir / "e2e-ca-bundle.pem"),
                "AIAGENT_E2E_CERTIFI_PATH": self.certifi_path,
                "AIAGENT_E2E_MOCK_PROVIDER_FILE": str(self.compose_dir / "mock_llm_provider.py"),
                "AIAGENT_E2E_TLS_CERT_FILE": str(self.compose_dir / "e2e-tls" / "server.crt"),
                "AIAGENT_E2E_TLS_KEY_FILE": str(self.compose_dir / "e2e-tls" / "server.key"),
            }
        )
        return env

    def _run(
        self,
        cmd: list[str],
        *,
        timeout_s: int = 180,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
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

    def _dc(self, *args: str, timeout_s: int = 240) -> subprocess.CompletedProcess[str]:
        assert self.compose_dir is not None
        cmd = [self.docker_bin, "compose", "-p", self.project]
        for cf in self.compose_files:
            cmd.extend(["-f", str(cf)])
        cmd.extend(args)
        return self._run(cmd, timeout_s=timeout_s, cwd=self.compose_dir, env=self._compose_env())

    # ------------------------------------------------------------------ Steps 1..20
    def step_01_verify_production_images(self) -> dict[str, Any]:
        images: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for short in REQUIRED_IMAGES:
            ref = f"{self.image_prefix}/{short}:{self.tag}"
            proc = self._run([self.docker_bin, "image", "inspect", ref], timeout_s=30)
            if proc.returncode != 0:
                missing.append(ref)
                continue
            info = json.loads(proc.stdout)[0]
            size_bytes = int(info.get("Size") or 0)
            digests = info.get("RepoDigests") or []
            images[short] = {
                "ref": ref,
                "id": str(info.get("Id") or "")[:19],
                "digest": str(digests[0]) if digests else str(info.get("Id") or ""),
                "sizeBytes": size_bytes,
                "sizeMiB": round(size_bytes / (1024 * 1024), 2),
            }
        if missing:
            raise RuntimeError(f"missing required production images: {', '.join(missing)}")
        return {"images": images, "count": len(images)}

    def step_02_prepare_isolated_workdir(self) -> dict[str, Any]:
        overlay_src = self.repo_root / "deploy" / "compose" / "compose.prod-e2e.test.yaml"
        invariants = validate_overlay_production_invariants(overlay_src)

        tmp = Path(tempfile.mkdtemp(prefix="aiagent-prod-e2e-"))
        self.workdir = tmp
        compose_dir = tmp / "deploy" / "compose"
        docker_dir = tmp / "deploy" / "docker"
        scripts_dir = tmp / "deploy" / "scripts"
        tls_dir = compose_dir / "e2e-tls"
        for d in (compose_dir, docker_dir, scripts_dir, tls_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o755)  # noqa: S103
        os.chmod(tmp / "deploy", 0o755)  # noqa: S103
        os.chmod(compose_dir, 0o755)  # noqa: S103
        os.chmod(tls_dir, 0o755)  # noqa: S103

        profile_file = f"compose.{self.profile}.yaml"
        shutil.copy2(self.repo_root / "deploy" / "compose" / "compose.yaml", compose_dir / "compose.yaml")
        shutil.copy2(self.repo_root / "deploy" / "compose" / profile_file, compose_dir / profile_file)
        shutil.copy2(overlay_src, compose_dir / "compose.prod-e2e.test.yaml")
        shutil.copy2(self.repo_root / "deploy" / "docker" / "seccomp-cell.json", docker_dir / "seccomp-cell.json")
        shutil.copy2(self.repo_root / "deploy" / "scripts" / "gen-secrets.sh", scripts_dir / "gen-secrets.sh")
        shutil.copy2(
            self.repo_root / "backend" / "tools" / "mock_llm_provider.py",
            compose_dir / "mock_llm_provider.py",
        )
        os.chmod(compose_dir / "mock_llm_provider.py", 0o644)

        # Generate ephemeral self-signed TLS cert for `e2e-world` (SAN: DNS:e2e-world,IP:10.251.251.10).
        cert_file = tls_dir / "server.crt"
        key_file = tls_dir / "server.key"
        openssl_proc = self._run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=e2e-world",
                "-addext",
                "subjectAltName=DNS:e2e-world,IP:198.51.101.10",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
            ],
            timeout_s=30,
        )
        if openssl_proc.returncode != 0:
            raise RuntimeError(f"openssl failed generating ephemeral e2e-world cert: {openssl_proc.stderr.strip()}")
        os.chmod(cert_file, 0o644)
        os.chmod(key_file, 0o644)

        # Detect certifi bundle inside `gateways` image and append ephemeral e2e-world cert.
        gw_ref = f"{self.image_prefix}/gateways:{self.tag}"
        certifi_proc = self._run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "--entrypoint",
                "python",
                gw_ref,
                "-c",
                "import certifi, pathlib; p = certifi.where(); print(p); print('---PEM---'); print(pathlib.Path(p).read_text())",
            ],
            timeout_s=30,
        )
        if certifi_proc.returncode != 0:
            raise RuntimeError(f"failed inspecting certifi path in {gw_ref}: {certifi_proc.stderr.strip()}")
        first_part, _, base_pem = certifi_proc.stdout.partition("---PEM---\n")
        detected_path = first_part.strip()
        if detected_path:
            self.certifi_path = detected_path
        ca_bundle = compose_dir / "e2e-ca-bundle.pem"
        ca_bundle.write_text(base_pem.rstrip() + "\n\n" + cert_file.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(ca_bundle, 0o644)

        # Write egress.json allowing ONLY e2e-world (HTTPS :8443 for AnthropicProvider + HTTP :8099 for probe).
        egress_cfg = {
            "destinations": {
                "anthropic": {
                    "scheme": "https",
                    "host": "e2e-world",
                    "port": 8443,
                    "methods": ["POST", "GET"],
                    "identities": ["model_gateway"],
                    "needs_permit": False,
                },
                "e2e-probe": {
                    "scheme": "http",
                    "host": "e2e-world",
                    "port": 8099,
                    "methods": ["GET"],
                    "identities": ["model_gateway"],
                    "needs_permit": False,
                },
            }
        }
        egress_path = compose_dir / "egress.json"
        egress_path.write_text(json.dumps(egress_cfg, indent=2) + "\n", encoding="utf-8")
        os.chmod(egress_path, 0o644)

        # Pre-create attestation directory (sole source of truth in Docker Production) and legacy isolation.json.
        att_dir = compose_dir / "attestation"
        att_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(att_dir, 0o755)  # noqa: S103
        att_iso = att_dir / "isolation.json"
        att_iso.write_text("{}\n", encoding="utf-8")
        os.chmod(att_iso, 0o644)
        iso_path = compose_dir / "isolation.json"
        iso_path.write_text("{}\n", encoding="utf-8")
        os.chmod(iso_path, 0o644)

        self.compose_dir = compose_dir
        self.compose_files = (
            compose_dir / "compose.yaml",
            compose_dir / profile_file,
            compose_dir / "compose.prod-e2e.test.yaml",
        )
        return {
            "workdir": str(tmp),
            "profileOverlay": profile_file,
            "certifiPath": self.certifi_path,
            "overlayInvariants": invariants,
        }

    def step_03_generate_production_secrets(self) -> dict[str, Any]:
        assert self.workdir is not None and self.compose_dir is not None
        script = self.workdir / "deploy" / "scripts" / "gen-secrets.sh"
        use_sudo = os.name == "posix" and os.geteuid() != 0 and shutil.which("sudo") is not None
        cmd = ["sudo", "sh", str(script)] if use_sudo else ["sh", str(script)]
        proc = self._run(cmd, timeout_s=60)
        if proc.returncode != 0:
            raise RuntimeError(f"gen-secrets.sh failed: {proc.stderr.strip() or proc.stdout.strip()}")

        secrets_dir = self.compose_dir / "secrets"
        anth_key = f"sk-ant-e2e-local-fixture-{secrets.token_hex(16)}"
        anth_path = secrets_dir / "anthropic_api_key"
        if use_sudo:
            w_proc = self._run(
                [
                    "sudo",
                    "sh",
                    "-c",
                    f"printf '%s' '{anth_key}' > '{anth_path}' && chown 0:10001 '{anth_path}' && chmod 0440 '{anth_path}'",
                ],
                timeout_s=30,
            )
            if w_proc.returncode != 0:
                raise RuntimeError(f"failed writing test anthropic_api_key: {w_proc.stderr.strip()}")
            att_proc = self._run(["sudo", "cat", str(secrets_dir / "attestation_hmac_key")], timeout_s=15)
            if att_proc.returncode != 0:
                raise RuntimeError("failed reading attestation_hmac_key")
            att_hex = att_proc.stdout.strip()
        else:
            anth_path.write_text(anth_key, encoding="utf-8")
            att_hex = (secrets_dir / "attestation_hmac_key").read_text(encoding="utf-8").strip()

        if len(att_hex) != 64:
            raise RuntimeError(f"expected 64-char hex attestation_hmac_key, got length {len(att_hex)}")

        return {
            "secretsGenerated": True,
            "usedSudo": use_sudo,
            "attestationHmacKeyBytes": len(att_hex) // 2,
            "anthropicKeyConfigured": True,
        }

    def step_04_verify_production_networks(self) -> dict[str, Any]:
        # Validate rendered compose config and create networks/containers without starting them.
        cfg_proc = self._dc("config", "--format", "json", timeout_s=60)
        if cfg_proc.returncode != 0:
            raise RuntimeError(f"docker compose config failed: {cfg_proc.stderr.strip()}")
        cfg = json.loads(cfg_proc.stdout)

        egress_attached = [
            svc
            for svc, scfg in (cfg.get("services") or {}).items()
            if isinstance(scfg, dict) and "egress" in (scfg.get("networks") or {})
        ]
        if egress_attached != ["sentinel"]:
            raise RuntimeError(f"egress network must be attached ONLY to sentinel, got {egress_attached}")

        up_proc = self._dc("up", "--no-start", timeout_s=120)
        if up_proc.returncode != 0:
            raise RuntimeError(f"docker compose up --no-start failed: {up_proc.stderr.strip()}")

        expected_internal = ("db", "rpc", "sandbox-rpc", "web", "e2e-egress")
        net_report: dict[str, bool] = {}
        for short in expected_internal:
            net_name = f"{self.project}_{short}"
            insp = self._run([self.docker_bin, "network", "inspect", net_name], timeout_s=30)
            if insp.returncode != 0:
                raise RuntimeError(f"docker network inspect {net_name} failed: {insp.stderr.strip()}")
            ndata = json.loads(insp.stdout)[0]
            is_internal = ndata.get("Internal") is True
            net_report[short] = is_internal
            if not is_internal:
                raise RuntimeError(f"network {net_name} is NOT Internal: true")

        return {
            "internalNetworks": net_report,
            "egressAttachedServices": egress_attached,
        }

    def _load_attestation_keys(self) -> tuple[bytes, bytes, str]:
        """Load Ed25519 signing/verify PEM keys if present, else HMAC hex key."""
        assert self.compose_dir is not None
        secrets_dir = self.compose_dir / "secrets"
        signing_p = secrets_dir / "attestation_signing_key"
        verify_p = secrets_dir / "attestation_verify_key"
        if signing_p.exists() and verify_p.exists():
            return (
                self._read_secret_file(signing_p).strip(),
                self._read_secret_file(verify_p).strip(),
                "ed25519",
            )
        hmac_p = secrets_dir / "attestation_hmac_key"
        raw_hex = self._read_secret_file(hmac_p).decode("utf-8").strip()
        key = bytes.fromhex(raw_hex)
        return key, key, "hmac-sha256"

    def _query_engine_identity(self) -> str:
        if self._engine_identity:
            return self._engine_identity
        proc = self._run([self.docker_bin, "info", "--format", "{{.ID}}"], timeout_s=15)
        if proc.returncode == 0 and proc.stdout.strip():
            self._engine_identity = proc.stdout.strip().splitlines()[0].strip()
        else:
            self._engine_identity = "e2e-local-engine"
        return self._engine_identity

    def _attestation_runner(
        self, cmd: list[str] | tuple[str, ...], timeout_s: float
    ) -> subprocess.CompletedProcess[str]:
        return self._run(
            list(cmd),
            timeout_s=max(1, int(timeout_s)),
            cwd=self.compose_dir,
            env=self._compose_env(),
        )

    def _effective_compose_sha256(self) -> str:
        from aiagent_core import docker_attestation

        sha, _, _ = docker_attestation.inspect_effective_compose_config(
            self.project,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
            runner=self._attestation_runner,
        )
        self._effective_compose_sha = sha
        return sha

    def step_05_cold_bootstrap_isolation_attestation(self) -> dict[str, Any]:
        assert self.compose_dir is not None
        iso_path = self.compose_dir / "isolation.json"

        # 5a. Prove fail-closed on empty `{}` attestation in production profile.
        att_dir = self.compose_dir / "attestation"
        att_dir.mkdir(parents=True, exist_ok=True)
        iso_path.write_text("{}\n", encoding="utf-8")
        (att_dir / "isolation.json").write_text("{}\n", encoding="utf-8")
        fail_closed_proc = self._dc(
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "python",
            "api",
            "-c",
            "from aiagent_core import config; config.require_isolation('api')",
            timeout_s=60,
        )
        if fail_closed_proc.returncode == 0:
            raise RuntimeError("production fail-closed gate FAILED: api accepted empty {} isolation.json!")

        # 5b. Non-circular cold bootstrap: start `cell` (which doesn't require isolation.json),
        #     inspect all created/running containers + run real live `cell` isolation probe,
        #     evaluate posture, HMAC-sign `isolation.json`, and validate signature!
        cell_up = self._dc("up", "-d", "--no-deps", "cell", timeout_s=90)
        if cell_up.returncode != 0:
            raise RuntimeError(f"failed starting cell for cold bootstrap probe: {cell_up.stderr.strip()}")

        # Inspect all created/running containers in this compose project (`ps -a -q`).
        ps_proc = self._dc("ps", "-a", "-q", timeout_s=30)
        if ps_proc.returncode != 0:
            raise RuntimeError(f"docker compose ps -a -q failed: {ps_proc.stderr.strip()}")
        cids = [ln.strip() for ln in ps_proc.stdout.splitlines() if ln.strip()]
        if not cids:
            raise RuntimeError("no compose containers found for cold bootstrap inspection")

        insp_proc = self._run([self.docker_bin, "inspect", *cids], timeout_s=30)
        if insp_proc.returncode != 0:
            raise RuntimeError(f"docker inspect failed: {insp_proc.stderr.strip()}")
        raw_containers = json.loads(insp_proc.stdout)

        # Ensure backend packages are importable for docker_attestation evaluation & signing.
        pkg_dir = self.repo_root / "backend" / "packages"
        for p in sorted(pkg_dir.iterdir()):
            src = p / "src"
            if src.is_dir() and str(src) not in sys.path:
                sys.path.insert(0, str(src))

        from aiagent_core import docker_attestation

        containers: list[docker_attestation.ContainerInspection] = []
        network_names: set[str] = set()
        for item in raw_containers:
            cfg = item.get("Config") or {}
            hc = item.get("HostConfig") or {}
            ns = item.get("NetworkSettings") or {}
            labels = cfg.get("Labels") or {}
            svc = str(labels.get("com.docker.compose.service") or item.get("Name", "").lstrip("/"))
            nets = tuple(sorted((ns.get("Networks") or {}).keys()))
            network_names.update(nets)
            mounts: list[str] = []
            secret_names: list[str] = []
            for m in item.get("Mounts") or []:
                mount_src = str(m.get("Source") or "")
                mount_dst = str(m.get("Destination") or "")
                if mount_dst.startswith("/run/secrets/"):
                    secret_names.append(mount_dst.removeprefix("/run/secrets/"))
                else:
                    mounts.append(mount_src)
            containers.append(
                docker_attestation.ContainerInspection(
                    service=svc,
                    container_id=str(item.get("Id") or ""),
                    image_id=str(item.get("Image") or ""),
                    user=str(cfg.get("User") or ""),
                    privileged=bool(hc.get("Privileged")),
                    read_only_rootfs=bool(hc.get("ReadonlyRootfs")),
                    cap_drop=tuple(hc.get("CapDrop") or ()),
                    cap_add=tuple(hc.get("CapAdd") or ()),
                    security_opt=tuple(hc.get("SecurityOpt") or ()),
                    pid_mode=str(hc.get("PidMode") or ""),
                    ipc_mode=str(hc.get("IpcMode") or ""),
                    network_mode=str(hc.get("NetworkMode") or ""),
                    networks=nets,
                    mounts=tuple(mounts),
                    secrets=tuple(sorted(set(secret_names))),
                    memory_limit=int(hc.get("Memory") or 0),
                    pids_limit=int(hc.get("PidsLimit") or 0),
                )
            )

        internal_nets: set[str] = set()
        if network_names:
            n_insp = self._run([self.docker_bin, "network", "inspect", *sorted(network_names)], timeout_s=30)
            if n_insp.returncode == 0:
                for n in json.loads(n_insp.stdout):
                    if n.get("Internal") is True and n.get("Name"):
                        internal_nets.add(str(n["Name"]))

        probes = docker_attestation.probe_live_compose_isolation(
            self.project,
            containers=containers,
            internal_networks=internal_nets,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
            run_live_rpc_probe=False,
        )
        engine_id = self._query_engine_identity()
        effective_sha = self._effective_compose_sha256()
        att = docker_attestation.evaluate_container_posture(
            containers,
            internal_networks=internal_nets,
            direct_egress_blocked=probes["direct_egress_blocked"],
            rpc_authenticated=probes["rpc_authenticated"],
            landlock_enforced=probes["landlock_enforced"],
            cgroup_enforced=probes["cgroup_enforced"],
            workspace_isolated=probes["workspace_isolated"],
            verifier="r3:cold-bootstrap",
            deployment_identity=f"e2e-{self.project}",
            engine_identity=engine_id,
            compose_project=self.project,
            effective_compose_sha256=effective_sha,
            attestation_phase=docker_attestation.AttestationPhase.BOOTSTRAP_PROBE.value,
            attestation_generation=1,
            deployment_generation=1,
            probe_details=probes.get("details") if isinstance(probes.get("details"), dict) else None,
        )

        signing_key, verify_key, sig_alg = self._load_attestation_keys()
        signed_att = docker_attestation.sign_docker_attestation(att, signing_key)
        att_dir_iso = att_dir / "isolation.json"
        ok, failures = docker_attestation.write_attestation_atomically(att_dir_iso, signed_att, verify_key=verify_key)
        if not ok:
            raise RuntimeError(
                f"signed cold-bootstrap attestation invalid: {', '.join(failures)} | probes={json.dumps(probes)}"
            )
        os.chmod(att_dir_iso, 0o644)
        if iso_path.exists():
            os.chmod(iso_path, 0o644)

        # Verify `api` container now accepts the signed attestation in production profile!
        verify_proc = self._dc(
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "python",
            "api",
            "-c",
            "from aiagent_core import config; config.require_isolation('api'); print('ATTESTATION_OK')",
            timeout_s=60,
        )
        if verify_proc.returncode != 0 or "ATTESTATION_OK" not in verify_proc.stdout:
            raise RuntimeError(f"api rejected signed isolation.json: {verify_proc.stderr.strip()}")

        return {
            "failClosedOnEmptyVerified": True,
            "probes": probes,
            "signatureAlgorithm": sig_alg,
            "containerCount": len(containers),
            "apiAcceptedSignedAttestation": True,
        }

    def step_06_start_postgres_16(self) -> dict[str, Any]:
        proc = self._dc("up", "-d", "--wait", "postgres", timeout_s=180)
        if proc.returncode != 0:
            raise RuntimeError(f"postgres failed to become healthy: {proc.stderr.strip()}")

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
        if ver.returncode != 0:
            raise RuntimeError(f"psql version check failed: {ver.stderr.strip()}")
        pg_version = ver.stdout.strip()
        if not pg_version.startswith("16."):
            raise RuntimeError(f"expected PostgreSQL 16.x, got {pg_version!r}")
        return {"postgresHealthy": True, "serverVersion": pg_version}

    def step_07_run_migrations_schema_62(self) -> dict[str, Any]:
        mig = self._dc("run", "--rm", "migrate", timeout_s=180)
        if mig.returncode != 0:
            raise RuntimeError(f"migrate failed: {mig.stderr.strip() or mig.stdout.strip()}")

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
            "SELECT COALESCE(MAX(version), 0) FROM aiagent_meta.schema_migrations;",
            timeout_s=30,
        )
        if ver.returncode != 0:
            raise RuntimeError(f"schema_migrations query failed: {ver.stderr.strip()}")
        applied = int(ver.stdout.strip())
        expected_ver = discover_expected_schema_version(self.repo_root)
        if applied != expected_ver:
            raise RuntimeError(f"expected schema version {expected_ver}, got {applied}")

        roles_proc = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            "SELECT rolname FROM pg_roles WHERE rolname LIKE 'aiagent_login_%' ORDER BY rolname;",
            timeout_s=30,
        )
        if roles_proc.returncode != 0:
            raise RuntimeError(f"pg_roles query failed: {roles_proc.stderr.strip()}")
        found_roles = [r.strip() for r in roles_proc.stdout.splitlines() if r.strip()]
        missing_roles = [r for r in EXPECTED_LOGIN_ROLES if r not in found_roles]
        if missing_roles:
            raise RuntimeError(f"missing per-process login roles: {', '.join(missing_roles)}")

        return {"schemaVersion": applied, "loginRoles": found_roles}

    def _diag_logs(self) -> str:
        ps = self._dc("ps", "-a", timeout_s=20)
        logs = self._dc("logs", "--tail=60", timeout_s=30)
        return f"\n--- ps -a ---\n{ps.stdout.strip()}\n--- logs ---\n{(logs.stdout + logs.stderr).strip()}"

    def step_08_start_production_services(self) -> dict[str, Any]:
        env_check = self._compose_env()
        missing_bindings = [k for k in REQUIRED_BINDING_ENV_VARS if not env_check.get(k, "").strip()]
        if missing_bindings or not env_check.get("AIAGENT_ATTESTATION_HOST_DIR", "").strip():
            raise RuntimeError(
                f"missing mandatory binding env vars before production up: {missing_bindings}, "
                f"attestationHostDir={env_check.get('AIAGENT_ATTESTATION_HOST_DIR', '')!r}"
            )
        up = self._dc("up", "-d", "--wait", *ALL_RUNTIME_SERVICES, timeout_s=300)
        if up.returncode != 0:
            raise RuntimeError(f"production stack failed to start: {up.stderr.strip()}{self._diag_logs()}")

        ps = self._dc("ps", "-q", timeout_s=30)
        cids = [c.strip() for c in ps.stdout.splitlines() if c.strip()]
        insp = self._run([self.docker_bin, "inspect", *cids], timeout_s=30)
        if insp.returncode != 0:
            raise RuntimeError(f"docker inspect failed: {insp.stderr.strip()}")

        profiles: dict[str, str] = {}
        for item in json.loads(insp.stdout):
            labels = (item.get("Config") or {}).get("Labels") or {}
            svc = str(labels.get("com.docker.compose.service") or "")
            if svc not in (*CONTROL_SERVICES, "cell"):
                continue
            env_list = (item.get("Config") or {}).get("Env") or []
            env_map = dict(e.split("=", 1) for e in env_list if "=" in e)
            prof = env_map.get("AIAGENT_PROFILE", "")
            profiles[svc] = prof
            if prof != "production":
                raise RuntimeError(f"service {svc} running with AIAGENT_PROFILE={prof!r}, expected 'production'")

        # Upgrade attestation from BOOTSTRAP_PROBE to FULL_RUNTIME_VERIFIED with live RPC probe.
        assert self.compose_dir is not None
        iso_path = self.compose_dir / "isolation.json"
        from aiagent_core import docker_attestation

        full_containers, full_internal_nets = docker_attestation.inspect_running_compose_project(
            self.project,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
        )
        full_probes = docker_attestation.probe_live_compose_isolation(
            self.project,
            containers=full_containers,
            internal_networks=full_internal_nets,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
            run_live_rpc_probe=True,
        )
        engine_id = self._query_engine_identity()
        effective_sha = self._effective_compose_sha256()
        full_att = docker_attestation.evaluate_container_posture(
            full_containers,
            internal_networks=full_internal_nets,
            direct_egress_blocked=full_probes["direct_egress_blocked"],
            rpc_authenticated=full_probes["rpc_authenticated"],
            landlock_enforced=full_probes["landlock_enforced"],
            cgroup_enforced=full_probes["cgroup_enforced"],
            workspace_isolated=full_probes["workspace_isolated"],
            verifier="r3:full-runtime",
            deployment_identity=f"e2e-{self.project}",
            engine_identity=engine_id,
            compose_project=self.project,
            effective_compose_sha256=effective_sha,
            attestation_phase=docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
            attestation_generation=2,
            deployment_generation=1,
            probe_details=full_probes.get("details") if isinstance(full_probes.get("details"), dict) else None,
        )
        signing_key, verify_key, _ = self._load_attestation_keys()
        signed_full = docker_attestation.sign_docker_attestation(full_att, signing_key)
        att_dir_iso = self.compose_dir / "attestation" / "isolation.json"
        f_ok, f_failures = docker_attestation.write_attestation_atomically(
            att_dir_iso, signed_full, verify_key=verify_key
        )
        if not f_ok:
            raise RuntimeError(f"full-runtime attestation upgrade invalid: {', '.join(f_failures)}")
        os.chmod(att_dir_iso, 0o644)
        if iso_path.exists():
            os.chmod(iso_path, 0o644)
        return {
            "servicesStarted": list(ALL_RUNTIME_SERVICES),
            "profiles": profiles,
            "fullRuntimeAttestationVerified": True,
            "fullRuntimeProbes": full_probes,
        }

    def step_09_verify_healthz_and_readyz(self) -> dict[str, Any]:
        h_code, _, h_body = _http_request(f"{self.base_url}/healthz")
        r_code, _, r_body = _http_request(f"{self.base_url}/readyz")
        if h_code != 200:
            raise RuntimeError(f"/healthz returned HTTP {h_code}: {h_body.decode('utf-8', 'replace')}")
        if r_code != 200:
            raise RuntimeError(f"/readyz returned HTTP {r_code}: {r_body.decode('utf-8', 'replace')}")
        h_json = json.loads(h_body.decode("utf-8"))
        r_json = json.loads(r_body.decode("utf-8"))
        if r_json.get("ready") is not True:
            raise RuntimeError(f"/readyz payload not ready: {r_json}")
        # CAMP-J R4 (SPEC-GAP-0097): verify compiled Rust/WASM bundle is served directly by production api
        idx_code, idx_hdrs, idx_body = _http_request(f"{self.base_url}/")
        if idx_code != 200 or b"rust-v8-root" not in idx_body:
            raise RuntimeError(f"GET / did not serve Rust/WASM shell (HTTP {idx_code})")
        if b"react" in idx_body.lower():
            raise RuntimeError("GET / unexpectedly referenced React in production Rust/WASM shell")
        idx_hdrs_l = {k.lower(): v for k, v in idx_hdrs.items()}
        if "no-cache" not in idx_hdrs_l.get("cache-control", "").lower():
            raise RuntimeError(f"GET / missing no-cache Cache-Control: {idx_hdrs_l.get('cache-control')}")
        if "wasm-unsafe-eval" not in idx_hdrs_l.get("content-security-policy", ""):
            raise RuntimeError(f"GET / missing strict CSP: {idx_hdrs_l.get('content-security-policy')}")
        wasm_code, wasm_hdrs, wasm_body = _http_request(f"{self.base_url}/pkg/client_app_web_bg.wasm")
        if wasm_code != 200 or not wasm_body.startswith(b"\x00asm"):
            raise RuntimeError(f"GET /pkg/client_app_web_bg.wasm invalid (HTTP {wasm_code}, len={len(wasm_body)})")
        wasm_hdrs_l = {k.lower(): v for k, v in wasm_hdrs.items()}
        if "immutable" not in wasm_hdrs_l.get("cache-control", "").lower():
            raise RuntimeError(f"WASM asset missing immutable Cache-Control: {wasm_hdrs_l.get('cache-control')}")
        rec_code, rec_hdrs, _ = _http_request(f"{self.base_url}/recovery")
        rec_hdrs_l = {k.lower(): v for k, v in rec_hdrs.items()}
        if rec_code != 200 or "no-store" not in rec_hdrs_l.get("cache-control", "").lower():
            raise RuntimeError(f"GET /recovery invalid (HTTP {rec_code})")
        return {
            "healthzStatus": h_code,
            "healthz": h_json,
            "readyzStatus": r_code,
            "readyz": r_json,
            "rustWebIndexStatus": idx_code,
            "rustWebWasmBytes": len(wasm_body),
            "rustWebRecoveryStatus": rec_code,
        }

    def step_10_owner_registration_and_auth(self) -> dict[str, Any]:
        # Unauthenticated request must return 401.
        unauth_code, _, _ = _http_request(f"{self.base_url}/v1/tasks")
        if unauth_code != 401:
            raise RuntimeError(f"unauthenticated GET /v1/tasks returned {unauth_code}, expected 401")

        # Provision Owner / Tenant via migrate container.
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
        tasks_code, _, tasks_body = _http_request(f"{self.base_url}/v1/tasks", headers=auth_headers)
        if tasks_code != 200:
            raise RuntimeError(
                f"authenticated GET /v1/tasks returned {tasks_code}: {tasks_body.decode('utf-8', 'replace')}"
            )

        status_code, _, status_body = _http_request(f"{self.base_url}/v1/system/status", headers=auth_headers)
        if status_code != 200:
            raise RuntimeError(f"authenticated GET /v1/system/status returned {status_code}")
        sys_status = json.loads(status_body.decode("utf-8"))
        return {
            "unauthenticatedStatus": unauth_code,
            "authenticatedTasksStatus": tasks_code,
            "systemStatusCode": status_code,
            "systemProfile": sys_status.get("profile"),
        }

    def step_11_internal_hmac_rpc_verification(self) -> dict[str, Any]:
        # 11a. api -> tool-gateway valid HMAC RPC + invalid key rejection
        api_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain.rpcwire import RpcAuthError, RpcError\n"
            "tg_ep = os.environ['AIAGENT_TOOL_GATEWAY_ENDPOINT']\n"
            "tg_key = bytes.fromhex(Path(os.environ['AIAGENT_API_TOOL_RPC_KEY_FILE']).read_text().strip())\n"
            "mg_ep = os.environ['AIAGENT_MODEL_GATEWAY_ENDPOINT']\n"
            "mg_key = bytes.fromhex(Path(os.environ['AIAGENT_API_MODEL_RPC_KEY_FILE']).read_text().strip())\n"
            "async def main():\n"
            "  out = {}\n"
            "  cli = RpcClient(tg_ep, 'api', tg_key, timeout_s=10.0)\n"
            "  try:\n"
            "    await cli.call('tool.reconcile', {'tenantId': '01950000-0000-7000-8000-000000000000', "
            "'ownerUserId': '01950000-0000-7000-8000-000000000001', 'intentId': '01950000-0000-7000-8000-000000000002'})\n"
            "    out['api_to_tg'] = 'OK'\n"
            "  except (RpcError, RpcAuthError) as e:\n"
            "    out['api_to_tg'] = getattr(e, 'code', str(e))\n"
            "  bad = RpcClient(tg_ep, 'api', b'\\x00'*32, timeout_s=10.0)\n"
            "  try:\n"
            "    await bad.call('tool.reconcile', {})\n"
            "    out['api_to_tg_bad'] = 'UNEXPECTED_OK'\n"
            "  except (RpcError, RpcAuthError) as e:\n"
            "    out['api_to_tg_bad'] = getattr(e, 'code', str(e))\n"
            "  mcli = RpcClient(mg_ep, 'api', mg_key, timeout_s=15.0)\n"
            "  probe = await mcli.call('model.probe', {'providerId': 'anthropic', 'mode': 'models_api'})\n"
            "  out['api_to_mg_probe_ok'] = bool(probe.get('supported')) and not probe.get('error') and bool(probe.get('discoveredModels'))\n"
            "  out['api_to_mg_models'] = probe.get('discoveredModels') or []\n"
            "  out['api_to_mg_error'] = probe.get('error')\n"
            "  return out\n"
            "print(json.dumps(asyncio.run(main())))\n"
        )
        r_api = self._dc("exec", "-T", "api", "python", "-c", api_script, timeout_s=60)
        if r_api.returncode != 0:
            raise RuntimeError(f"api RPC probe failed: {r_api.stderr.strip()}")
        api_res = json.loads(r_api.stdout.strip().splitlines()[-1])
        if api_res.get("api_to_tg") != "NOT_FOUND":
            raise RuntimeError(f"expected api->tool-gateway NOT_FOUND, got {api_res}")
        if api_res.get("api_to_tg_bad") != "UNAUTHENTICATED":
            raise RuntimeError(f"expected bad-key api->tool-gateway UNAUTHENTICATED, got {api_res}")
        if not api_res.get("api_to_mg_probe_ok"):
            raise RuntimeError(f"model-gateway anthropic models_api probe via Sentinel failed: {api_res}")

        # 11b. tool-gateway -> cell valid HMAC RPC + invalid key rejection
        tg_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain.rpcwire import RpcAuthError, RpcError\n"
            "ep = os.environ['AIAGENT_SANDBOX_ENDPOINT']\n"
            "rk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_RPC_KEY_FILE']).read_text().strip())\n"
            "async def main():\n"
            "  out = {}\n"
            "  cli = RpcClient(ep, 'tool_gateway', rk, timeout_s=10.0)\n"
            "  try:\n"
            "    await cli.call('preview.debug', {'capability': {'bad': True}})\n"
            "    out['tg_to_cell'] = 'OK'\n"
            "  except (RpcError, RpcAuthError) as e:\n"
            "    out['tg_to_cell'] = getattr(e, 'code', str(e))\n"
            "  bad = RpcClient(ep, 'tool_gateway', b'\\x00'*32, timeout_s=10.0)\n"
            "  try:\n"
            "    await bad.call('preview.debug', {'capability': {'bad': True}})\n"
            "    out['tg_to_cell_bad'] = 'UNEXPECTED_OK'\n"
            "  except (RpcError, RpcAuthError) as e:\n"
            "    out['tg_to_cell_bad'] = getattr(e, 'code', str(e))\n"
            "  return out\n"
            "print(json.dumps(asyncio.run(main())))\n"
        )
        r_tg = self._dc("exec", "-T", "tool-gateway", "python", "-c", tg_script, timeout_s=60)
        if r_tg.returncode != 0:
            raise RuntimeError(f"tool-gateway->cell RPC probe failed: {r_tg.stderr.strip()}")
        tg_res = json.loads(r_tg.stdout.strip().splitlines()[-1])
        if tg_res.get("tg_to_cell") != "GRANT_PREVIEW_CAP_MALFORMED":
            raise RuntimeError(f"expected tg->cell GRANT_PREVIEW_CAP_MALFORMED, got {tg_res}")
        if tg_res.get("tg_to_cell_bad") != "UNAUTHENTICATED":
            raise RuntimeError(f"expected bad-key tg->cell UNAUTHENTICATED, got {tg_res}")

        return {**api_res, **tg_res}

    def step_12_gateway_authz_and_secret_separation(self) -> dict[str, Any]:
        list_script = (
            "import json\n"
            "from pathlib import Path\n"
            "p = Path('/run/secrets')\n"
            "print(json.dumps(sorted(x.name for x in p.iterdir()) if p.is_dir() else []))\n"
        )
        found: dict[str, list[str]] = {}
        for svc in ("api", "cell", "edge"):
            proc = self._dc("exec", "-T", svc, "python", "-c", list_script, timeout_s=30)
            if proc.returncode != 0:
                raise RuntimeError(f"secret listing failed on {svc}: {proc.stderr.strip()}")
            found[svc] = json.loads(proc.stdout.strip().splitlines()[-1])

        api_forbidden = {
            "sandbox_rpc_key",
            "sandbox_grant_key",
            "preview_capability_key",
            "anthropic_api_key",
            "github_binding_tokens",
        }
        if set(found["api"]) & api_forbidden:
            raise RuntimeError(f"api holds forbidden secrets: {sorted(set(found['api']) & api_forbidden)}")

        cell_allowed = {"sandbox_rpc_key", "sandbox_grant_key", "preview_capability_key"}
        if set(found["cell"]) != cell_allowed:
            raise RuntimeError(f"cell secrets mismatch: got {found['cell']}, expected {sorted(cell_allowed)}")

        if found["edge"]:
            raise RuntimeError(f"edge must have ZERO secrets, got {found['edge']}")

        # Verify cell has no DB/gateway/core packages installed.
        pkg_proc = self._dc(
            "exec",
            "-T",
            "cell",
            "python",
            "-c",
            "import importlib.util, json; print(json.dumps({k: importlib.util.find_spec(k) is not None for k in ('psycopg','aiagent_gateways','aiagent_core')}))",
            timeout_s=30,
        )
        if pkg_proc.returncode != 0:
            raise RuntimeError(f"cell package check failed: {pkg_proc.stderr.strip()}")
        cell_pkgs = json.loads(pkg_proc.stdout.strip().splitlines()[-1])
        if any(cell_pkgs.values()):
            raise RuntimeError(f"cell contains forbidden packages: {cell_pkgs}")

        return {"secretsByService": found, "cellForbiddenPackages": cell_pkgs}

    def step_13_sandbox_execution_in_cell(self) -> dict[str, Any]:
        exec_script = (
            "import asyncio, json, os, secrets, time\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain import uuid7\n"
            "from aiagent_sandbox.grant import Grant, sign\n"
            "gk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_GRANT_KEY_FILE']).read_text().strip())\n"
            "rk = bytes.fromhex(Path(os.environ['AIAGENT_SANDBOX_RPC_KEY_FILE']).read_text().strip())\n"
            "ep = os.environ['AIAGENT_SANDBOX_ENDPOINT']\n"
            "inner = (\n"
            "  'import json, os, socket\\n'\n"
            "  'net_blocked = False\\n'\n"
            "  'try:\\n'\n"
            "  '  socket.create_connection((\"1.1.1.1\", 443), timeout=2).close()\\n'\n"
            "  'except OSError:\\n'\n"
            "  '  net_blocked = True\\n'\n"
            '  \'print(json.dumps({"uid": os.getuid(), "gid": os.getgid(), "netBlocked": net_blocked, "calc": 6*7}))\'\n'
            ")\n"
            "argv = ('python', '-c', inner)\n"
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
        proc = self._dc("exec", "-T", "tool-gateway", "python", "-c", exec_script, timeout_s=60)
        if proc.returncode != 0:
            raise RuntimeError(f"sandbox exec.run RPC failed: {proc.stderr.strip()}")
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        if res.get("exitCode") != 0:
            raise RuntimeError(f"sandbox command failed: {res}")
        inner_out = json.loads(res["stdout"].strip().splitlines()[-1])
        if (
            inner_out.get("uid") not in (10002, 65534)
            or inner_out.get("netBlocked") is not True
            or inner_out.get("calc") != 42
        ):
            raise RuntimeError(f"sandbox isolation invariant failed: {inner_out}")
        return {"exitCode": res["exitCode"], "inner": inner_out}

    def step_14_browser_execution_and_cgroup_v2(self) -> dict[str, Any]:
        # Start short-lived instance-owned AF_UNIX preview server inside `cell`.
        start_prv = self._dc(
            "exec",
            "-T",
            "cell",
            "python",
            "-c",
            (
                "import json, os, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "sock = Path('/var/lib/aiagent/cells/prv-r1-e2e.sock')\n"
                "sock.unlink(missing_ok=True)\n"
                "code = '''\n"
                "import asyncio, os\n"
                "from pathlib import Path\n"
                "sock = Path('/var/lib/aiagent/cells/prv-r1-e2e.sock')\n"
                "async def handle(r, w):\n"
                "  try:\n"
                "    head = await asyncio.wait_for(r.readuntil(b'\\\\r\\\\n\\\\r\\\\n'), timeout=5.0)\n"
                "    path = head.decode('latin-1').split('\\\\r\\\\n', 1)[0].split(' ')[1]\n"
                "    if path == '/api/broken':\n"
                "      b = b'{\"err\":1}'\n"
                "      w.write(b'HTTP/1.1 500 Internal Server Error\\\\r\\\\nContent-Length: %d\\\\r\\\\nConnection: close\\\\r\\\\n\\\\r\\\\n%s' % (len(b), b))\n"
                "    else:\n"
                "      html = b\"<!doctype html><html><body style='margin:0'><div style='width:900px;height:40px'>r1</div><script>console.error('Leak Bearer r1_secret_999');fetch('/api/broken');</script></body></html>\"\n"
                "      w.write(b'HTTP/1.1 200 OK\\\\r\\\\nContent-Type: text/html\\\\r\\\\nContent-Length: %d\\\\r\\\\nConnection: close\\\\r\\\\n\\\\r\\\\n%s' % (len(html), html))\n"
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
                "  if sock.exists():\n"
                "    break\n"
                "  time.sleep(0.1)\n"
                "st = os.lstat(sock)\n"
                "print(json.dumps({'pid': p.pid, 'ino': st.st_ino, 'sock': str(sock)}))\n"
            ),
            timeout_s=30,
        )
        if start_prv.returncode != 0:
            raise RuntimeError(f"failed starting preview AF_UNIX server in cell: {start_prv.stderr.strip()}")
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
                    "  tenant_id=uuid7(), owner_user_id=uuid7(), project_id='r1-p1', cycle_id='r1-c1',\n"
                    "  workspace_id=uuid7(), task_id=uuid7(), run_id=uuid7(), lease_id=uuid7(),\n"
                    "  preview_instance_id=uuid7(), instance_generation=1, target_port=4173,\n"
                    "  target_url='http://127.0.0.1:4173/', endpoint_ref=endpoint_ref, commit_sha='a'*40,\n"
                    "  wall_ms=30000, memory_bytes=384*1024*1024, pids_max=256, cpu_quota_us=100000,\n"
                    "  expires=int(time.time())+45, attempt_id='r1-dbg-1',\n"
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
                cell_logs = self._dc("logs", "--tail=40", "cell", timeout_s=15)
                raise RuntimeError(
                    f"preview.debug RPC failed: {dbg_proc.stderr.strip()}\n--- cell logs ---\n{cell_logs.stdout.strip()}"
                )
            dbg = json.loads(dbg_proc.stdout.strip().splitlines()[-1])
            if dbg.get("status") != "EXITED" or dbg.get("exitCode") != 0:
                raise RuntimeError(f"preview.debug exited abnormally: {dbg}")
            if dbg.get("cgroupEnforced") is not True:
                raise RuntimeError(f"Browser Cell cgroupEnforced was NOT True: {dbg}")
            report = json.loads(dbg["stdout"])
            if report.get("status") != "OPEN":
                raise RuntimeError(f"unexpected browser debug report: {report}")
            if any("r1_secret_999" in m for m in report.get("consoleErrors") or []):
                raise RuntimeError("browser debug failed to redact Bearer secret")
            return {
                "status": dbg["status"],
                "exitCode": dbg["exitCode"],
                "cgroupEnforced": dbg["cgroupEnforced"],
                "browserReportStatus": report["status"],
                "consoleErrorCount": len(report.get("consoleErrors") or []),
                "networkErrorCount": len(report.get("networkErrors") or []),
            }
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

    def step_15_sentinel_egress_allow_deny(self) -> dict[str, Any]:
        # 15a. Allowed & denied requests through Sentinel from model-gateway
        proxy_script = (
            "import json, os\n"
            "from pathlib import Path\n"
            "import httpx\n"
            "tok = Path(os.environ['AIAGENT_EGRESS_MODEL_TOKEN_FILE']).read_text().strip()\n"
            "proxy = httpx.Proxy('http://sentinel:3128', headers={'Proxy-Authorization': f'Aiagent model_gateway:{tok}'})\n"
            "with httpx.Client(proxy=proxy, trust_env=False, timeout=10.0) as c:\n"
            "  r_allow = c.get('http://e2e-world:8099/allowed-probe')\n"
            "  r_deny = c.get('http://blocked.example.com:80/')\n"
            "print(json.dumps({'allowStatus': r_allow.status_code, 'denyStatus': r_deny.status_code, 'denyHeader': r_deny.headers.get('x-aiagent-egress', '')}))\n"
        )
        p_res = self._dc("exec", "-T", "model-gateway", "python", "-c", proxy_script, timeout_s=30)
        if p_res.returncode != 0:
            raise RuntimeError(f"Sentinel allow/deny probe failed: {p_res.stderr.strip()}")
        proxy_out = json.loads(p_res.stdout.strip().splitlines()[-1])
        if proxy_out.get("allowStatus") != 200:
            raise RuntimeError(f"allowed host via Sentinel did not return 200: {proxy_out}")
        if proxy_out.get("denyStatus") != 403 or proxy_out.get("denyHeader") != "denied":
            raise RuntimeError(f"denied host via Sentinel did not return 403 denied: {proxy_out}")

        # 15b. Direct internet & direct e2e-world blocked from runtime, tool-gateway, cell
        direct_script = (
            "import json, socket\n"
            "def blocked(h, p):\n"
            "  try:\n"
            "    socket.create_connection((h, p), timeout=2).close(); return False\n"
            "  except OSError:\n"
            "    return True\n"
            "def nodns(h):\n"
            "  try:\n"
            "    socket.getaddrinfo(h, 443); return False\n"
            "  except OSError:\n"
            "    return True\n"
            "print(json.dumps({'inetBlocked': blocked('1.1.1.1', 443), 'e2eDirectBlocked': blocked('198.51.101.10', 8443), 'noDns': nodns('example.com')}))\n"
        )
        direct_results: dict[str, dict[str, bool]] = {}
        for svc in ("runtime", "tool-gateway", "cell"):
            d_proc = self._dc("exec", "-T", svc, "python", "-c", direct_script, timeout_s=30)
            if d_proc.returncode != 0:
                raise RuntimeError(f"direct egress probe failed on {svc}: {d_proc.stderr.strip()}")
            d_out = json.loads(d_proc.stdout.strip().splitlines()[-1])
            direct_results[svc] = d_out
            if not (d_out.get("inetBlocked") and d_out.get("e2eDirectBlocked") and d_out.get("noDns")):
                raise RuntimeError(f"direct egress NOT fully blocked on {svc}: {d_out}")

        return {"sentinelProxy": proxy_out, "directBlockedByService": direct_results}

    def step_16_memory_and_automation_main_path(self) -> dict[str, Any]:
        assert self.bearer_token is not None
        auth_json_headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
        }
        # 16a. Create task via authenticated API
        t_code, _, t_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers=auth_json_headers,
            body=json.dumps({"schemaVersion": "1.0", "goal": "R1-04 persistence check"}).encode("utf-8"),
        )
        if t_code not in (200, 201):
            raise RuntimeError(f"POST /v1/tasks failed ({t_code}): {t_body.decode('utf-8', 'replace')}")
        task_id = str(json.loads(t_body.decode("utf-8"))["taskId"])
        self.task_id = task_id

        # 16b. Store encrypted memory source artifact via API -> model-gateway RPC
        src_code, _, src_body = _http_request(
            f"{self.base_url}/v1/tasks/{task_id}/memory/source",
            method="POST",
            headers={"Authorization": f"Bearer {self.bearer_token}", "Content-Type": "text/plain; charset=utf-8"},
            body=b"R1-04 production compose E2E memory artifact payload",
        )
        if src_code not in (200, 201):
            raise RuntimeError(f"POST memory/source failed ({src_code}): {src_body.decode('utf-8', 'replace')}")
        artifact_id = str(json.loads(src_body.decode("utf-8"))["artifactId"])

        # 16c. Create memory record referencing encrypted artifact
        now = datetime.now(UTC)
        mem_payload = {
            "schemaVersion": "1.0",
            "sourceArtifactRef": artifact_id,
            "projectionArtifactRef": artifact_id,
            "recipient": "anthropic",
            "consentBasis": "user_explicit",
            "observedAt": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "expiresAt": (now + timedelta(days=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        m_code, _, m_body = _http_request(
            f"{self.base_url}/v1/tasks/{task_id}/memory",
            method="POST",
            headers=auth_json_headers,
            body=json.dumps(mem_payload).encode("utf-8"),
        )
        if m_code not in (200, 201):
            raise RuntimeError(
                f"POST /v1/tasks/{task_id}/memory failed ({m_code}): {m_body.decode('utf-8', 'replace')}"
            )
        memory_id = str(json.loads(m_body.decode("utf-8"))["memoryId"])
        self.memory_id = memory_id

        # 16d. Verify memory readable via API + relay healthy + PostgreSQL row count
        list_code, _, list_body = _http_request(
            f"{self.base_url}/v1/tasks/{task_id}/memory",
            headers={"Authorization": f"Bearer {self.bearer_token}"},
        )
        if list_code != 200:
            raise RuntimeError(f"GET memory failed ({list_code})")
        items = json.loads(list_body.decode("utf-8")).get("items") or []
        if not any(str(it.get("id") or it.get("memoryId")) == memory_id for it in items):
            raise RuntimeError(f"created memoryId {memory_id} not found in GET memory response: {items}")

        relay_ps = self._dc("ps", "--status", "running", "-q", "relay", timeout_s=30)
        if relay_ps.returncode != 0 or not relay_ps.stdout.strip():
            raise RuntimeError(f"relay container not running: {relay_ps.stderr.strip()}")
        relay_db = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            "SELECT count(*) FROM pg_stat_activity WHERE usename = 'aiagent_login_relay';",
            timeout_s=30,
        )
        if relay_db.returncode != 0 or int(relay_db.stdout.strip()) < 1:
            raise RuntimeError(
                f"relay PostgreSQL session not active: {relay_db.stdout.strip()} {relay_db.stderr.strip()}"
            )

        pg_cnt = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            "SELECT count(*) FROM agent.tasks;",
            timeout_s=30,
        )
        if pg_cnt.returncode != 0 or int(pg_cnt.stdout.strip()) < 1:
            raise RuntimeError(
                f"PostgreSQL task persistence check failed: {pg_cnt.stdout.strip()} {pg_cnt.stderr.strip()}"
            )

        # R17-02: Cross-container Privacy Shared Storage check (API queues -> runtime worker writes -> API downloads)
        dsar_headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
        }
        dsar_code, _, dsar_body = _http_request(
            f"{self.base_url}/v1/privacy/dsar/export",
            method="POST",
            headers=dsar_headers,
            body=json.dumps({"subjectType": "user", "asyncMode": True}).encode("utf-8"),
        )
        if dsar_code != 200:
            raise RuntimeError(
                f"R17-02 DSAR export queue failed (HTTP {dsar_code}): {dsar_body.decode('utf-8', 'replace')}"
            )
        dsar_job_id = str(json.loads(dsar_body.decode("utf-8"))["jobId"])

        worker_maint_script = (
            "import json; "
            "from aiagent_core import config; "
            "from aiagent_core.db import Database; "
            "from aiagent_runtime.worker import RuntimeWorker; "
            "db = Database(config.require_secret('AIAGENT_RUNTIME_DSN'), max_size=2, name='r17-e2e'); "
            "w = RuntimeWorker(db, None, worker_id='r17-e2e-worker'); "
            "res = w.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20); "
            "db.close(); "
            "print(json.dumps({'storageRoot': str(w.privacy_storage_root), 'summary': res}))"
        )
        maint_proc = self._dc("exec", "-T", "runtime", "python", "-c", worker_maint_script, timeout_s=60)
        if maint_proc.returncode != 0:
            raise RuntimeError(f"R17-02 runtime privacy maintenance failed: {maint_proc.stderr.strip()}")
        maint_out = json.loads(maint_proc.stdout.strip().splitlines()[-1])

        dl_code, dl_hdrs, dl_body = _http_request(
            f"{self.base_url}/v1/privacy/dsar/{dsar_job_id}/download",
            headers=dsar_headers,
        )
        if dl_code != 200 or not dl_body:
            raise RuntimeError(
                f"R17-02 DSAR cross-container download failed (HTTP {dl_code}): {dl_body.decode('utf-8', 'replace')}"
            )
        import gzip as _gzip
        import hashlib as _hashlib

        dl_sha = _hashlib.sha256(dl_body).hexdigest()
        hdr_sha = str(dl_hdrs.get("x-artifact-sha256") or "")
        if hdr_sha and hdr_sha != dl_sha:
            raise RuntimeError(f"R17-02 DSAR SHA-256 mismatch: header={hdr_sha} body={dl_sha}")
        first_line = json.loads(_gzip.decompress(dl_body).decode("utf-8").splitlines()[0])
        if first_line.get("jobId") != dsar_job_id:
            raise RuntimeError(f"R17-02 DSAR gzip header jobId mismatch: {first_line}")
        self.privacy_dsar_job_id = dsar_job_id
        self.privacy_dsar_sha256 = dl_sha

        return {
            "taskId": task_id,
            "artifactId": artifact_id,
            "memoryId": memory_id,
            "relayRunning": True,
            "relayPgConnections": int(relay_db.stdout.strip()),
            "postgresTaskCount": int(pg_cnt.stdout.strip()),
            "privacyDsarJobId": dsar_job_id,
            "privacyDsarSha256": dl_sha,
            "privacyStorageRoot": maint_out.get("storageRoot"),
        }

    def step_17_graceful_stop(self) -> dict[str, Any]:
        stop = self._dc("stop", timeout_s=120)
        if stop.returncode != 0:
            raise RuntimeError(f"docker compose stop failed: {stop.stderr.strip()}")
        ps = self._dc("ps", "--status", "running", "-q", timeout_s=30)
        running = [ln.strip() for ln in ps.stdout.splitlines() if ln.strip()]
        if running:
            raise RuntimeError(f"containers still running after graceful stop: {running}")
        return {"stoppedCleanly": True, "volumesPreserved": True}

    def step_18_restart_and_readyz(self) -> dict[str, Any]:
        up = self._dc("up", "-d", "--wait", "postgres", *ALL_RUNTIME_SERVICES, timeout_s=300)
        if up.returncode != 0:
            raise RuntimeError(f"restart failed: {up.stderr.strip()}")
        r_code, _, r_body = _http_request(f"{self.base_url}/readyz")
        if r_code != 200:
            raise RuntimeError(f"/readyz after restart returned HTTP {r_code}: {r_body.decode('utf-8', 'replace')}")
        return {"restarted": True, "readyzStatus": r_code, "readyz": json.loads(r_body.decode("utf-8"))}

    def step_19_data_persistence_after_restart(self) -> dict[str, Any]:
        assert self.bearer_token is not None and self.task_id is not None and self.memory_id is not None
        headers = {"Authorization": f"Bearer {self.bearer_token}"}
        t_code, _, _t_body = _http_request(f"{self.base_url}/v1/tasks/{self.task_id}", headers=headers)
        if t_code != 200:
            raise RuntimeError(f"task {self.task_id} not readable after restart (HTTP {t_code})")
        m_code, _, m_body = _http_request(f"{self.base_url}/v1/tasks/{self.task_id}/memory", headers=headers)
        if m_code != 200:
            raise RuntimeError(f"memories not readable after restart (HTTP {m_code})")
        items = json.loads(m_body.decode("utf-8")).get("items") or []
        mem_found = any(str(it.get("id") or it.get("memoryId")) == self.memory_id for it in items)
        if not mem_found:
            raise RuntimeError(f"memory {self.memory_id} missing after restart")
        privacy_evidence: dict[str, Any] = {}
        if self.privacy_dsar_job_id is not None:
            import hashlib as _hashlib

            dl_code, _, dl_body = _http_request(
                f"{self.base_url}/v1/privacy/dsar/{self.privacy_dsar_job_id}/download",
                headers=headers,
            )
            if dl_code != 200:
                raise RuntimeError(
                    f"R17-02 DSAR artifact not downloadable after restart (HTTP {dl_code}): "
                    f"{dl_body.decode('utf-8', 'replace')}"
                )
            after_sha = _hashlib.sha256(dl_body).hexdigest()
            if after_sha != self.privacy_dsar_sha256:
                raise RuntimeError(
                    f"R17-02 DSAR artifact SHA-256 changed across restart: "
                    f"before={self.privacy_dsar_sha256} after={after_sha}"
                )
            # Advance expiry in PostgreSQL and run worker GC -> subsequent download must return 410
            self._psql(
                f"UPDATE agent.privacy_jobs SET artifact_expires_at = now() - interval '1 hour' "
                f"WHERE id = '{self.privacy_dsar_job_id}'::uuid;"
            )
            gc_script = (
                "import json; "
                "from aiagent_core import config; "
                "from aiagent_core.db import Database; "
                "from aiagent_runtime.worker import RuntimeWorker; "
                "db = Database(config.require_secret('AIAGENT_RUNTIME_DSN'), max_size=2, name='r17-gc'); "
                "w = RuntimeWorker(db, None, worker_id='r17-gc-worker'); "
                "res = w.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20); "
                "db.close(); "
                "print(json.dumps(res))"
            )
            gc_proc = self._dc("exec", "-T", "runtime", "python", "-c", gc_script, timeout_s=60)
            if gc_proc.returncode != 0:
                raise RuntimeError(f"R17-02 expired DSAR GC failed: {gc_proc.stderr.strip()}")
            gc_res = json.loads(gc_proc.stdout.strip().splitlines()[-1])
            if int(gc_res.get("expiredArtifactsDeleted", 0)) < 1:
                raise RuntimeError(f"R17-02 expected expiredArtifactsDeleted >= 1, got {gc_res}")
            exp_code, _, exp_body = _http_request(
                f"{self.base_url}/v1/privacy/dsar/{self.privacy_dsar_job_id}/download",
                headers=headers,
            )
            if exp_code != 410:
                raise RuntimeError(
                    f"R17-02 expected HTTP 410 after expiry + GC, got {exp_code}: {exp_body.decode('utf-8', 'replace')}"
                )
            privacy_evidence = {
                "privacyDsarReadableAfterRestart": True,
                "privacyDsarJobId": self.privacy_dsar_job_id,
                "privacyDsarExpiredGcDeleted": int(gc_res.get("expiredArtifactsDeleted", 0)),
                "privacyDsarPostGcStatus": exp_code,
            }

        return {
            "taskReadableAfterRestart": True,
            "taskId": self.task_id,
            "memoryReadableAfterRestart": True,
            "memoryId": self.memory_id,
            **privacy_evidence,
        }

    def _read_secret_file(self, path: Path) -> bytes:
        try:
            return path.read_bytes()
        except PermissionError:
            proc = self._run(["sudo", "cat", str(path)], timeout_s=15)
            if proc.returncode != 0:
                raise RuntimeError(f"failed reading secret {path.name}: {proc.stderr.strip()}") from None
            return proc.stdout.encode("utf-8")

    def _psql(self, sql: str, *, timeout_s: int = 20) -> str:
        proc = self._dc(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "aiagent",
            "-tAc",
            sql,
            timeout_s=timeout_s,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"psql query failed: {proc.stderr.strip()} | sql={sql[:120]}")
        return proc.stdout.strip()

    def _count_e2e_world_requests(self) -> int:
        proc = self._dc(
            "exec",
            "-T",
            "e2e-world",
            "python",
            "-c",
            (
                "from pathlib import Path; "
                "p = Path('/tmp/e2e-world-requests.jsonl'); "
                "print(len([ln for ln in p.read_text(encoding='utf-8').splitlines() if ln.strip()]) if p.is_file() else 0)"
            ),
            timeout_s=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"failed reading e2e-world request log: {proc.stderr.strip()}")
        return int(proc.stdout.strip().splitlines()[-1])

    def _check_cell_active_procs(self) -> dict[str, Any]:
        proc_script = (
            "import json, os\n"
            "from pathlib import Path\n"
            "me, ppid = os.getpid(), os.getppid()\n"
            "browser_procs, sandbox_children = [], []\n"
            "for entry in Path('/proc').iterdir():\n"
            "  if not entry.name.isdigit(): continue\n"
            "  pid = int(entry.name)\n"
            "  if pid in (1, me, ppid): continue\n"
            "  try:\n"
            "    cmd = (entry / 'cmdline').read_bytes().replace(b'\\x00', b' ').decode('utf-8', 'replace').strip()\n"
            "  except OSError:\n"
            "    continue\n"
            "  if not cmd: continue\n"
            "  low = cmd.lower()\n"
            "  if 'aiagent_sandbox.supervisor' in low or 'socket.create_connection' in low or low == 'runc init': continue\n"
            "  if any(tok in low for tok in ('chromium', 'chrome', 'playwright', 'browser_debug_worker')):\n"
            "    browser_procs.append({'pid': pid, 'cmd': cmd[:120]})\n"
            "  else:\n"
            "    sandbox_children.append({'pid': pid, 'cmd': cmd[:120]})\n"
            "print(json.dumps({'browserProcs': browser_procs, 'sandboxChildren': sandbox_children}))\n"
        )
        proc = self._dc("exec", "-T", "cell", "python", "-c", proc_script, timeout_s=20)
        if proc.returncode != 0:
            raise RuntimeError(f"failed inspecting active processes in cell: {proc.stderr.strip()}")
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def _probe_tool_gateway_revoked(self) -> tuple[str, str]:
        """Verify tool-gateway rejects both Browser Capability (api) and Sandbox Grant (runtime) with ATTESTATION_REQUIRED."""
        api_browser_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain.rpcwire import RpcAuthError, RpcError\n"
            "ep = os.environ['AIAGENT_TOOL_GATEWAY_ENDPOINT']\n"
            "key = bytes.fromhex(Path(os.environ['AIAGENT_API_TOOL_RPC_KEY_FILE']).read_text().strip())\n"
            "async def main():\n"
            "  cli = RpcClient(ep, 'api', key, timeout_s=10.0)\n"
            "  try:\n"
            "    await cli.call('tool.preview_debug', {\n"
            "      'tenantId': '01950000-0000-7000-8000-000000000000',\n"
            "      'ownerUserId': '01950000-0000-7000-8000-000000000001',\n"
            "      'cycleId': 'rev-c1', 'leaseId': '01950000-0000-7000-8000-000000000002',\n"
            "      'previewToken': 'rev-tok', 'targetPort': 4173,\n"
            "      'taskId': '01950000-0000-7000-8000-000000000003',\n"
            "      'runId': '01950000-0000-7000-8000-000000000004', 'path': '/'\n"
            "    })\n"
            "    return {'code': 'UNEXPECTED_OK'}\n"
            "  except (RpcError, RpcAuthError) as exc:\n"
            "    return {'code': getattr(exc, 'code', str(exc))}\n"
            "print(json.dumps(asyncio.run(main())))\n"
        )
        rt_sandbox_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.control import Claim\n"
            "from aiagent_core.rpc import RpcClient\n"
            "from aiagent_domain.rpcwire import RpcAuthError, RpcError\n"
            "ep = os.environ['AIAGENT_TOOL_GATEWAY_ENDPOINT']\n"
            "key = bytes.fromhex(Path(os.environ['AIAGENT_RUNTIME_TOOL_RPC_KEY_FILE']).read_text().strip())\n"
            "claim = Claim('01950000-0000-7000-8000-000000000000', '01950000-0000-7000-8000-000000000001', "
            "'01950000-0000-7000-8000-000000000003', '01950000-0000-7000-8000-000000000004', 1, 1, 'w-rev', 1)\n"
            "async def main():\n"
            "  cli = RpcClient(ep, 'runtime', key, timeout_s=10.0)\n"
            "  try:\n"
            "    await cli.call('tool.submit', {\n"
            "      'claim': claim.to_wire(), 'toolCallId': 'tc-rev-probe',\n"
            "      'tool': 'sandbox_exec', 'args': {'argv': ['python', '-c', 'print(1)'], 'cwdRelative': '.'}\n"
            "    })\n"
            "    return {'code': 'UNEXPECTED_OK'}\n"
            "  except (RpcError, RpcAuthError) as exc:\n"
            "    return {'code': getattr(exc, 'code', str(exc))}\n"
            "print(json.dumps(asyncio.run(main())))\n"
        )
        p_api = self._dc("exec", "-T", "api", "python", "-c", api_browser_script, timeout_s=30)
        if p_api.returncode != 0:
            raise RuntimeError(f"api->tool-gateway revoked browser probe failed: {p_api.stderr.strip()}")
        browser_code = str(json.loads(p_api.stdout.strip().splitlines()[-1]).get("code") or "")

        p_rt = self._dc("exec", "-T", "runtime", "python", "-c", rt_sandbox_script, timeout_s=30)
        if p_rt.returncode != 0:
            raise RuntimeError(f"runtime->tool-gateway revoked sandbox probe failed: {p_rt.stderr.strip()}")
        sandbox_code = str(json.loads(p_rt.stdout.strip().splitlines()[-1]).get("code") or "")
        return browser_code, sandbox_code

    def step_20_verify_live_revocation_and_recovery(self) -> dict[str, Any]:
        """Verify live fail-closed REVOKED attestation, running agent cancellation, scheduler/gateway rejection, legacy fallback prohibition, recovery, drift latency, and Ed25519 key separation."""
        assert self.workdir is not None and self.compose_dir is not None and self.bearer_token is not None
        from aiagent_core import docker_attestation, ops

        att_dir_iso = self.compose_dir / "attestation" / "isolation.json"
        root_iso = self.compose_dir / "isolation.json"
        signing_key, verify_key, sig_alg = self._load_attestation_keys()
        use_ed25519 = sig_alg == "ed25519"

        existing_att: dict[str, Any] = {}
        for cand in (att_dir_iso, root_iso):
            if cand.is_file():
                try:
                    existing_att = json.loads(cand.read_text(encoding="utf-8"))
                    break
                except ValueError:
                    pass

        auth_headers = {"Authorization": f"Bearer {self.bearer_token}"}
        auth_json = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
        }

        # 1. Record baseline e2e-world request count and launch a real slow agent task.
        e2e_before = self._count_e2e_world_requests()
        slow_code, _, slow_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers=auth_json,
            body=json.dumps(
                {
                    "schemaVersion": "1.0",
                    "model": "claude-sonnet-5-5",
                    "goal": "R3 live revocation cancellation probe [BENCH_DELAY_MS:5000] [BENCH_TOOL:sandbox_exec]",
                }
            ).encode("utf-8"),
        )
        if slow_code not in (200, 201):
            raise RuntimeError(
                f"failed creating pre-revocation running task ({slow_code}): {slow_body.decode('utf-8', 'replace')[:300]}"
            )
        cancel_task_id = str(json.loads(slow_body.decode("utf-8"))["taskId"])

        # Poll GET /v1/tasks/{id} over HTTP (~5ms) until runtime marks the run RUNNING.
        cancel_run_id = ""
        pre_revoke_status = ""
        t_submit = time.monotonic()
        run_active_deadline = t_submit + 15.0
        while time.monotonic() < run_active_deadline:
            t_code, _, t_body = _http_request(f"{self.base_url}/v1/tasks/{cancel_task_id}", headers=auth_headers)
            if t_code == 200:
                tdata = json.loads(t_body.decode("utf-8"))
                run_obj = tdata.get("run") or {}
                if run_obj.get("id"):
                    cancel_run_id = str(run_obj["id"])
                pre_revoke_status = str(run_obj.get("state") or "")
                if pre_revoke_status == "RUNNING":
                    break
                if pre_revoke_status in ("SUCCEEDED", "FAILED", "CANCELLED"):
                    break
            time.sleep(0.1)
        pre_revoke_wait_s = round(time.monotonic() - t_submit, 3)
        if not cancel_run_id or pre_revoke_status != "RUNNING":
            e2e_tail = self._dc(
                "exec",
                "-T",
                "e2e-world",
                "tail",
                "-n",
                "5",
                "/tmp/e2e-world-requests.jsonl",  # noqa: S108
                timeout_s=10,
            ).stdout.strip()
            raise RuntimeError(
                f"pre-revocation task {cancel_task_id} (run {cancel_run_id}) was not RUNNING before revocation "
                f"(status={pre_revoke_status!r}, wait={pre_revoke_wait_s}s, e2e_tail={e2e_tail!r})"
            )

        # 2. Immediately atomically write a signed REVOKED attestation to attestation/isolation.json WITHOUT restarting services.
        next_rev_gen = max(3, int(existing_att.get("attestationGeneration") or 0) + 1)
        revoked_rec = docker_attestation.build_revoked_attestation(
            "MANUAL_OPERATOR_REVOCATION",
            failures=("r3_live_revocation_e2e_test",),
            existing=existing_att,
            signing_key=signing_key,
            verifier="r3:live-revocation-e2e",
            diagnostic_summary="R3 live revocation and fail-closed recovery E2E check",
            attestation_generation=next_rev_gen,
            deployment_generation=1,
        )
        t_revoke = time.monotonic()
        wrote_rev = docker_attestation.write_revocation_atomically(att_dir_iso, revoked_rec)
        if not wrote_rev:
            raise RuntimeError("failed atomically writing REVOKED attestation")
        os.chmod(att_dir_iso, 0o644)
        if root_iso.exists():
            os.chmod(root_iso, 0o644)
        e2e_at_revoke = self._count_e2e_world_requests()

        # 3. Verify POST /v1/tasks returns HTTP 503 (ATTESTATION_REQUIRED) without restarting services.
        rev_code, _, rev_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers=auth_json,
            body=json.dumps({"schemaVersion": "1.0", "goal": "R3 revocation fail-closed probe"}).encode("utf-8"),
        )
        rev_body_text = rev_body.decode("utf-8", "replace")
        if rev_code != 503 or "ATTESTATION_REQUIRED" not in rev_body_text:
            raise RuntimeError(
                f"expected HTTP 503 ATTESTATION_REQUIRED on POST /v1/tasks during REVOKED attestation, "
                f"got {rev_code}: {rev_body_text[:300]}"
            )

        # 4. Verify admin/diagnostic paths remain reachable during REVOKED state.
        hz_code, _, _ = _http_request(f"{self.base_url}/healthz")
        if hz_code != 200:
            raise RuntimeError(f"expected /healthz HTTP 200 during REVOKED state, got {hz_code}")
        rz_code, _, _ = _http_request(f"{self.base_url}/readyz")
        if rz_code != 200:
            raise RuntimeError(f"expected /readyz HTTP 200 during REVOKED state, got {rz_code}")
        st_code, _, _ = _http_request(f"{self.base_url}/v1/system/status", headers=auth_headers)
        if st_code != 200:
            raise RuntimeError(f"expected /v1/system/status HTTP 200 during REVOKED state, got {st_code}")
        get_task_id = self.task_id or cancel_task_id
        gt_code, _, _ = _http_request(f"{self.base_url}/v1/tasks/{get_task_id}", headers=auth_headers)
        if gt_code != 200:
            raise RuntimeError(f"expected GET /v1/tasks/{get_task_id} HTTP 200 during REVOKED state, got {gt_code}")

        # 5. Verify tool-gateway rejects Sandbox Grant and Browser Capability issuance with ATTESTATION_REQUIRED.
        browser_cap_code, sandbox_submit_code = self._probe_tool_gateway_revoked()
        if browser_cap_code != "ATTESTATION_REQUIRED":
            raise RuntimeError(
                f"expected tool-gateway tool.preview_debug ATTESTATION_REQUIRED while revoked, got {browser_cap_code!r}"
            )
        if sandbox_submit_code != "ATTESTATION_REQUIRED":
            raise RuntimeError(
                f"expected tool-gateway tool.submit ATTESTATION_REQUIRED while revoked, got {sandbox_submit_code!r}"
            )

        # 6. Verify Scheduler-based execution rejection while revoked (insert due one_shot schedule, wait 2.5s).
        scope_row = self._psql(
            f"SELECT tenant_id || '|' || owner_user_id || '|' || workspace_id "
            f"FROM agent.tasks WHERE id = '{get_task_id}' LIMIT 1;"
        )
        if not scope_row or scope_row.count("|") < 2:
            raise RuntimeError(f"failed resolving tenant/owner/workspace scope for scheduler check: {scope_row!r}")
        s_tenant, s_owner, s_ws = [part.strip() for part in scope_row.split("|", 2)]
        sched_id = self._psql("SELECT gen_random_uuid()::text;")
        sched_goal = f"R3 revoked scheduler rejection probe {sched_id[:8]}"
        self._psql(
            "INSERT INTO agent.schedules("
            "tenant_id, id, owner_user_id, workspace_id, kind, timezone_id, run_at, goal_text, next_fire_at, enabled"
            f") VALUES ('{s_tenant}', '{sched_id}', '{s_owner}', '{s_ws}', 'one_shot', 'UTC', "
            f"now() - interval '5 seconds', '{sched_goal}', now() - interval '5 seconds', true);"
        )
        try:
            time.sleep(2.5)
            sched_occ_count = int(
                self._psql(f"SELECT count(*) FROM agent.schedule_occurrences WHERE schedule_id = '{sched_id}';") or "0"
            )
            sched_task_count = int(
                self._psql(f"SELECT count(*) FROM agent.tasks WHERE created_from_schedule_id = '{sched_id}';") or "0"
            )
            if sched_occ_count != 0 or sched_task_count != 0:
                raise RuntimeError(
                    f"scheduler dispatched while revoked: occurrences={sched_occ_count}, tasks={sched_task_count}"
                )
        finally:
            self._psql(f"UPDATE agent.schedules SET enabled = false, next_fire_at = NULL WHERE id = '{sched_id}';")

        # 7. Verify Running Agent Safe Cancellation (runtime detects revocation, releases claim, records ATTESTATION_REVOKED).
        cancelled_run_status = ""
        revocation_audit_code = ""
        cancel_elapsed_s: float | None = None
        cancel_deadline = t_revoke + 16.0
        while time.monotonic() < cancel_deadline:
            c_row = self._psql(
                "SELECT r.status_code || '|' || "
                "(r.lease_expires_at IS NULL OR r.lease_expires_at <= now())::text || '|' || "
                "COALESCE((SELECT j.last_error_code FROM queue.jobs j "
                f"WHERE j.payload->>'runId' = '{cancel_run_id}' ORDER BY j.id DESC LIMIT 1), '') || '|' || "
                "COALESCE((SELECT a.outcome_code FROM queue.job_attempts a JOIN queue.jobs j ON j.id = a.job_id "
                f"WHERE j.payload->>'runId' = '{cancel_run_id}' ORDER BY a.attempt_fence DESC LIMIT 1), '') "
                f"FROM agent.runs r WHERE r.id = '{cancel_run_id}';"
            )
            if c_row and c_row.count("|") >= 3:
                r_st, r_rel, j_err, a_out = [p.strip() for p in c_row.split("|", 3)]
                cancelled_run_status = r_st
                audit_code = a_out or j_err
                if r_rel == "true" and (
                    audit_code == "ATTESTATION_REVOKED" or r_st in ("CANCELLED", "FAILED", "PAUSED")
                ):
                    revocation_audit_code = audit_code or f"RUN_{r_st}"
                    cancel_elapsed_s = round(time.monotonic() - t_revoke, 3)
                    break
            time.sleep(0.5)
        if cancel_elapsed_s is None or cancelled_run_status == "SUCCEEDED":
            e2e_tail = self._dc(
                "exec",
                "-T",
                "e2e-world",
                "tail",
                "-n",
                "5",
                "/tmp/e2e-world-requests.jsonl",  # noqa: S108
                timeout_s=10,
            ).stdout.strip()
            rt_logs = self._dc("logs", "--tail", "15", "runtime", timeout_s=10).stdout.strip()
            raise RuntimeError(
                f"running agent task {cancel_task_id} (run {cancel_run_id}) was NOT safely cancelled on revocation: "
                f"status={cancelled_run_status!r}, audit={revocation_audit_code!r}, "
                f"pre_revoke={pre_revoke_status!r}@{pre_revoke_wait_s}s, "
                f"e2e_tail={e2e_tail!r}, runtime_tail={rt_logs[-600:]!r}"
            )

        # 8. Verify Sandbox / Browser stop & resource reclamation inside `cell`.
        cell_procs = self._check_cell_active_procs()
        active_browser_cnt = len(cell_procs.get("browserProcs") or [])
        orphaned_sandbox_cnt = len(cell_procs.get("sandboxChildren") or [])
        if active_browser_cnt != 0 or orphaned_sandbox_cnt != 0:
            raise RuntimeError(f"cell retained active browser/sandbox processes after revocation: {cell_procs}")

        # 9. Verify no duplicate external side effects in e2e-world during the revoked window.
        e2e_after_revoked = self._count_e2e_world_requests()
        if e2e_after_revoked > e2e_before + 1:
            raise RuntimeError(
                f"duplicate external side effects detected while revoked: "
                f"before={e2e_before}, at_revoke={e2e_at_revoke}, after_revoked={e2e_after_revoked}"
            )

        # 10. Legacy File Fallback Prohibition check: stale root isolation.json present while attestation/isolation.json removed -> STILL 503.
        if existing_att:
            root_iso.write_text(json.dumps(existing_att, indent=2) + "\n", encoding="utf-8")
            os.chmod(root_iso, 0o644)
        att_dir_iso.unlink(missing_ok=True)
        fb_code, _, fb_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers=auth_json,
            body=json.dumps({"schemaVersion": "1.0", "goal": "R3 legacy fallback prohibition probe"}).encode("utf-8"),
        )
        if fb_code != 503:
            raise RuntimeError(
                f"legacy file fallback was NOT prohibited (expected 503, got {fb_code}): "
                f"{fb_body.decode('utf-8', 'replace')[:300]}"
            )

        # 11. Re-attest to FULL_RUNTIME_VERIFIED (atomic replace in attestation/isolation.json) and verify recovery task SUCCEEDS!
        full_containers, full_internal_nets = docker_attestation.inspect_running_compose_project(
            self.project,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
        )
        full_probes = docker_attestation.probe_live_compose_isolation(
            self.project,
            containers=full_containers,
            internal_networks=full_internal_nets,
            compose_files=self.compose_files,
            docker_bin=self.docker_bin,
            run_live_rpc_probe=True,
        )
        engine_id = self._query_engine_identity()
        effective_sha = self._effective_compose_sha256()
        full_att = docker_attestation.evaluate_container_posture(
            full_containers,
            internal_networks=full_internal_nets,
            direct_egress_blocked=full_probes["direct_egress_blocked"],
            rpc_authenticated=full_probes["rpc_authenticated"],
            landlock_enforced=full_probes["landlock_enforced"],
            cgroup_enforced=full_probes["cgroup_enforced"],
            workspace_isolated=full_probes["workspace_isolated"],
            verifier="r3:live-recovery-e2e",
            deployment_identity=f"e2e-{self.project}",
            engine_identity=engine_id,
            compose_project=self.project,
            effective_compose_sha256=effective_sha,
            attestation_phase=docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
            attestation_generation=4,
            deployment_generation=1,
            probe_details=full_probes.get("details") if isinstance(full_probes.get("details"), dict) else None,
        )
        signed_full = docker_attestation.sign_docker_attestation(full_att, signing_key)
        f_ok, f_failures = docker_attestation.write_attestation_atomically(
            att_dir_iso, signed_full, verify_key=verify_key
        )
        if not f_ok:
            raise RuntimeError(f"failed re-attesting FULL_RUNTIME_VERIFIED: {', '.join(f_failures)}")
        os.chmod(att_dir_iso, 0o644)
        if root_iso.exists():
            os.chmod(root_iso, 0o644)

        rec_code, _, rec_body = _http_request(
            f"{self.base_url}/v1/tasks",
            method="POST",
            headers=auth_json,
            body=json.dumps(
                {"schemaVersion": "1.0", "model": "claude-sonnet-5-5", "goal": "R3 recovery task check"}
            ).encode("utf-8"),
        )
        if rec_code not in (200, 201):
            raise RuntimeError(
                f"expected POST /v1/tasks HTTP 201 after recovery re-attestation, got {rec_code}: "
                f"{rec_body.decode('utf-8', 'replace')[:300]}"
            )
        recovered_task_id = str(json.loads(rec_body.decode("utf-8"))["taskId"])

        recovered_run_status = ""
        rec_deadline = time.monotonic() + 20.0
        while time.monotonic() < rec_deadline:
            recovered_run_status = self._psql(
                f"SELECT status_code FROM agent.runs WHERE task_id = '{recovered_task_id}' ORDER BY created_at DESC LIMIT 1;"
            )
            if recovered_run_status == "SUCCEEDED":
                break
            time.sleep(0.5)
        if recovered_run_status != "SUCCEEDED":
            raise RuntimeError(
                f"recovery task {recovered_task_id} did not reach SUCCEEDED (status={recovered_run_status!r})"
            )

        # 12. Lightweight Drift Check Latency check via ops.check_docker_attestation_drift().
        drift_paths = ops.DeployPaths.from_repo(self.workdir, isolation_file=att_dir_iso)
        drift_state = ops.DeploymentState(
            deploymentIdentity=f"e2e-{self.project}",
            deploymentMode="docker",
            resourceProfile=self.profile,
            composeProject=self.project,
            composeOverlays=(f"compose.{self.profile}.yaml", "compose.prod-e2e.test.yaml"),
            dockerContext="default",
            imagePrefix=self.image_prefix,
            imageTag=self.tag,
            port=self.port,
            isolationAttestationPath=str(att_dir_iso),
            bootstrapState="READY",
            profile="production",
            dockerEngineId=engine_id,
            deploymentGeneration=1,
            attestationGeneration=4,
        )
        drift_vk_file = self.workdir / ".e2e-verify-key.pub"
        drift_vk_file.write_bytes(verify_key)
        os.chmod(drift_vk_file, 0o600)
        try:
            drift_env = {**self._compose_env(), "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(drift_vk_file)}
            t_drift = time.monotonic()
            drift_res = ops.check_docker_attestation_drift(
                drift_paths,
                state=drift_state,
                project=self.project,
                docker_context="default",
                expected_deployment_identity=f"e2e-{self.project}",
                target=att_dir_iso,
                docker_bin=self.docker_bin,
                runner=self._attestation_runner,
                env=drift_env,
            )
            drift_elapsed_ms = round((time.monotonic() - t_drift) * 1000.0, 2)
        finally:
            drift_vk_file.unlink(missing_ok=True)
        if drift_res.get("ok") is not True or drift_res.get("driftDetected") is not False:
            raise RuntimeError(f"post-recovery drift check failed: {drift_res}")

        # 13. Verify Ed25519 key separation: attestation_signing_key NOT in api or cell; attestation_verify_key IN api.
        list_script = (
            "import json\n"
            "from pathlib import Path\n"
            "p = Path('/run/secrets')\n"
            "print(json.dumps(sorted(x.name for x in p.iterdir()) if p.is_dir() else []))\n"
        )
        svc_secrets: dict[str, list[str]] = {}
        for svc in ("api", "cell"):
            proc = self._dc("exec", "-T", svc, "python", "-c", list_script, timeout_s=30)
            if proc.returncode != 0:
                raise RuntimeError(f"failed listing /run/secrets on {svc}: {proc.stderr.strip()}")
            svc_secrets[svc] = json.loads(proc.stdout.strip().splitlines()[-1])

        if "attestation_signing_key" in svc_secrets["api"]:
            raise RuntimeError("Ed25519 key separation violated: attestation_signing_key present in api")
        if "attestation_signing_key" in svc_secrets["cell"]:
            raise RuntimeError("Ed25519 key separation violated: attestation_signing_key present in cell")
        if "attestation_verify_key" not in svc_secrets["api"]:
            raise RuntimeError(
                f"Ed25519 key separation violated: attestation_verify_key missing in api ({svc_secrets['api']})"
            )

        return {
            "revokedPostTasksStatus": rev_code,
            "revokedPostTasksErrorCode": "ATTESTATION_REQUIRED",
            "revokedHealthzStatus": hz_code,
            "revokedReadyzStatus": rz_code,
            "revokedSystemStatusCode": st_code,
            "revokedGetTaskStatus": gt_code,
            "cancelledTaskId": cancel_task_id,
            "cancelledRunId": cancel_run_id,
            "cancelledRunStatus": cancelled_run_status,
            "revocationAuditCode": revocation_audit_code,
            "cancelElapsedS": cancel_elapsed_s,
            "schedulerRejectedWhileRevoked": True,
            "schedulerOccurrencesWhileRevoked": sched_occ_count,
            "toolGatewayBrowserCapRejectedCode": browser_cap_code,
            "toolGatewaySandboxSubmitRejectedCode": sandbox_submit_code,
            "cellActiveBrowserProcs": active_browser_cnt,
            "cellOrphanedSandboxProcs": orphaned_sandbox_cnt,
            "e2eWorldRequestsBefore": e2e_before,
            "e2eWorldRequestsAtRevoke": e2e_at_revoke,
            "e2eWorldRequestsAfterRevoked": e2e_after_revoked,
            "noDuplicateExternalSideEffects": e2e_after_revoked <= e2e_before + 1,
            "legacyFallbackBlockedStatus": fb_code,
            "legacyFallbackProhibited": fb_code == 503,
            "recoveredPostTasksStatus": rec_code,
            "recoveredTaskId": recovered_task_id,
            "recoveredRunStatus": recovered_run_status,
            "recoveredTaskCompleted": recovered_run_status == "SUCCEEDED",
            "driftDetected": bool(drift_res.get("driftDetected")),
            "driftCheckElapsedMs": drift_elapsed_ms,
            "signingKeyAbsentInApi": "attestation_signing_key" not in svc_secrets["api"],
            "signingKeyAbsentInCell": "attestation_signing_key" not in svc_secrets["cell"],
            "verifyKeyPresentInApi": "attestation_verify_key" in svc_secrets["api"],
            "usedEd25519": use_ed25519,
        }

    def step_21_clean_teardown(self) -> dict[str, Any]:
        down_rc = 0
        if self.compose_dir is not None and self.compose_files:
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
        self._torn_down = True
        return {"composeDownRc": down_rc, "workdirRemoved": removed_dir}

    def _step_dispatch(self) -> list[tuple[int, str, Any]]:
        return [
            (1, "verify_production_images", self.step_01_verify_production_images),
            (2, "prepare_isolated_workdir", self.step_02_prepare_isolated_workdir),
            (3, "generate_production_secrets", self.step_03_generate_production_secrets),
            (4, "verify_production_networks", self.step_04_verify_production_networks),
            (5, "cold_bootstrap_isolation_attestation", self.step_05_cold_bootstrap_isolation_attestation),
            (6, "start_postgres_16", self.step_06_start_postgres_16),
            (7, "run_migrations_schema_62", self.step_07_run_migrations_schema_62),
            (8, "start_production_services", self.step_08_start_production_services),
            (9, "verify_healthz_and_readyz", self.step_09_verify_healthz_and_readyz),
            (10, "owner_registration_and_auth", self.step_10_owner_registration_and_auth),
            (11, "internal_hmac_rpc_verification", self.step_11_internal_hmac_rpc_verification),
            (12, "gateway_authz_and_secret_separation", self.step_12_gateway_authz_and_secret_separation),
            (13, "sandbox_execution_in_cell", self.step_13_sandbox_execution_in_cell),
            (14, "browser_execution_and_cgroup_v2", self.step_14_browser_execution_and_cgroup_v2),
            (15, "sentinel_egress_allow_deny", self.step_15_sentinel_egress_allow_deny),
            (16, "memory_and_automation_main_path", self.step_16_memory_and_automation_main_path),
            (17, "graceful_stop", self.step_17_graceful_stop),
            (18, "restart_and_readyz", self.step_18_restart_and_readyz),
            (19, "data_persistence_after_restart", self.step_19_data_persistence_after_restart),
            (20, "verify_live_revocation_and_recovery", self.step_20_verify_live_revocation_and_recovery),
            (21, "clean_teardown", self.step_21_clean_teardown),
        ]

    def run_all(self) -> dict[str, Any]:
        started_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        t_all = time.monotonic()
        results: list[StepResult] = []
        aborted_by: str | None = None

        for step_num, step_name, fn in self._step_dispatch():
            if aborted_by is not None and step_name != "clean_teardown":
                results.append(
                    StepResult(
                        step=step_num,
                        name=step_name,
                        status="FAIL",
                        duration_s=0.0,
                        evidence={"skippedAfterFailure": aborted_by},
                    )
                )
                continue
            if aborted_by is not None and step_name == "clean_teardown" and self.keep_on_failure:
                results.append(
                    StepResult(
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
                    StepResult(
                        step=step_num,
                        name=step_name,
                        status="PASS",
                        duration_s=time.monotonic() - t0,
                        evidence=evidence,
                    )
                )
            except Exception as exc:
                results.append(
                    StepResult(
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
        return build_report(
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
    parser = argparse.ArgumentParser(description="Real Production Compose E2E Harness (Campaign R1-04)")
    parser.add_argument("--profile", default="core-2g", choices=["core-2g", "standard-4g"])
    parser.add_argument("--image-prefix", default="aiagent")
    parser.add_argument("--tag", default="dev")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--project", default=None)
    parser.add_argument("--repo-root", type=Path, default=_default_repo_root())
    parser.add_argument("--out", type=Path, default=None, help="Write structured JSON report to this path")
    parser.add_argument("--keep-on-failure", action="store_true", help="Skip teardown if an earlier step fails")
    ns = parser.parse_args(argv)

    harness = ProdComposeE2EHarness(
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
