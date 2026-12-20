"""R11 Production Deployment Wiring, Security Negative Tests & Real Rust + PG15 E2E.

Covers:
- R11-01: Dedicated formal Device Gateway packaging, hash-locked runtime deps, Dockerfile & build.sh invariants.
- R11-02: Production Compose authority wiring, strict caller-scoped secret isolation, idempotent gen-secrets.sh,
          fail-closed MISPLACED_SECRET detection, and canonical Docker isolation attestation verification.
- R11-03: Live connectivity lifecycle (all 5 modes), no unneeded sidecars, unpublish blocking external Host,
          atomic rollback on Compose failure, and config-vs-Compose drift detection.
- R11-04: Narrow Ingress trust topology (pinned /28 subnets & /32 proxy IPs, /0 rejection).
- R11-05: Real PostgreSQL (least-privilege `api` + `relay` roles with migration 0069 RLS) + real `device_routes.py`
          + real `DeviceGatewayServer` (`AgentPostgresPairingBridge`) + real Rust `device_wss_client` 15-step E2E
          including pairing replay rejection, cross-tenant rejection, caller escalation rejection, E-stop, and revoke.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_api.connectivity import validate_host_header
from aiagent_api.device_routes import build_device_router
from aiagent_core import connectivity_setup, ops
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_gateways.device_gates import (
    evaluate_device_production_gates,
    parse_trusted_proxy_cidrs,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"


def _ensure_device_gateway_importable() -> None:
    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))


# ---------------------------------------------------------------------------
# R11-01: Device Gateway Production Image & Formal Packaging
# ---------------------------------------------------------------------------


def test_r11_01_formal_packaging_lockfile_and_dockerfile_invariants() -> None:
    pyproject = BACKEND_DIR / "device_gateway" / "pyproject.toml"
    req_in = BACKEND_DIR / "device_gateway" / "requirements-runtime.in"
    req_lock = BACKEND_DIR / "device_gateway" / "requirements-runtime.lock"
    dockerfile = REPO_ROOT / "deploy" / "docker" / "Dockerfile.device-gateway"
    build_sh = REPO_ROOT / "deploy" / "docker" / "build.sh"

    assert pyproject.is_file()
    assert req_in.is_file()
    assert req_lock.is_file()
    assert dockerfile.is_file()

    py_text = pyproject.read_text(encoding="utf-8")
    assert 'name = "aiagent-device-gateway"' in py_text
    assert '"device_gateway.schemas" = ["*.json"]' in py_text

    lock_text = req_lock.read_text(encoding="utf-8")
    assert "--hash=sha256:" in lock_text
    assert "pynacl==" in lock_text.lower()
    assert "psycopg==" in lock_text.lower()
    assert "websockets==" in lock_text.lower()
    assert "jsonschema==" in lock_text.lower()
    assert "playwright" not in lock_text.lower()

    df_text = dockerfile.read_text(encoding="utf-8")
    assert "@sha256:" in df_text
    assert "--require-hashes" in df_text
    assert "USER 10001:10001" in df_text
    assert 'ENTRYPOINT ["python", "-m", "device_gateway.server"]' in df_text
    assert "ENV PYTHONPATH" not in df_text

    bsh_text = build_sh.read_text(encoding="utf-8")
    assert "Dockerfile.device-gateway" in bsh_text
    assert "device-gateway" in bsh_text
    assert "DEVICE_PRODUCTION_DISABLED" in bsh_text


# ---------------------------------------------------------------------------
# R11-02: Production Compose Authority Wiring, Secret Isolation & Attestation
# ---------------------------------------------------------------------------


def test_r11_02_compose_secret_isolation_and_gen_secrets_idempotency(tmp_path: Path) -> None:
    compose_dg = yaml.safe_load(
        (REPO_ROOT / "deploy" / "compose" / "compose.device-gateway.yaml").read_text(encoding="utf-8")
    )
    app_svc = compose_dg["services"]["app"]
    dg_svc = compose_dg["services"]["device-gateway"]

    # Consolidated app carries caller-scoped RPC keys (mapped per child by app_supervisor) + control signing key
    assert set(app_svc["secrets"]) == {"api_device_rpc_key", "tool_device_rpc_key", "device_control_signing_key"}
    assert app_svc["environment"]["AIAGENT_DEVICE_STRICT_SECRET_SCOPING"] == "1"
    assert "AIAGENT_API_DEVICE_GATEWAY_RPC_KEY_FILE" in app_svc["environment"]
    assert "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE" in app_svc["environment"]
    assert "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE" in app_svc["environment"]

    assert set(dg_svc["secrets"]) == {"relay_dsn", "device_gateway_rpc_keys", "attestation_verify_key"}
    assert "device_control_signing_key" not in dg_svc["secrets"]
    assert "api_dsn" not in dg_svc["secrets"]
    assert "pg_superuser_password" not in dg_svc["secrets"]
    assert dg_svc["image"].endswith("/device-gateway:${TAG:-dev}")
    assert dg_svc["read_only"] is True
    assert dg_svc["user"] == "10001:10001"
    assert dg_svc["profiles"] == ["device"]

    # Run gen-secrets.sh twice to verify idempotency and format
    sec_dir = tmp_path / "secrets"
    gen_script = REPO_ROOT / "deploy" / "scripts" / "gen-secrets.sh"
    res1 = subprocess.run(
        ["sh", str(gen_script)],
        env={**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)},
        capture_output=True,
        text=True,
        check=True,
    )
    assert res1.returncode == 0

    api_key = (sec_dir / "api_device_rpc_key").read_text(encoding="utf-8").strip()
    tool_key = (sec_dir / "tool_device_rpc_key").read_text(encoding="utf-8").strip()
    gw_keys = (sec_dir / "device_gateway_rpc_keys").read_text(encoding="utf-8").strip()
    ctrl_key = (sec_dir / "device_control_signing_key").read_text(encoding="utf-8").strip()

    assert len(api_key) == 64 and len(tool_key) == 64 and len(ctrl_key) == 64
    assert api_key != tool_key
    assert gw_keys == f"tool_gateway={tool_key},api={api_key}"

    # Second run must NOT overwrite existing secrets
    res2 = subprocess.run(
        ["sh", str(gen_script)],
        env={**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)},
        capture_output=True,
        text=True,
        check=True,
    )
    assert res2.returncode == 0
    assert (sec_dir / "api_device_rpc_key").read_text(encoding="utf-8").strip() == api_key
    assert (sec_dir / "tool_device_rpc_key").read_text(encoding="utf-8").strip() == tool_key
    assert (sec_dir / "device_control_signing_key").read_text(encoding="utf-8").strip() == ctrl_key


def test_r11_02_misplaced_secret_and_attestation_negative_gates(tmp_path: Path) -> None:
    _ensure_device_gateway_importable()
    from device_gateway.attestation import verify_production_isolation_attestation

    rpc_file = tmp_path / "rpc_key"
    rpc_file.write_text("aa" * 32, encoding="utf-8")
    sign_file = tmp_path / "sign_key"
    sign_file.write_text("bb" * 32, encoding="utf-8")

    base_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEVICE_ENABLED": "1",
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED": "1",
        "AIAGENT_DEVICE_GATEWAY_ENDPOINT": "tcp:device-gateway:7104",
        "AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE": str(rpc_file),
        "AIAGENT_DEVICE_TRUSTED_EDGE_PROXY": "1",
        "AIAGENT_TRUSTED_PROXY_CIDRS": "172.30.241.10/32",
        "AIAGENT_DEVICE_REQUIRE_SIGNED_RECEIPT": "1",
    }

    # 1. device_gateway MUST fail closed if control signing key is mounted
    dg_bad = evaluate_device_production_gates(
        profile="production",
        env={**base_env, "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(sign_file)},
        service_role="device_gateway",
    )
    assert dg_bad.allowed is False
    assert "MISPLACED_SECRET:AIAGENT_DEVICE_CONTROL_SIGNING_KEY" in dg_bad.remaining_gates

    # 2. api with strict scoping MUST fail closed if control signing key is mounted
    api_bad = evaluate_device_production_gates(
        profile="production",
        env={
            **base_env,
            "AIAGENT_DEVICE_STRICT_SECRET_SCOPING": "1",
            "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE": str(sign_file),
        },
        service_role="api",
    )
    assert api_bad.allowed is False
    assert "MISPLACED_SECRET:AIAGENT_DEVICE_CONTROL_SIGNING_KEY" in api_bad.remaining_gates

    # 3. tool_gateway MUST fail closed if control signing key is missing
    tg_bad = evaluate_device_production_gates(
        profile="production",
        env=base_env,
        service_role="tool_gateway",
    )
    assert tg_bad.allowed is False
    assert "AIAGENT_DEVICE_CONTROL_SIGNING_KEY" in tg_bad.remaining_gates

    # 4. Canonical 12-invariant isolation attestation parity verification (HF-03)
    from aiagent_core import docker_attestation

    from device_gateway.attestation import DeviceGatewayAttestationGuard

    att_file = tmp_path / "isolation.json"
    vkey_file = tmp_path / "verify_key"
    secret = b"r11-attestation-hmac-secret-32-bytes!!"
    vkey_file.write_bytes(secret)

    base_att_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DOCKER_ISOLATION_REQUIRED": "1",
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(att_file),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(vkey_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-r11-test",
        "AIAGENT_COMPOSE_PROJECT": "aiagent_r11",
        "AIAGENT_ENGINE_IDENTITY": "docker-engine-r11",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "deadbeef" * 8,
        "AIAGENT_MIN_ATTESTATION_GENERATION": "2",
        "AIAGENT_DEVICE_RESTORE_INCARNATION": "1",
        "AIAGENT_SELF_CONTAINER_ID": "abc123def4567890",
    }

    # Missing file -> fail closed
    ok_miss, reason_miss = verify_production_isolation_attestation(env=base_att_env)
    assert ok_miss is False and reason_miss == "attestation_unreadable"

    def _make_canonical_att(**overrides: Any) -> dict[str, Any]:
        now_dt = datetime.now(tz=UTC)
        doc: dict[str, Any] = {
            "schemaVersion": docker_attestation.DOCKER_ATTESTATION_SCHEMA_VERSION,
            "mode": "docker",
            "attestationPhase": docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
            "attestationGeneration": 2,
            "deploymentGeneration": 1,
            "deploymentIdentity": "dep-r11-test",
            "composeProject": "aiagent_r11",
            "engineIdentity": "docker-engine-r11",
            "effectiveComposeSha256": "deadbeef" * 8,
            "networkSecurityConfigSha256": "cafebabe" * 8,
            "verifier": "aiagent-ops:docker-attest",
            "verifiedAt": now_dt.isoformat().replace("+00:00", "Z"),
            "expiresAt": (now_dt + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            "containerIds": {"api": "111122223333", "device-gateway": "abc123def4567890"},
            "imageDigests": {"api": "sha256:" + "11" * 32, "device-gateway": "sha256:" + "22" * 32},
            "restoreIncarnation": 1,
            **{k: True for k in docker_attestation.REQUIRED_DOCKER_ATTESTATION},
        }
        doc.update(overrides)
        return docker_attestation.sign_docker_attestation(doc, secret)

    # Valid canonical attestation passes BOTH core validator and device_gateway guard
    valid_att = _make_canonical_att()
    att_file.write_text(json.dumps(valid_att), encoding="utf-8")
    core_ok, core_fails = docker_attestation.validate_docker_attestation(
        valid_att,
        hmac_key=secret,
        require_signature=True,
        require_bindings=True,
        expected_deployment_identity="dep-r11-test",
        expected_compose_project="aiagent_r11",
        expected_engine_identity="docker-engine-r11",
        expected_effective_compose_sha256="deadbeef" * 8,
        min_generation=2,
    )
    assert core_ok is True and core_fails == ()

    guard = DeviceGatewayAttestationGuard(base_att_env, expected_restore_incarnation=1)
    res_valid = guard.check()
    assert res_valid.ok is True and res_valid.reason == "ok" and res_valid.generation == 2

    # Weakened legacy/simplified attestation MUST be rejected
    att_file.write_text(json.dumps({"schemaVersion": "1", "verified": True, "phase": "ACTIVE"}), encoding="utf-8")
    assert guard.check().ok is False

    # BOOTSTRAP_PROBE phase MUST be rejected for runtime admission
    att_file.write_text(json.dumps(_make_canonical_att(attestationPhase="BOOTSTRAP_PROBE")), encoding="utf-8")
    res_boot = guard.check()
    assert res_boot.ok is False and "attestation_phase_insufficient" in res_boot.reason

    # Mismatched engineIdentity fails closed
    att_file.write_text(json.dumps(valid_att), encoding="utf-8")
    ok_eng, reason_eng = verify_production_isolation_attestation(
        env={**base_att_env, "AIAGENT_ENGINE_IDENTITY": "wrong-engine"}
    )
    assert ok_eng is False and reason_eng == "engine_identity_mismatch"

    # Mismatched container ID binding fails closed
    ok_cid, reason_cid = verify_production_isolation_attestation(
        env={**base_att_env, "AIAGENT_SELF_CONTAINER_ID": "ffffffffffff0000"}
    )
    assert ok_cid is False and reason_cid == "container_id_mismatch:device-gateway"

    # Restore incarnation rollback fails closed
    att_file.write_text(json.dumps(_make_canonical_att(restoreIncarnation=0)), encoding="utf-8")
    res_ri = guard.check()
    assert res_ri.ok is False and res_ri.reason == "restore_incarnation_rollback"

    # Anti-rollback generation floor file enforced (gen 2 < floor 3 -> rejected)
    docker_attestation.write_generation_floor_atomically(
        tmp_path, 3, deployment_identity="dep-r11-test", signing_key=secret
    )
    att_file.write_text(json.dumps(valid_att), encoding="utf-8")
    res_floor = guard.check()
    assert res_floor.ok is False and res_floor.reason == "attestation_generation_rollback"

    # Gen 3 passes after floor advance
    att_file.write_text(json.dumps(_make_canonical_att(attestationGeneration=3)), encoding="utf-8")
    assert guard.check().ok is True

    # Signed REVOKED gen 4 advances HWM and fails closed; replaying valid gen 3 is rejected!
    revoked_att = docker_attestation.build_revoked_attestation(
        docker_attestation.AttestationFailureReason.CONFIGURATION_DRIFT,
        existing=valid_att,
        signing_key=secret,
        attestation_generation=4,
    )
    att_file.write_text(json.dumps(revoked_att), encoding="utf-8")
    res_rev = guard.check()
    assert res_rev.ok is False and res_rev.reason == "attestation_revoked"
    att_file.write_text(json.dumps(_make_canonical_att(attestationGeneration=3)), encoding="utf-8")
    res_replay = guard.check()
    assert res_replay.ok is False and res_replay.reason == "attestation_generation_rollback"

    # Tampered signature fails closed
    tampered = dict(_make_canonical_att(attestationGeneration=5))
    tampered["signature"] = "hmac-sha256:" + ("00" * 32)
    att_file.write_text(json.dumps(tampered), encoding="utf-8")
    res_sig = guard.check()
    assert res_sig.ok is False and res_sig.reason == "signature_invalid"


# ---------------------------------------------------------------------------
# R11-03 & R11-04: Live Connectivity Lifecycle, Drift, Rollback & Narrow CIDRs
# ---------------------------------------------------------------------------


def test_r11_03_04_connectivity_lifecycle_rollback_drift_and_local_only_host_block(tmp_path: Path) -> None:

    # Narrow CIDR negative check: /0 must be rejected
    with pytest.raises(ValueError):
        parse_trusted_proxy_cidrs("0.0.0.0/0")
    with pytest.raises(ValueError):
        parse_trusted_proxy_cidrs("::/0")

    # Plan verification across all 5 modes (unselected sidecars never included)
    for mode in ("tailscale", "reverse_proxy", "custom"):
        cfg = connectivity_setup.ConnectivityConfig(
            ingressMode=mode,
            externalExposureEnabled=True,
            publicOrigin="https://agent.example.com",
            trustedProxyCidrs=["127.0.0.1/32", "::1/128", "172.30.241.10/32"],
            edgeTrustedProxyCidr="100.64.0.1/32" if mode == "tailscale" else "172.30.242.10/32",
        )
        plan = connectivity_setup.resolve_connectivity_compose_plan(cfg)
        assert "deploy/compose/compose.edge-l7.yaml" in plan["overlays"]
        assert "deploy/ingress/cloudflare-tunnel/compose.cloudflared.yaml" not in plan["overlays"]
        assert "cloudflare" not in plan["profiles"]
        assert "device" not in plan["profiles"]

    # Live lifecycle execution with captured Compose commands
    # Point compose_file to an isolated tmp_path copy so repo deploy/compose is untouched
    iso_compose_dir = tmp_path / "compose"
    iso_compose_dir.mkdir()
    shutil.copy2(REPO_ROOT / "deploy" / "compose" / "compose.yaml", iso_compose_dir / "compose.yaml")
    iso_paths = ops.DeployPaths(
        repo_root=REPO_ROOT,
        compose_file=iso_compose_dir / "compose.yaml",
        compose_dev_file=REPO_ROOT / "deploy" / "compose" / "compose.dev.yaml",
        secrets_dir=tmp_path / "sec",
        egress_file=REPO_ROOT / "deploy" / "compose" / "egress.yaml",
        egress_dev_file=REPO_ROOT / "deploy" / "compose" / "egress.dev.yaml",
        isolation_file=tmp_path / "isolation.json",
        web_dist_dir=REPO_ROOT / "web" / "dist",
        audit_log_file=tmp_path / "audit.jsonl",
        deploy_state_file=tmp_path / ".aiagent-deploy.json",
    )
    iso_conn_file = iso_compose_dir / ".aiagent-connectivity.json"
    iso_env_file = iso_compose_dir / ".aiagent-connectivity.env"
    recorded_cmds: list[list[str]] = []

    active_mock_services: list[str] = ["api", "edge"]

    def _ok_runner(cmd: list[str], env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        if "up" in cmd:
            svcs = ["api", "edge"]
            if "cloudflare" in cmd:
                svcs.append("cloudflared")
            if "device" in cmd:
                svcs.append("device-gateway")
            active_mock_services[:] = svcs
        elif "stop" in cmd:
            target_svc = cmd[-1]
            if target_svc in active_mock_services:
                active_mock_services.remove(target_svc)
        elif "ps" in cmd and "--services" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "\n".join(active_mock_services) + "\n", "")
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    # 1. Enable Cloudflare Named Tunnel + opt-in Device Gateway via atomic save + live lifecycle apply
    cfg_cf = connectivity_setup.ConnectivityConfig(
        ingressMode="cloudflare_tunnel",
        externalExposureEnabled=True,
        publicOrigin="https://cf.example.com",
        edgeTrustedProxyCidr="172.30.242.10/32",
        deviceGatewayEnabled=True,
    )
    res_cf: dict[str, Any] = {}
    connectivity_setup.save_connectivity_config_with_rollback(
        iso_compose_dir,
        cfg_cf,
        apply_fn=lambda c: res_cf.update(ops.apply_connectivity_lifecycle(iso_paths, c, runner=_ok_runner)),
    )
    assert res_cf["applied"] is True
    assert "cloudflare" in res_cf["profiles"]
    assert "device" in res_cf["profiles"]
    assert any("compose.cloudflared.yaml" in f for f in res_cf["composeFiles"])

    # Drift check must be inSync
    drift_ok = connectivity_setup.detect_connectivity_drift(iso_compose_dir)
    assert drift_ok["inSync"] is True

    # Manual edit causes drift detection
    iso_env_file.write_text(
        iso_env_file.read_text(encoding="utf-8") + "\nAIAGENT_INGRESS_MODE=tampered\n", encoding="utf-8"
    )
    drift_bad = connectivity_setup.detect_connectivity_drift(iso_compose_dir)
    assert drift_bad["inSync"] is False
    assert any("AIAGENT_INGRESS_MODE" in str(d) for d in drift_bad.get("drifts", []))

    # 2. Rollback on Compose failure preserves previous config & env
    cfg_cf2 = connectivity_setup.ConnectivityConfig(
        ingressMode="cloudflare_tunnel",
        externalExposureEnabled=True,
        publicOrigin="https://cf.example.com",
        edgeTrustedProxyCidr="172.30.242.10/32",
        deviceGatewayEnabled=False,
    )
    connectivity_setup.save_connectivity_config_with_rollback(
        iso_compose_dir,
        cfg_cf2,
        apply_fn=lambda c: ops.apply_connectivity_lifecycle(iso_paths, c, runner=_ok_runner),
    )
    before_env = iso_env_file.read_text(encoding="utf-8")
    before_json = iso_conn_file.read_text(encoding="utf-8")

    def _failing_runner(cmd: list[str], env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, "", "simulated compose failure")

    cfg_rp = connectivity_setup.ConnectivityConfig(
        ingressMode="reverse_proxy",
        externalExposureEnabled=True,
        publicOrigin="https://rp.example.com",
        edgeTrustedProxyCidr="172.30.242.10/32",
    )
    with pytest.raises(connectivity_setup.ConnectivityConfigError):
        connectivity_setup.save_connectivity_config_with_rollback(
            iso_compose_dir,
            cfg_rp,
            apply_fn=lambda c: ops.apply_connectivity_lifecycle(iso_paths, c, runner=_failing_runner),
        )
    assert iso_env_file.read_text(encoding="utf-8") == before_env
    assert iso_conn_file.read_text(encoding="utf-8") == before_json

    # 3. Unpublish -> local_only stops managed cloudflared AND blocks external Host headers
    recorded_cmds.clear()
    cfg_local = connectivity_setup.ConnectivityConfig(ingressMode="local_only", externalExposureEnabled=False)
    res_unpub: dict[str, Any] = {}
    connectivity_setup.save_connectivity_config_with_rollback(
        iso_compose_dir,
        cfg_local,
        apply_fn=lambda c: res_unpub.update(
            ops.apply_connectivity_lifecycle(iso_paths, c, runner=_ok_runner, stop_managed_tunnels=True)
        ),
    )
    assert res_unpub["applied"] is True
    assert "cloudflared" in res_unpub["stoppedServices"]
    assert any("cloudflared" in " ".join(c) for c in recorded_cmds)

    # Verify validate_host_header blocks external Host when AIAGENT_INGRESS_MODE=local_only
    class _DummyReq:
        def __init__(self, host: str, path: str = "/v1/sessions") -> None:
            self.headers = {"host": host}
            self.client = type("C", (), {"host": "172.30.241.10"})()
            self.url = type("U", (), {"scheme": "http", "path": path})()

    ok_ext, err_ext = validate_host_header(
        _DummyReq("cf.example.com"),  # type: ignore[arg-type]
        env={"AIAGENT_INGRESS_MODE": "local_only"},
    )
    assert ok_ext is False
    assert err_ext == "LOCAL_ONLY_EXTERNAL_HOST_BLOCKED"

    ok_loc, err_loc = validate_host_header(
        _DummyReq("localhost:8080"),  # type: ignore[arg-type]
        env={"AIAGENT_INGRESS_MODE": "local_only"},
    )
    assert ok_loc is True and err_loc is None


# ---------------------------------------------------------------------------
# R11-05: Real PG15 + Real device_routes.py + Real DeviceGatewayServer + Real Rust Client 15-Step E2E
# ---------------------------------------------------------------------------


def _find_rust_wss_client() -> Path | None:
    explicit = os.environ.get("AIAGENT_RUST_WSS_CLIENT", "").strip()
    if explicit and Path(explicit).is_file():
        return Path(explicit)
    exe = "device_wss_client.exe" if os.name == "nt" else "device_wss_client"
    candidates = [
        Path("/tmp/cargo-target/debug/examples") / exe,
        REPO_ROOT / "client" / "windows" / "target" / "debug" / "examples" / exe,
    ]
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.insert(0, Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / "examples" / exe)
    for c in candidates:
        if c.is_file():
            return c
    return None


def _generate_self_signed_cert(tmp_path: Path) -> tuple[Path, Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(tz=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = tmp_path / "cert.pem"
    key_pem = tmp_path / "key.pem"
    cert_der = tmp_path / "cert.der"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    return cert_pem, key_pem, cert_der


def _build_r11_native_dispatch_envelope(
    signing: Any,
    *,
    dispatch_id: str,
    tool_intent_id: str,
    device_id: str,
    user_id: str,
    tenant_id: str,
    workspace_id: str,
    run_id: str,
    attempt_id: str,
    connection_generation: int,
    rel_path: str,
) -> dict[str, Any]:
    import secrets as _secrets

    domain = b"aiagent-device-driver-authority-v1\x00"
    args = {"workspaceId": workspace_id, "nativePayload": {"op": "read_file", "path": rel_path}}
    args_digest = hashlib.sha256(
        json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    now_ms = int(time.time() * 1000)
    gn = _secrets.token_hex(32)
    pn = _secrets.token_hex(32)

    def _sign(kind: str, permit_nonce: str | None = None) -> dict[str, str]:
        ttl_ms = 10_000 if kind == "START_PERMIT" else 30_000
        payload_obj = {
            "kind": kind,
            "deviceId": device_id,
            "userId": user_id,
            "tenantId": tenant_id,
            "workspaceId": workspace_id,
            "runId": run_id,
            "attemptId": attempt_id,
            "toolIntentId": tool_intent_id,
            "operation": "native_read_file",
            "windowIdentity": "",
            "windowGeneration": "",
            "argsDigest": args_digest,
            "deviceClaimEpoch": "1",
            "leaseEpoch": "1",
            "goalRevision": "1",
            "restoreIncarnation": "0",
            "connectionGeneration": str(connection_generation),
            "policyRevision": "1",
            "revocationGeneration": "0",
            "issuedAtMs": str(now_ms),
            "expiresAtMs": str(now_ms + ttl_ms),
            "grantNonce": gn,
            "permitNonce": permit_nonce,
        }
        payload_str = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
        sig = signing.sign(domain + payload_str.encode("utf-8")).signature
        return {"payload": payload_str, "signatureHex": sig.hex()}

    return {
        "schemaVersion": "device-action/1",
        "dispatchId": dispatch_id,
        "deviceId": device_id,
        "toolIntentId": tool_intent_id,
        "attemptId": attempt_id,
        "operation": "native_read_file",
        "arguments": args,
        "argsSha256": args_digest,
        "grant": _sign("CLOUD_GRANT"),
        "startPermit": _sign("START_PERMIT", pn),
    }


async def _rpc_call(
    host: str,
    port: int,
    caller: str,
    rpc_key: bytes,
    method: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    def _canon(obj: Any) -> bytes:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )

    env = {
        "v": 1,
        "caller": caller,
        "ts": int(time.time() * 1000),
        "nonce": os.urandom(16).hex(),
        "method": method,
        "body": params,
    }
    env["mac"] = hmac.new(rpc_key, _canon(env), hashlib.sha256).hexdigest()
    raw = _canon(env)
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(struct.pack(">I", len(raw)) + raw)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=15.0)
        (n,) = struct.unpack(">I", header)
        return dict(json.loads(await asyncio.wait_for(reader.readexactly(n), timeout=15.0)))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def test_r11_05_real_pg_and_real_rust_client_15_step_production_pairing_e2e(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full 15-step real product pairing & dispatch E2E:
    Real PG15 (api + relay least-privilege roles, migration 0069 RLS)
    + Real FastAPI device_routes.py
    + Real DeviceGatewayServer (auto-wired AgentPostgresPairingBridge)
    + Real Rust device_wss_client binary.
    """
    rust_bin = _find_rust_wss_client()
    if rust_bin is None:
        if os.environ.get("AIAGENT_REQUIRE_RUST_WSS_CLIENT") == "1":
            pytest.fail("AIAGENT_REQUIRE_RUST_WSS_CLIENT=1 but device_wss_client binary not found")
        pytest.skip("device_wss_client binary not built")

    _ensure_device_gateway_importable()
    from nacl.signing import SigningKey

    from device_gateway.server import DeviceGatewayServer

    api_db = dbs["api"]
    relay_db = dbs["relay"]
    cert_pem, key_pem, cert_der = _generate_self_signed_cert(tmp_path)

    api_rpc_key_hex = "11" * 32
    tool_rpc_key_hex = "22" * 32
    api_rpc_key = bytes.fromhex(api_rpc_key_hex)
    tool_rpc_key = bytes.fromhex(tool_rpc_key_hex)

    server_signing = SigningKey.generate()
    server_pub_hex = server_signing.verify_key.encode().hex()

    # Configure production gates for DeviceGatewayServer (NO control signing key on device-gateway!)
    rpc_keys_file = tmp_path / "device_gateway_rpc_keys"
    rpc_keys_file.write_text(f"api={api_rpc_key_hex},tool_gateway={tool_rpc_key_hex}", encoding="utf-8")
    api_rpc_file = tmp_path / "api_rpc_key"
    api_rpc_file.write_text(api_rpc_key_hex, encoding="utf-8")

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REQUIRE_SIGNED_RECEIPT", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY_FILE", str(api_rpc_file))
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_CERT_FILE", str(cert_pem))
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_KEY_FILE", str(key_pem))
    monkeypatch.setenv("AIAGENT_DEVICE_STRICT_SECRET_SCOPING", "1")
    monkeypatch.delenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", raising=False)

    scope = Scope(tenant["tenantId"], tenant["userId"], tenant["workspaceId"])
    other_scope = Scope(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    active_scope = {"s": scope}

    app = FastAPI()
    app.include_router(build_device_router(lambda: api_db, lambda: active_scope["s"]))
    client = TestClient(app)

    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(str(cert_pem), str(key_pem))

    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir()
    (ws_dir / "hello.txt").write_text("hello-r11-production-path\n", encoding="utf-8")
    rust_root = tmp_path / "rust_state"
    rust_root.mkdir()

    async def _run() -> None:
        srv = DeviceGatewayServer(
            dsn=relay_db.url,
            rpc_keys={"api": api_rpc_key, "tool_gateway": tool_rpc_key},
            rpc_endpoint="tcp:127.0.0.1:0",
            wss_host="127.0.0.1",
            wss_port=0,
            tls_context=tls_ctx,
            health_port=0,
            require_signed_receipt=True,
            restore_incarnation=0,
        )
        # Verify production server automatically wired AgentPostgresPairingBridge
        assert srv.wss._pairing is not None
        await srv.start()
        monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", f"tcp:127.0.0.1:{srv.rpc_port}")

        try:
            # Step 1: Server Discovery (/v1/devices/capabilities)
            r_caps = client.get("/v1/devices/capabilities")
            assert r_caps.status_code == 200
            assert r_caps.json()["productionReady"] is True, r_caps.json().get("remainingGates")

            # Step 2 & 3: Authenticated user starts pairing via real API + real PG15
            origin = f"https://localhost:{srv.wss_port}"
            r_start = client.post(
                "/v1/devices/pair/start",
                json={"displayName": "R11-Win-Device", "origin": origin},
            )
            assert r_start.status_code == 200, r_start.text
            ps = r_start.json()
            pairing_id_hex = uuid.UUID(ps["pairingId"]).hex
            assert int(ps["expiresMs"]) - int(ps["issuedMs"]) <= 120_000

            # Step 4, 5, 6: Spawn real Rust device_wss_client -> WSS ATTACH + Ed25519 PoP -> 8-digit CODE
            proc = await asyncio.create_subprocess_exec(
                str(rust_bin),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

            async def _read_event(expected_kind: str, timeout_s: float = 15.0) -> dict[str, Any]:
                deadline = time.monotonic() + timeout_s
                while True:
                    rem = max(0.1, deadline - time.monotonic())
                    raw = await asyncio.wait_for(proc.stdout.readline(), rem)
                    if not raw:
                        err = (await proc.stderr.read()).decode("utf-8", "replace")
                        rc = await proc.wait()
                        raise AssertionError(f"Rust client exited rc={rc} stderr={err!r}")
                    evt = dict(json.loads(raw.decode("utf-8")))
                    if evt.get("kind") == expected_kind:
                        return evt

            cfg = {
                "root": str(rust_root),
                "workspaceRoot": str(ws_dir),
                "tenant": tenant["tenantId"],
                "owner": tenant["userId"],
                "identity": ps["identityId"],
                "device": ps["deviceId"],
                "origin": origin,
                "workspace": tenant["workspaceId"],
                "task": str(uuid.uuid4()),
                "serverVerifyingKeyHex": server_pub_hex,
                "certDer": str(cert_der),
                "pairUrl": f"wss://localhost:{srv.wss_port}/v1/device/pair",
                "url": f"wss://localhost:{srv.wss_port}/v1/device/connect",
                "pairingIdHex": pairing_id_hex,
                "nonceHex": ps["nonceHex"],
                "issuedMs": str(ps["issuedMs"]),
                "expiresMs": str(ps["expiresMs"]),
                "tokenHex": ps["pairingTokenHex"],
                "nativeExecEnabled": True,
                "cacheEnabled": True,
            }
            proc.stdin.write((json.dumps(cfg) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            code_evt = await _read_event("CODE")
            code = code_evt["code"]
            assert len(code) == 8 and code.isdigit()

            # Negative test: Cross-tenant pairing approval MUST fail closed
            active_scope["s"] = other_scope
            r_xtenant = client.post(
                "/v1/devices/pair/approve",
                json={"pairingId": ps["pairingId"], "verificationCode": code},
            )
            assert r_xtenant.status_code in (403, 404)
            active_scope["s"] = scope

            # Step 7: Real owner approves pairing via API with exact 8-digit code
            r_approve = client.post(
                "/v1/devices/pair/approve",
                json={"pairingId": ps["pairingId"], "verificationCode": code},
            )
            assert r_approve.status_code == 200, r_approve.text
            assert r_approve.json()["state"] == "CONSUMED"

            # Step 8 & 9: Pairing consume -> Authenticated WSS Connection
            proc.stdin.write(b"CONTINUE\n")
            await proc.stdin.drain()
            conn1 = await _read_event("CONNECTED")
            assert conn1["generation"] == 1
            await _read_event("CAPABILITY_ACKED")

            # Negative test: Pairing replay MUST fail closed (single-use wss_consumed_at)
            from device_gateway.agent_store import AgentPostgresPairingBridge

            bridge = srv.wss._pairing
            assert isinstance(bridge, AgentPostgresPairingBridge)
            with pytest.raises(Exception):
                bridge.consume(
                    tenant["tenantId"],
                    tenant["userId"],
                    uuid.UUID(ps["pairingId"]),
                    bytes.fromhex(ps["pairingTokenHex"]),
                )

            # Step 10: Heartbeat / Status via caller-scoped RPC (`api` caller allowed for status)
            st = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "api",
                api_rpc_key,
                "device.capabilities",
                {"tenantId": tenant["tenantId"], "ownerUserId": tenant["userId"], "deviceId": ps["deviceId"]},
            )
            assert st.get("ok") is True or "data" in st, st
            assert st["data"]["online"] is True

            # Negative test: RPC caller escalation (`api` caller attempting `device.dispatch` MUST be denied)
            esc = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "api",
                api_rpc_key,
                "device.dispatch",
                {"tenantId": tenant["tenantId"], "ownerUserId": tenant["userId"], "deviceId": ps["deviceId"]},
            )
            assert esc.get("type") == "error" and esc.get("code") == "FORBIDDEN_METHOD", esc

            # Step 11 & 12: Signed Tool Dispatch (`tool_gateway` caller) + Signed Receipt from real Rust client
            disp_id = f"disp-r11-{uuid.uuid4().hex[:8]}"
            intent_id = f"intent-r11-{uuid.uuid4().hex[:8]}"
            run_id = str(uuid.uuid4())
            envelope = _build_r11_native_dispatch_envelope(
                server_signing,
                dispatch_id=disp_id,
                tool_intent_id=intent_id,
                device_id=ps["deviceId"],
                user_id=tenant["userId"],
                tenant_id=tenant["tenantId"],
                workspace_id=tenant["workspaceId"],
                run_id=run_id,
                attempt_id="att-1",
                connection_generation=1,
                rel_path="hello.txt",
            )
            disp_res = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "tool_gateway",
                tool_rpc_key,
                "device.dispatch",
                {
                    "tenantId": tenant["tenantId"],
                    "ownerUserId": tenant["userId"],
                    "deviceId": ps["deviceId"],
                    "dispatchId": disp_id,
                    "toolIntentId": intent_id,
                    "envelope": envelope,
                },
            )
            assert disp_res.get("type") == "result" and disp_res["data"].get("outcome") == "COMPLETED", disp_res
            resp_payload = disp_res["data"]["response"]
            assert resp_payload["kind"] == "DISPATCH_RESULT"
            assert resp_payload["dispatchId"] == disp_id
            assert resp_payload.get("receiptSignatureHex") and len(resp_payload["receiptSignatureHex"]) == 128
            assert "hello-r11-production-path" in json.dumps(resp_payload)

            # Step 13: Reconnect check (send DISCONNECT_ONCE / verify generation increments if supported, or live heartbeat)
            st2 = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "api",
                api_rpc_key,
                "device.capabilities",
                {"tenantId": tenant["tenantId"], "ownerUserId": tenant["userId"], "deviceId": ps["deviceId"]},
            )
            assert st2.get("type") == "result" and st2["data"]["online"] is True

            # Step 14: Emergency Stop via API -> blocks subsequent dispatch fail-closed
            r_estop = client.post(f"/v1/devices/{ps['deviceId']}/emergency-stop", json={"reason": "r11-test"})
            assert r_estop.status_code == 200, r_estop.text

            disp_after_stop = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "tool_gateway",
                tool_rpc_key,
                "device.dispatch",
                {
                    "tenantId": tenant["tenantId"],
                    "ownerUserId": tenant["userId"],
                    "deviceId": ps["deviceId"],
                    "dispatchId": f"disp-estop-{uuid.uuid4().hex[:8]}",
                    "toolIntentId": f"intent-estop-{uuid.uuid4().hex[:8]}",
                    "envelope": envelope,
                },
            )
            assert (
                disp_after_stop.get("type") == "error" or disp_after_stop.get("data", {}).get("outcome") != "COMPLETED"
            ), disp_after_stop

            # Step 15: Revoke via API -> disconnects & blocks stale connection dispatch fail-closed
            r_rev = client.post(f"/v1/devices/{ps['deviceId']}/revoke", json={"reason": "r11-revoke"})
            assert r_rev.status_code == 200, r_rev.text

            stale_res = await _rpc_call(
                "127.0.0.1",
                srv.rpc_port,
                "tool_gateway",
                tool_rpc_key,
                "device.dispatch",
                {
                    "tenantId": tenant["tenantId"],
                    "ownerUserId": tenant["userId"],
                    "deviceId": ps["deviceId"],
                    "dispatchId": f"disp-stale-{uuid.uuid4().hex[:8]}",
                    "toolIntentId": f"intent-stale-{uuid.uuid4().hex[:8]}",
                    "envelope": envelope,
                },
            )
            assert stale_res.get("type") == "error" or stale_res.get("data", {}).get("outcome") != "COMPLETED", (
                stale_res
            )
        finally:
            if "proc" in locals() and proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except TimeoutError:
                    proc.kill()
            await srv.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# HF-01 / HF-02 / HF-04 / HF-06 Regression Tests
# ---------------------------------------------------------------------------


def test_hf01_cloudflared_distroless_and_hf02_tool_gateway_proxy_cidr() -> None:
    cf_raw = (REPO_ROOT / "deploy" / "ingress" / "cloudflare-tunnel" / "compose.cloudflared.yaml").read_text(
        encoding="utf-8"
    )
    cf_yaml = "\n".join(line for line in cf_raw.splitlines() if not line.lstrip().startswith("#"))
    assert "cloudflare/cloudflared:2026.11.2" in cf_yaml
    assert "entrypoint:" not in cf_yaml
    assert "/bin/sh" not in cf_yaml
    assert "--token-file" in cf_yaml
    assert "/run/secrets/cloudflared_tunnel_token" in cf_yaml
    assert "./secrets/cloudflared_tunnel_token" in cf_yaml
    assert 'user: "65532:65532"' in cf_yaml
    assert "TUNNEL_TOKEN" not in cf_yaml

    dg_yaml = (REPO_ROOT / "deploy" / "compose" / "compose.device-gateway.yaml").read_text(encoding="utf-8")
    # HF-02: app (tool-gateway) must have AIAGENT_TRUSTED_PROXY_CIDRS wired so DeviceExecutor registers in production
    app_section = dg_yaml.split("  app:", 1)[1].split("  device-gateway:", 1)[0]
    assert "AIAGENT_TRUSTED_PROXY_CIDRS:" in app_section
    assert "AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE: /run/secrets/device_control_signing_key" in app_section
    assert "AIAGENT_TOOL_DEVICE_GATEWAY_RPC_KEY_FILE: /run/secrets/tool_device_rpc_key" in app_section


def test_hf04_hf06_transactional_rollback_corrupted_config_and_subnet_conflicts(tmp_path: Path) -> None:
    iso_compose_dir = tmp_path / "compose"
    iso_compose_dir.mkdir()
    shutil.copy2(REPO_ROOT / "deploy" / "compose" / "compose.yaml", iso_compose_dir / "compose.yaml")
    iso_paths = ops.DeployPaths(
        repo_root=REPO_ROOT,
        compose_file=iso_compose_dir / "compose.yaml",
        compose_dev_file=REPO_ROOT / "deploy" / "compose" / "compose.dev.yaml",
        secrets_dir=tmp_path / "sec",
        egress_file=REPO_ROOT / "deploy" / "compose" / "egress.yaml",
        egress_dev_file=REPO_ROOT / "deploy" / "compose" / "egress.dev.yaml",
        isolation_file=tmp_path / "isolation.json",
        web_dist_dir=REPO_ROOT / "web" / "dist",
        audit_log_file=tmp_path / "audit.jsonl",
        deploy_state_file=tmp_path / ".aiagent-deploy.json",
    )

    # 1. Live rollback callback is executed when apply fails
    initial_cfg = connectivity_setup.ConnectivityConfig(
        ingressMode="reverse_proxy",
        externalExposureEnabled=True,
        publicOrigin="https://initial.example.com",
    )
    connectivity_setup.save_connectivity_config_with_rollback(iso_compose_dir, initial_cfg)

    rollback_called_with: list[str] = []

    def _fail_apply(_cfg: connectivity_setup.ConnectivityConfig) -> None:
        raise ops.OpsError("simulated live compose up failure")

    def _track_rollback(prev_cfg: connectivity_setup.ConnectivityConfig) -> None:
        rollback_called_with.append(prev_cfg.ingressMode)

    with pytest.raises(connectivity_setup.ConnectivityConfigError, match="live=True"):
        connectivity_setup.save_connectivity_config_with_rollback(
            iso_compose_dir,
            connectivity_setup.ConnectivityConfig(
                ingressMode="cloudflare_tunnel",
                externalExposureEnabled=True,
                publicOrigin="https://bad.example.com",
            ),
            apply_fn=_fail_apply,
            rollback_fn=_track_rollback,
        )
    assert rollback_called_with == ["reverse_proxy"]
    restored = connectivity_setup.load_connectivity_config(iso_compose_dir)
    assert restored is not None and restored.ingressMode == "reverse_proxy"

    # 2. Config-only vs live unpublish scope separation
    cfg_only_res = connectivity_setup.unpublish_connectivity(iso_compose_dir)
    assert cfg_only_res["scope"] == "config_only"
    assert cfg_only_res["liveApplied"] is False

    # 3. Corrupted config file fails closed in ops._compose_files_for & _compose_env_for (HF-06)
    (iso_compose_dir / connectivity_setup.CONNECTIVITY_STATE_FILENAME).write_text("{corrupted-json", encoding="utf-8")
    with pytest.raises(ops.OpsError, match="corrupted connectivity configuration"):
        ops._compose_files_for(iso_paths, "production")
    with pytest.raises(ops.OpsError, match="corrupted connectivity configuration"):
        ops._compose_env_for(iso_paths, "production")

    # 4. Fixed-subnet conflict detection & safe override (HF-06)
    conflicts = connectivity_setup.detect_subnet_conflicts(
        "172.30.241.0/28",
        "172.30.242.0/28",
        existing_subnets=["172.30.241.0/24"],
    )
    assert any("SUBNET_CONFLICT:web" in c for c in conflicts)

    with pytest.raises(connectivity_setup.ConnectivityConfigError, match="SUBNET_CONFLICT"):
        connectivity_setup.validate_connectivity_config(
            connectivity_setup.ConnectivityConfig(),
            existing_subnets=["172.30.242.0/24"],
        )

    # Safe override with non-overlapping custom subnets passes and updates proxy CIDRs consistently
    custom_cfg = connectivity_setup.validate_connectivity_config(
        connectivity_setup.ConnectivityConfig(
            ingressMode="cloudflare_tunnel",
            publicOrigin="https://custom.example.com",
            webSubnet="172.31.10.0/28",
            ingressProxySubnet="172.31.11.0/28",
            edgeWebIp="172.31.10.10",
            edgeIngressIp="172.31.11.2",
            cloudflaredIp="172.31.11.10",
        ),
        existing_subnets=["172.30.241.0/24", "172.30.242.0/24"],
    )
    custom_plan = connectivity_setup.resolve_connectivity_compose_plan(custom_cfg)
    assert custom_plan["env"]["AIAGENT_DEVICE_TRUSTED_PROXY_CIDRS"] == "172.31.10.10/32"
    assert custom_plan["env"]["AIAGENT_EDGE_TRUSTED_PROXY_CIDR"] == "172.31.11.10/32"
    assert "172.31.10.10/32" in custom_plan["env"]["AIAGENT_TRUSTED_PROXY_CIDRS"]

    # 5. Missing Compose overlay detection (HF-06)
    with pytest.raises(connectivity_setup.ConnectivityConfigError, match="missing"):
        connectivity_setup.resolve_connectivity_compose_plan(
            custom_cfg,
            repo_root=tmp_path,
            require_existing_overlays=True,
        )
