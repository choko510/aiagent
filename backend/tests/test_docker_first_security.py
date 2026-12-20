"""D1 & D2 Security, Attestation, RPC Hardening, and Sandbox Lifecycle Tests (DOCK-01..05, SEC-01..10)."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import config, docker_attestation, recovery_observability, rpc
from aiagent_domain.rpcwire import RpcAuthError, RpcError
from aiagent_sandbox.docker_lifecycle import SandboxAdmissionError, SandboxLifecycleManager


def _make_healthy_containers() -> list[docker_attestation.ContainerInspection]:
    control = [
        docker_attestation.ContainerInspection(
            service=svc,
            container_id=f"{svc}-1234567890ab",
            image_id="sha256:abcdef1234567890",
            user="10001:10001",
            privileged=False,
            read_only_rootfs=True,
            cap_drop=("ALL",),
            cap_add=(),
            security_opt=("no-new-privileges:true",),
            pid_mode="",
            ipc_mode="",
            network_mode="aiagent_rpc",
            networks=("aiagent_db", "aiagent_rpc", "aiagent_egress")
            if svc == "sentinel"
            else ("aiagent_db", "aiagent_rpc"),
            mounts=("/etc/aiagent/isolation.json",),
            secrets=(
                "api_dsn",
                "api_model_rpc_key",
                "model_gateway_dsn",
                "model_gateway_rpc_keys",
                "tool_gateway_dsn",
                "tool_gateway_rpc_keys",
            )
            if svc == "app"
            else (f"{svc}_dsn",),
            memory_limit=512 * 1024 * 1024,
            pids_limit=256,
        )
        for svc in docker_attestation.CONTROL_SERVICES
    ]
    cell = docker_attestation.ContainerInspection(
        service="cell",
        container_id="cell-1234567890ab",
        image_id="sha256:cell001234567890",
        user="0:0",  # supervisor drops to 10002 per execution
        privileged=False,
        read_only_rootfs=True,
        cap_drop=("ALL",),
        cap_add=("SETUID", "SETGID", "SYS_ADMIN", "CHOWN", "KILL"),
        security_opt=("seccomp=/etc/aiagent/seccomp-cell.json",),
        pid_mode="",
        ipc_mode="",
        network_mode="aiagent_sandbox_rpc",
        networks=("aiagent_sandbox_rpc",),
        mounts=(),
        secrets=("sandbox_rpc_key", "sandbox_grant_key", "preview_capability_key"),
        memory_limit=512 * 1024 * 1024,
        pids_limit=256,
    )
    return [*control, cell]


def test_docker_attestation_valid_and_signed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    containers = _make_healthy_containers()
    att = docker_attestation.evaluate_container_posture(
        containers,
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="dep-valid-001",
        compose_project="aiagent",
        effective_compose_sha256="a" * 64,
    )
    key = secrets.token_bytes(32)
    signed = docker_attestation.sign_docker_attestation(att, key)
    ok, failures = docker_attestation.validate_docker_attestation(signed, hmac_key=key)
    assert ok is True and failures == ()

    # Tampering breaks HMAC signature
    tampered = dict(signed)
    tampered["verifier"] = "fake-self-declared"
    ok_t, failures_t = docker_attestation.validate_docker_attestation(tampered, hmac_key=key)
    assert ok_t is False and "signature_invalid" in failures_t

    # Expired attestation fails closed
    expired = dict(signed)
    expired["expiresAt"] = (datetime.now(UTC) - timedelta(seconds=5)).isoformat().replace("+00:00", "Z")
    expired = docker_attestation.sign_docker_attestation(expired, key)
    ok_e, failures_e = docker_attestation.validate_docker_attestation(expired, hmac_key=key)
    assert ok_e is False and "attestation_expired" in failures_e

    # Integration with config.require_isolation in Docker production mode
    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps(signed), encoding="utf-8")
    key_file = tmp_path / "att.key"
    key_file.write_text(key.hex(), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_MODE", "docker")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    monkeypatch.setenv("AIAGENT_ATTESTATION_HMAC_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "dep-valid-001")
    monkeypatch.setenv("AIAGENT_COMPOSE_PROJECT", "aiagent")
    monkeypatch.setenv("AIAGENT_ENGINE_IDENTITY", "default")
    monkeypatch.setenv("AIAGENT_EFFECTIVE_COMPOSE_SHA256", "a" * 64)
    config.clear_attestation_cache()
    config.require_isolation("api")  # must not raise


def test_docker_attestation_rejects_security_violations() -> None:
    base = _make_healthy_containers()
    internal = {"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"}

    # 1. Docker socket mounted on cell
    bad_sock = list(base)
    bad_sock[-1] = replace(bad_sock[-1], mounts=("/var/run/docker.sock",))
    att = docker_attestation.evaluate_container_posture(
        bad_sock,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok, failures = docker_attestation.validate_docker_attestation(att, require_signature=False)
    assert ok is False and "docker_no_docker_socket" in failures

    # 2. Unconfined seccomp on cell
    bad_seccomp = list(base)
    bad_seccomp[-1] = replace(bad_seccomp[-1], security_opt=("seccomp=unconfined",))
    att2 = docker_attestation.evaluate_container_posture(
        bad_seccomp,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok2, failures2 = docker_attestation.validate_docker_attestation(att2, require_signature=False)
    assert ok2 is False and "docker_seccomp_enforced" in failures2

    # 3. Forbidden DB/provider secret mounted into untrusted cell
    bad_sec = list(base)
    bad_sec[-1] = replace(bad_sec[-1], secrets=("sandbox_rpc_key", "anthropic_api_key"))
    att3 = docker_attestation.evaluate_container_posture(
        bad_sec,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok3, failures3 = docker_attestation.validate_docker_attestation(att3, require_signature=False)
    assert ok3 is False and "docker_secret_separation" in failures3

    # 4. Non-sentinel service attached to egress network
    bad_egress = list(base)
    bad_egress[0] = replace(bad_egress[0], networks=("aiagent_db", "aiagent_egress"))
    att4 = docker_attestation.evaluate_container_posture(
        bad_egress,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok4, failures4 = docker_attestation.validate_docker_attestation(att4, require_signature=False)
    assert ok4 is False and "egress_only_via_sentinel" in failures4


def test_production_preflight_supports_docker_and_legacy_kvm() -> None:
    rep_docker_fail = recovery_observability.evaluate_production_preflight(
        profile="production",
        deployment_mode="docker",
        docker_attested=False,
        sentinel_reachable=True,
        rls_enabled=True,
        production_hard_off_intact=True,
    )
    assert rep_docker_fail.passed is False and "docker_isolation_attestation" in rep_docker_fail.missing_requirements

    rep_docker_ok = recovery_observability.evaluate_production_preflight(
        profile="production",
        deployment_mode="docker",
        docker_attested=True,
        sentinel_reachable=True,
        rls_enabled=True,
        production_hard_off_intact=True,
    )
    assert rep_docker_ok.passed is True and rep_docker_ok.deployment_mode == "docker"


@pytest.mark.asyncio
async def test_rpc_hardening_auth_limits_and_public_bind_rejection() -> None:
    key = secrets.token_bytes(32)
    # Public IP bind rejected
    pub_srv = rpc.RpcServer("pub", rpc.Endpoint("tcp:8.8.8.8:7199"), {"runtime": key})
    with pytest.raises(ValueError, match="public address"):
        await pub_srv.start()

    # Valid loopback server with tight frame size limit
    srv = rpc.RpcServer(
        "test-hardened",
        rpc.Endpoint("tcp:127.0.0.1:0"),
        {"runtime": key},
        max_request_bytes=1024,
        max_response_bytes=1024,
        max_connections=4,
    )

    async def echo(caller: str, body: dict[str, Any]) -> dict[str, Any]:
        return {"caller": caller, "ok": True, "size": len(body.get("payload", ""))}

    srv.register("ping", echo, {"runtime"})
    await srv.start()
    try:
        cli = rpc.RpcClient(f"tcp:127.0.0.1:{srv.port}", "runtime", key)
        res = await cli.call("ping", {"payload": "hello"})
        assert res == {"caller": "runtime", "ok": True, "size": 5}

        # Oversized request rejected
        with pytest.raises(RpcAuthError, match="FRAME_TOO_LARGE"):
            await cli.call("ping", {"payload": "x" * 2048})

        # Wrong key rejected
        bad_cli = rpc.RpcClient(f"tcp:127.0.0.1:{srv.port}", "runtime", secrets.token_bytes(32))
        with pytest.raises(RpcAuthError, match="UNAUTHENTICATED"):
            await bad_cli.call("ping", {"payload": "hi"})

        # Forbidden method rejected
        with pytest.raises(RpcError) as exc:
            await cli.call("admin.wipe", {})
        assert exc.value.code == "FORBIDDEN_METHOD"
    finally:
        await srv.close()


def test_sandbox_lifecycle_isolation_backpressure_and_orphan_cleanup(tmp_path: Path) -> None:
    mgr = SandboxLifecycleManager(tmp_path / "cells", max_concurrency=2, orphan_ttl_seconds=60.0)
    e1 = mgr.admit(execution_id="ex-1", tenant_id="tenant-a", task_id="task-1", wall_seconds=30.0)
    e2 = mgr.admit(execution_id="ex-2", tenant_id="tenant-b", task_id="task-2", wall_seconds=30.0)
    assert e1.workspace != e2.workspace
    assert e1.workspace.is_relative_to(tmp_path / "cells")

    # Concurrency limit fails closed
    with pytest.raises(SandboxAdmissionError) as exc_busy:
        mgr.admit(execution_id="ex-3", tenant_id="tenant-a", task_id="task-3", wall_seconds=30.0)
    assert exc_busy.value.code == "SANDBOX_BUSY"

    # Path traversal rejected
    with pytest.raises(SandboxAdmissionError) as exc_trav:
        mgr.workspace_for(tenant_id="../etc", task_id="passwd")
    assert exc_trav.value.code == "INVALID_IDENTIFIER"

    # Release e1 and age its workspace; orphan cleanup reaps e1 but never touches active e2
    mgr.release("ex-1")
    old_time = 1_000_000.0
    os.utime(e1.workspace, (old_time, old_time))
    os.utime(e2.workspace, (old_time, old_time))
    reaped = mgr.cleanup_orphan_workspaces(now_epoch=old_time + 300.0)
    assert reaped == ["tenant-a/task-1"]
    assert not e1.workspace.exists()
    assert e2.workspace.exists()

    mgr.release("ex-2")
    summary = mgr.health_summary()
    assert summary["idle"] is True and summary["totalAdmitted"] == 2 and summary["totalRejected"] == 1


def test_p0_unsigned_attestation_and_kvm_downgrade_rejected_in_docker_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # P0-1: unsigned Docker attestation fails closed in production
    containers = _make_healthy_containers()
    att = docker_attestation.evaluate_container_posture(
        containers,
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok_unsigned, fail_unsigned = docker_attestation.validate_docker_attestation(
        att, hmac_key=None, require_signature=True
    )
    assert ok_unsigned is False and "attestation_hmac_key_missing" in fail_unsigned

    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps(att), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_MODE", "docker")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    monkeypatch.delenv("AIAGENT_ATTESTATION_HMAC_KEY_FILE", raising=False)
    with pytest.raises(config.ConfigError, match="attestation_hmac_key_missing"):
        config.require_isolation("api")

    # P0-2: legacy 4-key KVM attestation MUST NOT satisfy AIAGENT_DEPLOYMENT_MODE=docker
    legacy_kvm = {k: True for k in config.REQUIRED_ATTESTATION}
    att_file.write_text(json.dumps(legacy_kvm), encoding="utf-8")
    with pytest.raises(config.ConfigError, match="mode_not_docker"):
        config.require_isolation("api")


def test_p1_strict_container_posture_checks() -> None:
    base = _make_healthy_containers()
    internal = {"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"}
    key = secrets.token_bytes(32)

    # no-new-privileges:false must fail
    bad_nnp = list(base)
    bad_nnp[0] = replace(bad_nnp[0], security_opt=("no-new-privileges:false",))
    att = docker_attestation.evaluate_container_posture(
        bad_nnp,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok, failures = docker_attestation.validate_docker_attestation(
        docker_attestation.sign_docker_attestation(att, key), hmac_key=key
    )
    assert ok is False and "docker_no_new_privileges" in failures

    # Extra cap_add on control service must fail
    bad_cap = list(base)
    bad_cap[0] = replace(bad_cap[0], cap_add=("NET_ADMIN",))
    att2 = docker_attestation.evaluate_container_posture(
        bad_cap,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok2, failures2 = docker_attestation.validate_docker_attestation(
        docker_attestation.sign_docker_attestation(att2, key), hmac_key=key
    )
    assert ok2 is False and "docker_cap_drop_all" in failures2

    # Missing mandatory control service (drop sentinel) must fail
    missing_svc = [c for c in base if c.service != "sentinel"]
    att3 = docker_attestation.evaluate_container_posture(
        missing_svc,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok3, failures3 = docker_attestation.validate_docker_attestation(
        docker_attestation.sign_docker_attestation(att3, key), hmac_key=key
    )
    assert ok3 is False and "docker_non_root_services" in failures3

    # /run host mount must fail
    bad_mnt = list(base)
    bad_mnt[-1] = replace(bad_mnt[-1], mounts=("/run/",))
    att4 = docker_attestation.evaluate_container_posture(
        bad_mnt,
        internal_networks=internal,
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    ok4, failures4 = docker_attestation.validate_docker_attestation(
        docker_attestation.sign_docker_attestation(att4, key), hmac_key=key
    )
    assert ok4 is False and "docker_no_docker_socket" in failures4


def test_r1_05_attestation_binding_fields_and_mismatch_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    containers = _make_healthy_containers()
    key = secrets.token_bytes(32)
    compose_sha = docker_attestation.compute_effective_compose_sha256('{"services":{"api":{}}}')
    att = docker_attestation.evaluate_container_posture(
        containers,
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="deploy-id-001",
        docker_context="desktop-linux",
        compose_project="aiagent-prod",
        effective_compose_sha256=compose_sha,
        attestation_phase="bootstrap-probe",
    )
    signed = docker_attestation.sign_docker_attestation(att, key)
    assert signed["deploymentIdentity"] == "deploy-id-001"
    assert signed["dockerContext"] == "desktop-linux"
    assert signed["composeProject"] == "aiagent-prod"
    assert signed["effectiveComposeSha256"] == compose_sha
    assert signed["attestationPhase"] == "bootstrap-probe"
    assert len(signed["networkSecurityConfigSha256"]) == 64
    assert "app" in signed["containerIdentities"] and "cell" in signed["containerIdentities"]

    ok, failures = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=key,
        expected_deployment_identity="deploy-id-001",
        expected_compose_project="aiagent-prod",
        expected_effective_compose_sha256=compose_sha,
        expected_phase="bootstrap-probe",
    )
    assert ok is True and failures == ()

    ok_bad, fail_bad = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=key,
        expected_deployment_identity="other-id",
        expected_compose_project="other-proj",
        expected_effective_compose_sha256="deadbeef",
        expected_phase="full-runtime",
    )
    assert ok_bad is False
    assert "deployment_identity_mismatch" in fail_bad
    assert "compose_project_mismatch" in fail_bad
    assert "effective_compose_sha256_mismatch" in fail_bad
    assert "attestation_phase_mismatch" in fail_bad

    # Verify config.verify_isolation_attestation enforces bindings
    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps(signed), encoding="utf-8")
    key_file = tmp_path / "verify.key"
    key_file.write_text(key.hex(), encoding="utf-8")
    env_ok = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(att_file),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "deploy-id-001",
        "AIAGENT_COMPOSE_PROJECT": "aiagent-prod",
        "AIAGENT_ENGINE_IDENTITY": "desktop-linux",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": compose_sha,
    }
    v_ok, v_fail = config.verify_isolation_attestation(env_ok)
    assert v_ok is True and v_fail == ()

    env_wrong = {**env_ok, "AIAGENT_DEPLOYMENT_IDENTITY": "wrong-id"}
    v_bad, v_bad_fail = config.verify_isolation_attestation(env_wrong)
    assert v_bad is False and "deployment_identity_mismatch" in v_bad_fail


def test_r1_05_key_separation_ed25519_and_verify_key_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sign_file = tmp_path / "sign.pem"
    verify_file = tmp_path / "verify.pem"
    sign_file.write_bytes(priv_pem)
    verify_file.write_bytes(pub_pem)

    att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="dep-ed25519-001",
        compose_project="aiagent",
        effective_compose_sha256="b" * 64,
    )
    signed = docker_attestation.sign_docker_attestation(att, priv_pem)
    assert signed["signature"].startswith("ed25519:")

    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps(signed), encoding="utf-8")

    # Runtime service only has read-only AIAGENT_ATTESTATION_VERIFY_KEY_FILE (public key)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_MODE", "docker")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(verify_file))
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "dep-ed25519-001")
    monkeypatch.setenv("AIAGENT_COMPOSE_PROJECT", "aiagent")
    monkeypatch.setenv("AIAGENT_ENGINE_IDENTITY", "default")
    monkeypatch.setenv("AIAGENT_EFFECTIVE_COMPOSE_SHA256", "b" * 64)
    monkeypatch.delenv("AIAGENT_ATTESTATION_HMAC_KEY_FILE", raising=False)
    config.clear_attestation_cache()
    config.require_isolation("api")

    # Tampered payload fails closed with Ed25519 public key
    tampered = dict(signed)
    tampered["composeProject"] = "tampered"
    att_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(config.ConfigError, match="signature_invalid"):
        config.require_isolation("api")


def test_r1_05_active_enforcement_probes_with_injectable_runner() -> None:
    import subprocess

    containers = _make_healthy_containers()
    # Add required RPC secrets to model-gateway and tool-gateway for probe_rpc_authentication
    updated: list[docker_attestation.ContainerInspection] = []
    for c in containers:
        if c.service == "model-gateway":
            updated.append(replace(c, secrets=("model_gateway_dsn", "model_gateway_rpc_keys")))
        elif c.service == "tool-gateway":
            updated.append(replace(c, secrets=("tool_gateway_dsn", "tool_gateway_rpc_keys")))
        else:
            updated.append(c)

    def passing_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        script = cmd[-1]
        if "rofs_denied" in script:
            out = json.dumps({"rofs_denied": True, "landlock": True, "lsm": "lockdown,yama,landlock"})
        elif "memory_max" in script:
            out = json.dumps(
                {
                    "cgroup_v2": True,
                    "memory_max": "805306368",
                    "pids_max": "256",
                    "cpu_max": "100000 100000",
                    "limits_ok": True,
                }
            )
        elif "ipv6_blocked" in script:
            out = json.dumps(
                {
                    "ipv4_blocked": True,
                    "ipv6_blocked": True,
                    "dns_blocked": True,
                    "metadata_blocked": True,
                    "host_gateway_blocked": True,
                    "all_blocked": True,
                }
            )
        elif "cross_task_ok" in script:
            out = json.dumps({"ws_dir": True, "no_sock": True, "cross_task_ok": True, "leaked_secrets": [], "ok": True})
        elif "unauth_rejected" in script:
            out = json.dumps({"unauth_rejected": True})
        else:
            out = "{}"
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    res = docker_attestation.probe_live_compose_isolation(
        "aiagent",
        containers=updated,
        internal_networks={"aiagent_sandbox_rpc"},
        docker_bin="docker",
        runner=passing_runner,
        run_live_rpc_probe=True,
    )
    assert res["direct_egress_blocked"] is True
    assert res["rpc_authenticated"] is True
    assert res["landlock_enforced"] is True
    assert res["cgroup_enforced"] is True
    assert res["workspace_isolated"] is True
    assert res["details"]["rpc"]["live_rejection_verified"] is True

    # Edge service carrying any secret must be caught by probe_secret_non_exposure
    edge_bad = replace(updated[0], service="edge", secrets=("api_dsn",))
    sec_check = docker_attestation.probe_secret_non_exposure([*updated, edge_bad])
    assert sec_check["ok"] is False and any("edge:" in v for v in sec_check["violations"])


def test_r1_05_atomic_write_and_fail_closed_failure_handler(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    target = tmp_path / "isolation.json"
    att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )

    # Unsigned payload refused; file not created
    ok_u, fail_u = docker_attestation.write_attestation_atomically(target, att, verify_key=key)
    assert ok_u is False and "signature_invalid" in fail_u
    assert not target.exists()

    # Signed payload written atomically
    signed = docker_attestation.sign_docker_attestation(att, key)
    ok_s, fail_s = docker_attestation.write_attestation_atomically(target, signed, verify_key=key)
    assert ok_s is True and fail_s == ()
    assert target.is_file()

    # R2-01: On unknown security state or any security violation, NEVER preserve old valid attestation;
    # write an atomic signed REVOKED record so runtime admission fails closed immediately.
    revoked_info = docker_attestation.handle_attestation_failure(target, verify_key=key)
    assert revoked_info["existingValidPreserved"] is False
    assert revoked_info["staleAttestationInvalidated"] is True
    assert revoked_info["revoked"] is True
    assert revoked_info["revocationWritten"] is True
    assert revoked_info["failureReason"] == docker_attestation.AttestationFailureReason.UNKNOWN_SECURITY_STATE.value
    assert target.is_file()
    revoked_payload = json.loads(target.read_text(encoding="utf-8"))
    assert revoked_payload["attestationPhase"] == "REVOKED"
    assert revoked_payload["revokedReason"] == "UNKNOWN_SECURITY_STATE"
    ok_r, fail_r = docker_attestation.validate_docker_attestation(revoked_payload, hmac_key=key)
    assert ok_r is False and "attestation_revoked" in fail_r

    # Expired attestation is also atomically replaced with REVOKED record on failure
    expired = dict(signed)
    expired["expiresAt"] = (datetime.now(UTC) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    expired = docker_attestation.sign_docker_attestation(expired, key)
    target.write_text(json.dumps(expired), encoding="utf-8")
    cleared = docker_attestation.handle_attestation_failure(
        target,
        verify_key=key,
        reason=docker_attestation.AttestationFailureReason.EXPIRED_ATTESTATION,
    )
    assert cleared["existingValidPreserved"] is False and cleared["staleAttestationInvalidated"] is True
    assert cleared["revoked"] is True
    cleared_payload = json.loads(target.read_text(encoding="utf-8"))
    assert cleared_payload["attestationPhase"] == "REVOKED"
    assert cleared_payload["revokedReason"] == "EXPIRED_ATTESTATION"


def test_r1_05_recovery_observability_preflight_expiration_and_phase() -> None:
    rep = recovery_observability.evaluate_production_preflight(
        profile="production",
        deployment_mode="docker",
        docker_attested=True,
        attestation_expired=True,
        attestation_phase="bootstrap-probe",
        deployment_identity="dep-123",
        sentinel_reachable=True,
        rls_enabled=True,
        production_hard_off_intact=True,
    )
    assert rep.passed is False
    assert "docker_isolation_attestation_expired" in rep.missing_requirements
    assert rep.attestation_phase == "bootstrap-probe"
    assert rep.deployment_identity == "dep-123"


def test_r2_01_all_12_failure_reasons_and_classification() -> None:
    expected_reasons = {
        "VERIFICATION_TOOL_UNAVAILABLE",
        "TRANSIENT_INSPECTION_FAILURE",
        "INVALID_SIGNATURE",
        "EXPIRED_ATTESTATION",
        "DEPLOYMENT_IDENTITY_MISMATCH",
        "CONFIGURATION_DRIFT",
        "CONTAINER_RECREATED",
        "NETWORK_ISOLATION_VIOLATION",
        "SECRET_EXPOSURE",
        "CAPABILITY_VIOLATION",
        "SANDBOX_ISOLATION_VIOLATION",
        "UNKNOWN_SECURITY_STATE",
    }
    actual_reasons = {r.value for r in docker_attestation.AttestationFailureReason}
    assert actual_reasons == expected_reasons

    # Verify failure classification maps every class accurately
    R = docker_attestation.AttestationFailureReason
    assert docker_attestation.classify_attestation_failures(["docker_cli_not_found"]) == R.VERIFICATION_TOOL_UNAVAILABLE
    assert (
        docker_attestation.classify_attestation_failures(error=RuntimeError("docker CLI not found in PATH"))
        == R.VERIFICATION_TOOL_UNAVAILABLE
    )
    assert (
        docker_attestation.classify_attestation_failures(error=TimeoutError("docker inspect timed out"))
        == R.TRANSIENT_INSPECTION_FAILURE
    )
    assert docker_attestation.classify_attestation_failures(["signature_invalid"]) == R.INVALID_SIGNATURE
    assert docker_attestation.classify_attestation_failures(["attestation_expired"]) == R.EXPIRED_ATTESTATION
    assert (
        docker_attestation.classify_attestation_failures(["deployment_identity_mismatch"])
        == R.DEPLOYMENT_IDENTITY_MISMATCH
    )
    assert (
        docker_attestation.classify_attestation_failures(["effective_compose_sha256_mismatch"]) == R.CONFIGURATION_DRIFT
    )
    assert docker_attestation.classify_attestation_failures(["container_id_mismatch:cell"]) == R.CONTAINER_RECREATED
    assert (
        docker_attestation.classify_attestation_failures(["docker_direct_egress_blocked"])
        == R.NETWORK_ISOLATION_VIOLATION
    )
    assert docker_attestation.classify_attestation_failures(["docker_secret_separation"]) == R.SECRET_EXPOSURE
    assert docker_attestation.classify_attestation_failures(["docker_cap_drop_all"]) == R.CAPABILITY_VIOLATION
    assert (
        docker_attestation.classify_attestation_failures(["docker_landlock_enforced"]) == R.SANDBOX_ISOLATION_VIOLATION
    )
    assert docker_attestation.classify_attestation_failures(["some_unrecognized_failure"]) == R.UNKNOWN_SECURITY_STATE


def test_r2_01_revocation_prevents_stale_reuse_across_all_security_violations(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    att_dir = tmp_path / "attestation"
    att_dir.mkdir()
    target = att_dir / "isolation.json"
    key_file = tmp_path / "verify.key"
    key_file.write_text(key.hex(), encoding="utf-8")

    env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ATTESTATION_DIR": str(att_dir),
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-r2-01",
        "AIAGENT_COMPOSE_PROJECT": "aiagent-r2",
        "AIAGENT_ENGINE_IDENTITY": "default",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "c" * 64,
    }

    att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="dep-r2-01",
        compose_project="aiagent-r2",
        effective_compose_sha256="c" * 64,
        attestation_phase=docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
    )
    # Every security violation class MUST revoke the previously valid attestation (never preserve it)
    gen = 1
    for reason in docker_attestation.SECURITY_VIOLATION_FAILURE_REASONS:
        gen_att = docker_attestation.sign_docker_attestation({**att, "attestationGeneration": gen}, key)
        ok_w, _ = docker_attestation.write_attestation_atomically(target, gen_att, verify_key=key)
        assert ok_w is True
        admit_before = recovery_observability.check_untrusted_admission_allowed("tool-gateway", env=env)
        assert admit_before.allowed is True

        info = docker_attestation.handle_attestation_failure(
            target,
            verify_key=key,
            signing_key=key,
            reason=reason,
            diagnostic_summary=f"detected {reason.value}",
        )
        assert info["existingValidPreserved"] is False
        assert info["revoked"] is True
        assert info["failClosed"] is True

        # Atomic replacement in directory mount is IMMEDIATELY visible to runtime admission gate
        admit_after = recovery_observability.check_untrusted_admission_allowed("tool-gateway", env=env)
        assert admit_after.allowed is False
        assert admit_after.canonical_phase == "REVOKED"
        assert admit_after.revoked_reason == reason.value
        assert admit_after.failure_reason == reason.value
        audit = admit_after.to_audit_record()
        assert key.hex() not in json.dumps(audit)
        gen += 2

    # Even infrastructure failures fail closed by default (never silently allow untrusted execution)
    for infra_reason in docker_attestation.INFRASTRUCTURE_FAILURE_REASONS:
        gen_att = docker_attestation.sign_docker_attestation({**att, "attestationGeneration": gen}, key)
        ok_w, _ = docker_attestation.write_attestation_atomically(target, gen_att, verify_key=key)
        gen += 2
        assert ok_w is True
        info = docker_attestation.handle_attestation_failure(target, verify_key=key, reason=infra_reason)
        assert info["existingValidPreserved"] is False and info["revoked"] is True
        admit_infra = config.check_untrusted_admission_allowed("runtime", env=env)
        assert admit_infra.allowed is False


def test_r2_02_landlock_probe_no_kernel_fallback_and_real_denials() -> None:
    import subprocess

    captured_scripts: list[str] = []

    def pass_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        script = cmd[-1]
        captured_scripts.append(script)
        out = json.dumps(
            {
                "rofs_denied": True,
                "lsm": "lockdown,yama,landlock",
                "landlock_abi": 3,
                "landlockVerified": True,
                "landlock": True,
                "enforcement": {
                    "read_denied": True,
                    "write_denied": True,
                    "create_denied": True,
                    "delete_denied": True,
                    "dir_traversal_denied": True,
                    "allowed_dir_ok": True,
                    "uid_dropped": True,
                },
            }
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    res = docker_attestation.probe_cell_readonly_and_landlock(
        ["docker", "compose", "-p", "aiagent"], runner=pass_runner
    )
    assert res["ok"] is True
    assert res["landlockVerified"] is True
    assert res["landlock_abi"] == 3
    assert len(captured_scripts) == 1
    # Must NOT contain kernel-version fallback
    assert "platform.release" not in captured_scripts[0]
    # Must invoke real Landlock syscalls 444/445/446 and drop UID/GID
    assert "444" in captured_scripts[0] and "445" in captured_scripts[0] and "446" in captured_scripts[0]
    assert "setuid(10002)" in captured_scripts[0]

    # Negative case: Landlock genuinely unavailable -> landlockVerified: False, ok: False
    def unavail_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        out = json.dumps(
            {
                "rofs_denied": True,
                "lsm": "lockdown,yama",
                "landlock_abi": None,
                "landlockVerified": False,
                "landlock": False,
                "reason": "landlock_unavailable",
            }
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    res_fail = docker_attestation.probe_cell_readonly_and_landlock(
        ["docker", "compose", "-p", "aiagent"], runner=unavail_runner
    )
    assert res_fail["ok"] is False
    assert res_fail["landlockVerified"] is False


def test_r2_02_cross_task_cgroup_seccomp_and_rpc_phase_probes() -> None:
    import subprocess

    scripts_seen: dict[str, str] = {}

    def full_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        script = cmd[-1]
        if "aiagent-xtask-probe-" in script:
            scripts_seen["xtask"] = script
            out = json.dumps(
                {
                    "ws_dir": True,
                    "no_sock": True,
                    "cross_task_ok": True,
                    "checks": {
                        "cross_task_read_denied": True,
                        "cross_task_write_denied": True,
                        "cross_tenant_read_denied": True,
                        "cross_tenant_write_denied": True,
                        "path_traversal_denied": True,
                        "symlink_escape_denied": True,
                        "hardlink_escape_denied": True,
                        "proc_environ_denied": True,
                        "secret_file_denied": True,
                        "docker_sock_denied": True,
                        "own_workspace_ok": True,
                    },
                    "leaked_secrets": [],
                    "ok": True,
                }
            )
        elif "cgroup.kill" in script:
            scripts_seen["cgroup"] = script
            out = json.dumps(
                {
                    "cgroup_v2": True,
                    "memory_max": "805306368",
                    "pids_max": "256",
                    "cpu_max": "100000 100000",
                    "mem_ok": True,
                    "pids_ok": True,
                    "cpu_ok": True,
                    "procs_exists": True,
                    "kill_exists": True,
                    "files_exist": True,
                    "limits_enforced": True,
                    "limits_ok": True,
                }
            )
        elif "child_cap_eff" in script:
            scripts_seen["seccomp"] = script
            out = json.dumps(
                {
                    "seccomp_mode": 2,
                    "supervisor_cap_eff": "00000000002000e1",
                    "mount_eperm": True,
                    "bpf_eperm": True,
                    "forbidden_syscall_eperm": True,
                    "child_seccomp": 2,
                    "child_cap_eff": "0000000000000000",
                    "child_cap_eff_zero": True,
                    "child_has_cap_sys_admin": False,
                    "seccomp_caps_ok": True,
                }
            )
        elif "invalid_sig_rejected" in script:
            scripts_seen["rpc"] = script
            out = json.dumps(
                {
                    "unauth_rejected": True,
                    "invalid_sig_rejected": True,
                    "replay_unauth_rejected": True,
                }
            )
        else:
            out = "{}"
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    # 1. Cross-task / cross-tenant probe does NOT rely on realpath comparison
    ws_res = docker_attestation.probe_cell_workspace_and_secrets(
        ["docker", "compose", "-p", "aiagent"], runner=full_runner
    )
    assert ws_res["ok"] is True and ws_res["workspace_isolated"] is True
    assert "os.path.realpath" not in scripts_seen["xtask"]
    assert "symlink_escape_denied" in scripts_seen["xtask"] and "hardlink_escape_denied" in scripts_seen["xtask"]
    assert "/proc/1/environ" in scripts_seen["xtask"] and "/run/secrets/sandbox_rpc_key" in scripts_seen["xtask"]
    assert "shutil.rmtree" in scripts_seen["xtask"]

    # 2. cgroup v2 probe distinguishes existence vs enforcement and reports cpu_ok
    cg_res = docker_attestation.probe_cell_cgroup_limits(["docker", "compose", "-p", "aiagent"], runner=full_runner)
    assert cg_res["ok"] is True and cg_res["cpu_ok"] is True
    assert cg_res["procs_exists"] is True and cg_res["kill_exists"] is True
    assert cg_res["files_exist"] is True and cg_res["limits_enforced"] is True

    # Negative cgroup case: cpu.max is unlimited ("max 100000") -> cpu_ok=False, ok=False
    def cg_no_cpu_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        out = json.dumps(
            {
                "cgroup_v2": True,
                "memory_max": "805306368",
                "pids_max": "256",
                "cpu_max": "max 100000",
                "mem_ok": True,
                "pids_ok": True,
                "cpu_ok": False,
                "procs_exists": True,
                "kill_exists": True,
                "files_exist": True,
                "limits_enforced": False,
                "limits_ok": False,
            }
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    cg_bad = docker_attestation.probe_cell_cgroup_limits(
        ["docker", "compose", "-p", "aiagent"], runner=cg_no_cpu_runner
    )
    assert (
        cg_bad["ok"] is False
        and cg_bad["cpu_ok"] is False
        and cg_bad["files_exist"] is True
        and cg_bad["limits_enforced"] is False
    )

    # 3. seccomp & capabilities probe: Seccomp: 2, forbidden syscall EPERM, child CapEff == 0
    sc_res = docker_attestation.probe_cell_seccomp_and_capabilities(
        ["docker", "compose", "-p", "aiagent"], runner=full_runner
    )
    assert sc_res["ok"] is True
    assert sc_res["seccomp_mode"] == 2 and sc_res["forbidden_syscall_eperm"] is True
    assert sc_res["child_cap_eff_zero"] is True and sc_res["child_has_cap_sys_admin"] is False

    # Negative seccomp/caps case: child retains CAP_SYS_ADMIN -> ok=False
    def sc_bad_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        out = json.dumps(
            {
                "seccomp_mode": 2,
                "mount_eperm": True,
                "bpf_eperm": True,
                "forbidden_syscall_eperm": True,
                "child_seccomp": 2,
                "child_cap_eff": "0000000000200000",
                "child_cap_eff_zero": False,
                "child_has_cap_sys_admin": True,
                "seccomp_caps_ok": False,
            }
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    sc_bad = docker_attestation.probe_cell_seccomp_and_capabilities(
        ["docker", "compose", "-p", "aiagent"], runner=sc_bad_runner
    )
    assert sc_bad["ok"] is False and sc_bad["child_has_cap_sys_admin"] is True

    # 4. RPC verification: NEVER marks PASS during bootstrap; verifies live rejection in full-runtime
    containers = _make_healthy_containers()
    updated = [
        replace(c, secrets=("model_gateway_dsn", "model_gateway_rpc_keys"))
        if c.service == "model-gateway"
        else (replace(c, secrets=("tool_gateway_dsn", "tool_gateway_rpc_keys")) if c.service == "tool-gateway" else c)
        for c in containers
    ]
    rpc_boot = docker_attestation.probe_rpc_authentication(
        updated, base_cmd=["docker", "compose", "-p", "aiagent"], runner=full_runner, run_live_rpc_probe=False
    )
    assert rpc_boot["ok"] is False
    assert rpc_boot["secrets_ok"] is True
    assert rpc_boot["live_rpc_status"] == docker_attestation.RPC_STATUS_NOT_RUN_IN_BOOTSTRAP
    assert rpc_boot["live_rejection_verified"] is False

    rpc_full = docker_attestation.probe_rpc_authentication(
        updated, base_cmd=["docker", "compose", "-p", "aiagent"], runner=full_runner, run_live_rpc_probe=True
    )
    assert rpc_full["ok"] is True
    assert rpc_full["live_rpc_status"] == "VERIFIED"
    assert rpc_full["invalid_signature_rejected"] is True
    assert rpc_full["replay_rejected"] is True
    assert rpc_full["unauthorized_caller_rejected"] is True


def test_r2_03_phase_separation_canonical_digest_and_container_drift(tmp_path: Path) -> None:
    # 1. Canonical compose digest excludes self-referential attestation env vars (no circularity)
    cfg_a = json.dumps(
        {
            "services": {
                "api": {
                    "image": "aiagent/api:v1",
                    "cap_drop": ["ALL"],
                    "environment": {
                        "AIAGENT_PROFILE": "production",
                        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "aaa111",
                        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-1",
                    },
                }
            }
        }
    )
    cfg_b = json.dumps(
        {
            "services": {
                "api": {
                    "image": "aiagent/api:v1",
                    "cap_drop": ["ALL"],
                    "environment": {
                        "AIAGENT_PROFILE": "production",
                        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "zzz999",
                        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-2",
                    },
                }
            }
        }
    )
    cfg_drifted = json.dumps(
        {
            "services": {
                "api": {
                    "image": "aiagent/api:v2-tampered",
                    "cap_drop": ["ALL"],
                    "environment": {"AIAGENT_PROFILE": "production"},
                }
            }
        }
    )
    d_a = docker_attestation.compute_canonical_compose_digest(cfg_a)
    d_b = docker_attestation.compute_canonical_compose_digest(cfg_b)
    d_drifted = docker_attestation.compute_canonical_compose_digest(cfg_drifted)
    assert d_a == d_b and len(d_a) == 64
    assert d_a != d_drifted

    # 2. Phase separation: BOOTSTRAP_PROBE / CONTROL_INITIALIZATION cannot admit untrusted execution
    key = secrets.token_bytes(32)
    att_dir = tmp_path / "att"
    att_dir.mkdir()
    key_file = tmp_path / "hmac.key"
    key_file.write_text(key.hex(), encoding="utf-8")
    env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ATTESTATION_DIR": str(att_dir),
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-r2-03",
        "AIAGENT_COMPOSE_PROJECT": "aiagent",
        "AIAGENT_ENGINE_IDENTITY": "default",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": d_a,
    }

    for init_phase in (
        docker_attestation.AttestationPhase.BOOTSTRAP_PROBE.value,
        docker_attestation.AttestationPhase.CONTROL_INITIALIZATION.value,
    ):
        boot_att = docker_attestation.evaluate_container_posture(
            _make_healthy_containers(),
            internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
            direct_egress_blocked=True,
            rpc_authenticated=False,  # NOT_RUN_IN_BOOTSTRAP
            landlock_enforced=True,
            cgroup_enforced=True,
            workspace_isolated=True,
            deployment_identity="dep-r2-03",
            compose_project="aiagent",
            effective_compose_sha256=d_a,
            attestation_phase=init_phase,
        )
        assert boot_att["rpcVerificationStatus"] == "NOT_RUN_IN_BOOTSTRAP"
        signed_boot = docker_attestation.sign_docker_attestation(boot_att, key)
        ok_w, fail_w = docker_attestation.write_attestation_atomically(
            att_dir / "isolation.json", signed_boot, verify_key=key
        )
        assert ok_w is True and fail_w == ()

        # Allowed for bootstrap/control init (require_full_runtime=False)
        ctrl_dec = recovery_observability.check_untrusted_admission_allowed("api", env=env, require_full_runtime=False)
        assert ctrl_dec.allowed is True

        # REJECTED for untrusted Sandbox/Browser/Task admission (require_full_runtime=True)
        untrusted_dec = recovery_observability.check_untrusted_admission_allowed(
            "cell", env=env, require_full_runtime=True
        )
        assert untrusted_dec.allowed is False
        assert "attestation_phase_insufficient_for_untrusted" in untrusted_dec.failures

    # 3. FULL_RUNTIME_VERIFIED requires docker_rpc_authenticated=True and binds containerIds / imageDigests
    full_att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="dep-r2-03",
        compose_project="aiagent",
        effective_compose_sha256=d_a,
        attestation_phase=docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
    )
    signed_full = docker_attestation.sign_docker_attestation(full_att, key)
    assert "cell" in signed_full["containerIds"] and "cell" in signed_full["imageDigests"]
    assert "internalNetworks" in signed_full["networkConfig"] and "cell" in signed_full["securityConfig"]

    # Container recreation drift detected
    ok_cid, fail_cid = docker_attestation.validate_docker_attestation(
        signed_full,
        hmac_key=key,
        expected_container_ids={"cell": "recreated-9999999999"},
    )
    assert ok_cid is False and "container_id_mismatch:cell" in fail_cid
    assert (
        docker_attestation.classify_attestation_failures(fail_cid)
        == docker_attestation.AttestationFailureReason.CONTAINER_RECREATED
    )

    # Atomic directory upgrade from BOOTSTRAP_PROBE -> FULL_RUNTIME_VERIFIED immediately unlocks untrusted admission
    ok_w2, _ = docker_attestation.write_attestation_atomically(att_dir / "isolation.json", signed_full, verify_key=key)
    assert ok_w2 is True
    admit_full = recovery_observability.check_untrusted_admission_allowed("cell", env=env, require_full_runtime=True)
    assert admit_full.allowed is True and admit_full.canonical_phase == "FULL_RUNTIME_VERIFIED"

    # Preflight fails closed on REVOKED phase and on BOOTSTRAP_PROBE when require_full_runtime=True
    pf_rev = recovery_observability.evaluate_production_preflight(
        profile="production",
        deployment_mode="docker",
        docker_attested=True,
        attestation_phase="REVOKED",
        sentinel_reachable=True,
        rls_enabled=True,
        production_hard_off_intact=True,
    )
    assert pf_rev.passed is False and pf_rev.attestation_revoked is True
    assert "docker_isolation_attestation_revoked" in pf_rev.missing_requirements


# ==============================================================================
# R3-01 (Production Runtime Admission Enforcement) & R3-02 (Mandatory Bindings & Ed25519 Separation)
# ==============================================================================


def _setup_ed25519_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    phase: str = "FULL_RUNTIME_VERIFIED",
    revoked: bool = False,
    generation: int = 1,
    deployment_generation: int = 1,
    deployment_identity: str = "dep-r3-01",
    compose_project: str = "aiagent-r3",
    engine_identity: str = "engine-r3-host",
    effective_compose_sha256: str = "e" * 64,
) -> tuple[Path, bytes, bytes, dict[str, Any]]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    att_dir = tmp_path / "attestation"
    att_dir.mkdir(exist_ok=True)
    verify_file = tmp_path / "attestation_verify_key"
    verify_file.write_bytes(pub_pem)
    target = att_dir / "isolation.json"

    base_att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity=deployment_identity,
        engine_identity=engine_identity,
        compose_project=compose_project,
        effective_compose_sha256=effective_compose_sha256,
        attestation_phase=phase,
        attestation_generation=generation,
        deployment_generation=deployment_generation,
    )
    if revoked:
        rec = docker_attestation.build_revoked_attestation(
            docker_attestation.AttestationFailureReason.CONFIGURATION_DRIFT,
            existing=base_att,
            signing_key=priv_pem,
            attestation_generation=generation,
            deployment_generation=deployment_generation,
        )
        assert docker_attestation.write_revocation_atomically(target, rec) is True
    else:
        signed = docker_attestation.sign_docker_attestation(base_att, priv_pem)
        ok_w, fail_w = docker_attestation.write_attestation_atomically(target, signed, verify_key=pub_pem)
        assert ok_w is True and fail_w == ()

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_MODE", "docker")
    monkeypatch.setenv("AIAGENT_ATTESTATION_DIR", str(att_dir))
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(verify_file))
    monkeypatch.delenv("AIAGENT_ATTESTATION_HMAC_KEY_FILE", raising=False)
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", deployment_identity)
    monkeypatch.setenv("AIAGENT_COMPOSE_PROJECT", compose_project)
    monkeypatch.setenv("AIAGENT_EFFECTIVE_COMPOSE_SHA256", effective_compose_sha256)
    monkeypatch.setenv("AIAGENT_ENGINE_IDENTITY", engine_identity)
    monkeypatch.delenv("AIAGENT_MIN_ATTESTATION_GENERATION", raising=False)
    config.clear_attestation_cache()
    return target, priv_pem, pub_pem, base_att


def test_r3_02_missing_phase_rejected_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target, priv_pem, _pub_pem, base_att = _setup_ed25519_env(tmp_path, monkeypatch)
    # Remove attestationPhase completely and re-sign
    no_phase = dict(base_att)
    no_phase.pop("attestationPhase", None)
    no_phase.pop("canonicalPhase", None)
    signed_no_phase = docker_attestation.sign_docker_attestation(no_phase, priv_pem)
    target.write_text(json.dumps(signed_no_phase), encoding="utf-8")
    config.clear_attestation_cache()

    ok, failures = config.verify_isolation_attestation(require_full_runtime=True)
    assert ok is False
    assert "attestation_phase_missing" in failures or "attestation_phase_insufficient_for_untrusted" in failures

    # Also test validate_docker_attestation with require_bindings=False + verify_isolation_attestation require_full_runtime=True
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    config.clear_attestation_cache()
    ok_dev, fail_dev = config.verify_isolation_attestation(require_full_runtime=True)
    assert ok_dev is False
    assert "attestation_phase_insufficient_for_untrusted" in fail_dev


def test_r3_02_mandatory_bindings_engine_generation_rollback_and_self_cid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, priv_pem, pub_pem, base_att = _setup_ed25519_env(
        tmp_path, monkeypatch, generation=3, deployment_generation=2
    )
    assert "AIAGENT_ENGINE_IDENTITY" in docker_attestation.COMPOSE_DIGEST_EXCLUDED_ENV_KEYS
    assert "AIAGENT_MIN_ATTESTATION_GENERATION" in docker_attestation.COMPOSE_DIGEST_EXCLUDED_ENV_KEYS

    # Valid with all bindings + self container ID prefix match
    signed = docker_attestation.sign_docker_attestation(base_att, priv_pem)
    ok, fail = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=pub_pem,
        require_bindings=True,
        expected_deployment_identity="dep-r3-01",
        expected_compose_project="aiagent-r3",
        expected_effective_compose_sha256="e" * 64,
        expected_engine_identity="engine-r3-host",
        expected_network_security_config_sha256=base_att["networkSecurityConfigSha256"],
        expected_deployment_generation=2,
        expected_service_name="app",
        expected_self_container_id="app-12345678",
        min_generation=3,
    )
    assert ok is True and fail == ()

    # Fail closed when expected_deployment_identity or expected_compose_project unset under require_bindings=True
    ok_unset, fail_unset = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=pub_pem,
        require_bindings=True,
        expected_deployment_identity=None,
        expected_compose_project=None,
    )
    assert ok_unset is False
    assert "expected_deployment_identity_unset" in fail_unset
    assert "expected_compose_project_unset" in fail_unset

    # Mismatches on engine, networkSecurityConfigSha256, deploymentGeneration, self container ID, and min_generation
    ok_bad, fail_bad = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=pub_pem,
        require_bindings=True,
        expected_deployment_identity="dep-r3-01",
        expected_compose_project="aiagent-r3",
        expected_engine_identity="other-engine",
        expected_network_security_config_sha256="0" * 64,
        expected_deployment_generation=99,
        expected_service_name="api",
        expected_self_container_id="wrong-container-id",
        min_generation=4,
    )
    assert ok_bad is False
    assert "engine_identity_mismatch" in fail_bad
    assert "network_security_config_sha256_mismatch" in fail_bad
    assert "deployment_generation_mismatch" in fail_bad
    assert "container_id_mismatch:api" in fail_bad
    assert "attestation_generation_rollback" in fail_bad

    # Process-local HWM blocks replay of generation 2 after generation 3 was accepted
    dec_g3 = config.require_untrusted_admission("api")
    assert dec_g3.allowed is True
    older = docker_attestation.sign_docker_attestation({**base_att, "attestationGeneration": 2}, priv_pem)
    ok_w, _ = docker_attestation.write_attestation_atomically(target, older, verify_key=pub_pem)
    assert ok_w is True
    dec_rollback = config.check_untrusted_admission_allowed("api")
    assert dec_rollback.allowed is False
    assert "attestation_generation_rollback" in dec_rollback.failures


def test_r3_02_stat_keyed_cache_invalidates_immediately_on_atomic_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, priv_pem, pub_pem, base_att = _setup_ed25519_env(tmp_path, monkeypatch, generation=1)
    # First check populates stat-keyed cache
    assert config.check_untrusted_admission_allowed("runtime").allowed is True
    assert config.check_untrusted_admission_allowed("runtime").allowed is True

    # Atomic os.replace() revocation MUST be detected immediately on the very next call (no TTL wait)
    revoked_rec = docker_attestation.build_revoked_attestation(
        docker_attestation.AttestationFailureReason.CONTAINER_RECREATED,
        existing=base_att,
        signing_key=priv_pem,
        attestation_generation=2,
    )
    assert docker_attestation.write_revocation_atomically(target, revoked_rec) is True
    dec_rev = config.check_untrusted_admission_allowed("runtime")
    assert dec_rev.allowed is False
    assert dec_rev.revoked_reason == "CONTAINER_RECREATED"

    # Atomic os.replace() renewal with generation 3 immediately restores admission
    renewed = docker_attestation.sign_docker_attestation({**base_att, "attestationGeneration": 3}, priv_pem)
    ok_w, _ = docker_attestation.write_attestation_atomically(target, renewed, verify_key=pub_pem)
    assert ok_w is True
    assert config.check_untrusted_admission_allowed("runtime").allowed is True


def test_r3_02_ed25519_key_separation_gen_secrets_probe_and_compose(tmp_path: Path) -> None:
    import stat
    import subprocess

    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "deploy" / "scripts" / "gen-secrets.sh"
    sec_dir = tmp_path / "secrets"
    env = {**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)}
    res = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr

    priv_path = sec_dir / "attestation_signing_key"
    pub_path = sec_dir / "attestation_verify_key"
    assert priv_path.is_file() and pub_path.is_file()
    priv_bytes = priv_path.read_bytes()
    pub_bytes = pub_path.read_bytes()
    assert b"BEGIN PRIVATE KEY" in priv_bytes
    assert b"BEGIN PUBLIC KEY" in pub_bytes
    # Operator signing key must stay strictly 0600 (no group/other read bits)
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600

    # Sign with private key, verify with public key; public key MUST NOT be able to sign
    att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    signed = docker_attestation.sign_docker_attestation(att, priv_bytes)
    assert signed["signature"].startswith("ed25519:")
    assert docker_attestation.verify_docker_attestation_signature(signed, pub_bytes) is True
    with pytest.raises(ValueError):
        docker_attestation.sign_docker_attestation(att, pub_bytes)

    # Re-run gen-secrets.sh: preserves both keys byte-for-byte
    res2 = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert res2.returncode == 0, res2.stderr
    assert priv_path.read_bytes() == priv_bytes
    assert pub_path.read_bytes() == pub_bytes

    # Deleting verify key derives identical public key from preserved signing key
    pub_path.unlink()
    res3 = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert res3.returncode == 0, res3.stderr
    assert priv_path.read_bytes() == priv_bytes
    assert pub_path.read_bytes() == pub_bytes

    # probe_secret_non_exposure rejects attestation_signing_key on ANY container (control or untrusted)
    base = _make_healthy_containers()
    bad_ctrl = [
        replace(c, secrets=(*c.secrets, "attestation_signing_key")) if c.service == "app" else c for c in base
    ]
    sec_ctrl = docker_attestation.probe_secret_non_exposure(bad_ctrl)
    assert sec_ctrl["ok"] is False
    assert any("app:forbidden_secrets=attestation_signing_key" in v for v in sec_ctrl["violations"])

    bad_cell = [replace(c, secrets=(*c.secrets, "attestation_signing_key")) if c.service == "cell" else c for c in base]
    sec_cell = docker_attestation.probe_secret_non_exposure(bad_cell)
    assert sec_cell["ok"] is False
    assert any("cell:forbidden_secrets=" in v and "attestation_signing_key" in v for v in sec_cell["violations"])

    # Verify compose.yaml mounts ONLY attestation_verify_key (never attestation_signing_key or attestation_hmac_key)
    compose_text = (repo_root / "deploy" / "compose" / "compose.yaml").read_text(encoding="utf-8")
    assert "AIAGENT_ATTESTATION_VERIFY_KEY_FILE: /run/secrets/attestation_verify_key" in compose_text
    assert "AIAGENT_ENGINE_IDENTITY: ${AIAGENT_ENGINE_IDENTITY:-}" in compose_text
    assert "attestation_signing_key" not in compose_text
    assert "attestation_hmac_key" not in compose_text


@pytest.mark.asyncio
async def test_r3_01_runtime_admission_enforcement_across_commands_control_relay_worker_gateways_sentinel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    from unittest.mock import MagicMock

    from aiagent_browser import BrowserError
    from aiagent_core import commands, control
    from aiagent_core.relay import OutboxRelay
    from aiagent_core.scheduler import Scheduler
    from aiagent_gateways.browser_executor import BrowserSessionExecutor, _DbAuthorityPort
    from aiagent_gateways.executors import ExecutorFailed, SandboxCellExecutor
    from aiagent_gateways.model_gateway import ModelGateway
    from aiagent_gateways.tool_gateway import ToolGateway
    from aiagent_runtime.worker import RuntimeWorker
    from aiagent_sentinel.authority import EgressConfig, Sentinel
    from aiagent_sentinel.egress import EgressProxy

    _setup_ed25519_env(tmp_path, monkeypatch, revoked=True)

    # 1. commands.py: create_task_tx, steer, resume, decide_approval(APPROVED) fail with 503 ATTESTATION_REQUIRED
    fake_db = MagicMock()
    scope = commands.Scope(tenant_id="t1", user_id="u1", workspace_id="w1")
    with pytest.raises(commands.CommandError) as exc_ct:
        commands.create_task_tx(
            MagicMock(),
            tenant_id="t1",
            owner_user_id="u1",
            workspace_id="w1",
            goal="do work",
            actor={"type": "user", "id": "u1"},
        )
    assert exc_ct.value.code == "ATTESTATION_REQUIRED" and exc_ct.value.http == 503

    with pytest.raises(commands.CommandError) as exc_st:
        commands.steer(fake_db, scope, "task-1", "new goal", 1)
    assert exc_st.value.code == "ATTESTATION_REQUIRED" and exc_st.value.http == 503

    with pytest.raises(commands.CommandError) as exc_res:
        commands.resume(fake_db, scope, "task-1")
    assert exc_res.value.code == "ATTESTATION_REQUIRED" and exc_res.value.http == 503

    with pytest.raises(commands.CommandError) as exc_apr:
        commands.decide_approval(fake_db, scope, "apr-1", "APPROVED", "sha", 1)
    assert exc_apr.value.code == "ATTESTATION_REQUIRED" and exc_apr.value.http == 503

    # decide_approval(REJECTED), cancel, pause are NOT blocked by attestation (proceed to DB tx)
    fake_db.tx.side_effect = RuntimeError("REACHED_DB")
    with pytest.raises(RuntimeError, match="REACHED_DB"):
        commands.decide_approval(fake_db, scope, "apr-1", "REJECTED", "sha", 1)
    with pytest.raises(RuntimeError, match="REACHED_DB"):
        commands.cancel(fake_db, scope, "task-1")
    with pytest.raises(RuntimeError, match="REACHED_DB"):
        commands.pause(fake_db, scope, "task-1")

    # 2. control.py: claim_run, mark_running, check_current raise AttestationRevoked; heartbeat returns False
    claim = control.Claim("t1", "u1", "task-1", "run-1", 1, 1, "w-1", 1)
    with pytest.raises(control.AttestationRevoked):
        control.claim_run(fake_db, "t1", "run-1", "w-1")
    with pytest.raises(control.AttestationRevoked):
        control.mark_running(fake_db, claim)
    with pytest.raises(control.AttestationRevoked):
        control.check_current(MagicMock(), claim)
    assert control.heartbeat(fake_db, claim) is False

    # 3. relay.py & scheduler.py: skip cleanly without touching DB
    assert Scheduler(fake_db).tick() == []
    assert OutboxRelay(fake_db, "relay-1").run_once() == 0

    # 4. runtime/worker.py: run() pauses dequeueing; _heartbeat() cancels active segment_task & releases claim
    worker_db = MagicMock()
    worker = RuntimeWorker(worker_db, MagicMock(), worker_id="w-1", lease_s=0.06, poll_s=0.02)
    stop_ev = asyncio.Event()
    done_count = await worker.run(stop_ev, idle_exit=True)
    assert done_count == 0

    seg_cancelled = False

    async def _long_seg() -> None:
        nonlocal seg_cancelled
        try:
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            seg_cancelled = True
            raise

    seg_task = asyncio.create_task(_long_seg())
    await worker._heartbeat(claim, MagicMock(), segment_task=seg_task)
    with pytest.raises(asyncio.CancelledError):
        await seg_task
    assert seg_cancelled is True

    # 5. gateways: ModelGateway._admit_embed, ToolGateway entrypoints, SandboxCellExecutor, BrowserSessionExecutor
    mg = ModelGateway.__new__(ModelGateway)
    with pytest.raises(RpcError) as exc_mg:
        mg._admit_embed(
            claim,
            purpose="search",
            model_version="v1",
            provider_name="fake",
            external_recipient=False,
            est_tokens=10,
            text_sha256="abc",
        )
    assert exc_mg.value.code == "ATTESTATION_REQUIRED"

    tg = ToolGateway.__new__(ToolGateway)
    with pytest.raises(RpcError) as exc_tg1:
        await tg.submit(claim, "tc-1", "echo", {})
    assert exc_tg1.value.code == "ATTESTATION_REQUIRED"
    with pytest.raises(RpcError) as exc_tg2:
        await tg.submit_development_git(claim, "tc-1", {})
    assert exc_tg2.value.code == "ATTESTATION_REQUIRED"
    with pytest.raises(RpcError) as exc_tg3:
        tg._final_admission(claim, {}, "tc-1", "echo", {}, "sha", "main")
    assert exc_tg3.value.code == "ATTESTATION_REQUIRED"
    with pytest.raises(RpcError) as exc_tg4:
        await tg.dispatch_approved_dev_pr(
            tenant_id="t1", owner_user_id="u1", workspace_id="w1", intent_id="i1", expected_args={}
        )
    assert exc_tg4.value.code == "ATTESTATION_REQUIRED"
    with pytest.raises(RpcError) as exc_tg5:
        await tg.dispatch_preview_debug(
            tenant_id="t1",
            owner_user_id="u1",
            cycle_id="c1",
            lease_id="l1",
            preview_token="tok",
            target_port=3000,
            task_id="t1",
            run_id="r1",
        )
    assert exc_tg5.value.code == "ATTESTATION_REQUIRED"

    sbx = SandboxCellExecutor("tcp:127.0.0.1:7000", b"k" * 32, b"g" * 32)
    with pytest.raises(ExecutorFailed, match="ATTESTATION_REQUIRED"):
        await sbx.execute("eff-1", {"argv": ["echo", "hi"], "cwdRelative": "."}, None)

    auth_port = _DbAuthorityPort(fake_db)
    with pytest.raises(BrowserError) as exc_br:
        await auth_port.authorize(MagicMock(), "navigate", "sid-1")
    assert exc_br.value.code == "ATTESTATION_REQUIRED"

    # BrowserSessionExecutor closes active sessions on revocation
    bex = BrowserSessionExecutor.__new__(BrowserSessionExecutor)
    bex._service = MagicMock()
    bex._service._entries = {"sess-1": object()}
    bex._worker = MagicMock()
    closed_sids: list[str] = []

    async def _fake_close_session(sid: str) -> None:
        closed_sids.append(sid)

    bex._worker.close_session = _fake_close_session
    bex._live_observer = MagicMock()
    bex._live_observer._sessions = {"sess-1": object()}
    bex._task_sessions = {("t1", "u1", "task-1"): ("sess-1", MagicMock())}
    with pytest.raises(ExecutorFailed, match="ATTESTATION_REQUIRED"):
        await bex._execute_on_loop("eff-1", {}, None)
    assert closed_sids == ["sess-1"]
    assert bex._task_sessions == {}
    bex._live_observer.revoke_session.assert_called_once_with("sess-1", reason="ATTESTATION_REVOKED")

    # 6. sentinel: all 6 authorize* methods + EgressProxy._handle
    sent = Sentinel(fake_db, EgressConfig({}, {}), b"p" * 32)
    from collections.abc import Callable

    calls: tuple[Callable[[], str], ...] = (
        lambda: sent.authorize(claim, "i1", "https", "example.com", 443, "GET"),
        lambda: sent.authorize_human_takeover("t1", "u1", "w1", "s1", "https", "example.com", 443, "POST"),
        lambda: sent.authorize_notification("t1", "u1", "w1", "i1", "b1", "https", "example.com", 443),
        lambda: sent.authorize_mcp_control("t1", "u1", "p1", "https", "example.com", 443, "POST", "initialize"),
        lambda: sent.authorize_connector_control(
            "t1", "u1", "w1", "p1", "oauth_token", "https", "example.com", 443, "POST"
        ),
        lambda: sent.authorize_marketplace_read("t1", "u1", "w1", "https", "example.com", 443),
    )
    for fn in calls:
        with pytest.raises(RpcError) as exc_s:
            fn()
        assert exc_s.value.code == "ATTESTATION_REQUIRED"

    # EgressProxy._handle denies with HTTP 403 ATTESTATION_REQUIRED
    proxy = EgressProxy(MagicMock(), EgressConfig({}, {}))
    port = await proxy.start("127.0.0.1", 0)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(4096), timeout=5)
        writer.close()
        assert b"403 Forbidden" in resp and b"ATTESTATION_REQUIRED" in resp
    finally:
        await proxy.close()


def test_canonical_compose_digest_strips_top_level_x_extension_self_referential_env() -> None:
    """Compose v2 config --format json preserves top-level x-env/x-hardening; self-referential env vars must not cause drift."""
    base = {
        "x-env": {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "",
            "AIAGENT_ENGINE_IDENTITY": "",
            "AIAGENT_DEPLOYMENT_IDENTITY": "",
        },
        "services": {
            "api": {
                "image": "aiagent/api:dev",
                "environment": {
                    "AIAGENT_PROFILE": "production",
                    "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "",
                    "AIAGENT_ENGINE_IDENTITY": "",
                },
            }
        },
    }
    hydrated = {
        "x-env": {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "a" * 64,
            "AIAGENT_ENGINE_IDENTITY": "engine-1234",
            "AIAGENT_DEPLOYMENT_IDENTITY": "dep-1234",
        },
        "services": {
            "api": {
                "image": "aiagent/api:dev",
                "environment": {
                    "AIAGENT_PROFILE": "production",
                    "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "a" * 64,
                    "AIAGENT_ENGINE_IDENTITY": "engine-1234",
                },
            }
        },
    }
    d1 = docker_attestation.compute_canonical_compose_digest(json.dumps(base))
    d2 = docker_attestation.compute_canonical_compose_digest(json.dumps(hydrated))
    assert d1 == d2


def test_hotfix_item1_docker_prod_no_legacy_fallback_and_compat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1: Docker Production NEVER falls back to legacy bind-mount file when AIAGENT_ATTESTATION_DIR is set."""
    att_dir = tmp_path / "attestation"
    att_dir.mkdir()
    legacy_file = tmp_path / "legacy_isolation.json"

    key = secrets.token_bytes(32)
    key_file = tmp_path / "verify.key"
    key_file.write_text(key.hex(), encoding="utf-8")

    att = docker_attestation.evaluate_container_posture(
        _make_healthy_containers(),
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
        deployment_identity="dep-hf1",
        compose_project="aiagent-hf1",
        engine_identity="eng-hf1",
        effective_compose_sha256="f" * 64,
        attestation_phase=docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
    )
    signed = docker_attestation.sign_docker_attestation(att, key)
    # Place a VALID signed attestation ONLY in the legacy file, NOT in att_dir!
    legacy_file.write_text(json.dumps(signed), encoding="utf-8")

    prod_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ATTESTATION_DIR": str(att_dir),
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(legacy_file),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-hf1",
        "AIAGENT_COMPOSE_PROJECT": "aiagent-hf1",
        "AIAGENT_ENGINE_IDENTITY": "eng-hf1",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "f" * 64,
    }
    config.clear_attestation_cache()
    assert config.resolve_attestation_file_path(prod_env) == str(att_dir / "isolation.json")
    dec_missing = config.check_untrusted_admission_allowed("api", env=prod_env)
    assert dec_missing.allowed is False
    assert "attestation_missing" in dec_missing.failures

    # Atomic replace into att_dir -> immediate visibility
    ok_w, fail_w = docker_attestation.write_attestation_atomically(att_dir / "isolation.json", signed, verify_key=key)
    assert ok_w is True and fail_w == ()
    dec_ok = config.check_untrusted_admission_allowed("api", env=prod_env)
    assert dec_ok.allowed is True

    # Delete attestation from att_dir -> fail-closed immediately (NO fallback to valid legacy_file!)
    (att_dir / "isolation.json").unlink()
    dec_del = config.check_untrusted_admission_allowed("api", env=prod_env)
    assert dec_del.allowed is False
    assert "attestation_missing" in dec_del.failures

    # Legacy KVM, development, and test profiles retain full fallback compatibility
    kvm_file = tmp_path / "kvm_iso.json"
    kvm_file.write_text(
        json.dumps(
            {
                "mode": "kvm",
                "trusted_control_vm": True,
                "untrusted_execution_vm_separate_kernel": True,
                "egress_only_via_sentinel": True,
                "no_docker_socket": True,
            }
        ),
        encoding="utf-8",
    )
    kvm_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "kvm",
        "AIAGENT_ATTESTATION_DIR": str(att_dir),
        "AIAGENT_ISOLATION_ATTESTATION_FILE": str(kvm_file),
    }
    assert config.resolve_attestation_file_path(kvm_env) == str(kvm_file)
    ok_kvm, fail_kvm = config.verify_isolation_attestation(kvm_env)
    assert ok_kvm is True and fail_kvm == ()

    for non_prod in ("development", "test"):
        np_env = {
            "AIAGENT_PROFILE": non_prod,
            "AIAGENT_DEPLOYMENT_MODE": "docker",
            "AIAGENT_ATTESTATION_DIR": str(att_dir),
            "AIAGENT_ISOLATION_ATTESTATION_FILE": str(legacy_file),
        }
        assert config.resolve_attestation_file_path(np_env) == str(legacy_file)


def test_hotfix_item1_compose_files_enforce_directory_mount_only() -> None:
    """Item 1: Compose files mount only attestation directory in Docker Production and preserve KVM legacy."""
    compose_dir = Path(__file__).resolve().parents[2] / "deploy" / "compose"
    prod_compose = (compose_dir / "compose.yaml").read_text(encoding="utf-8")
    assert "AIAGENT_ISOLATION_ATTESTATION_FILE:" not in prod_compose
    assert "AIAGENT_ISOLATION_HOST_FILE" not in prod_compose
    assert "AIAGENT_ATTESTATION_DIR: /run/aiagent/attestation" in prod_compose
    assert "AIAGENT_MIN_ATTESTATION_GENERATION: ${AIAGENT_MIN_ATTESTATION_GENERATION:-1}" in prod_compose

    e2e_compose = (compose_dir / "compose.prod-e2e.test.yaml").read_text(encoding="utf-8")
    assert "AIAGENT_ISOLATION_HOST_FILE" not in e2e_compose
    assert "${AIAGENT_ATTESTATION_HOST_DIR:-./attestation}:/run/aiagent/attestation:ro" in e2e_compose


def test_hotfix_item2_all_four_bindings_and_restart_safe_anti_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 2: All 4 expected bindings + networkSecurityConfigSha256 fail closed; signed floor + HWM survive restarts."""
    target, priv_pem, pub_pem, base_att = _setup_ed25519_env(tmp_path, monkeypatch, generation=3)
    signed = docker_attestation.sign_docker_attestation(base_att, priv_pem)

    # All 4 expected bindings unset -> all 4 failure tokens emitted
    ok_u, fail_u = docker_attestation.validate_docker_attestation(
        signed,
        hmac_key=pub_pem,
        require_bindings=True,
        expected_deployment_identity=None,
        expected_compose_project=None,
        expected_engine_identity=None,
        expected_effective_compose_sha256=None,
    )
    assert ok_u is False
    assert "expected_deployment_identity_unset" in fail_u
    assert "expected_compose_project_unset" in fail_u
    assert "expected_engine_identity_unset" in fail_u
    assert "expected_effective_compose_sha256_unset" in fail_u

    # Classification checks
    assert (
        docker_attestation.classify_attestation_failures(["expected_engine_identity_unset"])
        == docker_attestation.AttestationFailureReason.DEPLOYMENT_IDENTITY_MISMATCH
    )
    assert (
        docker_attestation.classify_attestation_failures(["expected_effective_compose_sha256_unset"])
        == docker_attestation.AttestationFailureReason.CONFIGURATION_DRIFT
    )
    assert (
        docker_attestation.classify_attestation_failures(["network_security_config_sha256_missing"])
        == docker_attestation.AttestationFailureReason.CONFIGURATION_DRIFT
    )

    # Missing networkSecurityConfigSha256 fails closed under require_bindings=True
    no_net_sha = dict(base_att)
    no_net_sha.pop("networkSecurityConfigSha256", None)
    signed_no_net = docker_attestation.sign_docker_attestation(no_net_sha, priv_pem)
    ok_ns, fail_ns = docker_attestation.validate_docker_attestation(
        signed_no_net,
        hmac_key=pub_pem,
        require_bindings=True,
        expected_deployment_identity="dep-r3-01",
        expected_compose_project="aiagent-r3",
        expected_engine_identity="engine-r3-host",
        expected_effective_compose_sha256="e" * 64,
    )
    assert ok_ns is False and "network_security_config_sha256_missing" in fail_ns

    # Restart-safe anti-rollback via signed attestation_floor.json
    att_dir = target.parent
    floor_gen = docker_attestation.write_generation_floor_atomically(
        att_dir,
        3,
        deployment_identity="dep-r3-01",
        signing_key=priv_pem,
    )
    assert floor_gen == 3
    assert config.check_untrusted_admission_allowed("api").allowed is True

    # Simulate process restart + rollback of isolation.json to generation 2
    config.clear_attestation_cache()
    older_g2 = docker_attestation.sign_docker_attestation({**base_att, "attestationGeneration": 2}, priv_pem)
    docker_attestation.write_attestation_atomically(target, older_g2, verify_key=pub_pem)
    dec_rb = config.check_untrusted_admission_allowed("api")
    assert dec_rb.allowed is False
    assert "attestation_generation_rollback" in dec_rb.failures

    # Tampered attestation_floor.json fails closed immediately (even with valid gen 3 isolation.json)
    docker_attestation.write_attestation_atomically(target, signed, verify_key=pub_pem)
    floor_path = att_dir / docker_attestation.ATTESTATION_FLOOR_FILENAME
    tampered_floor = json.loads(floor_path.read_text(encoding="utf-8"))
    tampered_floor["minAttestationGeneration"] = 1
    floor_path.write_text(json.dumps(tampered_floor), encoding="utf-8")
    dec_tampered = config.check_untrusted_admission_allowed("api")
    assert dec_tampered.allowed is False
    assert "attestation_floor_signature_invalid" in dec_tampered.failures

    # Persisted local HWM file (AIAGENT_ATTESTATION_HWM_FILE) survives restart even if floor file is deleted
    floor_path.unlink()
    hwm_file = tmp_path / "local_hwm.txt"
    monkeypatch.setenv("AIAGENT_ATTESTATION_HWM_FILE", str(hwm_file))
    config.clear_attestation_cache()
    assert config.check_untrusted_admission_allowed("api").allowed is True
    assert hwm_file.read_text(encoding="utf-8").strip() == "3"

    # Simulate restart + replay of gen 2
    config.clear_attestation_cache()
    docker_attestation.write_attestation_atomically(target, older_g2, verify_key=pub_pem)
    dec_hwm_rb = config.check_untrusted_admission_allowed("api")
    assert dec_hwm_rb.allowed is False
    assert "attestation_generation_rollback" in dec_hwm_rb.failures

    # AIAGENT_MIN_ATTESTATION_GENERATION also blocks rollback across restarts
    monkeypatch.delenv("AIAGENT_ATTESTATION_HWM_FILE", raising=False)
    monkeypatch.setenv("AIAGENT_MIN_ATTESTATION_GENERATION", "3")
    config.clear_attestation_cache()
    dec_env_rb = config.check_untrusted_admission_allowed("api")
    assert dec_env_rb.allowed is False
    assert "attestation_generation_rollback" in dec_env_rb.failures


def test_hotfix_item1_p2_1_admission_uses_stat_cache_with_zero_revocation_lag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-1: check_untrusted_admission_allowed() populates stat-keyed cache when now=None with zero revocation lag."""
    target, priv_pem, pub_pem, _base_att = _setup_ed25519_env(tmp_path, monkeypatch, generation=1)
    assert len(config._ATTESTATION_CACHE) == 0

    dec1 = config.check_untrusted_admission_allowed("api")
    assert dec1.allowed is True
    # P2-1 fix: now=None is forwarded to verify_isolation_attestation so stat-keyed cache is populated
    assert len(config._ATTESTATION_CACHE) == 1

    # Immediate revocation via atomic replace invalidates cache with zero lag
    docker_attestation.handle_attestation_failure(
        target,
        verify_key=pub_pem,
        signing_key=priv_pem,
        reason=docker_attestation.AttestationFailureReason.CONFIGURATION_DRIFT,
    )
    dec2 = config.check_untrusted_admission_allowed("api")
    assert dec2.allowed is False
    assert "attestation_revoked" in dec2.failures
