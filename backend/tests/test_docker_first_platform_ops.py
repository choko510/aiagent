"""D4 & D5 Platform Doctor, Operator CLI Lifecycle, and Installer Safety Tests (PLAT-05, OPS-01..08)."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

import pytest
from aiagent_core import docker_attestation, ops, platform_doctor


def test_platform_doctor_returns_valid_schema_and_detects_world_readable_secrets(tmp_path: Path) -> None:
    sec_dir = tmp_path / "secrets"
    sec_dir.mkdir()
    bad_file = sec_dir / "api_dsn"
    bad_file.write_text("secret-value", encoding="utf-8")
    os.chmod(bad_file, 0o644)  # world-readable!

    rep = platform_doctor.run_platform_doctor(secrets_dir=sec_dir, port=59991, min_disk_gib=0.1)
    assert rep["schemaVersion"] == "1.0"
    assert rep["overallStatus"] in (
        "SUPPORTED",
        "SUPPORTED_WITH_LIMITATIONS",
        "UNSUPPORTED",
        "BLOCKED_BY_ENVIRONMENT",
        "NOT_VERIFIED",
    )
    by_name = {c["name"]: c for c in rep["checks"]}
    assert by_name["secret_permissions"]["status"] == "BLOCKED_BY_ENVIRONMENT"
    assert by_name["system_clock"]["status"] == "SUPPORTED"

    # Fix permissions -> secret_permissions becomes SUPPORTED
    os.chmod(bad_file, 0o440)
    rep2 = platform_doctor.run_platform_doctor(secrets_dir=sec_dir, port=59991, min_disk_gib=0.1)
    by_name2 = {c["name"]: c for c in rep2["checks"]}
    assert by_name2["secret_permissions"]["status"] == "SUPPORTED"


def test_ops_cli_new_docker_first_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. platform-doctor --json
    rc = ops.main(
        ["platform-doctor", "--secrets-dir", str(tmp_path), "--port", "59992", "--min-disk-gb", "0.1", "--json"]
    )
    assert rc in (0, 2)  # 2 when docker CLI absent in sandbox
    payload = json.loads(capsys.readouterr().out)
    assert payload["schemaVersion"] == "1.0"

    # 2. docker-attest --dry-run
    rc_att = ops.main(["docker-attest", "--dry-run", "--json"])
    assert rc_att == 0
    att_out = json.loads(capsys.readouterr().out)
    assert att_out["kind"] == "ops_docker_attest" and att_out["dryRun"] is True

    # 3. restart --dry-run
    rc_rst = ops.main(["restart", "--dry-run", "--json"])
    assert rc_rst == 0
    assert json.loads(capsys.readouterr().out)["dryRun"] is True

    # 4. repair --dry-run
    rc_rep = ops.main(["repair", "--dry-run", "--json"])
    assert rc_rep == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "ops_repair"

    # 5. uninstall without --confirm fails closed
    rc_uni_fail = ops.main(["uninstall", "--json"])
    assert rc_uni_fail == 2
    capsys.readouterr()

    # 6. uninstall --dry-run protects data by default
    rc_uni_dry = ops.main(["uninstall", "--dry-run", "--json"])
    assert rc_uni_dry == 0
    uni_out = json.loads(capsys.readouterr().out)
    assert uni_out["dataProtected"] is True and uni_out["purgeData"] is False


def test_ops_verify_attestation_file_supports_docker_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    containers = [
        docker_attestation.ContainerInspection(
            service=svc,
            container_id=f"{svc}-111111111111",
            image_id="sha256:1234567890abcdef",
            user="10001:10001" if svc != "cell" else "0:0",
            privileged=False,
            read_only_rootfs=True,
            cap_drop=("ALL",),
            cap_add=() if svc != "cell" else ("SETUID", "SETGID", "SYS_ADMIN", "CHOWN", "KILL"),
            security_opt=("no-new-privileges:true",) if svc != "cell" else ("seccomp=../docker/seccomp-cell.json",),
            pid_mode="",
            ipc_mode="",
            network_mode="aiagent_rpc",
            networks=("aiagent_db", "aiagent_rpc", "aiagent_egress")
            if svc == "sentinel"
            else (("aiagent_sandbox_rpc",) if svc == "cell" else ("aiagent_db", "aiagent_rpc")),
            mounts=(),
            secrets=("sandbox_rpc_key",) if svc == "cell" else (),
            memory_limit=512 * 1024 * 1024,
            pids_limit=256,
        )
        for svc in (*docker_attestation.CONTROL_SERVICES, "cell")
    ]
    att = docker_attestation.evaluate_container_posture(
        containers,
        internal_networks={"aiagent_db", "aiagent_rpc", "aiagent_sandbox_rpc"},
        direct_egress_blocked=True,
        rpc_authenticated=True,
        landlock_enforced=True,
        cgroup_enforced=True,
        workspace_isolated=True,
    )
    key = secrets.token_bytes(32)
    signed = docker_attestation.sign_docker_attestation(att, key)
    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps(signed), encoding="utf-8")

    key_file = tmp_path / "att.key"
    key_file.write_text(key.hex(), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_ATTESTATION_HMAC_KEY_FILE", str(key_file))
    res = ops.verify_attestation_file(att_file)
    assert res["status"] == "VERIFIED" and res["mode"] == "docker" and res["complete"] is True


def test_r1_03_gen_secrets_upgrade_safe_and_preserves_existing_bytes(tmp_path: Path) -> None:
    import subprocess

    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "deploy" / "scripts" / "gen-secrets.sh"
    sec_dir = tmp_path / "secrets"

    env = {**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir), "AIAGENT_GEN_SECRETS_ALLOW_NON_ROOT": "1"}
    r1 = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert r1.returncode == 0, r1.stderr
    assert (sec_dir / "attestation_hmac_key").is_file()
    assert (sec_dir / "migrate_dsn").is_file()

    # Record existing secret bytes & simulate older install missing attestation_hmac_key
    (sec_dir / "anthropic_api_key").write_text("sk-ant-test-preserve-me", encoding="utf-8")
    before = {p.name: p.read_bytes() for p in sec_dir.iterdir() if p.is_file()}
    (sec_dir / "attestation_hmac_key").unlink()

    # Re-run gen-secrets.sh: must succeed, recreate missing attestation_hmac_key, preserve all others byte-for-byte
    r2 = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert r2.returncode == 0, r2.stderr
    assert (sec_dir / "attestation_hmac_key").is_file()
    assert len((sec_dir / "attestation_hmac_key").read_text(encoding="utf-8").strip()) == 64

    for name, orig_bytes in before.items():
        if name == "attestation_hmac_key":
            continue
        assert (sec_dir / name).read_bytes() == orig_bytes, f"secret {name} was unexpectedly modified!"


def _make_mock_compose_config_json() -> str:
    services: dict[str, object] = {}
    for svc in docker_attestation.CONTROL_SERVICES:
        sec_list = [f"{svc}_dsn"]
        if svc == "app":
            sec_list = [
                "api_dsn",
                "api_model_rpc_key",
                "model_gateway_dsn",
                "model_gateway_rpc_keys",
                "tool_gateway_dsn",
                "tool_gateway_rpc_keys",
            ]
        services[svc] = {
            "image": f"aiagent/{svc}:dev",
            "user": "10001:10001",
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "networks": {"db": {}, "rpc": {}, "egress": {}} if svc == "sentinel" else {"db": {}, "rpc": {}},
            "secrets": [{"source": s} for s in sec_list],
        }
    services["cell"] = {
        "image": "aiagent/cell:dev",
        "user": "0:0",
        "read_only": True,
        "cap_drop": ["ALL"],
        "cap_add": ["SETUID", "SETGID", "SYS_ADMIN", "CHOWN", "KILL"],
        "security_opt": ["seccomp=../docker/seccomp-cell.json"],
        "networks": {"sandbox-rpc": {}},
        "secrets": [{"source": "sandbox_rpc_key"}, {"source": "sandbox_grant_key"}],
        "deploy": {"resources": {"limits": {"memory": "768m", "pids": 256}}},
    }
    return json.dumps(
        {
            "services": services,
            "networks": {
                "db": {"internal": True},
                "rpc": {"internal": True},
                "sandbox-rpc": {"internal": True},
                "egress": {"internal": False},
            },
        }
    )


def _make_docker_inspect_json(services: tuple[str, ...]) -> str:
    items = []
    for svc in services:
        is_cell = svc == "cell"
        secrets_list = (
            ["sandbox_rpc_key", "sandbox_grant_key"]
            if is_cell
            else (
                [
                    "api_dsn",
                    "api_model_rpc_key",
                    "model_gateway_dsn",
                    "model_gateway_rpc_keys",
                    "tool_gateway_dsn",
                    "tool_gateway_rpc_keys",
                ]
                if svc == "app"
                else [f"{svc}_dsn"]
            )
        )
        nets = (
            {"aiagent_sandbox_rpc": {}}
            if is_cell
            else (
                {"aiagent_db": {}, "aiagent_rpc": {}, "aiagent_egress": {}}
                if svc == "sentinel"
                else {"aiagent_db": {}, "aiagent_rpc": {}}
            )
        )
        items.append(
            {
                "Id": f"{svc}-abcdef1234567890",
                "Image": f"sha256:{svc}0001234567890",
                "Config": {
                    "User": "0:0" if is_cell else "10001:10001",
                    "Labels": {"com.docker.compose.service": svc},
                },
                "HostConfig": {
                    "Privileged": False,
                    "ReadonlyRootfs": True,
                    "CapDrop": ["ALL"],
                    "CapAdd": ["SETUID", "SETGID", "SYS_ADMIN", "CHOWN", "KILL"] if is_cell else [],
                    "SecurityOpt": ["seccomp=../docker/seccomp-cell.json"] if is_cell else ["no-new-privileges:true"],
                    "PidMode": "",
                    "IpcMode": "",
                    "NetworkMode": "aiagent_sandbox_rpc" if is_cell else "aiagent_rpc",
                    "Memory": 768 * 1024 * 1024,
                    "PidsLimit": 256,
                },
                "NetworkSettings": {"Networks": nets},
                "Mounts": [{"Source": f"/secrets/{s}", "Destination": f"/run/secrets/{s}"} for s in secrets_list],
            }
        )
    return json.dumps(items)


def test_r1_03_cold_bootstrap_state_machine_non_circular_lifecycle(tmp_path: Path) -> None:
    import subprocess

    compose_dir = tmp_path / "deploy" / "compose"
    compose_dir.mkdir(parents=True)
    (compose_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "compose.core-2g.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "egress.json.example").write_text('{"destinations":{"api":{}}}\n', encoding="utf-8")
    sec_dir = compose_dir / "secrets"
    sec_dir.mkdir()
    key = secrets.token_bytes(32)
    (sec_dir / "attestation_hmac_key").write_text(key.hex(), encoding="utf-8")
    (sec_dir / "anthropic_api_key").write_text("test-provider-key-configured", encoding="utf-8")

    paths = ops.DeployPaths.from_repo(
        tmp_path,
        secrets_dir=sec_dir,
        isolation_file=compose_dir / "isolation.json",
    )

    commands_seen: list[list[str]] = []
    started_services: list[str] = []

    def mock_runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        commands_seen.append(cmd)
        if cmd[:3] == ["docker", "compose", "version"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="Docker Compose version v2.29.0\n", stderr="")
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
        if "config" in cmd and "--format" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=_make_mock_compose_config_json(), stderr="")
        if "up" in cmd and "--no-deps" in cmd and "cell" in cmd:
            # Verify NO control service has been started yet AND isolation.json does not exist yet!
            assert not started_services
            assert not (compose_dir / "isolation.json").exists()
            started_services.append("cell")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "up" in cmd and "postgres" in cmd:
            # Verify signed bootstrap-probe isolation.json ALREADY exists before DB/control services start!
            assert (compose_dir / "isolation.json").is_file()
            iso_data = json.loads((compose_dir / "isolation.json").read_text(encoding="utf-8"))
            assert iso_data["attestationPhase"] == "bootstrap-probe"
            started_services.append("postgres")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "run" in cmd and "aiagent_core.migrate" in cmd:
            started_services.append("migrate")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "up" in cmd and "sentinel" in cmd:
            started_services.extend(ops.CONTROL_PLANE_SERVICES)
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "ps" in cmd and "-q" in cmd:
            ids = [f"{s}-id" for s in started_services if s not in ("postgres", "migrate", "edge")]
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(ids) + "\n", stderr="")
        if len(cmd) >= 2 and cmd[1] == "inspect":
            svcs = tuple(s for s in started_services if s not in ("postgres", "migrate", "edge"))
            return subprocess.CompletedProcess(cmd, 0, stdout=_make_docker_inspect_json(svcs), stderr="")
        if len(cmd) >= 3 and cmd[1] == "network" and cmd[2] == "inspect":
            nets = [
                {"Name": "aiagent_db", "Internal": True},
                {"Name": "aiagent_rpc", "Internal": True},
                {"Name": "aiagent_sandbox_rpc", "Internal": True},
                {"Name": "aiagent_egress", "Internal": False},
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(nets), stderr="")
        if "exec" in cmd and "cell" in cmd:
            script = cmd[-1]
            if "rofs_denied" in script:
                out = json.dumps({"rofs_denied": True, "landlock": True, "lsm": "landlock"})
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
                out = json.dumps(
                    {"ws_dir": True, "no_sock": True, "cross_task_ok": True, "leaked_secrets": [], "ok": True}
                )
            elif "unauth_rejected" in script:
                out = json.dumps({"unauth_rejected": True})
            else:
                out = "{}"
            return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    res = ops.cold_bootstrap(
        paths,
        deployment_mode="docker",
        resource_profile="core-2g",
        project="aiagent-test",
        port=8099,
        min_disk_bytes=1,
        runner=mock_runner,
        readyz_probe_fn=lambda url: (200, {"ready": True}, None),
    )
    assert res["ok"] is True
    assert res["state"] == "READY"
    history_states = [h["state"] for h in res["history"]]
    assert history_states == [
        "PRECHECK",
        "IMAGES_VERIFIED",
        "SECRETS_READY",
        "ISOLATION_PROBE_RUNNING",
        "ISOLATION_VERIFIED",
        "DATABASE_READY",
        "CONTROL_SERVICES_STARTING",
        "FULL_RUNTIME_VERIFIED",
        "READY",
    ]
    # Final isolation.json was upgraded to full-runtime
    final_iso = json.loads((compose_dir / "isolation.json").read_text(encoding="utf-8"))
    assert final_iso["attestationPhase"] == "full-runtime"
    assert final_iso["composeProject"] == "aiagent-test"
    assert final_iso["deploymentIdentity"] == res["deploymentState"]["deploymentIdentity"]

    # State files persisted
    saved = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert saved is not None
    assert saved.bootstrapState == "READY"
    assert saved.resourceProfile == "core-2g"
    assert saved.composeOverlays == ("compose.core-2g.yaml",)
    boot_state = ops.load_bootstrap_state(paths.effective_bootstrap_state_file)
    assert boot_state["state"] == "READY"


def test_r1_03_cold_bootstrap_no_start_dry_run_and_fail_closed(tmp_path: Path) -> None:
    import subprocess

    compose_dir = tmp_path / "deploy" / "compose"
    compose_dir.mkdir(parents=True)
    (compose_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "compose.standard-4g.yaml").write_text("services: {}\n", encoding="utf-8")
    sec_dir = compose_dir / "secrets"
    sec_dir.mkdir()
    (sec_dir / "attestation_hmac_key").write_text(secrets.token_bytes(32).hex(), encoding="utf-8")

    paths = ops.DeployPaths.from_repo(tmp_path, secrets_dir=sec_dir, isolation_file=compose_dir / "isolation.json")

    # Dry-run returns planned states without writing state files
    dry = ops.cold_bootstrap(paths, dry_run=True)
    assert dry["dryRun"] is True and dry["plannedStates"] == list(ops.BOOTSTRAP_STATES)
    assert not paths.effective_deploy_state_file.exists()

    # Fail-closed when bootstrap-probe attestation fails: never starts postgres or control services
    started: list[str] = []

    def failing_probe_runner(
        cmd: list[str], env: dict[str, str] | None, timeout: int
    ) -> subprocess.CompletedProcess[str]:
        if "up" in cmd:
            started.append(" ".join(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="Docker Compose version v2.29.0\n", stderr="")

    with pytest.raises(ops.OpsError, match="bootstrap-probe attestation failed"):
        ops.cold_bootstrap(
            paths,
            min_disk_bytes=1,
            runner=failing_probe_runner,
            attest_fn=lambda *a, **kw: {"ok": False, "failures": ["docker_direct_egress_blocked"]},
        )
    assert len(started) == 1 and "cell" in started[0]
    assert not any("postgres" in s or "api" in s for s in started)


def test_r1_08_deployment_state_prevents_profile_and_tier_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    compose_dir = tmp_path / "deploy" / "compose"
    compose_dir.mkdir(parents=True)
    (compose_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "compose.core-2g.yaml").write_text("services: {}\n", encoding="utf-8")

    state = ops.DeploymentState(
        deploymentIdentity="dep-prod-core2g",
        deploymentMode="docker",
        resourceProfile="core-2g",
        composeProject="prod-alpha",
        composeOverlays=("compose.core-2g.yaml",),
        dockerContext="prod-ctx",
        imagePrefix="ghcr.io/example/aiagent",
        imageTag="v1.2.3",
        port=9090,
        dataVolume="pgdata",
        isolationAttestationPath="./isolation.json",
        bootstrapState="READY",
        profile="production",
    )
    ops.save_deployment_state(compose_dir / ".aiagent-deploy.json", state)

    # Running restart, docker-attest, uninstall WITHOUT --profile or --project must stay locked on production + core-2g!
    for subcmd in (["restart", "--dry-run"], ["docker-attest", "--dry-run"], ["uninstall", "--dry-run"]):
        rc = ops.main(["--repo-root", str(tmp_path), *subcmd, "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["project"] == "prod-alpha"
        assert any("compose.core-2g.yaml" in cf for cf in payload["composeFiles"])
        assert not any("compose.dev.yaml" in cf for cf in payload["composeFiles"])
        if "profile" in payload:
            assert payload["profile"] == "production"

    # DeployPaths.from_repo automatically picks up persisted isolationAttestationPath
    paths = ops.DeployPaths.from_repo(tmp_path)
    assert paths.isolation_file == (compose_dir / "isolation.json").resolve()

    # Legacy KVM mode is rejected after KVM removal
    with pytest.raises(ops.OpsError, match="legacy KVM deployment mode is no longer supported"):
        ops.resolve_compose_overlays(profile="production", deployment_mode="kvm", resource_profile="standard-4g")


# ==============================================================================
# R2-04: Bootstrap Readiness State Machine & Failure Scenarios
# ==============================================================================


def _setup_bootstrap_fixture(
    tmp_path: Path, *, with_provider_key: bool = True, populate_all_secrets: bool = False
) -> ops.DeployPaths:
    compose_dir = tmp_path / "deploy" / "compose"
    compose_dir.mkdir(parents=True, exist_ok=True)
    (compose_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "compose.core-2g.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "compose.standard-4g.yaml").write_text("services: {}\n", encoding="utf-8")
    (compose_dir / "egress.json.example").write_text('{"destinations":{"api":{}}}\n', encoding="utf-8")
    sec_dir = compose_dir / "secrets"
    sec_dir.mkdir(exist_ok=True)
    key = secrets.token_bytes(32)
    (sec_dir / "attestation_hmac_key").write_text(key.hex(), encoding="utf-8")
    if populate_all_secrets:
        for fname in ops.REQUIRED_PROD_SECRET_FILES:
            (sec_dir / fname).write_text("placeholder-secret-value", encoding="utf-8")
    if with_provider_key:
        (sec_dir / "anthropic_api_key").write_text("provider-configured-value", encoding="utf-8")
    return ops.DeployPaths.from_repo(tmp_path, secrets_dir=sec_dir, isolation_file=compose_dir / "isolation.json")


def _make_healthy_mock_runner(compose_dir: Path, *, fail_migrate: bool = False, ps_json: str | None = None):
    import subprocess

    started_services: list[str] = []
    commands_seen: list[list[str]] = []

    def runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        commands_seen.append(cmd)
        norm = [cmd[0], *cmd[3:]] if len(cmd) >= 3 and cmd[1] == "--context" else cmd
        if norm[:3] == ["docker", "compose", "version"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="Docker Compose version v2.29.0\n", stderr="")
        if norm[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="sha256:abcdef123456\n", stderr="")
        if norm[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"ID": "engine-1234", "Name": "docker-host", "OSType": "linux"}), stderr=""
            )
        if "config" in norm and "--format" in norm:
            return subprocess.CompletedProcess(cmd, 0, stdout=_make_mock_compose_config_json(), stderr="")
        if "up" in norm and "--no-deps" in norm and "cell" in norm:
            started_services.append("cell")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "up" in norm and "postgres" in norm:
            started_services.append("postgres")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "run" in norm and "aiagent_core.migrate" in norm:
            if fail_migrate:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="migration 0042 failed: syntax error")
            started_services.append("migrate")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "up" in norm and "sentinel" in norm:
            started_services.extend(ops.CONTROL_PLANE_SERVICES)
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "ps" in norm and "--format" in norm and "json" in norm:
            if ps_json is not None:
                return subprocess.CompletedProcess(cmd, 0, stdout=ps_json, stderr="")
            rows = [{"Service": s, "State": "running", "Health": "healthy"} for s in ops.REQUIRED_RUNTIME_CONTAINERS]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(rows), stderr="")
        if "ps" in norm and "-q" in norm:
            ids = [f"{s}-id" for s in started_services if s not in ("postgres", "migrate", "edge")]
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(ids) + "\n", stderr="")
        if len(norm) >= 2 and norm[1] == "inspect":
            svcs = tuple(s for s in started_services if s not in ("postgres", "migrate", "edge"))
            return subprocess.CompletedProcess(cmd, 0, stdout=_make_docker_inspect_json(svcs), stderr="")
        if len(norm) >= 3 and norm[1] == "network" and norm[2] == "inspect":
            nets = [
                {"Name": "aiagent_db", "Internal": True},
                {"Name": "aiagent_rpc", "Internal": True},
                {"Name": "aiagent_sandbox_rpc", "Internal": True},
                {"Name": "aiagent_egress", "Internal": False},
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(nets), stderr="")
        if "exec" in norm and "cell" in norm:
            script = norm[-1]
            if "rofs_denied" in script:
                out = json.dumps({"rofs_denied": True, "landlock": True, "lsm": "landlock"})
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
                out = json.dumps(
                    {"ws_dir": True, "no_sock": True, "cross_task_ok": True, "leaked_secrets": [], "ok": True}
                )
            elif "unauth_rejected" in script:
                out = json.dumps({"unauth_rejected": True})
            else:
                out = "{}"
            return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    return runner, commands_seen


@pytest.mark.parametrize(
    ("probe_result", "expected_state", "expected_reason"),
    [
        ((503, {"ready": False}, "HTTP_503"), "FAILED", "HTTP_503"),
        ((500, None, "HTTP_500"), "FAILED", "HTTP_500"),
        ((None, None, "ConnectionRefusedError"), "FAILED", "ConnectionRefusedError"),
        ((None, None, "TimeoutError"), "FAILED", "TimeoutError"),
        ((200, None, "INVALID_JSON"), "FAILED", "INVALID_JSON"),
        ((200, {"ready": False, "checks": {"db": "down"}}, None), "DEGRADED", "READYZ_FALSE"),
    ],
)
def test_r2_04_cold_bootstrap_never_ready_on_readiness_failures(
    tmp_path: Path,
    probe_result: tuple[int | None, dict[str, object] | None, str | None],
    expected_state: str,
    expected_reason: str,
) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    runner, _ = _make_healthy_mock_runner(tmp_path / "deploy" / "compose")
    sleeps: list[float] = []
    clock = [0.0]

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        clock[0] += dt

    res = ops.cold_bootstrap(
        paths,
        min_disk_bytes=1,
        readiness_timeout_s=5.0,
        readiness_initial_backoff_s=0.5,
        readiness_max_backoff_s=2.0,
        readiness_max_attempts=3,
        runner=runner,
        readyz_probe_fn=lambda _url: probe_result,
        sleep_fn=fake_sleep,
        monotonic_fn=lambda: clock[0],
    )
    assert res["ok"] is False
    assert res["ready"] is False
    assert res["state"] == expected_state
    assert res["state"] != "READY"
    assert res["readiness"]["failureReason"] == expected_reason
    assert res["readiness"]["attempts"] == 3
    assert sleeps == [0.5, 1.0]
    saved = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert saved is not None and saved.bootstrapState == expected_state


@pytest.mark.parametrize("stopped_svc", ["postgres", "app"])
def test_r2_04_cold_bootstrap_fails_when_required_container_stopped(tmp_path: Path, stopped_svc: str) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    rows = [
        {
            "Service": s,
            "State": "exited" if s == stopped_svc else "running",
            "Health": "unhealthy" if s == stopped_svc else "healthy",
        }
        for s in ops.REQUIRED_RUNTIME_CONTAINERS
    ]
    runner, _ = _make_healthy_mock_runner(tmp_path / "deploy" / "compose", ps_json=json.dumps(rows))
    res = ops.cold_bootstrap(
        paths,
        min_disk_bytes=1,
        readiness_max_attempts=1,
        runner=runner,
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert res["ok"] is False
    assert res["state"] == "FAILED"
    assert stopped_svc in res["readiness"]["containers"]["stopped"]


def test_r2_04_cold_bootstrap_setup_required_vs_ready_and_cli_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Provider unconfigured -> SETUP_REQUIRED (not READY, ok=True, exit code 0)
    paths_setup = _setup_bootstrap_fixture(tmp_path / "setup", with_provider_key=False, populate_all_secrets=True)
    runner_s, _ = _make_healthy_mock_runner(tmp_path / "setup" / "deploy" / "compose")
    res_setup = ops.cold_bootstrap(
        paths_setup,
        min_disk_bytes=1,
        runner=runner_s,
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert res_setup["ok"] is True
    assert res_setup["state"] == "SETUP_REQUIRED"
    assert res_setup["setupRequired"] is True
    assert res_setup["ready"] is False

    # 2. Migration failure -> FAILED persisted & raises OpsError
    paths_mig = _setup_bootstrap_fixture(tmp_path / "mig", with_provider_key=True, populate_all_secrets=True)
    runner_m, _ = _make_healthy_mock_runner(tmp_path / "mig" / "deploy" / "compose", fail_migrate=True)
    with pytest.raises(ops.OpsError, match="DATABASE_READY failed: migrate exited 1"):
        ops.cold_bootstrap(paths_mig, min_disk_bytes=1, runner=runner_m)
    saved_mig = ops.load_deployment_state(paths_mig.effective_deploy_state_file)
    assert saved_mig is not None and saved_mig.bootstrapState == "FAILED"

    # 3. Full-runtime attestation failure -> BLOCKED persisted & raises OpsError
    paths_att = _setup_bootstrap_fixture(tmp_path / "att", with_provider_key=True, populate_all_secrets=True)
    runner_a, _ = _make_healthy_mock_runner(tmp_path / "att" / "deploy" / "compose")

    def attest_only_probe(p, **kw):
        if kw.get("phase") == "bootstrap-probe":
            return ops.run_docker_attest(
                p, docker_bin="docker", runner=(lambda c, t: runner_a(c, kw.get("env"), t)), **kw
            )
        return {"ok": False, "failures": ["docker_rpc_authenticated"]}

    with pytest.raises(ops.OpsError, match="full-runtime attestation failed"):
        ops.cold_bootstrap(paths_att, min_disk_bytes=1, runner=runner_a, attest_fn=attest_only_probe)
    saved_att = ops.load_deployment_state(paths_att.effective_deploy_state_file)
    assert saved_att is not None and saved_att.bootstrapState == "BLOCKED"

    # 4. CLI exit code is non-zero (2) when cold_bootstrap returns FAILED
    monkeypatch.setattr(
        ops, "cold_bootstrap", lambda *a, **kw: {"kind": "ops_bootstrap", "ok": False, "state": "FAILED"}
    )
    rc_fail = ops.main(["--repo-root", str(tmp_path / "setup"), "bootstrap", "--json"])
    assert rc_fail == 2
    capsys.readouterr()

    # 5. CLI exit code is 0 when cold_bootstrap returns READY
    monkeypatch.setattr(ops, "cold_bootstrap", lambda *a, **kw: {"kind": "ops_bootstrap", "ok": True, "state": "READY"})
    rc_ok = ops.main(["--repo-root", str(tmp_path / "setup"), "bootstrap", "--json"])
    assert rc_ok == 0
    capsys.readouterr()


# ==============================================================================
# R2-05: Non-Root Secret Generation & Skip-If-Present Idempotency
# ==============================================================================


def test_r2_05_gen_secrets_non_root_permissions_and_bootstrap_skip_if_present(tmp_path: Path) -> None:
    import stat
    import subprocess

    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "deploy" / "scripts" / "gen-secrets.sh"
    sec_dir = tmp_path / "secrets"

    # Non-root execution works WITHOUT needing AIAGENT_GEN_SECRETS_ALLOW_NON_ROOT=1
    env = {k: v for k, v in os.environ.items() if k != "AIAGENT_GEN_SECRETS_ALLOW_NON_ROOT"}
    env["AIAGENT_SECRETS_DIR"] = str(sec_dir)
    r1 = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, check=False)
    assert r1.returncode == 0, r1.stderr

    # Verify NO secret file is world-readable (0o007 must be 0)
    for f in sec_dir.iterdir():
        if f.is_file():
            mode = stat.S_IMODE(f.stat().st_mode)
            assert (mode & 0o007) == 0, f"{f.name} has world-accessible permissions {oct(mode)}"

    # Verify cold_bootstrap with skip_secrets_if_present=True does NOT re-invoke gen-secrets.sh
    paths = _setup_bootstrap_fixture(tmp_path / "boot", with_provider_key=True, populate_all_secrets=True)
    scripts_dir = tmp_path / "boot" / "deploy" / "scripts"
    scripts_dir.mkdir(parents=True)
    (scripts_dir / "gen-secrets.sh").write_text("#!/usr/bin/env sh\nexit 99\n", encoding="utf-8")

    runner, cmds = _make_healthy_mock_runner(tmp_path / "boot" / "deploy" / "compose")
    res = ops.cold_bootstrap(
        paths,
        min_disk_bytes=1,
        skip_secrets_if_present=True,
        runner=runner,
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert res["ok"] is True
    assert res["state"] == "READY"
    assert not any("gen-secrets.sh" in " ".join(c) for c in cmds)


# ==============================================================================
# R2-07: Single DockerCommandBuilder, Context Propagation, Conflict & State Hardening
# ==============================================================================


def test_r2_07_docker_command_builder_propagates_context_everywhere(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path)
    state = ops.DeploymentState(
        deploymentIdentity="dep-ctx-01",
        dockerContext="prod-remote",
        composeProject="prod-stack",
        composeOverlays=("compose.core-2g.yaml",),
        profile="production",
    )
    b = ops.DockerCommandBuilder.from_state(paths, "production", state=state)
    subcommands = [
        b.image_inspect("aiagent/api:dev"),
        b.volume_create("aiagent-memory-tombstones"),
        b.build("-t", "aiagent/api:dev", "."),
        b.pull("aiagent/api:dev"),
        b.inspect("container-1"),
        b.network_inspect("aiagent_db"),
        b.stats("--no-stream"),
        b.logs("--tail=50", "api"),
        b.compose("up", "-d"),
        b.info("--format", "{{json .}}"),
        b.ps("-q"),
    ]
    for cmd in subcommands:
        assert cmd[:3] == ["docker", "--context", "prod-remote"], f"missing --context in {cmd}"

    # DOCKER_HOST vs DOCKER_CONTEXT conflict must fail closed
    with pytest.raises(ops.OpsError, match="DOCKER_HOST.*conflicts with DOCKER_CONTEXT"):
        b.build_env({"DOCKER_HOST": "unix:///var/run/docker.sock"})

    # Platform Doctor also flags DOCKER_HOST vs DOCKER_CONTEXT conflict
    rep = platform_doctor.run_platform_doctor(
        secrets_dir=paths.secrets_dir,
        port=59993,
        min_disk_gib=0.1,
        docker_context="prod-remote",
        env={"DOCKER_HOST": "tcp://127.0.0.1:2375"},
    )
    by_name = {c["name"]: c for c in rep["checks"]}
    assert by_name["docker_context"]["status"] == "BLOCKED_BY_ENVIRONMENT"


def test_r2_07_precedence_no_silent_switch_and_state_validation(tmp_path: Path) -> None:
    import stat
    import subprocess

    saved = ops.DeploymentState(
        deploymentIdentity="dep-prod-123",
        deploymentMode="docker",
        resourceProfile="core-2g",
        composeProject="prod-alpha",
        composeOverlays=("compose.core-2g.yaml",),
        dockerContext="prod-ctx",
        port=9090,
        dataVolume="pgdata_prod",
        profile="production",
    )

    # Env vars & defaults MUST NOT downgrade saved production state
    eff = ops.resolve_effective_deployment_config(
        saved_state=saved,
        env={"AIAGENT_PROFILE": "development", "AIAGENT_COMPOSE_PROJECT": "dev-proj", "AIAGENT_PORT": "8080"},
        default_profile="development",
    )
    assert eff["profile"] == "production"
    assert eff["project"] == "prod-alpha"
    assert eff["dockerContext"] == "prod-ctx"
    assert eff["port"] == 9090

    # Explicit CLI refuses silent switch when allow_switch=False
    with pytest.raises(ops.OpsError, match="refusing to silently switch composeProject"):
        ops.resolve_effective_deployment_config(saved_state=saved, cli_project="other-proj", allow_switch=False)
    with pytest.raises(ops.OpsError, match="refusing to silently switch profile"):
        ops.resolve_effective_deployment_config(saved_state=saved, cli_profile="development", allow_switch=False)
    with pytest.raises(ops.OpsError, match="refusing to silently switch dataVolume"):
        ops.resolve_effective_deployment_config(saved_state=saved, cli_data_volume="other_vol", allow_switch=False)

    switched = ops.resolve_effective_deployment_config(
        saved_state=saved, cli_project="other-proj", cli_profile="development", allow_switch=True
    )
    assert switched["project"] == "other-proj" and switched["profile"] == "development"

    # Atomic save enforces 0600 permissions and validates against path traversal / bad project names
    state_file = tmp_path / ".aiagent-deploy.json"
    ops.save_deployment_state(state_file, saved)
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600

    for bad_data in (
        {"composeProject": "../escape"},
        {"composeProject": "UPPER_BAD"},
        {"dataVolume": "vol/../bad"},
        {"composeOverlays": ["../../etc/passwd"]},
        {"isolationAttestationPath": "../../../etc/shadow"},
        {"dockerContext": "ctx;rm -rf /"},
        {"port": 99999},
    ):
        with pytest.raises(ops.OpsError):
            ops.DeploymentState.from_dict(bad_data)

    # Docker Engine identity verification refuses mismatched ID
    paths = _setup_bootstrap_fixture(tmp_path)
    builder = ops.DockerCommandBuilder.from_state(paths, "production", state=saved)

    def mismatch_runner(cmd, env, timeout):
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"ID": "engine-WRONG", "OSType": "linux"}), stderr=""
        )

    with pytest.raises(ops.OpsError, match="Docker Engine identity mismatch"):
        ops.verify_docker_engine_identity(builder, expected_engine_id="engine-EXPECTED", runner=mismatch_runner)


# ==============================================================================
# R2-08: Attestation Renewal, Renewal Schedule, Restart & Update Lifecycle
# ==============================================================================


def _make_drift_mock_runner(
    *,
    engine_id: str = "engine-1234",
    compose_config_json: str | None = None,
    services: tuple[str, ...] = (*docker_attestation.CONTROL_SERVICES, "cell"),
    cid_suffix: str = "abcdef1234567890",
    img_suffix: str = "0001234567890",
    fail_inspect: bool = False,
):
    import subprocess

    cfg_json = compose_config_json or _make_mock_compose_config_json()
    commands_seen: list[list[str]] = []

    def runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        commands_seen.append(cmd)
        norm = [cmd[0], *cmd[3:]] if len(cmd) >= 3 and cmd[1] == "--context" else cmd
        if fail_inspect:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="docker daemon unreachable")
        if norm[:2] == ["docker", "info"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"ID": engine_id, "Name": "docker-host", "OSType": "linux"}), stderr=""
            )
        if "config" in norm and "--format" in norm:
            return subprocess.CompletedProcess(cmd, 0, stdout=cfg_json, stderr="")
        if "ps" in norm and "-q" in norm:
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(f"{s}-id" for s in services) + "\n", stderr="")
        if len(norm) >= 2 and norm[1] == "inspect":
            raw_items = json.loads(_make_docker_inspect_json(services))
            for item in raw_items:
                svc = item["Config"]["Labels"]["com.docker.compose.service"]
                item["Id"] = f"{svc}-{cid_suffix}"
                item["Image"] = f"sha256:{svc}{img_suffix}"
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(raw_items), stderr="")
        if len(norm) >= 3 and norm[1] == "network" and norm[2] == "inspect":
            nets = [
                {"Name": "aiagent_db", "Internal": True},
                {"Name": "aiagent_rpc", "Internal": True},
                {"Name": "aiagent_sandbox_rpc", "Internal": True},
                {"Name": "aiagent_egress", "Internal": False},
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(nets), stderr="")
        if "exec" in norm and "cell" in norm:
            script = norm[-1]
            if "rofs_denied" in script:
                out = json.dumps({"rofs_denied": True, "landlock": True, "lsm": "landlock"})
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
                out = json.dumps(
                    {"ws_dir": True, "no_sock": True, "cross_task_ok": True, "leaked_secrets": [], "ok": True}
                )
            elif "unauth_rejected" in script:
                out = json.dumps({"unauth_rejected": True})
            else:
                out = "{}"
            return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    return runner, commands_seen


def test_r2_08_attest_renew_and_renewal_schedule(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-r208-sched",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-1234",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    drift_runner, cmds = _make_drift_mock_runner(engine_id="engine-1234")
    # Issue an initial full-runtime attestation that matches the live runner
    init_res = ops.run_docker_attest(
        paths,
        project="aiagent",
        phase="full-runtime",
        state=state,
        ttl_seconds=86400,
        docker_bin="docker",
        runner=drift_runner,
    )
    assert init_res["ok"] is True
    cmds.clear()

    # Stage A drift check ALWAYS runs even when remaining TTL >= min_remaining_seconds;
    # skips Stage B only because no drift was detected AND TTL is sufficient.
    skipped = ops.renew_docker_attestation(
        paths,
        min_remaining_seconds=3600,
        docker_bin="docker",
        runner=drift_runner,
    )
    assert skipped["ok"] is True
    assert skipped["renewed"] is False
    assert skipped["driftDetected"] is False
    assert skipped["reason"] == "no_drift_and_ttl_sufficient"
    assert any("info" in c for c in cmds), "Stage A drift check must run docker info even when TTL is healthy"
    assert not any("exec" in c for c in cmds), (
        "Stage B active probes should be skipped when no drift and TTL sufficient"
    )

    # Generate host-side renewal schedule snippets (systemd, cron, windows)
    sched = ops.generate_renewal_schedule(paths, fmt="all", interval_hours=6, min_remaining_seconds=7200)
    assert sched["ok"] is True
    assert sched["agentDockerAccessGranted"] is False
    assert "aiagent-ops attest-renew" in sched["snippets"]["systemd"]["serviceUnit"]
    assert "--expected-deployment-identity dep-r208-sched" in sched["snippets"]["systemd"]["serviceUnit"]
    assert "OnUnitActiveSec=6h" in sched["snippets"]["systemd"]["timerUnit"]
    assert "0 */6 * * *" in sched["snippets"]["cron"]["entry"]
    assert ".attest-renew-aiagent.log" in sched["snippets"]["cron"]["entry"]
    assert "Register-ScheduledTask" in sched["snippets"]["windows"]["powershell"]
    assert "AIAgentAttestationRenew-aiagent" in sched["snippets"]["windows"]["powershell"]


def test_r2_08_restart_and_update_lifecycle_fail_closed(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-r208",
        deploymentMode="docker",
        resourceProfile="core-2g",
        composeProject="prod-r208",
        composeOverlays=("compose.core-2g.yaml",),
        dockerContext="prod-ctx",
        port=8095,
        profile="production",
        dockerEngineId="engine-1234",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    runner, cmds = _make_healthy_mock_runner(tmp_path / "deploy" / "compose")
    # 1. Restart re-verifies attestation and waits for readiness with saved --context
    rst = ops.restart_services(
        paths,
        state=state,
        runner=runner,
        attest_fn=lambda *a, **kw: {"ok": True, "phase": "full-runtime", "failures": []},
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert rst["ok"] is True and rst["state"] == "READY"
    assert any(c[:3] == ["docker", "--context", "prod-ctx"] and "stop" in c for c in cmds)
    assert any(c[:3] == ["docker", "--context", "prod-ctx"] and "up" in c for c in cmds)

    # 2. Update lifecycle: verify engine -> backup -> image digests -> drain -> schema upgrade -> re-attest -> readiness
    events: list[str] = []
    upd = ops.update_deployment(
        paths,
        owner_dsn="postgresql://user:pass@localhost:5432/aiagent",
        backup_dir=tmp_path / "bak",
        state=state,
        runner=runner,
        backup_fn=lambda *a, **kw: events.append("backup") or {"backupSucceeded": True},
        upgrade_fn=lambda *a, **kw: events.append("upgrade") or {"readyToStartServices": True},
        attest_fn=lambda *a, **kw: events.append("attest") or {"ok": True, "phase": "full-runtime", "failures": []},
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert upd["ok"] is True and upd["state"] == "READY" and upd["autoRollback"] is False
    assert events == ["backup", "upgrade", "attest"]
    assert len(upd["imageDigests"]) == len(ops.BOOTSTRAP_REQUIRED_IMAGES)

    # 3. Update fails closed when schema is incompatible (no unsafe auto-rollback, containers NOT recreated)
    recreate_cmds_before = len([c for c in cmds if "up" in c])
    with pytest.raises(ops.OpsError, match="schema incompatible"):
        ops.update_deployment(
            paths,
            owner_dsn="postgresql://user:pass@localhost:5432/aiagent",
            state=state,
            runner=runner,
            upgrade_fn=lambda *a, **kw: (_ for _ in ()).throw(ops.OpsError("schema incompatible: downgrade forbidden")),
            attest_fn=lambda *a, **kw: {"ok": True, "phase": "full-runtime", "failures": []},
            readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
        )
    assert len([c for c in cmds if "up" in c]) == recreate_cmds_before


# ==============================================================================
# R3-03: Lightweight Automatic Attestation Lifecycle & Two-Stage Drift Check
# ==============================================================================


def test_r3_03_deployment_state_generations_and_compose_env_bindings(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)

    # Backward-compatible from_dict defaults when older state file lacks R3-03 fields
    legacy = ops.DeploymentState.from_dict(
        {
            "schemaVersion": "1.0",
            "deploymentIdentity": "dep-legacy-01",
            "composeProject": "aiagent",
            "dockerEngineId": "engine-xyz",
        }
    )
    assert legacy.deploymentGeneration == 1
    assert legacy.attestationGeneration == 0
    assert legacy.autoRenewEnabled is True
    assert legacy.autoRenewBackend == ""
    assert legacy.autoRenewIntervalHours == 6

    # Write effectiveComposeSha256 into isolation.json and verify _compose_env_for exports mandatory runtime bindings
    paths.isolation_file.write_text(
        json.dumps({"effectiveComposeSha256": "deadbeef" * 8}),
        encoding="utf-8",
    )
    env = ops._compose_env_for(paths, "production", state=legacy)
    assert env["AIAGENT_ENGINE_IDENTITY"] == "engine-xyz"
    assert env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] == "deadbeef" * 8


def test_r3_03_two_stage_renew_drift_triggers_renewal_and_inspection_error_revokes(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-r303-drift",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-1234",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    runner_v1, _ = _make_drift_mock_runner(engine_id="engine-1234", cid_suffix="1111111111111111")
    init_res = ops.run_docker_attest(
        paths,
        project="aiagent",
        phase="full-runtime",
        state=state,
        ttl_seconds=86400,
        docker_bin="docker",
        runner=runner_v1,
    )
    assert init_res["ok"] is True
    assert init_res["attestationGeneration"] == 1
    saved_after_init = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert saved_after_init is not None and saved_after_init.attestationGeneration == 1

    # 1. Wrong expected_deployment_identity fails closed without touching attestation
    mismatch = ops.renew_docker_attestation(
        paths,
        expected_deployment_identity="dep-WRONG",
        min_remaining_seconds=3600,
        docker_bin="docker",
        runner=runner_v1,
    )
    assert mismatch["ok"] is False
    assert mismatch["reason"] == "deployment_identity_mismatch"

    # 2. Container ID drift while TTL is still ~24h MUST trigger Stage B full renewal & bump attestationGeneration
    runner_drifted, cmds_drift = _make_drift_mock_runner(engine_id="engine-1234", cid_suffix="9999999999999999")
    renewed = ops.renew_docker_attestation(
        paths,
        min_remaining_seconds=3600,
        docker_bin="docker",
        runner=runner_drifted,
    )
    assert renewed["ok"] is True
    assert renewed["renewed"] is True
    assert renewed["driftDetected"] is True
    assert renewed["reason"] == "drift_detected"
    assert renewed["revokedBeforeReattest"] is True
    # Gen 1 -> immediately revoked at Gen 2 -> Stage B re-attested at Gen 3
    assert renewed["attestation"]["attestationGeneration"] == 3
    assert any("exec" in c for c in cmds_drift), "Stage B active probes must run on drift"
    saved_after_renew = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert saved_after_renew is not None and saved_after_renew.attestationGeneration == 3

    # 3. Live inspection failure MUST fail closed and write REVOKED (TRANSIENT_INSPECTION_FAILURE)
    runner_err, _ = _make_drift_mock_runner(fail_inspect=True)
    failed = ops.renew_docker_attestation(
        paths,
        min_remaining_seconds=3600,
        docker_bin="docker",
        runner=runner_err,
    )
    assert failed["ok"] is False
    assert failed["renewed"] is False
    assert failed["revoked"] is True
    assert failed["failureReason"] == docker_attestation.AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE.value
    iso_after_fail = json.loads(paths.isolation_file.read_text(encoding="utf-8"))
    assert iso_after_fail["revoked"] is True
    assert iso_after_fail["attestationPhase"] == "REVOKED"
    assert iso_after_fail["revokedReason"] == "TRANSIENT_INSPECTION_FAILURE"


def test_r3_03_renew_schedule_systemd_user_and_crontab_idempotent(tmp_path: Path) -> None:
    import subprocess

    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-sched-01",
        composeProject="proj-alpha",
        dockerContext="prod-ctx",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    xdg_dir = tmp_path / "xdg"
    test_env = {"XDG_CONFIG_HOME": str(xdg_dir), "HOME": str(tmp_path)}

    # --- 1. systemd-user backend (mocked systemctl --user) ---
    systemd_cmds: list[list[str]] = []

    def systemd_runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        systemd_cmds.append(cmd)
        if cmd[:3] == ["systemctl", "--user", "show-environment"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="HOME=/tmp/test\n", stderr="")
        if cmd[:3] == ["systemctl", "--user", "is-active"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
        if cmd[:2] == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no crontab for user")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    inst_sys = ops.install_renewal_schedule(
        paths,
        state=state,
        fmt="auto",
        interval_hours=4,
        min_remaining_seconds=3600,
        runner=systemd_runner,
        env=test_env,
    )
    assert inst_sys["ok"] is True
    assert inst_sys["backend"] == "systemd-user"
    svc_file = Path(inst_sys["servicePath"])
    tmr_file = Path(inst_sys["timerPath"])
    assert svc_file.is_file() and tmr_file.is_file()
    svc_content = svc_file.read_text(encoding="utf-8")
    assert "--project proj-alpha" in svc_content
    assert "--docker-context prod-ctx" in svc_content
    assert "--expected-deployment-identity dep-sched-01" in svc_content
    assert "--min-remaining-seconds 3600" in svc_content
    assert "OnUnitActiveSec=4h" in tmr_file.read_text(encoding="utf-8")

    st_sys = ops.renewal_schedule_status(paths, state=state, runner=systemd_runner, env=test_env)
    assert st_sys["installed"] is True
    assert st_sys["backend"] == "systemd-user"
    assert st_sys["systemd"]["active"] is True

    uni_sys = ops.uninstall_renewal_schedule(paths, state=state, fmt="auto", runner=systemd_runner, env=test_env)
    assert uni_sys["ok"] is True and "systemd-user" in uni_sys["removed"]
    assert not svc_file.exists() and not tmr_file.exists()

    # --- 2. crontab fallback backend (idempotent, zero duplicate lines) ---
    crontab_store = {"text": "0 3 * * * /usr/local/bin/unrelated-job\n"}

    def cron_runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "systemctl":
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Failed to connect to bus")
        if cmd == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=crontab_store["text"], stderr="")
        if len(cmd) == 2 and cmd[0] == "crontab":
            crontab_store["text"] = Path(cmd[1]).read_text(encoding="utf-8")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    c1 = ops.install_renewal_schedule(
        paths, state=state, fmt="auto", interval_hours=6, runner=cron_runner, env=test_env
    )
    c2 = ops.install_renewal_schedule(
        paths, state=state, fmt="auto", interval_hours=6, runner=cron_runner, env=test_env
    )
    assert c1["ok"] is True and c1["backend"] == "crontab"
    assert c2["ok"] is True and c2["backend"] == "crontab"
    marker = "# aiagent-attest-renew:proj-alpha"
    marker_lines = [ln for ln in crontab_store["text"].splitlines() if marker in ln]
    assert len(marker_lines) == 1, f"expected zero duplicate crontab entries, got {marker_lines}"
    assert "/usr/local/bin/unrelated-job" in crontab_store["text"]
    assert ".attest-renew-proj-alpha.log" in marker_lines[0]

    st_cron = ops.renewal_schedule_status(paths, state=state, runner=cron_runner, env=test_env)
    assert st_cron["installed"] is True
    assert st_cron["backend"] == "crontab"
    assert st_cron["crontab"]["entryCount"] == 1

    uni_cron = ops.uninstall_renewal_schedule(paths, state=state, fmt="auto", runner=cron_runner, env=test_env)
    assert uni_cron["ok"] is True and "crontab" in uni_cron["removed"]
    assert marker not in crontab_store["text"]
    assert "/usr/local/bin/unrelated-job" in crontab_store["text"]


def test_r3_03_restart_and_update_bump_deployment_generation_and_revoke_before_recreate(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-gen-bump",
        deploymentMode="docker",
        resourceProfile="core-2g",
        composeProject="prod-gen",
        composeOverlays=("compose.core-2g.yaml",),
        dockerContext="prod-ctx",
        port=8095,
        profile="production",
        dockerEngineId="engine-1234",
        deploymentGeneration=1,
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)
    paths.isolation_file.write_text(
        json.dumps({"mode": "docker", "attestationPhase": "full-runtime"}), encoding="utf-8"
    )

    revoked_seen_before_up: list[dict[str, object]] = []
    base_runner, _ = _make_healthy_mock_runner(tmp_path / "deploy" / "compose")

    def observing_runner(cmd, env, timeout):
        if "up" in cmd and "-d" in cmd:
            assert paths.isolation_file.is_file(), "isolation.json must be revoked atomically (not unlinked)"
            revoked_seen_before_up.append(json.loads(paths.isolation_file.read_text(encoding="utf-8")))
        return base_runner(cmd, env, timeout)

    rst = ops.restart_services(
        paths,
        state=state,
        runner=observing_runner,
        attest_fn=lambda *a, **kw: {"ok": True, "phase": "full-runtime", "failures": [], "attestationGeneration": 2},
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert rst["ok"] is True
    assert rst["deploymentGeneration"] == 2
    assert len(revoked_seen_before_up) == 1
    assert revoked_seen_before_up[0]["revoked"] is True
    assert revoked_seen_before_up[0]["revokedReason"] == "CONTAINER_RECREATED"
    persisted_after_rst = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert persisted_after_rst is not None and persisted_after_rst.deploymentGeneration == 2

    upd = ops.update_deployment(
        paths,
        state=persisted_after_rst,
        runner=observing_runner,
        attest_fn=lambda *a, **kw: {"ok": True, "phase": "full-runtime", "failures": [], "attestationGeneration": 3},
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert upd["ok"] is True
    assert upd["deploymentState"]["deploymentGeneration"] == 3
    assert len(revoked_seen_before_up) == 2
    assert revoked_seen_before_up[1]["revoked"] is True
    assert revoked_seen_before_up[1]["revokedReason"] == "CONTAINER_RECREATED"
    persisted_after_upd = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert persisted_after_upd is not None and persisted_after_upd.deploymentGeneration == 3


def test_r3_03_cold_bootstrap_no_auto_renew_emits_warning_and_persists_disabled(tmp_path: Path) -> None:
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    runner, cmds = _make_healthy_mock_runner(tmp_path / "deploy" / "compose")

    res = ops.cold_bootstrap(
        paths,
        min_disk_bytes=1,
        auto_renew=False,
        runner=runner,
        readyz_probe_fn=lambda _url: (200, {"ready": True}, None),
    )
    assert res["ok"] is True
    assert res["state"] == "READY"
    assert res["deploymentState"]["autoRenewEnabled"] is False
    assert res["deploymentState"]["autoRenewBackend"] == "disabled"
    assert any("24h" in w and "fail closed" in w for w in res["warnings"])
    assert not any(c[0] in ("systemctl", "crontab") for c in cmds)
    saved = ops.load_deployment_state(paths.effective_deploy_state_file)
    assert saved is not None
    assert saved.autoRenewEnabled is False
    assert saved.autoRenewBackend == "disabled"


def test_r3_03_repair_runs_renew_unconditionally_and_uninstall_revokes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess

    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-rep-uni",
        composeProject="proj-rep",
        dockerContext="default",
        dockerEngineId="engine-1234",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    # 1. repair runs renew_docker_attestation unconditionally even if isolation.json looks healthy
    renew_called: list[dict[str, object]] = []
    monkeypatch.setattr(
        platform_doctor,
        "run_platform_doctor",
        lambda **kw: {"overallStatus": "SUPPORTED", "checks": []},
    )
    monkeypatch.setattr(
        ops,
        "renew_docker_attestation",
        lambda *a, **kw: renew_called.append(kw) or {"ok": True, "renewed": False, "driftDetected": False},
    )
    rc_rep = ops.main(["--repo-root", str(tmp_path), "repair", "--json"])
    assert rc_rep == 0
    assert len(renew_called) == 1
    assert renew_called[0]["expected_deployment_identity"] == "dep-rep-uni"
    capsys.readouterr()

    # 2. uninstall --confirm uninstalls renewal schedule AND revokes isolation.json
    paths.isolation_file.write_text(
        json.dumps({"mode": "docker", "attestationPhase": "full-runtime"}), encoding="utf-8"
    )
    unsched_called: list[str] = []
    monkeypatch.setattr(
        ops,
        "verify_docker_engine_identity",
        lambda *a, **kw: {"engineId": "engine-1234"},
    )
    monkeypatch.setattr(
        ops,
        "uninstall_renewal_schedule",
        lambda *a, **kw: unsched_called.append(str(kw.get("project"))) or {"ok": True, "removed": ["crontab"]},
    )
    monkeypatch.setattr(
        ops,
        "_run_cmd",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )
    rc_uni = ops.main(["--repo-root", str(tmp_path), "uninstall", "--confirm", "--json"])
    assert rc_uni == 0
    uni_out = json.loads(capsys.readouterr().out)
    assert unsched_called == ["proj-rep"]
    assert uni_out["attestationRevocation"]["revoked"] is True
    iso_revoked = json.loads(paths.isolation_file.read_text(encoding="utf-8"))
    assert iso_revoked["revoked"] is True


def test_hotfix_item2_binding_verification_and_min_gen_env_propagation(tmp_path: Path) -> None:
    """Item 2: bindingVerification distinguishes file-only presence vs live Docker match; min gen propagated."""
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf2-bind",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-hf2",
        profile="production",
        attestationGeneration=4,
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    cenv = ops._compose_env_for(paths, "production", state=state)
    assert cenv["AIAGENT_MIN_ATTESTATION_GENERATION"] == "4"

    runner_ok, _ = _make_drift_mock_runner(engine_id="engine-hf2", cid_suffix="1111111111111111")
    att_res = ops.run_docker_attest(
        paths,
        project="aiagent",
        phase="full-runtime",
        state=state,
        docker_bin="docker",
        runner=runner_ok,
    )
    assert att_res["ok"] is True
    assert att_res["attestationGeneration"] == 5

    # Signed floor file written alongside isolation.json and in attestation/ mirror
    floor_path = paths.isolation_file.parent / docker_attestation.ATTESTATION_FLOOR_FILENAME
    assert floor_path.is_file()
    _, verify_key = ops._resolve_signing_and_verify_keys(paths)
    ok_fl, fl_gen, fl_fail = docker_attestation.read_generation_floor(
        paths.isolation_file.parent,
        verify_key=verify_key,
        expected_deployment_identity="dep-hf2-bind",
    )
    assert ok_fl is True and fl_gen == 5 and fl_fail == ()

    # File-only verification reports fieldPresenceVerified=True, liveEnvironmentMatched=False
    file_ver = ops.verify_attestation_file(paths.isolation_file, secrets_dir=paths.secrets_dir)
    assert file_ver["complete"] is True
    assert file_ver["bindingVerification"]["fieldPresenceVerified"] is True
    assert file_ver["bindingVerification"]["liveEnvironmentMatched"] is False
    assert file_ver["bindingVerification"]["verificationScope"] == "file_only"

    # Live drift check with matching environment reports liveEnvironmentMatched=True
    drift_ok = ops.check_docker_attestation_drift(paths, docker_bin="docker", runner=runner_ok)
    assert drift_ok["driftDetected"] is False
    assert drift_ok["bindingVerification"]["fieldPresenceVerified"] is True
    assert drift_ok["bindingVerification"]["liveEnvironmentMatched"] is True
    assert drift_ok["bindingVerification"]["checks"]["containerIdsMatched"] is True

    # Live drift check with recreated container reports fieldPresenceVerified=True, liveEnvironmentMatched=False
    runner_drift, _ = _make_drift_mock_runner(engine_id="engine-hf2", cid_suffix="9999999999999999")
    drift_bad = ops.check_docker_attestation_drift(paths, docker_bin="docker", runner=runner_drift)
    assert drift_bad["driftDetected"] is True
    assert drift_bad["bindingVerification"]["fieldPresenceVerified"] is True
    assert drift_bad["bindingVerification"]["liveEnvironmentMatched"] is False
    assert drift_bad["bindingVerification"]["checks"]["containerIdsMatched"] is False


def test_hotfix_item3_drift_immediate_revocation_before_stage_b(tmp_path: Path) -> None:
    """Item 3: On drift, isolation.json is REVOKED and admission is DENIED BEFORE Stage B probes execute."""
    from aiagent_core import config

    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf3-revoke",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-hf3",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    runner_v1, _ = _make_drift_mock_runner(engine_id="engine-hf3", cid_suffix="1111111111111111")
    init_res = ops.run_docker_attest(
        paths,
        project="aiagent",
        phase="full-runtime",
        state=state,
        ttl_seconds=86400,
        docker_bin="docker",
        runner=runner_v1,
    )
    assert init_res["ok"] is True

    att_dir = paths.isolation_file.parent / "attestation"
    att_file = att_dir / "isolation.json"
    assert att_file.is_file()
    eff_sha = json.loads(att_file.read_text(encoding="utf-8"))["effectiveComposeSha256"]
    verify_key_file = paths.secrets_dir / "attestation_verify_key"
    if not verify_key_file.is_file():
        verify_key_file = paths.secrets_dir / "attestation_hmac_key"

    runtime_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_ATTESTATION_DIR": str(att_dir),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(verify_key_file),
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-hf3-revoke",
        "AIAGENT_COMPOSE_PROJECT": "aiagent",
        "AIAGENT_ENGINE_IDENTITY": "engine-hf3",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": eff_sha,
    }
    config.clear_attestation_cache()
    assert config.check_untrusted_admission_allowed("tool-gateway", env=runtime_env).allowed is True

    # Hook Stage B probe_fn to verify disk state & live admission DURING Stage B
    observed_during_stage_b: dict[str, object] = {}

    def stage_b_probe_hook(project: str, **kwargs: object) -> dict[str, object]:
        disk_att = json.loads(att_file.read_text(encoding="utf-8"))
        dec_during = config.check_untrusted_admission_allowed("tool-gateway", env=runtime_env)
        observed_during_stage_b["phase"] = disk_att.get("attestationPhase")
        observed_during_stage_b["revoked"] = disk_att.get("revoked")
        observed_during_stage_b["admission_allowed"] = dec_during.allowed
        return {
            "direct_egress_blocked": True,
            "rpc_authenticated": True,
            "landlock_enforced": True,
            "cgroup_enforced": True,
            "workspace_isolated": True,
            "seccomp_enforced": True,
        }

    runner_drifted, _ = _make_drift_mock_runner(engine_id="engine-hf3", cid_suffix="8888888888888888")
    renewed = ops.renew_docker_attestation(
        paths,
        min_remaining_seconds=3600,
        docker_bin="docker",
        runner=runner_drifted,
        probe_fn=stage_b_probe_hook,
    )
    assert renewed["ok"] is True
    assert renewed["revokedBeforeReattest"] is True
    assert observed_during_stage_b == {
        "phase": "REVOKED",
        "revoked": True,
        "admission_allowed": False,
    }
    # After Stage B succeeds, admission is restored with FULL_RUNTIME_VERIFIED
    dec_after = config.check_untrusted_admission_allowed("tool-gateway", env=runtime_env)
    assert dec_after.allowed is True
    assert dec_after.canonical_phase == "FULL_RUNTIME_VERIFIED"


def test_hotfix_item3_run_drift_check_fast_path_and_drift_path(tmp_path: Path) -> None:
    """Item 3: run_drift_check fast-paths when no drift (zero Stage B probes) and revokes immediately on drift."""
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf3-dc",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-dc",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    runner_v1, _ = _make_drift_mock_runner(engine_id="engine-dc", cid_suffix="1111111111111111")
    assert (
        ops.run_docker_attest(
            paths, project="aiagent", phase="full-runtime", state=state, docker_bin="docker", runner=runner_v1
        )["ok"]
        is True
    )

    stage_b_called = {"count": 0}

    def counting_probe(*args: object, **kwargs: object) -> dict[str, object]:
        stage_b_called["count"] += 1
        return {
            "direct_egress_blocked": True,
            "rpc_authenticated": True,
            "landlock_enforced": True,
            "cgroup_enforced": True,
            "workspace_isolated": True,
            "seccomp_enforced": True,
        }

    # 1. Fast path: no drift -> zero Stage B probes, low latency
    fast = ops.run_drift_check(paths, docker_bin="docker", runner=runner_v1, probe_fn=counting_probe)
    assert fast["ok"] is True
    assert fast["driftDetected"] is False
    assert fast["revoked"] is False
    assert fast["renewed"] is False
    assert isinstance(fast["elapsedMs"], float) and fast["elapsedMs"] >= 0.0
    assert stage_b_called["count"] == 0

    # 2. Drift path with re_attest_on_drift=False -> immediate revoke, no Stage B
    runner_v2, _ = _make_drift_mock_runner(engine_id="engine-dc", cid_suffix="7777777777777777")
    rev_only = ops.run_drift_check(
        paths,
        re_attest_on_drift=False,
        docker_bin="docker",
        runner=runner_v2,
        probe_fn=counting_probe,
    )
    assert rev_only["ok"] is False
    assert rev_only["driftDetected"] is True
    assert rev_only["revoked"] is True
    assert rev_only["renewed"] is False
    assert stage_b_called["count"] == 0
    assert json.loads(paths.isolation_file.read_text(encoding="utf-8"))["attestationPhase"] == "REVOKED"

    # 3. Drift path with re_attest_on_drift=True -> immediate revoke then Stage B re-attest
    reattested = ops.run_drift_check(
        paths,
        re_attest_on_drift=True,
        docker_bin="docker",
        runner=runner_v2,
        probe_fn=counting_probe,
    )
    assert reattested["ok"] is True
    assert reattested["driftDetected"] is True
    assert reattested["revokedBeforeReattest"] is True
    assert reattested["renewed"] is True
    assert stage_b_called["count"] == 1


def test_hotfix_item3_separated_drift_and_renewal_schedules(tmp_path: Path) -> None:
    """Item 3: Separated drift check (1m) and full renewal (6h) schedules across systemd, cron, and windows."""
    import subprocess

    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf3-sched",
        composeProject="proj-sep",
        dockerContext="prod-ctx",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    sched = ops.generate_renewal_schedule(paths, fmt="all", interval_hours=6, drift_interval_minutes=1, state=state)
    assert sched["intervalHours"] == 6
    assert sched["driftIntervalMinutes"] == 1
    assert "OnUnitActiveSec=6h" in sched["snippets"]["systemd"]["timerUnit"]
    assert "OnUnitActiveSec=1min" in sched["snippets"]["systemd"]["driftTimerUnit"]
    assert "attest-drift-check" in sched["snippets"]["systemd"]["driftServiceUnit"]
    assert sched["snippets"]["systemd"]["driftUnitName"] == "aiagent-attest-drift-proj-sep"
    assert "* * * * *" in sched["snippets"]["cron"]["driftEntry"]
    assert "# aiagent-attest-drift:proj-sep" in sched["snippets"]["cron"]["driftEntry"]
    assert sched["snippets"]["windows"]["driftTaskName"] == "AIAgentAttestationDrift-proj-sep"
    assert "New-TimeSpan -Minutes 1" in sched["snippets"]["windows"]["driftPowershell"]

    xdg_dir = tmp_path / "xdg"
    test_env = {"XDG_CONFIG_HOME": str(xdg_dir), "HOME": str(tmp_path)}

    def sys_runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["systemctl", "--user", "show-environment"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="HOME=/tmp/t\n", stderr="")
        if cmd[:3] == ["systemctl", "--user", "is-active"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
        if cmd[:2] == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no crontab for user")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    inst = ops.install_renewal_schedule(
        paths, state=state, fmt="auto", interval_hours=6, drift_interval_minutes=2, runner=sys_runner, env=test_env
    )
    assert inst["ok"] is True and inst["backend"] == "systemd-user"
    assert Path(inst["driftServicePath"]).is_file() and Path(inst["driftTimerPath"]).is_file()
    assert "OnUnitActiveSec=2min" in Path(inst["driftTimerPath"]).read_text(encoding="utf-8")

    st = ops.renewal_schedule_status(paths, state=state, runner=sys_runner, env=test_env)
    assert st["installed"] is True and st["driftInstalled"] is True
    assert st["systemd"]["driftInstalled"] is True and st["systemd"]["driftActive"] is True

    uni = ops.uninstall_renewal_schedule(paths, state=state, fmt="auto", runner=sys_runner, env=test_env)
    assert uni["ok"] is True
    assert not Path(inst["driftServicePath"]).exists() and not Path(inst["driftTimerPath"]).exists()

    # Crontab idempotent install/uninstall of both markers
    crontab_store = {"text": ""}

    def cron_runner(cmd: list[str], env: dict[str, str] | None, timeout: int) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "systemctl":
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no bus")
        if cmd == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=crontab_store["text"], stderr="")
        if len(cmd) == 2 and cmd[0] == "crontab":
            crontab_store["text"] = Path(cmd[1]).read_text(encoding="utf-8")
            return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    ops.install_renewal_schedule(paths, state=state, fmt="auto", runner=cron_runner, env=test_env)
    ops.install_renewal_schedule(paths, state=state, fmt="auto", runner=cron_runner, env=test_env)
    assert crontab_store["text"].count("# aiagent-attest-renew:proj-sep") == 1
    assert crontab_store["text"].count("# aiagent-attest-drift:proj-sep") == 1
    st_c = ops.renewal_schedule_status(paths, state=state, runner=cron_runner, env=test_env)
    assert st_c["crontab"]["entryCount"] == 1 and st_c["crontab"]["driftEntryCount"] == 1

    ops.uninstall_renewal_schedule(paths, state=state, fmt="auto", runner=cron_runner, env=test_env)
    assert "# aiagent-attest-renew:proj-sep" not in crontab_store["text"]
    assert "# aiagent-attest-drift:proj-sep" not in crontab_store["text"]

    # CLI attest-drift-check --dry-run
    rc = ops.main(["--repo-root", str(paths.repo_root), "attest-drift-check", "--dry-run"])
    assert rc == 0


def test_hotfix_lifecycle_lock_skips_drift_and_renewal_without_revoking(tmp_path: Path) -> None:
    """Lifecycle lock prevents periodic drift/renewal timers from revoking mid-stop/start/restart."""
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf-lock",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-lock",
        profile="production",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    runner_v1, _ = _make_drift_mock_runner(engine_id="engine-lock", cid_suffix="1111111111111111")
    assert (
        ops.run_docker_attest(
            paths, project="aiagent", phase="full-runtime", state=state, docker_bin="docker", runner=runner_v1
        )["ok"]
        is True
    )

    with ops._attestation_lifecycle_lock(paths, blocking=True):
        drift_out = ops.run_drift_check(paths, docker_bin="docker", runner=runner_v1)
        assert drift_out["ok"] is True
        assert drift_out["skipped"] is True
        assert drift_out["reason"] == "lifecycle_operation_in_progress"
        assert drift_out["revoked"] is False

        renew_out = ops.renew_docker_attestation(paths, docker_bin="docker", runner=runner_v1)
        assert renew_out["ok"] is True
        assert renew_out["skipped"] is True
        assert renew_out["reason"] == "lifecycle_operation_in_progress"

    assert json.loads(paths.isolation_file.read_text(encoding="utf-8"))["attestationPhase"] == "full-runtime"


def test_hotfix_start_services_recovers_from_revoked_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """start_services re-establishes bootstrap-probe before up --wait and upgrades to full-runtime."""
    paths = _setup_bootstrap_fixture(tmp_path, with_provider_key=True, populate_all_secrets=True)
    paths.egress_file.write_text('{"destinations":{"api":{}}}\n', encoding="utf-8")
    state = ops.DeploymentState(
        deploymentIdentity="dep-hf-start",
        composeProject="aiagent",
        dockerContext="default",
        dockerEngineId="engine-start",
        profile="production",
        deploymentMode="docker",
    )
    ops.save_deployment_state(paths.effective_deploy_state_file, state)

    # Simulate a REVOKED attestation (e.g. drift timer ran while services were stopped)
    sign_key, verify_key = ops._resolve_signing_and_verify_keys(paths)
    runner_v1, _ = _make_drift_mock_runner(engine_id="engine-start", cid_suffix="2222222222222222")
    ops.run_docker_attest(
        paths, project="aiagent", phase="full-runtime", state=state, docker_bin="docker", runner=runner_v1
    )
    docker_attestation.handle_attestation_failure(
        paths.isolation_file,
        verify_key=verify_key,
        signing_key=sign_key,
        reason=docker_attestation.AttestationFailureReason.CONTAINER_RECREATED,
        failures=["container_missing:sentinel"],
        diagnostic_summary="stopped",
    )
    assert json.loads(paths.isolation_file.read_text(encoding="utf-8"))["attestationPhase"] == "REVOKED"

    events: list[str] = []

    def fake_run_cmd(cmd: list[str], **kwargs: object) -> object:
        joined = " ".join(cmd)
        if "up -d --no-deps cell" in joined:
            events.append("up_cell")
        elif "up -d --wait" in joined:
            events.append("up_wait")
        elif "volume create" in joined:
            events.append("volume_create")
        return ops.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def fake_attest(p: ops.DeployPaths, *, phase: str = "full-runtime", **kwargs: object) -> dict[str, object]:
        events.append(f"attest:{phase}")
        # Write valid signed attestation directly using runner_v1
        return orig_attest(
            p,
            project=kwargs.get("project", "aiagent"),
            compose_files=kwargs.get("compose_files"),
            target=kwargs.get("target"),
            phase=phase,
            state=kwargs.get("state"),
            docker_bin="docker",
            runner=runner_v1,
            env=kwargs.get("env"),
        )

    orig_attest = ops.run_docker_attest
    monkeypatch.setattr(ops, "_run_cmd", fake_run_cmd)
    monkeypatch.setattr(ops, "run_docker_attest", fake_attest)

    out = ops.start_services(paths, state=state)
    assert out["ok"] is True
    assert events == ["up_cell", "attest:bootstrap-probe", "volume_create", "up_wait", "attest:full-runtime"]
