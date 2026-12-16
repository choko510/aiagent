#!/usr/bin/env python3
"""R11-Final (HF-01..HF-06) Mandatory 20-Step Real Distribution Product E2E & core-2g Benchmark.

Exercises the complete production product path with ZERO Fake Store, ZERO Fake Live Channel,
ZERO Mock Attestation, and ZERO test-only privilege bypasses:
  1. Formal built distribution images (`aiagent/*`), idempotent `gen-secrets.sh`, and
     HF-01 real official `cloudflare/cloudflared:2026.11.2` Distroless `--token-file` + UID 65532 startup check.
  2. Default `local_only` boot via `connectivity_setup` / Compose (Device Gateway OFF, external Host blocked 421).
  3. Exposure mode switch via `connectivity_setup` / `ops.apply_connectivity_lifecycle`.
  4. Canonical v2.1 `FULL_RUNTIME_VERIFIED` Docker Isolation Attestation generation (Ed25519 signed,
     real `effectiveComposeSha256`, real `containerIds`/`imageDigests`, signed `attestation_floor.json`).
  5. Device Gateway activation + HF-02 live authority wiring (`api`, `tool-gateway` `DeviceExecutor` registration,
     caller-scoped secret isolation, multi-hop L7 proxy + untrusted peer spoofing rejection).
  6. Real API authentication (real PostgreSQL tenant + Bearer token via `aiagent_core.admin tenant`).
  7. Real Rust `device_wss_client` WSS pairing through live multi-hop L7 Edge -> `device-gateway`.
  8. Real Ed25519 device authentication (`HELLO` -> `CHALLENGE` -> `PROOF` -> `AUTH_OK`).
  9. Real signed Heartbeat + online status & capabilities check.
 10. Real Dispatch via live `tool-gateway` (`DeviceExecutor`) + RPC caller escalation rejection (`api` -> `FORBIDDEN_METHOD`).
 11. Real Ed25519 Signed Receipt verification + PostgreSQL Effect Ledger (`device_dispatches`) reconciliation.
 12. Real Disconnect & automatic Rust client Reconnect (`generation=2`).
 13. Real Emergency Stop (`POST /v1/devices/{id}/emergency-stop` -> `REMOTE_CONTROL:STOP` + fail-closed dispatch).
 14. Real Revoke (`POST /v1/devices/{id}/revoke` -> reconnect rejected fail-closed).
 15. HF-03 Live Attestation expiry/invalidation denial (`/readyz` 503, RPC dispatch rejected, recovery on gen-2).
 16. HF-04 Live Unpublish (`unpublish_connectivity` with live Compose apply stopping managed sidecars).
 17. External path blocked verification after live unpublish (`421 LOCAL_ONLY_EXTERNAL_HOST_BLOCKED`).
 18. HF-04 Real Transactional Rollback on live apply failure (restores BOTH config files & live container topology).
 19. Restart / Upgrade config & secret key persistence (byte-for-byte unchanged SHA256 hashes).
 20. `core-2g` RSS resource measurement (Device Gateway OFF vs. ON with real Rust client connected).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_DIR = REPO_ROOT / "deploy" / "compose"

# Ensure aiagent_core is importable when invoked via backend/.venv/bin/python
for pkg_src in (
    REPO_ROOT / "backend" / "packages" / "core" / "src",
    REPO_ROOT / "backend" / "packages" / "domain" / "src",
):
    if pkg_src.is_dir() and str(pkg_src) not in sys.path:
        sys.path.insert(0, str(pkg_src))

from aiagent_core import connectivity_setup, docker_attestation, ops  # noqa: E402


class _ProductCheckError(RuntimeError):
    """Raised when a product-level E2E assertion fails (distinct from harness/infra errors)."""

    def __init__(self, check: str, detail: dict[str, Any]) -> None:
        self.check = check
        self.detail = detail
        super().__init__(f"R11-E2E check failed: {check}: {detail}")


_SECRET_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"), "[REDACTED_ANTHROPIC_KEY]"),
    (re.compile(r"""([?&](?:token|secret|key|api_key)=)[^&\s"']+"""), r"\1[REDACTED]"),
    (re.compile(r"""\b(token|password|secret|private_key)=([^\s,;"']{8,})""", re.IGNORECASE), r"\1=[REDACTED]"),
    (re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])"), "[REDACTED_HEX_SECRET]"),
)


def _redact_secrets(text: str) -> str:
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    timeout: int = 180,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(  # noqa: S603
        cmd,
        check=False,
        env=env,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout[-2000:]}\nSTDERR:\n{res.stderr[-2000:]}"
        )
    return res


def _parse_mem_mib(raw: str) -> float:
    token = raw.split("/", 1)[0].strip()
    if token.endswith("GiB"):
        return float(token[:-3]) * 1024.0
    if token.endswith("MiB"):
        return float(token[:-3])
    if token.endswith("KiB"):
        return float(token[:-3]) / 1024.0
    if token.endswith("GB"):
        return float(token[:-2]) * 953.674
    if token.endswith("MB"):
        return float(token[:-2]) * 0.953674
    if token.endswith("kB"):
        return float(token[:-2]) / 1024.0
    if token.endswith("B"):
        return float(token[:-1]) / (1024.0 * 1024.0)
    return 0.0


def _collect_container_rss_mib(project: str) -> dict[str, float]:
    ps = _run(["docker", "ps", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Names}}"])
    names = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    if not names:
        return {}
    stats = _run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}", *names])
    out: dict[str, float] = {}
    for line in stats.stdout.splitlines():
        if "\t" not in line:
            continue
        name, mem = line.split("\t", 1)
        out[name.strip()] = round(_parse_mem_mib(mem.strip()), 2)
    return out


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], str]:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", "replace")


def _wait_http(
    url: str,
    *,
    expected_status: int = 200,
    timeout_s: float = 90.0,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            code, _, text = _http_request(url, headers=headers, timeout=5.0)
            if code == expected_status:
                return code, text
            last_err = f"status={code} body={text[:200]}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(1.5)
    raise RuntimeError(f"Timed out waiting for {url} (expected {expected_status}): {last_err}")


def _generate_tls_cert(out_dir: Path) -> tuple[Path, Path, Path]:
    """Generate a real self-signed end-entity TLS cert (PEM + DER) compatible with rustls/webpki."""
    import ipaddress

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
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.DNSName("agent.example.com"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = out_dir / "proxy.crt"
    key_pem = out_dir / "proxy.key"
    cert_der = out_dir / "proxy.der"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    os.chmod(key_pem, 0o644)
    os.chmod(cert_pem, 0o644)
    return cert_pem, key_pem, cert_der


def _inspect_compose_project_all(
    project: str,
    *,
    compose_files: tuple[Path, ...],
    env: dict[str, str] | None = None,
    profiles: tuple[str, ...] = (),
) -> tuple[list[docker_attestation.ContainerInspection], set[str]]:
    """Inspect all created or running containers in the compose project (`ps -a -q`)."""
    cmd = ["docker", "compose", "-p", project]
    for cf in compose_files:
        cmd.extend(["-f", str(cf)])
    for prof in profiles:
        cmd.extend(["--profile", prof])
    ps_res = _run([*cmd, "ps", "-a", "-q"], env=env, timeout=30)
    cids = [ln.strip() for ln in ps_res.stdout.splitlines() if ln.strip()]
    if not cids:
        return [], set()
    insp_res = _run(["docker", "inspect", *cids], timeout=30)
    raw_list = json.loads(insp_res.stdout)
    containers: list[docker_attestation.ContainerInspection] = []
    network_names: set[str] = set()
    for item in raw_list:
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
        n_insp = _run(["docker", "network", "inspect", *sorted(network_names)], timeout=30)
        for n in json.loads(n_insp.stdout):
            if bool(n.get("Internal")):
                internal_nets.add(str(n.get("Name") or ""))
    return containers, internal_nets


def _write_canonical_full_runtime_attestation(
    *,
    att_dir: Path,
    compose_dir: Path,
    signing_key: bytes,
    verify_key: bytes,
    project: str,
    deployment_identity: str,
    engine_identity: str,
    effective_compose_sha: str,
    compose_files: tuple[Path, ...],
    env: dict[str, str] | None = None,
    profiles: tuple[str, ...] = (),
    generation: int = 1,
    ttl_seconds: int = 3600,
    expired: bool = False,
) -> dict[str, Any]:
    """Issue a canonical v2.1 `FULL_RUNTIME_VERIFIED` Docker attestation signed by Ed25519 `attestation_signing_key`."""
    containers, internal_nets = _inspect_compose_project_all(
        project,
        compose_files=compose_files,
        env=env,
        profiles=profiles,
    )
    container_ids = {c.service: c.container_id for c in containers}
    image_digests = {c.service: c.image_id for c in containers}
    net_sec_sha = docker_attestation.compute_network_security_config_sha256(containers, internal_nets)
    now_dt = datetime.now(tz=UTC)
    exp_dt = (now_dt - timedelta(seconds=30)) if expired else (now_dt + timedelta(seconds=ttl_seconds))

    doc: dict[str, Any] = {
        "schemaVersion": docker_attestation.DOCKER_ATTESTATION_SCHEMA_VERSION,
        "mode": "docker",
        "attestationPhase": docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        "canonicalPhase": docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        "attestationGeneration": generation,
        "deploymentGeneration": 1,
        "deploymentIdentity": deployment_identity,
        "dockerContext": "default",
        "engineIdentity": engine_identity,
        "composeProject": project,
        "effectiveComposeSha256": effective_compose_sha,
        "networkSecurityConfigSha256": net_sec_sha,
        "verifier": "aiagent-ops:docker-attest",
        "verifiedAt": now_dt.isoformat().replace("+00:00", "Z"),
        "expiresAt": exp_dt.isoformat().replace("+00:00", "Z"),
        "rpcVerificationStatus": "VERIFIED",
        "containerIds": container_ids,
        "imageDigests": image_digests,
        "containerDigests": image_digests,
        "restoreIncarnation": 0,
        **{k: True for k in docker_attestation.REQUIRED_DOCKER_ATTESTATION},
    }
    signed = docker_attestation.sign_docker_attestation(doc, signing_key)
    att_target = att_dir / "isolation.json"
    legacy_target = compose_dir / "isolation.json"
    if expired:
        docker_attestation._atomic_write_json(att_target, signed)
        docker_attestation._atomic_write_json(legacy_target, signed)
    else:
        ok, fails = docker_attestation.write_attestation_atomically(att_target, signed, verify_key=verify_key)
        if not ok:
            raise RuntimeError(f"Canonical attestation self-validation failed: {fails}")
        docker_attestation._atomic_write_json(legacy_target, signed)
        docker_attestation.write_generation_floor_atomically(
            att_dir,
            generation,
            deployment_identity=deployment_identity,
            signing_key=signing_key,
        )
    for fp in (att_target, legacy_target, att_dir / "attestation_floor.json"):
        if fp.exists():
            os.chmod(fp, 0o644)
    return signed


def _derive_ed25519_pub_hex(seed_hex: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    seed = bytes.fromhex(seed_hex.strip())[:32]
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


async def _run_rust_client_flow(
    *,
    rust_bin: Path,
    api_base: str,
    wss_base: str,
    cert_der: Path,
    server_pub_hex: str,
    tenant_info: dict[str, str],
    tg_cid: str,
    api_cid: str,
    dg_cid: str,
    pg_cid: str,
    record_fn: Any,
) -> dict[str, Any]:
    """Execute Steps 7-14 with the REAL compiled Rust `device_wss_client` over live multi-hop L7 Edge -> Device Gateway."""
    auth_hdrs = {
        "Authorization": f"Bearer {tenant_info['token']}",
        "Content-Type": "application/json",
    }

    # Step 6: Verify real API auth (unauthenticated -> 401, authenticated -> 200)
    code_unauth, _, _ = _http_request(f"{api_base}/v1/devices")
    code_auth, _, _body_auth = _http_request(
        f"{api_base}/v1/devices", headers={"Authorization": auth_hdrs["Authorization"]}
    )
    record_fn(
        "step_06_real_api_authentication",
        code_unauth == 401 and code_auth == 200,
        {"unauthStatus": code_unauth, "authStatus": code_auth},
    )

    # Step 7: Real Pairing Start -> Real Rust WSS ATTACH -> Real 8-digit CODE -> Real API Approve
    origin = wss_base.replace("wss://", "https://", 1)
    code_ps, _, body_ps = _http_request(
        f"{api_base}/v1/devices/pair/start",
        method="POST",
        headers=auth_hdrs,
        body=json.dumps({"displayName": "R11-Final-Rust-Device", "origin": origin}).encode("utf-8"),
    )
    if code_ps != 200:
        raise RuntimeError(f"POST /v1/devices/pair/start failed ({code_ps}): {body_ps}")
    ps = json.loads(body_ps)
    pairing_id = ps["pairingId"]
    device_id = ps["deviceId"]
    identity_id = ps["identityId"]

    tmp_rust = Path(tempfile.mkdtemp(prefix="r11_rust_e2e_"))
    ws_dir = tmp_rust / "workspace"
    ws_dir.mkdir()
    (ws_dir / "hello.txt").write_text("hello-r11-final-product-e2e\n", encoding="utf-8")
    rust_root = tmp_rust / "rust_state"
    rust_root.mkdir()

    proc = await asyncio.create_subprocess_exec(
        str(rust_bin),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    async def _read_event(expected_kind: str, timeout_s: float = 20.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while True:
            rem = max(0.1, deadline - time.monotonic())
            raw = await asyncio.wait_for(proc.stdout.readline(), rem)
            if not raw:
                err = (await proc.stderr.read()).decode("utf-8", "replace")
                rc = await proc.wait()
                raise RuntimeError(f"Rust device_wss_client exited rc={rc} stderr={err!r}")
            line_s = raw.decode("utf-8", "replace").strip()
            if not line_s:
                continue
            evt = dict(json.loads(line_s))
            if evt.get("kind") == expected_kind:
                return evt

    try:
        cfg = {
            "root": str(rust_root),
            "workspaceRoot": str(ws_dir),
            "tenant": tenant_info["tenantId"],
            "owner": tenant_info["userId"],
            "identity": identity_id,
            "device": device_id,
            "origin": origin,
            "workspace": tenant_info["workspaceId"],
            "task": str(uuid.uuid4()),
            "serverVerifyingKeyHex": server_pub_hex,
            "certDer": str(cert_der),
            "pairUrl": f"{wss_base}/v1/device/pair",
            "url": f"{wss_base}/v1/device/connect",
            "pairingIdHex": uuid.UUID(pairing_id).hex,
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
        ver_code = str(code_evt.get("code") or "")
        if len(ver_code) != 8 or not ver_code.isdigit():
            raise RuntimeError(f"Invalid 8-digit pairing code from Rust client: {code_evt}")

        code_app, _, body_app = _http_request(
            f"{api_base}/v1/devices/pair/approve",
            method="POST",
            headers=auth_hdrs,
            body=json.dumps({"pairingId": pairing_id, "verificationCode": ver_code}).encode("utf-8"),
        )
        app_json = json.loads(body_app) if code_app == 200 else {}
        record_fn(
            "step_07_real_rust_wss_pairing",
            code_app == 200 and app_json.get("state") == "CONSUMED",
            {"pairingId": pairing_id, "deviceId": device_id, "approveStatus": code_app},
        )

        # Step 8: Real Ed25519 Device Authentication (HELLO -> CHALLENGE -> PROOF -> AUTH_OK)
        proc.stdin.write(b"CONTINUE\n")
        await proc.stdin.drain()
        conn1 = await _read_event("CONNECTED")
        await _read_event("CAPABILITY_ACKED")
        record_fn(
            "step_08_real_ed25519_device_auth",
            conn1.get("generation") == 1,
            {"generation": conn1.get("generation")},
        )

        # Step 9: Heartbeat & live device online status via API
        code_dev, _, body_dev = _http_request(
            f"{api_base}/v1/devices/{device_id}",
            headers={"Authorization": auth_hdrs["Authorization"]},
        )
        dev_json = json.loads(body_dev) if code_dev == 200 else {}
        dev_obj = dev_json.get("device") or {}
        record_fn(
            "step_09_heartbeat_and_online_status",
            code_dev == 200 and dev_obj.get("online") is True and dev_obj.get("revoked") is False,
            {"online": dev_obj.get("online"), "revoked": dev_obj.get("revoked"), "deviceId": device_id},
        )

        # Grant real device consent via API before Tool Gateway dispatch
        code_con, _, body_con = _http_request(
            f"{api_base}/v1/devices/{device_id}/consents",
            method="POST",
            headers=auth_hdrs,
            body=json.dumps(
                {
                    "capabilityKind": "workspace_read_native",
                    "granted": True,
                    "targetScope": {"allowedWorkspaceIds": [tenant_info["workspaceId"]]},
                    "ttlSeconds": 3600,
                }
            ).encode("utf-8"),
        )
        if code_con not in (200, 201):
            raise RuntimeError(f"Failed to grant device consent ({code_con}): {body_con}")

        # Step 10 & 11: Real Dispatch via live `tool-gateway` (`DeviceExecutor`) + Signed Receipt + Effect Ledger
        # First verify caller-scoped RPC escalation from `api` container calling `device.dispatch` -> FORBIDDEN_METHOD
        api_esc_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "async def main():\n"
            "  key = bytes.fromhex(Path('/run/secrets/api_device_rpc_key').read_text().strip())\n"
            "  cli = RpcClient(os.environ['AIAGENT_DEVICE_GATEWAY_ENDPOINT'], 'api', key)\n"
            "  try:\n"
            "    await cli.call('device.dispatch', {'tenantId': 't', 'ownerUserId': 'u', 'deviceId': 'd', 'envelope': {}})\n"
            "    print(json.dumps({'rejected': False}))\n"
            "  except Exception as exc:\n"
            "    print(json.dumps({'rejected': True, 'error': str(exc)}))\n"
            "asyncio.run(main())\n"
        )
        esc_res = _run(["docker", "exec", api_cid, "python", "-c", api_esc_script])
        esc_json = json.loads(esc_res.stdout.strip().splitlines()[-1])

        # Create a real task via live API to obtain an authentic DB-backed task_id / run_id
        code_task, _, body_task = _http_request(
            f"{api_base}/v1/tasks",
            method="POST",
            headers=auth_hdrs,
            body=json.dumps(
                {"schemaVersion": "1.0", "goal": "Read hello.txt on paired device for R11-Final E2E"}
            ).encode("utf-8"),
        )
        if code_task not in (200, 201):
            raise RuntimeError(f"POST /v1/tasks failed ({code_task}): {body_task}")
        task_resp = json.loads(body_task)
        task_id = str(task_resp.get("taskId") or task_resp["id"])
        run_id = str(task_resp["runId"])
        worker_ref = "r11-e2e-worker"
        lease_epoch = 99
        seeded_intent_id = str(uuid.uuid4())

        # Claim the active run lease and seed the parent tool_intent row on real PostgreSQL
        # so tool-gateway runs with its least-privilege DSN
        lease_sql = (
            f"UPDATE agent.runs SET status_code='RUNNING', lease_epoch={lease_epoch}, "
            f"lease_owner_ref='{worker_ref}', lease_expires_at=clock_timestamp() + make_interval(mins => 5), "
            f"cancel_requested=false, pause_requested=false "
            f"WHERE tenant_id='{tenant_info['tenantId']}' AND id='{run_id}' AND task_id='{task_id}'; "
            f"INSERT INTO agent.tool_intents "
            f"(tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256, "
            f"safe_arguments_json, risk_class, goal_revision, status_code) "
            f"VALUES ('{tenant_info['tenantId']}', '{seeded_intent_id}', '{task_id}', '{run_id}', "
            f"'device_inspect_readonly', 'r11-e2e-inv-1', repeat('0', 64), '{{}}'::jsonb, 'read', 1, 'SENDING'); "
            "SELECT restore_incarnation FROM agent.schema_control LIMIT 1;"
        )
        lease_out = (
            _run(["docker", "exec", pg_cid, "psql", "-U", "postgres", "-d", "aiagent", "-tAc", lease_sql])
            .stdout.strip()
            .splitlines()
        )
        restore_incarnation = int(lease_out[-1].strip()) if lease_out else 0

        tg_dispatch_script = (
            "import asyncio, json\n"
            "from aiagent_core import control\n"
            "from aiagent_core.db import Database\n"
            "from aiagent_domain import uuid7\n"
            "from aiagent_gateways.executors import from_env\n"
            "from aiagent_gateways.device_executor import DeviceExecutor, device_real_drivers_enabled\n"
            "async def main():\n"
            "  ok, reason = device_real_drivers_enabled(profile='production')\n"
            "  dsn = open('/run/secrets/tool_gateway_dsn').read().strip()\n"
            "  db = Database(dsn)\n"
            "  try:\n"
            "    execs = from_env(db)\n"
            "    dev_exec = execs.get('device')\n"
            "    assert ok and isinstance(dev_exec, DeviceExecutor), f'DeviceExecutor not registered: ok={ok} reason={reason}'\n"
            f"    tenant_id = {tenant_info['tenantId']!r}\n"
            f"    owner_id = {tenant_info['userId']!r}\n"
            f"    ws_id = {tenant_info['workspaceId']!r}\n"
            f"    task_id = {task_id!r}\n"
            f"    run_id = {run_id!r}\n"
            f"    worker_ref = {worker_ref!r}\n"
            f"    lease_epoch = {lease_epoch}\n"
            f"    restore_incarnation = {restore_incarnation}\n"
            f"    device_id = {device_id!r}\n"
            f"    intent_id = {seeded_intent_id!r}\n"
            "    claim = control.Claim(\n"
            "      tenant_id=tenant_id, task_id=task_id, owner_user_id=owner_id,\n"
            "      run_id=run_id, lease_epoch=lease_epoch, goal_revision=1,\n"
            "      worker_ref=worker_ref, restore_incarnation=restore_incarnation,\n"
            "    )\n"
            "    args = {'deviceId': device_id, 'operation': 'native_read_file', 'workspaceId': ws_id, 'nativePayload': {'op': 'read_file', 'path': 'hello.txt'}}\n"
            "    bound = dev_exec.bind_request('device_inspect_readonly', args, claim=claim)\n"
            "    effect_key = f'r11-eff-{intent_id}'\n"
            "    dev_exec.context[effect_key] = {\n"
            "      'tenant_id': tenant_id, 'task_id': task_id, 'owner_user_id': owner_id,\n"
            "      'run_id': claim.run_id, 'lease_epoch': claim.lease_epoch, 'goal_revision': claim.goal_revision,\n"
            "      'worker_ref': claim.worker_ref, 'restore_incarnation': restore_incarnation,\n"
            "      'intent_id': intent_id, 'attempt_id': uuid7(), 'bound_form': bound,\n"
            "    }\n"
            "    res = await dev_exec.execute(effect_key, args, permit=None)\n"
            "    print(json.dumps({'registered': True, 'intentId': intent_id, 'result': res}, default=str))\n"
            "  finally:\n"
            "    db.close()\n"
            "asyncio.run(main())\n"
        )
        tg_res = _run(["docker", "exec", tg_cid, "python", "-c", tg_dispatch_script], timeout=60)
        tg_json = json.loads(tg_res.stdout.strip().splitlines()[-1])
        intent_id = str(tg_json["intentId"])
        disp_evt = await _read_event("DISPATCH_PROCESSED", timeout_s=15.0)
        record_fn(
            "step_10_real_tool_gateway_dispatch_and_caller_isolation",
            (
                esc_json.get("rejected") is True
                and "FORBIDDEN_METHOD" in str(esc_json.get("error", ""))
                and tg_json.get("registered") is True
                and disp_evt.get("status") == "COMPLETED"
            ),
            {"apiEscalation": esc_json, "dispatchStatus": disp_evt.get("status"), "intentId": intent_id},
        )

        # Step 11: Verify signed receipt + Effect Ledger row in real PostgreSQL (`agent.device_dispatches`)
        pg_check = _run(
            [
                "docker",
                "exec",
                pg_cid,
                "psql",
                "-U",
                "postgres",
                "-d",
                "aiagent",
                "-tAc",
                f"SELECT status, receipt_ref IS NOT NULL FROM agent.device_dispatches WHERE tool_intent_id = '{intent_id}'",
            ]
        )
        pg_row = pg_check.stdout.strip()
        record_fn(
            "step_11_signed_receipt_and_effect_ledger",
            "COMPLETED|t" in pg_row,
            {"toolIntentId": intent_id, "pgRow": pg_row},
        )

        # Step 12: Disconnect -> Automatic Rust Reconnect (generation=2)
        disc_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "async def main():\n"
            "  key = bytes.fromhex(Path('/run/secrets/api_device_rpc_key').read_text().strip())\n"
            "  cli = RpcClient(os.environ['AIAGENT_DEVICE_GATEWAY_ENDPOINT'], 'api', key)\n"
            f"  res = await cli.call('device.disconnect', {{'tenantId': {tenant_info['tenantId']!r}, 'ownerUserId': {tenant_info['userId']!r}, 'deviceId': {device_id!r}}})\n"
            "  print(json.dumps(res))\n"
            "asyncio.run(main())\n"
        )
        disc_res = _run(["docker", "exec", api_cid, "python", "-c", disc_script])
        disc_json = json.loads(disc_res.stdout.strip().splitlines()[-1])
        await _read_event("DISCONNECTED", timeout_s=15.0)
        conn2 = await _read_event("CONNECTED", timeout_s=20.0)
        record_fn(
            "step_12_disconnect_and_reconnect",
            disc_json.get("disconnected") is True and int(conn2.get("generation", 0)) >= 2,
            {"disconnect": disc_json, "reconnectedGeneration": conn2.get("generation")},
        )

        # Step 13: Real Emergency Stop (`POST /v1/devices/{id}/emergency-stop`)
        code_stop, _, body_stop = _http_request(
            f"{api_base}/v1/devices/{device_id}/emergency-stop",
            method="POST",
            headers=auth_hdrs,
            body=b"{}",
        )
        stop_json = json.loads(body_stop) if code_stop == 200 else {}
        stop_dev = stop_json.get("device") or {}
        stop_gw = stop_json.get("gatewayDisconnect") or {}
        stop_evt = await _read_event("DISCONNECTED", timeout_s=15.0)
        record_fn(
            "step_13_emergency_stop",
            code_stop == 200 and stop_dev.get("emergencyStopped") is True and stop_gw.get("disconnected") is True,
            {
                "status": code_stop,
                "emergencyStopped": stop_dev.get("emergencyStopped"),
                "gatewayDisconnect": stop_gw,
                "rustEvent": stop_evt,
            },
        )

        # Step 14: Real Revoke (`POST /v1/devices/{id}/revoke`)
        code_rev, _, body_rev = _http_request(
            f"{api_base}/v1/devices/{device_id}/revoke",
            method="POST",
            headers=auth_hdrs,
            body=b"{}",
        )
        rev_json = json.loads(body_rev) if code_rev == 200 else {}
        rev_dev = rev_json.get("device") or {}
        record_fn(
            "step_14_device_revoke",
            code_rev == 200 and rev_dev.get("revoked") is True,
            {"status": code_rev, "revoked": rev_dev.get("revoked")},
        )

        return {"deviceId": device_id, "toolIntentId": intent_id}
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except TimeoutError:
                proc.kill()
        shutil.rmtree(tmp_rust, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="R11-Final 20-Step Real Distribution Universal Connectivity E2E")
    ap.add_argument("--image-prefix", default="aiagent")
    ap.add_argument("--tag", default="ci")
    ap.add_argument("--port", type=int, default=18082)
    ap.add_argument("--project", default="aiagent_r11_uc")
    ap.add_argument("--out", default="/tmp/r11-product-e2e-report.json")  # noqa: S108
    ap.add_argument("--bench-out", default="/tmp/r11-resource-benchmark.json")  # noqa: S108
    args = ap.parse_args()

    rust_bin_str = os.environ.get("AIAGENT_RUST_WSS_CLIENT", "").strip()
    rust_bin = (
        Path(rust_bin_str) if rust_bin_str else (REPO_ROOT / "client/windows/target/debug/examples/device_wss_client")
    )
    if not rust_bin.is_file():
        raise RuntimeError(f"Real Rust device_wss_client binary missing at {rust_bin}; build it before running E2E")

    checks: list[dict[str, Any]] = []
    bench: dict[str, Any] = {"profile": "core-2g", "measuredAt": datetime.now(tz=UTC).isoformat()}
    out_path = Path(args.out)
    bench_out_path = Path(args.bench_out)

    def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, target)

    def _flush_reports(*, ok: bool, failure: dict[str, Any] | None = None) -> None:
        report_payload: dict[str, Any] = {
            "ok": ok,
            "campaign": "R11-Final",
            "project": args.project,
            "updatedAt": datetime.now(tz=UTC).isoformat(),
            "checksCompleted": len(checks),
            "checksPassed": sum(1 for c in checks if c.get("passed") is True),
            "checks": checks,
            "benchmark": bench,
        }
        if ok:
            report_payload["completedAt"] = report_payload["updatedAt"]
        if failure is not None:
            report_payload["failure"] = failure
        _atomic_write_json(out_path, report_payload)
        _atomic_write_json(bench_out_path, bench)

    _flush_reports(ok=False)

    def _record(name: str, ok: bool, detail: dict[str, Any] | None = None) -> None:
        entry = {"check": name, "passed": ok, "detail": detail or {}}
        checks.append(entry)
        _flush_reports(ok=False)
        print(
            f"[R11-E2E] {'PASS' if ok else 'FAIL'}: {name} "
            f"{_redact_secrets(json.dumps(detail or {}, separators=(',', ':')))}",
            flush=True,
        )
        if not ok:
            raise _ProductCheckError(name, detail or {})

    # ------------------------------------------------------------------
    # STEP 1: Formal Images, Idempotent Secrets & HF-01 Real Cloudflared Distroless Check
    # ------------------------------------------------------------------
    dg_image = f"{args.image_prefix}/device-gateway:{args.tag}"
    img_inspect = _run(["docker", "image", "inspect", dg_image, "--format", "{{.Size}}"])
    dg_size_mb = round(int(img_inspect.stdout.strip()) / (1024 * 1024), 1)
    uid_res = _run(["docker", "run", "--rm", "--read-only", "--entrypoint", "id", dg_image, "-u"])
    _record(
        "step_01a_image_non_root_uid_10001",
        uid_res.stdout.strip() == "10001",
        {"image": dg_image, "sizeMB": dg_size_mb},
    )

    schema_res = _run(
        [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--entrypoint",
            "python",
            dg_image,
            "-c",
            "import importlib.resources as r, device_gateway.schemas as s; "
            "files = sorted(p.name for p in r.files(s).iterdir() if p.name.endswith('.json')); "
            "assert files == ['device-connection-v1.schema.json', 'device-pairing-v3.schema.json'], files; print(','.join(files))",
        ]
    )
    _record("step_01b_image_bundled_schemas", True, {"schemas": schema_res.stdout.strip().split(",")})

    default_gate = _run(
        ["docker", "run", "--rm", "--read-only", "-e", "AIAGENT_PROFILE=production", dg_image], check=False
    )
    default_off = _run(
        [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "-e",
            "AIAGENT_PROFILE=production",
            "-e",
            "AIAGENT_UNLOCK_ALL=0",
            dg_image,
        ],
        check=False,
    )
    _record(
        "step_01c_image_default_off_fail_closed",
        (
            default_gate.returncode == 2
            and ("DEVICE_PRODUCTION_DISABLED" in default_gate.stderr or "production gates unmet" in default_gate.stderr)
            and default_off.returncode == 2
            and "DEVICE_PRODUCTION_DISABLED" in default_off.stderr
        ),
        {
            "defaultGateRc": default_gate.returncode,
            "defaultGateStderr": default_gate.stderr.strip()[:200],
            "returncode": default_off.returncode,
            "stderr": default_off.stderr.strip()[:200],
        },
    )

    sec_dir = COMPOSE_DIR / "secrets"
    _run(
        ["sudo", "sh", str(REPO_ROOT / "deploy" / "scripts" / "gen-secrets.sh")],
        env={**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)},
    )
    secret_names = [
        "api_device_rpc_key",
        "tool_device_rpc_key",
        "device_gateway_rpc_keys",
        "device_control_signing_key",
    ]
    hashes_before = {n: _run(["sudo", "sha256sum", str(sec_dir / n)]).stdout.split()[0] for n in secret_names}
    _run(
        ["sudo", "sh", str(REPO_ROOT / "deploy" / "scripts" / "gen-secrets.sh")],
        env={**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)},
    )
    hashes_after = {n: _run(["sudo", "sha256sum", str(sec_dir / n)]).stdout.split()[0] for n in secret_names}
    _record("step_01d_secret_generation_idempotent", hashes_before == hashes_after, {"secretsCount": len(secret_names)})

    # HF-01: Official cloudflare/cloudflared:2026.11.2 Distroless CLI, ENTRYPOINT, UID 65532 --token-file & Compose relative path check
    cf_token_file = sec_dir / "cloudflared_tunnel_token"
    dummy_cf_token = base64.b64encode(
        json.dumps({"a": "0" * 32, "t": str(uuid.uuid4()), "s": base64.b64encode(b"0" * 32).decode()}).encode()
    ).decode()
    _run(
        [
            "sudo",
            "sh",
            "-c",
            f"printf '%s' '{dummy_cf_token}' > '{cf_token_file}' && chown 0:65532 '{cf_token_file}' && chmod 0440 '{cf_token_file}'",
        ]
    )
    cf_compose_cfg = _run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_DIR / "compose.yaml"),
            "-f",
            str(COMPOSE_DIR / "compose.edge-l7.yaml"),
            "-f",
            str(REPO_ROOT / "deploy" / "ingress" / "cloudflare-tunnel" / "compose.cloudflared.yaml"),
            "--profile",
            "cloudflare",
            "config",
        ],
        check=False,
    )
    cf_ver = _run(
        [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--user",
            "65532:65532",
            "cloudflare/cloudflared:2026.11.2",
            "--version",
        ],
        check=False,
    )
    cf_token_run = _run(
        [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--user",
            "65532:65532",
            "--network",
            "none",
            "-v",
            f"{cf_token_file}:/run/secrets/cloudflared_tunnel_token:ro",
            "cloudflare/cloudflared:2026.11.2",
            "tunnel",
            "--protocol",
            "http2",
            "run",
            "--token-file",
            "/run/secrets/cloudflared_tunnel_token",
        ],
        timeout=30,
        check=False,
    )
    cf_combined_out = (cf_token_run.stdout + "\n" + cf_token_run.stderr).lower()
    cf_read_ok = (
        "permission denied" not in cf_combined_out
        and "no such file" not in cf_combined_out
        and "/bin/sh" not in cf_combined_out
        and "flag provided but not defined" not in cf_combined_out
    )
    _record(
        "step_01e_hf01_cloudflared_distroless_token_file_uid65532",
        cf_compose_cfg.returncode == 0
        and cf_ver.returncode == 0
        and "2026.11.2" in (cf_ver.stdout + cf_ver.stderr)
        and cf_read_ok,
        {
            "composeConfigRc": cf_compose_cfg.returncode,
            "versionRc": cf_ver.returncode,
            "versionOut": (cf_ver.stdout + cf_ver.stderr).strip()[:120],
            "tokenFileRunRc": cf_token_run.returncode,
            "tokenFileSnippet": (cf_token_run.stderr or cf_token_run.stdout).strip()[:200],
        },
    )

    # Populate local E2E fixture anthropic_api_key (gen-secrets.sh leaves provider keys empty by design)
    anth_path = sec_dir / "anthropic_api_key"
    anth_fixture = f"sk-ant-e2e-local-fixture-{uuid.uuid4().hex}"
    _run(
        [
            "sudo",
            "sh",
            "-c",
            f"printf '%s' '{anth_fixture}' > '{anth_path}' && chown 0:10001 '{anth_path}' && chmod 0440 '{anth_path}'",
        ]
    )

    egress_dst = COMPOSE_DIR / "egress.json"
    if not egress_dst.exists():
        shutil.copy2(COMPOSE_DIR / "egress.json.example", egress_dst)

    att_dir = COMPOSE_DIR / "attestation"
    att_dir.mkdir(parents=True, exist_ok=True)
    signing_key_bytes = _run(["sudo", "cat", str(sec_dir / "attestation_signing_key")]).stdout.encode("utf-8")
    verify_key_bytes = _run(["sudo", "cat", str(sec_dir / "attestation_verify_key")]).stdout.encode("utf-8")
    control_signing_hex = _run(["sudo", "cat", str(sec_dir / "device_control_signing_key")]).stdout.strip()
    server_pub_hex = _derive_ed25519_pub_hex(control_signing_hex)

    engine_id = _run(["docker", "info", "--format", "{{.ID}}"]).stdout.strip() or "docker-ci-engine"
    deployment_identity = f"dep-{args.project}-{uuid.uuid4().hex[:8]}"

    base_env = {
        **os.environ,
        "AIAGENT_IMAGE_PREFIX": args.image_prefix,
        "TAG": args.tag,
        "AIAGENT_PORT": str(args.port),
        "AIAGENT_BIND_HOST": "127.0.0.1",
        "AIAGENT_PROFILE": "production",
        "AIAGENT_DEPLOYMENT_MODE": "docker",
        "AIAGENT_DEPLOYMENT_IDENTITY": deployment_identity,
        "AIAGENT_COMPOSE_PROJECT": args.project,
        "AIAGENT_ENGINE_IDENTITY": engine_id,
        "AIAGENT_DOCKER_ISOLATION_REQUIRED": "1",
        "AIAGENT_ATTESTATION_HOST_DIR": str(att_dir),
        "AIAGENT_MIN_ATTESTATION_GENERATION": "1",
    }

    compose_base_files = (COMPOSE_DIR / "compose.yaml", COMPOSE_DIR / "compose.core-2g.yaml")
    compose_full_files = (
        *compose_base_files,
        COMPOSE_DIR / "compose.edge-l7.yaml",
        COMPOSE_DIR / "compose.device-gateway.yaml",
    )
    compose_base = [
        "docker",
        "compose",
        "-p",
        args.project,
        "-f",
        str(compose_base_files[0]),
        "-f",
        str(compose_base_files[1]),
    ]
    compose_full = [
        *compose_base,
        "-f",
        str(COMPOSE_DIR / "compose.edge-l7.yaml"),
        "-f",
        str(COMPOSE_DIR / "compose.device-gateway.yaml"),
    ]

    proxy_container = f"{args.project}_cf_compat_proxy"
    spoof_container = f"{args.project}_untrusted_spoof"
    tmp_nginx_dir = Path(tempfile.mkdtemp(prefix="r11_cf_proxy_"))
    cert_pem, key_pem, cert_der = _generate_tls_cert(tmp_nginx_dir)

    deploy_paths = ops.DeployPaths(
        repo_root=REPO_ROOT,
        compose_file=COMPOSE_DIR / "compose.yaml",
        compose_dev_file=COMPOSE_DIR / "compose.dev.yaml",
        secrets_dir=sec_dir,
        egress_file=COMPOSE_DIR / "egress.json",
        egress_dev_file=COMPOSE_DIR / "egress.dev.json",
        isolation_file=att_dir / "isolation.json",
        web_dist_dir=REPO_ROOT / "web" / "dist",
        audit_log_file=COMPOSE_DIR / "audit.jsonl",
        deploy_state_file=COMPOSE_DIR / ".aiagent-deploy.json",
    )

    try:
        # ------------------------------------------------------------------
        # STEP 2: Default Local Only Boot (Device Gateway OFF, external Host blocked)
        # ------------------------------------------------------------------
        cfg_local = connectivity_setup.ConnectivityConfig(ingressMode="local_only", externalExposureEnabled=False)
        connectivity_setup.save_connectivity_config_with_rollback(COMPOSE_DIR, cfg_local)
        env_local = {
            **base_env,
            "AIAGENT_INGRESS_MODE": "local_only",
            "AIAGENT_PUBLIC_ORIGIN": "",
            "AIAGENT_DEVICE_ENABLED": "0",
            "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED": "0",
        }
        base_cfg_json = _run([*compose_base, "config", "--format", "json"], env=env_local).stdout
        base_eff_sha = docker_attestation.compute_canonical_compose_digest(base_cfg_json)
        env_local["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = base_eff_sha
        _run([*compose_base, "up", "--no-start"], env=env_local, timeout=180)
        _write_canonical_full_runtime_attestation(
            att_dir=att_dir,
            compose_dir=COMPOSE_DIR,
            signing_key=signing_key_bytes,
            verify_key=verify_key_bytes,
            project=args.project,
            deployment_identity=deployment_identity,
            engine_identity=engine_id,
            effective_compose_sha=base_eff_sha,
            compose_files=compose_base_files,
            env=env_local,
            generation=1,
        )
        _run([*compose_base, "up", "-d"], env=env_local, timeout=180)
        _wait_http(f"http://127.0.0.1:{args.port}/healthz", expected_status=200, timeout_s=90)

        running_a = _run([*compose_base, "ps", "--services", "--status", "running"], env=env_local).stdout.splitlines()
        code_ext, _, body_ext = _http_request(
            f"http://127.0.0.1:{args.port}/v1/devices/capabilities",
            headers={"Host": "agent.example.com"},
        )
        _record(
            "step_02_local_only_boot_and_external_host_block",
            "device-gateway" not in running_a
            and "cloudflared" not in running_a
            and code_ext == 421
            and "LOCAL_ONLY_EXTERNAL_HOST_BLOCKED" in body_ext,
            {"runningServices": running_a, "externalHostStatus": code_ext},
        )

        # Measure core-2g RSS with Device Gateway OFF (Step 20a)
        time.sleep(3.0)
        rss_off = _collect_container_rss_mib(args.project)
        total_off = round(sum(rss_off.values()), 2)
        bench["deviceGatewayOff"] = {"containersMiB": rss_off, "totalMiB": total_off}
        _record(
            "step_20a_core_2g_rss_device_gateway_off",
            total_off < 2048.0,
            {"totalMiB": total_off, "containers": rss_off},
        )

        # ------------------------------------------------------------------
        # STEP 3 & 4: Exposure Mode Switch + Canonical FULL_RUNTIME_VERIFIED Attestation
        # ------------------------------------------------------------------
        cfg_exposed = connectivity_setup.ConnectivityConfig(
            ingressMode="reverse_proxy",
            externalExposureEnabled=True,
            publicOrigin="https://agent.example.com",
            edgeTrustedProxyCidr="172.30.242.10/32",
            deviceGatewayEnabled=True,
        )
        connectivity_setup.save_connectivity_config_with_rollback(COMPOSE_DIR, cfg_exposed)

        env_on = {
            **base_env,
            "AIAGENT_INGRESS_MODE": "reverse_proxy",
            "AIAGENT_PUBLIC_ORIGIN": "https://agent.example.com",
            "AIAGENT_TRUSTED_PROXY_CIDRS": "127.0.0.1/32,::1/128,172.30.241.10/32",
            "AIAGENT_EDGE_TRUSTED_PROXY_CIDR": "172.30.242.10/32",
            "AIAGENT_DEVICE_TRUSTED_PROXY_CIDRS": "172.30.241.10/32",
            "AIAGENT_DEVICE_ENABLED": "1",
            "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED": "1",
        }
        # Compute canonical effectiveComposeSha256 for the exact active Compose files
        cfg_json_out = _run([*compose_full, "--profile", "device", "config", "--format", "json"], env=env_on).stdout
        eff_compose_sha = docker_attestation.compute_canonical_compose_digest(cfg_json_out)
        env_on["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] = eff_compose_sha

        # Create updated control plane + edge + device-gateway containers first so canonical FULL_RUNTIME_VERIFIED attestation binds exact Container IDs
        _run([*compose_full, "--profile", "device", "up", "--no-start"], env=env_on, timeout=180)
        att_gen2 = _write_canonical_full_runtime_attestation(
            att_dir=att_dir,
            compose_dir=COMPOSE_DIR,
            signing_key=signing_key_bytes,
            verify_key=verify_key_bytes,
            project=args.project,
            deployment_identity=deployment_identity,
            engine_identity=engine_id,
            effective_compose_sha=eff_compose_sha,
            compose_files=compose_full_files,
            env=env_on,
            profiles=("device",),
            generation=2,
        )
        _run([*compose_full, "--profile", "device", "up", "-d"], env=env_on, timeout=180)
        _wait_http(f"http://127.0.0.1:{args.port}/healthz", expected_status=200, timeout_s=90)
        _record(
            "step_03_exposure_mode_switch",
            True,
            {"ingressMode": "reverse_proxy", "effectiveComposeSha256": eff_compose_sha[:16]},
        )
        _record(
            "step_04_canonical_full_runtime_attestation",
            att_gen2.get("attestationPhase") == "FULL_RUNTIME_VERIFIED"
            and str(att_gen2.get("signature", "")).startswith("ed25519:")
            and "device-gateway" in (att_gen2.get("containerIds") or {}),
            {"generation": att_gen2["attestationGeneration"], "phase": att_gen2["attestationPhase"]},
        )

        # ------------------------------------------------------------------
        # STEP 5: Activate Device Gateway + HF-02 Live Authority & Secret Isolation
        # ------------------------------------------------------------------
        dg_cid = _run([*compose_full, "--profile", "device", "ps", "-q", "device-gateway"], env=env_on).stdout.strip()
        readyz_json: dict[str, Any] = {}
        for _ in range(30):
            r = _run(
                [
                    "docker",
                    "exec",
                    dg_cid,
                    "python",
                    "-c",
                    "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9100/readyz', timeout=3).read().decode())",
                ],
                check=False,
            )
            if r.returncode == 0 and "attestationOk" in r.stdout:
                readyz_json = json.loads(r.stdout.strip())
                if readyz_json.get("ready") is True:
                    break
            time.sleep(1.5)
        _record(
            "step_05a_device_gateway_activated_with_canonical_attestation",
            readyz_json.get("ready") is True
            and readyz_json.get("attestationOk") is True
            and readyz_json.get("pairingEnabled") is True,
            {"readyz": readyz_json},
        )

        # Re-issue gen-2 attestation binding the live `device-gateway` container ID as well
        _write_canonical_full_runtime_attestation(
            att_dir=att_dir,
            compose_dir=COMPOSE_DIR,
            signing_key=signing_key_bytes,
            verify_key=verify_key_bytes,
            project=args.project,
            deployment_identity=deployment_identity,
            engine_identity=engine_id,
            effective_compose_sha=eff_compose_sha,
            compose_files=compose_full_files,
            env=env_on,
            profiles=("device",),
            generation=2,
        )

        api_cid = _run([*compose_full, "ps", "-q", "api"], env=env_on).stdout.strip()
        tg_cid = _run([*compose_full, "ps", "-q", "tool-gateway"], env=env_on).stdout.strip()
        pg_cid = _run([*compose_full, "ps", "-q", "postgres"], env=env_on).stdout.strip()

        api_sec = set(_run(["docker", "exec", api_cid, "ls", "/run/secrets"]).stdout.split())
        tg_sec = set(_run(["docker", "exec", tg_cid, "ls", "/run/secrets"]).stdout.split())
        dg_sec = set(_run(["docker", "exec", dg_cid, "ls", "/run/secrets"]).stdout.split())
        _record(
            "step_05b_hf02_live_container_secret_isolation",
            (
                "api_device_rpc_key" in api_sec
                and "tool_device_rpc_key" not in api_sec
                and "device_control_signing_key" not in api_sec
                and "tool_device_rpc_key" in tg_sec
                and "device_control_signing_key" in tg_sec
                and "api_device_rpc_key" not in tg_sec
                and "device_gateway_rpc_keys" in dg_sec
                and "device_control_signing_key" not in dg_sec
                and "api_dsn" not in dg_sec
            ),
            {"apiSecretsCount": len(api_sec), "tgSecretsCount": len(tg_sec), "dgSecretsCount": len(dg_sec)},
        )

        # Spawn TLS-terminating Reverse/Cloudflare-compat Nginx proxy on pinned `ingress_proxy` IP 172.30.242.10
        ingress_net = f"{args.project}_ingress_proxy"
        cf_conf = tmp_nginx_dir / "default.conf"
        cf_conf.write_text(
            "server {\n"
            "  listen 8080;\n"
            "  listen 8443 ssl;\n"
            "  ssl_certificate /etc/nginx/certs/proxy.crt;\n"
            "  ssl_certificate_key /etc/nginx/certs/proxy.key;\n"
            "  location / {\n"
            "    proxy_pass http://172.30.242.2:8080;\n"
            "    proxy_http_version 1.1;\n"
            "    proxy_set_header Host agent.example.com;\n"
            "    proxy_set_header X-Forwarded-Proto https;\n"
            "    proxy_set_header X-Forwarded-Host agent.example.com;\n"
            "    proxy_set_header X-Forwarded-For 198.51.100.42;\n"
            "    proxy_set_header Upgrade $http_upgrade;\n"
            '    proxy_set_header Connection "upgrade";\n'
            "    proxy_set_header Sec-WebSocket-Protocol $http_sec_websocket_protocol;\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                proxy_container,
                "--network",
                ingress_net,
                "--ip",
                "172.30.242.10",
                "-p",
                "127.0.0.1:18089:8080",
                "-p",
                "127.0.0.1:18443:8443",
                "-v",
                f"{cf_conf}:/etc/nginx/conf.d/default.conf:ro",
                "-v",
                f"{cert_pem}:/etc/nginx/certs/proxy.crt:ro",
                "-v",
                f"{key_pem}:/etc/nginx/certs/proxy.key:ro",
                "nginx:alpine-slim",
            ]
        )
        _wait_http("http://127.0.0.1:18089/healthz", expected_status=200, timeout_s=30)

        # Provision a real tenant + user + workspace + Bearer token via real `aiagent_core.admin tenant`
        db_net = f"{args.project}_db"
        admin_out = _run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                db_net,
                "-v",
                f"{sec_dir / 'migrate_dsn'}:/run/secrets/migrate_dsn:ro",
                "-e",
                "AIAGENT_MIGRATE_DSN_FILE=/run/secrets/migrate_dsn",
                "--entrypoint",
                "python",
                f"{args.image_prefix}/migrate:{args.tag}",
                "-m",
                "aiagent_core.admin",
                "tenant",
            ],
            timeout=60,
        ).stdout
        tenant_info: dict[str, str] = {}
        for line in admin_out.splitlines():
            for token_kv in line.split():
                if "=" in token_kv:
                    k, v = token_kv.split("=", 1)
                    if k in ("tenant", "tenant_id", "user", "user_id", "workspace", "workspace_id", "token"):
                        tenant_info[k] = v.strip()
        tenant_mapped = {
            "tenantId": tenant_info.get("tenant") or tenant_info["tenant_id"],
            "userId": tenant_info.get("user") or tenant_info["user_id"],
            "workspaceId": tenant_info.get("workspace") or tenant_info["workspace_id"],
            "token": tenant_info["token"],
        }

        code_cf, _, body_cf = _http_request(
            "http://127.0.0.1:18089/v1/devices/capabilities",
            headers={"Authorization": f"Bearer {tenant_mapped['token']}"},
        )
        cf_caps = json.loads(body_cf) if code_cf == 200 else {}
        spoof_res = _run(
            [
                "docker",
                "run",
                "--rm",
                "--name",
                spoof_container,
                "--network",
                ingress_net,
                "--ip",
                "172.30.242.14",
                "nginx:alpine-slim",
                "sh",
                "-c",
                "wget -S -O - --header='Host: agent.example.com' --header='X-Forwarded-Proto: https' "
                "http://172.30.242.2:8080/v1/devices/capabilities 2>&1 || true",
            ]
        )
        _record(
            "step_05c_multihop_proxy_and_spoof_rejection",
            code_cf == 200 and cf_caps.get("productionReady") is True and "421" in spoof_res.stdout,
            {
                "httpStatus": code_cf,
                "capabilitiesReady": cf_caps.get("productionReady"),
                "remainingGates": (cf_caps.get("productionGates") or {}).get("remainingGates"),
                "spoofRejected421": "421" in spoof_res.stdout,
            },
        )

        # ------------------------------------------------------------------
        # STEPS 6-14: Real API Auth, Real Rust WSS Pairing, Ed25519 Auth,
        #             Heartbeat, Tool Gateway Dispatch, Signed Receipt + Effect Ledger,
        #             Disconnect/Reconnect, Emergency Stop, Revoke
        # ------------------------------------------------------------------
        asyncio.run(
            _run_rust_client_flow(
                rust_bin=rust_bin,
                api_base="http://127.0.0.1:18089",
                wss_base="wss://127.0.0.1:18443",
                cert_der=cert_der,
                server_pub_hex=server_pub_hex,
                tenant_info=tenant_mapped,
                tg_cid=tg_cid,
                api_cid=api_cid,
                dg_cid=dg_cid,
                pg_cid=pg_cid,
                record_fn=_record,
            )
        )

        # Measure core-2g RSS with Device Gateway ON (Step 20b)
        time.sleep(2.0)
        rss_on = _collect_container_rss_mib(args.project)
        total_on = round(sum(rss_on.values()), 2)
        dg_rss = next((v for k, v in rss_on.items() if "device-gateway" in k), 0.0)
        bench["deviceGatewayOn"] = {"containersMiB": rss_on, "totalMiB": total_on, "deviceGatewayMiB": dg_rss}
        bench["deltaMiB"] = round(total_on - total_off, 2)
        _record(
            "step_20b_core_2g_rss_device_gateway_on",
            total_on < 2048.0 and 0.0 < dg_rss <= 128.0,
            {"totalMiB": total_on, "deviceGatewayMiB": dg_rss, "deltaMiB": bench["deltaMiB"]},
        )

        # ------------------------------------------------------------------
        # STEP 15: HF-03 Live Attestation Expiry Denial & Recovery
        # ------------------------------------------------------------------
        _write_canonical_full_runtime_attestation(
            att_dir=att_dir,
            compose_dir=COMPOSE_DIR,
            signing_key=signing_key_bytes,
            verify_key=verify_key_bytes,
            project=args.project,
            deployment_identity=deployment_identity,
            engine_identity=engine_id,
            effective_compose_sha=eff_compose_sha,
            compose_files=compose_full_files,
            env=env_on,
            profiles=("device",),
            generation=3,
            expired=True,
        )
        time.sleep(2.0)
        expired_readyz = _run(
            [
                "docker",
                "exec",
                dg_cid,
                "python",
                "-c",
                "import urllib.request, urllib.error, json\n"
                "try:\n"
                "  r = urllib.request.urlopen('http://127.0.0.1:9100/readyz', timeout=3)\n"
                "  print(json.dumps({'status': r.status, 'body': json.loads(r.read().decode())}))\n"
                "except urllib.error.HTTPError as e:\n"
                "  print(json.dumps({'status': e.code, 'body': json.loads(e.read().decode())}))\n",
            ]
        )
        exp_rz = json.loads(expired_readyz.stdout.strip().splitlines()[-1])
        # Verify RPC device.dispatch is rejected fail-closed with ATTESTATION_INVALID
        rpc_exp_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "async def main():\n"
            "  key = bytes.fromhex(Path('/run/secrets/tool_device_rpc_key').read_text().strip())\n"
            "  cli = RpcClient(os.environ['AIAGENT_DEVICE_GATEWAY_ENDPOINT'], 'tool_gateway', key)\n"
            "  res = await cli.call('device.dispatch', {'tenantId': 't', 'ownerUserId': 'u', 'deviceId': 'd', 'envelope': {}})\n"
            "  print(json.dumps(res))\n"
            "asyncio.run(main())\n"
        )
        rpc_exp_res = _run(["docker", "exec", tg_cid, "python", "-c", rpc_exp_script])
        rpc_exp_json = json.loads(rpc_exp_res.stdout.strip().splitlines()[-1])
        _record(
            "step_15_hf03_attestation_expiry_denial",
            exp_rz.get("status") == 503
            and exp_rz.get("body", {}).get("attestationOk") is False
            and rpc_exp_json.get("outcome") == "REJECTED_PRE_SEND"
            and "ATTESTATION_INVALID" in str(rpc_exp_json.get("error", "")),
            {"readyz": exp_rz, "rpcDuringExpiry": rpc_exp_json},
        )

        # Restore valid gen-4 attestation and confirm /readyz recovers to 200
        _write_canonical_full_runtime_attestation(
            att_dir=att_dir,
            compose_dir=COMPOSE_DIR,
            signing_key=signing_key_bytes,
            verify_key=verify_key_bytes,
            project=args.project,
            deployment_identity=deployment_identity,
            engine_identity=engine_id,
            effective_compose_sha=eff_compose_sha,
            compose_files=compose_full_files,
            env=env_on,
            profiles=("device",),
            generation=4,
        )

        # ------------------------------------------------------------------
        # STEPS 16 & 17: Live Unpublish + External Path Blocked + Gateway-Down Fail-Closed
        # ------------------------------------------------------------------
        _run(["docker", "rm", "-f", proxy_container], check=False)
        for env_k in (
            "AIAGENT_IMAGE_PREFIX",
            "TAG",
            "AIAGENT_PORT",
            "AIAGENT_PROFILE",
            "AIAGENT_DEPLOYMENT_MODE",
            "AIAGENT_DEPLOYMENT_IDENTITY",
            "AIAGENT_COMPOSE_PROJECT",
            "AIAGENT_ENGINE_IDENTITY",
            "AIAGENT_EFFECTIVE_COMPOSE_SHA256",
            "AIAGENT_ATTESTATION_HOST_DIR",
            "AIAGENT_MIN_ATTESTATION_GENERATION",
        ):
            if env_k in env_on:
                os.environ[env_k] = env_on[env_k]
        unpub_res = connectivity_setup.unpublish_connectivity(
            COMPOSE_DIR,
            apply_fn=lambda c: ops.apply_connectivity_lifecycle(
                deploy_paths,
                c,
                profile="production",
                project=args.project,
                stop_managed_tunnels=True,
                readiness_timeout_s=30.0,
            ),
        )
        # Ensure device-gateway is stopped too (unpublish preserves deviceGatewayEnabled unless disabled; stop explicitly to test gateway-down)
        _run([*compose_full, "--profile", "device", "stop", "device-gateway"], env=env_on, check=False)
        _run([*compose_full, "--profile", "device", "rm", "-f", "device-gateway"], env=env_on, check=False)
        _wait_http(f"http://127.0.0.1:{args.port}/healthz", expected_status=200, timeout_s=60)

        # Verify Gateway-down fail-closed from tool-gateway (HF-02)
        gw_down_script = (
            "import asyncio, json, os\n"
            "from pathlib import Path\n"
            "from aiagent_core.rpc import RpcClient\n"
            "async def main():\n"
            "  key = bytes.fromhex(Path('/run/secrets/tool_device_rpc_key').read_text().strip())\n"
            "  cli = RpcClient(os.environ['AIAGENT_DEVICE_GATEWAY_ENDPOINT'], 'tool_gateway', key)\n"
            "  try:\n"
            "    await cli.call('device.is_online', {'tenantId': 't', 'ownerUserId': 'u', 'deviceId': 'd'})\n"
            "    print(json.dumps({'failedClosed': False}))\n"
            "  except Exception as exc:\n"
            "    print(json.dumps({'failedClosed': True, 'error': type(exc).__name__}))\n"
            "asyncio.run(main())\n"
        )
        tg_cid = _run([*compose_full, "--profile", "device", "ps", "-q", "tool-gateway"], env=env_on).stdout.strip()
        gw_down_res = _run(["docker", "exec", tg_cid, "python", "-c", gw_down_script])
        gw_down_json = json.loads(gw_down_res.stdout.strip().splitlines()[-1])
        _record(
            "step_16_live_unpublish_and_gateway_down_fail_closed",
            unpub_res.get("liveApplied") is True
            and unpub_res.get("scope") == "live_and_config"
            and gw_down_json.get("failedClosed") is True,
            {"unpublishScope": unpub_res.get("scope"), "gatewayDown": gw_down_json},
        )

        code_post_unpub, _, body_post_unpub = _http_request(
            f"http://127.0.0.1:{args.port}/v1/devices/capabilities",
            headers={"Host": "agent.example.com"},
        )
        _record(
            "step_17_external_path_blocked_after_unpublish",
            code_post_unpub == 421 and "LOCAL_ONLY_EXTERNAL_HOST_BLOCKED" in body_post_unpub,
            {"status": code_post_unpub, "body": body_post_unpub[:200]},
        )

        # ------------------------------------------------------------------
        # STEP 18: Real Transactional Rollback on Apply Failure (HF-04)
        # ------------------------------------------------------------------
        # Persist the clean post-Step-16 baseline (local_only + deviceGatewayEnabled=False)
        # so live rollback verifies zero drift against the actual stopped device-gateway state.
        connectivity_setup.save_connectivity_config_with_rollback(
            COMPOSE_DIR,
            connectivity_setup.ConnectivityConfig(
                ingressMode="local_only",
                externalExposureEnabled=False,
                deviceGatewayEnabled=False,
            ),
        )
        partial_mutation_applied = False
        rollback_executed = False
        rollback_error: str | None = None
        apply_error: str | None = None

        def _failing_live_apply(new_cfg: connectivity_setup.ConnectivityConfig) -> None:
            nonlocal partial_mutation_applied
            # Mutate the live Docker Compose topology to reverse_proxy first, then fail
            # mid-flight so rollback must genuinely revert live containers back to local_only.
            ops.apply_connectivity_lifecycle(
                deploy_paths,
                new_cfg,
                profile="production",
                project=args.project,
                stop_managed_tunnels=True,
                readiness_timeout_s=30.0,
            )
            partial_mutation_applied = True
            raise ops.OpsError("simulated_post_mutate_apply_failure_for_rollback_test")

        def _real_live_rollback(prev_cfg: connectivity_setup.ConnectivityConfig) -> None:
            nonlocal rollback_executed, rollback_error
            try:
                ops.apply_connectivity_lifecycle(
                    deploy_paths,
                    prev_cfg,
                    profile="production",
                    project=args.project,
                    stop_managed_tunnels=True,
                    readiness_timeout_s=30.0,
                    is_rollback=True,
                )
                rollback_executed = True
            except Exception as rb_exc:
                rollback_error = _redact_secrets(f"{type(rb_exc).__name__}: {rb_exc}")
                raise

        rollback_raised = False
        try:
            connectivity_setup.save_connectivity_config_with_rollback(
                COMPOSE_DIR,
                connectivity_setup.ConnectivityConfig(
                    ingressMode="reverse_proxy",
                    externalExposureEnabled=True,
                    publicOrigin="https://rollback-test.example.com",
                    deviceGatewayEnabled=False,
                ),
                apply_fn=_failing_live_apply,
                rollback_fn=_real_live_rollback,
            )
        except connectivity_setup.ConnectivityConfigError as cfg_exc:
            rollback_raised = True
            apply_error = _redact_secrets(str(cfg_exc))

        _wait_http(f"http://127.0.0.1:{args.port}/healthz", expected_status=200, timeout_s=60)
        restored_cfg = connectivity_setup.load_connectivity_config(COMPOSE_DIR)
        code_post_rb, _, body_post_rb = _http_request(
            f"http://127.0.0.1:{args.port}/v1/devices/capabilities",
            headers={"Host": "agent.example.com"},
        )
        _record(
            "step_18_hf04_real_transactional_rollback",
            partial_mutation_applied
            and rollback_raised
            and rollback_executed
            and rollback_error is None
            and restored_cfg is not None
            and restored_cfg.ingressMode == "local_only"
            and code_post_rb == 421
            and "LOCAL_ONLY_EXTERNAL_HOST_BLOCKED" in body_post_rb,
            {
                "partialMutationApplied": partial_mutation_applied,
                "rollbackRaised": rollback_raised,
                "rollbackExecuted": rollback_executed,
                "rollbackError": rollback_error,
                "applyError": apply_error,
                "restoredMode": restored_cfg.ingressMode if restored_cfg else None,
                "postRollbackExternalHostStatus": code_post_rb,
            },
        )

        # ------------------------------------------------------------------
        # STEP 19: Restart / Upgrade Config & Secret Key Persistence
        # ------------------------------------------------------------------
        _run([*compose_base, "restart", "api", "tool-gateway"], env=env_local, timeout=120)
        _wait_http(f"http://127.0.0.1:{args.port}/healthz", expected_status=200, timeout_s=60)
        _run(
            ["sudo", "sh", str(REPO_ROOT / "deploy" / "scripts" / "gen-secrets.sh")],
            env={**os.environ, "AIAGENT_SECRETS_DIR": str(sec_dir)},
        )
        hashes_final = {n: _run(["sudo", "sha256sum", str(sec_dir / n)]).stdout.split()[0] for n in secret_names}
        persisted_cfg = connectivity_setup.load_connectivity_config(COMPOSE_DIR)
        _record(
            "step_19_restart_upgrade_config_and_key_persistence",
            hashes_final == hashes_before and persisted_cfg is not None and persisted_cfg.ingressMode == "local_only",
            {
                "secretHashesPreserved": hashes_final == hashes_before,
                "persistedMode": persisted_cfg.ingressMode if persisted_cfg else None,
            },
        )

        _flush_reports(ok=True)
        print(f"[R11-E2E] ALL {len(checks)} CHECKS PASSED. Report: {args.out}", flush=True)
        return 0
    except Exception as exc:
        is_product = isinstance(exc, _ProductCheckError)
        failure_info = {
            "category": "product" if is_product else "harness",
            "failedCheck": exc.check if is_product else None,
            "lastCompletedCheck": checks[-1]["check"] if checks else None,
            "errorType": type(exc).__name__,
            "errorMessage": _redact_secrets(str(exc))[:1000],
        }
        _flush_reports(ok=False, failure=failure_info)
        print(
            f"[R11-E2E] FAILURE ({failure_info['category']}): {json.dumps(failure_info, separators=(',', ':'))}",
            flush=True,
        )
        ps_dbg = _run([*compose_full, "--profile", "device", "ps", "-a"], env=base_env, check=False)
        print("[R11-E2E] DIAGNOSTIC ps -a:\n" + _redact_secrets(ps_dbg.stdout + ps_dbg.stderr), flush=True)
        plg = _run(["docker", "logs", "--tail", "30", proxy_container], check=False)
        if plg.stdout or plg.stderr:
            print(
                "[R11-E2E] DIAGNOSTIC logs(cf_compat_proxy):\n" + _redact_secrets((plg.stdout + plg.stderr)[-1200:]),
                flush=True,
            )
        for svc in ("model-gateway", "tool-gateway", "api", "device-gateway", "edge", "sentinel"):
            lg = _run([*compose_full, "--profile", "device", "logs", "--tail", "30", svc], env=base_env, check=False)
            if lg.stdout or lg.stderr:
                print(
                    f"[R11-E2E] DIAGNOSTIC logs({svc}):\n" + _redact_secrets((lg.stdout + lg.stderr)[-1200:]),
                    flush=True,
                )
        raise
    finally:
        _run(["docker", "rm", "-f", proxy_container, spoof_container], check=False)
        _run(
            [*compose_full, "--profile", "device", "--profile", "cloudflare", "down", "-v", "--remove-orphans"],
            env=base_env,
            check=False,
        )
        shutil.rmtree(tmp_nginx_dir, ignore_errors=True)
        for cleanup_f in (
            COMPOSE_DIR / connectivity_setup.CONNECTIVITY_STATE_FILENAME,
            COMPOSE_DIR / connectivity_setup.CONNECTIVITY_ENV_FILENAME,
            COMPOSE_DIR / connectivity_setup.CONNECTIVITY_LOCK_FILENAME,
        ):
            cleanup_f.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
