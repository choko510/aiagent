#!/usr/bin/env python3
"""True Docker ASR Product E2E & 768 MiB / 1 vCPU Stress Harness (R12-03 & R12-04).

Boots a real PostgreSQL 16 + ``aiagent/migrate`` + ``aiagent/api`` FastAPI server
(``AIAGENT_PROFILE=production``) connected over an internal Docker network to a
hardened ``aiagent/asr`` worker container constrained to ``--cpus=1 --memory=768m
--memory-swap=768m --read-only --cap-drop=ALL --security-opt=no-new-privileges:true``.

Exercises end-to-end HTTP, SSE, WebSocket, Multimodal/Agent attachment integration,
cross-tenant isolation, worker crash/recovery (``WORKER_RESTARTED``), and 768 MiB /
1 vCPU cgroup memory stress against real ``kanaria-v1.0-int8`` + ``silero-vad-v6.3``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import wave
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import websockets

POSTGRES_IMAGE = "pgvector/pgvector:pg16@sha256:e6d8e5e37ceb25639628e11ca011b90ff6f2b7beb9c2698b2575f3b0038a4c30"
MEMORY_LIMIT_BYTES = 768 * 1024 * 1024


@dataclass
class StepRecord:
    step: int
    name: str
    status: str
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


def _run(
    cmd: list[str],
    *,
    timeout_s: int = 120,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        input=input_text,
        timeout=timeout_s,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout.strip()}\nstderr:\n{proc.stderr.strip()}"
        )
    return proc


def _write_secret(path: Path, content: str | bytes, *, mode: int = 0o444) -> None:
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    path.chmod(mode)


_E2E_DEPLOY_ID = "r12-asr-product-e2e"
_E2E_COMPOSE_PROJECT = "r12-asr-e2e"
_E2E_ENGINE_ID = "docker-ci-engine"
_E2E_COMPOSE_SHA = "1" * 64
_E2E_NET_SHA = "2" * 64


def _generate_signed_attestation(att_dir: Path, secrets_dir: Path) -> None:
    from aiagent_core import docker_attestation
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
    _write_secret(secrets_dir / "attestation_verify_key", pub_pem, mode=0o444)

    now = datetime.now(UTC)
    now_iso = now.isoformat().replace("+00:00", "Z")
    att: dict[str, Any] = {
        "schemaVersion": 1,
        "mode": "docker",
        "verifier": "r12:asr-product-e2e",
        "attestationPhase": docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        "attestationGeneration": 1,
        "deploymentGeneration": 1,
        "deploymentIdentity": _E2E_DEPLOY_ID,
        "composeProject": _E2E_COMPOSE_PROJECT,
        "engineIdentity": _E2E_ENGINE_ID,
        "effectiveComposeSha256": _E2E_COMPOSE_SHA,
        "networkSecurityConfigSha256": _E2E_NET_SHA,
        "containerIds": {"api": "a" * 64, "asr": "b" * 64},
        "imageDigests": {"api": "sha256:" + "c" * 64, "asr": "sha256:" + "d" * 64},
        "containerDigests": {"api": "sha256:" + "c" * 64, "asr": "sha256:" + "d" * 64},
        "issuedAt": now_iso,
        "verifiedAt": now_iso,
        "expiresAt": (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        "revoked": False,
    }
    for key in docker_attestation.REQUIRED_DOCKER_ATTESTATION:
        att[key] = True

    signed = docker_attestation.sign_docker_attestation(att, priv_pem)
    iso_path = att_dir / "isolation.json"
    ok, failures = docker_attestation.write_attestation_atomically(iso_path, signed, verify_key=pub_pem)
    if not ok:
        raise RuntimeError(f"Failed to write signed attestation: {failures}")
    iso_path.chmod(0o644)


def _parse_cgroup_events(raw: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def _read_worker_cgroup_memory(docker_bin: str, worker_container: str) -> dict[str, Any]:
    script = (
        "import json; from pathlib import Path; "
        "cur = int(Path('/sys/fs/cgroup/memory.current').read_text().strip()); "
        "peak_p = Path('/sys/fs/cgroup/memory.peak'); "
        "peak = int(peak_p.read_text().strip()) if peak_p.is_file() else cur; "
        "ev_p = Path('/sys/fs/cgroup/memory.events'); "
        "ev = ev_p.read_text() if ev_p.is_file() else ''; "
        "print(json.dumps({'current': cur, 'peak': peak, 'events_raw': ev}))"
    )
    proc = _run([docker_bin, "exec", worker_container, "python", "-c", script], timeout_s=30)
    data = json.loads(proc.stdout.strip())
    events = _parse_cgroup_events(str(data.get("events_raw", "")))
    cur = int(data["current"])
    peak = int(data["peak"])
    return {
        "memoryCurrentBytes": cur,
        "memoryCurrentMiB": round(cur / (1024 * 1024), 2),
        "memoryPeakBytes": peak,
        "memoryPeakMiB": round(peak / (1024 * 1024), 2),
        "memoryLimitBytes": MEMORY_LIMIT_BYTES,
        "memoryEvents": {
            "oom": events.get("oom", 0),
            "oom_kill": events.get("oom_kill", 0),
            "high": events.get("high", 0),
            "max": events.get("max", 0),
        },
    }


def _extract_pcm16_16k(wav_path: Path) -> bytes:
    with wave.open(str(wav_path), "rb") as wf:
        if wf.getnchannels() != 1 or wf.getsampwidth() != 2 or wf.getframerate() != 16000:
            raise RuntimeError(
                f"Expected 16kHz mono 16-bit WAV for {wav_path}, got "
                f"ch={wf.getnchannels()} sw={wf.getsampwidth()} sr={wf.getframerate()}"
            )
        return wf.readframes(wf.getnframes())


class DockerAsrProductE2ERunner:
    def __init__(
        self,
        *,
        image_prefix: str,
        tag: str,
        model_cache_dir: Path,
        port: int,
        long_audio_seconds: int,
        keep_containers: bool,
        docker_bin: str = "docker",
    ) -> None:
        self.image_prefix = image_prefix.rstrip("/")
        self.tag = tag
        self.model_cache_dir = model_cache_dir
        self.port = port
        self.long_audio_seconds = long_audio_seconds
        self.keep_containers = keep_containers
        self.docker_bin = docker_bin

        self.run_id = secrets.token_hex(4)
        self.network_name = f"asr-prod-e2e-net-{self.run_id}"
        self.pg_container = f"asr-e2e-pg-{self.run_id}"
        self.worker_container = f"asr-e2e-worker-{self.run_id}"
        self.api_container = f"asr-e2e-api-{self.run_id}"
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.ws_url = f"ws://127.0.0.1:{self.port}"

        self.workdir: Path | None = None
        self.secrets_dir: Path | None = None
        self.att_dir: Path | None = None
        self.fixtures_dir: Path | None = None
        self.asr_state_dir: Path | None = None

        self.token_a: str = ""
        self.token_b: str = ""
        self.tenant_a_job_id: str = ""
        self.tenant_a_artifact_id: str = ""
        self.steps: list[StepRecord] = []

    def _img(self, svc: str) -> str:
        return f"{self.image_prefix}/{svc}:{self.tag}"

    def _headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def _record_step(self, step: int, name: str, fn: Any) -> dict[str, Any]:
        t0 = time.monotonic()
        print(f"[r12-e2e] Step {step:02d}: {name} ...", flush=True)
        try:
            evidence = fn()
            dur = time.monotonic() - t0
            self.steps.append(StepRecord(step, name, "PASS", dur, evidence))
            print(f"[r12-e2e] Step {step:02d}: PASS ({dur:.2f}s)", flush=True)
            return evidence
        except Exception as exc:
            dur = time.monotonic() - t0
            self.steps.append(StepRecord(step, name, "FAIL", dur, {"error": str(exc)}))
            print(f"[r12-e2e] Step {step:02d}: FAIL ({dur:.2f}s): {exc}", file=sys.stderr, flush=True)
            raise

    def _wait_worker_healthy(self, timeout_s: int = 60) -> None:
        deadline = time.monotonic() + timeout_s
        last_status = "unknown"
        while time.monotonic() < deadline:
            proc = _run(
                [self.docker_bin, "inspect", "-f", "{{.State.Health.Status}}", self.worker_container],
                check=False,
                timeout_s=15,
            )
            last_status = proc.stdout.strip() if proc.returncode == 0 else "missing"
            if last_status == "healthy":
                return
            time.sleep(1.5)
        logs = _run([self.docker_bin, "logs", "--tail", "40", self.worker_container], check=False)
        raise RuntimeError(
            f"Worker {self.worker_container} did not become healthy (last={last_status}).\n"
            f"Logs:\n{logs.stdout}\n{logs.stderr}"
        )

    def _wait_api_ready(self, timeout_s: int = 60) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        last_err = ""
        with httpx.Client(timeout=5.0) as client:
            while time.monotonic() < deadline:
                try:
                    hz = client.get(f"{self.base_url}/healthz")
                    if hz.status_code == 200:
                        asr_h = client.get(f"{self.base_url}/v1/asr/health", headers=self._headers(self.token_a))
                        if asr_h.status_code == 200 and asr_h.json().get("status") == "ready":
                            return asr_h.json()
                        last_err = f"asr/health={asr_h.status_code} {asr_h.text[:200]}"
                    else:
                        last_err = f"healthz={hz.status_code}"
                except Exception as exc:
                    last_err = str(exc)
                time.sleep(1.5)
        logs = _run([self.docker_bin, "logs", "--tail", "60", self.api_container], check=False)
        raise RuntimeError(
            f"API {self.api_container} did not become ready ({last_err}).\nLogs:\n{logs.stdout}\n{logs.stderr}"
        )

    def step_01_verify_images_and_api_isolation(self) -> dict[str, Any]:
        for svc in ("all", "asr"):
            _run([self.docker_bin, "image", "inspect", self._img(svc)], timeout_s=30)
        _run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "python",
                self._img("all"),
                "-c",
                "import importlib.util, sys; "
                "assert 'onnxruntime' not in sys.modules and importlib.util.find_spec('onnxruntime') is None",
            ],
            timeout_s=30,
        )
        return {
            "images": [self._img("all"), self._img("asr")],
            "apiOnnxruntimeAbsent": True,
        }

    def step_02_prepare_secrets_models_and_fixtures(self) -> dict[str, Any]:
        self.workdir = Path(tempfile.mkdtemp(prefix="kanaria-r12-e2e-"))
        self.workdir.chmod(0o755)
        self.secrets_dir = self.workdir / "secrets"
        self.att_dir = self.workdir / "attestation"
        self.fixtures_dir = self.workdir / "fixtures"
        self.asr_state_dir = self.workdir / "asr-state"
        for d in (self.secrets_dir, self.att_dir, self.fixtures_dir, self.asr_state_dir):
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o755)
        self.fixtures_dir.chmod(0o777)
        _run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "-u",
                "0",
                "-v",
                f"{self.asr_state_dir}:/var/lib/aiagent/asr-state:rw",
                "--entrypoint",
                "chown",
                self._img("asr"),
                "-R",
                "10001:10001",
                "/var/lib/aiagent/asr-state",
            ],
            timeout_s=30,
        )

        pg_pw = secrets.token_hex(24)
        api_db_pw = secrets.token_hex(24)
        asr_rpc_key = secrets.token_hex(32)
        mmi_key = secrets.token_hex(32)

        _write_secret(self.secrets_dir / "pg_superuser_password", pg_pw)
        _write_secret(
            self.secrets_dir / "migrate_dsn",
            f"postgresql://postgres:{pg_pw}@{self.pg_container}:5432/aiagent",
        )
        _write_secret(
            self.secrets_dir / "api_dsn",
            f"postgresql://aiagent_login_api:{api_db_pw}@{self.pg_container}:5432/aiagent",
        )
        _write_secret(
            self.secrets_dir / "login_passwords.env",
            f"AIAGENT_LOGIN_API_PASSWORD={api_db_pw}\n",
        )
        _write_secret(self.secrets_dir / "api_asr_rpc_key", asr_rpc_key)
        _write_secret(self.secrets_dir / "asr_worker_rpc_keys", f"api={asr_rpc_key}")
        _write_secret(
            self.secrets_dir / "mmi_artifact_keys",
            json.dumps({"active": "mmi-1", "keys": {"mmi-1": mmi_key}}),
        )
        _write_secret(
            self.secrets_dir / "browser_storage_keys",
            json.dumps({"active": "v1", "keys": {"v1": secrets.token_hex(32)}}),
        )
        _generate_signed_attestation(self.att_dir, self.secrets_dir)

        # Ensure SHA-256 verified models in model_cache_dir using aiagent/asr image
        self.model_cache_dir.mkdir(parents=True, exist_ok=True)
        _run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "-v",
                f"{self.model_cache_dir}:/var/lib/aiagent/asr-models:rw",
                "--entrypoint",
                "python",
                self._img("asr"),
                "-c",
                "\n".join(
                    [
                        "from pathlib import Path",
                        "from aiagent_multimodal.asr.model_manager import AsrModelManager",
                        "mgr = AsrModelManager(Path('/var/lib/aiagent/asr-models'), offline_mode=False)",
                        "for mid in ('kanaria-v1.0-int8', 'silero-vad-v6.3'):",
                        "    mgr.ensure_model(mid)",
                        "    v = mgr.verify_model(mid, check_hashes=True)",
                        "    assert v.is_valid, f'{mid} invalid: {v}'",
                    ]
                ),
            ],
            timeout_s=600,
        )

        # Synthesize Japanese speech WAV fixture (16kHz mono PCM) + MP4 audio/silent + stress WAVs
        raw_ja_wav = self.fixtures_dir / "raw_ja.wav"
        sample_ja_wav = self.fixtures_dir / "sample_ja.wav"
        if shutil.which("espeak-ng"):
            _run(
                [
                    "espeak-ng",
                    "-v",
                    "ja",
                    "-s",
                    "130",
                    "-w",
                    str(raw_ja_wav),
                    "こんにちは、カナリア音声認識のテストです。",
                ],
                timeout_s=30,
            )
            speech_source = "espeak-ng"
        else:
            raise RuntimeError("espeak-ng is required on the CI host to synthesize Japanese speech WAV fixture")

        # Normalize to 16 kHz mono PCM + generate video & long stress fixtures via ffmpeg inside asr image
        _run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "--network",
                "none",
                "-v",
                f"{self.fixtures_dir}:/fixtures:rw",
                "--entrypoint",
                "sh",
                self._img("asr"),
                "-c",
                (
                    "set -eu; "
                    "ffmpeg -y -i /fixtures/raw_ja.wav -ar 16000 -ac 1 -c:a pcm_s16le /fixtures/sample_ja.wav; "
                    "ffmpeg -y -f lavfi -i color=c=black:s=160x120:d=3 -i /fixtures/sample_ja.wav "
                    "  -c:v mpeg4 -c:a aac -shortest /fixtures/sample_ja_video.mp4; "
                    "ffmpeg -y -f lavfi -i color=c=blue:s=160x120:d=2 -an -c:v mpeg4 /fixtures/sample_silent_video.mp4; "
                    "ffmpeg -y -stream_loop 18 -i /fixtures/sample_ja.wav -t 45 -ar 16000 -ac 1 -c:a pcm_s16le "
                    "  /fixtures/sample_cancel.wav; "
                    f"ffmpeg -y -stream_loop 90 -i /fixtures/sample_ja.wav -t {self.long_audio_seconds} "
                    "  -ar 16000 -ac 1 -c:a pcm_s16le /fixtures/sample_long_stress.wav"
                ),
            ],
            timeout_s=120,
        )
        (self.fixtures_dir / "sample_non_asr.csv").write_text("item,amount\napple,100\n", encoding="utf-8")

        return {
            "speechSource": speech_source,
            "sampleJaBytes": sample_ja_wav.stat().st_size,
            "sampleLongStressSeconds": self.long_audio_seconds,
            "sampleLongStressBytes": (self.fixtures_dir / "sample_long_stress.wav").stat().st_size,
        }

    def step_03_boot_pg_migrate_worker_and_api(self) -> dict[str, Any]:
        assert self.secrets_dir is not None and self.att_dir is not None and self.asr_state_dir is not None

        _run([self.docker_bin, "network", "create", "--internal", self.network_name], timeout_s=30)

        # 1. Start PostgreSQL 16
        _run(
            [
                self.docker_bin,
                "run",
                "-d",
                "--name",
                self.pg_container,
                "--network",
                self.network_name,
                "-v",
                f"{self.secrets_dir / 'pg_superuser_password'}:/run/secrets/pg_superuser_password:ro",
                "-e",
                "POSTGRES_PASSWORD_FILE=/run/secrets/pg_superuser_password",
                "-e",
                "POSTGRES_DB=aiagent",
                POSTGRES_IMAGE,
            ],
            timeout_s=60,
        )

        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            p = _run(
                [self.docker_bin, "exec", self.pg_container, "pg_isready", "-U", "postgres", "-d", "aiagent"],
                check=False,
                timeout_s=10,
            )
            if p.returncode == 0:
                break
            time.sleep(1.0)
        else:
            raise RuntimeError("PostgreSQL did not become ready in time")

        # 2. Run migrations, create per-process login roles, and seed Tenant A + Tenant B
        _run(
            [
                self.docker_bin,
                "run",
                "--rm",
                "--network",
                self.network_name,
                "-v",
                f"{self.secrets_dir / 'migrate_dsn'}:/run/secrets/migrate_dsn:ro",
                "-v",
                f"{self.secrets_dir / 'login_passwords.env'}:/run/secrets/login_passwords:ro",
                "-e",
                "AIAGENT_MIGRATE_DSN_FILE=/run/secrets/migrate_dsn",
                "-e",
                "AIAGENT_LOGIN_PASSWORDS_FILE=/run/secrets/login_passwords",
                "--entrypoint",
                "sh",
                self._img("all"),
                "-c",
                "python -m aiagent_core.migrate up && python -m aiagent_core.admin logins",
            ],
            timeout_s=120,
        )

        def _provision_tenant() -> str:
            proc = _run(
                [
                    self.docker_bin,
                    "run",
                    "--rm",
                    "--network",
                    self.network_name,
                    "-v",
                    f"{self.secrets_dir / 'migrate_dsn'}:/run/secrets/migrate_dsn:ro",
                    "-e",
                    "AIAGENT_MIGRATE_DSN_FILE=/run/secrets/migrate_dsn",
                    "--entrypoint",
                    "python",
                    self._img("all"),
                    "-m",
                    "aiagent_core.admin",
                    "tenant",
                ],
                timeout_s=60,
            )
            for line in proc.stdout.splitlines():
                if line.startswith("token="):
                    return line.split("=", 1)[1].split()[0].strip()
            raise RuntimeError(f"admin tenant did not output token=: {proc.stdout}")

        self.token_a = _provision_tenant()
        self.token_b = _provision_tenant()

        # 3. Start hardened asr-worker constrained strictly to 1 vCPU / 768 MiB RAM (zero swap)
        _run(
            [
                self.docker_bin,
                "run",
                "-d",
                "--name",
                self.worker_container,
                "--network",
                self.network_name,
                "--cpus=1",
                "--memory=768m",
                "--memory-swap=768m",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--tmpfs",
                "/tmp:size=64m,mode=1777",  # noqa: S108
                "--tmpfs",
                "/var/lib/aiagent/asr-spool:size=128m,mode=0750,uid=10001,gid=10001",
                "-v",
                f"{self.model_cache_dir}:/var/lib/aiagent/asr-models:ro",
                "-v",
                f"{self.asr_state_dir}:/var/lib/aiagent/asr-state:rw",
                "-v",
                f"{self.secrets_dir / 'asr_worker_rpc_keys'}:/run/secrets/asr_worker_rpc_keys:ro",
                "-e",
                "AIAGENT_PROFILE=production",
                "-e",
                "AIAGENT_DEPLOYMENT_MODE=docker",
                "-e",
                "AIAGENT_ASR_ENABLED=1",
                "-e",
                "AIAGENT_ASR_OFFLINE_MODE=1",
                "-e",
                "AIAGENT_ASR_PRESET=low_resource",
                "-e",
                "AIAGENT_ASR_ENCODER_THREADS=1",
                "-e",
                "AIAGENT_ASR_MAX_CONCURRENCY=1",
                "-e",
                "AIAGENT_ASR_MAX_INPUT_BYTES=67108864",
                "-e",
                "AIAGENT_ASR_WORKER_RPC_KEYS_FILE=/run/secrets/asr_worker_rpc_keys",
                "-e",
                "AIAGENT_ASR_CONFIG_STATE_PATH=/var/lib/aiagent/asr-state/runtime-config.json",
                "-e",
                "AIAGENT_ASR_JOB_JOURNAL_PATH=/var/lib/aiagent/asr-state/asr-job-journal.json",
                self._img("asr"),
            ],
            timeout_s=60,
        )
        self._wait_worker_healthy()

        # 4. Start hardened aiagent/api in AIAGENT_PROFILE=production
        _run(
            [
                self.docker_bin,
                "run",
                "-d",
                "--name",
                self.api_container,
                "-p",
                f"127.0.0.1:{self.port}:8080",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--tmpfs",
                "/tmp:size=64m,mode=1777",  # noqa: S108
                "--tmpfs",
                "/var/lib/aiagent/mmi-blobs:size=128m,mode=0700,uid=10001,gid=10001",
                "-v",
                f"{self.att_dir}:/run/aiagent/attestation:ro",
                "-v",
                f"{self.secrets_dir / 'attestation_verify_key'}:/run/secrets/attestation_verify_key:ro",
                "-v",
                f"{self.secrets_dir / 'api_dsn'}:/run/secrets/api_dsn:ro",
                "-v",
                f"{self.secrets_dir / 'api_asr_rpc_key'}:/run/secrets/api_asr_rpc_key:ro",
                "-v",
                f"{self.secrets_dir / 'mmi_artifact_keys'}:/run/secrets/mmi_artifact_keys:ro",
                "-v",
                f"{self.secrets_dir / 'browser_storage_keys'}:/run/secrets/browser_storage_keys:ro",
                "-e",
                "AIAGENT_PROFILE=production",
                "-e",
                "AIAGENT_DEPLOYMENT_MODE=docker",
                "-e",
                "AIAGENT_ATTESTATION_DIR=/run/aiagent/attestation",
                "-e",
                "AIAGENT_ATTESTATION_VERIFY_KEY_FILE=/run/secrets/attestation_verify_key",
                "-e",
                f"AIAGENT_DEPLOYMENT_IDENTITY={_E2E_DEPLOY_ID}",
                "-e",
                f"AIAGENT_COMPOSE_PROJECT={_E2E_COMPOSE_PROJECT}",
                "-e",
                f"AIAGENT_ENGINE_IDENTITY={_E2E_ENGINE_ID}",
                "-e",
                f"AIAGENT_EFFECTIVE_COMPOSE_SHA256={_E2E_COMPOSE_SHA}",
                "-e",
                "AIAGENT_API_DSN_FILE=/run/secrets/api_dsn",
                "-e",
                "AIAGENT_API_HOST=0.0.0.0",
                "-e",
                "AIAGENT_API_PORT=8080",
                "-e",
                "AIAGENT_ASR_ENABLED=1",
                "-e",
                "AIAGENT_ASR_EXECUTION_MODE=worker",
                "-e",
                f"AIAGENT_ASR_WORKER_ENDPOINT=tcp:{self.worker_container}:9110",
                "-e",
                "AIAGENT_ASR_OFFLINE_MODE=1",
                "-e",
                "AIAGENT_API_ASR_RPC_KEY_FILE=/run/secrets/api_asr_rpc_key",
                "-e",
                "AIAGENT_MMI_ARTIFACT_KEYS_FILE=/run/secrets/mmi_artifact_keys",
                "-e",
                "AIAGENT_BROWSER_STORAGE_KEYS_FILE=/run/secrets/browser_storage_keys",
                "-e",
                "AIAGENT_MMI_BLOB_ROOT=/var/lib/aiagent/mmi-blobs",
                self._img("all"),
                "python",
                "-m",
                "aiagent_api.app",
            ],
            timeout_s=60,
        )
        _run([self.docker_bin, "network", "connect", self.network_name, self.api_container], timeout_s=30)
        asr_health = self._wait_api_ready()
        return {
            "postgresContainer": self.pg_container,
            "workerContainer": self.worker_container,
            "apiContainer": self.api_container,
            "workerConstraints": {"cpus": 1, "memory": "768m", "memorySwap": "768m", "readOnly": True},
            "asrHealth": asr_health,
        }

    def step_04_direct_rpc_auth_and_isolation_probe(self) -> dict[str, Any]:
        probe_py = "\n".join(
            [
                "import asyncio",
                "import importlib.util",
                "import os",
                "import sys",
                "from aiagent_core.rpc import RpcClient",
                "from aiagent_domain.rpcwire import RpcAuthError",
                "assert 'onnxruntime' not in sys.modules and importlib.util.find_spec('onnxruntime') is None",
                "ep = os.environ['AIAGENT_ASR_WORKER_ENDPOINT']",
                "bad = RpcClient(ep, 'api', b'\\x00' * 32, timeout_s=10.0)",
                "try:",
                "    asyncio.run(bad.call('asr.health', {}))",
                "    raise AssertionError('unauthenticated RPC succeeded')",
                "except RpcAuthError:",
                "    print('AUTH_REJECTED_OK')",
            ]
        )
        proc = _run([self.docker_bin, "exec", self.api_container, "python", "-c", probe_py], timeout_s=30)
        if "AUTH_REJECTED_OK" not in proc.stdout:
            raise RuntimeError(f"Direct RPC auth rejection failed: {proc.stdout} {proc.stderr}")
        return {"unauthenticatedRpcRejected": True, "apiContainerOnnxruntimeAbsent": True}

    def step_05_authenticated_audio_and_video_uploads(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        wav_bytes = (self.fixtures_dir / "sample_ja.wav").read_bytes()
        vid_bytes = (self.fixtures_dir / "sample_ja_video.mp4").read_bytes()
        silent_bytes = (self.fixtures_dir / "sample_silent_video.mp4").read_bytes()

        with httpx.Client(timeout=120.0) as client:
            # Unauthenticated upload must return 401
            unauth = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                files={"file": ("sample_ja.wav", wav_bytes, "audio/wav")},
            )
            if unauth.status_code != 401:
                raise RuntimeError(f"Expected 401 for unauthenticated upload, got {unauth.status_code}")

            # Audio WAV upload
            r_wav = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                headers=self._headers(self.token_a),
                files={"file": ("sample_ja.wav", wav_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if r_wav.status_code != 200:
                raise RuntimeError(f"WAV transcription failed ({r_wav.status_code}): {r_wav.text}")
            wav_res = r_wav.json()
            if wav_res.get("modelId") != "kanaria-v1.0-int8":
                raise RuntimeError(f"Unexpected modelId: {wav_res}")
            if float(wav_res.get("durationSeconds", 0.0)) <= 0.0:
                raise RuntimeError(f"Invalid WAV duration: {wav_res}")
            import re as _re

            wav_text = str(wav_res.get("text") or "")
            if not _re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", wav_text):
                raise RuntimeError(f"Expected Japanese transcription output, got: {wav_res}")

            # Video MP4 with audio track
            r_vid = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                headers=self._headers(self.token_a),
                files={"file": ("sample_ja_video.mp4", vid_bytes, "video/mp4")},
                data={"language": "ja", "is_video": "true"},
            )
            if r_vid.status_code != 200:
                raise RuntimeError(f"Video transcription failed ({r_vid.status_code}): {r_vid.text}")
            vid_res = r_vid.json()
            if vid_res.get("hasAudioTrack") is not True:
                raise RuntimeError(f"Expected hasAudioTrack=True for video with audio: {vid_res}")

            # Silent MP4 video
            r_silent = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                headers=self._headers(self.token_a),
                files={"file": ("sample_silent_video.mp4", silent_bytes, "video/mp4")},
                data={"language": "ja", "is_video": "true"},
            )
            if r_silent.status_code != 200:
                raise RuntimeError(f"Silent video transcription failed ({r_silent.status_code}): {r_silent.text}")
            silent_res = r_silent.json()
            if silent_res.get("hasAudioTrack") is not False:
                raise RuntimeError(f"Expected hasAudioTrack=False for silent video: {silent_res}")

        return {
            "unauthenticatedStatus": unauth.status_code,
            "wavModelId": wav_res.get("modelId"),
            "wavDurationSeconds": wav_res.get("durationSeconds"),
            "wavText": wav_res.get("text", ""),
            "videoHasAudioTrack": vid_res.get("hasAudioTrack"),
            "silentVideoHasAudioTrack": silent_res.get("hasAudioTrack"),
        }

    def step_06_async_job_and_sse_progress(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        wav_bytes = (self.fixtures_dir / "sample_ja.wav").read_bytes()

        with httpx.Client(timeout=120.0) as client:
            sub = client.post(
                f"{self.base_url}/v1/asr/jobs",
                headers=self._headers(self.token_a),
                files={"file": ("sample_ja.wav", wav_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if sub.status_code != 202:
                raise RuntimeError(f"POST /v1/asr/jobs returned {sub.status_code}: {sub.text}")
            job_id = str(sub.json()["jobId"])
            self.tenant_a_job_id = job_id

            events: list[dict[str, Any]] = []
            with client.stream(
                "GET",
                f"{self.base_url}/v1/asr/jobs/{job_id}/events",
                headers=self._headers(self.token_a),
            ) as stream:
                if stream.status_code != 200:
                    raise RuntimeError(f"SSE stream failed ({stream.status_code})")
                for line in stream.iter_lines():
                    if line.startswith("data: "):
                        payload = json.loads(line[6:])
                        events.append(payload)
                        if payload.get("isTerminal") or payload.get("state") in {"completed", "failed", "cancelled"}:
                            break

        if not events:
            raise RuntimeError("SSE stream emitted zero events")
        final_evt = events[-1]
        if final_evt.get("state") != "completed":
            raise RuntimeError(f"Expected terminal completed SSE event, got: {final_evt}")

        has_progress_fields = any(
            any(k in evt for k in ("processedSeconds", "totalAudioSeconds", "processedSegments")) for evt in events
        )
        return {
            "jobId": job_id,
            "sseEventCount": len(events),
            "statesSeen": [evt.get("state") for evt in events],
            "hasProgressFields": has_progress_fields,
            "finalState": final_evt.get("state"),
        }

    def step_07_mid_flight_cancellation(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        long_bytes = (self.fixtures_dir / "sample_cancel.wav").read_bytes()

        with httpx.Client(timeout=120.0) as client:
            sub = client.post(
                f"{self.base_url}/v1/asr/jobs",
                headers=self._headers(self.token_a),
                files={"file": ("sample_cancel.wav", long_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if sub.status_code != 202:
                raise RuntimeError(f"Cancel job submit failed ({sub.status_code}): {sub.text}")
            job_id = str(sub.json()["jobId"])

            cancel_resp = client.post(
                f"{self.base_url}/v1/asr/jobs/{job_id}/cancel",
                headers=self._headers(self.token_a),
            )
            if cancel_resp.status_code != 200:
                raise RuntimeError(f"Cancel request failed ({cancel_resp.status_code}): {cancel_resp.text}")

            deadline = time.monotonic() + 30.0
            final_job: dict[str, Any] = {}
            while time.monotonic() < deadline:
                poll = client.get(
                    f"{self.base_url}/v1/asr/jobs/{job_id}",
                    headers=self._headers(self.token_a),
                )
                if poll.status_code != 200:
                    raise RuntimeError(f"Poll cancelled job failed ({poll.status_code}): {poll.text}")
                final_job = poll.json()
                if final_job.get("state") in {"cancelled", "completed", "failed"}:
                    break
                time.sleep(0.2)

        if final_job.get("state") != "cancelled":
            raise RuntimeError(f"Expected cancelled state, got: {final_job}")
        return {"jobId": job_id, "cancelResponse": cancel_resp.json(), "finalState": final_job.get("state")}

    def step_08_websocket_realtime_streaming(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        pcm_bytes = _extract_pcm16_16k(self.fixtures_dir / "sample_ja.wav")

        with httpx.Client(timeout=30.0) as client:
            t_resp = client.post(
                f"{self.base_url}/v1/asr/realtime/ticket",
                headers=self._headers(self.token_a),
            )
            if t_resp.status_code != 200:
                raise RuntimeError(f"POST /v1/asr/realtime/ticket failed ({t_resp.status_code}): {t_resp.text}")
            ticket = str(t_resp.json()["ticket"])

        async def _stream_ws() -> list[dict[str, Any]]:
            received: list[dict[str, Any]] = []
            uri = f"{self.ws_url}/v1/asr/realtime?language=ja"
            async with websockets.connect(
                uri,
                subprotocols=[f"asr-ticket.{ticket}"],  # type: ignore[list-item]
                open_timeout=15,
                close_timeout=15,
            ) as ws:
                first_raw = await asyncio.wait_for(ws.recv(), timeout=15.0)
                received.append(json.loads(first_raw))

                # Stream 0.5s chunks (16000 bytes at 16kHz 16-bit mono)
                chunk_size = 16000
                for off in range(0, len(pcm_bytes), chunk_size):
                    await ws.send(pcm_bytes[off : off + chunk_size])
                    await asyncio.sleep(0.02)

                await ws.send(json.dumps({"type": "finish"}))
                finish_deadline = time.monotonic() + 30.0
                while time.monotonic() < finish_deadline:
                    remaining = max(1.0, finish_deadline - time.monotonic())
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=min(15.0, remaining))
                    except TimeoutError:
                        break
                    evt = json.loads(raw)
                    received.append(evt)
                    if evt.get("eventKind") in {"utterance_final", "final", "completed", "session_finished", "error"}:
                        if evt.get("eventKind") == "error":
                            raise RuntimeError(f"WebSocket ASR returned error event: {evt}")
                        break
                await ws.send(json.dumps({"type": "close"}))
            return received

        ws_events = asyncio.run(_stream_ws())
        event_kinds = [e.get("eventKind") for e in ws_events]
        terminal_kinds = {"utterance_final", "final", "completed", "session_finished"}
        if not any(kind in terminal_kinds for kind in event_kinds):
            raise RuntimeError(
                f"WebSocket realtime ASR did not emit a terminal/transcription event (expected one of final/completed/session_finished), got: {event_kinds}"
            )
        return {
            "eventCount": len(ws_events),
            "eventKinds": event_kinds,
        }

    def step_09_production_multimodal_and_agent_attachment(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        wav_bytes = (self.fixtures_dir / "sample_ja.wav").read_bytes()
        csv_bytes = (self.fixtures_dir / "sample_non_asr.csv").read_bytes()

        with httpx.Client(timeout=120.0) as client:
            # 1. Upload audio attachment via /v1/multimodal/uploads -> chunks -> complete
            wav_sha = hashlib.sha256(wav_bytes).hexdigest()
            u_resp = client.post(
                f"{self.base_url}/v1/multimodal/uploads",
                headers=self._headers(self.token_a),
                json={
                    "fileName": "sample_ja.wav",
                    "declaredMediaType": "audio/wav",
                    "byteLength": len(wav_bytes),
                    "sha256": wav_sha,
                    "idempotencyKey": f"r12-audio-{self.run_id}",
                },
            )
            if u_resp.status_code != 201:
                raise RuntimeError(f"MMI audio upload begin failed ({u_resp.status_code}): {u_resp.text}")
            upload_id = str(u_resp.json()["uploadId"])

            c_resp = client.put(
                f"{self.base_url}/v1/multimodal/uploads/{upload_id}/chunks/0",
                headers={**self._headers(self.token_a), "X-Chunk-Sha256": wav_sha},
                content=wav_bytes,
            )
            if c_resp.status_code != 200:
                raise RuntimeError(f"MMI audio chunk upload failed ({c_resp.status_code}): {c_resp.text}")

            comp_resp = client.post(
                f"{self.base_url}/v1/multimodal/uploads/{upload_id}/complete",
                headers=self._headers(self.token_a),
            )
            if comp_resp.status_code != 200:
                raise RuntimeError(f"MMI audio upload complete failed ({comp_resp.status_code}): {comp_resp.text}")
            artifact_id = str(comp_resp.json()["artifactId"])
            self.tenant_a_artifact_id = artifact_id

            # 2. Ingest audio artifact via AudioVideoAsrParser -> Worker RPC
            j_resp = client.post(
                f"{self.base_url}/v1/multimodal/artifacts/{artifact_id}/jobs",
                headers=self._headers(self.token_a),
                json={
                    "requestedFields": ["transcript"],
                    "allowLocalOcr": False,
                    "idempotencyKey": f"r12-parse-{self.run_id}",
                },
            )
            if j_resp.status_code != 202:
                raise RuntimeError(f"MMI audio parse job create failed ({j_resp.status_code}): {j_resp.text}")
            mmi_job_id = str(j_resp.json()["jobId"])

            run_resp = client.post(
                f"{self.base_url}/v1/multimodal/jobs/{mmi_job_id}/run",
                headers=self._headers(self.token_a),
            )
            if run_resp.status_code != 200:
                raise RuntimeError(f"MMI audio parse job run failed ({run_resp.status_code}): {run_resp.text}")
            run_data = run_resp.json()
            if run_data.get("status") != "succeeded":
                raise RuntimeError(f"Expected MMI audio parse job status == succeeded, got: {run_data}")

            ctx_resp = client.get(
                f"{self.base_url}/v1/multimodal/artifacts/{artifact_id}/context",
                headers=self._headers(self.token_a),
                params={"q": "", "limit": 8},
            )
            if ctx_resp.status_code != 200:
                raise RuntimeError(f"MMI artifact context retrieval failed ({ctx_resp.status_code}): {ctx_resp.text}")
            ctx_data = ctx_resp.json()
            chunks = ctx_data.get("chunks") or []
            has_transcript_text = any(
                isinstance(ch, dict) and str(ch.get("text") or ch.get("content") or "").strip() for ch in chunks
            )
            if not chunks or not has_transcript_text:
                raise RuntimeError(f"MMI artifact context returned no non-empty transcript chunks: {ctx_data}")

            # 3. Verify valid non-ASR format (.csv) stays rejected in production (HTTP 403 POLICY_DENIED)
            csv_sha = hashlib.sha256(csv_bytes).hexdigest()
            non_asr_rejected_code = ""
            non_asr_status = 0
            u_csv = client.post(
                f"{self.base_url}/v1/multimodal/uploads",
                headers=self._headers(self.token_a),
                json={
                    "fileName": "sample_non_asr.csv",
                    "declaredMediaType": "text/csv",
                    "byteLength": len(csv_bytes),
                    "sha256": csv_sha,
                    "idempotencyKey": f"r12-csv-{self.run_id}",
                },
            )
            if u_csv.status_code != 201:
                non_asr_status = u_csv.status_code
                non_asr_rejected_code = u_csv.text
            else:
                csv_up_id = str(u_csv.json()["uploadId"])
                client.put(
                    f"{self.base_url}/v1/multimodal/uploads/{csv_up_id}/chunks/0",
                    headers={**self._headers(self.token_a), "X-Chunk-Sha256": csv_sha},
                    content=csv_bytes,
                )
                csv_comp = client.post(
                    f"{self.base_url}/v1/multimodal/uploads/{csv_up_id}/complete",
                    headers=self._headers(self.token_a),
                )
                if csv_comp.status_code != 200:
                    non_asr_status = csv_comp.status_code
                    non_asr_rejected_code = csv_comp.text
                else:
                    csv_art_id = str(csv_comp.json()["artifactId"])
                    csv_job = client.post(
                        f"{self.base_url}/v1/multimodal/artifacts/{csv_art_id}/jobs",
                        headers=self._headers(self.token_a),
                        json={
                            "requestedFields": ["amount"],
                            "allowLocalOcr": False,
                            "idempotencyKey": f"r12-csv-parse-{self.run_id}",
                        },
                    )
                    if csv_job.status_code != 202:
                        non_asr_status = csv_job.status_code
                        non_asr_rejected_code = csv_job.text
                    else:
                        csv_run = client.post(
                            f"{self.base_url}/v1/multimodal/jobs/{csv_job.json()['jobId']}/run",
                            headers=self._headers(self.token_a),
                        )
                        non_asr_status = csv_run.status_code
                        non_asr_rejected_code = csv_run.text

            if non_asr_status != 403 or "POLICY_DENIED" not in non_asr_rejected_code:
                raise RuntimeError(
                    f"Expected HTTP 403 POLICY_DENIED for sample_non_asr.csv in production, "
                    f"got HTTP {non_asr_status}: {non_asr_rejected_code}"
                )

        return {
            "audioArtifactId": artifact_id,
            "audioParseJobId": mmi_job_id,
            "audioParseStatus": run_data.get("status"),
            "contextChunkCount": len(chunks),
            "contextKeys": sorted(ctx_data.keys()),
            "nonAsrRejectedStatus": non_asr_status,
            "nonAsrRejectedCode": "POLICY_DENIED",
        }

    def step_10_cross_tenant_access_denial(self) -> dict[str, Any]:
        with httpx.Client(timeout=30.0) as client:
            checks = {
                "asrGetJob": client.get(
                    f"{self.base_url}/v1/asr/jobs/{self.tenant_a_job_id}",
                    headers=self._headers(self.token_b),
                ).status_code,
                "asrJobEvents": client.get(
                    f"{self.base_url}/v1/asr/jobs/{self.tenant_a_job_id}/events",
                    headers=self._headers(self.token_b),
                ).status_code,
                "asrCancelJob": client.post(
                    f"{self.base_url}/v1/asr/jobs/{self.tenant_a_job_id}/cancel",
                    headers=self._headers(self.token_b),
                ).status_code,
                "mmiGetArtifact": client.get(
                    f"{self.base_url}/v1/multimodal/artifacts/{self.tenant_a_artifact_id}",
                    headers=self._headers(self.token_b),
                ).status_code,
                "mmiGetContext": client.get(
                    f"{self.base_url}/v1/multimodal/artifacts/{self.tenant_a_artifact_id}/context",
                    headers=self._headers(self.token_b),
                ).status_code,
            }
        for label, status in checks.items():
            if status not in (403, 404):
                raise RuntimeError(f"Cross-tenant check {label} returned {status}, expected 403 or 404")
        return checks

    def step_11_worker_crash_and_recovery(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        cancel_bytes = (self.fixtures_dir / "sample_cancel.wav").read_bytes()
        wav_bytes = (self.fixtures_dir / "sample_ja.wav").read_bytes()

        with httpx.Client(timeout=120.0) as client:
            sub = client.post(
                f"{self.base_url}/v1/asr/jobs",
                headers=self._headers(self.token_a),
                files={"file": ("sample_cancel.wav", cancel_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if sub.status_code != 202:
                raise RuntimeError(f"Pre-crash job submit failed ({sub.status_code}): {sub.text}")
            crash_job_id = str(sub.json()["jobId"])

            # Kill worker mid-flight
            _run([self.docker_bin, "kill", self.worker_container], timeout_s=30)

            # While worker is down, API must return 503 WORKER_UNAVAILABLE (no in-process fallback)
            down_resp = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                headers=self._headers(self.token_a),
                files={"file": ("sample_ja.wav", wav_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if down_resp.status_code != 503 or "worker_unavailable" not in down_resp.text.lower():
                raise RuntimeError(
                    f"Expected 503 WORKER_UNAVAILABLE while worker is killed, "
                    f"got {down_resp.status_code}: {down_resp.text}"
                )

            # Restart worker and wait until healthy
            _run([self.docker_bin, "start", self.worker_container], timeout_s=30)
            self._wait_worker_healthy()

            # Interrupted job must transition to failed with WORKER_RESTARTED & retryable=True (NOT 404!)
            after_resp = client.get(
                f"{self.base_url}/v1/asr/jobs/{crash_job_id}",
                headers=self._headers(self.token_a),
            )
            if after_resp.status_code != 200:
                raise RuntimeError(
                    f"Interrupted job {crash_job_id} returned HTTP {after_resp.status_code} after worker restart "
                    f"(expected 200 with WORKER_RESTARTED): {after_resp.text}"
                )
            after_job = after_resp.json()
            err = after_job.get("error") or {}
            if (
                after_job.get("state") != "failed"
                or err.get("code") != "WORKER_RESTARTED"
                or err.get("retryable") is not True
            ):
                raise RuntimeError(f"Unexpected post-crash job state: {after_job}")

            # Verify fresh transcription recovers cleanly
            rec_resp = client.post(
                f"{self.base_url}/v1/asr/transcriptions",
                headers=self._headers(self.token_a),
                files={"file": ("sample_ja.wav", wav_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if rec_resp.status_code != 200:
                raise RuntimeError(
                    f"Post-restart recovery transcription failed ({rec_resp.status_code}): {rec_resp.text}"
                )

        return {
            "crashJobId": crash_job_id,
            "whileDownStatus": down_resp.status_code,
            "postCrashJobState": after_job.get("state"),
            "postCrashErrorCode": err.get("code"),
            "postCrashRetryable": err.get("retryable"),
            "recoveryStatus": rec_resp.status_code,
        }

    def step_12_low_memory_768m_1vcpu_stress(self) -> dict[str, Any]:
        assert self.fixtures_dir is not None
        long_bytes = (self.fixtures_dir / "sample_long_stress.wav").read_bytes()
        wav_bytes = (self.fixtures_dir / "sample_ja.wav").read_bytes()

        with httpx.Client(timeout=300.0) as client:
            # Submit long-form audio (180s) + concurrent short jobs to exercise admission & queueing
            long_sub = client.post(
                f"{self.base_url}/v1/asr/jobs",
                headers=self._headers(self.token_a),
                files={"file": ("sample_long_stress.wav", long_bytes, "audio/wav")},
                data={"language": "ja"},
            )
            if long_sub.status_code != 202:
                raise RuntimeError(f"Long-form stress job submit failed ({long_sub.status_code}): {long_sub.text}")
            long_job_id = str(long_sub.json()["jobId"])

            burst_statuses: list[int] = []
            burst_job_ids: list[str] = []
            for idx in range(2):
                r = client.post(
                    f"{self.base_url}/v1/asr/jobs",
                    headers=self._headers(self.token_a),
                    files={"file": (f"burst_{idx}.wav", wav_bytes, "audio/wav")},
                    data={"language": "ja"},
                )
                burst_statuses.append(r.status_code)
                if r.status_code == 202:
                    burst_job_ids.append(str(r.json()["jobId"]))

            # Wait for long-form stress job and any accepted burst jobs to complete
            for jid in [long_job_id, *burst_job_ids]:
                deadline = time.monotonic() + 240.0
                while time.monotonic() < deadline:
                    poll = client.get(
                        f"{self.base_url}/v1/asr/jobs/{jid}",
                        headers=self._headers(self.token_a),
                    )
                    if poll.status_code != 200:
                        raise RuntimeError(f"Stress job {jid} poll failed ({poll.status_code}): {poll.text}")
                    body = poll.json()
                    if body.get("state") == "completed":
                        break
                    if body.get("state") in {"failed", "cancelled"}:
                        raise RuntimeError(f"Stress job {jid} ended in {body.get('state')}: {body}")
                    time.sleep(0.5)
                else:
                    raise RuntimeError(f"Stress job {jid} timed out")

        mem = _read_worker_cgroup_memory(self.docker_bin, self.worker_container)
        ev = mem["memoryEvents"]
        if ev["oom"] != 0 or ev["oom_kill"] != 0:
            raise RuntimeError(f"Worker hit OOM under 768 MiB / 1 vCPU stress: {mem}")
        if mem["memoryPeakBytes"] > MEMORY_LIMIT_BYTES:
            raise RuntimeError(f"Worker memory peak exceeded 768 MiB: {mem}")

        return {
            "longJobId": long_job_id,
            "longAudioSeconds": self.long_audio_seconds,
            "burstStatuses": burst_statuses,
            **mem,
        }

    def cleanup(self) -> None:
        if self.keep_containers:
            print(
                f"[r12-e2e] --keep-containers set; preserving {self.api_container}, {self.worker_container}, {self.pg_container}"
            )
            return
        for name in (self.api_container, self.worker_container, self.pg_container):
            _run([self.docker_bin, "rm", "-f", name], check=False, timeout_s=30)
        _run([self.docker_bin, "network", "rm", self.network_name], check=False, timeout_s=30)
        if self.workdir is not None and self.workdir.exists():
            shutil.rmtree(self.workdir, ignore_errors=True)

    def run(self) -> dict[str, Any]:
        started = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        overall = "PASS"
        try:
            self._record_step(1, "verify_images_and_api_isolation", self.step_01_verify_images_and_api_isolation)
            self._record_step(
                2, "prepare_secrets_models_and_fixtures", self.step_02_prepare_secrets_models_and_fixtures
            )
            self._record_step(3, "boot_pg_migrate_worker_and_api", self.step_03_boot_pg_migrate_worker_and_api)
            self._record_step(
                4, "direct_rpc_auth_and_isolation_probe", self.step_04_direct_rpc_auth_and_isolation_probe
            )
            self._record_step(
                5, "authenticated_audio_and_video_uploads", self.step_05_authenticated_audio_and_video_uploads
            )
            self._record_step(6, "async_job_and_sse_progress", self.step_06_async_job_and_sse_progress)
            self._record_step(7, "mid_flight_cancellation", self.step_07_mid_flight_cancellation)
            self._record_step(8, "websocket_realtime_streaming", self.step_08_websocket_realtime_streaming)
            self._record_step(
                9,
                "production_multimodal_and_agent_attachment",
                self.step_09_production_multimodal_and_agent_attachment,
            )
            self._record_step(10, "cross_tenant_access_denial", self.step_10_cross_tenant_access_denial)
            self._record_step(11, "worker_crash_and_recovery", self.step_11_worker_crash_and_recovery)
            self._record_step(12, "low_memory_768m_1vcpu_stress", self.step_12_low_memory_768m_1vcpu_stress)
        except Exception:
            overall = "FAIL"
            raise
        finally:
            self.cleanup()
        return {
            "campaign": "R12-03/R12-04",
            "status": overall,
            "startedAt": started,
            "finishedAt": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "imagePrefix": self.image_prefix,
            "tag": self.tag,
            "steps": [s.to_dict() for s in self.steps],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="R12 True Docker ASR Product E2E & 768 MiB / 1 vCPU Stress Harness")
    parser.add_argument("--image-prefix", default=os.environ.get("AIAGENT_IMAGE_PREFIX", "aiagent"))
    parser.add_argument("--tag", default=os.environ.get("TAG", "ci"))
    parser.add_argument("--model-cache-dir", default="/tmp/asr-model-cache")  # noqa: S108
    parser.add_argument("--port", type=int, default=18090)
    parser.add_argument("--long-audio-seconds", type=int, default=180)
    parser.add_argument("--out", default="/tmp/r12-docker-asr-product-e2e.json")  # noqa: S108
    parser.add_argument("--keep-containers", action="store_true")
    args = parser.parse_args(argv)

    runner = DockerAsrProductE2ERunner(
        image_prefix=args.image_prefix,
        tag=args.tag,
        model_cache_dir=Path(args.model_cache_dir),
        port=args.port,
        long_audio_seconds=args.long_audio_seconds,
        keep_containers=args.keep_containers,
    )
    out_path = Path(args.out)
    try:
        report = runner.run()
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 0
    except Exception as exc:
        failure_report = {
            "campaign": "R12-03/R12-04",
            "status": "FAIL",
            "error": str(exc),
            "steps": [s.to_dict() for s in runner.steps],
        }
        out_path.write_text(json.dumps(failure_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
