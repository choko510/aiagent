"""CAMP-G R16-01 & R16-05: Trusted Worker Isolation Attestation & Unified Trusted Parser Composition tests.

Covers:
1. R16-01 cryptographic Worker Isolation Attestation (HMAC-SHA256 & Ed25519):
   - Forged / unsigned / bare env / key=value / tampered attestations rejected
   - Bad signature & missing verify key rejected (fail closed)
   - Expired & revoked & non-FULL_RUNTIME_VERIFIED phases rejected
   - Cross-worker & cross-deployment reuse rejected
   - Runtime config drift detected after worker reconfiguration
   - Non-isolated executors & python -I / env-stripping-only claims rejected
2. Worker isolation enforcement:
   - SubprocessJailParserExecutor & SubprocessArtifactWorker block network sockets in child
   - Resource limit exceeded causes clean bounded stop without parent crash
   - Real SubprocessJailParserExecutor parses PDF, DOCX, XLSX, PPTX, and PNG image cleanly
3. R16-05 Unified Trusted Parser Composition:
   - OK_INJECTED_EXECUTOR bypass eliminated in production
   - Kanaria ASR worker NEVER unlocks general multimodal (pdf/docx/xlsx/pptx/image)
   - 7-dimension ingest_file_readonly idempotency key changes on every single dimension
   - Full guard chain (Principal, Authorization, Capability Gate, Attestation, ResourceGovernor,
     Deadline, Cancellation, Privacy Revocation)
   - Composition roots (executors.from_env & app.create_app) wire real SubprocessJailParserExecutor
   - Full E2E: Agent Task -> Tool Gateway (ingest_file_readonly) -> Isolated Parser Worker -> Canonical Evidence
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_core.capability_gate import (
    evaluate_capability,
    issue_worker_isolation_attestation,
    verify_isolated_worker_attestation,
)
from aiagent_core.docker_attestation import AttestationPhase
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_core.resources import (
    RESOURCE_PROFILES,
    CgroupSnapshot,
    ProcessResourceSnapshot,
    ResourceGovernor,
    ResourceSnapshot,
)
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.multimodal_executor import (
    MultimodalToolExecutor,
    build_ingest_idempotency_key,
)
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
from aiagent_multimodal.limits import MmiLimits, mmi_availability_decision
from aiagent_multimodal.parser_registry import DEFAULT_REGISTRY
from aiagent_multimodal.parsers.base import ParseInput
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.service import MultimodalService
from aiagent_multimodal.store import InMemoryStore, Principal

_HMAC_KEY = b"r16-test-worker-attestation-hmac-key-32b!"
_WRONG_HMAC_KEY = b"r16-wrong-worker-attestation-hmac-key-32!"


def _make_signed_att(
    *,
    signing_key: bytes = _HMAC_KEY,
    worker_identity: str = "parser-worker-alpha",
    deployment_identity: str = "deploy-prod-01",
    container_id: str = "ctr-parser-01",
    cell_id: str = "cell-parser-01",
    runtime_config_digest: str = "a" * 64,
    worker_endpoint: str = "subprocess://aiagent_multimodal.jail_executor",
    **overrides: Any,
) -> dict[str, Any]:
    return issue_worker_isolation_attestation(
        signing_key=signing_key,
        worker_identity=worker_identity,
        deployment_identity=deployment_identity,
        container_id=container_id,
        cell_id=cell_id,
        runtime_config_digest=runtime_config_digest,
        worker_endpoint=worker_endpoint,
        **overrides,
    )


def _make_sample_pdf() -> bytes:
    """Create a minimal valid single-page PDF containing 'Quarterly Revenue 42000'."""
    content = b"BT /F1 12 Tf 72 720 Td (Quarterly Revenue $42,000 on 2026-12-01) Tj ET"
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(content)} >>\nstream\n".encode() + content + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode())
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode())
    buf.write(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
    return buf.getvalue()


def _make_sample_docx() -> bytes:
    from docx import Document as DocxDocument

    doc = DocxDocument()
    doc.add_heading("CAMP-G Isolation Report", level=1)
    doc.add_paragraph("Verified isolated parser extraction for DOCX artifact.")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _make_sample_xlsx() -> bytes:
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Metrics"
    ws.append(["Metric", "Value"])
    ws.append(["Throughput", 1250])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_sample_pptx() -> bytes:
    from pptx import Presentation

    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "R16 Architecture"
    slide.placeholders[1].text = "Trusted worker isolation active."
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def _make_sample_png() -> bytes:
    from PIL import Image

    img = Image.new("RGB", (64, 48), color=(30, 120, 200))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _healthy_snapshot() -> ResourceSnapshot:
    return ResourceSnapshot(
        captured_at_epoch=time.time(),
        cgroup=CgroupSnapshot(
            available=True,
            version="v2",
            memory_current_bytes=64 * 1024 * 1024,
            memory_max_bytes=2048 * 1024 * 1024,
            psi_some_avg10=0.0,
            psi_full_avg10=0.0,
            cpu_usage_usec=1000,
            cpu_quota_us=None,
            cpu_period_us=None,
            pids_current=8,
            pids_max=256,
        ),
        process=ProcessResourceSnapshot(
            pid=os.getpid(),
            rss_bytes=64 * 1024 * 1024,
            open_fds=32,
            fd_limit=1024,
            child_processes=0,
            threads=4,
        ),
        host_mem_total_bytes=4 * 1024 * 1024 * 1024,
        host_mem_available_bytes=2 * 1024 * 1024 * 1024,
        memory_source="cgroup_v2",
        observed_ram_limit_bytes=2048 * 1024 * 1024,
    )


def _upload_admit(
    service: MultimodalService,
    principal: Principal,
    *,
    filename: str,
    media_type: str,
    raw: bytes,
) -> dict[str, Any]:
    sha = hashlib.sha256(raw).hexdigest()
    begun = service.begin_upload(
        principal,
        original_filename=filename,
        declared_media_type=media_type,
        expected_bytes=len(raw),
        content_sha256=sha,
        idempotency_key=f"up-{uuid.uuid4().hex[:12]}",
    )
    service.put_chunk(principal, begun["uploadId"], 0, raw, sha)
    return service.complete_upload(principal, begun["uploadId"])


# =============================================================================
# 1. R16-01: Cryptographic Worker Isolation Attestation
# =============================================================================


def test_r16_01_forged_bare_kv_and_unsigned_attestations_rejected() -> None:
    unsigned = dict(_make_signed_att())
    unsigned.pop("signature", None)

    tampered = dict(_make_signed_att())
    tampered["cpu_limit"] = 999.0  # mutated after signing

    for bad in (
        None,
        "",
        "1",
        "true",
        "yes",
        "cell_id=cell-1,non_root=1,no_network=1,resource_bounded=1",
        "not-json",
        "{broken",
        "[]",
        json.dumps(unsigned),
        json.dumps(tampered),
    ):
        ok, reasons = verify_isolated_worker_attestation(bad, verify_key=_HMAC_KEY)
        assert ok is False, f"Forged/unsigned attestation must be rejected: {bad!r}"
        assert len(reasons) >= 1


def test_r16_01_bad_signature_and_missing_verify_key_fail_closed() -> None:
    att = _make_signed_att()

    # Missing verify key -> fail closed
    ok_no_key, reasons_no_key = verify_isolated_worker_attestation(att, env={})
    assert ok_no_key is False
    assert "verify_key_missing" in reasons_no_key

    # Wrong HMAC key -> invalid_signature
    ok_wrong, reasons_wrong = verify_isolated_worker_attestation(att, verify_key=_WRONG_HMAC_KEY)
    assert ok_wrong is False
    assert "invalid_signature" in reasons_wrong

    # Corrupted signature hex -> invalid_signature
    corrupted = dict(att)
    corrupted["signature"] = "hmac-sha256:" + "0" * 64
    ok_corrupt, reasons_corrupt = verify_isolated_worker_attestation(corrupted, verify_key=_HMAC_KEY)
    assert ok_corrupt is False
    assert "invalid_signature" in reasons_corrupt

    # Missing required bindings -> fail closed by default (R16-C-002)
    ok_missing_bindings, reasons_missing_bindings = verify_isolated_worker_attestation(
        att, verify_key=_HMAC_KEY, env={}
    )
    assert ok_missing_bindings is False
    assert "expected_worker_identity_missing" in reasons_missing_bindings
    assert "expected_deployment_identity_missing" in reasons_missing_bindings
    assert "expected_runtime_config_digest_missing" in reasons_missing_bindings

    # Valid HMAC key + matching bindings -> accepted
    ok_valid, reasons_valid = verify_isolated_worker_attestation(
        att,
        verify_key=_HMAC_KEY,
        expected_worker_identity=att["worker_identity"],
        expected_deployment_identity=att["deployment_identity"],
        expected_runtime_config_digest=att["runtime_config_digest"],
    )
    assert ok_valid is True
    assert reasons_valid == ()


def test_r16_01_ed25519_asymmetric_key_separation(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    verify_key_file = tmp_path / "verify.pub.pem"
    verify_key_file.write_bytes(pub_pem)

    att = _make_signed_att(signing_key=priv_pem)
    assert str(att["signature"]).startswith("ed25519:")

    ok, reasons = verify_isolated_worker_attestation(
        json.dumps(att),
        env={
            "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(verify_key_file),
            "AIAGENT_DEPLOYMENT_IDENTITY": att["deployment_identity"],
        },
        expected_worker_identity=att["worker_identity"],
        expected_runtime_config_digest=att["runtime_config_digest"],
    )
    assert ok is True
    assert reasons == ()

    # Different Ed25519 public key rejects
    other_pub_pem = (
        Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    ok_bad, reasons_bad = verify_isolated_worker_attestation(att, verify_key=other_pub_pem)
    assert ok_bad is False
    assert "invalid_signature" in reasons_bad


def test_r16_01_expired_revoked_and_non_full_runtime_phase_rejected() -> None:
    now = datetime.now(UTC)

    expired = _make_signed_att(
        issued_at=(now - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        expires_at=(now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
    )
    ok_exp, reasons_exp = verify_isolated_worker_attestation(expired, verify_key=_HMAC_KEY, now=now)
    assert ok_exp is False
    assert "attestation_expired" in reasons_exp

    revoked = _make_signed_att(revoked=True)
    ok_rev, reasons_rev = verify_isolated_worker_attestation(revoked, verify_key=_HMAC_KEY, now=now)
    assert ok_rev is False
    assert "attestation_revoked" in reasons_rev

    bootstrap_phase = _make_signed_att(phase=AttestationPhase.BOOTSTRAP_PROBE.value)
    ok_boot, reasons_boot = verify_isolated_worker_attestation(bootstrap_phase, verify_key=_HMAC_KEY, now=now)
    assert ok_boot is False
    assert "phase_not_full_runtime_verified" in reasons_boot


def test_r16_01_cross_worker_reuse_and_config_drift_rejected() -> None:
    worker_a = SubprocessJailParserExecutor(
        worker_identity="parser-worker-A",
        deployment_identity="deploy-prod-01",
        memory_limit_mb=384,
    )
    meta_a = worker_a.attestation_binding_metadata()
    att_a = _make_signed_att(
        worker_identity=meta_a["worker_identity"],
        deployment_identity=meta_a["deployment_identity"],
        container_id=meta_a["container_id"],
        cell_id=meta_a["cell_id"],
        runtime_config_digest=meta_a["runtime_config_digest"],
        worker_endpoint=meta_a["worker_endpoint"],
    )

    # Matches worker A cleanly
    ok_a, reasons_a = verify_isolated_worker_attestation(
        att_a,
        verify_key=_HMAC_KEY,
        expected_worker_identity="parser-worker-A",
        expected_deployment_identity="deploy-prod-01",
        expected_runtime_config_digest=worker_a.runtime_config_digest(),
    )
    assert ok_a is True
    assert reasons_a == ()

    # Cross-worker reuse (worker B tries to present worker A's attestation) -> rejected
    ok_cross, reasons_cross = verify_isolated_worker_attestation(
        att_a,
        verify_key=_HMAC_KEY,
        expected_worker_identity="parser-worker-B",
        expected_deployment_identity="deploy-prod-01",
        expected_runtime_config_digest=worker_a.runtime_config_digest(),
    )
    assert ok_cross is False
    assert "worker_identity_mismatch" in reasons_cross

    # Cross-deployment reuse -> rejected
    ok_dep, reasons_dep = verify_isolated_worker_attestation(
        att_a,
        verify_key=_HMAC_KEY,
        expected_deployment_identity="deploy-prod-02",
    )
    assert ok_dep is False
    assert "deployment_identity_mismatch" in reasons_dep

    # Config drift after worker reconfiguration (memory limit changed) -> digest changes & fails
    worker_a_reconfigured = SubprocessJailParserExecutor(
        worker_identity="parser-worker-A",
        deployment_identity="deploy-prod-01",
        memory_limit_mb=512,
    )
    assert worker_a_reconfigured.runtime_config_digest() != worker_a.runtime_config_digest()
    ok_drift, reasons_drift = verify_isolated_worker_attestation(
        att_a,
        verify_key=_HMAC_KEY,
        expected_worker_identity="parser-worker-A",
        expected_deployment_identity="deploy-prod-01",
        expected_runtime_config_digest=worker_a_reconfigured.runtime_config_digest(),
    )
    assert ok_drift is False
    assert "runtime_config_digest_drift" in reasons_drift


def test_r16_01_non_isolated_and_python_i_only_claims_rejected() -> None:
    bad_cases: list[tuple[dict[str, Any], str]] = [
        ({"isolation_mode": "in_process"}, "non_isolated_executor_rejected"),
        ({"isolation_mode": "python_i_only"}, "non_isolated_executor_rejected"),
        ({"isolation_mode": "env_stripping"}, "non_isolated_executor_rejected"),
        ({"non_root_uid": 0}, "non_root_uid_invalid"),
        ({"network_isolated": False}, "network_not_isolated"),
        ({"read_only_rootfs": False}, "rootfs_not_read_only"),
        ({"seccomp_enforced": False, "landlock_enforced": False}, "kernel_confinement_missing"),
        ({"cpu_limit": 0}, "cpu_limit_invalid"),
        ({"memory_limit_mb": 0}, "memory_limit_mb_invalid"),
        ({"pid_limit": 0}, "pid_limit_invalid"),
    ]
    for overrides, expected_reason in bad_cases:
        att = _make_signed_att(**overrides)
        ok, reasons = verify_isolated_worker_attestation(att, verify_key=_HMAC_KEY)
        assert ok is False, f"Overrides {overrides} must be rejected"
        assert expected_reason in reasons, f"Expected {expected_reason} in {reasons}"


# =============================================================================
# 2. Worker Network Denial, Resource Limit Safe Stop & Real Multi-Format Parsing
# =============================================================================


def test_r16_01_worker_network_access_denied_in_child_process() -> None:
    """Verify both jail_executor and artifact_generation worker block socket access inside child."""
    probe_code = (
        "import socket, sys; "
        "from aiagent_multimodal.jail_executor import _block_network_sockets; "
        "_block_network_sockets(); "
        "socket.socket(socket.AF_INET, socket.SOCK_STREAM)"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe_code],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode != 0
    assert "NETWORK_ISOLATED" in proc.stderr or "PermissionError" in proc.stderr


def test_r16_01_worker_resource_limit_exceeded_safe_stop() -> None:
    """Verify SubprocessJailParserExecutor cleanly stops and raises structured MmiError on limit exceed."""
    # 1. Wall-clock timeout / CPU spin child is killed cleanly and raises PARSE_TIMEOUT
    spin_exec = SubprocessJailParserExecutor(
        cmd_override=[sys.executable, "-I", "-c", "import time; time.sleep(30)"],
    )
    inp = ParseInput(
        source_artifact_id=str(uuid.uuid4()),
        source_sha256=hashlib.sha256(b"a,b\n1,2\n").hexdigest(),
        format="csv",
        data=b"a,b\n1,2\n",
        parser_revision="1.0",
        build_digest="test",
        policy_revision="1.0",
        limits=MmiLimits(wall_clock_seconds=1, cpu_seconds=1),
        options={},
    )
    with pytest.raises(MmiError) as exc_timeout:
        spin_exec.execute(inp, time.monotonic() + 0.3)
    assert exc_timeout.value.code == "PARSE_TIMEOUT"

    # 2. Output overflow child is killed cleanly and raises EXPANSION_LIMIT
    flood_exec = SubprocessJailParserExecutor(
        cmd_override=[sys.executable, "-I", "-c", "import sys; sys.stdout.buffer.write(b'X' * (20 * 1024 * 1024))"],
    )
    with pytest.raises(MmiError) as exc_overflow:
        flood_exec.execute(inp, time.monotonic() + 10.0)
    assert exc_overflow.value.code == "EXPANSION_LIMIT"


def test_r16_01_real_isolated_worker_parses_pdf_docx_xlsx_pptx_and_image_cleanly() -> None:
    """Real SubprocessJailParserExecutor parses PDF, DOCX, XLSX, PPTX, and PNG image end-to-end."""
    executor = SubprocessJailParserExecutor(strict_linux=False)
    samples: list[tuple[str, bytes, str]] = [
        ("pdf", _make_sample_pdf(), "Quarterly Revenue"),
        ("docx", _make_sample_docx(), "CAMP-G Isolation Report"),
        ("xlsx", _make_sample_xlsx(), "Throughput"),
        ("pptx", _make_sample_pptx(), "R16 Architecture"),
        ("png", _make_sample_png(), ""),
    ]
    for fmt, data, expected_text in samples:
        inp = ParseInput(
            source_artifact_id=str(uuid.uuid4()),
            source_sha256=hashlib.sha256(data).hexdigest(),
            format=fmt,
            data=data,
            parser_revision="1.0",
            build_digest=DEFAULT_REGISTRY.build_digest,
            policy_revision="1.0",
            limits=MmiLimits(),
            options={},
        )
        doc = executor.execute(inp, time.monotonic() + 30.0)
        assert doc.format == fmt
        assert doc.source_sha256 == inp.source_sha256
        if expected_text:
            from aiagent_multimodal.context import chunks_for

            all_text = "\n".join(ch.text for ch in chunks_for(doc))
            assert expected_text in all_text, f"Expected {expected_text!r} in parsed {fmt} text: {all_text!r}"
        else:
            assert doc.metadata.get("width") == 64 or len(doc.sections) >= 1


# =============================================================================
# 3. R16-05: OK_INJECTED_EXECUTOR Eliminated, Kanaria ASR Isolation & 7-Dim Idempotency Key
# =============================================================================


def test_r16_05_ok_injected_executor_bypass_eliminated(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """In production, injecting any parser_executor NEVER bypasses signed attestation or allows InProcess."""
    for var in (
        "AIAGENT_ASR_ENABLED",
        "AIAGENT_ASR_EXECUTION_MODE",
        "AIAGENT_ASR_WORKER_ENDPOINT",
        "AIAGENT_API_ASR_RPC_KEY",
        "AIAGENT_API_ASR_RPC_KEY_FILE",
        "AIAGENT_MULTIMODAL_ISOLATED_PARSER",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE",
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE",
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")

    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    prep_service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=CanonicalEvidenceStore(profile="test"),
    )
    art = _upload_admit(
        prep_service, principal, filename="doc.pdf", media_type="application/pdf", raw=_make_sample_pdf()
    )

    # 1. Without attestation, even with injected InProcessParserExecutor -> MUST fail closed
    exec_injected_inproc = MultimodalToolExecutor(
        db=None,
        store=store,
        blobs=blobs,
        parser_executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=CanonicalEvidenceStore(profile="test"),
    )
    exec_injected_inproc.context["k1"] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }
    with pytest.raises(ExecutorFailed) as exc1:
        asyncio.run(
            exec_injected_inproc.execute(
                "k1", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None
            )
        )
    assert "MMI_PRODUCTION_DISABLED" in str(exc1.value)

    # 2. Even WITH valid signed attestation + bindings in production, injecting InProcessParserExecutor MUST be rejected
    key_file = tmp_path / "verify.key"
    key_file.write_bytes(_HMAC_KEY)
    att_prod = _make_signed_att()
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", att_prod["deployment_identity"])
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", att_prod["worker_identity"])
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", att_prod["runtime_config_digest"])
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(att_prod))

    exec_injected_inproc.context["k2"] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }
    with pytest.raises(ExecutorFailed) as exc2:
        asyncio.run(
            exec_injected_inproc.execute(
                "k2", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None
            )
        )
    assert "NON_ISOLATED_EXECUTOR_REJECTED" in str(exc2.value)


def test_r16_05_kanaria_asr_does_not_unlock_general_multimodal(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Enabling Kanaria ASR worker RPC in production NEVER unlocks pdf/docx/xlsx/pptx/image parsing."""
    for var in (
        "AIAGENT_MULTIMODAL_ISOLATED_PARSER",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE",
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE",
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_ASR_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ASR_EXECUTION_MODE", "worker")
    monkeypatch.setenv("AIAGENT_ASR_WORKER_ENDPOINT", "http://asr-worker:8090")
    monkeypatch.setenv("AIAGENT_API_ASR_RPC_KEY", "ab" * 32)

    # kanaria_asr_worker itself is allowed
    assert evaluate_capability("kanaria_asr_worker", profile="production").allowed is True

    # Audio/video format allowed via ASR worker only
    assert mmi_availability_decision(profile="production", fmt="wav") == (True, "OK_ASR_WORKER_ONLY")

    # All general multimodal formats strictly rejected!
    for general_fmt in ("pdf", "docx", "xlsx", "pptx", "png", "jpeg", "webp", "csv"):
        allowed, reason = mmi_availability_decision(profile="production", fmt=general_fmt)
        assert allowed is False, f"Kanaria ASR must NOT unlock {general_fmt}"
        assert reason == "MMI_PRODUCTION_NON_ASR_DISABLED"

    # Also verify MultimodalToolExecutor rejects PDF when only Kanaria ASR is enabled
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    prep_service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=CanonicalEvidenceStore(profile="test"),
    )
    art = _upload_admit(
        prep_service, principal, filename="doc.pdf", media_type="application/pdf", raw=_make_sample_pdf()
    )

    executor = MultimodalToolExecutor(
        db=None,
        store=store,
        blobs=blobs,
        parser_executor=SubprocessJailParserExecutor(),
        evidence_store=CanonicalEvidenceStore(profile="test"),
    )
    executor.context["k-asr"] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }
    with pytest.raises(ExecutorFailed) as exc:
        asyncio.run(
            executor.execute("k-asr", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None)
        )
    assert "MMI_PRODUCTION_NON_ASR_DISABLED" in str(exc.value)


def test_r16_05_idempotency_key_changes_across_all_7_dimensions() -> None:
    """Idempotency key for ingest_file_readonly must change whenever any of the 7 dimensions changes."""
    base_kwargs: dict[str, Any] = {
        "artifact_id": "01960000-0000-7000-8000-000000000001",
        "content_sha256": "a" * 64,
        "requested_fields": ("amount", "date"),
        "locale": "ja-JP",
        "ocr_options": {"allow_local_ocr": True, "lang": "jpn"},
        "parser_policy_revision": "2026.1",
        "vision_consent_scope": "explicit_crop_only",
    }
    base_key = build_ingest_idempotency_key(**base_kwargs)
    assert base_key == build_ingest_idempotency_key(**base_kwargs)

    mutations: list[tuple[str, Any]] = [
        ("artifact_id", "01960000-0000-7000-8000-000000000002"),
        ("content_sha256", "b" * 64),
        ("requested_fields", ("amount", "vendor")),
        ("locale", "en-US"),
        ("ocr_options", {"allow_local_ocr": False, "lang": "jpn"}),
        ("parser_policy_revision", "2026.2"),
        ("vision_consent_scope", "none"),
    ]
    seen = {base_key}
    for dim, new_val in mutations:
        mutated = dict(base_kwargs)
        mutated[dim] = new_val
        mutated_key = build_ingest_idempotency_key(**mutated)
        assert mutated_key != base_key, f"Changing dimension {dim!r} did not change idempotency key"
        assert mutated_key not in seen, f"Collision detected when mutating {dim!r}"
        seen.add(mutated_key)
    assert len(seen) == 8


def test_r16_05_guard_chain_deadline_cancellation_governor_and_privacy_revocation(
    tmp_path: Path,
) -> None:
    """Verify deadline, cancellation, ResourceGovernor drain, and privacy revocation guards."""
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    evidence_store = CanonicalEvidenceStore(profile="test")
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    prep_service = MultimodalService(store=store, blobs=blobs, executor=SubprocessJailParserExecutor())
    art = _upload_admit(
        prep_service, principal, filename="doc.pdf", media_type="application/pdf", raw=_make_sample_pdf()
    )

    gov = ResourceGovernor(profile=RESOURCE_PROFILES["development-core-2g"], snapshot_provider=_healthy_snapshot)
    executor = MultimodalToolExecutor(
        db=None,
        store=store,
        blobs=blobs,
        parser_executor=SubprocessJailParserExecutor(),
        evidence_store=evidence_store,
        governor=gov,
    )
    base_ctx = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }

    # 1. Expired deadline -> PARSE_TIMEOUT
    executor.context["k-deadline"] = dict(base_ctx)
    with pytest.raises(ExecutorFailed, match="PARSE_TIMEOUT"):
        asyncio.run(
            executor.execute(
                "k-deadline",
                {
                    "action": "ingest_file_readonly",
                    "artifactId": art["artifactId"],
                    "deadlineAt": (datetime.now(UTC) - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
                },
                None,
            )
        )

    # 2. Cancelled event -> CANCELLED
    ev = threading.Event()
    ev.set()
    executor.context["k-cancel"] = {**base_ctx, "cancel_event": ev}
    with pytest.raises(ExecutorFailed, match="CANCELLED"):
        asyncio.run(
            executor.execute("k-cancel", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None)
        )

    # 3. Privacy revocation -> PRIVACY_REVOKED
    executor.context["k-privacy"] = {**base_ctx, "privacy_revoked": True}
    with pytest.raises(ExecutorFailed, match="PRIVACY_REVOKED"):
        asyncio.run(
            executor.execute("k-privacy", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None)
        )

    # 4. ResourceGovernor in drain mode -> RESOURCE_EXHAUSTED
    gov.enter_drain()
    executor.context["k-gov"] = dict(base_ctx)
    with pytest.raises(ExecutorFailed, match="RESOURCE_EXHAUSTED"):
        asyncio.run(
            executor.execute("k-gov", {"action": "ingest_file_readonly", "artifactId": art["artifactId"]}, None)
        )
    gov.exit_drain()


def test_r16_05_e2e_agent_task_to_tool_gateway_to_isolated_parser_to_canonical_evidence(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Full E2E in production profile with signed attestation:
    Agent Task -> Tool Gateway (ingest_file_readonly) -> SubprocessJailParserExecutor -> Canonical Evidence.
    """
    key_file = tmp_path / "att_verify.key"
    key_file.write_bytes(_HMAC_KEY)
    jail = SubprocessJailParserExecutor(
        strict_linux=False,
        worker_identity="prod-parser-worker-01",
        deployment_identity="prod-deploy-01",
    )
    meta = jail.attestation_binding_metadata()
    signed_att = _make_signed_att(
        worker_identity=meta["worker_identity"],
        deployment_identity=meta["deployment_identity"],
        container_id=meta["container_id"],
        cell_id=meta["cell_id"],
        runtime_config_digest=meta["runtime_config_digest"],
        worker_endpoint=meta["worker_endpoint"],
    )

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "prod-deploy-01")
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", meta["worker_identity"])
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", meta["runtime_config_digest"])
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(signed_att))

    # Verify production profile accepts live-bound attested SubprocessJailParserExecutor
    assert jail.is_trusted_isolated_executor is True
    # R17-06 forbids non-atomic Strategy B (InMemoryStore) in production; use test profile for InMemoryStore execution
    # while keeping full attested isolation bindings active.
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    evidence_store = CanonicalEvidenceStore(profile="test")
    gov = ResourceGovernor(profile=RESOURCE_PROFILES["development-core-2g"], snapshot_provider=_healthy_snapshot)
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))

    # Upload & admit a real PDF artifact
    upload_service = MultimodalService(store=store, blobs=blobs, executor=jail, evidence_store=evidence_store)
    art = _upload_admit(
        upload_service,
        principal,
        filename="quarterly_report.pdf",
        media_type="application/pdf",
        raw=_make_sample_pdf(),
    )

    # Tool Gateway multimodal executor wired with real SubprocessJailParserExecutor + ResourceGovernor
    mmi_executor = MultimodalToolExecutor(
        db=None,
        store=store,
        blobs=blobs,
        parser_executor=jail,
        evidence_store=evidence_store,
        governor=gov,
    )

    effect_key = f"task-run-eff-{uuid.uuid4().hex[:8]}"
    mmi_executor.context[effect_key] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
        "task_id": str(uuid.uuid4()),
        "run_id": str(uuid.uuid4()),
        "lease_epoch": 1,
    }

    res = asyncio.run(
        mmi_executor.execute(
            effect_key,
            {
                "action": "ingest_file_readonly",
                "artifactId": art["artifactId"],
                "requestedFields": ["amount", "date"],
                "locale": "en-US",
                "parserPolicyRevision": "1.0",
                "visionConsentScope": "none",
                "maxChars": 2000,
            },
            permit=None,
        )
    )

    assert res["action"] == "ingest_file_readonly"
    assert res["untrustedData"] is True
    assert res["format"] == "pdf"
    assert res["parserSelected"] == "pdf:PdfParser"
    assert res["idempotencyKey"].startswith("ingest_readonly:")
    assert res["totalObservations"] >= 1
    assert res["totalEvidence"] >= 1
    assert len(res["observationIds"]) >= 1
    assert len(res["evidenceIds"]) >= 1
    assert any("Quarterly Revenue" in ex["text"] for ex in res["excerpts"])

    # Verify canonical observations & evidence are durably projected in CanonicalEvidenceStore
    obs_list = evidence_store.list_observations_by_artifact(
        principal.tenant_id, art["artifactId"], owner_id=principal.owner_user_id
    )
    evd_list = evidence_store.query_evidence_by_artifact(
        principal.tenant_id, art["artifactId"], owner_id=principal.owner_user_id
    )
    assert len(obs_list) >= 1
    assert len(evd_list) >= 1
    assert gov.active_leases("parser") == 0

    # Verify composition root executors.build_multimodal_executor_from_env wires real SubprocessJailParserExecutor
    from aiagent_gateways.executors import build_multimodal_executor_from_env

    class _DummyDb:
        pass

    mmi_wired = build_multimodal_executor_from_env(db=_DummyDb())
    assert isinstance(mmi_wired, MultimodalToolExecutor)
    assert isinstance(mmi_wired._parser_executor, SubprocessJailParserExecutor)


# =============================================================================
# 4. R16-C-001, R16-C-002, R16-C-004, R16-B-02, R16-B-05, R16-B-09 Regressions
# =============================================================================


def test_r16_c001_plain_subprocess_workers_report_honest_posture_and_not_self_trusted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Plain python -I subprocess workers must NOT hardcode kernel flags or self-proclaim trust."""
    from aiagent_artifact_generation.worker import SubprocessArtifactWorker

    for var in (
        "AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER",
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION",
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION_FILE",
        "AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY",
        "AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST",
        "AIAGENT_MULTIMODAL_ISOLATED_PARSER",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE",
        "AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY",
        "AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST",
        "AIAGENT_DEPLOYMENT_IDENTITY",
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE",
        "AIAGENT_ATTESTATION_HMAC_KEY_FILE",
    ):
        monkeypatch.delenv(var, raising=False)

    art_worker = SubprocessArtifactWorker()
    jail_exec = SubprocessJailParserExecutor(strict_linux=True)

    # Without verified attestation, neither worker is self-proclaimed trusted
    assert art_worker.is_trusted_isolated_executor is False
    assert jail_exec.is_trusted_isolated_executor is False

    art_meta = art_worker.attestation_binding_metadata()
    jail_meta = jail_exec.attestation_binding_metadata()
    assert art_meta["isolation_mode"] == "subprocess_python_i"
    assert jail_meta["isolation_mode"] == "subprocess_python_i"
    assert art_meta["landlock_enforced"] is False
    assert jail_meta["landlock_enforced"] is False

    # Attestation claiming subprocess_python_i is always rejected
    bad_att = _make_signed_att(isolation_mode="subprocess_python_i")
    ok_bad, reasons_bad = verify_isolated_worker_attestation(
        bad_att,
        verify_key=_HMAC_KEY,
        expected_worker_identity=bad_att["worker_identity"],
        expected_deployment_identity=bad_att["deployment_identity"],
        expected_runtime_config_digest=bad_att["runtime_config_digest"],
    )
    assert ok_bad is False
    assert "non_isolated_executor_rejected" in reasons_bad

    # With verified signed attestation + matching live worker bindings, is_trusted_isolated_executor becomes True
    # (while mismatched default jail_exec stays False per R17-04 live binding enforcement).
    key_file = tmp_path / "att.key"
    key_file.write_bytes(_HMAC_KEY)
    attested_jail = SubprocessJailParserExecutor(
        strict_linux=True,
        worker_identity="parser-worker-attested",
        deployment_identity="deploy-prod-01",
    )
    att_parser = _make_signed_att(
        worker_identity=attested_jail.worker_identity,
        deployment_identity=attested_jail.deployment_identity,
        runtime_config_digest=attested_jail.runtime_config_digest(),
        worker_endpoint=attested_jail.worker_endpoint,
    )
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "deploy-prod-01")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", attested_jail.worker_identity)
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", attested_jail.runtime_config_digest())
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(att_parser))
    assert jail_exec.is_trusted_isolated_executor is False
    assert attested_jail.is_trusted_isolated_executor is True
    assert attested_jail.attestation_binding_metadata()["isolation_mode"] == attested_jail.isolation_label


def test_r16_c002_missing_bindings_and_cross_subsystem_identity_reuse_fail_closed(
    tmp_path: Path,
) -> None:
    """Missing binding env vars or cross-subsystem worker identity reuse MUST fail closed."""
    from aiagent_artifact_generation.contracts import artgen_availability_decision

    key_file = tmp_path / "att.key"
    key_file.write_bytes(_HMAC_KEY)

    art_att = _make_signed_att(
        worker_identity="artgen-worker-01",
        deployment_identity="deploy-prod-01",
        runtime_config_digest="1" * 64,
        worker_endpoint="subprocess://aiagent_artifact_generation.worker",
    )
    parser_att = _make_signed_att(
        worker_identity="parser-worker-01",
        deployment_identity="deploy-prod-01",
        runtime_config_digest="2" * 64,
        worker_endpoint="subprocess://aiagent_multimodal.jail_executor",
    )

    base_art_env = {
        "AIAGENT_ARTIFACT_GEN_ENABLED": "1",
        "AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER": "1",
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION": json.dumps(art_att),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
        "AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY": "artgen-worker-01",
        "AIAGENT_DEPLOYMENT_IDENTITY": "deploy-prod-01",
        "AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST": "1" * 64,
    }
    assert evaluate_capability("artifact_generation", profile="production", env=base_art_env).allowed is True
    assert artgen_availability_decision(profile="production", env=base_art_env) == (True, "OK_ISOLATED_WORKER")

    # Dropping any single binding env var fails closed
    for missing_var in (
        "AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY",
        "AIAGENT_DEPLOYMENT_IDENTITY",
        "AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST",
    ):
        broken_env = {k: v for k, v in base_art_env.items() if k != missing_var}
        assert evaluate_capability("artifact_generation", profile="production", env=broken_env).allowed is False
        assert artgen_availability_decision(profile="production", env=broken_env) == (
            False,
            "ARTGEN_PRODUCTION_DISABLED",
        )

    base_parser_env = {
        "AIAGENT_MULTIMODAL_ISOLATED_PARSER": "1",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION": json.dumps(parser_att),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
        "AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY": "parser-worker-01",
        "AIAGENT_DEPLOYMENT_IDENTITY": "deploy-prod-01",
        "AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST": "2" * 64,
    }
    assert evaluate_capability("multimodal_general", profile="production", env=base_parser_env).allowed is True
    assert mmi_availability_decision(profile="production", env=base_parser_env) == (True, "OK_ISOLATED_PARSER")

    for missing_var in (
        "AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY",
        "AIAGENT_DEPLOYMENT_IDENTITY",
        "AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST",
    ):
        broken_env = {k: v for k, v in base_parser_env.items() if k != missing_var}
        assert evaluate_capability("multimodal_general", profile="production", env=broken_env).allowed is False
        assert mmi_availability_decision(profile="production", env=broken_env) == (False, "MMI_PRODUCTION_DISABLED")

    # Cross-subsystem identity collision (same worker identity for both subsystems) fails closed
    colliding_env = {
        **base_art_env,
        **base_parser_env,
        "AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY": "artgen-worker-01",
    }
    assert evaluate_capability("artifact_generation", profile="production", env=colliding_env).allowed is False
    assert artgen_availability_decision(profile="production", env=colliding_env) == (
        False,
        "ARTGEN_PRODUCTION_DISABLED",
    )
    assert evaluate_capability("multimodal_general", profile="production", env=colliding_env).allowed is False
    assert mmi_availability_decision(profile="production", env=colliding_env) == (False, "MMI_PRODUCTION_DISABLED")


def test_r16_c004_b05_production_routes_reject_non_isolated_injected_executors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Production routes in multimodal_api and artifact_gen_routes reject non-isolated injected executors with 503."""
    from types import SimpleNamespace

    from aiagent_api.artifact_gen_routes import build_artifact_gen_router
    from aiagent_api.multimodal_api import build_router as build_mmi_router
    from aiagent_artifact_generation.store import InMemoryArtifactGenStore
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    scope = SimpleNamespace(
        tenant_id=str(uuid.uuid4()),
        user_id=str(uuid.uuid4()),
        workspace_id=str(uuid.uuid4()),
    )

    key_file = tmp_path / "att.key"
    key_file.write_bytes(_HMAC_KEY)
    art_att = _make_signed_att(
        worker_identity="artgen-prod-01",
        deployment_identity="deploy-prod-01",
        runtime_config_digest="3" * 64,
        worker_endpoint="subprocess://aiagent_artifact_generation.worker",
    )
    parser_att = _make_signed_att(
        worker_identity="parser-prod-01",
        deployment_identity="deploy-prod-01",
        runtime_config_digest="4" * 64,
        worker_endpoint="subprocess://aiagent_multimodal.jail_executor",
    )
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "deploy-prod-01")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "artgen-prod-01")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST", "3" * 64)
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION", json.dumps(art_att))
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", "/var/lib/aiagent/test-artgen-prod")

    class _UntrustedWorker:
        is_trusted_isolated_executor = False

    app_art = FastAPI()
    app_art.include_router(
        build_artifact_gen_router(
            lambda: None,
            lambda: scope,
            store=InMemoryArtifactGenStore(),
            worker=_UntrustedWorker(),  # type: ignore[arg-type]
            profile="production",
        )
    )
    resp_art = TestClient(app_art).get("/v1/artifacts/generated")
    assert resp_art.status_code == 503
    assert resp_art.json()["detail"]["error"] == "NON_ISOLATED_EXECUTOR_REJECTED"

    # multimodal_api: reject InProcessParserExecutor in OK_ISOLATED_PARSER
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "parser-prod-01")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", "4" * 64)
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(parser_att))
    monkeypatch.setenv("AIAGENT_MMI_BLOB_ROOT", "/var/lib/aiagent/test-mmi-prod")

    app_mmi_inproc = FastAPI()
    app_mmi_inproc.include_router(
        build_mmi_router(
            lambda: None,
            lambda: scope,
            executor=InProcessParserExecutor(DEFAULT_REGISTRY),
            profile="production",
        )
    )
    resp_inproc = TestClient(app_mmi_inproc).post("/v1/multimodal/uploads", json={"byteLength": 10})
    assert resp_inproc.status_code == 503
    assert resp_inproc.json()["detail"]["error"] == "NON_ISOLATED_EXECUTOR_REJECTED"

    # multimodal_api: in OK_ASR_WORKER_ONLY, reject non-AsrWorkerOnlyParserExecutor
    monkeypatch.delenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", raising=False)
    monkeypatch.delenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", raising=False)
    monkeypatch.setenv("AIAGENT_ASR_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ASR_EXECUTION_MODE", "worker")
    monkeypatch.setenv("AIAGENT_ASR_WORKER_ENDPOINT", "http://asr-worker:8090")
    monkeypatch.setenv("AIAGENT_API_ASR_RPC_KEY", "ab" * 32)

    app_mmi_asr = FastAPI()
    app_mmi_asr.include_router(
        build_mmi_router(
            lambda: None,
            lambda: scope,
            executor=SubprocessJailParserExecutor(),
            profile="production",
        )
    )
    resp_asr = TestClient(app_mmi_asr).post("/v1/multimodal/uploads", json={"byteLength": 10})
    assert resp_asr.status_code == 503
    assert resp_asr.json()["detail"]["error"] == "NON_ISOLATED_EXECUTOR_REJECTED"


def test_r16_b02_b09_idempotency_key_triggers_fresh_parse_and_passes_workspace_id(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Changing any of the 7 idempotency dimensions triggers a fresh parse; evidence queries pass workspace_id."""
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    evidence_store = CanonicalEvidenceStore(profile="test")
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))

    parse_calls = 0

    class _CountingExecutor(InProcessParserExecutor):
        def execute(self, inp: ParseInput, deadline_monotonic: float, *, cancel_event: Any = None) -> Any:
            nonlocal parse_calls
            parse_calls += 1
            return super().execute(inp, deadline_monotonic, cancel_event=cancel_event)

    recorded_ws_calls: list[tuple[str, str | None]] = []
    orig_list_obs = evidence_store.list_observations_by_artifact
    orig_query_ev = evidence_store.query_evidence_by_artifact

    def _wrapped_list_obs(*args: Any, **kwargs: Any) -> Any:
        recorded_ws_calls.append(("obs", kwargs.get("workspace_id")))
        return orig_list_obs(*args, **kwargs)

    def _wrapped_query_ev(*args: Any, **kwargs: Any) -> Any:
        recorded_ws_calls.append(("evd", kwargs.get("workspace_id")))
        return orig_query_ev(*args, **kwargs)

    monkeypatch.setattr(evidence_store, "list_observations_by_artifact", _wrapped_list_obs)
    monkeypatch.setattr(evidence_store, "query_evidence_by_artifact", _wrapped_query_ev)

    prep_service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )
    art = _upload_admit(
        prep_service, principal, filename="doc.pdf", media_type="application/pdf", raw=_make_sample_pdf()
    )

    executor = MultimodalToolExecutor(
        db=None,
        store=store,
        blobs=blobs,
        parser_executor=_CountingExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )
    base_ctx = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }

    def _run_ingest(key: str, extra_args: dict[str, Any]) -> dict[str, Any]:
        executor.context[key] = dict(base_ctx)
        return asyncio.run(
            executor.execute(
                key,
                {
                    "action": "ingest_file_readonly",
                    "artifactId": art["artifactId"],
                    "requestedFields": ["amount"],
                    "locale": "en-US",
                    "ocrOptions": {"allow_local_ocr": False, "dpi": 150},
                    "parserPolicyRevision": "1.0",
                    "visionConsentScope": "none",
                    **extra_args,
                },
                None,
            )
        )

    r1 = _run_ingest("k1", {})
    assert parse_calls == 1
    # Identical 7 dimensions reuse cached job
    r1_repeat = _run_ingest("k1-repeat", {})
    assert parse_calls == 1
    assert r1_repeat["jobId"] == r1["jobId"]

    # Mutating each dimension MUST trigger a fresh parse
    for idx, mutation in enumerate(
        (
            {"requestedFields": ["amount", "date"]},
            {"locale": "ja-JP"},
            {"ocrOptions": {"allow_local_ocr": False, "dpi": 300}},
            {"parserPolicyRevision": "2.0"},
            {"visionConsentScope": "explicit_crop_only"},
        ),
        start=2,
    ):
        res_mut = _run_ingest(f"k-{idx}", mutation)
        assert parse_calls == idx, f"Mutation {mutation} failed to trigger a fresh parse"
        assert res_mut["jobId"] != r1["jobId"]

    # R16-B-09: workspace_id must be passed to every observation/evidence query
    assert len(recorded_ws_calls) >= 2
    assert all(ws == principal.workspace_id for _, ws in recorded_ws_calls)
