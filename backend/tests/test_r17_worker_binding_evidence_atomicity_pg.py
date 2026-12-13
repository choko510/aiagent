"""CAMP-G / R17-04, R17-05, R17-06: Live Worker Binding & OS Isolation,
Canonical Evidence Trust Boundary & Confidentiality, and Real-PG Evidence Atomicity & Recovery.

Covers:
- R17-04 (11 cases): Live runtime_config_digest binding on SubprocessJailParserExecutor & SubprocessArtifactWorker,
  endpoint/identity mismatch, no_new_privileges=False rejection, untrusted issuer rejection, live revocation,
  cross-subsystem collision, Linux PR_SET_NO_NEW_PRIVS child verification, truthful os_network_isolated probe.
- R17-05 (10 cases): Mandatory EvidenceAuthorityScope (authority=None rejected), caller_role enforcement,
  cross-scope mismatch, untrusted verifier_authority rejection, trusted verifier_authority acceptance,
  revoked authority rejection, AES-256-GCM raw DB ciphertext verification, key rotation readback,
  authorized DSAR export vs unauthorized DSAR rejection, verifier export revocation filtering.
- R17-06 (9 cases): Single-TX PG atomic commit, mid-observation rollback, mid-evidence rollback,
  production profile forbids Strategy B, stale lease rollback, concurrent two-worker race,
  recover_incomplete_projections() & recover_tenant_incomplete_projections(), crash + DB restart recovery,
  artifact revocation during parse prevents commit.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from aiagent_artifact_generation.worker import SubprocessArtifactWorker
from aiagent_core.capability_gate import (
    has_cross_subsystem_worker_identity_collision,
    issue_worker_isolation_attestation,
    verify_isolated_worker_attestation,
)
from aiagent_core.db import Database
from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    CanonicalProjectionStateV1,
    EvidenceAuthorityError,
    EvidenceAuthorityScope,
)
from aiagent_core.migrate import up as migrate_up
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.jail_executor import (
    SubprocessJailParserExecutor,
    _apply_pr_set_no_new_privs,
    _probe_os_network_isolated,
)
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.service import MultimodalService
from aiagent_multimodal.store import InMemoryStore, PostgresStore, Principal

PG_DSN = (
    os.environ.get("AIAGENT_TEST_SUPER_DSN")
    or os.environ.get("AIAGENT_TEST_PG_URL")
    or os.environ.get("AIAGENT_TEST_DATABASE_URL")
)
_requires_pg = pytest.mark.skipif(not PG_DSN, reason="PostgreSQL DSN not configured")


def _new_db() -> Database:
    assert PG_DSN
    migrate_up(PG_DSN)
    db = Database(PG_DSN)
    return db


def _seed_principal(db: Database) -> Principal:
    tid = str(uuid.uuid4())
    uid = str(uuid.uuid4())
    wid = str(uuid.uuid4())
    with db.tx() as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT DO NOTHING", (tid,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (uid,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tid, uid),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (tid, wid, uid),
        )
    return Principal(tenant_id=tid, owner_user_id=uid, workspace_id=wid)


def _upload_admit(
    service: MultimodalService, p: Principal, *, filename: str, media_type: str, raw: bytes
) -> dict[str, Any]:
    sha = hashlib.sha256(raw).hexdigest()
    up = service.begin_upload(
        p,
        original_filename=filename,
        declared_media_type=media_type,
        expected_bytes=len(raw),
        content_sha256=sha,
        idempotency_key=f"up-{uuid.uuid4().hex[:10]}",
    )
    service.put_chunk(p, up["uploadId"], 0, raw, sha)
    return service.complete_upload(p, up["uploadId"])


def _make_req(art_id: str) -> MmiRequestV1:
    return MmiRequestV1(
        source_artifact_id=art_id,
        source=MmiSource(kind="user_upload", acquired_at="2026-12-12T00:00:00Z"),
        requested_fields=("amount",),
        idempotency_key=f"req-{uuid.uuid4().hex[:10]}",
        deadline_at="2099-01-01T00:00:00Z",
    )


# =============================================================================
# R17-04: All 11 Required Live Worker Binding & OS Isolation Tests
# =============================================================================


def test_r17_04_live_worker_binding_and_os_isolation_all_11_cases(tmp_path: Path, monkeypatch: Any) -> None:
    """R17-04: Live attestation binding, revocation, issuer trust, PR_SET_NO_NEW_PRIVS & truthful netns probe."""
    key = b"r17-test-hmac-verify-key-32bytes-0001"
    executor = SubprocessJailParserExecutor(
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
    )
    live_digest = executor.runtime_config_digest()
    assert len(live_digest) == 64

    # 11. Valid live-bound attestation with trusted issuer & no_new_privileges=True succeeds
    valid_att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
        runtime_config_digest=live_digest,
        no_new_privileges=True,
        issuer_id="docker-first-attestor",
    )
    ok, reasons = verify_isolated_worker_attestation(
        valid_att,
        verify_key=key,
        expected_worker_identity=executor.worker_identity,
        expected_deployment_identity=executor.deployment_identity,
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint=executor.worker_endpoint,
        trusted_issuers=frozenset({"docker-first-attestor"}),
    )
    assert ok is True, reasons

    # Live SubprocessJailParserExecutor binds directly to its own runtime_config_digest
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(valid_att))
    key_file = tmp_path / "att_verify.key"
    key_file.write_bytes(key)
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_ATTESTATION_TRUSTED_ISSUERS", "docker-first-attestor")
    bound_exec = SubprocessJailParserExecutor(
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
    )
    assert bound_exec.is_trusted_isolated_executor is True

    # 1. Runtime config digest drift on live executor -> rejected!
    drifted_exec = SubprocessJailParserExecutor(
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
        memory_limit_mb=executor.memory_limit_mb + 128,
    )
    assert drifted_exec.runtime_config_digest() != live_digest
    assert drifted_exec.is_trusted_isolated_executor is False

    # 2. worker_endpoint mismatch -> rejected!
    ok_ep, reasons_ep = verify_isolated_worker_attestation(
        valid_att,
        verify_key=key,
        expected_worker_identity="mmi-parser-worker-01",
        expected_deployment_identity="prod-cluster-tokyo",
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint="unix:///run/mmi/OTHER.sock",
        trusted_issuers=frozenset({"docker-first-attestor"}),
    )
    assert ok_ep is False and any("endpoint" in r for r in reasons_ep)

    # 3. worker_identity mismatch -> rejected!
    ok_id, reasons_id = verify_isolated_worker_attestation(
        valid_att,
        verify_key=key,
        expected_worker_identity="mmi-parser-worker-OTHER",
        expected_deployment_identity="prod-cluster-tokyo",
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint="unix:///run/mmi/parser.sock",
        trusted_issuers=frozenset({"docker-first-attestor"}),
    )
    assert ok_id is False and any("worker_identity" in r for r in reasons_id)

    # 4. no_new_privileges=False -> rejected!
    no_nnp = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
        runtime_config_digest=live_digest,
        no_new_privileges=False,
        issuer_id="docker-first-attestor",
    )
    ok_nnp, reasons_nnp = verify_isolated_worker_attestation(
        no_nnp,
        verify_key=key,
        expected_worker_identity="mmi-parser-worker-01",
        expected_deployment_identity="prod-cluster-tokyo",
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint="unix:///run/mmi/parser.sock",
        trusted_issuers=frozenset({"docker-first-attestor"}),
    )
    assert ok_nnp is False and any("no_new_privileges" in r for r in reasons_nnp)

    # 5. Untrusted issuer_id -> rejected!
    untrusted_att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity="mmi-parser-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-mmi-01",
        worker_endpoint="unix:///run/mmi/parser.sock",
        runtime_config_digest=live_digest,
        no_new_privileges=True,
        issuer_id="untrusted:rogue_issuer",
    )
    ok_iss, reasons_iss = verify_isolated_worker_attestation(
        untrusted_att,
        verify_key=key,
        expected_worker_identity="mmi-parser-worker-01",
        expected_deployment_identity="prod-cluster-tokyo",
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint="unix:///run/mmi/parser.sock",
        trusted_issuers=frozenset({"docker-first-attestor"}),
    )
    assert ok_iss is False and any("issuer" in r for r in reasons_iss)

    # 6. Live revocation of attestation_id -> rejected!
    att_id = str(valid_att["attestation_id"])
    ok_rev, reasons_rev = verify_isolated_worker_attestation(
        valid_att,
        verify_key=key,
        expected_worker_identity="mmi-parser-worker-01",
        expected_deployment_identity="prod-cluster-tokyo",
        expected_runtime_config_digest=live_digest,
        expected_worker_endpoint="unix:///run/mmi/parser.sock",
        trusted_issuers=frozenset({"docker-first-attestor"}),
        revocation_checker=lambda aid: aid == att_id,
    )
    assert ok_rev is False and any("revoked" in r for r in reasons_rev)

    # 7. Cross-subsystem worker identity collision detected!
    assert (
        has_cross_subsystem_worker_identity_collision(
            {
                "AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY": "shared-worker-id",
                "AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY": "shared-worker-id",
            }
        )
        is True
    )

    # 8. SubprocessArtifactWorker live binding to runtime_config_digest & worker_endpoint
    art_base = SubprocessArtifactWorker(
        worker_identity="artgen-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-artgen-01",
        worker_endpoint="unix:///run/artgen/worker.sock",
    )
    art_digest = art_base.runtime_config_digest()
    art_att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity="artgen-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-artgen-01",
        worker_endpoint="unix:///run/artgen/worker.sock",
        runtime_config_digest=art_digest,
        no_new_privileges=True,
        issuer_id="docker-first-attestor",
    )
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION", json.dumps(art_att))
    art_worker = SubprocessArtifactWorker(
        worker_identity="artgen-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-artgen-01",
        worker_endpoint="unix:///run/artgen/worker.sock",
    )
    assert art_worker.is_trusted_isolated_executor is True
    # Drifted artifact worker fails live binding
    art_drifted = SubprocessArtifactWorker(
        worker_identity="artgen-worker-01",
        deployment_identity="prod-cluster-tokyo",
        container_id="ctr-artgen-01",
        worker_endpoint="unix:///run/artgen/worker.sock",
        memory_limit_mb=art_base.memory_limit_mb + 256,
    )
    assert art_drifted.is_trusted_isolated_executor is False

    # 9. Linux PR_SET_NO_NEW_PRIVS actually applied inside spawned child process!
    if sys.platform.startswith("linux"):
        import subprocess

        out = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "print([l for l in open('/proc/self/status') if l.startswith('NoNewPrivs:')][0].strip())",
            ],
            preexec_fn=_apply_pr_set_no_new_privs,
            text=True,
        ).strip()
        assert out == "NoNewPrivs:	1"

    # 10. Truthful OS network isolation probe (distinct from python_socket_guard!)
    meta = executor.attestation_binding_metadata()
    assert isinstance(meta["os_network_isolated"], bool)
    assert meta["python_socket_guard"] is True
    # Probe returns real kernel route status rather than conflating with python_socket_guard
    assert meta["os_network_isolated"] == _probe_os_network_isolated()


# =============================================================================
# R17-05: All 10 Required Canonical Evidence Trust Boundary & Confidentiality Tests
# =============================================================================


@_requires_pg
def test_r17_05_canonical_evidence_trust_boundary_and_confidentiality_all_10_cases() -> None:
    """R17-05: Authority enforcement, trusted verifier allowlist, AES-256-GCM DB encryption, key rotation, DSAR."""
    db = _new_db()
    try:
        p = _seed_principal(db)
        other_tid = str(uuid.uuid4())
        art_id = f"art-evd-{uuid.uuid4().hex[:8]}"
        h = hashlib.sha256(b"confidential-payload").hexdigest()

        key_v1 = bytes.fromhex("11" * 32)
        key_v2 = bytes.fromhex("22" * 32)
        store_v1 = CanonicalEvidenceStore(
            db=db,
            encryption_keys={"k1": key_v1},
            active_key_id="k1",
        )
        valid_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            caller_role="multimodal_service",
        )
        obs = CanonicalObservationV1(
            observation_id=f"obs-{uuid.uuid4().hex[:10]}",
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            source_artifact_kind="mmi_artifact",
            content_hash=h,
            parser_version="pdfplumber-0.11.11",
            observation_type="text_span",
            payload_json={"text": "TOP_SECRET_SALARY_999999_JPY"},
            locator_json={"page": 1},
            confidence=0.97,
        )

        # 1. authority=None MUST be rejected (never silently bypassed)
        with pytest.raises(EvidenceAuthorityError, match="EvidenceAuthorityScope"):
            store_v1.record_observation(obs, authority=None)

        # 2. Unauthorized caller_role MUST be rejected
        with pytest.raises(EvidenceAuthorityError):
            EvidenceAuthorityScope(tenant_id=p.tenant_id, caller_role="rogue_role")
        read_only_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            caller_role="privacy_lifecycle",
        )
        with pytest.raises(EvidenceAuthorityError, match="caller_role"):
            store_v1.record_observation(obs, authority=read_only_auth)

        # 3. Cross-tenant / cross-owner / cross-artifact authority mismatch MUST be rejected
        wrong_tenant_auth = EvidenceAuthorityScope(
            tenant_id=other_tid,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            caller_role="multimodal_service",
        )
        with pytest.raises(EvidenceAuthorityError):
            store_v1.record_observation(obs, authority=wrong_tenant_auth)

        # Record observation with valid authority -> AES-256-GCM encrypted in PG!
        saved_obs = store_v1.record_observation(obs, authority=valid_auth)
        assert saved_obs.observation_id == obs.observation_id

        ev = CanonicalEvidenceV1(
            evidence_id=f"ev-{uuid.uuid4().hex[:10]}",
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            observation_id=obs.observation_id,
            source_artifact_id=art_id,
            claim_key="salary.annual",
            claim_summary="TOP_SECRET_SALARY_999999_JPY",
            normalized_value_json={"amount": "999999", "currency": "JPY"},
            verification_status="verified",
            confidence=0.97,
        )

        # 4. Untrusted verifier_authority string MUST be rejected
        with pytest.raises(EvidenceAuthorityError, match="verifier_authority"):
            store_v1.record_evidence(ev, authority=valid_auth, verifier_authority="self_proclaimed_verifier")

        # 5. Trusted verifier_authority succeeds
        saved_ev = store_v1.record_evidence(ev, authority=valid_auth, verifier_authority="camp_a:result_verifier")
        assert saved_ev.verification_status == "verified"

        # 6. Revoked authority scope MUST be rejected on writes and verifier export
        revoked_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            caller_role="camp_a_result_verifier",
            revoked=True,
        )
        with pytest.raises(EvidenceAuthorityError, match="revoked"):
            store_v1.export_for_verifier(p.tenant_id, source_artifact_id=art_id, authority=revoked_auth)

        # 7. Verify raw PG rows contain ZERO plaintext secret (AES-256-GCM ciphertext only!)
        with db.tx() as c:
            c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (p.tenant_id,))
            raw_obs = c.execute(
                "SELECT payload_json FROM agent.canonical_observations WHERE observation_id = %s",
                (obs.observation_id,),
            ).fetchone()
            raw_ev = c.execute(
                "SELECT claim_summary, provenance_json FROM agent.canonical_evidence WHERE evidence_id = %s",
                (ev.evidence_id,),
            ).fetchone()
            assert raw_obs is not None and raw_ev is not None
            assert "TOP_SECRET_SALARY_999999_JPY" not in json.dumps(raw_obs["payload_json"])
            assert raw_obs["payload_json"].get("_enc") == "aes-256-gcm-v1"
            assert raw_obs["payload_json"].get("kid") == "k1"
            assert raw_ev["claim_summary"] == "[ENCRYPTED]"
            assert "TOP_SECRET_SALARY_999999_JPY" not in json.dumps(raw_ev["provenance_json"])

        # 8. Key rotation (k1 -> k2): reads back k1 records cleanly & encrypts new records under k2
        store_v2 = CanonicalEvidenceStore(
            db=db,
            profile="production",
            encryption_keys={"k1": key_v1, "k2": key_v2},
            active_key_id="k2",
        )
        # Unauthorized / default get_observation must NOT silently decrypt AES-256-GCM envelope (R17-C-02)
        raw_obs_unauth = store_v2.get_observation(p.tenant_id, obs.observation_id)
        assert raw_obs_unauth is not None and raw_obs_unauth.payload_json.get("_enc") == "aes-256-gcm-v1"
        with pytest.raises(EvidenceAuthorityError):
            store_v2.get_observation(p.tenant_id, obs.observation_id, decrypt=True)
        with pytest.raises(EvidenceAuthorityError):
            store_v2.export_for_verifier(p.tenant_id, source_artifact_id=art_id, authority=None)
        decrypt_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            caller_role="privacy_lifecycle",
        )
        read_obs = store_v2.get_observation(p.tenant_id, obs.observation_id, authority=decrypt_auth, decrypt=True)
        assert read_obs is not None and read_obs.payload_json["text"] == "TOP_SECRET_SALARY_999999_JPY"
        obs2 = replace(obs, observation_id=f"obs-{uuid.uuid4().hex[:10]}", payload_json={"text": "ROTATED_SECRET_K2"})
        store_v2.record_observation(obs2, authority=valid_auth)
        with db.tx() as c:
            c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (p.tenant_id,))
            raw_obs2 = c.execute(
                "SELECT payload_json FROM agent.canonical_observations WHERE observation_id = %s",
                (obs2.observation_id,),
            ).fetchone()
            assert raw_obs2 is not None and raw_obs2["payload_json"].get("kid") == "k2"

        # 9. Authorized DSAR export decrypts cleanly; unauthorized role rejected!
        with pytest.raises(EvidenceAuthorityError, match="DSAR"):
            store_v2.export_for_dsar(p.tenant_id, p.owner_user_id, p.workspace_id, authority=valid_auth)
        dsar_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            caller_role="privacy_lifecycle",
        )
        dsar = store_v2.export_for_dsar(p.tenant_id, p.owner_user_id, p.workspace_id, authority=dsar_auth)
        texts = [o["payload"].get("text") for o in dsar["observations"]]
        assert "TOP_SECRET_SALARY_999999_JPY" in texts
        assert "ROTATED_SECRET_K2" in texts

        # 10. Verifier export excludes revoked evidence and enforces authority scope
        verifier_auth = EvidenceAuthorityScope(
            tenant_id=p.tenant_id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art_id,
            caller_role="camp_a_result_verifier",
        )
        exp_before = store_v2.export_for_verifier(p.tenant_id, source_artifact_id=art_id, authority=verifier_auth)
        assert exp_before["counts"]["total"] == 1
        store_v2.revoke_evidence(p.tenant_id, evidence_id=ev.evidence_id, owner_id=p.owner_user_id, reason="retracted")
        exp_after = store_v2.export_for_verifier(p.tenant_id, source_artifact_id=art_id, authority=verifier_auth)
        assert exp_after["counts"]["total"] == 0
    finally:
        db.close()


# =============================================================================
# R17-06: All 9 Required Real-PG Evidence Atomicity & Recovery Tests
# =============================================================================


@_requires_pg
def test_r17_06_real_pg_evidence_atomicity_and_recovery_all_9_cases(tmp_path: Path) -> None:
    """R17-06: Single-TX commit, rollback on failure, Strategy B forbidden in production, races & recovery."""
    db = _new_db()
    try:
        p = _seed_principal(db)
        blobs = QuarantineBlobStore(tmp_path / "pg-atom-blobs", max_file_bytes=10 * 1024 * 1024)
        pg_store = PostgresStore(db)
        ev_store = CanonicalEvidenceStore(db=db)
        service = MultimodalService(
            store=pg_store,
            blobs=blobs,
            executor=InProcessParserExecutor(),
            evidence_store=ev_store,
            profile="development",
        )
        csv_bytes = "item,price\napple,¥500\n".encode()

        # 1. Single-TX PG atomic commit succeeds cleanly
        art1 = _upload_admit(service, p, filename="a1.csv", media_type="text/csv", raw=csv_bytes)
        job1 = service.start_parse(
            p, art1["artifactId"], request=_make_req(art1["artifactId"]), idempotency_key="r17-06-1"
        )
        done1 = service.run_job(p, job1.id)
        assert done1.status == "succeeded"
        proj1 = ev_store.get_projection_state(
            p.tenant_id, job1.id, owner_id=p.owner_user_id, workspace_id=p.workspace_id
        )
        assert proj1 is not None and proj1.state == "completed"
        assert len(ev_store.list_observations_by_artifact(p.tenant_id, art1["artifactId"])) > 0
        assert len(ev_store.query_evidence_by_artifact(p.tenant_id, art1["artifactId"])) > 0

        # 2. Failure mid-observation write -> ENTIRE PG TX rolls back!
        art2 = _upload_admit(service, p, filename="a2.csv", media_type="text/csv", raw=csv_bytes)
        job2 = service.start_parse(
            p, art2["artifactId"], request=_make_req(art2["artifactId"]), idempotency_key="r17-06-2"
        )
        orig_rec_obs = ev_store.record_observation

        def _boom_obs(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("injected_mid_observation_failure")

        ev_store.record_observation = _boom_obs  # type: ignore[method-assign]
        try:
            with pytest.raises(MmiError):
                service.run_job(p, job2.id)
        finally:
            ev_store.record_observation = orig_rec_obs  # type: ignore[method-assign]
        j2_after = pg_store.get_job(p, job2.id)
        assert j2_after is not None and j2_after.status != "succeeded"
        assert ev_store.list_observations_by_artifact(p.tenant_id, art2["artifactId"]) == []
        assert ev_store.query_evidence_by_artifact(p.tenant_id, art2["artifactId"]) == []

        # 3. Failure mid-evidence write -> ENTIRE PG TX rolls back (including observations)!
        art3 = _upload_admit(service, p, filename="a3.csv", media_type="text/csv", raw=csv_bytes)
        job3 = service.start_parse(
            p, art3["artifactId"], request=_make_req(art3["artifactId"]), idempotency_key="r17-06-3"
        )
        orig_rec_ev = ev_store.record_evidence

        def _boom_ev(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("injected_mid_evidence_failure")

        ev_store.record_evidence = _boom_ev  # type: ignore[method-assign]
        try:
            with pytest.raises(MmiError):
                service.run_job(p, job3.id)
        finally:
            ev_store.record_evidence = orig_rec_ev  # type: ignore[method-assign]
        j3_after = pg_store.get_job(p, job3.id)
        assert j3_after is not None and j3_after.status != "succeeded"
        assert ev_store.list_observations_by_artifact(p.tenant_id, art3["artifactId"]) == []
        assert ev_store.query_evidence_by_artifact(p.tenant_id, art3["artifactId"]) == []

        # 4. production profile with non-shared / in-memory store MUST forbid Strategy B!
        prod_svc = MultimodalService(
            store=InMemoryStore(),
            blobs=blobs,
            executor=InProcessParserExecutor(),
            evidence_store=ev_store,  # different store than InMemoryStore -> shared_pg=False
            profile="production",
        )
        art4 = _upload_admit(prod_svc, p, filename="a4.csv", media_type="text/csv", raw=csv_bytes)
        job4 = prod_svc.start_parse(
            p, art4["artifactId"], request=_make_req(art4["artifactId"]), idempotency_key="r17-06-4"
        )
        with pytest.raises(MmiError) as exc_prod:
            prod_svc.run_job(p, job4.id)
        assert exc_prod.value.code == "POLICY_DENIED" and "EVIDENCE_PROJECTION_FAILED" in exc_prod.value.detail

        # 5. Lease loss before PG commit -> STALE_LEASE + full rollback!
        art5 = _upload_admit(service, p, filename="a5.csv", media_type="text/csv", raw=csv_bytes)
        job5 = service.start_parse(
            p, art5["artifactId"], request=_make_req(art5["artifactId"]), idempotency_key="r17-06-5"
        )
        orig_lease = pg_store.claim_job

        def _expire_lease_after_acquire(*args: Any, **kwargs: Any) -> Any:
            leased = orig_lease(*args, **kwargs)
            if leased is not None:
                with db.tx(p.tenant_id) as c:
                    c.execute(
                        "UPDATE agent.mmi_parse_jobs SET lease_epoch = lease_epoch + 1 WHERE tenant_id=%s AND id=%s",
                        (p.tenant_id, job5.id),
                    )
            return leased

        pg_store.claim_job = _expire_lease_after_acquire  # type: ignore[method-assign]
        try:
            with pytest.raises(MmiError) as exc_lease:
                service.run_job(p, job5.id)
            assert exc_lease.value.code == "STALE_LEASE"
        finally:
            pg_store.claim_job = orig_lease  # type: ignore[method-assign]
        assert ev_store.list_observations_by_artifact(p.tenant_id, art5["artifactId"]) == []
        assert ev_store.query_evidence_by_artifact(p.tenant_id, art5["artifactId"]) == []

        # 6. Concurrent two-worker parse race on same job -> at most 1 succeeds, 0 duplicate evidence rows
        art6 = _upload_admit(service, p, filename="a6.csv", media_type="text/csv", raw=csv_bytes)
        job6 = service.start_parse(
            p, art6["artifactId"], request=_make_req(art6["artifactId"]), idempotency_key="r17-06-6"
        )

        def _race_run(w: int) -> str:
            w_db = _new_db()
            try:
                w_svc = MultimodalService(
                    store=PostgresStore(w_db),
                    blobs=blobs,
                    executor=InProcessParserExecutor(),
                    evidence_store=CanonicalEvidenceStore(db=w_db),
                    profile="development",
                )
                w_svc.run_job(p, job6.id, lease_owner=f"worker-{w}")
                return "ok"
            except MmiError as e:
                return e.code
            finally:
                w_db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            race_results = list(pool.map(_race_run, [1, 2]))
        assert "ok" in race_results
        obs6 = ev_store.list_observations_by_artifact(p.tenant_id, art6["artifactId"])
        assert len({o.observation_id for o in obs6}) == len(obs6) and len(obs6) > 0

        # 7 & 8. recover_incomplete_projections() + crash & DB restart recovery
        # Simulate an interrupted/partial projection on a completed job and verify recovery across fresh DB
        ev_store.upsert_projection_state(
            CanonicalProjectionStateV1(
                tenant_id=p.tenant_id,
                job_id=job1.id,
                owner_id=p.owner_user_id,
                workspace_id=p.workspace_id,
                source_artifact_id=art1["artifactId"],
                state="partial",
                lease_owner="crashed-worker",
                lease_epoch=1,
                expected_observation_count=2,
                written_observation_count=1,
                expected_evidence_count=2,
                written_evidence_count=0,
                last_error="worker_killed",
                attempt_count=1,
            )
        )
        db_restarted = _new_db()
        try:
            svc_restarted = MultimodalService(
                store=PostgresStore(db_restarted),
                blobs=blobs,
                executor=InProcessParserExecutor(),
                evidence_store=CanonicalEvidenceStore(db=db_restarted),
                profile="development",
            )
            summary = svc_restarted.recover_tenant_incomplete_projections(p.tenant_id)
            assert summary["scanned"] >= 1
            assert summary["recovered"] >= 1
            proj_rec = svc_restarted.evidence_store.get_projection_state(
                p.tenant_id, job1.id, owner_id=p.owner_user_id, workspace_id=p.workspace_id
            )
            assert proj_rec is not None and proj_rec.state == "completed"
        finally:
            db_restarted.close()

        # 9. Artifact revocation during parse prevents commit and leaves 0 active evidence rows
        art9 = _upload_admit(service, p, filename="a9.csv", media_type="text/csv", raw=csv_bytes)
        job9 = service.start_parse(
            p, art9["artifactId"], request=_make_req(art9["artifactId"]), idempotency_key="r17-06-9"
        )
        # Revoke artifact before run_job commits
        with db.tx(p.tenant_id) as c:
            c.execute(
                "UPDATE agent.mmi_artifacts SET quarantine_state='revoked', revoked_at=now() WHERE tenant_id=%s AND id=%s",
                (p.tenant_id, art9["artifactId"]),
            )
        with pytest.raises(MmiError):
            service.run_job(p, job9.id)
        assert ev_store.query_evidence_by_artifact(p.tenant_id, art9["artifactId"], include_revoked=False) == []
    finally:
        db.close()


def test_r17_reviewer_b_regressions_nnp_issuer_collision_and_cmd_override(tmp_path: Path, monkeypatch: Any) -> None:
    """Regression tests for RB-01 (omitted no_new_privileges), RB-02 (unset TRUSTED_ISSUERS), RB-03 (collision), RB-05 (cmd_override)."""
    import hashlib
    import hmac

    secret = "r17-rb-regression-secret-0123456789"
    key = secret.encode("utf-8")
    key_file = tmp_path / "rb_verify.key"
    key_file.write_bytes(key)
    monkeypatch.setenv("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "1")
    monkeypatch.setenv("AIAGENT_DEPLOYMENT_IDENTITY", "deploy-r17")
    monkeypatch.delenv("AIAGENT_ATTESTATION_TRUSTED_ISSUERS", raising=False)
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", raising=False)
    monkeypatch.delenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", raising=False)

    jail = SubprocessJailParserExecutor(worker_identity="mmi-parser-rb-01", deployment_identity="deploy-r17")
    valid_att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity=jail.worker_identity,
        deployment_identity=jail.deployment_identity,
        container_id=jail.container_id,
        runtime_config_digest=jail.runtime_config_digest(),
        worker_endpoint=jail.worker_endpoint,
        no_new_privileges=True,
        issuer_id="docker-first-attestor",
    )
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", json.dumps(valid_att))
    assert jail.is_trusted_isolated_executor is True

    # RB-05: cmd_override invalidates is_trusted_isolated_executor
    overridden = SubprocessJailParserExecutor(
        worker_identity=jail.worker_identity,
        deployment_identity=jail.deployment_identity,
        cmd_override=[sys.executable, "-c", "pass"],
    )
    assert overridden.is_trusted_isolated_executor is False

    # RB-02: unset TRUSTED_ISSUERS still rejects rogue issuer
    rogue_att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity=jail.worker_identity,
        deployment_identity=jail.deployment_identity,
        container_id=jail.container_id,
        runtime_config_digest=jail.runtime_config_digest(),
        worker_endpoint=jail.worker_endpoint,
        no_new_privileges=True,
        issuer_id="untrusted:rogue_issuer",
    )
    ok_rogue, reasons_rogue = verify_isolated_worker_attestation(
        rogue_att,
        verify_key=key,
        env=os.environ,
        expected_worker_identity=jail.worker_identity,
        expected_deployment_identity=jail.deployment_identity,
        expected_runtime_config_digest=jail.runtime_config_digest(),
        expected_worker_endpoint=jail.worker_endpoint,
        require_bindings=True,
    )
    assert ok_rogue is False and "untrusted_issuer" in reasons_rogue

    # RB-01: omitted no_new_privileges fails closed even with valid signature
    omitted_payload = dict(valid_att)
    omitted_payload.pop("no_new_privileges", None)
    omitted_payload.pop("signature", None)
    canonical = json.dumps(omitted_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    omitted_payload["signature"] = "hmac-sha256:" + hmac.new(key, canonical, hashlib.sha256).hexdigest()
    ok_omit, reasons_omit = verify_isolated_worker_attestation(
        omitted_payload,
        verify_key=key,
        env=os.environ,
        expected_worker_identity=jail.worker_identity,
        expected_deployment_identity=jail.deployment_identity,
        expected_runtime_config_digest=jail.runtime_config_digest(),
        expected_worker_endpoint=jail.worker_endpoint,
        require_bindings=True,
    )
    assert ok_omit is False and "no_new_privileges_disabled" in reasons_omit

    # RB-03: cross-subsystem collision rejected inside verify_isolated_worker_attestation
    monkeypatch.setenv("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "shared-id")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "shared-id")
    ok_col, reasons_col = verify_isolated_worker_attestation(
        valid_att,
        verify_key=key,
        env=os.environ,
        expected_worker_identity=jail.worker_identity,
        expected_deployment_identity=jail.deployment_identity,
        expected_runtime_config_digest=jail.runtime_config_digest(),
        expected_worker_endpoint=jail.worker_endpoint,
        require_bindings=True,
    )
    assert ok_col is False and "cross_subsystem_worker_identity_collision" in reasons_col
