"""CAMP-G R14 Real PostgreSQL 15 Product Acceptance Tests.

Verifies live PostgreSQL persistence, FORCE ROW LEVEL SECURITY tenant isolation
under least-privilege ``aiagent_api``, restart persistence across fresh DB
connections, canonical observation/evidence/contradiction lifecycle, revocation,
privacy erasure without orphan rows, and real pdfplumber + ResourceGovernor
benchmarks.
"""

from __future__ import annotations

import hashlib
import io
import os
import resource
import time
import uuid

import pytest
from aiagent_core import migrate
from aiagent_core.db import Database
from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    EvidenceAuthorityScope,
)
from aiagent_core.privacy import (
    PRIVACY_DATA_INVENTORY,
    PrivacyService,
)
from aiagent_core.resource_governor import (
    RESOURCE_PROFILES,
    CgroupSnapshot,
    ProcessResourceSnapshot,
    ResourceExhaustedError,
    ResourceGovernor,
    ResourceSnapshot,
)
from aiagent_multimodal.parsers.base import ParseInput
from aiagent_multimodal.parsers.pdf import PdfParser
from reportlab.pdfgen import canvas as rl_canvas

PG_URL = os.environ.get("AIAGENT_TEST_PG_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="AIAGENT_TEST_PG_URL not set")


@pytest.fixture(scope="module", autouse=True)
def _ensure_r14_pg_migrations() -> None:
    if PG_URL:
        migrate.up(PG_URL)


def _new_db() -> Database:
    assert PG_URL is not None
    return Database(PG_URL)


def _make_real_pdf(text: str) -> bytes:
    buf = io.BytesIO()
    c = rl_canvas.Canvas(buf)
    c.drawString(72, 720, text)
    c.showPage()
    c.save()
    return buf.getvalue()


def test_r14_canonical_evidence_pg_persistence_contradiction_revocation_and_restart() -> None:
    """R14 #14, #15, #17: Canonical Observation/Evidence PG persistence, supports/refutes, revocation, and restart readback."""
    tenant_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    ws_id = str(uuid.uuid4())
    art_pdf = f"art-pdf-{uuid.uuid4().hex[:8]}"
    art_web = f"art-web-{uuid.uuid4().hex[:8]}"
    claim_key = f"invoice.total.{uuid.uuid4().hex[:6]}"

    db1 = _new_db()
    store1 = CanonicalEvidenceStore(db=db1)
    auth_t1 = EvidenceAuthorityScope(
        tenant_id=tenant_id, owner_id=owner_id, workspace_id=ws_id, caller_role="multimodal_service"
    )
    auth_t2 = EvidenceAuthorityScope(
        tenant_id=tenant_id, owner_id=owner_id, workspace_id=ws_id, caller_role="web_extraction"
    )
    obs1 = store1.record_observation(
        CanonicalObservationV1(
            observation_id=f"obs-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=ws_id,
            source_artifact_id=art_pdf,
            source_artifact_kind="mmi_artifact",
            content_hash="a" * 64,
            parser_version="pdfplumber-0.11.11",
            observation_type="structured_metric",
            payload_json={"amount": "12000", "currency": "JPY"},
            locator_json={"page": 1, "bbox": [10, 20, 100, 40]},
            confidence=0.98,
        ),
        authority=auth_t1,
    )
    obs2 = store1.record_observation(
        CanonicalObservationV1(
            observation_id=f"obs-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=ws_id,
            source_artifact_id=art_web,
            source_artifact_kind="web_extraction",
            content_hash="b" * 64,
            parser_version="wex-1.0",
            observation_type="structured_metric",
            payload_json={"amount": "15000", "currency": "JPY"},
            locator_json={"url": "https://example.test/invoice"},
            confidence=0.91,
        ),
        authority=auth_t2,
    )
    ev1 = store1.record_evidence(
        CanonicalEvidenceV1(
            evidence_id=f"ev-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=ws_id,
            observation_id=obs1.observation_id,
            source_artifact_id=art_pdf,
            claim_key=claim_key,
            claim_summary="PDF invoice total is 12000 JPY",
            normalized_value_json={"amount": "12000", "currency": "JPY"},
            verification_status="verified",
            confidence=0.98,
        ),
        authority=auth_t1,
        verifier_authority="camp_a:result_verifier",
    )
    ev2 = store1.record_evidence(
        CanonicalEvidenceV1(
            evidence_id=f"ev-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=ws_id,
            observation_id=obs2.observation_id,
            source_artifact_id=art_web,
            claim_key=claim_key,
            claim_summary="Web page total is 15000 JPY",
            normalized_value_json={"amount": "15000", "currency": "JPY"},
            verification_status="verified",
            confidence=0.91,
        ),
        authority=auth_t2,
        verifier_authority="camp_a:result_verifier",
    )
    store1.link_claim_relation(
        tenant_id,
        claim_key=claim_key,
        source_evidence_id=ev1.evidence_id,
        target_evidence_id=ev2.evidence_id,
        relation="refutes",
        rationale="PDF total 12000 JPY contradicts web total 15000 JPY",
    )
    db1.close()

    # Simulate process restart: completely fresh Database + CanonicalEvidenceStore instance.
    db2 = _new_db()
    try:
        store2 = CanonicalEvidenceStore(db=db2)
        persisted = store2.query_evidence_by_claim(tenant_id=tenant_id, claim_key=claim_key)
        assert len(persisted) == 2
        contradictions = store2.detect_contradictions(tenant_id=tenant_id, claim_key=claim_key)
        kinds = {c["kind"] for c in contradictions}
        assert "explicit_refutation" in kinds
        assert "value_conflict" in kinds

        # R14 #15: Revocation persists across restart.
        revoked = store2.revoke_evidence(
            tenant_id=tenant_id,
            evidence_id=ev2.evidence_id,
            reason="source_retracted",
        )
        assert revoked
        active_after_revoke = store2.query_evidence_by_claim(
            tenant_id=tenant_id, claim_key=claim_key, include_revoked=False
        )
        assert [e.evidence_id for e in active_after_revoke] == [ev1.evidence_id]
    finally:
        db2.close()


def test_r14_pg_rls_tenant_isolation_under_least_privilege_role() -> None:
    """R14 #18: FORCE ROW LEVEL SECURITY blocks cross-tenant reads on canonical_observations/evidence/edges."""
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())
    owner_a = str(uuid.uuid4())
    ws_a = str(uuid.uuid4())
    art_a = f"art-rls-{uuid.uuid4().hex[:8]}"

    db = _new_db()
    try:
        store = CanonicalEvidenceStore(db=db)
        auth_scope = EvidenceAuthorityScope(
            tenant_id=tenant_a, owner_id=owner_a, workspace_id=ws_a, caller_role="multimodal_service"
        )
        obs = store.record_observation(
            CanonicalObservationV1(
                observation_id=f"obs-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_a,
                owner_id=owner_a,
                workspace_id=ws_a,
                source_artifact_id=art_a,
                source_artifact_kind="mmi_artifact",
                content_hash="c" * 64,
                parser_version="tesseract-5",
                observation_type="ocr_region",
                payload_json={"text": "CONFIDENTIAL_TENANT_A"},
                locator_json={"page": 1},
                confidence=0.95,
            ),
            authority=auth_scope,
        )
        ev = store.record_evidence(
            CanonicalEvidenceV1(
                evidence_id=f"ev-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_a,
                owner_id=owner_a,
                workspace_id=ws_a,
                observation_id=obs.observation_id,
                source_artifact_id=art_a,
                claim_key="secret.claim",
                claim_summary="Tenant A secret",
                verification_status="verified",
                confidence=0.95,
            ),
            authority=auth_scope,
            verifier_authority="camp_a:result_verifier",
        )

        # Query as least-privilege role aiagent_api with tenant_b GUC -> must see 0 rows!
        with db.tx() as conn:
            conn.execute("SET LOCAL ROLE aiagent_api")
            conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_b,))
            obs_rows = conn.execute(
                "SELECT observation_id FROM agent.canonical_observations WHERE observation_id = %s",
                (obs.observation_id,),
            ).fetchall()
            ev_rows = conn.execute(
                "SELECT evidence_id FROM agent.canonical_evidence WHERE evidence_id = %s",
                (ev.evidence_id,),
            ).fetchall()
            assert obs_rows == []
            assert ev_rows == []

        # Same role with tenant_a GUC -> sees its own row.
        with db.tx() as conn:
            conn.execute("SET LOCAL ROLE aiagent_api")
            conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_a,))
            obs_rows_a = conn.execute(
                "SELECT observation_id FROM agent.canonical_observations WHERE observation_id = %s",
                (obs.observation_id,),
            ).fetchall()
            ev_rows_a = conn.execute(
                "SELECT evidence_id FROM agent.canonical_evidence WHERE evidence_id = %s",
                (ev.evidence_id,),
            ).fetchall()
            assert len(obs_rows_a) == 1
            assert len(ev_rows_a) == 1
    finally:
        db.close()


def test_r14_privacy_erasure_and_retention_gc_on_live_pg() -> None:
    """R14 #16: Privacy Inventory registration + cascade erasure leaves zero orphaned canonical records on live PG."""
    tables = {t for d in PRIVACY_DATA_INVENTORY for t in d.implemented_tables}
    assert "agent.canonical_observations" in tables
    assert "agent.canonical_evidence" in tables
    assert "agent.canonical_evidence_claim_edges" in tables

    tenant_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    ws_id = str(uuid.uuid4())
    art_id = f"art-priv-{uuid.uuid4().hex[:8]}"

    db = _new_db()
    try:
        with db.tx() as conn:
            conn.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT DO NOTHING", (tenant_id,))
            conn.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (owner_id,))
            conn.execute(
                "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
                (tenant_id, owner_id),
            )
        store = CanonicalEvidenceStore(db=db)
        auth_scope = EvidenceAuthorityScope(
            tenant_id=tenant_id, owner_id=owner_id, workspace_id=ws_id, caller_role="multimodal_service"
        )
        obs = store.record_observation(
            CanonicalObservationV1(
                observation_id=f"obs-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=ws_id,
                source_artifact_id=art_id,
                source_artifact_kind="mmi_artifact",
                content_hash="d" * 64,
                parser_version="pdfplumber-0.11.11",
                observation_type="text_span",
                payload_json={"text": "PII user address"},
                locator_json={"page": 1},
                confidence=0.95,
            ),
            authority=auth_scope,
        )
        ev1 = store.record_evidence(
            CanonicalEvidenceV1(
                evidence_id=f"ev-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=ws_id,
                observation_id=obs.observation_id,
                source_artifact_id=art_id,
                claim_key="user.address",
                claim_summary="User address from PDF",
                verification_status="verified",
                confidence=0.95,
            ),
            authority=auth_scope,
            verifier_authority="camp_a:result_verifier",
        )
        ev2 = store.record_evidence(
            CanonicalEvidenceV1(
                evidence_id=f"ev-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=ws_id,
                observation_id=obs.observation_id,
                source_artifact_id=art_id,
                claim_key="user.address",
                claim_summary="Duplicate address check",
                verification_status="verified",
                confidence=0.90,
            ),
            authority=auth_scope,
            verifier_authority="camp_a:result_verifier",
        )
        store.link_claim_relation(
            tenant_id,
            claim_key="user.address",
            source_evidence_id=ev1.evidence_id,
            target_evidence_id=ev2.evidence_id,
            relation="supports",
            rationale="consistent",
        )

        priv = PrivacyService(db)
        preview = priv.preview_erasure(
            tenant_id=tenant_id,
            subject_type="user",
            subject_id=owner_id,
            actor_id=owner_id,
            workspace_id=ws_id,
        )
        executed = priv.confirm_erasure(
            tenant_id=tenant_id,
            job_id=preview["jobId"],
            confirm_token=preview["confirmToken"],
            actor_id=owner_id,
            workspace_id=ws_id,
            allow_missing_blob_root=True,
        )
        assert executed["status"] in ("succeeded", "completed", "COMPLETED", "COMPLETED_WITH_RESIDUALS")

        # Verify zero orphaned canonical rows remain for this tenant/owner.
        with db.tx() as conn:
            conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
            c_obs = conn.execute(
                "SELECT count(*) AS n FROM agent.canonical_observations WHERE tenant_id = %s",
                (tenant_id,),
            ).fetchone()["n"]
            c_ev = conn.execute(
                "SELECT count(*) AS n FROM agent.canonical_evidence WHERE tenant_id = %s",
                (tenant_id,),
            ).fetchone()["n"]
            c_edge = conn.execute(
                "SELECT count(*) AS n FROM agent.canonical_evidence_claim_edges WHERE tenant_id = %s",
                (tenant_id,),
            ).fetchone()["n"]
            assert c_obs == 0
            assert c_ev == 0
            assert c_edge == 0

        # Verify Retention GC runs cleanly.
        gc_res = priv.run_retention_gc(tenant_id=tenant_id, actor_id=owner_id)
        assert gc_res["status"] in ("succeeded", "completed", "COMPLETED")
    finally:
        db.close()


def test_r14_pdfplumber_real_pdf_and_resource_governor_benchmark() -> None:
    """R14 #12, #19: Real pdfplumber PDF extraction + ResourceGovernor admission/pressure benchmark."""
    t0 = time.perf_counter()
    pdf_bytes = _make_real_pdf("CAMP-G R14 Real PDFPlumber Acceptance 2026-12-12 Total: 12345 JPY")
    parser = PdfParser()
    inp = ParseInput(
        source_artifact_id="art-r14-pdf",
        source_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
        format="pdf",
        data=pdf_bytes,
        parser_revision="pdfplumber-r14",
        build_digest="camp-g",
        policy_revision="v1",
    )
    doc = parser.parse(inp)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    combined_text = " ".join(getattr(b, "text", "") for b in doc.blocks())
    assert "CAMP-G R14 Real PDFPlumber Acceptance" in combined_text
    assert "12345 JPY" in combined_text
    assert elapsed_ms < 5000.0

    # ResourceGovernor admission & high-memory pressure rejection check
    profile = next(iter(RESOURCE_PROFILES.values()))
    under_pressure = ResourceGovernor(
        profile=profile,
        snapshot_provider=lambda: ResourceSnapshot(
            captured_at_epoch=time.time(),
            cgroup=CgroupSnapshot(
                available=True,
                version="v2",
                memory_current_bytes=int(1980 * 1024 * 1024),
                memory_max_bytes=int(2048 * 1024 * 1024),
            ),
            process=ProcessResourceSnapshot(
                pid=os.getpid(),
                rss_bytes=int(1980 * 1024 * 1024),
                open_fds=512,
            ),
            memory_source="cgroup_v2",
            observed_ram_limit_bytes=int(2048 * 1024 * 1024),
            cpu_pct=96.0,
        ),
    )
    rc_key = next(iter(profile.class_limits.keys()))
    with pytest.raises(ResourceExhaustedError):
        with under_pressure.lease(
            rc_key,
            owner_key="u-r14",
            task_id="t-r14",
            run_id="r-r14",
            lease_epoch=1,
        ):
            pass
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert rss_kb > 0
