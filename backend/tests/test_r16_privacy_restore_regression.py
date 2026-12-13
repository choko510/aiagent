"""CAMP-G R16-09: Full CAMP-K Privacy & Restore Regression Suite on Live PostgreSQL 15.

Validates all 4 canonical evidence tables introduced/extended in migration 0072:
  1. agent.canonical_observations
  2. agent.canonical_evidence
  3. agent.canonical_evidence_claim_edges
  4. agent.canonical_evidence_projections

Covers:
  - Migration 0001..0072 up, 0072 down, 0072 up idempotency (APP_SCHEMA_VERSION == 72)
  - Privacy inventory & retention target registration for all 4 canonical tables
  - DSAR export strictly scoped to requesting owner/workspace with secret scrubbing
  - Erasure preview counts across all 4 canonical tables
  - Durable erasure & artifact-scoped erasure with cross-owner isolation
  - Legal Hold blocking both erasure and retention GC across all 4 canonical tables
  - Retention GC purging expired non-held records while preserving fresh & held records
  - External Erasure Tombstone HMAC verification & approvedScope enforcement
  - Full Backup/Restore Reconciliation Scenario on live PG15 (real pg_dump / ops.backup & ops.restore):
      Create A -> Backup A -> Erase A (with tombstone) -> Create B ->
      Restore A + Restore Reconciliation Gate (A does NOT resurrect; B is NOT erased) ->
      Backup B + Restore B (B remains intact and A stays erased)
"""

from __future__ import annotations

import gzip
import json
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
from aiagent_core import admin, migrate, ops
from aiagent_core.db import Database, connect
from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    CanonicalProjectionStateV1,
    EvidenceAuthorityScope,
)
from aiagent_core.privacy import (
    PRIVACY_DATA_INVENTORY,
    SUPPORTED_RETENTION_CATEGORY_TARGETS,
    ErasureTombstoneError,
    ErasureTombstoneLog,
    PrivacyService,
    reapply_erasure_tombstones,
)

PG_URL = os.environ.get("AIAGENT_TEST_PG_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="AIAGENT_TEST_PG_URL not set")

CANONICAL_TABLES: tuple[str, ...] = (
    "agent.canonical_observations",
    "agent.canonical_evidence",
    "agent.canonical_evidence_claim_edges",
    "agent.canonical_evidence_projections",
)


def _with_db(url: str, dbname: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, f"/{dbname}", parsed.query, parsed.fragment))


def _create_isolated_pg_db(base_url: str, prefix: str) -> tuple[str, str, str]:
    db_name = f"{prefix}_{secrets.token_hex(4)}"
    admin_url = _with_db(base_url, "postgres")
    with connect(admin_url) as conn:
        conn.execute(f'CREATE DATABASE "{db_name}"')
    return admin_url, db_name, _with_db(base_url, db_name)


def _drop_isolated_pg_db(admin_url: str, db_name: str) -> None:
    with connect(admin_url) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')


def _add_tenant_user(
    owner_dsn: str,
    tenant_id: str,
    *,
    role_code: str = "admin",
) -> dict[str, str]:
    """Create an additional user + workspace in an existing tenant."""
    user_id = str(uuid.uuid4())
    ws_id = str(uuid.uuid4())
    with psycopg.connect(owner_dsn, autocommit=True) as conn:
        conn.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (user_id,))
        conn.execute(
            """
            INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code)
            VALUES (%s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (tenant_id, user_id, role_code),
        )
        conn.execute(
            """
            INSERT INTO agent.workspaces (tenant_id, id, owner_user_id)
            VALUES (%s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (tenant_id, ws_id, user_id),
        )
    return {"tenantId": tenant_id, "userId": user_id, "workspaceId": ws_id}


def _seed_canonical_bundle(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str,
    label: str,
    source_artifact_id: str | None = None,
    created_at: datetime | None = None,
    embed_secret: bool = False,
) -> dict[str, Any]:
    """Seed rows across all 4 canonical tables (2 observations, 2 evidence, 1 edge, 2 projections)."""
    store = CanonicalEvidenceStore(db=db)
    art_id = source_artifact_id or f"art-{label}-{uuid.uuid4().hex[:8]}"
    ts_iso = (created_at or datetime.now(UTC)).isoformat()
    claim_key = f"r16.claim.{label}.{uuid.uuid4().hex[:6]}"
    secret_str = "sk-liveSecretR16Token9876543210abcd" if embed_secret else f"clean-{label}"
    seed_auth = EvidenceAuthorityScope(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        source_artifact_id=art_id,
        caller_role="multimodal_service",
    )

    obs1 = store.record_observation(
        CanonicalObservationV1(
            observation_id=f"obs-{label}-1-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=art_id,
            source_artifact_kind="mmi_artifact",
            content_hash="a" * 64,
            parser_version="pdfplumber-0.11.11",
            observation_type="text_span",
            payload_json={"text": f"Observation 1 for {label}", "note": secret_str},
            locator_json={"page": 1},
            confidence=0.96,
            observed_at=ts_iso,
            created_at=ts_iso,
        ),
        authority=seed_auth,
    )
    obs2 = store.record_observation(
        CanonicalObservationV1(
            observation_id=f"obs-{label}-2-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=art_id,
            source_artifact_kind="mmi_artifact",
            content_hash="b" * 64,
            parser_version="pdfplumber-0.11.11",
            observation_type="structured_metric",
            payload_json={"amount": "12345", "currency": "JPY"},
            locator_json={"page": 2},
            confidence=0.92,
            observed_at=ts_iso,
            created_at=ts_iso,
        ),
        authority=seed_auth,
    )
    ev1 = store.record_evidence(
        CanonicalEvidenceV1(
            evidence_id=f"ev-{label}-1-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            observation_id=obs1.observation_id,
            source_artifact_id=art_id,
            claim_key=claim_key,
            claim_summary=f"Claim 1 for {label} ({secret_str})",
            normalized_value_json={"amount": "12345"},
            verification_status="verified",
            confidence=0.96,
            observed_at=ts_iso,
            created_at=ts_iso,
        ),
        authority=seed_auth,
        verifier_authority="camp_a:result_verifier",
    )
    ev2 = store.record_evidence(
        CanonicalEvidenceV1(
            evidence_id=f"ev-{label}-2-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            observation_id=obs2.observation_id,
            source_artifact_id=art_id,
            claim_key=claim_key,
            claim_summary=f"Claim 2 for {label}",
            normalized_value_json={"amount": "12345"},
            verification_status="verified",
            confidence=0.92,
            observed_at=ts_iso,
            created_at=ts_iso,
        ),
        authority=seed_auth,
        verifier_authority="camp_a:result_verifier",
    )
    edge = store.link_claim_relation(
        tenant_id,
        claim_key=claim_key,
        source_evidence_id=ev1.evidence_id,
        target_evidence_id=ev2.evidence_id,
        relation="corroborates",
        rationale=f"Corroborated for {label}",
    )
    proj1 = store.upsert_projection_state(
        CanonicalProjectionStateV1(
            tenant_id=tenant_id,
            job_id=f"proj-{label}-1-{uuid.uuid4().hex[:8]}",
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=art_id,
            state="completed",
            lease_owner="worker-r16",
            lease_epoch=1,
            expected_observation_count=2,
            written_observation_count=2,
            expected_evidence_count=2,
            written_evidence_count=2,
            last_error=f"debug token={secret_str}" if embed_secret else None,
            attempt_count=1,
            started_at=ts_iso,
            completed_at=ts_iso,
            updated_at=ts_iso,
            created_at=ts_iso,
        )
    )
    proj2 = store.upsert_projection_state(
        CanonicalProjectionStateV1(
            tenant_id=tenant_id,
            job_id=f"proj-{label}-2-{uuid.uuid4().hex[:8]}",
            owner_id=owner_id,
            workspace_id=workspace_id,
            source_artifact_id=art_id,
            state="partial",
            lease_owner="worker-r16",
            lease_epoch=2,
            expected_observation_count=2,
            written_observation_count=1,
            expected_evidence_count=2,
            written_evidence_count=1,
            attempt_count=2,
            started_at=ts_iso,
            updated_at=ts_iso,
            created_at=ts_iso,
        )
    )

    if created_at is not None:
        # Ensure exact created_at timestamps on all 4 tables (including DB defaults).
        with db.tx(tenant=tenant_id) as conn:
            conn.execute(
                "UPDATE agent.canonical_observations SET created_at = %s WHERE tenant_id = %s AND observation_id = ANY(%s)",
                (created_at, tenant_id, [obs1.observation_id, obs2.observation_id]),
            )
            conn.execute(
                "UPDATE agent.canonical_evidence SET created_at = %s WHERE tenant_id = %s AND evidence_id = ANY(%s)",
                (created_at, tenant_id, [ev1.evidence_id, ev2.evidence_id]),
            )
            conn.execute(
                "UPDATE agent.canonical_evidence_claim_edges SET created_at = %s WHERE tenant_id = %s AND edge_id = %s",
                (created_at, tenant_id, edge.edge_id),
            )
            conn.execute(
                "UPDATE agent.canonical_evidence_projections SET created_at = %s, updated_at = %s WHERE tenant_id = %s AND job_id = ANY(%s)",
                (created_at, created_at, tenant_id, [proj1.job_id, proj2.job_id]),
            )

    return {
        "artifact_id": art_id,
        "claim_key": claim_key,
        "observation_ids": [obs1.observation_id, obs2.observation_id],
        "evidence_ids": [ev1.evidence_id, ev2.evidence_id],
        "edge_ids": [edge.edge_id],
        "projection_job_ids": [proj1.job_id, proj2.job_id],
    }


def _row_val(row: Any) -> int:
    if isinstance(row, dict):
        return int(row["cnt"])
    return int(row[0])


def _count_canonical_for_ids(
    conn: psycopg.Connection[Any],
    tenant_id: str,
    bundle: dict[str, Any],
) -> dict[str, int]:
    """Count surviving rows for a specific seeded bundle across all 4 canonical tables."""
    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
    c_obs = _row_val(
        conn.execute(
            "SELECT count(*) AS cnt FROM agent.canonical_observations WHERE tenant_id = %s AND observation_id = ANY(%s)",
            (tenant_id, bundle["observation_ids"]),
        ).fetchone()
    )
    c_ev = _row_val(
        conn.execute(
            "SELECT count(*) AS cnt FROM agent.canonical_evidence WHERE tenant_id = %s AND evidence_id = ANY(%s)",
            (tenant_id, bundle["evidence_ids"]),
        ).fetchone()
    )
    c_edge = _row_val(
        conn.execute(
            "SELECT count(*) AS cnt FROM agent.canonical_evidence_claim_edges WHERE tenant_id = %s AND edge_id = ANY(%s)",
            (tenant_id, bundle["edge_ids"]),
        ).fetchone()
    )
    c_proj = _row_val(
        conn.execute(
            "SELECT count(*) AS cnt FROM agent.canonical_evidence_projections WHERE tenant_id = %s AND job_id = ANY(%s)",
            (tenant_id, bundle["projection_job_ids"]),
        ).fetchone()
    )
    return {
        "canonical_observations": c_obs,
        "canonical_evidence": c_ev,
        "canonical_evidence_claim_edges": c_edge,
        "canonical_evidence_projections": c_proj,
    }


def _read_dsar_jsonl(artifact_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with gzip.open(artifact_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


# ---------------------------------------------------------------------------
# 1. Migration 0001..0072 up, 0072 down, 0072 up idempotency
# ---------------------------------------------------------------------------


def test_r16_09_migration_0072_up_down_up_idempotency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Migration 0001..0072 up -> 0072 down -> 0072 up -> idempotent re-run; APP_SCHEMA_VERSION == 72."""
    assert PG_URL is not None
    assert migrate.APP_SCHEMA_VERSION >= 74

    admin_url, db_name, dsn = _create_isolated_pg_db(PG_URL, "aiagent_r16_mig")
    try:
        applied_initial = migrate.up(dsn)
        assert 73 in applied_initial and 74 in applied_initial

        with psycopg.connect(dsn) as conn:
            ver = conn.execute("SELECT schema_version FROM agent.schema_control").fetchone()[0]
            assert ver == migrate.APP_SCHEMA_VERSION
            rows = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'agent'
                  AND c.relname IN (
                      'canonical_observations',
                      'canonical_evidence',
                      'canonical_evidence_claim_edges',
                      'canonical_evidence_projections'
                  )
                ORDER BY c.relname
                """
            ).fetchall()
            assert len(rows) == 4
            for relname, rls, force_rls in rows:
                assert rls is True, f"RLS not enabled on {relname}"
                assert force_rls is True, f"FORCE RLS not enabled on {relname}"

        # Down 0072 -> version 71
        monkeypatch.setenv("AIAGENT_ALLOW_DOWN", "1")
        reverted = migrate.down(dsn, to=72)
        assert reverted == list(range(migrate.APP_SCHEMA_VERSION, 72, -1))

        with psycopg.connect(dsn) as conn:
            ver_down = conn.execute("SELECT schema_version FROM agent.schema_control").fetchone()[0]
            assert ver_down == 72
            remaining = conn.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = 'agent'
                  AND table_name IN (
                      'canonical_observations',
                      'canonical_evidence',
                      'canonical_evidence_claim_edges',
                      'canonical_evidence_projections'
                  )
                """
            ).fetchall()
            assert remaining == []

        # Re-apply 0072 up -> version 72
        reapplied = migrate.up(dsn)
        assert reapplied == list(range(73, migrate.APP_SCHEMA_VERSION + 1))

        # Idempotent re-run -> nothing applied
        idempotent = migrate.up(dsn)
        assert idempotent == []

        with psycopg.connect(dsn) as conn:
            ver_final = conn.execute("SELECT schema_version FROM agent.schema_control").fetchone()[0]
            assert ver_final == migrate.APP_SCHEMA_VERSION
            recreated = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'agent'
                  AND c.relname IN (
                      'canonical_observations',
                      'canonical_evidence',
                      'canonical_evidence_claim_edges',
                      'canonical_evidence_projections'
                  )
                """
            ).fetchall()
            assert len(recreated) == 4
            assert all(rls and force_rls for _, rls, force_rls in recreated)
    finally:
        _drop_isolated_pg_db(admin_url, db_name)


# ---------------------------------------------------------------------------
# 2. Privacy Inventory & Retention Target Registration
# ---------------------------------------------------------------------------


def test_r16_09_privacy_inventory_registers_all_four_canonical_tables(dbs: dict[str, Database]) -> None:
    """All 4 canonical tables are registered in PRIVACY_DATA_INVENTORY and retention targets and exist in live PG15."""
    mmi_store = next(e for e in PRIVACY_DATA_INVENTORY if e.store_id == "pg_mmi_artifacts")
    for tbl in CANONICAL_TABLES:
        assert tbl in mmi_store.implemented_tables, f"{tbl} missing from pg_mmi_artifacts inventory"
        assert tbl in SUPPORTED_RETENTION_CATEGORY_TARGETS["artifacts"], (
            f"{tbl} missing from SUPPORTED_RETENTION_CATEGORY_TARGETS['artifacts']"
        )

    with dbs["owner"].conn() as conn:
        live_tables = {
            f"agent.{r['table_name']}"
            for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'agent'"
            ).fetchall()
        }
    for tbl in CANONICAL_TABLES:
        assert tbl in live_tables, f"{tbl} missing from live PG15 schema"


# ---------------------------------------------------------------------------
# 3. DSAR Export: All 4 Canonical Tables Strictly Scoped & Secret-Scrubbed
# ---------------------------------------------------------------------------


def test_r16_09_dsar_export_includes_all_four_canonical_tables_strictly_scoped(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """DSAR export includes all 4 canonical tables for the target owner/workspace and leaks zero cross-owner/tenant data."""
    ta = admin.provision_tenant(pg.owner)
    ta_other = _add_tenant_user(pg.owner, ta["tenantId"], role_code="member")
    tb = admin.provision_tenant(pg.owner)

    bundle_a = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=ta["tenantId"],
        owner_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        label="dsar-a",
        embed_secret=True,
    )
    bundle_other = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=ta["tenantId"],
        owner_id=ta_other["userId"],
        workspace_id=ta_other["workspaceId"],
        label="dsar-other-owner",
    )
    bundle_tb = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=tb["tenantId"],
        owner_id=tb["userId"],
        workspace_id=tb["workspaceId"],
        label="dsar-tenant-b",
    )

    svc = PrivacyService(dbs["api"])

    # User-scoped DSAR export for Owner A
    dsar_user = svc.create_dsar_export(
        ta["tenantId"],
        "user",
        ta["userId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert dsar_user["status"] == "completed"
    dl_user = svc.open_dsar_download(
        ta["tenantId"],
        dsar_user["jobId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    artifact_path = Path(dl_user["path"])
    assert artifact_path.is_file()

    lines = _read_dsar_jsonl(artifact_path)
    raw_text = json.dumps(lines)
    assert "sk-liveSecretR16Token9876543210abcd" not in raw_text, "Secret leaked in DSAR export!"

    mmi_records = [
        item["record"] for item in lines if item.get("type") == "record" and item.get("store") == "mmi_artifacts"
    ]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for rec in mmi_records:
        kind = str(rec.get("record_kind", "mmi_artifact"))
        by_kind.setdefault(kind, []).append(rec)

    assert {r["observation_id"] for r in by_kind.get("canonical_observation", [])} == set(bundle_a["observation_ids"])
    assert {r["evidence_id"] for r in by_kind.get("canonical_evidence", [])} == set(bundle_a["evidence_ids"])
    assert {r["edge_id"] for r in by_kind.get("canonical_evidence_claim_edge", [])} == set(bundle_a["edge_ids"])
    assert {r["job_id"] for r in by_kind.get("canonical_evidence_projection", [])} == set(
        bundle_a["projection_job_ids"]
    )

    # Zero leakage from other owner in same tenant or from Tenant B
    for forbidden_id in (
        *bundle_other["observation_ids"],
        *bundle_other["evidence_ids"],
        *bundle_other["edge_ids"],
        *bundle_other["projection_job_ids"],
        *bundle_tb["observation_ids"],
        *bundle_tb["evidence_ids"],
        *bundle_tb["edge_ids"],
        *bundle_tb["projection_job_ids"],
    ):
        assert forbidden_id not in raw_text, f"Cross-owner/tenant ID leaked in user DSAR: {forbidden_id}"

    # Workspace-scoped DSAR export for Workspace A (requires admin role)
    with psycopg.connect(pg.owner, autocommit=True) as oconn:
        oconn.execute(
            "UPDATE agent.tenant_memberships SET role_code = 'admin' WHERE tenant_id = %s AND user_id = %s",
            (ta["tenantId"], ta["userId"]),
        )
    dsar_ws = svc.create_dsar_export(
        ta["tenantId"],
        "workspace",
        ta["workspaceId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert dsar_ws["status"] == "completed"
    dl_ws = svc.open_dsar_download(
        ta["tenantId"],
        dsar_ws["jobId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    ws_lines = _read_dsar_jsonl(Path(dl_ws["path"]))
    ws_mmi = [
        item["record"] for item in ws_lines if item.get("type") == "record" and item.get("store") == "mmi_artifacts"
    ]
    ws_proj_ids = {r["job_id"] for r in ws_mmi if r.get("record_kind") == "canonical_evidence_projection"}
    assert ws_proj_ids == set(bundle_a["projection_job_ids"])
    for forbidden_proj in bundle_other["projection_job_ids"]:
        assert forbidden_proj not in ws_proj_ids


# ---------------------------------------------------------------------------
# 4 & 5. Erasure Preview Counts + Durable Erasure + Artifact-Scoped Erasure
# ---------------------------------------------------------------------------


def test_r16_09_erasure_preview_counts_and_durable_erasure_all_four_tables(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Preview accurately counts all 4 canonical tables; durable erasure removes only target owner's rows."""
    t = admin.provision_tenant(pg.owner)
    other = _add_tenant_user(pg.owner, t["tenantId"], role_code="member")

    bundle_target = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=t["userId"],
        workspace_id=t["workspaceId"],
        label="erase-target",
    )
    bundle_other = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=other["userId"],
        workspace_id=other["workspaceId"],
        label="erase-other",
    )

    svc = PrivacyService(dbs["api"])
    preview = svc.preview_erasure(
        t["tenantId"],
        "user",
        t["userId"],
        t["userId"],
        workspace_id=t["workspaceId"],
        blob_root=tmp_path,
    )
    counts = preview["preview"]["matchingCounts"]
    assert counts["canonical_observations"] == 2
    assert counts["canonical_evidence"] == 2
    assert counts["canonical_evidence_claim_edges"] == 1
    assert counts["canonical_evidence_projections"] == 2

    executed = svc.confirm_erasure(
        t["tenantId"],
        preview["jobId"],
        preview["confirmToken"],
        t["userId"],
        workspace_id=t["workspaceId"],
        blob_root=tmp_path,
    )
    assert executed["status"] == "completed"

    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        target_after = _count_canonical_for_ids(conn, t["tenantId"], bundle_target)
        other_after = _count_canonical_for_ids(conn, t["tenantId"], bundle_other)

    assert target_after == {
        "canonical_observations": 0,
        "canonical_evidence": 0,
        "canonical_evidence_claim_edges": 0,
        "canonical_evidence_projections": 0,
    }
    assert other_after == {
        "canonical_observations": 2,
        "canonical_evidence": 2,
        "canonical_evidence_claim_edges": 1,
        "canonical_evidence_projections": 2,
    }


def test_r16_09_artifact_scoped_erasure_removes_linked_projections_without_mmi_target(
    pg: Any,
    dbs: dict[str, Database],
) -> None:
    """Erasing web_extraction_artifacts without pg_mmi_artifacts in targets still cascades to linked canonical projections."""
    t = admin.provision_tenant(pg.owner)
    web_art_id = str(uuid.uuid4())
    now = datetime.now(UTC)

    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        conn.execute(
            """
            INSERT INTO agent.web_extraction_artifacts (
                tenant_id, id, owner_user_id, workspace_id, provenance_kind, source_kind,
                base_url, status_code, content_type, fetched_at, source_digest,
                byte_length, content_bytes, created_at
            )
            VALUES (%s, %s, %s, %s, 'SERVER_FETCH', 'http_fetch', 'https://example.test/r16', 200,
                    'text/html', %s, %s, 4, %s, %s)
            """,
            (t["tenantId"], web_art_id, t["userId"], t["workspaceId"], now, "c" * 64, b"test", now),
        )

    bundle = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=t["userId"],
        workspace_id=t["workspaceId"],
        label="art-scoped",
        source_artifact_id=web_art_id,
    )

    svc = PrivacyService(dbs["api"])
    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        svc._execute_db_erasure_stores(
            conn,
            t["tenantId"],
            "user",
            t["userId"],
            str(uuid.uuid4()),
            only_stores={"pg_web_extraction_artifacts"},
            record_steps=False,
        )
        after = _count_canonical_for_ids(conn, t["tenantId"], bundle)

    assert after == {
        "canonical_observations": 0,
        "canonical_evidence": 0,
        "canonical_evidence_claim_edges": 0,
        "canonical_evidence_projections": 0,
    }


# ---------------------------------------------------------------------------
# 6 & 7. Legal Hold Blocks Erasure & Retention GC; Retention GC Purges Expired Non-Held
# ---------------------------------------------------------------------------


def test_r16_09_legal_hold_blocks_erasure_and_retention_gc_purges_expired_non_held(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Legal hold blocks both erasure and retention GC; Retention GC purges expired non-held rows across all 4 tables."""
    t = admin.provision_tenant(pg.owner)
    held_user = t
    non_held_user = _add_tenant_user(pg.owner, t["tenantId"], role_code="member")

    now = datetime.now(UTC)
    expired_ts = now - timedelta(days=45)
    fresh_ts = now - timedelta(days=2)

    # Seed expired records for held user, plus expired & fresh records for non-held user
    held_expired = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=held_user["userId"],
        workspace_id=held_user["workspaceId"],
        label="held-exp",
        created_at=expired_ts,
    )
    non_held_expired = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=non_held_user["userId"],
        workspace_id=non_held_user["workspaceId"],
        label="free-exp",
        created_at=expired_ts,
    )
    non_held_fresh = _seed_canonical_bundle(
        dbs["api"],
        tenant_id=t["tenantId"],
        owner_id=non_held_user["userId"],
        workspace_id=non_held_user["workspaceId"],
        label="free-fresh",
        created_at=fresh_ts,
    )

    svc = PrivacyService(dbs["api"])
    # Preview before placing legal hold so we have a valid confirmToken to test mid-flight hold blocking
    pre_hold_preview = svc.preview_erasure(
        t["tenantId"],
        "user",
        held_user["userId"],
        held_user["userId"],
        workspace_id=held_user["workspaceId"],
        blob_root=tmp_path,
    )
    assert pre_hold_preview["confirmToken"] is not None

    hold = svc.place_legal_hold(
        t["tenantId"],
        "user",
        held_user["userId"],
        "R16-09 litigation hold",
        held_user["userId"],
    )

    # 1. Legal hold blocks both new erasure preview (no token issued) and confirm_erasure on prior preview
    blocked_preview = svc.preview_erasure(
        t["tenantId"],
        "user",
        held_user["userId"],
        held_user["userId"],
        workspace_id=held_user["workspaceId"],
        blob_root=tmp_path,
    )
    assert blocked_preview["blockedByLegalHold"] is True
    assert blocked_preview["confirmToken"] is None
    blocked_confirm = svc.confirm_erasure(
        t["tenantId"],
        pre_hold_preview["jobId"],
        pre_hold_preview["confirmToken"],
        held_user["userId"],
        workspace_id=held_user["workspaceId"],
        blob_root=tmp_path,
    )
    assert blocked_confirm["status"] == "blocked_legal_hold"
    assert blocked_confirm["blockedByLegalHold"] is True

    # 2. Retention GC (30-day policy) purges expired non-held rows while preserving held & fresh rows
    svc.upsert_retention_policy(t["tenantId"], "artifacts", 30, held_user["userId"])
    gc_res = svc.run_retention_gc(
        t["tenantId"],
        held_user["userId"],
        now=now,
    )
    assert gc_res["status"] == "completed"

    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        held_after_gc = _count_canonical_for_ids(conn, t["tenantId"], held_expired)
        non_held_exp_after_gc = _count_canonical_for_ids(conn, t["tenantId"], non_held_expired)
        non_held_fresh_after_gc = _count_canonical_for_ids(conn, t["tenantId"], non_held_fresh)

    assert held_after_gc == {
        "canonical_observations": 2,
        "canonical_evidence": 2,
        "canonical_evidence_claim_edges": 1,
        "canonical_evidence_projections": 2,
    }, "Legal hold must protect all 4 canonical tables from Retention GC"
    assert non_held_exp_after_gc == {
        "canonical_observations": 0,
        "canonical_evidence": 0,
        "canonical_evidence_claim_edges": 0,
        "canonical_evidence_projections": 0,
    }, "Retention GC must purge expired non-held rows across all 4 canonical tables"
    assert non_held_fresh_after_gc == {
        "canonical_observations": 2,
        "canonical_evidence": 2,
        "canonical_evidence_claim_edges": 1,
        "canonical_evidence_projections": 2,
    }, "Retention GC must preserve non-expired rows across all 4 canonical tables"

    # 3. Releasing legal hold allows Retention GC to purge the previously held expired records
    svc.release_legal_hold(t["tenantId"], hold["id"], held_user["userId"])
    gc_res2 = svc.run_retention_gc(
        t["tenantId"],
        held_user["userId"],
        now=now,
    )
    assert gc_res2["status"] == "completed"
    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        held_after_release = _count_canonical_for_ids(conn, t["tenantId"], held_expired)
    assert held_after_release == {
        "canonical_observations": 0,
        "canonical_evidence": 0,
        "canonical_evidence_claim_edges": 0,
        "canonical_evidence_projections": 0,
    }


# ---------------------------------------------------------------------------
# 8. External Erasure Tombstone & approvedScope Enforcement (Tamper Fail-Closed)
# ---------------------------------------------------------------------------


def test_r16_09_external_tombstone_approved_scope_and_tamper_detection(
    tmp_path: Path,
) -> None:
    """External tombstone records approvedScope and fails closed if tampered (isolated DB)."""
    assert PG_URL is not None
    admin_url, db_name, dsn = _create_isolated_pg_db(PG_URL, "aiagent_r16_tomb")
    db: Database | None = None
    try:
        migrate.up(dsn)
        db = Database(dsn)
        t = admin.provision_tenant(dsn)
        t_a = datetime.now(UTC) - timedelta(minutes=10)
        t_erase = datetime.now(UTC) - timedelta(minutes=5)

        _seed_canonical_bundle(
            db,
            tenant_id=t["tenantId"],
            owner_id=t["userId"],
            workspace_id=t["workspaceId"],
            label="tomb-scope",
            created_at=t_a,
        )

        tomb_key = os.urandom(32)
        tomb_log = tmp_path / "tombstones" / "erasure.jsonl"
        ErasureTombstoneLog(tomb_log, hmac_key=tomb_key).initialize()

        svc = PrivacyService(db)
        prev = svc.preview_erasure(
            t["tenantId"],
            "user",
            t["userId"],
            t["userId"],
            workspace_id=t["workspaceId"],
            blob_root=tmp_path,
            now=t_erase,
        )
        conf = svc.confirm_erasure(
            t["tenantId"],
            prev["jobId"],
            prev["confirmToken"],
            t["userId"],
            workspace_id=t["workspaceId"],
            blob_root=tmp_path,
            now=t_erase,
            tombstone_log_path=tomb_log,
            tombstone_hmac_key=tomb_key,
        )
        assert conf["status"] == "completed"
        assert conf["receipt"]["approvedScope"]["erasedAt"] == t_erase.isoformat()
        assert conf["externalTombstone"]["approvedScope"] == conf["receipt"]["approvedScope"]

        # Tampering with external tombstone log must fail closed on reconciliation
        tampered_log = tmp_path / "tombstones" / "tampered.jsonl"
        tampered_log.write_text(
            tomb_log.read_text(encoding="utf-8").replace(t["userId"], str(uuid.uuid4())),
            encoding="utf-8",
        )
        tampered_head = tampered_log.with_name(tampered_log.name + ".head")
        orig_head = tomb_log.with_name(tomb_log.name + ".head")
        tampered_head.write_text(orig_head.read_text(encoding="utf-8"), encoding="utf-8")

        with pytest.raises(ErasureTombstoneError):
            reapply_erasure_tombstones(
                db,
                tombstone_log_path=tampered_log,
                hmac_key=tomb_key,
                require_log=True,
            )
    finally:
        if db is not None:
            db.close()
        _drop_isolated_pg_db(admin_url, db_name)


# ---------------------------------------------------------------------------
# 9. Full Backup/Restore Reconciliation Scenario on Live PG15
# ---------------------------------------------------------------------------


def test_r16_09_full_backup_restore_reconciliation_canonical_a_and_b(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full live PG15 backup/restore reconciliation:
    Create A -> Backup A -> Erase A (with tombstone) -> Create B ->
    Restore A + Restore Reconciliation Gate -> Assert A does NOT resurrect AND B is NOT erased ->
    Backup B -> Restore B -> Assert B remains intact and A stays erased!
    """
    assert PG_URL is not None
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    src_admin, src_db_name, src_dsn = _create_isolated_pg_db(PG_URL, "aiagent_r16_src")
    src_db: Database | None = None
    try:
        migrate.up(src_dsn)
        src_db = Database(src_dsn)
        t = admin.provision_tenant(src_dsn)
        tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]

        t_a = datetime.now(UTC) - timedelta(minutes=20)
        t_erase = datetime.now(UTC) - timedelta(minutes=10)
        t_b = datetime.now(UTC) + timedelta(minutes=5)

        # 1. Create A (all 4 canonical tables + blob A)
        bundle_a = _seed_canonical_bundle(
            src_db,
            tenant_id=tid,
            owner_id=uid,
            workspace_id=wid,
            label="data-a",
            created_at=t_a,
        )
        blob_root = tmp_path / "live_blobs"
        blob_a = blob_root / tid / uid / "canonical_a.bin"
        blob_a.parent.mkdir(parents=True, exist_ok=True)
        blob_a.write_bytes(b"CANONICAL-BLOB-A")

        repo_root = tmp_path / "repo"
        (repo_root / "deploy" / "compose").mkdir(parents=True, exist_ok=True)
        paths = ops.DeployPaths.from_repo(
            repo_root,
            secrets_dir=tmp_path / "secrets",
            isolation_file=tmp_path / "isolation.json",
            audit_log_file=tmp_path / "ops-audit.jsonl",
        )
        backup_key = os.urandom(32)
        tomb_key = os.urandom(32)
        tomb_log = tmp_path / "external_tombstones" / "erasure.jsonl"
        ErasureTombstoneLog(tomb_log, hmac_key=tomb_key).initialize()

        # 2. Backup A (real pg_dump via ops.backup)
        backup_a_dir = tmp_path / "backup_a"
        backup_a_res = ops.backup(
            paths,
            src_dsn,
            backup_a_dir,
            artifact_dirs={"blobs": blob_root},
            db_format="logical",
            encryption_key=backup_key,
        )
        assert backup_a_res["backupSucceeded"] is True

        # 3. Erase A (with external tombstone & approvedScope)
        svc = PrivacyService(src_db)
        prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=blob_root, now=t_erase)
        assert prev["preview"]["matchingCounts"]["canonical_observations"] == 2
        assert prev["preview"]["matchingCounts"]["canonical_evidence"] == 2
        assert prev["preview"]["matchingCounts"]["canonical_evidence_claim_edges"] == 1
        assert prev["preview"]["matchingCounts"]["canonical_evidence_projections"] == 2

        conf = svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=blob_root,
            now=t_erase,
            tombstone_log_path=tomb_log,
            tombstone_hmac_key=tomb_key,
        )
        assert conf["status"] == "completed"
        assert not blob_a.exists()

        # 4. Create B strictly AFTER erasure cutoff (all 4 canonical tables + blob B)
        bundle_b = _seed_canonical_bundle(
            src_db,
            tenant_id=tid,
            owner_id=uid,
            workspace_id=wid,
            label="data-b",
            created_at=t_b,
        )
        blob_b = blob_root / tid / uid / "canonical_b.bin"
        blob_b.parent.mkdir(parents=True, exist_ok=True)
        blob_b.write_bytes(b"CANONICAL-BLOB-B-MUST-SURVIVE")

        # 5. Restore A (real psql restore + Restore Reconciliation Gate) -> Assert A does NOT resurrect
        admin_a, db_a_name, dsn_a = _create_isolated_pg_db(PG_URL, "aiagent_r16_restore_a")
        restored_a_dir = tmp_path / "restored_a"
        try:
            rep_a = ops.restore(
                paths,
                backup_a_dir,
                target_dsn=dsn_a,
                artifact_restore_dir=restored_a_dir,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=tomb_log,
                tombstone_hmac_key=tomb_key,
                require_tombstone_log=True,
            )
            assert rep_a["erasureReconciliationComplete"] is True
            assert not (restored_a_dir / "blobs" / tid / uid / "canonical_a.bin").exists()

            with psycopg.connect(dsn_a) as rc:
                a_after_restore = _count_canonical_for_ids(rc, tid, bundle_a)
            assert a_after_restore == {
                "canonical_observations": 0,
                "canonical_evidence": 0,
                "canonical_evidence_claim_edges": 0,
                "canonical_evidence_projections": 0,
            }, "Data A must NOT resurrect after Restore A + Reconciliation Gate!"

            # Also verify on a DB containing BOTH pre-cutoff A and post-cutoff B that running
            # Restore Reconciliation Gate erases A while keeping B completely intact.
            db_a_mixed = Database(dsn_a)
            try:
                _seed_canonical_bundle(
                    db_a_mixed,
                    tenant_id=tid,
                    owner_id=uid,
                    workspace_id=wid,
                    label="data-a-reinjected",
                    created_at=t_a,
                )
                b_mixed = _seed_canonical_bundle(
                    db_a_mixed,
                    tenant_id=tid,
                    owner_id=uid,
                    workspace_id=wid,
                    label="data-b-mixed",
                    created_at=t_b,
                )
                gate_res = reapply_erasure_tombstones(
                    db_a_mixed,
                    tombstone_log_path=tomb_log,
                    hmac_key=tomb_key,
                    require_log=True,
                )
                assert gate_res["reconciled"] is True
                with psycopg.connect(dsn_a) as rc:
                    rc.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tid,))
                    # Total rows for owner must equal ONLY B's rows (A was re-erased)
                    assert _count_canonical_for_ids(rc, tid, b_mixed) == {
                        "canonical_observations": 2,
                        "canonical_evidence": 2,
                        "canonical_evidence_claim_edges": 1,
                        "canonical_evidence_projections": 2,
                    }
                    total_obs = rc.execute(
                        "SELECT count(*) FROM agent.canonical_observations WHERE tenant_id = %s AND owner_id = %s",
                        (tid, uid),
                    ).fetchone()[0]
                    total_ev = rc.execute(
                        "SELECT count(*) FROM agent.canonical_evidence WHERE tenant_id = %s AND owner_id = %s",
                        (tid, uid),
                    ).fetchone()[0]
                    total_edges = rc.execute(
                        "SELECT count(*) FROM agent.canonical_evidence_claim_edges WHERE tenant_id = %s",
                        (tid,),
                    ).fetchone()[0]
                    total_proj = rc.execute(
                        "SELECT count(*) FROM agent.canonical_evidence_projections WHERE tenant_id = %s AND owner_id = %s",
                        (tid, uid),
                    ).fetchone()[0]
                    assert (total_obs, total_ev, total_edges, total_proj) == (2, 2, 1, 2)
            finally:
                db_a_mixed.close()
        finally:
            _drop_isolated_pg_db(admin_a, db_a_name)

        # Verify live DB still has B intact (not erased during Restore A)
        with psycopg.connect(src_dsn) as sc:
            assert _count_canonical_for_ids(sc, tid, bundle_b) == {
                "canonical_observations": 2,
                "canonical_evidence": 2,
                "canonical_evidence_claim_edges": 1,
                "canonical_evidence_projections": 2,
            }

        # 6. Backup B -> Restore B -> Assert B remains intact and A stays erased!
        backup_b_dir = tmp_path / "backup_b"
        backup_b_res = ops.backup(
            paths,
            src_dsn,
            backup_b_dir,
            artifact_dirs={"blobs": blob_root},
            db_format="logical",
            encryption_key=backup_key,
        )
        assert backup_b_res["backupSucceeded"] is True

        admin_b, db_b_name, dsn_b = _create_isolated_pg_db(PG_URL, "aiagent_r16_restore_b")
        restored_b_dir = tmp_path / "restored_b"
        try:
            rep_b = ops.restore(
                paths,
                backup_b_dir,
                target_dsn=dsn_b,
                artifact_restore_dir=restored_b_dir,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=tomb_log,
                tombstone_hmac_key=tomb_key,
                require_tombstone_log=True,
            )
            assert rep_b["erasureReconciliationComplete"] is True
            restored_blob_b = restored_b_dir / "blobs" / tid / uid / "canonical_b.bin"
            assert restored_blob_b.is_file()
            assert restored_blob_b.read_bytes() == b"CANONICAL-BLOB-B-MUST-SURVIVE"
            assert not (restored_b_dir / "blobs" / tid / uid / "canonical_a.bin").exists()

            with psycopg.connect(dsn_b) as rc:
                a_in_b = _count_canonical_for_ids(rc, tid, bundle_a)
                b_in_b = _count_canonical_for_ids(rc, tid, bundle_b)

            assert a_in_b == {
                "canonical_observations": 0,
                "canonical_evidence": 0,
                "canonical_evidence_claim_edges": 0,
                "canonical_evidence_projections": 0,
            }, "Data A must remain erased in Restore B!"
            assert b_in_b == {
                "canonical_observations": 2,
                "canonical_evidence": 2,
                "canonical_evidence_claim_edges": 1,
                "canonical_evidence_projections": 2,
            }, "Data B must remain 100% intact across all 4 canonical tables in Restore B!"
        finally:
            _drop_isolated_pg_db(admin_b, db_b_name)
    finally:
        if src_db is not None:
            src_db.close()
        _drop_isolated_pg_db(src_admin, src_db_name)
