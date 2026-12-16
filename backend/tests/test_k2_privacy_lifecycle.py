"""Live PostgreSQL 15 integration tests for CAMP-K Phase K2 Privacy Lifecycle (R16-01..R16-05)."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import resource
import threading
import tracemalloc
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from aiagent_api.privacy_routes import build_privacy_router
from aiagent_core import admin, metrics
from aiagent_core.db import Database
from aiagent_core.privacy import (
    DSAR_EXPORT_STORE_KEYS,
    ERASABLE_STORE_IDS,
    PRIVACY_DATA_INVENTORY,
    SUPPORTED_RETENTION_CATEGORY_TARGETS,
    ErasureTombstoneError,
    PrivacyConflictError,
    PrivacyError,
    PrivacyForbiddenError,
    PrivacyNotFoundError,
    PrivacyService,
    PrivacyValidationError,
    _scrub_secrets,
    compute_confirm_token_hash,
    reapply_erasure_tombstones,
)
from aiagent_core.resources import ResourceGovernor
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from aiagent_runtime.worker import RuntimeWorker
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient


@dataclass(frozen=True)
class _TestScope:
    tenant_id: str
    user_id: str
    workspace_id: str


def _seed_ui_message_and_note(
    db_api: Database,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    message_content: str,
    note_body: str,
    created_at: datetime | None = None,
) -> tuple[str, str]:
    """Insert a UI space/channel/message/note under the authenticated api role."""
    space_id = uuid7()
    channel_id = uuid7()
    msg_id = uuid7()
    note_id = uuid7()
    ts = created_at or datetime.now(UTC)
    with db_api.tx(tenant=tenant_id) as conn:
        conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (user_id,))
        conn.execute(
            """
            INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at)
            VALUES (%s, %s, %s, %s, 'space', %s, %s, %s)
            """,
            (space_id, tenant_id, user_id, workspace_id, "Privacy Test Space", ts, ts),
        )
        conn.execute(
            """
            INSERT INTO agent.ui_channels (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, 'main', %s, %s, %s)
            """,
            (channel_id, space_id, tenant_id, user_id, workspace_id, "general", ts, ts),
        )
        conn.execute(
            """
            INSERT INTO agent.ui_messages (
                id, space_id, channel_id, tenant_id, owner_user_id, workspace_id,
                role, content, created_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, 'user', %s, %s)
            """,
            (msg_id, space_id, channel_id, tenant_id, user_id, workspace_id, message_content, ts),
        )
        conn.execute(
            """
            INSERT INTO agent.ui_notes (
                id, tenant_id, owner_user_id, workspace_id, scope_kind, scope_id,
                title, body, created_at, updated_at
            )
            VALUES (%s, %s, %s, %s, 'channel', %s, %s, %s, %s, %s)
            """,
            (note_id, tenant_id, user_id, workspace_id, channel_id, "Secret Note", note_body, ts, ts),
        )
    return msg_id, note_id


def _seed_web_extraction_artifact(
    db_api: Database,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    url: str = "https://example.com/private",
    created_at: datetime | None = None,
) -> str:
    art_id = uuid7()
    ts = created_at or datetime.now(UTC)
    payload = b"<html><body>private page</body></html>"
    digest = sha256_bytes(payload)
    with db_api.tx(tenant=tenant_id) as conn:
        conn.execute(
            """
            INSERT INTO agent.web_extraction_artifacts (
                tenant_id, id, owner_user_id, workspace_id, provenance_kind, source_kind,
                base_url, status_code, content_type, fetched_at, source_digest,
                byte_length, content_bytes, created_at
            )
            VALUES (%s, %s, %s, %s, 'SERVER_FETCH', 'http_fetch', %s, 200,
                    'text/html', %s, %s, %s, %s, %s)
            """,
            (tenant_id, art_id, user_id, workspace_id, url, ts, digest, len(payload), payload, ts),
        )
    return art_id


def _seed_task_with_goal(
    db_api: Database,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    goal_text: str,
) -> str:
    task_id = uuid7()
    goal_sha = sha256_bytes(goal_text.encode("utf-8"))
    with db_api.tx(tenant=tenant_id) as conn:
        conn.execute(
            """
            INSERT INTO agent.tasks (
                tenant_id, id, owner_user_id, workspace_id, goal_revision, status_code
            )
            VALUES (%s, %s, %s, %s, 1, 'QUEUED')
            """,
            (tenant_id, task_id, user_id, workspace_id),
        )
        conn.execute(
            """
            INSERT INTO agent.task_goal_revisions (
                tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id
            )
            VALUES (%s, %s, 1, %s, %s, %s)
            """,
            (tenant_id, task_id, goal_text, goal_sha, user_id),
        )
    return task_id


def _make_privacy_test_app(
    db_api: Database,
    *,
    resource_governor: ResourceGovernor | None = None,
    blob_root: Path | None = None,
) -> FastAPI:
    app = FastAPI()

    def auth_scope(request: Request) -> _TestScope:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="unauthenticated")
        token = auth[7:].strip()
        token_sha = sha256_bytes(token.encode("utf-8"))
        row = db_api.one(
            "SELECT tenant_id, user_id, workspace_id FROM agent.resolve_api_token(%s)",
            (token_sha,),
        )
        if row is None:
            raise HTTPException(status_code=401, detail="unauthenticated")
        return _TestScope(
            tenant_id=str(row["tenant_id"]),
            user_id=str(row["user_id"]),
            workspace_id=str(row["workspace_id"]),
        )

    app.include_router(
        build_privacy_router(
            lambda: db_api,
            auth_scope,
            resource_governor=resource_governor,
            blob_root=blob_root,
        )
    )
    return app


def _set_user_role(owner_dsn: str, tenant_id: str, user_id: str, role_code: str) -> None:
    with psycopg.connect(owner_dsn, autocommit=True) as oconn:
        oconn.execute(
            "UPDATE agent.tenant_memberships SET role_code = %s WHERE tenant_id = %s AND user_id = %s",
            (role_code, tenant_id, user_id),
        )


# ---------------------------------------------------------------------------
# 1. Migration 0071 Schema & Strict RLS Cross-Tenant Isolation
# ---------------------------------------------------------------------------


def test_migration_0071_schema_and_rls_cross_tenant_isolation(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """All 6 migration 0071 tables exist with FORCE RLS and strictly isolate Tenant A from Tenant B."""
    with dbs["owner"].conn() as conn:
        rows = conn.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'agent'
              AND c.relname IN (
                  'privacy_legal_holds',
                  'privacy_retention_policies',
                  'privacy_jobs',
                  'privacy_erasure_steps',
                  'privacy_erasure_tombstones',
                  'privacy_retention_cursors'
              )
            ORDER BY c.relname
            """
        ).fetchall()
    assert len(rows) == 6
    for row in rows:
        assert row["relrowsecurity"] is True
        assert row["relforcerowsecurity"] is True

    ta = admin.provision_tenant(pg.owner)
    tb = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])

    hold_a = svc.place_legal_hold(ta["tenantId"], "user", ta["userId"], "Litigation hold #1", ta["userId"])
    pol_a = svc.upsert_retention_policy(ta["tenantId"], "messages", 30, ta["userId"])
    dsar_a = svc.create_dsar_export(ta["tenantId"], "user", ta["userId"], ta["userId"], blob_root=tmp_path)

    assert svc.list_legal_holds(tb["tenantId"]) == []
    assert svc.list_retention_policies(tb["tenantId"]) == []
    assert svc.list_jobs(tb["tenantId"]) == []

    with pytest.raises(PrivacyNotFoundError):
        svc.get_job(tb["tenantId"], dsar_a["jobId"])

    with pytest.raises(PrivacyNotFoundError):
        svc.release_legal_hold(tb["tenantId"], hold_a["id"], tb["userId"])

    with dbs["api"].tx(tenant=tb["tenantId"]) as conn:
        assert conn.execute("SELECT * FROM agent.privacy_legal_holds WHERE id = %s", (hold_a["id"],)).fetchall() == []
        assert (
            conn.execute("SELECT * FROM agent.privacy_retention_policies WHERE id = %s", (pol_a["id"],)).fetchall()
            == []
        )
        assert conn.execute("SELECT * FROM agent.privacy_jobs WHERE id = %s", (dsar_a["jobId"],)).fetchall() == []


# ---------------------------------------------------------------------------
# 2. R16-03 — Privacy Data Inventory & Secret Scrubbing + Live PG Table Audit
# ---------------------------------------------------------------------------


def test_privacy_data_inventory_and_secret_scrubbing() -> None:
    """Inventory covers PG, blob store, tombstone log, and audit logs; scrubber redacts secrets."""
    kinds = {entry.storage_kind for entry in PRIVACY_DATA_INVENTORY}
    assert {"postgres", "blob_store", "tombstone_log", "audit_log"}.issubset(kinds)
    store_ids = {entry.store_id for entry in PRIVACY_DATA_INVENTORY}
    assert len(store_ids) == len(PRIVACY_DATA_INVENTORY)
    for entry in PRIVACY_DATA_INVENTORY:
        assert entry.location
        assert entry.category
        assert entry.retention_class
        assert entry.secret_redaction_rule
        assert entry.erasure_mode in ("delete", "anonymize", "retain_with_justification")

    scrubbed = _scrub_secrets(
        {
            "normal": "hello world",
            "api_key": "should-never-appear",
            "password_hash": "hash-value",
            "nested": {
                "text": "Using sk-proj1234567890abcdef1234 and aiag_abcdef1234567890xyz with password=TopSecret123!",
                "db": "postgresql://admin:Sup3rS3cret@db.internal:5432/prod",
            },
        }
    )
    assert scrubbed["normal"] == "hello world"
    assert scrubbed["api_key"] == "[REDACTED]"
    assert scrubbed["password_hash"] == "[REDACTED]"
    assert "sk-proj1234567890abcdef1234" not in scrubbed["nested"]["text"]
    assert "aiag_abcdef1234567890xyz" not in scrubbed["nested"]["text"]
    assert "TopSecret123!" not in scrubbed["nested"]["text"]
    assert "Sup3rS3cret" not in scrubbed["nested"]["db"]


def test_r16_03_privacy_inventory_matches_live_pg_tables_and_json(dbs: dict[str, Database]) -> None:
    """Every implemented table in PRIVACY_DATA_INVENTORY & privacy-data-inventory.json exists in live PG."""
    inv_path = Path(__file__).resolve().parents[2] / "docs/operations/privacy-data-inventory.json"
    doc = json.loads(inv_path.read_text(encoding="utf-8"))
    assert doc["totalStores"] == len(PRIVACY_DATA_INVENTORY)
    assert [s["store_id"] for s in doc["stores"]] == [e.store_id for e in PRIVACY_DATA_INVENTORY]

    # Verify all required R16-03 domains are explicitly covered
    required_store_ids = {
        "pg_memory_records",
        "pg_memory_semantic_vectors",
        "pg_connector_credentials",
        "pg_browser_sessions",
        "pg_event_subscriptions_and_watches",
        "pg_tasks",
        "pg_runs",
        "pg_persistent_goals",
        "pg_intel_evidence",
        "pg_mmi_artifacts",
        "pg_devices",
        "pg_notifications_and_outbox",
        "pg_privacy_erasure_tombstones",
    }
    actual_store_ids = {e.store_id for e in PRIVACY_DATA_INVENTORY}
    assert required_store_ids.issubset(actual_store_ids)

    with dbs["owner"].conn() as conn:
        pg_tables = {
            f"agent.{r['table_name']}"
            for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'agent'"
            ).fetchall()
        }

    for entry in PRIVACY_DATA_INVENTORY:
        for tbl in entry.implemented_tables:
            assert tbl in pg_tables, f"Inventory table {tbl} in store {entry.store_id} does not exist in PG"


# ---------------------------------------------------------------------------
# 3. DSAR Streaming Export (Tenant Isolation + Secret Scrubbing)
# ---------------------------------------------------------------------------


def test_dsar_export_streams_real_pg_records_scrubs_secrets_and_isolates_tenants(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    ta = admin.provision_tenant(pg.owner)
    tb = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="My key is sk-liveSecretKey9876543210abcd and token aiag_secretToken1234567890",
        note_body="Keep password=UltraSecretPassword99 safe",
    )
    _seed_web_extraction_artifact(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        url="https://example.com/tenant-a-page",
    )
    _seed_task_with_goal(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        goal_text="Summarize Q4 report for Tenant A",
    )

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=tb["tenantId"],
        user_id=tb["userId"],
        workspace_id=tb["workspaceId"],
        message_content="TENANT_B_CONFIDENTIAL_PAYLOAD",
        note_body="TENANT_B_PRIVATE_NOTE",
    )

    before_metric = metrics.default_registry().get("aiagent_privacy_jobs_total")
    assert before_metric is not None

    result = svc.create_dsar_export(
        ta["tenantId"],
        "user",
        ta["userId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert result["job"]["kind"] == "dsar_export"
    assert result["job"]["status"] == "completed"
    assert len(result["bundleSha256"]) == 64
    assert result["receipt"]["bundleSha256"] == result["bundleSha256"]

    recs = result["bundle"]["records"]
    assert len(recs["workspaces"]) == 1
    assert len(recs["tasks"]) == 1
    assert len(recs["task_goal_revisions"]) == 1
    assert len(recs["messages"]) == 1
    assert len(recs["notes"]) == 1
    assert len(recs["web_extraction_artifacts"]) == 1

    exported_msg = recs["messages"][0]["content"]
    exported_note = recs["notes"][0]["body"]
    assert "sk-liveSecretKey9876543210abcd" not in exported_msg
    assert "aiag_secretToken1234567890" not in exported_msg
    assert "UltraSecretPassword99" not in exported_note
    assert "[REDACTED]" in exported_msg
    assert "[REDACTED]" in exported_note

    serialized = str(result["bundle"])
    assert "TENANT_B_CONFIDENTIAL_PAYLOAD" not in serialized
    assert "TENANT_B_PRIVATE_NOTE" not in serialized
    assert tb["tenantId"] not in serialized


# ---------------------------------------------------------------------------
# 4. Erasure Workflow (Preview, Bound Token, Legal Hold, Confirm + Blobs + Tombstones)
# ---------------------------------------------------------------------------


def test_erasure_workflow_legal_hold_token_validation_and_blob_deletion(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    ta = admin.provision_tenant(pg.owner)
    tb = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="Delete me message",
        note_body="Delete me note",
    )
    _seed_web_extraction_artifact(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
    )

    blob_a = tmp_path / ta["tenantId"] / ta["userId"] / "upload.bin"
    blob_a.parent.mkdir(parents=True, exist_ok=True)
    blob_a.write_bytes(b"tenant-a-secret-blob")

    blob_b = tmp_path / tb["tenantId"] / tb["userId"] / "keep.bin"
    blob_b.parent.mkdir(parents=True, exist_ok=True)
    blob_b.write_bytes(b"tenant-b-must-stay")

    # Step A: Active legal hold blocks erasure at preview time
    hold = svc.place_legal_hold(ta["tenantId"], "user", ta["userId"], "Regulatory hold", ta["userId"])
    blocked_preview = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    assert blocked_preview["status"] == "blocked_legal_hold"
    assert blocked_preview["blockedByLegalHold"] is True
    assert blocked_preview["confirmToken"] is None
    assert len(blocked_preview["activeLegalHolds"]) == 1
    assert blob_a.exists()

    # Step B: Release legal hold -> preview succeeds and stores bound SHA-256 of confirm token
    released = svc.release_legal_hold(ta["tenantId"], hold["id"], ta["userId"])
    assert released["active"] is False
    assert released["releasedAt"] is not None

    preview = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    assert preview["status"] == "previewed"
    assert preview["blockedByLegalHold"] is False
    token = preview["confirmToken"]
    assert isinstance(token, str) and token.startswith("erasure_")
    assert preview["preview"]["matchingCounts"]["ui_messages"] == 1
    assert preview["preview"]["matchingCounts"]["ui_notes"] == 1
    assert preview["preview"]["matchingCounts"]["web_extraction_artifacts"] == 1
    assert preview["preview"]["matchingBlobCount"] == 1

    # Verify DB stores bound SHA-256 hash, never plaintext token
    with dbs["api"].tx(tenant=ta["tenantId"]) as conn:
        raw_row = conn.execute(
            "SELECT confirm_token_sha256, confirm_token_expires_at FROM agent.privacy_jobs WHERE id = %s",
            (preview["jobId"],),
        ).fetchone()
    assert raw_row is not None
    expected_bound = compute_confirm_token_hash(
        token,
        job_id=preview["jobId"],
        tenant_id=ta["tenantId"],
        subject_type="user",
        subject_id=ta["userId"],
        actor_user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        expires_at=raw_row["confirm_token_expires_at"],
    )
    assert raw_row["confirm_token_sha256"] == expected_bound
    assert raw_row["confirm_token_sha256"] != token

    # Step C: Invalid confirm token is rejected without deleting anything
    with pytest.raises(PrivacyValidationError) as exc_info:
        svc.confirm_erasure(
            ta["tenantId"],
            preview["jobId"],
            "erasure_wrong_token",
            ta["userId"],
            workspace_id=ta["workspaceId"],
            blob_root=tmp_path,
        )
    assert exc_info.value.code == "INVALID_CONFIRM_TOKEN"
    assert blob_a.exists()

    # Step D: Hold placed BETWEEN preview and confirm fails closed!
    hold2 = svc.place_legal_hold(ta["tenantId"], "tenant", ta["tenantId"], "Emergency tenant hold", ta["userId"])
    blocked_confirm = svc.confirm_erasure(
        ta["tenantId"], preview["jobId"], token, ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    assert blocked_confirm["status"] == "blocked_legal_hold"
    assert blocked_confirm["blockedByLegalHold"] is True
    assert blob_a.exists()

    # Step E: Release hold -> fresh preview -> confirm deletes PG rows + Tenant A blob + persists tombstones & receipt
    svc.release_legal_hold(ta["tenantId"], hold2["id"], ta["userId"])
    preview2 = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    confirmed = svc.confirm_erasure(
        ta["tenantId"],
        preview2["jobId"],
        preview2["confirmToken"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert confirmed["status"] == "completed"
    assert confirmed["deletedCounts"]["ui_messages"] == 1
    assert confirmed["deletedCounts"]["ui_notes"] == 1
    assert confirmed["deletedCounts"]["web_extraction_artifacts"] == 1
    assert len(confirmed["deletedBlobs"]) == 1
    assert len(confirmed["receiptSha256"]) == 64
    assert confirmed["tombstoneCount"] >= 7
    assert not blob_a.exists()
    assert blob_b.exists()

    # Single-use token cannot be replayed
    with pytest.raises(PrivacyConflictError):
        svc.confirm_erasure(
            ta["tenantId"],
            preview2["jobId"],
            preview2["confirmToken"],
            ta["userId"],
            workspace_id=ta["workspaceId"],
            blob_root=tmp_path,
        )

    persisted_job = svc.get_job(ta["tenantId"], preview2["jobId"])
    assert persisted_job["status"] == "completed"
    assert persisted_job["receipt"]["receiptSha256"] == confirmed["receiptSha256"]


# ---------------------------------------------------------------------------
# 5. Retention Policies & Bounded Global Retention GC
# ---------------------------------------------------------------------------


def test_retention_gc_respects_legal_holds_batch_limit_and_resource_governor(
    pg: Any,
    dbs: dict[str, Database],
) -> None:
    ta = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])
    now = datetime.now(UTC)
    old_ts = now - timedelta(days=45)
    fresh_ts = now - timedelta(days=1)

    p1 = svc.upsert_retention_policy(ta["tenantId"], "messages", 30, ta["userId"])
    p2 = svc.upsert_retention_policy(ta["tenantId"], "messages", 14, ta["userId"])
    assert p1["id"] == p2["id"]
    assert p2["retentionDays"] == 14
    svc.upsert_retention_policy(ta["tenantId"], "artifacts", 14, ta["userId"])
    policies = svc.list_retention_policies(ta["tenantId"])
    assert {p["dataCategory"] for p in policies} == {"artifacts", "messages"}

    _seed_web_extraction_artifact(
        dbs["api"], tenant_id=ta["tenantId"], user_id=ta["userId"], workspace_id=ta["workspaceId"], created_at=old_ts
    )
    _seed_web_extraction_artifact(
        dbs["api"], tenant_id=ta["tenantId"], user_id=ta["userId"], workspace_id=ta["workspaceId"], created_at=old_ts
    )
    _seed_web_extraction_artifact(
        dbs["api"], tenant_id=ta["tenantId"], user_id=ta["userId"], workspace_id=ta["workspaceId"], created_at=fresh_ts
    )
    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="Expired msg",
        note_body="Expired note",
        created_at=old_ts,
    )

    gov = ResourceGovernor()
    gov.enter_drain()
    deferred = svc.run_retention_gc(ta["tenantId"], ta["userId"], resource_governor=gov, now=now)
    assert deferred["deferred"] is True
    assert deferred["status"] == "queued"
    assert deferred["totalDeleted"] == 0
    gov.exit_drain()

    user_hold = svc.place_legal_hold(ta["tenantId"], "user", ta["userId"], "User hold", ta["userId"])
    skipped_user = svc.run_retention_gc(ta["tenantId"], ta["userId"], resource_governor=gov, now=now)
    assert skipped_user["status"] == "completed"
    assert skipped_user["totalDeleted"] == 0
    assert ta["userId"] in skipped_user["heldUserIdsSkipped"]
    svc.release_legal_hold(ta["tenantId"], user_hold["id"], ta["userId"])

    tenant_hold = svc.place_legal_hold(ta["tenantId"], "tenant", ta["tenantId"], "Tenant hold", ta["userId"])
    blocked_gc = svc.run_retention_gc(ta["tenantId"], ta["userId"], resource_governor=gov, now=now)
    assert blocked_gc["status"] == "blocked_legal_hold"
    assert blocked_gc["skippedLegalHold"] is True
    assert blocked_gc["totalDeleted"] == 0
    svc.release_legal_hold(ta["tenantId"], tenant_hold["id"], ta["userId"])

    bounded = svc.run_retention_gc(ta["tenantId"], ta["userId"], batch_limit=1, resource_governor=gov, now=now)
    assert bounded["status"] == "completed"
    assert bounded["totalDeleted"] == 1
    assert bounded["truncatedByBatchLimit"] is True

    full = svc.run_retention_gc(ta["tenantId"], ta["userId"], batch_limit=50, resource_governor=gov, now=now)
    assert full["status"] == "completed"
    assert full["totalDeleted"] == 3

    with dbs["api"].tx(tenant=ta["tenantId"]) as conn:
        rem = conn.execute("SELECT count(*) AS cnt FROM agent.web_extraction_artifacts").fetchone()
    assert rem is not None and int(rem["cnt"]) == 1


# ---------------------------------------------------------------------------
# 6. FastAPI /v1/privacy/* Routes End-to-End
# ---------------------------------------------------------------------------


def test_privacy_api_routes_auth_and_end_to_end(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    ta = admin.provision_tenant(pg.owner)
    tb = admin.provision_tenant(pg.owner)
    gov = ResourceGovernor()
    app = _make_privacy_test_app(dbs["api"], resource_governor=gov, blob_root=tmp_path)
    client = TestClient(app)

    headers_a = {"Authorization": f"Bearer {ta['token']}"}
    headers_b = {"Authorization": f"Bearer {tb['token']}"}

    assert client.get("/v1/privacy/inventory").status_code == 401
    assert client.get("/v1/privacy/jobs").status_code == 401
    assert client.post("/v1/privacy/dsar/export", json={}).status_code == 401
    assert client.post("/v1/privacy/erasure/preview", json={}).status_code == 401
    assert client.get("/v1/privacy/legal-holds").status_code == 401
    assert client.get("/v1/privacy/retention-policies").status_code == 401
    assert client.post("/v1/privacy/retention-gc/run", json={}).status_code == 401

    r_inv = client.get("/v1/privacy/inventory", headers=headers_a)
    assert r_inv.status_code == 200
    assert r_inv.json()["tenantId"] == ta["tenantId"]
    assert len(r_inv.json()["inventory"]) >= 20

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="API route message with sk-secretApiKey1234567890",
        note_body="API route note",
    )
    blob_file = tmp_path / ta["tenantId"] / ta["userId"] / "report.pdf"
    blob_file.parent.mkdir(parents=True, exist_ok=True)
    blob_file.write_bytes(b"%PDF-1.4")

    r_dsar = client.post(
        "/v1/privacy/dsar/export",
        headers=headers_a,
        json={"tenantId": tb["tenantId"], "subjectType": "user", "subjectId": ta["userId"]},
    )
    assert r_dsar.status_code == 200
    dsar_body = r_dsar.json()
    assert dsar_body["job"]["tenantId"] == ta["tenantId"]
    assert "sk-secretApiKey1234567890" not in str(dsar_body["bundle"])

    assert client.get(f"/v1/privacy/jobs/{dsar_body['jobId']}", headers=headers_b).status_code == 404
    assert client.get(f"/v1/privacy/jobs/{dsar_body['jobId']}", headers=headers_a).status_code == 200

    assert (
        client.post(
            "/v1/privacy/legal-holds",
            headers=headers_a,
            json={"subjectType": "user", "subjectId": ta["userId"], "reason": "Unauthorized hold"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/privacy/dsar/export",
            headers=headers_a,
            json={"subjectType": "tenant", "subjectId": ta["tenantId"]},
        ).status_code
        == 403
    )
    assert client.post("/v1/privacy/retention-gc/run", headers=headers_a, json={}).status_code == 403

    _set_user_role(pg.owner, ta["tenantId"], ta["userId"], "admin")

    r_hold = client.post(
        "/v1/privacy/legal-holds",
        headers=headers_a,
        json={"subjectType": "user", "subjectId": ta["userId"], "reason": "Audit investigation"},
    )
    assert r_hold.status_code == 201
    hold_id = r_hold.json()["legalHold"]["id"]

    r_holds = client.get("/v1/privacy/legal-holds?activeOnly=true", headers=headers_a)
    assert r_holds.status_code == 200
    assert len(r_holds.json()["legalHolds"]) == 1

    r_prev_blocked = client.post("/v1/privacy/erasure/preview", headers=headers_a, json={})
    assert r_prev_blocked.status_code == 200
    assert r_prev_blocked.json()["status"] == "blocked_legal_hold"

    r_rel = client.post(f"/v1/privacy/legal-holds/{hold_id}/release", headers=headers_a)
    assert r_rel.status_code == 200
    assert r_rel.json()["legalHold"]["active"] is False

    r_prev = client.post("/v1/privacy/erasure/preview", headers=headers_a, json={})
    assert r_prev.status_code == 200
    prev_data = r_prev.json()
    assert prev_data["status"] == "previewed"
    assert prev_data["confirmToken"]

    r_bad = client.post(
        f"/v1/privacy/erasure/{prev_data['jobId']}/confirm",
        headers=headers_a,
        json={"confirmToken": "invalid"},
    )
    assert r_bad.status_code == 403

    r_conf = client.post(
        f"/v1/privacy/erasure/{prev_data['jobId']}/confirm",
        headers=headers_a,
        json={"confirmToken": prev_data["confirmToken"]},
    )
    assert r_conf.status_code == 200
    assert r_conf.json()["status"] == "completed"
    assert not blob_file.exists()

    r_pol = client.put(
        "/v1/privacy/retention-policies",
        headers=headers_a,
        json={"dataCategory": "messages", "retentionDays": 90, "enabled": True},
    )
    assert r_pol.status_code == 200
    assert r_pol.json()["retentionPolicy"]["retentionDays"] == 90

    r_pols = client.get("/v1/privacy/retention-policies", headers=headers_a)
    assert r_pols.status_code == 200
    assert len(r_pols.json()["retentionPolicies"]) == 1

    r_gc = client.post("/v1/privacy/retention-gc/run", headers=headers_a, json={"batchLimit": 100})
    assert r_gc.status_code == 200
    assert r_gc.json()["status"] == "completed"

    r_jobs = client.get("/v1/privacy/jobs", headers=headers_a)
    assert r_jobs.status_code == 200
    kinds = {j["kind"] for j in r_jobs.json()["jobs"]}
    assert {"dsar_export", "erasure", "retention_gc"}.issubset(kinds)


# ---------------------------------------------------------------------------
# 7. R16-01 — Privacy Job Authority Closure (ALL 7 Gates on Live PG + API)
# ---------------------------------------------------------------------------


def test_r16_01_privacy_job_authority_closure_all_7_gates(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves all 7 R16-01 authority closure guarantees on real PostgreSQL 15 + FastAPI."""
    t = admin.provision_tenant(pg.owner)
    u2 = admin.add_user(pg.owner, t["tenantId"])
    u3 = admin.add_user(pg.owner, t["tenantId"])
    app = _make_privacy_test_app(dbs["api"], blob_root=tmp_path)
    client = TestClient(app)
    svc = PrivacyService(dbs["api"])

    h1 = {"Authorization": f"Bearer {t['token']}"}
    h2 = {"Authorization": f"Bearer {u2['token']}"}
    h3 = {"Authorization": f"Bearer {u3['token']}"}

    # Gate 1: Same-tenant different-user job view / list / download / cancel DENIED (403)
    dsar1 = client.post("/v1/privacy/dsar/export", headers=h1, json={}).json()
    job1_id = dsar1["jobId"]
    assert client.get(f"/v1/privacy/jobs/{job1_id}", headers=h2).status_code == 403
    assert client.get(f"/v1/privacy/dsar/{job1_id}/download", headers=h2).status_code == 403
    assert job1_id not in [j["id"] for j in client.get("/v1/privacy/jobs", headers=h2).json()["jobs"]]

    queued_dsar = client.post("/v1/privacy/dsar/export", headers=h1, json={"asyncMode": True}).json()
    assert client.post(f"/v1/privacy/dsar/{queued_dsar['jobId']}/cancel", headers=h2).status_code == 403

    # Gate 2: Another user's erasure job confirm DENIED (403), even with the valid confirm token!
    prev1 = client.post("/v1/privacy/erasure/preview", headers=h1, json={}).json()
    r_other_confirm = client.post(
        f"/v1/privacy/erasure/{prev1['jobId']}/confirm",
        headers=h2,
        json={"confirmToken": prev1["confirmToken"]},
    )
    assert r_other_confirm.status_code == 403

    # Gate 3a: Role demotion after preview denies confirm with 403!
    _set_user_role(pg.owner, t["tenantId"], t["userId"], "admin")
    prev_tenant = client.post(
        "/v1/privacy/erasure/preview",
        headers=h1,
        json={"subjectType": "tenant", "subjectId": t["tenantId"]},
    ).json()
    assert prev_tenant["status"] == "previewed"
    # Demote u1 from admin -> member BEFORE confirm
    _set_user_role(pg.owner, t["tenantId"], t["userId"], "member")
    r_demoted = client.post(
        f"/v1/privacy/erasure/{prev_tenant['jobId']}/confirm",
        headers=h1,
        json={"confirmToken": prev_tenant["confirmToken"]},
    )
    assert r_demoted.status_code == 403

    # Gate 3b: User disablement after preview denies confirm with 403!
    prev_u3 = client.post("/v1/privacy/erasure/preview", headers=h3, json={}).json()
    with psycopg.connect(pg.owner, autocommit=True) as oconn:
        oconn.execute("UPDATE agent.users SET disabled_at = now() WHERE id = %s", (u3["userId"],))
    with pytest.raises(PrivacyForbiddenError):
        svc.confirm_erasure(
            t["tenantId"],
            prev_u3["jobId"],
            prev_u3["confirmToken"],
            u3["userId"],
            workspace_id=u3["workspaceId"],
            blob_root=tmp_path,
        )

    # Gate 4: Confirm token bound to expiry, subject, actor, workspace/scope
    now_t = datetime.now(UTC)
    prev_exp = svc.preview_erasure(
        t["tenantId"],
        "user",
        u2["userId"],
        u2["userId"],
        workspace_id=u2["workspaceId"],
        confirm_ttl_seconds=60,
        now=now_t,
    )
    # Expired token denied (403)
    with pytest.raises(PrivacyValidationError) as exp_err:
        svc.confirm_erasure(
            t["tenantId"],
            prev_exp["jobId"],
            prev_exp["confirmToken"],
            u2["userId"],
            workspace_id=u2["workspaceId"],
            now=now_t + timedelta(seconds=120),
        )
    assert exp_err.value.code == "CONFIRM_TOKEN_EXPIRED"
    assert exp_err.value.http_status == 403

    # Mismatched workspace denied (403)
    with pytest.raises(PrivacyForbiddenError):
        svc.confirm_erasure(
            t["tenantId"],
            prev_exp["jobId"],
            prev_exp["confirmToken"],
            u2["userId"],
            workspace_id=t["workspaceId"],  # wrong workspace!
            now=now_t + timedelta(seconds=10),
        )

    # Gate 5: Valid confirm succeeds once; replay is denied (409)
    ok_conf = svc.confirm_erasure(
        t["tenantId"],
        prev_exp["jobId"],
        prev_exp["confirmToken"],
        u2["userId"],
        workspace_id=u2["workspaceId"],
        blob_root=tmp_path,
        now=now_t + timedelta(seconds=10),
    )
    assert ok_conf["status"] == "completed"
    with pytest.raises(PrivacyConflictError):
        svc.confirm_erasure(
            t["tenantId"],
            prev_exp["jobId"],
            prev_exp["confirmToken"],
            u2["userId"],
            workspace_id=u2["workspaceId"],
            now=now_t + timedelta(seconds=15),
        )

    # Gate 6: Admin action audit trail persisted in agent.audit_records
    _set_user_role(pg.owner, t["tenantId"], t["userId"], "admin")
    h_adm = svc.place_legal_hold(t["tenantId"], "user", u2["userId"], "Compliance audit hold", t["userId"])
    svc.release_legal_hold(t["tenantId"], h_adm["id"], t["userId"], require_admin_check=True)
    svc.upsert_retention_policy(t["tenantId"], "messages", 30, t["userId"], enabled=True)
    svc.run_retention_gc(t["tenantId"], t["userId"])

    with dbs["api"].tx(tenant=t["tenantId"]) as conn:
        audit_actions = {
            str(r["action_code"])
            for r in conn.execute(
                "SELECT action_code FROM agent.audit_records WHERE tenant_id = %s", (t["tenantId"],)
            ).fetchall()
        }
    assert {
        "PRIVACY_LEGAL_HOLD_PLACED",
        "PRIVACY_LEGAL_HOLD_RELEASED",
        "PRIVACY_RETENTION_POLICY_UPSERTED",
        "PRIVACY_RETENTION_GC_RUN",
        "PRIVACY_ERASURE_CONFIRMED",
        "PRIVACY_ERASURE_COMPLETED",
    }.issubset(audit_actions)

    # Gate 7: Legal Hold vs Erasure concurrency control (serialized via advisory lock + FOR UPDATE)
    prev_race = svc.preview_erasure(t["tenantId"], "user", u2["userId"], u2["userId"], workspace_id=u2["workspaceId"])
    barrier = threading.Barrier(2)
    race_results: dict[str, Any] = {}

    def _run_hold() -> None:
        barrier.wait()
        race_results["hold"] = svc.place_legal_hold(
            t["tenantId"], "user", u2["userId"], "Concurrent race hold", t["userId"]
        )

    def _run_confirm() -> None:
        barrier.wait()
        race_results["confirm"] = svc.confirm_erasure(
            t["tenantId"],
            prev_race["jobId"],
            prev_race["confirmToken"],
            u2["userId"],
            workspace_id=u2["workspaceId"],
            blob_root=tmp_path,
        )

    t1 = threading.Thread(target=_run_hold)
    t2 = threading.Thread(target=_run_confirm)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)
    assert race_results["hold"]["active"] is True
    assert race_results["confirm"]["status"] in ("completed", "blocked_legal_hold")


# ---------------------------------------------------------------------------
# 8. R16-02 — Durable Multi-Store Erasure (Fault Injection, Resume, Idempotency)
# ---------------------------------------------------------------------------


def test_r16_02_durable_erasure_fault_injection_resume_and_tombstones(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves durable step tracking, OSError blob failure -> partial (NOT completed), crash recovery & idempotent resume."""
    ta = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])

    # Case A: Blob unlink OSError -> job stays 'partial', NOT 'completed', then resumes cleanly!
    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="Fault injection msg A",
        note_body="Fault injection note A",
    )
    blob_1 = tmp_path / ta["tenantId"] / ta["userId"] / "doc1.bin"
    blob_1.parent.mkdir(parents=True, exist_ok=True)
    blob_1.write_bytes(b"blob-payload-1")

    prev_a = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )

    def _failing_unlink(_p: Path) -> None:
        raise OSError("Simulated EIO on blob storage")

    partial_res = svc.confirm_erasure(
        ta["tenantId"],
        prev_a["jobId"],
        prev_a["confirmToken"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
        blob_unlink_fn=_failing_unlink,
    )
    assert partial_res["status"] == "partial"
    assert partial_res["receiptSha256"] is None
    assert blob_1.exists()
    step_map = {s["storeId"]: s for s in partial_res["steps"]}
    assert step_map["pg_ui_messages"]["status"] == "completed"
    assert step_map["blob_store_artifacts"]["status"] == "retryable"
    assert step_map["blob_store_artifacts"]["verifiedCount"] == 1
    assert "OSError" in str(step_map["blob_store_artifacts"]["lastError"])

    # Verify DB job is NOT completed and has zero tombstones yet
    with dbs["api"].tx(tenant=ta["tenantId"]) as conn:
        tomb_cnt = conn.execute(
            "SELECT count(*) AS cnt FROM agent.privacy_erasure_tombstones WHERE job_id = %s",
            (prev_a["jobId"],),
        ).fetchone()
    assert tomb_cnt is not None and int(tomb_cnt["cnt"]) == 0

    # Resume with healthy storage -> completes, deletes blob, writes tombstones & immutable receipt!
    resumed = svc.resume_erasure_job(
        ta["tenantId"],
        prev_a["jobId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert resumed["status"] == "completed"
    assert not blob_1.exists()
    assert len(resumed["receiptSha256"]) == 64
    assert resumed["tombstoneCount"] == len(ERASABLE_STORE_IDS)

    # Duplicate resume is strictly idempotent (same receiptSha256, no duplicate tombstones)
    resumed_again = svc.resume_erasure_job(
        ta["tenantId"],
        prev_a["jobId"],
        ta["userId"],
        workspace_id=ta["workspaceId"],
        blob_root=tmp_path,
    )
    assert resumed_again["status"] == "completed"
    assert resumed_again["receiptSha256"] == resumed["receiptSha256"]

    # Case B: Simulated worker kill right after DB commit before blob unlink -> partial -> resume completes!
    blob_2 = tmp_path / ta["tenantId"] / ta["userId"] / "doc2.bin"
    blob_2.write_bytes(b"blob-payload-2")
    prev_b = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    with pytest.raises(RuntimeError, match="SIMULATED_WORKER_KILL_AFTER_DB_COMMIT"):
        svc.confirm_erasure(
            ta["tenantId"],
            prev_b["jobId"],
            prev_b["confirmToken"],
            ta["userId"],
            workspace_id=ta["workspaceId"],
            blob_root=tmp_path,
            fail_after_db_commit=True,
        )
    crashed_job = svc.get_job(ta["tenantId"], prev_b["jobId"], actor_id=ta["userId"], workspace_id=ta["workspaceId"])
    assert crashed_job["status"] == "partial"
    assert blob_2.exists()

    recovered = svc.resume_erasure_job(
        ta["tenantId"], prev_b["jobId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )
    assert recovered["status"] == "completed"
    assert not blob_2.exists()
    assert len(recovered["receiptSha256"]) == 64


# ---------------------------------------------------------------------------
# 9. R16-04 — Async & Streaming DSAR (Cancel, Download, Quota, Recovery, Peak RSS)
# ---------------------------------------------------------------------------


def test_r16_04_async_streaming_dsar_cancel_download_quota_and_recovery(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves async queued DSAR, streaming gzip JSONL download, cancel, quota fail-closed, and lease recovery."""
    ta = admin.provision_tenant(pg.owner)
    u2 = admin.add_user(pg.owner, ta["tenantId"])
    app = _make_privacy_test_app(dbs["api"], blob_root=tmp_path)
    client = TestClient(app)
    svc = PrivacyService(dbs["api"])

    h1 = {"Authorization": f"Bearer {ta['token']}"}
    h2 = {"Authorization": f"Bearer {u2['token']}"}

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="Streaming DSAR msg with sk-streamSecretKey1234567890",
        note_body="Streaming DSAR note",
    )

    # 1. Enqueue async DSAR job -> queued
    r_q = client.post("/v1/privacy/dsar/export", headers=h1, json={"asyncMode": True})
    assert r_q.status_code == 200
    q_body = r_q.json()
    assert q_body["status"] == "queued"
    job_id = q_body["jobId"]

    # 2. Execute streaming worker step -> writes gzip JSONL artifact & tracks progress
    exec_res = svc.execute_dsar_export_job(
        ta["tenantId"], job_id, blob_root=tmp_path, batch_size=50, include_inline_bundle=False
    )
    assert exec_res["status"] == "completed"
    assert exec_res["progress"]["processedRecords"] >= 3
    assert exec_res["progress"]["bytesWritten"] > 0

    # 3. Download streaming gzip JSONL via API + verify SHA-256 + secret scrubbing
    r_dl = client.get(f"/v1/privacy/dsar/{job_id}/download", headers=h1)
    assert r_dl.status_code == 200
    assert r_dl.headers["x-artifact-sha256"] == exec_res["artifactSha256"]
    assert hashlib.sha256(r_dl.content).hexdigest() == exec_res["artifactSha256"]
    lines = [json.loads(line) for line in gzip.decompress(r_dl.content).decode("utf-8").splitlines()]
    assert lines[0]["type"] == "header"
    assert "sk-streamSecretKey1234567890" not in str(lines)

    # Different user denied download (403)
    assert client.get(f"/v1/privacy/dsar/{job_id}/download", headers=h2).status_code == 403

    # Expired artifact denied (410)
    with dbs["owner"].conn() as oconn:
        oconn.execute(
            "UPDATE agent.privacy_jobs SET artifact_expires_at = now() - interval '1 hour' WHERE id = %s",
            (job_id,),
        )
    assert client.get(f"/v1/privacy/dsar/{job_id}/download", headers=h1).status_code == 410

    # 4. Cancel queued DSAR job
    r_q2 = client.post("/v1/privacy/dsar/export", headers=h1, json={"asyncMode": True})
    jid2 = r_q2.json()["jobId"]
    r_can = client.post(f"/v1/privacy/dsar/{jid2}/cancel", headers=h1)
    assert r_can.status_code == 200
    assert r_can.json()["status"] == "cancelled"
    # Cancel of completed job fails with 409
    assert client.post(f"/v1/privacy/dsar/{job_id}/cancel", headers=h1).status_code == 409

    # 5. Output byte quota fail-closed (413)
    q_quota = svc.enqueue_dsar_export(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"]
    )
    with pytest.raises(PrivacyError) as q_err:
        svc.execute_dsar_export_job(
            ta["tenantId"], q_quota["jobId"], blob_root=tmp_path, max_output_bytes=256, include_inline_bundle=False
        )
    assert q_err.value.code == "DSAR_OUTPUT_QUOTA_EXCEEDED"
    assert q_err.value.http_status == 413

    # 6. Restart recovery for interrupted 'running' job with expired lease
    q_rec = svc.enqueue_dsar_export(ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"])
    with dbs["owner"].conn() as oconn:
        oconn.execute(
            "UPDATE agent.privacy_jobs SET status = 'running', lease_owner = 'dead-worker', lease_expires_at = now() - interval '10 minutes' WHERE id = %s",
            (q_rec["jobId"],),
        )
    rec_res = svc.execute_dsar_export_job(
        ta["tenantId"], q_rec["jobId"], blob_root=tmp_path, lease_owner="new-worker", include_inline_bundle=False
    )
    assert rec_res["status"] == "completed"


def test_r16_04_streaming_dsar_peak_rss_large_dataset(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Streams 2,400+ rows to gzip JSONL under bounded batching and verifies low peak Python allocation."""
    ta = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])

    # Bulk seed 2,000 messages + 400 notes in one space/channel
    space_id = uuid7()
    channel_id = uuid7()
    ts = datetime.now(UTC)
    with dbs["api"].tx(tenant=ta["tenantId"]) as conn:
        conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (ta["userId"],))
        conn.execute(
            "INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at) VALUES (%s,%s,%s,%s,'space','Bulk',%s,%s)",
            (space_id, ta["tenantId"], ta["userId"], ta["workspaceId"], ts, ts),
        )
        conn.execute(
            "INSERT INTO agent.ui_channels (id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at) VALUES (%s,%s,%s,%s,%s,'main','bulk',%s,%s)",
            (channel_id, space_id, ta["tenantId"], ta["userId"], ta["workspaceId"], ts, ts),
        )
        msg_rows = [
            (
                uuid7(),
                space_id,
                channel_id,
                ta["tenantId"],
                ta["userId"],
                ta["workspaceId"],
                "user",
                f"Bulk message #{i} payload {'x' * 200} key=sk-bulkSecretKey0123456789abcd",
                ts,
            )
            for i in range(2000)
        ]
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO agent.ui_messages (id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, role, content, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                msg_rows,
            )
        note_rows = [
            (
                uuid7(),
                ta["tenantId"],
                ta["userId"],
                ta["workspaceId"],
                "channel",
                channel_id,
                f"Note #{i}",
                f"Bulk note body #{i} {'y' * 200}",
                ts,
                ts,
            )
            for i in range(400)
        ]
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO agent.ui_notes (id, tenant_id, owner_user_id, workspace_id, scope_kind, scope_id, title, body, created_at, updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                note_rows,
            )

    q = svc.enqueue_dsar_export(ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"])

    tracemalloc.start()
    rss_before_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    res = svc.execute_dsar_export_job(
        ta["tenantId"],
        q["jobId"],
        blob_root=tmp_path,
        batch_size=200,
        include_inline_bundle=False,
    )
    _curr_bytes, peak_py_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_after_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    assert res["status"] == "completed"
    assert res["receipt"]["recordCounts"]["messages"] == 2000
    assert res["receipt"]["recordCounts"]["notes"] == 400
    assert res["receipt"]["totalRecords"] >= 2401
    assert peak_py_bytes < 16 * 1024 * 1024  # Bounded streaming stays well under 16 MiB Python heap
    assert rss_after_kb >= rss_before_kb


# ---------------------------------------------------------------------------
# 10. R16-05 — Opt-In Retention, Legal Hold Propagation/Expiry & Worker Hook
# ---------------------------------------------------------------------------


def test_r16_05_opt_in_retention_legal_hold_propagation_expiry_and_worker_tick(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves opt-in retention safety, workspace/tenant hold propagation, hold expiry, and RuntimeWorker maintenance tick."""
    ta = admin.provision_tenant(pg.owner)
    u2 = admin.add_user(pg.owner, ta["tenantId"])
    svc = PrivacyService(dbs["api"])
    now = datetime.now(UTC)
    old_ts = now - timedelta(days=60)

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=ta["userId"],
        workspace_id=ta["workspaceId"],
        message_content="Opt-in safety old msg u1",
        note_body="Opt-in safety old note u1",
        created_at=old_ts,
    )
    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=ta["tenantId"],
        user_id=u2["userId"],
        workspace_id=u2["workspaceId"],
        message_content="Opt-in safety old msg u2",
        note_body="Opt-in safety old note u2",
        created_at=old_ts,
    )

    # 1. Opt-in safety: default (no policies) deletes ZERO rows!
    gc_default = svc.run_retention_gc(ta["tenantId"], ta["userId"], now=now)
    assert gc_default["totalDeleted"] == 0
    assert gc_default["enabledPolicyCount"] == 0

    # Disabled policy also deletes ZERO rows!
    svc.upsert_retention_policy(ta["tenantId"], "messages", 14, ta["userId"], enabled=False)
    gc_disabled = svc.run_retention_gc(ta["tenantId"], ta["userId"], now=now)
    assert gc_disabled["totalDeleted"] == 0

    # 2. Expired legal hold does NOT block erasure or retention!
    svc.place_legal_hold(
        ta["tenantId"],
        "user",
        ta["userId"],
        "Expired hold",
        ta["userId"],
        expires_at=now - timedelta(hours=1),
    )
    assert svc.list_legal_holds(ta["tenantId"], active_only=True, now=now) == []

    # 3. Workspace hold cascades to block that workspace's user erasure & retention, while other workspace proceeds
    ws_hold = svc.place_legal_hold(
        ta["tenantId"],
        "workspace",
        ta["workspaceId"],
        "Workspace cascade hold",
        ta["userId"],
        scope_propagation="cascade",
    )
    prev_u1_blocked = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], now=now
    )
    assert prev_u1_blocked["status"] == "blocked_legal_hold"

    # Enable opt-in messages retention policy -> u2's workspace is NOT held so u2's expired rows are deleted, u1's are protected!
    svc.upsert_retention_policy(ta["tenantId"], "messages", 14, ta["userId"], enabled=True)

    # 4. Production RuntimeWorker scheduled privacy maintenance tick (running under aiagent_runtime!)
    # Queue a DSAR export + create a partial erasure job for u2 + let worker run retention GC!
    dsar_q = svc.enqueue_dsar_export(ta["tenantId"], "user", u2["userId"], u2["userId"], workspace_id=u2["workspaceId"])
    blob_u2 = tmp_path / ta["tenantId"] / u2["userId"] / "pending.bin"
    blob_u2.parent.mkdir(parents=True, exist_ok=True)
    blob_u2.write_bytes(b"worker-resume-blob")
    prev_u2 = svc.preview_erasure(
        ta["tenantId"], "user", u2["userId"], u2["userId"], workspace_id=u2["workspaceId"], blob_root=tmp_path
    )
    with pytest.raises(RuntimeError):
        svc.confirm_erasure(
            ta["tenantId"],
            prev_u2["jobId"],
            prev_u2["confirmToken"],
            u2["userId"],
            workspace_id=u2["workspaceId"],
            blob_root=tmp_path,
            fail_after_db_commit=True,
        )

    worker = RuntimeWorker(dbs["runtime"], runtime=None, worker_id="test-privacy-worker")  # type: ignore[arg-type]
    summary = worker.run_scheduled_privacy_maintenance(blob_root=tmp_path, batch_limit=100, max_items=20)
    assert summary["errors"] == 0
    assert summary["dsarProcessed"] >= 1
    assert summary["erasureResumed"] >= 1
    assert summary["retentionGcRuns"] >= 1

    # Verify worker completed DSAR, resumed erasure & deleted blob, and updated retention cursor!
    assert svc.get_job(ta["tenantId"], dsar_q["jobId"])["status"] == "completed"
    assert svc.get_job(ta["tenantId"], prev_u2["jobId"])["status"] == "completed"
    assert not blob_u2.exists()

    with dbs["api"].tx(tenant=ta["tenantId"]) as conn:
        cur_row = conn.execute(
            "SELECT status, last_run_at FROM agent.privacy_retention_cursors WHERE tenant_id = %s AND data_category = 'messages'",
            (ta["tenantId"],),
        ).fetchone()
        conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (ta["userId"],))
        u1_msgs = conn.execute(
            "SELECT count(*) AS cnt FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s",
            (ta["tenantId"], ta["userId"]),
        ).fetchone()
    assert cur_row is not None and cur_row["status"] == "completed" and cur_row["last_run_at"] is not None
    # u1's expired message was protected by workspace legal hold!
    assert u1_msgs is not None and int(u1_msgs["cnt"]) == 1

    # Release workspace hold -> retention GC now cleans up u1's expired rows
    svc.release_legal_hold(ta["tenantId"], ws_hold["id"], ta["userId"])
    gc_after = svc.run_retention_gc(ta["tenantId"], ta["userId"], now=now)
    assert gc_after["totalDeleted"] == 2


def test_r16_05_concurrent_erasure_retention_and_legal_hold_conflict(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Real PG 3-way concurrency test: Erasure + Retention GC + Legal Hold serialized cleanly without deadlock or torn state."""
    ta = admin.provision_tenant(pg.owner)
    svc = PrivacyService(dbs["api"])
    now = datetime.now(UTC)
    old_ts = now - timedelta(days=45)

    for i in range(10):
        _seed_ui_message_and_note(
            dbs["api"],
            tenant_id=ta["tenantId"],
            user_id=ta["userId"],
            workspace_id=ta["workspaceId"],
            message_content=f"Concurrent msg {i}",
            note_body=f"Concurrent note {i}",
            created_at=old_ts,
        )
    svc.upsert_retention_policy(ta["tenantId"], "messages", 14, ta["userId"], enabled=True)
    prev = svc.preview_erasure(
        ta["tenantId"], "user", ta["userId"], ta["userId"], workspace_id=ta["workspaceId"], blob_root=tmp_path
    )

    barrier = threading.Barrier(3)
    outcomes: dict[str, Any] = {}
    errors: list[Exception] = []

    def _do_hold() -> None:
        try:
            barrier.wait()
            outcomes["hold"] = svc.place_legal_hold(
                ta["tenantId"], "tenant", ta["tenantId"], "3-way concurrency hold", ta["userId"]
            )
        except Exception as exc:
            errors.append(exc)

    def _do_erasure() -> None:
        try:
            barrier.wait()
            outcomes["erasure"] = svc.confirm_erasure(
                ta["tenantId"],
                prev["jobId"],
                prev["confirmToken"],
                ta["userId"],
                workspace_id=ta["workspaceId"],
                blob_root=tmp_path,
            )
        except Exception as exc:
            errors.append(exc)

    def _do_gc() -> None:
        try:
            barrier.wait()
            outcomes["gc"] = svc.run_retention_gc(ta["tenantId"], ta["userId"], batch_limit=50, now=now)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=fn) for fn in (_do_hold, _do_erasure, _do_gc)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15)

    assert errors == [], f"Unexpected concurrency errors: {errors}"
    assert outcomes["hold"]["active"] is True
    assert outcomes["erasure"]["status"] in ("completed", "blocked_legal_hold")
    assert outcomes["gc"]["status"] in ("completed", "blocked_legal_hold")


# ---------------------------------------------------------------------------
# 11. R16-REV-003 — 100% Programmatic Parity Between Inventory, DSAR & Erasure
# ---------------------------------------------------------------------------


def test_r16_rev_003_inventory_dsar_and_erasure_programmatic_parity(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves 100% programmatic parity: every exportable=True store is queried in DSAR and every erasable=True store executes in confirm_erasure()."""
    ta = admin.provision_tenant(pg.owner)
    tid = ta["tenantId"]
    uid = ta["userId"]
    wid = ta["workspaceId"]
    now = datetime.now(UTC)

    # 1. Static + registry parity against PRIVACY_DATA_INVENTORY
    declared_exportable = {e.store_id for e in PRIVACY_DATA_INVENTORY if e.exportable}
    declared_erasable = {e.store_id for e in PRIVACY_DATA_INVENTORY if e.erasable}
    assert set(DSAR_EXPORT_STORE_KEYS.keys()) == declared_exportable
    assert ERASABLE_STORE_IDS == declared_erasable

    # Verify memory_records is honestly declared as anonymize (matching UPDATE revocation)
    inv_by_id = {e.store_id: e for e in PRIVACY_DATA_INVENTORY}
    assert inv_by_id["pg_memory_records"].erasure_mode == "anonymize"
    assert inv_by_id["pg_memory_semantic_vectors"].erasable is True
    assert inv_by_id["pg_memory_semantic_vectors"].erasure_mode == "delete"

    # 2. Seed live rows across all 8 newly-wired DSAR stores + memory_semantic_vectors
    task_id = _seed_task_with_goal(
        dbs["api"],
        tenant_id=tid,
        user_id=uid,
        workspace_id=wid,
        goal_text="Parity verification goal",
    )
    run_id = uuid7()
    ctx_art_id = uuid7()
    mem_id = uuid7()
    digest64 = "a" * 64
    with dbs["owner"].conn() as oconn:
        oconn.execute(
            """
            INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code)
            VALUES (%s, %s, %s, 1, 1, 'SUCCEEDED')
            """,
            (tid, run_id, task_id),
        )
        # persistent_goals
        oconn.execute(
            """
            INSERT INTO agent.persistent_goals (tenant_id, id, owner_user_id, workspace_id, objective, budget_micro_usd)
            VALUES (%s, %s, %s, %s, 'Track compliance metrics', 100000)
            """,
            (tid, uuid7(), uid, wid),
        )
        # intel_assessments
        oconn.execute(
            """
            INSERT INTO agent.intel_assessments (
                tenant_id, id, owner_user_id, workspace_id, kind, entity_id,
                mapping_revision, input_digest, status, payload_json
            )
            VALUES (%s, %s, %s, %s, 'analysis', 'ent-1', 1, %s, 'fresh', '{"score": 0.9}'::jsonb)
            """,
            (tid, uuid7(), uid, wid, digest64),
        )
        # event_subscriptions (with encrypted secret bytes that must NEVER appear in DSAR)
        oconn.execute(
            """
            INSERT INTO agent.event_subscriptions (
                tenant_id, id, owner_user_id, workspace_id, subscription_ref,
                provider, transport, provider_stable_identity, goal_template,
                secret_nonce, secret_ciphertext, secret_key_id, secret_sha256
            )
            VALUES (%s, %s, %s, %s, 'sub-ref-parity-0001', 'github', 'signed_webhook', 'gh-123', 'Run check',
                    %s, %s, 'k1', %s)
            """,
            (tid, uuid7(), uid, wid, b"nonce1234567", b"SUPER_SECRET_SUB_CIPHERTEXT", digest64),
        )
        # automation_watches
        oconn.execute(
            """
            INSERT INTO agent.automation_watches (
                tenant_id, watch_id, owner_user_id, workspace_id, revision,
                max_occurrences, timezone_id, start_utc
            )
            VALUES (%s, 'watch-parity-1', %s, %s, 1, 10, 'UTC', %s)
            """,
            (tid, uid, wid, now),
        )
        # connector_connections & connector_credential_refs (with sealed secrets excluded from DSAR)
        oconn.execute(
            """
            INSERT INTO agent.connector_connections (
                tenant_id, id, owner_user_id, workspace_id, provider_id, credential_type, bound_origin
            )
            VALUES (%s, %s, %s, %s, 'github', 'oauth2', 'https://api.github.com')
            """,
            (tid, uuid7(), uid, wid),
        )
        oconn.execute(
            """
            INSERT INTO agent.connector_credential_refs (
                tenant_id, credential_ref, owner_user_id, workspace_id, provider_id,
                credential_type, bound_origin, granted_scopes, key_version,
                sealed_nonce, sealed_ciphertext
            )
            VALUES (%s, 'cred-ref-1', %s, %s, 'github', 'oauth2', 'https://api.github.com',
                    ARRAY['repo:status'], 'v1', %s, %s)
            """,
            (tid, uid, wid, b"crednonce123", b"SUPER_SECRET_CONNECTOR_TOKEN"),
        )
        # browser_sessions (with storage_state_ciphertext excluded from DSAR) & learned_browser_actions
        oconn.execute(
            """
            INSERT INTO agent.browser_sessions (
                tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch,
                current_url, storage_state_nonce, storage_state_ciphertext, storage_state_key_id
            )
            VALUES (%s, %s, %s, %s, %s, 1, 1, 'https://example.test/app', %s, %s, 'bk1')
            """,
            (tid, uuid7(), uid, task_id, run_id, b"bnonce123456", b"SUPER_SECRET_BROWSER_COOKIES"),
        )
        oconn.execute(
            """
            INSERT INTO agent.learned_browser_actions (
                tenant_id, id, owner_user_id, workspace_id, origin, action_name, dom_fingerprint
            )
            VALUES (%s, %s, %s, %s, 'https://example.test', 'click_save', 'fp-123')
            """,
            (tid, uuid7(), uid, wid),
        )
        # device_identities
        oconn.execute(
            """
            INSERT INTO agent.device_identities (
                tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,
                public_key, binding_digest
            )
            VALUES (%s, %s, %s, %s, %s, 'Workstation Linux', 'desktop://local', %s, %s)
            """,
            (tid, uuid7(), uid, wid, uuid7(), b"SUPER_SECRET_PUBKEY_BYTES_012345", b"\xab" * 32),
        )
        # notification_bindings & notification_digest_queue
        oconn.execute(
            """
            INSERT INTO agent.notification_bindings (
                tenant_id, id, owner_user_id, workspace_id, channel, label,
                destination_scheme, destination_host, destination_port, redacted_target,
                secret_nonce, secret_ciphertext, secret_key_id, secret_sha256
            )
            VALUES (%s, %s, %s, %s, 'webhook', 'Ops Hook', 'https', 'hooks.example.test', 443,
                    'https://hooks.example.test/***', %s, %s, 'nk1', %s)
            """,
            (tid, uuid7(), uid, wid, b"nnonce123456", b"SUPER_SECRET_WEBHOOK_TOKEN", digest64),
        )
        oconn.execute(
            """
            INSERT INTO agent.notification_digest_queue (
                tenant_id, id, owner_user_id, destination_id, dedup_key, intent, title, body, action
            )
            VALUES (%s, %s, %s, 'dest-1', 'dedup-1', 'digest_update', 'Daily Digest', 'All clear', 'defer_digest')
            """,
            (tid, uuid7(), uid),
        )
        # memory_records + memory_scope_epochs + memory_semantic_vectors
        oconn.execute(
            """
            INSERT INTO agent.context_artifacts (
                tenant_id, id, task_id, run_id, owner_user_id, kind,
                content_sha256, byte_length, nonce, ciphertext, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, 'raw', %s, 12, %s, %s, %s)
            """,
            (
                tid,
                ctx_art_id,
                task_id,
                run_id,
                uid,
                digest64,
                b"123456789012",
                b"encryptedmem",
                now + timedelta(days=7),
            ),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_scope_epochs (tenant_id, owner_user_id, task_id, source_epoch)
            VALUES (%s, %s, %s, 1)
            ON CONFLICT DO NOTHING
            """,
            (tid, uid, task_id),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_records (
                tenant_id, owner_user_id, task_id, id, source_artifact_id, projection_artifact_id,
                recipient, consent_basis, observed_at, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, 'user', 'user_explicit', %s, %s)
            """,
            (tid, uid, task_id, mem_id, ctx_art_id, ctx_art_id, now, now + timedelta(days=7)),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_semantic_vectors (
                tenant_id, owner_user_id, task_id, memory_id, revision, source_epoch,
                restore_incarnation, embedding_model_version, content_digest, vector_dims, embedding_json
            )
            VALUES (%s, %s, %s, %s, 1, 1, 1, 'embed-v1', %s, 3, '[0.1, 0.2, 0.3]'::jsonb)
            """,
            (tid, uid, task_id, mem_id, digest64),
        )

    # 3. Execute erasure under owner role (which holds DELETE on all tables including memory_semantic_vectors) -> verifies ALL 8 erasable=True stores!
    owner_svc = PrivacyService(dbs["owner"])
    prev_owner = owner_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    assert prev_owner["preview"]["matchingCounts"]["memory_semantic_vectors"] == 1
    conf_owner = owner_svc.confirm_erasure(
        tid, prev_owner["jobId"], prev_owner["confirmToken"], uid, workspace_id=wid, blob_root=tmp_path
    )
    assert conf_owner["status"] == "completed"
    executed_erasure_stores = {s["storeId"] for s in conf_owner["steps"]}
    assert executed_erasure_stores == declared_erasable
    step_by_id = {s["storeId"]: s for s in conf_owner["steps"]}
    assert step_by_id["pg_memory_semantic_vectors"]["status"] == "completed"
    assert step_by_id["pg_memory_semantic_vectors"]["deletedCount"] >= 1
    assert step_by_id["pg_memory_semantic_vectors"]["verifiedCount"] == 0

    with dbs["owner"].conn() as oconn:
        rem_vec = oconn.execute(
            "SELECT count(*) AS cnt FROM agent.memory_semantic_vectors WHERE tenant_id = %s AND owner_user_id = %s",
            (tid, uid),
        ).fetchone()
    assert rem_vec is not None and int(rem_vec["cnt"]) == 0

    # 3b. Also verify erasure under aiagent_api role executes all 8 erasable=True stores cleanly
    api_svc = PrivacyService(dbs["api"])
    prev_api = api_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    conf_api = api_svc.confirm_erasure(
        tid, prev_api["jobId"], prev_api["confirmToken"], uid, workspace_id=wid, blob_root=tmp_path
    )
    assert conf_api["status"] == "completed"
    assert {s["storeId"] for s in conf_api["steps"]} == declared_erasable

    # 4. Execute DSAR export under api role -> verifies ALL 21 exportable=True stores + all 8 new stores yield real rows & zero secrets!
    dsar = api_svc.create_dsar_export(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    assert dsar["status"] == "completed"
    counts = dsar["receipt"]["recordCounts"]
    for store_id, store_key in DSAR_EXPORT_STORE_KEYS.items():
        assert store_key in counts, f"Exportable store {store_id} ({store_key}) missing from DSAR recordCounts"

    for newly_wired_key in (
        "persistent_goals",
        "intel_evidence",
        "event_subscriptions_and_watches",
        "privacy_erasure_tombstones",
        "connector_credentials",
        "browser_sessions",
        "devices",
        "notifications_and_outbox",
    ):
        assert counts[newly_wired_key] >= 1, (
            f"Expected >= 1 exported record for {newly_wired_key}, got {counts[newly_wired_key]}"
        )

    bundle_str = json.dumps(dsar["bundle"])
    for secret_marker in (
        "SUPER_SECRET_SUB_CIPHERTEXT",
        "SUPER_SECRET_CONNECTOR_TOKEN",
        "SUPER_SECRET_BROWSER_COOKIES",
        "SUPER_SECRET_PUBKEY_BYTES",
        "SUPER_SECRET_WEBHOOK_TOKEN",
        "sealed_ciphertext",
        "sealed_nonce",
        "storage_state_ciphertext",
        "secret_ciphertext",
    ):
        assert secret_marker not in bundle_str


# ---------------------------------------------------------------------------
# 12. R16-REV-005 — GET /v1/privacy/legal-holds Non-Admin Filtering
# ---------------------------------------------------------------------------


def test_r16_rev_005_legal_holds_list_filters_non_admin_callers(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """Proves a non-admin member cannot see other users', workspace, or tenant legal holds via GET /v1/privacy/legal-holds."""
    t = admin.provision_tenant(pg.owner)
    u2 = admin.add_user(pg.owner, t["tenantId"])
    u3 = admin.add_user(pg.owner, t["tenantId"])
    _set_user_role(pg.owner, t["tenantId"], t["userId"], "admin")

    app = _make_privacy_test_app(dbs["api"], blob_root=tmp_path)
    client = TestClient(app)
    h_admin = {"Authorization": f"Bearer {t['token']}"}
    h_u2 = {"Authorization": f"Bearer {u2['token']}"}
    h_u3 = {"Authorization": f"Bearer {u3['token']}"}

    # Admin places 4 holds: u2, u3, workspace, and tenant
    r_h2 = client.post(
        "/v1/privacy/legal-holds",
        headers=h_admin,
        json={
            "subjectType": "user",
            "subjectId": u2["userId"],
            "reason": "U2_PRIVATE_HOLD_REASON",
            "metadata": {"case": "CASE-U2"},
        },
    )
    assert r_h2.status_code == 201
    h2_id = r_h2.json()["legalHold"]["id"]

    r_h3 = client.post(
        "/v1/privacy/legal-holds",
        headers=h_admin,
        json={
            "subjectType": "user",
            "subjectId": u3["userId"],
            "reason": "U3_CONFIDENTIAL_HOLD_REASON",
            "metadata": {"case": "CASE-U3"},
        },
    )
    assert r_h3.status_code == 201
    h3_id = r_h3.json()["legalHold"]["id"]

    r_hws = client.post(
        "/v1/privacy/legal-holds",
        headers=h_admin,
        json={
            "subjectType": "workspace",
            "subjectId": u3["workspaceId"],
            "reason": "WORKSPACE_CONFIDENTIAL_HOLD",
        },
    )
    assert r_hws.status_code == 201

    r_ht = client.post(
        "/v1/privacy/legal-holds",
        headers=h_admin,
        json={
            "subjectType": "tenant",
            "subjectId": t["tenantId"],
            "reason": "TENANT_CONFIDENTIAL_HOLD",
        },
    )
    assert r_ht.status_code == 201

    # Non-admin u2 sees ONLY u2's own user hold — NEVER u3's, workspace, or tenant holds!
    resp_u2 = client.get("/v1/privacy/legal-holds", headers=h_u2)
    assert resp_u2.status_code == 200
    holds_u2 = resp_u2.json()["legalHolds"]
    assert [h["id"] for h in holds_u2] == [h2_id]
    u2_body_str = json.dumps(holds_u2)
    assert "U3_CONFIDENTIAL_HOLD_REASON" not in u2_body_str
    assert "CASE-U3" not in u2_body_str
    assert "WORKSPACE_CONFIDENTIAL_HOLD" not in u2_body_str
    assert "TENANT_CONFIDENTIAL_HOLD" not in u2_body_str

    # Non-admin u3 sees ONLY u3's own user hold — NEVER u2's!
    resp_u3 = client.get("/v1/privacy/legal-holds", headers=h_u3)
    assert resp_u3.status_code == 200
    holds_u3 = resp_u3.json()["legalHolds"]
    assert [h["id"] for h in holds_u3] == [h3_id]
    assert "U2_PRIVATE_HOLD_REASON" not in json.dumps(holds_u3)

    # Admin continues seeing ALL 4 tenant legal holds!
    resp_admin = client.get("/v1/privacy/legal-holds", headers=h_admin)
    assert resp_admin.status_code == 200
    assert len(resp_admin.json()["legalHolds"]) == 4


# ---------------------------------------------------------------------------
# 13. R17-03 — Restore-Safe Erasure E2E (Backup -> Erasure -> Restore -> Zero Reappearance)
# ---------------------------------------------------------------------------


def test_r17_03_restore_safe_erasure_e2e_backup_before_erasure_and_fail_closed(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R17-03: Backup A before Erasure -> Erasure -> Restore Backup A -> zero reappearance across DB/Blob/Memory/Embedding."""
    from aiagent_core import ops

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    t = admin.provision_tenant(pg.owner)
    u_other = admin.add_user(pg.owner, t["tenantId"])
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    now = datetime.now(UTC)

    # 1. Seed user data across ALL stores: DB (ui_messages, ui_notes) + Blob + Memory + Embedding + Legal Hold (other user) + Audit
    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=tid,
        user_id=uid,
        workspace_id=wid,
        message_content="R17-03 private message before backup",
        note_body="R17-03 private note before backup",
        created_at=now,
    )
    blob_root = tmp_path / "live_blobs"
    user_blob = blob_root / tid / uid / "sensitive_doc.bin"
    user_blob.parent.mkdir(parents=True, exist_ok=True)
    user_blob.write_bytes(b"SENSITIVE-USER-BLOB-PAYLOAD-R17-03")

    task_id = _seed_task_with_goal(
        dbs["api"], tenant_id=tid, user_id=uid, workspace_id=wid, goal_text="R17-03 memory task"
    )
    mem_id = uuid7()
    run_id = uuid7()
    ctx_art_id = uuid7()
    digest64 = sha256_bytes(b"r17-03-memory-payload")
    with psycopg.connect(pg.owner, autocommit=True) as oconn:
        oconn.execute(
            """
            INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, status_code, input_goal_revision)
            VALUES (%s, %s, %s, 1, 'SUCCEEDED', 1)
            """,
            (tid, run_id, task_id),
        )
        oconn.execute(
            """
            INSERT INTO agent.context_artifacts (
                tenant_id, id, task_id, run_id, owner_user_id, kind,
                content_sha256, byte_length, nonce, ciphertext, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, 'raw', %s, 12, %s, %s, %s)
            """,
            (
                tid,
                ctx_art_id,
                task_id,
                run_id,
                uid,
                digest64,
                b"123456789012",
                b"encryptedmem",
                now + timedelta(days=7),
            ),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_scope_epochs (tenant_id, owner_user_id, task_id, source_epoch)
            VALUES (%s, %s, %s, 1)
            ON CONFLICT DO NOTHING
            """,
            (tid, uid, task_id),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_records (
                tenant_id, owner_user_id, task_id, id, source_artifact_id, projection_artifact_id,
                recipient, consent_basis, observed_at, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, 'user', 'user_explicit', %s, %s)
            """,
            (tid, uid, task_id, mem_id, ctx_art_id, ctx_art_id, now, now + timedelta(days=7)),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_semantic_vectors (
                tenant_id, owner_user_id, task_id, memory_id, revision, source_epoch,
                restore_incarnation, embedding_model_version, content_digest, vector_dims, embedding_json
            )
            VALUES (%s, %s, %s, %s, 1, 1, 1, 'embed-v1', %s, 3, '[0.4, 0.5, 0.6]'::jsonb)
            """,
            (tid, uid, task_id, mem_id, digest64),
        )

    owner_svc = PrivacyService(dbs["owner"])
    # Place an active legal hold on a different user so we verify active legal holds survive restore reconciliation
    other_hold = owner_svc.place_legal_hold(tid, "user", u_other["userId"], "Retain other user hold", uid)

    # 2. Take Backup A (encrypted) BEFORE Erasure!
    repo_root = tmp_path / "repo"
    (repo_root / "deploy" / "compose").mkdir(parents=True, exist_ok=True)
    paths = ops.DeployPaths.from_repo(
        repo_root,
        secrets_dir=tmp_path / "secrets",
        isolation_file=tmp_path / "isolation.json",
        audit_log_file=tmp_path / "ops-audit.jsonl",
    )
    backup_key = os.urandom(32)
    tombstone_hmac_key = os.urandom(32)
    tombstone_log = tmp_path / "external_tombstones" / "erasure-tombstones.jsonl"
    backup_a_dir = tmp_path / "backup_a"

    b_summary = ops.backup(
        paths,
        pg.owner,
        backup_a_dir,
        artifact_dirs={"blobs": blob_root},
        db_format="logical",
        encryption_key=backup_key,
    )
    assert b_summary["backupSucceeded"] is True

    # 3. Execute Erasure to completion (writing external HMAC-SHA256 signed tombstone ledger)
    prev = owner_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=blob_root)
    assert prev["status"] == "previewed"
    conf = owner_svc.confirm_erasure(
        tid,
        prev["jobId"],
        prev["confirmToken"],
        uid,
        workspace_id=wid,
        blob_root=blob_root,
        tombstone_log_path=tombstone_log,
        tombstone_hmac_key=tombstone_hmac_key,
    )
    assert conf["status"] == "completed"
    assert not user_blob.exists()
    assert tombstone_log.is_file()
    ext_entry = conf["externalTombstone"]
    for req_key in (
        "tombstoneId",
        "tenantId",
        "subjectType",
        "subjectId",
        "jobId",
        "receiptSha256",
        "erasedAt",
        "stores",
        "hmac",
    ):
        assert req_key in ext_entry

    # 4. Restore Backup A into an isolated DB & directory with tombstone reconciliation hook
    isolated_db_name = f"aiagent_r1703_{uuid7().replace('-', '')[:12]}"
    admin_url = pg.owner.rsplit("/", 1)[0] + "/postgres"
    isolated_dsn = pg.owner.rsplit("/", 1)[0] + f"/{isolated_db_name}"
    restored_art_dir = tmp_path / "restored_artifacts"

    with psycopg.connect(admin_url, autocommit=True) as aconn:
        aconn.execute(f'CREATE DATABASE "{isolated_db_name}"')
    try:
        restore_report = ops.restore(
            paths,
            backup_a_dir,
            target_dsn=isolated_dsn,
            artifact_restore_dir=restored_art_dir,
            ack_isolated_target=True,
            encryption_key=backup_key,
            tombstone_log_path=tombstone_log,
            tombstone_hmac_key=tombstone_hmac_key,
            require_tombstone_log=True,
        )
        assert restore_report["restoreSucceeded"] is True
        recon = restore_report["erasureReconciliation"]
        assert recon["reconciled"] is True
        assert recon["tombstonesProcessed"] >= 1
        assert recon["reappliedDeletedRows"] >= 4  # message + note + memory + vector
        assert recon["ensuredDbTombstones"] >= 1
        assert any("sensitive_doc.bin" in b for b in recon["reappliedDeletedBlobs"])

        # Verify ZERO reappearance across ALL target stores in restored DB & restored artifact directory!
        restored_blob = restored_art_dir / "blobs" / tid / uid / "sensitive_doc.bin"
        assert not restored_blob.exists(), "Erased blob reappeared after backup restore!"

        with psycopg.connect(isolated_dsn, autocommit=True) as rconn:
            assert (
                rconn.execute(
                    "SELECT count(*) FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s",
                    (tid, uid),
                ).fetchone()[0]
                == 0
            )
            assert (
                rconn.execute(
                    "SELECT count(*) FROM agent.ui_notes WHERE tenant_id = %s AND owner_user_id = %s",
                    (tid, uid),
                ).fetchone()[0]
                == 0
            )
            assert (
                rconn.execute(
                    "SELECT count(*) FROM agent.memory_records WHERE tenant_id = %s AND owner_user_id = %s AND revoked_at IS NULL",
                    (tid, uid),
                ).fetchone()[0]
                == 0
            )
            assert (
                rconn.execute(
                    "SELECT count(*) FROM agent.memory_semantic_vectors WHERE tenant_id = %s AND owner_user_id = %s",
                    (tid, uid),
                ).fetchone()[0]
                == 0
            )
            # Tombstones exist in restored DB
            tomb_cnt = rconn.execute(
                "SELECT count(*) FROM agent.privacy_erasure_tombstones WHERE tenant_id = %s AND subject_id = %s AND job_id = %s",
                (tid, uid, prev["jobId"]),
            ).fetchone()[0]
            assert tomb_cnt >= 1
            # Active legal hold preserved
            hold_cnt = rconn.execute(
                "SELECT count(*) FROM agent.privacy_legal_holds WHERE tenant_id = %s AND id = %s AND released_at IS NULL",
                (tid, other_hold["id"]),
            ).fetchone()[0]
            assert hold_cnt == 1
            # Audit records preserved (including reconciliation audit entry)
            audit_cnt = rconn.execute(
                "SELECT count(*) FROM agent.audit_records WHERE tenant_id = %s",
                (tid,),
            ).fetchone()[0]
            assert audit_cnt >= 1

        # 5. Fail-closed tests: tampered HMAC, corrupt JSON, and missing log with require_log=True
        tampered_log = tmp_path / "tampered_tombstones.jsonl"
        orig_obj = json.loads(tombstone_log.read_text(encoding="utf-8").strip().splitlines()[0])
        orig_obj["hmac"] = "0" * 64
        tampered_log.write_text(json.dumps(orig_obj) + "\n", encoding="utf-8")

        with pytest.raises(ErasureTombstoneError) as tam_err:
            reapply_erasure_tombstones(
                isolated_dsn,
                tombstone_log_path=tampered_log,
                hmac_key=tombstone_hmac_key,
                require_log=True,
            )
        assert tam_err.value.code == "TOMBSTONE_HMAC_MISMATCH"

        with pytest.raises(ops.OpsError, match="erasure tombstone log verification failed"):
            ops.restore(
                paths,
                backup_a_dir,
                target_dsn=isolated_dsn,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=tampered_log,
                tombstone_hmac_key=tombstone_hmac_key,
                require_tombstone_log=True,
            )

        corrupt_log = tmp_path / "corrupt_tombstones.jsonl"
        corrupt_log.write_text("{not valid json\n", encoding="utf-8")
        with pytest.raises(ErasureTombstoneError) as cor_err:
            reapply_erasure_tombstones(
                isolated_dsn,
                tombstone_log_path=corrupt_log,
                hmac_key=tombstone_hmac_key,
                require_log=True,
            )
        assert cor_err.value.code == "TOMBSTONE_LOG_CORRUPT"

        missing_log = tmp_path / "does_not_exist.jsonl"
        with pytest.raises(ErasureTombstoneError) as miss_err:
            reapply_erasure_tombstones(
                isolated_dsn,
                tombstone_log_path=missing_log,
                hmac_key=tombstone_hmac_key,
                require_log=True,
            )
        assert miss_err.value.code == "TOMBSTONE_LOG_MISSING"

        with pytest.raises(ops.OpsError, match="erasure tombstone log verification failed"):
            ops.restore(
                paths,
                backup_a_dir,
                target_dsn=isolated_dsn,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=missing_log,
                tombstone_hmac_key=tombstone_hmac_key,
                require_tombstone_log=True,
            )
    finally:
        with psycopg.connect(admin_url, autocommit=True) as aconn:
            aconn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (isolated_db_name,),
            )
            aconn.execute(f'DROP DATABASE IF EXISTS "{isolated_db_name}"')


# ---------------------------------------------------------------------------
# 14. R17-04 — Durable Erasure & Retention Regression Hardening (All 7 Items)
# ---------------------------------------------------------------------------


def test_r17_04_1_blob_root_unset_fails_closed_not_completed(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R17-04 #1: Unset blob_root must NOT falsely complete erasure; marks blob step retryable (PRIVACY_STORAGE_UNCONFIGURED) and job partial."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    svc = PrivacyService(dbs["api"])

    blob_file = tmp_path / tid / uid / "must_not_skip.bin"
    blob_file.parent.mkdir(parents=True, exist_ok=True)
    blob_file.write_bytes(b"real-user-blob")

    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=None)
    res_unset = svc.confirm_erasure(tid, prev["jobId"], prev["confirmToken"], uid, workspace_id=wid, blob_root=None)
    assert res_unset["status"] == "partial"
    assert res_unset["errorCode"] == "PRIVACY_STORAGE_UNCONFIGURED"
    blob_step = next(s for s in res_unset["steps"] if s["storeId"] == "blob_store_artifacts")
    assert blob_step["status"] == "retryable"
    assert blob_step["lastError"] == "PRIVACY_STORAGE_UNCONFIGURED"
    assert blob_step["verifiedCount"] >= 1
    assert blob_file.exists()

    # In production profile, even allow_missing_blob_root=True must NOT skip!
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    res_prod = svc.resume_erasure_job(
        tid, prev["jobId"], uid, workspace_id=wid, blob_root=None, allow_missing_blob_root=True
    )
    assert res_prod["status"] == "partial"
    assert blob_file.exists()

    # Once blob_root is configured on resume, the blob is discovered, unlinked, and job completes cleanly
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    res_ok = svc.resume_erasure_job(tid, prev["jobId"], uid, workspace_id=wid, blob_root=tmp_path)
    assert res_ok["status"] == "completed"
    assert not blob_file.exists()


def test_r17_04_2_multi_worker_lease_contention_single_executor(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """R17-04 #2: Concurrent resume_erasure_job() on the same step acquires lease for ONLY ONE worker."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    svc = PrivacyService(dbs["api"])

    blob_file = tmp_path / tid / uid / "contended.bin"
    blob_file.parent.mkdir(parents=True, exist_ok=True)
    blob_file.write_bytes(b"contended-blob")

    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    with pytest.raises(RuntimeError):
        svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=tmp_path,
            fail_after_db_commit=True,
        )

    entered_unlink = threading.Event()
    release_unlink = threading.Event()
    unlink_calls: list[str] = []
    call_lock = threading.Lock()
    results: dict[str, dict[str, Any]] = {}

    def _slow_unlink(path: Path) -> None:
        with call_lock:
            unlink_calls.append(str(path))
        entered_unlink.set()
        release_unlink.wait(timeout=5)
        path.unlink(missing_ok=True)

    def _worker_a() -> None:
        results["a"] = svc.resume_erasure_job(
            tid,
            prev["jobId"],
            uid,
            workspace_id=wid,
            blob_root=tmp_path,
            lease_owner="worker-a",
            blob_unlink_fn=_slow_unlink,
        )

    def _worker_b() -> None:
        assert entered_unlink.wait(timeout=5), "worker-a did not enter unlink in time"
        results["b"] = svc.resume_erasure_job(
            tid,
            prev["jobId"],
            uid,
            workspace_id=wid,
            blob_root=tmp_path,
            lease_owner="worker-b",
            blob_unlink_fn=_slow_unlink,
        )
        release_unlink.set()

    t_a = threading.Thread(target=_worker_a)
    t_b = threading.Thread(target=_worker_b)
    t_a.start()
    t_b.start()
    t_a.join(timeout=10)
    t_b.join(timeout=10)

    assert len(unlink_calls) == 1, f"Expected exactly 1 worker to execute unlink, got {len(unlink_calls)}"
    assert results["a"]["status"] == "completed"
    assert results["a"]["leaseAcquired"] is True
    assert results["b"]["leaseAcquired"] is False
    assert results["b"]["leaseContended"] is True
    assert not blob_file.exists()


def test_r17_04_3_legal_hold_placed_mid_erasure_fails_closed(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """R17-04 #3: Legal hold placed between erasure steps stops resume fail-closed (blocked_legal_hold) without deleting blobs."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    svc = PrivacyService(dbs["api"])

    blob_file = tmp_path / tid / uid / "mid_hold_protected.bin"
    blob_file.parent.mkdir(parents=True, exist_ok=True)
    blob_file.write_bytes(b"protected-by-mid-erasure-hold")

    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    with pytest.raises(RuntimeError):
        svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=tmp_path,
            fail_after_db_commit=True,
        )
    assert blob_file.exists()

    # Place Legal Hold mid-erasure!
    svc.place_legal_hold(tid, "user", uid, "Mid-erasure litigation freeze", uid)

    resumed = svc.resume_erasure_job(tid, prev["jobId"], uid, workspace_id=wid, blob_root=tmp_path)
    assert resumed["status"] == "blocked_legal_hold"
    assert resumed["blockedByLegalHold"] is True
    assert blob_file.exists(), "Blob must NOT be deleted after mid-erasure legal hold!"


def test_r17_04_4_new_data_created_before_erasure_finishes_detected(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """R17-04 #4: New ui_message inserted before finalization is detected by post-step verification (job stays partial until re-run clears it)."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    svc = PrivacyService(dbs["api"])

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=tid,
        user_id=uid,
        workspace_id=wid,
        message_content="Initial message",
        note_body="Initial note",
    )
    blob_file = tmp_path / tid / uid / "trigger.bin"
    blob_file.parent.mkdir(parents=True, exist_ok=True)
    blob_file.write_bytes(b"trigger")

    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)

    def _unlink_and_insert_late_message(path: Path) -> None:
        path.unlink(missing_ok=True)
        # Simulate new user message arriving AFTER Phase 1 DB delete but BEFORE Phase 2 finalization
        _seed_ui_message_and_note(
            dbs["api"],
            tenant_id=tid,
            user_id=uid,
            workspace_id=wid,
            message_content="Late message arriving before erasure finalization",
            note_body="Late note arriving before erasure finalization",
        )

    res = svc.confirm_erasure(
        tid,
        prev["jobId"],
        prev["confirmToken"],
        uid,
        workspace_id=wid,
        blob_root=tmp_path,
        blob_unlink_fn=_unlink_and_insert_late_message,
    )
    assert res["status"] == "partial", "Job MUST NOT falsely complete when residual rows exist!"
    assert res["errorCode"] == "RESIDUAL_DATA_DETECTED"
    msg_step = next(s for s in res["steps"] if s["storeId"] == "pg_ui_messages")
    assert msg_step["status"] == "retryable"
    assert msg_step["verifiedCount"] == 1

    # Re-run resume -> deletes the residual message & note, verifies 0 remaining, and completes!
    res2 = svc.resume_erasure_job(tid, prev["jobId"], uid, workspace_id=wid, blob_root=tmp_path)
    assert res2["status"] == "completed"
    msg_step2 = next(s for s in res2["steps"] if s["storeId"] == "pg_ui_messages")
    assert msg_step2["status"] == "completed"
    assert msg_step2["verifiedCount"] == 0


def test_r17_04_5_queued_retention_job_drained_by_scheduled_maintenance(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """R17-04 #5: Queued retention_gc jobs deferred by backpressure are reliably claimed & completed by run_scheduled_maintenance()."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    _set_user_role(pg.owner, tid, uid, "admin")
    svc = PrivacyService(dbs["api"])
    now = datetime.now(UTC)

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=tid,
        user_id=uid,
        workspace_id=wid,
        message_content="Expired message for queued retention",
        note_body="Expired note for queued retention",
        created_at=now - timedelta(days=60),
    )
    svc.upsert_retention_policy(tid, "messages", 14, uid, enabled=True)

    # Enter drain on ResourceGovernor to force a queued retention_gc job
    gov_busy = ResourceGovernor()
    gov_busy.enter_drain()
    deferred = svc.run_retention_gc(tid, uid, resource_governor=gov_busy, now=now)
    assert deferred["status"] == "queued"
    assert deferred["deferred"] is True
    queued_job_id = deferred["jobId"]

    # Scheduled maintenance running under aiagent_runtime drains and completes that exact queued job!
    runtime_svc = PrivacyService(dbs["runtime"])
    summary = runtime_svc.run_scheduled_maintenance(
        worker_id="r17-04-worker",
        blob_root=tmp_path,
        batch_limit=100,
        max_items=20,
        now=now,
    )
    assert summary["errors"] == 0
    assert summary["retentionGcRuns"] >= 1

    drained = svc.get_job(tid, queued_job_id, actor_id=uid, workspace_id=wid)
    assert drained["status"] == "completed", f"Queued retention job was not drained: {drained}"
    assert drained["receipt"]["totalDeleted"] >= 2


def test_r17_04_6_retention_policy_target_alignment_and_unsupported_categories(
    pg: Any,
    dbs: dict[str, Database],
) -> None:
    """R17-04 #6: Supported categories map to real tables; unsupported/retained categories are rejected on upsert and reported in unsupportedCategories."""
    t = admin.provision_tenant(pg.owner)
    tid, uid = t["tenantId"], t["userId"]
    svc = PrivacyService(dbs["api"])

    # Verify every target table in SUPPORTED_RETENTION_CATEGORY_TARGETS exists in live PostgreSQL
    with dbs["owner"].conn() as oconn:
        for cat, tables in SUPPORTED_RETENTION_CATEGORY_TARGETS.items():
            assert tables, f"Supported category {cat} must map to real tables"
            for fq_table in tables:
                exists = oconn.execute("SELECT to_regclass(%s) IS NOT NULL AS ok", (fq_table,)).fetchone()
                assert exists is not None and exists["ok"] is True, f"Target table {fq_table} missing"

    # Unsupported / retained-with-justification categories are rejected by upsert_retention_policy
    for bad_cat in ("runs", "domain_events", "audit_logs", "privacy_jobs"):
        with pytest.raises(PrivacyValidationError) as exc_info:
            svc.upsert_retention_policy(tid, bad_cat, 30, uid, enabled=True)
        assert exc_info.value.code == "RETENTION_CATEGORY_UNSUPPORTED"

    # Defense-in-depth: if an unsupported category policy row already exists in DB, run_retention_gc
    # explicitly reports it in unsupportedCategories and NEVER puts it in deletedCounts or marks cursor completed!
    with psycopg.connect(pg.owner, autocommit=True) as oconn:
        oconn.execute(
            """
            INSERT INTO agent.privacy_retention_policies (id, tenant_id, data_category, retention_days, enabled, updated_by)
            VALUES (%s, %s, 'audit_logs', 30, true, %s)
            """,
            (uuid7(), tid, uid),
        )
    gc_res = svc.run_retention_gc(tid, uid)
    assert "audit_logs" in gc_res["unsupportedCategories"]
    assert "audit_logs" not in gc_res["deletedCounts"]
    assert gc_res["totalDeleted"] == 0
    with dbs["owner"].tx(tenant=tid) as oconn:
        cur_row = oconn.execute(
            "SELECT status, last_error FROM agent.privacy_retention_cursors WHERE tenant_id = %s AND data_category = 'audit_logs'",
            (tid,),
        ).fetchone()
    assert cur_row is not None
    assert cur_row["status"] != "completed"
    assert cur_row["last_error"] == "RETENTION_CATEGORY_UNSUPPORTED"


def test_r17_04_7_retained_and_unsupported_stores_excluded_from_success_counts(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    """R17-04 #7: deletedCounts and completedSteps ONLY count genuine erasable stores, never retained-with-justification or unsupported stores."""
    t = admin.provision_tenant(pg.owner)
    tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
    svc = PrivacyService(dbs["api"])

    _seed_ui_message_and_note(
        dbs["api"],
        tenant_id=tid,
        user_id=uid,
        workspace_id=wid,
        message_content="Erasable message",
        note_body="Erasable note",
    )
    prev = svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=tmp_path)
    with pytest.raises(RuntimeError):
        svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=tmp_path,
            fail_after_db_commit=True,
        )

    # Inject synthetic retained-with-justification & unsupported step rows into privacy_erasure_steps
    with psycopg.connect(pg.owner, autocommit=True) as oconn:
        oconn.execute(
            """
            INSERT INTO agent.privacy_erasure_steps (
                id, tenant_id, job_id, store_id, store_kind, status, attempt_count, deleted_count, verified_count
            )
            VALUES
                (%s, %s, %s, 'pg_audit_records', 'audit_log', 'completed', 1, 99, 0),
                (%s, %s, %s, 'pg_privacy_jobs', 'postgres', 'completed', 1, 42, 0),
                (%s, %s, %s, 'unsupported_custom_store', 'postgres', 'completed', 1, 17, 0)
            """,
            (uuid7(), tid, prev["jobId"], uuid7(), tid, prev["jobId"], uuid7(), tid, prev["jobId"]),
        )

    resumed = svc.resume_erasure_job(tid, prev["jobId"], uid, workspace_id=wid, blob_root=tmp_path)
    assert resumed["status"] == "completed"
    receipt = resumed["receipt"]
    # Retained & unsupported stores MUST NOT appear in deletedCounts, totalDeletedRows, completedSteps, or verifiedStores
    assert "audit_records" not in receipt["deletedCounts"]
    assert "privacy_jobs" not in receipt["deletedCounts"]
    assert "unsupported_custom_store" not in receipt["deletedCounts"]
    assert receipt["totalDeletedRows"] == 2  # only the 1 ui_message + 1 ui_note!
    assert set(receipt["completedSteps"]).issubset(ERASABLE_STORE_IDS)
    assert set(receipt["verifiedStores"]).issubset(ERASABLE_STORE_IDS)
    assert "pg_audit_records" in receipt["retainedWithJustificationStores"]
    assert "pg_privacy_jobs" in receipt["retainedWithJustificationStores"]
    assert {"pg_audit_records", "pg_privacy_jobs", "unsupported_custom_store"}.issubset(set(receipt["excludedStores"]))


# ---------------------------------------------------------------------------
# 15. CAMP-K2 Final Restore Integrity Hotfix Regression Tests
# ---------------------------------------------------------------------------


def _create_isolated_pg_db(owner_dsn: str, prefix: str) -> tuple[str, str, str]:
    base_url = owner_dsn.rsplit("/", 1)[0]
    admin_url = f"{base_url}/postgres"
    db_name = f"{prefix}_{uuid7().replace('-', '')[:12]}"
    with psycopg.connect(admin_url, autocommit=True) as aconn:
        aconn.execute(f'CREATE DATABASE "{db_name}"')
    return admin_url, db_name, f"{base_url}/{db_name}"


def _drop_isolated_pg_db(admin_url: str, db_name: str) -> None:
    with psycopg.connect(admin_url, autocommit=True) as aconn:
        aconn.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
            (db_name,),
        )
        aconn.execute(f'DROP DATABASE IF EXISTS "{db_name}"')


def _seed_memory_and_vector_row(
    owner_dsn: str,
    *,
    tenant_id: str,
    user_id: str,
    task_id: str,
    created_at: datetime,
    label: str,
    attempt_no: int = 1,
) -> str:
    mem_id = uuid7()
    run_id = uuid7()
    ctx_art_id = uuid7()
    digest64 = sha256_bytes(f"mem-{label}-{mem_id}".encode())
    with psycopg.connect(owner_dsn, autocommit=True) as oconn:
        oconn.execute(
            """
            INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, status_code, input_goal_revision)
            VALUES (%s, %s, %s, %s, 'SUCCEEDED', 1)
            """,
            (tenant_id, run_id, task_id, attempt_no),
        )
        oconn.execute(
            """
            INSERT INTO agent.context_artifacts (
                tenant_id, id, task_id, run_id, owner_user_id, kind,
                content_sha256, byte_length, nonce, ciphertext, expires_at, created_at
            )
            VALUES (%s, %s, %s, %s, %s, 'raw', %s, 12, %s, %s, %s, %s)
            """,
            (
                tenant_id,
                ctx_art_id,
                task_id,
                run_id,
                user_id,
                digest64,
                b"123456789012",
                b"encryptedmem",
                created_at + timedelta(days=30),
                created_at,
            ),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_scope_epochs (tenant_id, owner_user_id, task_id, source_epoch)
            VALUES (%s, %s, %s, 1)
            ON CONFLICT DO NOTHING
            """,
            (tenant_id, user_id, task_id),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_records (
                tenant_id, owner_user_id, task_id, id, source_artifact_id, projection_artifact_id,
                recipient, consent_basis, observed_at, expires_at, created_at, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, 'user', 'user_explicit', %s, %s, %s, %s)
            """,
            (
                tenant_id,
                user_id,
                task_id,
                mem_id,
                ctx_art_id,
                ctx_art_id,
                created_at,
                created_at + timedelta(days=30),
                created_at,
                created_at,
            ),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_semantic_vectors (
                tenant_id, owner_user_id, task_id, memory_id, revision, source_epoch,
                restore_incarnation, embedding_model_version, content_digest, vector_dims, embedding_json
            )
            VALUES (%s, %s, %s, %s, 1, 1, 1, 'embed-v1', %s, 3, '[0.1, 0.2, 0.3]'::jsonb)
            """,
            (tenant_id, user_id, task_id, mem_id, digest64),
        )
        oconn.execute(
            """
            INSERT INTO agent.memory_index_cursors (
                tenant_id, owner_user_id, task_id, embedding_model_version,
                last_indexed_source_epoch, restore_incarnation, status
            )
            VALUES (%s, %s, %s, 'embed-v1', 1, 1, 'ready')
            ON CONFLICT (tenant_id, owner_user_id, task_id, embedding_model_version) DO NOTHING
            """,
            (tenant_id, user_id, task_id),
        )
    return mem_id


def test_k2_hotfix_1_erasure_scope_integrity_preserves_post_erasure_data_b(
    pg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hotfix #1: Data A -> Backup A -> Erasure -> Restore A (A erased); Erasure -> New Data B -> Backup B -> Restore B (B preserved!)."""
    from aiagent_core import migrate, ops
    from aiagent_core.privacy import ErasureTombstoneLog

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    src_admin_url, src_db_name, src_dsn = _create_isolated_pg_db(pg.owner, "aiagent_k2_scope_src")
    src_db: Database | None = None
    try:
        migrate.up(src_dsn)
        src_db = Database(src_dsn)
        t = admin.provision_tenant(src_dsn)
        tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]

        t_a = datetime.now(UTC) - timedelta(minutes=10)
        t_erase = datetime.now(UTC) - timedelta(minutes=5)
        t_b = datetime.now(UTC) + timedelta(minutes=5)

        # 1. Seed Data A across DB, Memory, Embedding, and Blob A
        _seed_ui_message_and_note(
            src_db,
            tenant_id=tid,
            user_id=uid,
            workspace_id=wid,
            message_content="Data A message before erasure",
            note_body="Data A note before erasure",
            created_at=t_a,
        )
        task_id = _seed_task_with_goal(src_db, tenant_id=tid, user_id=uid, workspace_id=wid, goal_text="Scope task")
        mem_a_id = _seed_memory_and_vector_row(
            src_dsn, tenant_id=tid, user_id=uid, task_id=task_id, created_at=t_a, label="data-a"
        )
        blob_root = tmp_path / "live_blobs"
        blob_a = blob_root / tid / uid / "data_a.bin"
        blob_a.parent.mkdir(parents=True, exist_ok=True)
        blob_a.write_bytes(b"BLOB-A-PRE-ERASURE")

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

        # 2. Take Backup A before Erasure
        backup_a_dir = tmp_path / "backup_a"
        assert (
            ops.backup(
                paths,
                src_dsn,
                backup_a_dir,
                artifact_dirs={"blobs": blob_root},
                db_format="logical",
                encryption_key=backup_key,
            )["backupSucceeded"]
            is True
        )

        # 3. Execute Erasure at t_erase and verify approvedScope in both receipt_json & external tombstone log
        owner_svc = PrivacyService(src_db)
        prev = owner_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=blob_root, now=t_erase)
        conf = owner_svc.confirm_erasure(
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

        receipt_scope = conf["receipt"]["approvedScope"]
        ext_scope = conf["externalTombstone"]["approvedScope"]
        assert receipt_scope["erasedAt"] == t_erase.isoformat()
        assert ext_scope == receipt_scope
        assert f"{tid}/{uid}/data_a.bin" in receipt_scope["deletedBlobPaths"]
        assert mem_a_id in receipt_scope["deletedRecordIds"]["pg_memory_records"]
        assert mem_a_id in receipt_scope["deletedRecordIds"]["pg_memory_semantic_vectors"]
        assert len(receipt_scope["deletedRecordIds"]["pg_ui_messages"]) >= 1
        assert len(receipt_scope["deletedRecordIds"]["pg_ui_notes"]) >= 1

        # 4. Restore Backup A -> verify Data A is completely erased across DB, Memory, Embedding, and Blob A
        admin_url_a, db_a_name, dsn_a = _create_isolated_pg_db(pg.owner, "aiagent_k2_scope_a")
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
            assert not (restored_a_dir / "blobs" / tid / uid / "data_a.bin").exists()
            with psycopg.connect(dsn_a) as rc:
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_notes WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_records WHERE tenant_id=%s AND owner_user_id=%s AND revoked_at IS NULL",
                        (tid, uid),
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_semantic_vectors WHERE tenant_id=%s AND owner_user_id=%s",
                        (tid, uid),
                    ).fetchone()[0]
                    == 0
                )
        finally:
            _drop_isolated_pg_db(admin_url_a, db_a_name)

        # 5. Create New Data B strictly AFTER erasure cutoff -> Take Backup B -> Restore Backup B -> Data B MUST BE PRESERVED!
        _seed_ui_message_and_note(
            src_db,
            tenant_id=tid,
            user_id=uid,
            workspace_id=wid,
            message_content="Data B NEW message after erasure",
            note_body="Data B NEW note after erasure",
            created_at=t_b,
        )
        mem_b_id = _seed_memory_and_vector_row(
            src_dsn, tenant_id=tid, user_id=uid, task_id=task_id, created_at=t_b, label="data-b", attempt_no=2
        )
        blob_b = blob_root / tid / uid / "data_b.bin"
        blob_b.parent.mkdir(parents=True, exist_ok=True)
        blob_b.write_bytes(b"BLOB-B-POST-ERASURE-MUST-SURVIVE")

        backup_b_dir = tmp_path / "backup_b"
        assert (
            ops.backup(
                paths,
                src_dsn,
                backup_b_dir,
                artifact_dirs={"blobs": blob_root},
                db_format="logical",
                encryption_key=backup_key,
            )["backupSucceeded"]
            is True
        )

        admin_url_b, db_b_name, dsn_b = _create_isolated_pg_db(pg.owner, "aiagent_k2_scope_b")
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
            restored_blob_b = restored_b_dir / "blobs" / tid / uid / "data_b.bin"
            assert restored_blob_b.is_file(), "Post-erasure Blob B must be preserved after restoring Backup B!"
            assert restored_blob_b.read_bytes() == b"BLOB-B-POST-ERASURE-MUST-SURVIVE"

            with psycopg.connect(dsn_b) as rc:
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_notes WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_records WHERE tenant_id=%s AND id=%s AND revoked_at IS NULL",
                        (tid, mem_b_id),
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_semantic_vectors WHERE tenant_id=%s AND memory_id=%s",
                        (tid, mem_b_id),
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_index_cursors WHERE tenant_id=%s AND owner_user_id=%s AND task_id=%s",
                        (tid, uid, task_id),
                    ).fetchone()[0]
                    == 1
                )
        finally:
            _drop_isolated_pg_db(admin_url_b, db_b_name)
    finally:
        if src_db is not None:
            src_db.close()
        _drop_isolated_pg_db(src_admin_url, src_db_name)


def test_k2_hotfix_2_mandatory_production_reconciliation_anti_rewind_and_cli_e2e(
    pg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hotfix #2: Production restore fails closed on unset/missing/missing-head/truncated/rewound/DB-rewind; gen-0 & full CLI E2E succeed."""
    from aiagent_core import migrate, ops
    from aiagent_core.privacy import ErasureTombstoneLog

    # Create a clean isolated source DB so production DB-vs-external anti-rewind check has zero cross-test DB tombstones
    src_admin_url, src_db_name, src_dsn = _create_isolated_pg_db(pg.owner, "aiagent_k2_prod_src")
    try:
        migrate.up(src_dsn)
        src_db = Database(src_dsn)
        t = admin.provision_tenant(src_dsn)
        tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]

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
        tomb_key_file = tmp_path / "tombstone.key"
        tomb_key_file.write_text(tomb_key.hex(), encoding="utf-8")
        src_dsn_file = tmp_path / "src.dsn"
        src_dsn_file.write_text(src_dsn, encoding="utf-8")

        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        monkeypatch.setenv("AIAGENT_BACKUP_ENCRYPTION_KEY", backup_key.hex())
        monkeypatch.delenv("AIAGENT_ERASURE_TOMBSTONE_LOG", raising=False)
        monkeypatch.delenv("AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY", raising=False)

        bdir = tmp_path / "prod_backup_0"
        assert (
            ops.backup(paths, src_dsn, bdir, db_format="logical", encryption_key=backup_key)["backupSucceeded"] is True
        )

        # 1. Unset tombstone log in production -> fail-closed
        with pytest.raises(ops.OpsError, match="external erasure tombstone log is required"):
            ops.restore(paths, bdir, target_dsn=src_dsn, ack_isolated_target=True, encryption_key=backup_key)

        # 2. Missing tombstone log file -> fail-closed
        missing_log = tmp_path / "missing.jsonl"
        with pytest.raises(ops.OpsError, match="erasure tombstone log verification failed"):
            ops.restore(
                paths,
                bdir,
                target_dsn=src_dsn,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=missing_log,
                tombstone_hmac_key=tomb_key,
            )

        # 3. Missing .head sidecar -> fail-closed (TOMBSTONE_HEAD_MISSING)
        no_head_log = tmp_path / "no_head.jsonl"
        no_head_log.write_text("", encoding="utf-8")
        with pytest.raises(ErasureTombstoneError) as e_head_miss:
            ErasureTombstoneLog(no_head_log, hmac_key=tomb_key).read_verified_snapshot(
                require_exists=True, require_head=True
            )
        assert e_head_miss.value.code == "TOMBSTONE_HEAD_MISSING"

        # 4. Truncated log & tampered/rewound .head -> fail-closed
        chain_log = tmp_path / "chain.jsonl"
        elog = ErasureTombstoneLog(chain_log, hmac_key=tomb_key)
        elog.initialize()
        elog.append(
            tenant_id=tid,
            subject_type="user",
            subject_id=uid,
            job_id=uuid7(),
            receipt_sha256="a" * 64,
            erased_at=datetime.now(UTC).isoformat(),
            stores=["pg_ui_messages"],
        )
        snap1 = elog.read_verified_snapshot(require_exists=True, require_head=True)
        assert snap1["generation"] == 1
        head1_bytes = elog.head_path.read_bytes()

        elog.append(
            tenant_id=tid,
            subject_type="user",
            subject_id=uid,
            job_id=uuid7(),
            receipt_sha256="b" * 64,
            erased_at=datetime.now(UTC).isoformat(),
            stores=["pg_ui_notes"],
        )
        lines2 = chain_log.read_text(encoding="utf-8").splitlines()
        assert len(lines2) == 2

        # Truncate line 2 while .head still says generation=2 -> TOMBSTONE_LOG_REWIND_OR_TRUNCATED
        chain_log.write_text(lines2[0] + "\n", encoding="utf-8")
        with pytest.raises(ErasureTombstoneError) as e_trunc:
            elog.read_verified_snapshot(require_exists=True, require_head=True)
        assert e_trunc.value.code == "TOMBSTONE_LOG_REWIND_OR_TRUNCATED"

        # Restore 2 lines, then rewind .head back to generation 1 -> TOMBSTONE_LOG_REWIND_OR_TRUNCATED
        chain_log.write_text("\n".join(lines2) + "\n", encoding="utf-8")
        elog.head_path.write_bytes(head1_bytes)
        with pytest.raises(ErasureTombstoneError) as e_rewind_head:
            elog.read_verified_snapshot(require_exists=True, require_head=True)
        assert e_rewind_head.value.code == "TOMBSTONE_LOG_REWIND_OR_TRUNCATED"

        # Tamper .head HMAC -> TOMBSTONE_HEAD_INVALID
        bad_head = json.loads(head1_bytes.decode("utf-8"))
        bad_head["hmac"] = "f" * 64
        elog.head_path.write_text(json.dumps(bad_head) + "\n", encoding="utf-8")
        with pytest.raises(ErasureTombstoneError) as e_bad_head:
            elog.read_verified_snapshot(require_exists=True, require_head=True)
        assert e_bad_head.value.code == "TOMBSTONE_HEAD_INVALID"

        # 5. Legitimate initialized gen-0 empty ledger succeeds in production restore!
        gen0_log = tmp_path / "gen0.jsonl"
        ErasureTombstoneLog(gen0_log, hmac_key=tomb_key).initialize()
        adm0, db0_name, dsn0 = _create_isolated_pg_db(pg.owner, "aiagent_k2_gen0")
        try:
            rep0 = ops.restore(
                paths,
                bdir,
                target_dsn=dsn0,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=gen0_log,
                tombstone_hmac_key=tomb_key,
            )
            assert rep0["restoreSucceeded"] is True
            assert rep0["erasureReconciliationComplete"] is True
            assert rep0["erasureReconciliation"]["externalGeneration"] == 0
        finally:
            _drop_isolated_pg_db(adm0, db0_name)

        # 6. Full Production Restore CLI E2E: erasure-tombstone-init -> backup -> erasure -> restore -> adopt-runs + DB-vs-external anti-rewind!
        cli_log = tmp_path / "cli_erasure.jsonl"
        rc_init = ops.main(
            [
                "--repo-root",
                str(repo_root),
                "--secrets-dir",
                str(tmp_path / "secrets"),
                "erasure-tombstone-init",
                "--tombstone-log-path",
                str(cli_log),
                "--tombstone-hmac-key-file",
                str(tomb_key_file),
            ]
        )
        assert rc_init == 0
        assert cli_log.is_file() and Path(f"{cli_log}.head").is_file()

        blob_root = tmp_path / "cli_blobs"
        user_blob = blob_root / tid / uid / "cli_secret.bin"
        user_blob.parent.mkdir(parents=True, exist_ok=True)
        user_blob.write_bytes(b"CLI-PROD-BLOB")

        cli_backup_dir = tmp_path / "cli_backup"
        rc_bak = ops.main(
            [
                "--repo-root",
                str(repo_root),
                "--secrets-dir",
                str(tmp_path / "secrets"),
                "--dsn-file",
                str(src_dsn_file),
                "backup",
                "--out-dir",
                str(cli_backup_dir),
                "--db-format",
                "logical",
                "--artifact-dir",
                f"blobs={blob_root}",
            ]
        )
        assert rc_bak == 0

        # Erase user (writes generation 1 to cli_log)
        src_svc = PrivacyService(src_db)
        prev = src_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=blob_root)
        conf = src_svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=blob_root,
            tombstone_log_path=cli_log,
            tombstone_hmac_key=tomb_key,
        )
        assert conf["status"] == "completed"

        # CLI restore into isolated target DB
        adm_cli, db_cli_name, dsn_cli = _create_isolated_pg_db(pg.owner, "aiagent_k2_cli_res")
        dsn_cli_file = tmp_path / "cli_target.dsn"
        dsn_cli_file.write_text(dsn_cli, encoding="utf-8")
        cli_art_restore = tmp_path / "cli_restored_art"
        try:
            rc_res = ops.main(
                [
                    "--repo-root",
                    str(repo_root),
                    "--secrets-dir",
                    str(tmp_path / "secrets"),
                    "restore",
                    "--backup-dir",
                    str(cli_backup_dir),
                    "--target-dsn-file",
                    str(dsn_cli_file),
                    "--artifact-restore-dir",
                    str(cli_art_restore),
                    "--tombstone-log-path",
                    str(cli_log),
                    "--tombstone-hmac-key-file",
                    str(tomb_key_file),
                    "--ack-isolated-target",
                ]
            )
            assert rc_res == 0
            assert not (cli_art_restore / "blobs" / tid / uid / "cli_secret.bin").exists()

            # DB-vs-external rewind check: re-running reconcile against an empty gen-0 log MUST fail with TOMBSTONE_LOG_REWIND_DETECTED!
            with pytest.raises(ErasureTombstoneError) as e_db_rewind:
                reapply_erasure_tombstones(
                    dsn_cli,
                    tombstone_log_path=gen0_log,
                    hmac_key=tomb_key,
                    require_log=True,
                )
            assert e_db_rewind.value.code == "TOMBSTONE_LOG_REWIND_DETECTED"

            # CLI adopt-runs succeeds cleanly because privacy_restore_state is 'reconciled'
            rc_adopt = ops.main(
                [
                    "--repo-root",
                    str(repo_root),
                    "--secrets-dir",
                    str(tmp_path / "secrets"),
                    "--dsn-file",
                    str(dsn_cli_file),
                    "adopt-runs",
                ]
            )
            assert rc_adopt == 0
            with psycopg.connect(dsn_cli) as rc:
                assert rc.execute("SELECT dispatch_paused FROM agent.schema_control").fetchone()[0] is False
        finally:
            _drop_isolated_pg_db(adm_cli, db_cli_name)
            src_db.close()
    finally:
        _drop_isolated_pg_db(src_admin_url, src_db_name)


def test_k2_hotfix_3_legal_hold_conflict_quarantine_gate_and_recovery(
    pg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hotfix #3: Active Legal Hold on restored DB blocks deletion & adopt-runs/start_services until released and reconciled."""
    from aiagent_core import migrate, ops
    from aiagent_core.privacy import ErasureTombstoneLog

    src_admin_url, src_db_name, src_dsn = _create_isolated_pg_db(pg.owner, "aiagent_k2_lh_src")
    try:
        migrate.up(src_dsn)
        src_db = Database(src_dsn)
        t = admin.provision_tenant(src_dsn)
        tid, uid, wid = t["tenantId"], t["userId"], t["workspaceId"]
        now = datetime.now(UTC)

        # 1. Seed Data A + place active Legal Hold H1 -> Take Backup A (contains Data A + active Legal Hold H1)
        _seed_ui_message_and_note(
            src_db,
            tenant_id=tid,
            user_id=uid,
            workspace_id=wid,
            message_content="Held user message must NOT be deleted while hold is active",
            note_body="Held user note",
            created_at=now - timedelta(minutes=5),
        )
        task_id = _seed_task_with_goal(src_db, tenant_id=tid, user_id=uid, workspace_id=wid, goal_text="LH task")
        mem_id = _seed_memory_and_vector_row(
            src_dsn, tenant_id=tid, user_id=uid, task_id=task_id, created_at=now - timedelta(minutes=5), label="lh"
        )
        blob_root = tmp_path / "lh_blobs"
        blob_a = blob_root / tid / uid / "held_doc.bin"
        blob_a.parent.mkdir(parents=True, exist_ok=True)
        blob_a.write_bytes(b"HELD-BLOB-MUST-SURVIVE-CONFLICT")

        src_svc = PrivacyService(src_db)
        hold = src_svc.place_legal_hold(tid, "user", uid, "Litigation hold H1", uid)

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
        tomb_key_file = tmp_path / "lh_tomb.key"
        tomb_key_file.write_text(tomb_key.hex(), encoding="utf-8")
        tomb_log = tmp_path / "lh_tombstones.jsonl"
        ErasureTombstoneLog(tomb_log, hmac_key=tomb_key).initialize()

        monkeypatch.setenv("AIAGENT_PROFILE", "production")
        monkeypatch.setenv("AIAGENT_BACKUP_ENCRYPTION_KEY", backup_key.hex())

        backup_a_dir = tmp_path / "lh_backup_a"
        assert (
            ops.backup(
                paths,
                src_dsn,
                backup_a_dir,
                artifact_dirs={"blobs": blob_root},
                db_format="logical",
                encryption_key=backup_key,
            )["backupSucceeded"]
            is True
        )

        # 2. Release Legal Hold H1 on live DB & execute Erasure (writes external tombstone!)
        src_svc.release_legal_hold(tid, hold["id"], uid)
        prev = src_svc.preview_erasure(tid, "user", uid, uid, workspace_id=wid, blob_root=blob_root, now=now)
        conf = src_svc.confirm_erasure(
            tid,
            prev["jobId"],
            prev["confirmToken"],
            uid,
            workspace_id=wid,
            blob_root=blob_root,
            now=now,
            tombstone_log_path=tomb_log,
            tombstone_hmac_key=tomb_key,
        )
        assert conf["status"] == "completed"
        erasure_job_id = prev["jobId"]

        # 3. Restore Backup A (which still has active Legal Hold H1 + Data A!)
        adm_res, db_res_name, dsn_res = _create_isolated_pg_db(pg.owner, "aiagent_k2_lh_res")
        dsn_res_file = tmp_path / "lh_target.dsn"
        dsn_res_file.write_text(dsn_res, encoding="utf-8")
        restored_art = tmp_path / "lh_restored_art"
        try:
            rep = ops.restore(
                paths,
                backup_a_dir,
                target_dsn=dsn_res,
                artifact_restore_dir=restored_art,
                ack_isolated_target=True,
                encryption_key=backup_key,
                tombstone_log_path=tomb_log,
                tombstone_hmac_key=tomb_key,
            )
            assert rep["restoreSucceeded"] is True
            assert rep["erasureReconciliationComplete"] is False
            recon = rep["erasureReconciliation"]
            assert recon["reconciled"] is False
            assert recon["status"] == "conflict_legal_hold"
            assert recon["skippedLegalHoldCount"] == 1
            assert len(recon["legalHoldConflicts"]) == 1

            # Held data MUST NOT be deleted!
            restored_blob_a = restored_art / "blobs" / tid / uid / "held_doc.bin"
            assert restored_blob_a.is_file()
            with psycopg.connect(dsn_res) as rc:
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_records WHERE tenant_id=%s AND id=%s AND revoked_at IS NULL",
                        (tid, mem_id),
                    ).fetchone()[0]
                    == 1
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_semantic_vectors WHERE tenant_id=%s AND memory_id=%s",
                        (tid, mem_id),
                    ).fetchone()[0]
                    == 1
                )

                # privacy_restore_state is conflict_legal_hold
                prs = rc.execute(
                    "SELECT status, conflict_count FROM agent.privacy_restore_state WHERE restore_incarnation = %s",
                    (rep["incarnation"],),
                ).fetchone()
                assert prs is not None and prs[0] == "conflict_legal_hold" and prs[1] == 1

                # privacy_jobs recorded blocked_legal_hold with RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT
                rc.execute("SELECT set_config('aiagent.tenant_id', %s, false)", (tid,))
                pj = rc.execute(
                    "SELECT status, error_code FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s",
                    (tid, erasure_job_id),
                ).fetchone()
                assert (
                    pj is not None
                    and pj[0] == "blocked_legal_hold"
                    and pj[1] == "RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT"
                )

                # audit_records recorded PRIVACY_RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT
                ac = rc.execute(
                    "SELECT count(*) FROM agent.audit_records WHERE tenant_id = %s AND action_code = 'PRIVACY_RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT'",
                    (tid,),
                ).fetchone()[0]
                assert ac >= 1

            # Quarantine gate: adopt_runs_after_restore, CLI adopt-runs, and ops.start_services MUST ALL BE REFUSED!
            with pytest.raises(
                RuntimeError, match="erasure reconciliation incomplete|RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT"
            ):
                admin.adopt_runs_after_restore(dsn_res)

            rc_adopt_blocked = ops.main(
                [
                    "--repo-root",
                    str(repo_root),
                    "--secrets-dir",
                    str(tmp_path / "secrets"),
                    "--dsn-file",
                    str(dsn_res_file),
                    "adopt-runs",
                ]
            )
            assert rc_adopt_blocked != 0

            with pytest.raises(ops.OpsError, match="start refused: erasure reconciliation incomplete"):
                ops.start_services(paths, owner_dsn=dsn_res)

            # 4. Operator releases Legal Hold H1 on restored DB -> runs `aiagent-ops erasure-reconcile` -> succeeds!
            res_db = Database(dsn_res)
            try:
                PrivacyService(res_db).release_legal_hold(tid, hold["id"], uid)
            finally:
                res_db.close()

            rc_reconcile = ops.main(
                [
                    "--repo-root",
                    str(repo_root),
                    "--secrets-dir",
                    str(tmp_path / "secrets"),
                    "--dsn-file",
                    str(dsn_res_file),
                    "erasure-reconcile",
                    "--tombstone-log-path",
                    str(tomb_log),
                    "--tombstone-hmac-key-file",
                    str(tomb_key_file),
                    "--blob-root",
                    str(restored_art / "blobs"),
                ]
            )
            assert rc_reconcile == 0
            assert not restored_blob_a.exists()

            with psycopg.connect(dsn_res) as rc:
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.ui_messages WHERE tenant_id=%s AND owner_user_id=%s", (tid, uid)
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_records WHERE tenant_id=%s AND id=%s AND revoked_at IS NULL",
                        (tid, mem_id),
                    ).fetchone()[0]
                    == 0
                )
                assert (
                    rc.execute(
                        "SELECT count(*) FROM agent.memory_semantic_vectors WHERE tenant_id=%s AND memory_id=%s",
                        (tid, mem_id),
                    ).fetchone()[0]
                    == 0
                )
                prs2 = rc.execute(
                    "SELECT status, conflict_count FROM agent.privacy_restore_state WHERE restore_incarnation = %s",
                    (rep["incarnation"],),
                ).fetchone()
                assert prs2 is not None and prs2[0] == "reconciled" and prs2[1] == 0
                rc.execute("SELECT set_config('aiagent.tenant_id', %s, false)", (tid,))
                pj2 = rc.execute(
                    "SELECT status, error_code FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s",
                    (tid, erasure_job_id),
                ).fetchone()
                assert pj2 is not None and pj2[0] == "completed" and pj2[1] is None

            # 5. Now `aiagent-ops adopt-runs` succeeds & clears dispatch_paused!
            rc_adopt_ok = ops.main(
                [
                    "--repo-root",
                    str(repo_root),
                    "--secrets-dir",
                    str(tmp_path / "secrets"),
                    "--dsn-file",
                    str(dsn_res_file),
                    "adopt-runs",
                ]
            )
            assert rc_adopt_ok == 0
            with psycopg.connect(dsn_res) as rc:
                assert rc.execute("SELECT dispatch_paused FROM agent.schema_control").fetchone()[0] is False
        finally:
            _drop_isolated_pg_db(adm_res, db_res_name)
            src_db.close()
    finally:
        _drop_isolated_pg_db(src_admin_url, src_db_name)


def test_k2_final_p2_closure_invalid_erased_at_partial_init_prod_bypass_and_restart_gate(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """K2 Final P2 closure regression:
    1. Malformed erasedAt in external tombstone log fails closed (TOMBSTONE_LOG_SCHEMA_INVALID),
       never falling back to current time or deleting post-erasure Data B.
    2. ErasureTombstoneLog.initialize() refuses unconditional re-initialization when only one of
       .jsonl or .head exists (TOMBSTONE_HEAD_MISSING / TOMBSTONE_LOG_MISSING).
    3. Production restore() and reapply_erasure_tombstones() forbid explicit require_*=False bypass.
    4. ops.restart_services(..., owner_dsn=...) enforces the same Erasure Reconciliation Gate as
       start_services() and adopt_runs_after_restore().
    """
    from aiagent_core import migrate, ops
    from aiagent_core.privacy import ErasureTombstoneLog

    key = os.urandom(32)

    # 1. Partial-loss initialize() guards
    log_only = tmp_path / "partial_log_only.jsonl"
    ErasureTombstoneLog(log_only, hmac_key=key).initialize()
    log_only.with_name(log_only.name + ".head").unlink()
    with pytest.raises(ErasureTombstoneError, match="TOMBSTONE_HEAD_MISSING|sealed head"):
        ErasureTombstoneLog(log_only, hmac_key=key).initialize()

    head_only = tmp_path / "partial_head_only.jsonl"
    ErasureTombstoneLog(head_only, hmac_key=key).initialize()
    head_only.unlink()
    with pytest.raises(ErasureTombstoneError, match="TOMBSTONE_LOG_MISSING|without log file"):
        ErasureTombstoneLog(head_only, hmac_key=key).initialize()

    # 2. Malformed erasedAt fails closed (never falls back to now)
    bad_admin, bad_name, iso_bad_dsn = _create_isolated_pg_db(pg.owner, prefix="k2_p2_bad_ts")
    try:
        migrate.up(iso_bad_dsn)
        tenant = admin.provision_tenant(iso_bad_dsn)
        tid = tenant["tenantId"]
        uid = tenant["userId"]
        bad_ts_log = tmp_path / "bad_erased_at.jsonl"
        tl_bad = ErasureTombstoneLog(bad_ts_log, hmac_key=key)
        tl_bad.initialize()
        tl_bad.append(
            tenant_id=tid,
            subject_type="user",
            subject_id=uid,
            job_id=uuid7(),
            receipt_sha256="a" * 64,
            erased_at="not-a-valid-iso-timestamp",
            stores=["ui_messages"],
            approved_scope={"erasedAt": "not-a-valid-iso-timestamp", "deletedRecordIds": {}},
        )
        with pytest.raises(ErasureTombstoneError, match="Invalid erasedAt timestamp"):
            reapply_erasure_tombstones(
                iso_bad_dsn,
                tombstone_log_path=bad_ts_log,
                hmac_key=key,
                require_log=True,
            )
    finally:
        _drop_isolated_pg_db(bad_admin, bad_name)

    # 3. Production bypass prevention for require_tombstone_log=False / require_log=False
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY", key.hex())
    with pytest.raises(ErasureTombstoneError, match="forbidden in production"):
        reapply_erasure_tombstones(
            pg.owner,
            tombstone_log_path=bad_ts_log,
            hmac_key=key,
            require_log=False,
        )

    deploy_root = tmp_path / "deploy"
    deploy_root.mkdir(parents=True, exist_ok=True)
    paths = ops.DeployPaths(
        repo_root=deploy_root,
        compose_file=deploy_root / "compose.yaml",
        compose_dev_file=deploy_root / "compose.dev.yaml",
        secrets_dir=deploy_root / "secrets",
        egress_file=deploy_root / "egress.json",
        egress_dev_file=deploy_root / "egress.dev.json",
        isolation_file=deploy_root / "isolation.json",
        web_dist_dir=deploy_root / "web",
        audit_log_file=deploy_root / "ops-audit.jsonl",
    )
    good_log = tmp_path / "good_prod.jsonl"
    ErasureTombstoneLog(good_log, hmac_key=key).initialize()
    bdir = tmp_path / "backup_prod_bypass"
    ops.backup(
        paths,
        pg.owner,
        bdir,
        db_format="logical",
        keyring={"k1": key},
        active_key_id="k1",
    )
    with pytest.raises(ops.OpsError, match="require_tombstone_log=False is forbidden in production"):
        ops.restore(
            paths,
            bdir,
            target_dsn=pg.owner,
            ack_isolated_target=True,
            keyring={"k1": key},
            tombstone_log_path=good_log,
            tombstone_hmac_key=key,
            require_tombstone_log=False,
        )

    # 4. restart_services() enforces Erasure Reconciliation Gate on pending/conflict state
    iso_admin, iso_name, iso_dsn = _create_isolated_pg_db(pg.owner, prefix="k2_p2_restart_gate")
    try:
        migrate.up(iso_dsn)
        with psycopg.connect(iso_dsn) as conn:
            inc = conn.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()[0]
            conn.execute(
                """
                INSERT INTO agent.privacy_restore_state (
                    restore_incarnation, status, external_generation, tombstone_chain_head,
                    tombstones_processed, conflict_count, conflicts_json,
                    reconciled_at, reconciled_by, updated_at
                )
                VALUES (%s, 'conflict_legal_hold', 1, %s, 1, 1, '[]'::jsonb, NULL, 'ops-restore', now())
                ON CONFLICT (restore_incarnation) DO UPDATE
                SET status = 'conflict_legal_hold', conflict_count = 1, reconciled_at = NULL
                """,
                (inc, "0" * 64),
            )
            conn.commit()

        with pytest.raises(ops.OpsError, match="restart refused:.*erasure reconciliation"):
            ops.restart_services(
                paths,
                profile="production",
                owner_dsn=iso_dsn,
                dry_run=False,
            )
        with pytest.raises(ops.OpsError, match="start refused:.*erasure reconciliation"):
            ops.start_services(
                paths,
                profile="production",
                owner_dsn=iso_dsn,
                wait=False,
            )
        with pytest.raises(RuntimeError, match="erasure reconciliation"):
            admin.adopt_runs_after_restore(iso_dsn)
    finally:
        _drop_isolated_pg_db(iso_admin, iso_name)
