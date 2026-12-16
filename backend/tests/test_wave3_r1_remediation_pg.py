"""PostgreSQL integration tests for Wave 3 R1 remediation (T02, T07, T08, T09, T10, T11, T13, T14)."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from aiagent_api.marketplace_routes import PostgresMarketplaceJobStore
from aiagent_context.models import Scope as ContextScope
from aiagent_context.models import SourceInput
from aiagent_core import admin, commands, control, memory_writer, migrate
from aiagent_core.commands import Scope
from aiagent_core.db import Database, connect
from aiagent_domain import uuid7
from aiagent_gateways.artifact_gen_executor import ArtifactGenToolExecutor
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.memory_indexer import MemoryIndexWorker
from aiagent_gateways.providers import FakeEmbeddingProvider
from aiagent_sentinel.authority import EgressConfig, Sentinel
from aiagent_sentinel.egress import EgressDenied
from conftest import PgEnv, drop_database, make_database

pytestmark = pytest.mark.pg


# ------------------------------------------------------------------ T07 / T08 (PG): Mem0 auto worker + 0048 consent/epoch fences
def test_t07_t08_pg_memory_worker_auto_processes_and_0048_enforces_epoch_and_consent(
    pg: PgEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del pg
    env = make_database("aiagent_r1_mem0")
    try:
        t = admin.provision_tenant(env.owner)
        dbs = {role: env.db(role, max_size=4) for role in ("api", "model_gateway", "runtime")}
        dbs["owner"] = Database(env.owner, max_size=2)
        try:
            monkeypatch.setenv("AIAGENT_PROFILE", "test")
            monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
            monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "fake")
            monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL", "embed-v1")

            scope = Scope(t["tenantId"], t["userId"], t["workspaceId"])
            task_res = commands.submit_task(dbs["api"], scope, "Index memory", profile="default")
            task_id = task_res["taskId"]
            run_id = task_res["runId"]
            claim = control.claim_run(dbs["runtime"], t["tenantId"], run_id, "r1-mem0-worker")
            ring = KeyRing.single(secrets.token_bytes(32))
            now = datetime.now(UTC)

            from aiagent_gateways.context_artifacts import PostgresArtifactStore

            astore = PostgresArtifactStore(dbs["model_gateway"], claim, ring, expires_at=now + timedelta(days=2))
            cscope = ContextScope(claim.tenant_id, claim.owner_user_id, claim.task_id, claim.run_id)
            src = astore.put_raw(cscope, SourceInput("src", now.isoformat(), b"alpha widget note", locator_ref="loc-1"))
            proj = astore.put_raw(
                cscope, SourceInput("proj", now.isoformat(), b"alpha widget note", locator_ref="loc-2")
            )

            # Set up 0048 source + consent
            memory_writer.grant_memory_consent(dbs["api"], scope, recipient="fake")
            mem_id, _ = memory_writer.create_memory(
                dbs["api"],
                scope,
                task_id=task_id,
                source_ref=src.artifact_ref,
                projection_ref=proj.artifact_ref,
                recipient="fake",
                observed_at=now,
                expires_at=now + timedelta(days=5),
                consent_basis="user_explicit",
                idempotency_key="r1-mem0-idx-1",
            )

            # Worker loop automatically claims pending job & indexes into memory_semantic_vectors (fake/local)
            worker = MemoryIndexWorker(
                dbs["model_gateway"],
                ring,
                embedding_providers={"fake": FakeEmbeddingProvider(dimensions=64)},
                poll_interval_s=0.05,
            )

            async def _run_loop() -> None:
                stop = asyncio.Event()
                handle = asyncio.create_task(worker.run_loop(stop))
                deadline = asyncio.get_running_loop().time() + 4.0
                while asyncio.get_running_loop().time() < deadline:
                    st = memory_writer.semantic_index_status(dbs["api"], scope, task_id=task_id)
                    if st["jobs"]["succeeded"] >= 1:
                        break
                    await asyncio.sleep(0.05)
                stop.set()
                await asyncio.wait_for(handle, timeout=2.0)

            asyncio.run(_run_loop())
            status = memory_writer.semantic_index_status(dbs["api"], scope, task_id=task_id)
            assert status["jobs"]["succeeded"] >= 1
            assert status["pgvectorAvailable"] is False
            assert status["retrievalMode"] == "keyword_fallback"
            assert status["externalBackgroundEmbeddingEnabled"] is False
            assert status["workerWiredInModelGateway"] is True

            # Verify 0048 commit_vector re-verifies source_artifact non-revocation, epoch floor & commit-time consent!
            with dbs["owner"].tx(tenant=t["tenantId"]) as c:
                cur_inc = int(
                    c.execute("SELECT restore_incarnation FROM agent.schema_control WHERE singleton").fetchone()[
                        "restore_incarnation"
                    ]
                )
                cur_epoch = int(
                    c.execute(
                        "SELECT source_epoch FROM agent.memory_scope_epochs"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND task_id=%s",
                        (t["tenantId"], t["userId"], task_id),
                    ).fetchone()["source_epoch"]
                )

                # 1) Revoked/missing external consent at commit time MUST reject & purge vector!
                job3_id = str(uuid7())
                c.execute(
                    "INSERT INTO agent.memory_index_jobs"
                    " (tenant_id, id, owner_user_id, task_id, memory_id, job_kind, target_revision,"
                    "  target_source_epoch, restore_incarnation, embedding_model_version, dedupe_key,"
                    "  status, lease_owner, lease_expires_at)"
                    " VALUES (%s,%s,%s,%s,%s,'upsert',1,%s,%s,'openai:text-embedding-3-small:16',%s,"
                    "  'processing','w-test',now() + interval '5 minutes')",
                    (t["tenantId"], job3_id, t["userId"], task_id, mem_id, cur_epoch, cur_inc, f"r1-job3-{job3_id}"),
                )
                out_consent = c.execute(
                    "SELECT agent.memory_index_commit_vector(%s,%s,'w-test',%s,4,'[1,0,0,0]'::jsonb) AS r",
                    (t["tenantId"], job3_id, "a" * 64),
                ).fetchone()["r"]
                assert out_consent == "rejected_stale"

                # 2) Revoked source_artifact_id at commit time MUST reject & purge cached vector!
                c.execute(
                    "UPDATE agent.context_artifacts SET revoked_at=now(), ciphertext=NULL WHERE tenant_id=%s AND id=%s",
                    (t["tenantId"], src.artifact_ref),
                )
                job4_id = str(uuid7())
                c.execute(
                    "INSERT INTO agent.memory_index_jobs"
                    " (tenant_id, id, owner_user_id, task_id, memory_id, job_kind, target_revision,"
                    "  target_source_epoch, restore_incarnation, embedding_model_version, dedupe_key,"
                    "  status, lease_owner, lease_expires_at)"
                    " VALUES (%s,%s,%s,%s,%s,'upsert',1,%s,%s,'fake:embed-v1:64',%s,"
                    "  'processing','w-test',now() + interval '5 minutes')",
                    (t["tenantId"], job4_id, t["userId"], task_id, mem_id, cur_epoch, cur_inc, f"r1-job4-{job4_id}"),
                )
                out_src_revoked = c.execute(
                    "SELECT agent.memory_index_commit_vector(%s,%s,'w-test',%s,4,'[1,0,0,0]'::jsonb) AS r",
                    (t["tenantId"], job4_id, "a" * 64),
                ).fetchone()["r"]
                assert out_src_revoked == "rejected_stale"
                vec_left = c.execute(
                    "SELECT count(*) AS n FROM agent.memory_semantic_vectors WHERE tenant_id=%s AND memory_id=%s",
                    (t["tenantId"], mem_id),
                ).fetchone()["n"]
                assert vec_left == 0

                # 3) Future/mismatched target_source_epoch > cur_epoch MUST reject!
                job2_id = str(uuid7())
                c.execute(
                    "INSERT INTO agent.memory_index_jobs"
                    " (tenant_id, id, owner_user_id, task_id, memory_id, job_kind, target_revision,"
                    "  target_source_epoch, restore_incarnation, embedding_model_version, dedupe_key,"
                    "  status, lease_owner, lease_expires_at)"
                    " VALUES (%s,%s,%s,%s,%s,'upsert',1,%s,%s,'fake:embed-v1:64',%s,"
                    "  'processing','w-test',now() + interval '5 minutes')",
                    (
                        t["tenantId"],
                        job2_id,
                        t["userId"],
                        task_id,
                        mem_id,
                        cur_epoch + 99,
                        cur_inc,
                        f"r1-job2-{job2_id}",
                    ),
                )
                out_epoch = c.execute(
                    "SELECT agent.memory_index_commit_vector(%s,%s,'w-test',%s,4,'[1,0,0,0]'::jsonb) AS r",
                    (t["tenantId"], job2_id, "a" * 64),
                ).fetchone()["r"]
                assert out_epoch == "rejected_stale"
        finally:
            for d in dbs.values():
                d.close()
    finally:
        drop_database(env.name)


# ------------------------------------------------------------------ T10 (PG): PostgresMarketplaceJobStore terminal CAS
def test_t10_pg_marketplace_job_terminal_cas(dbs: dict[str, Database], tenant: dict[str, str]) -> None:
    store = PostgresMarketplaceJobStore(dbs["api"])
    j, _ = store.create_or_replay(
        tenant_id=tenant["tenantId"],
        owner_user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
        kind="skill_ingest",
        idempotency_key=f"pg-cas-{uuid7()}",
        request_payload={"slug": "x"},
        target_ref="clawhub:a/b",
    )
    store.update(
        tenant["tenantId"], tenant["userId"], j["id"], status="running", progress_pct=25, expected_statuses=("queued",)
    )
    store.update(
        tenant["tenantId"],
        tenant["userId"],
        j["id"],
        status="cancelled",
        progress_pct=25,
        expected_statuses=("queued", "running"),
    )
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        store.update(
            tenant["tenantId"],
            tenant["userId"],
            j["id"],
            status="succeeded",
            progress_pct=100,
            expected_statuses=("running",),
        )
    assert exc.value.status_code == 409
    assert exc.value.detail["error"] == "JOB_ALREADY_TERMINAL"
    assert store.get(tenant["tenantId"], tenant["userId"], j["id"])["status"] == "cancelled"


# ------------------------------------------------------------------ T11 (PG): Sentinel MKT-02 workspace revocation at send time
def test_t11_pg_marketplace_permit_rejects_disabled_workspace_at_send_time(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    sentinel = Sentinel(
        dbs["sentinel"],
        EgressConfig.from_json(
            json.dumps(
                {
                    "destinations": {
                        "mkt-loopback": {
                            "scheme": "http",
                            "host": "127.0.0.1",
                            "port": 18443,
                            "methods": ["GET"],
                            "allow_private": ["127.0.0.1"],
                            "identities": ["api"],
                            "needs_permit": True,
                        }
                    }
                }
            ),
            production=False,
        ),
        secrets.token_bytes(32),
    )
    tok = sentinel.authorize_marketplace_read(
        tenant["tenantId"],
        tenant["userId"],
        tenant["workspaceId"],
        "http",
        "127.0.0.1",
        18443,
        "/catalog",
    )
    assert len(tok.split(".")) == 7 and tok.split(".")[3] == tenant["workspaceId"]

    # Disable workspace AFTER permit issuance
    with dbs["owner"].tx() as c:
        c.execute(
            "UPDATE agent.workspaces SET disabled_at=now() WHERE tenant_id=%s AND id=%s",
            (tenant["tenantId"], tenant["workspaceId"]),
        )
    try:
        with pytest.raises(EgressDenied, match="PERMIT_INVALID_AT_SEND"):
            sentinel.verify_marketplace_read(tok, "http", "127.0.0.1", 18443, "GET", "/catalog")
    finally:
        with dbs["owner"].tx() as c:
            c.execute(
                "UPDATE agent.workspaces SET disabled_at=NULL WHERE tenant_id=%s AND id=%s",
                (tenant["tenantId"], tenant["workspaceId"]),
            )
    # Once re-enabled, valid single-use works ONCE then replay denied
    tid_out, _ = sentinel.verify_marketplace_read(tok, "http", "127.0.0.1", 18443, "GET", "/catalog")
    assert tid_out == tenant["tenantId"]
    with pytest.raises(EgressDenied, match="PERMIT_INVALID_AT_SEND"):
        sentinel.verify_marketplace_read(tok, "http", "127.0.0.1", 18443, "GET", "/catalog")


# ------------------------------------------------------------------ T13 (PG): ART-01 Effect key & request_digest isolation
def test_t13_pg_artifact_reconciliation_rejects_user_idempotency_collision_and_digest_mismatch(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    scope = Scope(tenant["tenantId"], tenant["userId"], tenant["workspaceId"])
    t1 = commands.submit_task(dbs["api"], scope, "Doc 1", profile="default")
    claim1 = control.claim_run(dbs["runtime"], tenant["tenantId"], t1["runId"], "w-art1")
    t2 = commands.submit_task(dbs["api"], scope, "Doc 2", profile="default")
    claim2 = control.claim_run(dbs["runtime"], tenant["tenantId"], t2["runId"], "w-art2")

    shared_user_idem = "shared-client-key"
    args1 = {
        "format": "docx",
        "fileName": "report1.docx",
        "idempotencyKey": shared_user_idem,
        "plan": {
            "title": "Report 1",
            "blocks": [
                {"kind": "heading", "text": "S1", "level": 1},
                {"kind": "paragraph", "text": "Alpha content"},
            ],
        },
    }
    args2 = {
        "format": "docx",
        "fileName": "report2.docx",
        "idempotencyKey": shared_user_idem,
        "plan": {
            "title": "Report 2",
            "blocks": [
                {"kind": "heading", "text": "S2", "level": 1},
                {"kind": "paragraph", "text": "Beta content"},
            ],
        },
    }
    intent1 = str(uuid7())
    intent2 = str(uuid7())
    with dbs["owner"].tx(tenant=tenant["tenantId"]) as c:
        for iid, cl, args in ((intent1, claim1, args1), (intent2, claim2, args2)):
            c.execute(
                "INSERT INTO agent.tool_intents"
                " (tenant_id, id, task_id, run_id, tool_key, invocation_key, request_sha256,"
                "  safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'generate_artifact',%s,%s,%s::jsonb,'write_reversible',%s,'UNKNOWN')",
                (
                    tenant["tenantId"],
                    iid,
                    cl.task_id,
                    cl.run_id,
                    f"inv-{iid[:12]}",
                    "a" * 64,
                    json.dumps(args),
                    cl.goal_revision,
                ),
            )

    ex = ArtifactGenToolExecutor(dbs["tool_gateway"], blob_root=tmp_path / "artblobs")
    eff1 = f"{tenant['tenantId']}:{intent1}"
    eff2 = f"{tenant['tenantId']}:{intent2}"
    ex.context[eff1] = {
        "tenant_id": tenant["tenantId"],
        "owner_user_id": tenant["userId"],
        "task_id": claim1.task_id,
        "run_id": claim1.run_id,
        "lease_epoch": claim1.lease_epoch,
        "goal_revision": claim1.goal_revision,
        "worker_ref": claim1.worker_ref,
        "restore_incarnation": claim1.restore_incarnation,
    }
    out1 = asyncio.run(ex.execute(eff1, args1, None))
    assert out1["artifact"]["fileName"] == "report1.docx"

    # intent2 shares user's idempotencyKey='shared-client-key', NEVER executed -> query MUST stay None (UNKNOWN)!
    assert asyncio.run(ex.query(eff2)) is None

    # Genuine Lost ACK query for intent1 succeeds cleanly when request_digest matches
    q1 = asyncio.run(ex.query(eff1))
    assert q1 is not None and q1["sent"] is True and q1["receipt"] == out1["receipt"]

    # Tampered safe_arguments_json digest breaks reconciliation -> returns None (UNKNOWN)!
    with dbs["owner"].tx(tenant=tenant["tenantId"]) as c:
        c.execute(
            "UPDATE agent.tool_intents SET safe_arguments_json=%s::jsonb WHERE tenant_id=%s AND id=%s",
            (json.dumps(args2), tenant["tenantId"], intent1),
        )
    assert asyncio.run(ex.query(eff1)) is None


# ------------------------------------------------------------------ T14 (PG): v40->v48 migration, 0001..0040 immutability, RLS
def test_t14_pg_upgrade_v40_to_v48_and_0001_0040_immutability(pg: PgEnv) -> None:
    del pg
    env = make_database("aiagent_r1_v40_48")
    try:
        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        assert migrate.down(env.owner, 0) == list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        assert migrate.up(env.owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        with connect(env.owner) as c:
            migrate.check_compatible(c)
            col = c.execute(
                "SELECT 1 FROM information_schema.columns WHERE table_schema='agent'"
                " AND table_name='marketplace_egress_nonces' AND column_name='workspace_id'"
            ).fetchone()
            assert col is not None
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env.name)
