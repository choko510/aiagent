"""ModelGateway `model.embed`, provider proxy/error semantics, API status/reindex, and PostgreSQL 0041 tests."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from aiagent_context.models import Scope as ContextScope
from aiagent_context.models import SourceInput
from aiagent_core import admin, commands, config, control, memory_writer, migrate
from aiagent_core.config import Secret
from aiagent_core.db import Database, connect
from aiagent_core.memory_tombstones import TombstoneLog
from aiagent_domain import uuid7
from aiagent_domain.rpcwire import RpcError
from aiagent_gateways.context_artifacts import PostgresArtifactStore
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.context_memory import PostgresMemoryRepository, PostgresSemanticVectorStore
from aiagent_gateways.memory_indexer import run_postgres_index_batch
from aiagent_gateways.model_gateway import ModelGateway
from aiagent_gateways.providers import (
    FakeEmbeddingProvider,
    GeminiEmbeddingProvider,
    OpenAIEmbeddingProvider,
    ProviderError,
)
from aiagent_gateways.router import Route
from aiagent_gateways.servers import build_model_server
from conftest import PgEnv
from fastapi.testclient import TestClient


# ------------------------------------------------------------------ Non-PG unit tests (always run)
@pytest.mark.asyncio
async def test_openai_and_gemini_embedding_providers_use_proxy_headers_and_unknown_on_5xx_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    def make_client(proxy: str | None, proxy_token: Secret | None, timeout_s: float, verify: Any) -> httpx.AsyncClient:
        del timeout_s, verify
        captured.append({"proxy": proxy, "proxy_token": proxy_token.reveal() if proxy_token else None})

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(
                {
                    "url": str(request.url),
                    "headers": dict(request.headers),
                    "body": json.loads(request.content.decode("utf-8")),
                }
            )
            if "fail500" in str(request.url) or request.headers.get("authorization") == "Bearer fail500":
                return httpx.Response(502, json={"error": "upstream"})
            if "rate429" in str(request.url) or request.headers.get("authorization") == "Bearer rate429":
                return httpx.Response(429, json={"error": "rate"})
            if "generativelanguage" in str(request.url):
                return httpx.Response(200, json={"embedding": {"values": [0.1, 0.2, 0.3, 0.4]}})
            return httpx.Response(
                200,
                json={"data": [{"embedding": [0.5, 0.6, 0.7, 0.8]}], "usage": {"prompt_tokens": 3}},
            )

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    monkeypatch.setattr("aiagent_gateways.providers._egress_http_client", make_client)

    oa = OpenAIEmbeddingProvider(
        Secret("sk-test-openai"),
        "http://sentinel.internal:3128",
        proxy_token=Secret("proxy-tok"),
        dimensions=4,
    )
    vec, usage = await oa.embed("text-embedding-3-small", "hello", purpose="memory_search")
    assert vec == [0.5, 0.6, 0.7, 0.8]
    assert usage["input_tokens"] == 3
    assert captured[0]["proxy"] == "http://sentinel.internal:3128"
    assert captured[0]["proxy_token"] == "proxy-tok"
    assert captured[1]["headers"]["authorization"] == "Bearer sk-test-openai"

    gem = GeminiEmbeddingProvider(
        Secret("gem-key"),
        "http://sentinel.internal:3128",
        proxy_token=Secret("proxy-tok"),
        dimensions=4,
    )
    gvec, _ = await gem.embed("text-embedding-004", "hello", purpose="memory_search")
    assert gvec == [0.1, 0.2, 0.3, 0.4]
    assert "gem-key" not in captured[-1]["url"]
    assert captured[-1]["headers"]["x-goog-api-key"] == "gem-key"
    assert captured[-1]["body"]["taskType"] == "RETRIEVAL_QUERY"

    oa_500 = OpenAIEmbeddingProvider(Secret("fail500"), "http://sentinel.internal:3128", dimensions=4)
    with pytest.raises(ProviderError) as exc500:
        await oa_500.embed("text-embedding-3-small", "hello", purpose="memory_index")
    assert exc500.value.code == "OUTCOME_UNKNOWN" and not exc500.value.retryable

    oa_429 = OpenAIEmbeddingProvider(Secret("rate429"), "http://sentinel.internal:3128", dimensions=4)
    with pytest.raises(ProviderError) as exc429:
        await oa_429.embed("text-embedding-3-small", "hello", purpose="memory_index")
    assert exc429.value.code == "RATE_LIMITED" and exc429.value.retryable


class _FakeConn:
    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        s = sql.lower()

        class _Res:
            def __init__(self, row: dict[str, Any] | None = None) -> None:
                self._row = row

            def fetchone(self) -> dict[str, Any] | None:
                return self._row

        if "from agent.runs" in s and "for update" in s:
            return _Res(self.state["run"])
        if "memory_tombstone_coverage_read" in s:
            return _Res({"covered_revocation_generation": 0, "chain_head": "0" * 64})
        if "memory_consent_lock" in s:
            return _Res({"ok": self.state["consent_ok"]})
        if "update agent.runs" in s:
            if "tokens_reserved = tokens_reserved +" in s:
                self.state["run"]["tokens_reserved"] += int(params[0])
                self.state["run"]["model_calls"] += 1
            else:
                self.state["run"]["tokens_reserved"] = max(0, self.state["run"]["tokens_reserved"] - int(params[0]))
                self.state["run"]["tokens_used"] += int(params[1])
            return _Res()
        if "insert into agent.model_attempts" in s:
            self.state["attempts"].append(params)
            return _Res()
        if "update agent.model_attempts" in s:
            self.state["finished"].append(params)
            return _Res()
        if "insert into agent.cost_usage_records" in s:
            self.state["usage"].append(params)
            return _Res()
        return _Res()


class _FakeDb:
    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    def tx(self, tenant: str | None = None) -> Any:
        del tenant
        state = self.state

        class _Ctx:
            def __enter__(self) -> _FakeConn:
                return _FakeConn(state)

            def __exit__(self, *args: object) -> None:
                return None

        return _Ctx()


@pytest.mark.asyncio
async def test_model_gateway_embed_enforces_flags_consent_budget_minimization_version_and_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tomb_path = tmp_path / "tomb.jsonl"
    tomb_log = TombstoneLog(tomb_path)
    tomb_log.initialize()

    claim = control.Claim(
        tenant_id=uuid7(),
        owner_user_id=uuid7(),
        task_id=uuid7(),
        run_id=uuid7(),
        lease_epoch=1,
        worker_ref="w-1",
        goal_revision=1,
        restore_incarnation=1,
    )
    state: dict[str, Any] = {
        "consent_ok": True,
        "run": {
            "id": claim.run_id,
            "tenant_id": claim.tenant_id,
            "task_id": claim.task_id,
            "owner_user_id": claim.owner_user_id,
            "status_code": "RUNNING",
            "lease_epoch": 1,
            "lease_owner_ref": "w-1",
            "goal_revision": 1,
            "restore_incarnation": 1,
            "cancel_requested": False,
            "pause_requested": False,
            "tokens_used": 0,
            "tokens_reserved": 0,
            "token_budget": 100,
            "model_calls": 0,
            "max_model_calls": 5,
        },
        "attempts": [],
        "finished": [],
        "usage": [],
    }
    monkeypatch.setattr(
        "aiagent_gateways.model_gateway.control.check_current",
        lambda c, cl, for_update=False: state["run"],
    )
    gw = ModelGateway(
        _FakeDb(state),  # type: ignore[arg-type]
        {},
        {"fake-gateway": [Route("fake", "fake-1")]},
        tombstone_log=tomb_log,
        embedding_providers={"fake": FakeEmbeddingProvider(dimensions=64)},
    )

    # 1. Flag OFF -> denied
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.delenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", raising=False)
    with pytest.raises(RpcError, match="MEMORY_SEMANTIC_DISABLED"):
        await gw.embed(claim, text="hello", purpose="memory_search")

    # 2. Production hard-off even when enabled=1
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    with pytest.raises(RpcError, match="MEMORY_SEMANTIC_PRODUCTION_DISABLED"):
        await gw.embed(claim, text="hello", purpose="memory_search")

    # 3. Enabled in test profile
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")

    with pytest.raises(RpcError, match="BAD_REQUEST"):
        await gw.embed(claim, text="hello", purpose="unknown_purpose")
    with pytest.raises(RpcError, match="BAD_REQUEST"):
        await gw.embed(claim, text="x" * 2001, purpose="memory_search")
    with pytest.raises(RpcError, match="SECRET_DETECTED"):
        await gw.embed(claim, text="api_key=sk-secret-1234567890abcdef", purpose="memory_search")
    with pytest.raises(RpcError, match="EMBEDDING_MODEL_VERSION_MISMATCH"):
        await gw.embed(claim, text="hello", purpose="memory_search", model_version="openai:text-embedding-3-small:1536")

    # Consent denied
    state["consent_ok"] = False
    with pytest.raises(RpcError, match="RECIPIENT_CONSENT"):
        await gw.embed(claim, text="hello", purpose="memory_search")
    state["consent_ok"] = True

    # Tombstone unavailable -> denied
    gw_no_tomb = ModelGateway(
        _FakeDb(state),  # type: ignore[arg-type]
        {},
        {},
        tombstone_log=None,
        embedding_providers={"fake": FakeEmbeddingProvider(dimensions=64)},
    )
    with pytest.raises(RpcError, match="MEMORY_TOMBSTONE_UNAVAILABLE"):
        await gw_no_tomb.embed(claim, text="hello", purpose="memory_search")

    # Valid embedding call
    res = await gw.embed(claim, text="morning stroll", purpose="memory_search", model_version="fake:embed-v1:64")
    assert res["modelVersion"] == "fake:embed-v1:64"
    assert res["dimensions"] == 64
    assert len(res["embedding"]) == 64
    assert state["run"]["tokens_reserved"] == 0
    assert state["run"]["tokens_used"] > 0

    # Budget exhaustion
    state["run"]["token_budget"] = 1
    with pytest.raises(RpcError, match="BUDGET_EXHAUSTED"):
        await gw.embed(claim, text="morning stroll", purpose="memory_search")
    state["run"]["token_budget"] = 100

    # Deadline timeout records UNKNOWN usage
    class _SlowEmbedder(FakeEmbeddingProvider):
        async def embed(self, model: str, text: str, *, purpose: str = "memory_search"):
            await asyncio.sleep(0.2)
            return await super().embed(model, text, purpose=purpose)

    gw_slow = ModelGateway(
        _FakeDb(state),  # type: ignore[arg-type]
        {},
        {},
        tombstone_log=tomb_log,
        embedding_providers={"fake": _SlowEmbedder(dimensions=64)},
    )
    with pytest.raises(RpcError, match="EMBED_TIMEOUT"):
        await gw_slow.embed(claim, text="slow query", purpose="memory_search", deadline_ms=20)
    assert state["usage"][-1][5] == "UNKNOWN"

    # Server wires model.embed RPC handler
    srv = build_model_server(_FakeDb(state), {"runtime": b"k" * 32}, "tcp://127.0.0.1:0", gw)  # type: ignore[arg-type]
    assert "model.embed" in srv.methods
    rpc_out = await srv.methods["model.embed"].handler(
        "runtime",
        {
            "claim": claim.to_wire(),
            "text": "morning stroll",
            "purpose": "memory_search",
            "modelVersion": "fake:embed-v1:64",
            "deadlineMs": 1000,
        },
    )
    assert rpc_out["dimensions"] == 64
    assert rpc_out["modelVersion"] == "fake:embed-v1:64"


def test_memory_writer_enqueue_index_job_respects_flag_and_production_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    executed: list[tuple[str, tuple[Any, ...]]] = []

    class _FakeExec:
        def __init__(self, row: dict[str, Any] | None = None, rowcount: int = 1) -> None:
            self._row = row
            self.rowcount = rowcount

        def fetchone(self) -> dict[str, Any] | None:
            return self._row

    class _MockConn:
        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeExec:
            executed.append((sql, params))
            if "schema_control" in sql:
                return _FakeExec({"restore_incarnation": 1})
            return _FakeExec(rowcount=1)

    scope = commands.Scope(uuid7(), uuid7(), uuid7())
    task_id = uuid7()
    mem_id = uuid7()

    # Flag OFF -> zero DB statements
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.delenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", raising=False)
    assert (
        memory_writer._enqueue_index_job(
            _MockConn(),  # type: ignore[arg-type]
            scope,
            task_id=task_id,
            memory_id=mem_id,
            job_kind="upsert",
            target_revision=1,
            target_source_epoch=2,
        )
        is None
    )
    assert executed == []

    # Production hard-off -> zero DB statements even if enabled=1
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    assert (
        memory_writer._enqueue_index_job(
            _MockConn(),  # type: ignore[arg-type]
            scope,
            task_id=task_id,
            memory_id=mem_id,
            job_kind="upsert",
            target_revision=1,
            target_source_epoch=2,
        )
        is None
    )
    assert executed == []

    # Enabled in development -> inserts durable job; delete also marks older pending upserts stale
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    jid = memory_writer._enqueue_index_job(
        _MockConn(),  # type: ignore[arg-type]
        scope,
        task_id=task_id,
        memory_id=mem_id,
        job_kind="delete",
        target_revision=2,
        target_source_epoch=3,
    )
    assert jid is not None
    assert any("UPDATE agent.memory_index_jobs" in sql for sql, _ in executed)
    assert any("INSERT INTO agent.memory_index_jobs" in sql for sql, _ in executed)


# ------------------------------------------------------------------ PostgreSQL 0041 & End-to-End Integration
@pytest.fixture(scope="module")
def _pg_tombstone_env(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    key = b"m" * 32
    path = tmp_path_factory.mktemp("mem0-pg-tombstones") / "memory.jsonl"
    TombstoneLog(path, integrity_key=key).initialize()
    prev = {k: os.environ.get(k) for k in ("AIAGENT_MEMORY_TOMBSTONE_LOG", "AIAGENT_MEMORY_TOMBSTONE_HMAC_KEY")}
    os.environ["AIAGENT_MEMORY_TOMBSTONE_LOG"] = str(path)
    os.environ["AIAGENT_MEMORY_TOMBSTONE_HMAC_KEY"] = key.hex()
    try:
        yield
    finally:
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture()
def mem_api(memory_dbs: dict[str, Database], _pg_tombstone_env: None) -> Iterator[TestClient]:
    from aiagent_api.app import create_app

    with TestClient(create_app(memory_dbs["api"])) as client:
        yield client


@pytest.mark.pg
def test_migration_0041_up_down_force_rls_and_grants(
    memory_pg: PgEnv, memory_dbs: dict[str, Database], memory_tenant: dict[str, str]
) -> None:
    pg = memory_pg
    dbs = memory_dbs
    tenant = memory_tenant
    # Verify FORCE RLS & least-privilege table isolation.
    with connect(pg.owner) as c:
        for tbl in (
            "memory_index_jobs",
            "memory_index_cursors",
            "memory_index_receipts",
            "memory_semantic_vectors",
        ):
            row = c.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class c"
                " JOIN pg_namespace n ON n.oid=c.relnamespace"
                " WHERE n.nspname='agent' AND c.relname=%s",
                (tbl,),
            ).fetchone()
            assert row is not None and row["relrowsecurity"] and row["relforcerowsecurity"], tbl
        priv = c.execute(
            "SELECT has_table_privilege('aiagent_api', 'agent.memory_semantic_vectors', 'SELECT') AS api_sel,"
            " has_table_privilege('aiagent_model_gateway', 'agent.memory_semantic_vectors', 'SELECT') AS gw_sel,"
            " has_table_privilege('aiagent_model_gateway', 'agent.memory_index_jobs', 'SELECT') AS gw_jobs"
        ).fetchone()
        assert priv is not None and not priv["api_sel"] and not priv["gw_sel"] and not priv["gw_jobs"]

    # Roundtrip down to 0 and back up cleanly on an isolated disposable DB.
    from conftest import drop_database, make_database

    env_rt = make_database("aiagent_mem0_rt")
    os.environ["AIAGENT_ALLOW_DOWN"] = "1"
    try:
        assert migrate.down(env_rt.owner, 0) == list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        assert migrate.up(env_rt.owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env_rt.name)

    # Cross-owner RLS isolation on memory_index_jobs under aiagent_api.
    other = admin.provision_tenant(pg.owner)
    with dbs["api"].tx(tenant=tenant["tenantId"]) as c:
        c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (other["userId"],))
        assert c.execute("SELECT count(*) AS n FROM agent.memory_index_jobs").fetchone()["n"] == 0


@pytest.mark.pg
def test_pg_flag_off_zero_jobs_flag_on_durable_jobs_delayed_revocation_and_reindex(
    memory_pg: PgEnv,
    memory_dbs: dict[str, Database],
    memory_tenant: dict[str, str],
    mem_api: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    _pg_tombstone_env: None,
) -> None:
    del memory_pg
    dbs = memory_dbs
    tenant = memory_tenant
    api = mem_api
    owner = commands.Scope(tenant["tenantId"], tenant["userId"], tenant["workspaceId"])
    ids = commands.submit_task(dbs["api"], owner, "semantic memory pg test")
    claim = control.claim_run(dbs["runtime"], owner.tenant_id, ids["runId"], "mem0-pg-worker")
    scope = ContextScope(claim.tenant_id, claim.owner_user_id, claim.task_id, claim.run_id)
    ring = KeyRing.single(b"k" * 32)
    store = PostgresArtifactStore(dbs["model_gateway"], claim, ring, expires_at=datetime.now(UTC) + timedelta(days=2))
    src = store.put_raw(scope, SourceInput("src", "2026-11-10T00:00:00Z", b"source", locator_ref="loc-1"))
    proj_walk = store.put_raw(
        scope, SourceInput("p1", "2026-11-10T00:00:00Z", b"likes scenic walking", locator_ref="loc-2")
    )
    proj_stay = store.put_raw(
        scope, SourceInput("p2", "2026-11-10T00:00:00Z", b"prefers quiet hotel", locator_ref="loc-3")
    )

    # 1. Flag OFF -> zero index jobs created!
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.delenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", raising=False)
    mem_off, _ = memory_writer.create_memory(
        dbs["api"],
        owner,
        task_id=scope.task_id,
        source_ref=src.artifact_ref,
        projection_ref=proj_walk.artifact_ref,
        recipient="fake",
        observed_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=1),
        consent_basis="user_explicit",
        idempotency_key=uuid7(),
    )
    assert (
        dbs["owner"].one("SELECT count(*) AS n FROM agent.memory_index_jobs WHERE memory_id=%s", (mem_off,))["n"] == 0
    )

    # API status shows semantic disabled & reindex refused when flag off.
    headers = {"Authorization": f"Bearer {tenant['token']}"}
    st_off = api.get("/v1/memory/semantic/status", headers=headers)
    assert st_off.status_code == 200
    assert st_off.json()["semanticEnabled"] is False
    assert st_off.json()["autoSaveEnabled"] is False
    assert api.post("/v1/memory/semantic/reindex", headers=headers, json={}).status_code == 409

    # 2. Flag ON -> durable jobs created in same TX, consent-gated indexer processes batch.
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MEM0_DIR", str(tmp_path / "mem0-pg"))
    memory_writer.grant_memory_consent(dbs["api"], owner, recipient="fake")

    mem1, _ = memory_writer.create_memory(
        dbs["api"],
        owner,
        task_id=scope.task_id,
        source_ref=src.artifact_ref,
        projection_ref=proj_walk.artifact_ref,
        recipient="fake",
        observed_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=1),
        consent_basis="user_explicit",
        idempotency_key=uuid7(),
    )
    mem2, _ = memory_writer.create_memory(
        dbs["api"],
        owner,
        task_id=scope.task_id,
        source_ref=src.artifact_ref,
        projection_ref=proj_stay.artifact_ref,
        recipient="fake",
        observed_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=1),
        consent_basis="user_explicit",
        idempotency_key=uuid7(),
    )
    assert (
        dbs["owner"].one(
            "SELECT count(*) AS n FROM agent.memory_index_jobs WHERE memory_id IN (%s,%s) AND status='pending'",
            (mem1, mem2),
        )["n"]
        == 2
    )

    # Revoke mem2 BEFORE indexer runs -> mem2's earlier upsert is marked stale and delete job purges it.
    memory_writer.revoke_memory(dbs["api"], owner, task_id=scope.task_id, memory_id=mem2)

    report = run_postgres_index_batch(dbs["model_gateway"], ring)
    assert report.indexed == 1
    assert report.deleted >= 1
    assert (
        dbs["owner"].one("SELECT count(*) AS n FROM agent.memory_semantic_vectors WHERE memory_id=%s", (mem1,))["n"]
        == 1
    )
    assert (
        dbs["owner"].one("SELECT count(*) AS n FROM agent.memory_semantic_vectors WHERE memory_id=%s", (mem2,))["n"]
        == 0
    )

    # Verify stored vector row has ZERO plaintext!
    vrow = dbs["owner"].one("SELECT * FROM agent.memory_semantic_vectors WHERE memory_id=%s", (mem1,))
    assert "likes scenic walking" not in str(vrow)

    # Reindex via API enqueues ONLY canonical active mem1 (NOT revoked mem2 or off-flag? Wait: mem_off is also active!).
    re_res = api.post("/v1/memory/semantic/reindex", headers=headers, json={"taskId": scope.task_id})
    assert re_res.status_code == 200
    assert re_res.json()["enqueued"] == 2  # mem_off and mem1 (both active), NOT revoked mem2!
    re_report = run_postgres_index_batch(dbs["model_gateway"], ring)
    assert re_report.indexed == 2

    # PostgresSemanticVectorStore cleanly degrades when pgvector extension is absent (standard postgres:16).
    vec_store = PostgresSemanticVectorStore(dbs["model_gateway"], claim)
    if not vec_store.pgvector_available():
        repo = PostgresMemoryRepository(dbs["model_gateway"], claim, store)
        from aiagent_memory.mem0_adapter import Mem0SemanticAdapter

        class _Port:
            model_version = config.configured_embedding_provider_and_model()[1]
            dimensions = config.configured_embedding_provider_and_model()[2]

            def embed(self, text: str, **kw: Any) -> tuple[float, ...]:
                del kw
                v, _ = FakeEmbeddingProvider(dimensions=self.dimensions).embed_sync("embed-v1", text)
                return tuple(v)

        adapter = Mem0SemanticAdapter(_Port(), vec_store, restore_incarnation=claim.restore_incarnation)
        ret = repo.retrieval(scope, query="walking", recipient="fake", semantic=adapter)
        assert "VECTOR_UNAVAILABLE" in ret.degraded
        assert any(p.ref == mem1 for p in ret.projections)
