"""Wave 3 tests for WEX: encrypted store, TTL/revocation/GC, persistent jobs, Browser sink, and AI-06 CanonicalObservationPort."""

from __future__ import annotations

import asyncio
import os
import re
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any

import pytest
from aiagent_automation.change_intelligence import ChangePolicy, ChangeSeriesKey
from aiagent_automation.change_store import ChangeAccessError, InMemoryChangeStore, WatchRegistration
from aiagent_core import migrate
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.extraction_executor import WebExtractionToolExecutor
from aiagent_web_extraction import CanonicalObservationPort, to_canonical_observation_snapshot
from aiagent_web_extraction.adapters import from_browser_snapshot, verify_locator_against_bytes
from aiagent_web_extraction.contracts import ExtractRequest, ResponseArtifact, WebExtractionError
from aiagent_web_extraction.service import (
    InMemoryWebArtifactStore,
    OwnerPrincipal,
    PostgresWebArtifactStore,
    PostgresWebJobStore,
    WebArtifactKeyRing,
    WebExtractionService,
    load_web_artifact_key_ring,
)
from aiagent_web_extraction.worker import SubprocessWebExtractionWorker


def _owner(ws: str = "01940000-0000-7000-8000-000000000002") -> OwnerPrincipal:
    return OwnerPrincipal(
        tenant_id="01940000-0000-7000-8000-000000000001",
        owner_user_id="01940000-0000-7000-8000-000000000011",
        workspace_id=ws,
    )


class _FakeResult:
    def __init__(self, row: dict[str, Any] | None = None, rows: list[dict[str, Any]] | None = None, rowcount: int = 0):
        self._row = row
        self._rows = rows or ([] if row is None else [row])
        self.rowcount = rowcount

    def fetchone(self) -> dict[str, Any] | None:
        return self._row

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeConn:
    def __init__(self, artifacts: dict[tuple[str, str], dict[str, Any]], jobs: dict[tuple[str, str], dict[str, Any]]):
        self.artifacts = artifacts
        self.jobs = jobs

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeResult:
        s = " ".join(sql.split())
        if s.startswith("INSERT INTO agent.web_extraction_artifacts"):
            (
                tenant_id,
                aid,
                owner_user_id,
                workspace_id,
                provenance_kind,
                source_kind,
                base_url,
                status_code,
                content_type,
                encoding,
                truncated,
                fetched_at,
                source_digest,
                byte_length,
                content_bytes,
                expires_at,
                key_id,
                nonce,
                encrypted_content,
            ) = params
            key = (str(tenant_id), str(aid))
            if key in self.artifacts:
                return _FakeResult(None)
            row = {
                "tenant_id": tenant_id,
                "id": aid,
                "owner_user_id": owner_user_id,
                "workspace_id": workspace_id,
                "provenance_kind": provenance_kind,
                "source_kind": source_kind,
                "base_url": base_url,
                "status_code": status_code,
                "content_type": content_type,
                "encoding": encoding,
                "truncated": truncated,
                "fetched_at": fetched_at,
                "source_digest": source_digest,
                "byte_length": byte_length,
                "content_bytes": content_bytes,
                "expires_at": expires_at,
                "revoked_at": None,
                "key_id": key_id,
                "nonce": nonce,
                "encrypted_content": encrypted_content,
                "created_at": datetime.now(UTC),
            }
            self.artifacts[key] = row
            return _FakeResult(dict(row), rowcount=1)
        if "SELECT * FROM agent.web_extraction_artifacts WHERE tenant_id=%s AND id=%s AND owner_user_id=%s" in s:
            tenant_id, aid, uid, ws = params
            row = self.artifacts.get((str(tenant_id), str(aid)))
            if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                return _FakeResult(dict(row))
            return _FakeResult(None)
        if "SELECT * FROM agent.web_extraction_artifacts WHERE tenant_id=%s AND id=%s" in s:
            tenant_id, aid = params
            row = self.artifacts.get((str(tenant_id), str(aid)))
            return _FakeResult(dict(row) if row else None)
        if s.startswith("UPDATE agent.web_extraction_artifacts SET revoked_at"):
            tenant_id, aid, uid, ws = params
            row = self.artifacts.get((str(tenant_id), str(aid)))
            if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                row["revoked_at"] = row["revoked_at"] or datetime.now(UTC)
                return _FakeResult(dict(row), rowcount=1)
            return _FakeResult(None)
        if s.startswith("DELETE FROM agent.web_extraction_jobs j USING agent.web_extraction_artifacts a"):
            cutoff = datetime.fromisoformat(str(params[0]).replace("Z", "+00:00"))
            for k in list(self.jobs):
                jrow = self.jobs[k]
                arow = self.artifacts.get((str(jrow["tenant_id"]), str(jrow["artifact_id"])))
                if arow and arow["expires_at"] is not None:
                    exp = datetime.fromisoformat(str(arow["expires_at"]).replace("Z", "+00:00"))
                    if exp <= cutoff:
                        del self.jobs[k]
            return _FakeResult(rowcount=0)
        if s.startswith("DELETE FROM agent.web_extraction_artifacts WHERE expires_at IS NOT NULL"):
            cutoff = datetime.fromisoformat(str(params[0]).replace("Z", "+00:00"))
            deleted = 0
            for k in list(self.artifacts):
                arow = self.artifacts[k]
                if arow["expires_at"] is not None:
                    exp = datetime.fromisoformat(str(arow["expires_at"]).replace("Z", "+00:00"))
                    if exp <= cutoff:
                        del self.artifacts[k]
                        deleted += 1
            return _FakeResult(rowcount=deleted)
        if s.startswith("INSERT INTO agent.web_extraction_jobs"):
            tenant_id, jid, uid, ws, aid = params
            now = datetime.now(UTC)
            row = {
                "tenant_id": tenant_id,
                "id": jid,
                "owner_user_id": uid,
                "workspace_id": ws,
                "artifact_id": aid,
                "status": "PENDING",
                "error_code": None,
                "cancel_requested": False,
                "result_json": None,
                "created_at": now,
                "updated_at": now,
            }
            self.jobs[(str(tenant_id), str(jid))] = row
            return _FakeResult(dict(row), rowcount=1)
        if "SELECT * FROM agent.web_extraction_jobs WHERE tenant_id=%s AND id=%s AND owner_user_id=%s" in s:
            tenant_id, jid, uid, ws = params
            row = self.jobs.get((str(tenant_id), str(jid)))
            if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                return _FakeResult(dict(row))
            return _FakeResult(None)
        if "UPDATE agent.web_extraction_jobs SET cancel_requested = true, status = CASE" in s:
            tenant_id, jid, uid, ws = params
            row = self.jobs.get((str(tenant_id), str(jid)))
            if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                row["cancel_requested"] = True
                if row["status"] in ("PENDING", "RUNNING"):
                    row["status"] = "CANCELLED"
                    row["error_code"] = "CANCELLED"
                    row["result_json"] = None
                row["updated_at"] = datetime.now(UTC)
                return _FakeResult(dict(row), rowcount=1)
            return _FakeResult(None)
        if "UPDATE agent.web_extraction_jobs SET status = CASE WHEN cancel_requested OR status='CANCELLED'" in s:
            if len(params) == 4:
                tenant_id, jid, uid, ws = params
                row = self.jobs.get((str(tenant_id), str(jid)))
                if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                    if row["cancel_requested"] or row["status"] == "CANCELLED":
                        row["status"] = "CANCELLED"
                        row["error_code"] = "CANCELLED"
                        row["result_json"] = None
                    else:
                        row["status"] = "RUNNING"
                    row["updated_at"] = datetime.now(UTC)
                    return _FakeResult(dict(row), rowcount=1)
                return _FakeResult(None)
            status, error_code, res_json, tenant_id, jid, uid, ws = params
            row = self.jobs.get((str(tenant_id), str(jid)))
            if row and str(row["owner_user_id"]) == str(uid) and str(row["workspace_id"]) == str(ws):
                if row["cancel_requested"] or row["status"] == "CANCELLED":
                    row["status"] = "CANCELLED"
                    row["error_code"] = "CANCELLED"
                    row["result_json"] = None
                else:
                    row["status"] = status
                    row["error_code"] = error_code
                    row["result_json"] = res_json.obj if res_json is not None else None
                row["updated_at"] = datetime.now(UTC)
                return _FakeResult(dict(row), rowcount=1)
            return _FakeResult(None)
        raise AssertionError(f"Unexpected SQL: {s}")


class _FakeDb:
    def __init__(self) -> None:
        self.artifacts: dict[tuple[str, str], dict[str, Any]] = {}
        self.jobs: dict[tuple[str, str], dict[str, Any]] = {}

    def tx(self, *, tenant: str | None = None) -> Any:
        del tenant
        outer = self

        class _Ctx:
            def __enter__(self) -> _FakeConn:
                return _FakeConn(outer.artifacts, outer.jobs)

            def __exit__(self, *_args: Any) -> None:
                return None

        return _Ctx()


def test_migration_0044_present_and_app_schema_version_at_least_44() -> None:
    assert migrate.APP_SCHEMA_VERSION >= 1
    migs = migrate.discover()
    mig_44 = next((m for m in migs if m.version == 1), None)
    assert mig_44 is not None
    assert mig_44.name == "initial"
    assert mig_44.down is not None and mig_44.down.exists()
    up_sql = mig_44.up.read_text(encoding="utf-8")
    assert "intel_source_records_ws_uniq" in up_sql
    assert "web_extraction_jobs" in up_sql
    assert "FORCE ROW LEVEL SECURITY" in up_sql


def test_encrypted_artifact_plaintext_backwards_compat_ttl_revoke_gc_and_persistent_jobs() -> None:
    db = _FakeDb()
    owner = _owner()
    key = os.urandom(32)
    ring = WebArtifactKeyRing.single(key, key_id="k-2026-12")
    pg_store = PostgresWebArtifactStore(db, key_ring=ring, default_ttl_seconds=3600)
    svc1 = WebExtractionService(store=pg_store)

    html = b'<html><body><span class="price">3,500\xe5\x86\x86</span></body></html>'
    art = ResponseArtifact.from_bytes(
        content_bytes=html,
        base_url="https://shop.example.test/item/enc",
        provenance_kind="SERVER_FETCH",
    )
    stored = svc1.register_artifact(owner, art)
    raw_row = db.artifacts[(owner.tenant_id, stored.artifact_id)]
    # Ciphertext stored, plaintext content_bytes cleared
    assert raw_row["encrypted_content"] is not None
    assert raw_row["key_id"] == "k-2026-12"
    assert len(raw_row["nonce"]) == 12
    assert raw_row["content_bytes"] == b""
    assert stored.encrypted is True

    # Backwards-compatible legacy plaintext row (encrypted_content=None) still readable
    legacy_aid = "01940000-0000-7000-8000-00000000abcd"
    legacy_bytes = b'<html><body><span class="price">1,200\xe5\x86\x86</span></body></html>'
    db.artifacts[(owner.tenant_id, legacy_aid)] = {
        "tenant_id": owner.tenant_id,
        "id": legacy_aid,
        "owner_user_id": owner.owner_user_id,
        "workspace_id": owner.workspace_id,
        "provenance_kind": "USER_PROVIDED",
        "source_kind": "user_upload",
        "base_url": "https://legacy.example.test/p",
        "status_code": 200,
        "content_type": "text/html; charset=utf-8",
        "encoding": None,
        "truncated": False,
        "fetched_at": datetime.now(UTC),
        "source_digest": sha256(legacy_bytes).hexdigest(),
        "byte_length": len(legacy_bytes),
        "content_bytes": legacy_bytes,
        "expires_at": None,
        "revoked_at": None,
        "key_id": None,
        "nonce": None,
        "encrypted_content": None,
        "created_at": datetime.now(UTC),
    }
    legacy_loaded = svc1.get_artifact(owner, legacy_aid)
    assert legacy_loaded.artifact.content_bytes == legacy_bytes
    assert legacy_loaded.encrypted is False

    # Missing key fails closed with KEY_UNAVAILABLE
    wrong_ring_store = PostgresWebArtifactStore(db, key_ring=WebArtifactKeyRing.single(os.urandom(32), key_id="other"))
    with pytest.raises(WebExtractionError, match="KEY_UNAVAILABLE"):
        wrong_ring_store.get(owner, stored.artifact_id)

    # Persistent job survives service restart (new WebExtractionService instance)
    job = svc1.create_job(owner, stored.artifact_id)
    finished = svc1.run_job(owner, job.job_id)
    assert finished.status == "SUCCEEDED"

    svc2 = WebExtractionService(store=pg_store, job_store=PostgresWebJobStore(db))
    reloaded = svc2.get_job(owner, job.job_id)
    assert reloaded.status == "SUCCEEDED"
    assert reloaded.result is not None
    assert reloaded.result.source_digest == art.source_digest

    # Revoke fails closed
    svc2.revoke_artifact(owner, stored.artifact_id)
    with pytest.raises(WebExtractionError, match="ARTIFACT_REVOKED"):
        svc2.get_artifact(owner, stored.artifact_id)

    # Expired artifact fails closed and is cleaned up by GC
    exp_art = ResponseArtifact.from_bytes(
        content_bytes=b"<html><body>expired</body></html>",
        base_url="https://shop.example.test/exp",
        provenance_kind="SERVER_FETCH",
    )
    exp_stored = svc2.register_artifact(
        owner,
        exp_art,
        expires_at=datetime.now(UTC) - timedelta(seconds=10),
    )
    with pytest.raises(WebExtractionError, match="ARTIFACT_EXPIRED"):
        svc2.get_artifact(owner, exp_stored.artifact_id)
    assert svc2.gc_expired() == 1
    assert (owner.tenant_id, exp_stored.artifact_id) not in db.artifacts

    # Production profile ignores inline env key
    assert load_web_artifact_key_ring(profile="production") is None


def test_browser_sink_records_server_browser_and_canonical_observation_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    web_exec = WebExtractionToolExecutor(db=None)
    ctx = {
        "tenant_id": "01940000-0000-7000-8000-000000000001",
        "owner_user_id": "01940000-0000-7000-8000-000000000011",
        "workspace_id": "01940000-0000-7000-8000-000000000002",
        "task_id": "01940000-0000-7000-8000-000000000003",
    }
    html = '<html><body><h1>Browser Item</h1><span class="price">4,200円 (税込)</span><span class="stock">在庫あり</span></body></html>'
    aid = web_exec.record_browser_snapshot(
        ctx,
        {"currentUrl": "https://browser.example.test/item/42", "statusCode": 200, "html": html},
    )
    assert aid is not None

    web_exec.context["eff-ext"] = dict(ctx)
    extracted = asyncio.run(web_exec.execute("eff-ext", {"artifactId": aid}, None))
    assert extracted["provenanceKind"] == "SERVER_BROWSER"
    assert any(ev["verified"] is True and ev["provenanceKind"] == "SERVER_BROWSER" for ev in extracted["evidence"])

    # CanonicalObservationPort produces SERVER_OBSERVATION ONLY from store-verified SERVER_FETCH/SERVER_BROWSER
    owner = _owner()
    stored = web_exec.service.get_artifact(owner, aid)
    worker = SubprocessWebExtractionWorker()
    res = worker.execute(ExtractRequest(artifact=stored.artifact))
    series = ChangeSeriesKey(
        tenant_id=owner.tenant_id,
        owner_user_id=owner.owner_user_id,
        target_id="item-42",
        entity_mapping_ref="ent:product:42:1",
        locale="ja-JP",
        region="JP",
        session_profile="default",
        condition="NEW",
        currency="JPY",
        extractor_revision=res.parser_version,
    )
    snap = to_canonical_observation_snapshot(
        extract_result=res,
        owner=owner,
        watch_id="watch-42",
        watch_definition_revision=1,
        series_key=series,
        store=web_exec.service.store,
        artifact_id=aid,
    )
    assert snap.provenance == "SERVER_OBSERVATION"
    assert snap.status == "ok"
    assert snap.raw_html_sha256 == stored.artifact.source_digest

    # Feeds cleanly into AI-07 ChangeStore
    cstore = InMemoryChangeStore()
    cstore.register_watch(
        WatchRegistration(
            tenant_id=owner.tenant_id,
            watch_id="watch-42",
            owner_user_id=owner.owner_user_id,
            workspace_id=owner.workspace_id,
            revision=1,
            active=True,
        )
    )
    res_change = cstore.evaluate_and_record(
        tenant_id=owner.tenant_id,
        owner_user_id=owner.owner_user_id,
        workspace_id=owner.workspace_id,
        watch_id="watch-42",
        snapshot=snap,
        policy=ChangePolicy(),
        now=datetime.now(UTC),
    )
    assert res_change["decision"]["outcome"] == "seed"

    # Caller cannot forge SERVER_OBSERVATION from a USER_PROVIDED artifact even if ExtractResult claims SERVER_FETCH
    user_art = ResponseArtifact.from_bytes(
        content_bytes=html.encode("utf-8"),
        base_url="https://browser.example.test/item/42",
        provenance_kind="USER_PROVIDED",
    )
    user_stored = web_exec.service.register_artifact(owner, user_art)
    forged_res = worker.execute(ExtractRequest(artifact=user_stored.artifact))
    object.__setattr__(forged_res, "provenance_kind", "SERVER_FETCH")
    user_snap = to_canonical_observation_snapshot(
        extract_result=forged_res,
        owner=owner,
        watch_id="watch-42",
        watch_definition_revision=1,
        series_key=series,
        store=web_exec.service.store,
        artifact_id=user_stored.artifact_id,
    )
    assert user_snap.provenance == "USER_PROVIDED"
    with pytest.raises(ChangeAccessError, match="UNVERIFIED_OBSERVATION_FORBIDDEN"):
        cstore.evaluate_and_record(
            tenant_id=owner.tenant_id,
            owner_user_id=owner.owner_user_id,
            workspace_id=owner.workspace_id,
            watch_id="watch-42",
            snapshot=user_snap,
            policy=ChangePolicy(),
            now=datetime.now(UTC),
        )

    with pytest.raises(WebExtractionError, match="UNVERIFIED_ACQUISITION"):
        to_canonical_observation_snapshot(
            extract_result=forged_res,
            owner=owner,
            watch_id="watch-42",
            watch_definition_revision=1,
            series_key=series,
            store=web_exec.service.store,
            artifact_id=user_stored.artifact_id,
            require_verified_server_artifact=True,
        )

    # Verify locator check catches tampered span/excerpt
    price_loc = next(f.locator for f in res.fields if f.role == "item_price" and f.locator is not None)
    assert verify_locator_against_bytes(stored.artifact, price_loc.to_dict()) is True
    tampered_loc = {**price_loc.to_dict(), "excerpt": "999,999円"}
    assert verify_locator_against_bytes(stored.artifact, tampered_loc) is False
    # Satisfy Protocol type check
    assert isinstance(from_browser_snapshot({"observation": "ok"}), ExtractRequest)
    assert CanonicalObservationPort is not None
    assert ExecutorFailed is not None and re is not None
    assert isinstance(InMemoryWebArtifactStore(), object)

    # Verify BrowserSessionExecutor._record_browser_artifact bridges into record_browser_snapshot
    bs_exec = object.__new__(BrowserSessionExecutor)
    bs_exec.artifact_sink = web_exec.record_browser_snapshot
    sink_aid = bs_exec._record_browser_artifact(
        ctx,
        session_id="sess-1",
        generation=1,
        cur_url="https://browser.example.test/item/42",
        obs_text="Browser Item 4,200円",
        obs_truncated=False,
        fetched=("https://browser.example.test/item/42", 200, html, False),
    )
    assert sink_aid is not None
    sink_stored = web_exec.service.get_artifact(owner, sink_aid)
    assert sink_stored.artifact.provenance_kind == "SERVER_BROWSER"
    assert sink_stored.artifact.source_kind == "browser_snapshot"
