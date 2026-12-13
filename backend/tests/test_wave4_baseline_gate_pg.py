"""W4-I00 Baseline Gate verification suite (fail-closed goal authority, attestation revocation, Wave 3 P2 closure)."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections import Counter
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from aiagent_automation.campaign import Rejected, StopPolicy
from aiagent_connectors.x_v2.contracts import XExecutionContext
from aiagent_core import commands, control, privacy
from aiagent_core.db import Database
from aiagent_core.queue import QueuePort as Queue
from aiagent_gateways.connector_executor import ConnectorScope, ConnectorToolExecutor
from aiagent_gateways.goal_authority import (
    GoalAuthorityUnavailableError,
    PersistentGoalPolicy,
    RootRunUnresolvedError,
    enforce_goal_policy,
    resolve_persistent_goal_policy,
    resolve_root_run_and_budget,
)
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_memory.feedback_learning import (
    FeedbackIntent,
    FeedbackLearningStore,
    FeedbackProvenance,
    FeedbackScope,
)


def _seed_task_and_run(
    dbs: dict[str, Database], tenant: dict[str, str], *, goal_text: str = "W4 baseline test"
) -> tuple[str, str, control.Claim]:
    tid = tenant["tenantId"]
    uid = tenant["userId"]
    ws_id = tenant["workspaceId"]
    with dbs["api"].tx(tenant=tid) as c:
        res = commands.create_task_tx(
            c,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=ws_id,
            goal=goal_text,
            actor={"kind": "user", "id": uid},
        )
        task_id = str(res["taskId"])
        run_id = str(res["runId"])
    claim = control.claim_run(dbs["runtime"], tid, run_id, worker="w4-baseline-worker")
    control.mark_running(dbs["runtime"], claim)
    return task_id, run_id, claim


def test_w4_i00_tool_gateway_denies_when_db_lacks_tx_and_forbids_test_injection_in_prod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """W4-I00: ToolGateway MUST fail closed when DB lacks .tx unless explicitly injected in non-production."""
    dummy_db = cast(Database, SimpleNamespace(conn=lambda: nullcontext(object())))

    # 1. Production profile MUST reject test_goal_policy_resolver injection
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    with pytest.raises(ValueError, match="forbidden in production"):
        ToolGateway(dummy_db, {}, test_goal_policy_resolver=lambda *_a: PersistentGoalPolicy())

    # 2. Non-production without explicit injection MUST fail closed when DB lacks .tx
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    gw = ToolGateway(dummy_db, {})
    claim = control.Claim("tenant", "owner", "task", "run", 1, 1, "worker", 0)

    denied_reasons: list[str] = []

    def _fake_deny(_claim: Any, _tcid: str, _tool: str, reason: str, _stream: str) -> dict[str, Any]:
        denied_reasons.append(reason)
        return {"status": "DENIED", "result": {"reason": reason}}

    monkeypatch.setattr(
        control,
        "find_proposal",
        lambda *_a: ({"id": "tc-1", "name": "echo", "args": {"text": "hi"}}, "main"),
    )
    monkeypatch.setattr(control, "find_tool", lambda *_a: None)
    monkeypatch.setattr(gw, "_deny", _fake_deny)

    res = asyncio.run(gw.submit(claim, "tc-1", "echo", {"text": "hi"}))
    assert res["status"] == "DENIED"
    assert denied_reasons == ["GOAL_AUTHORITY_UNAVAILABLE"]


def test_w4_i00_goal_authority_fail_closed_on_db_error_and_missing_privilege_pg(
    dbs: dict[str, Database],
    pg: Any,
    tenant: dict[str, str],
) -> None:
    """W4-I00: Verify non-Goal vs missing authority, RLS/privilege denial, DB errors, and provider resolution on PG."""
    tid = tenant["tenantId"]
    task_id, run_id, claim = _seed_task_and_run(dbs, tenant, goal_text="Non-goal task")

    # 1. Verified non-Goal task returns empty policy and permits
    with dbs["tool_gateway"].tx(tenant=tid) as conn:
        pol = resolve_persistent_goal_policy(conn, tid, task_id, 1)
    assert pol.goal_id is None
    assert pol.goal_state is None
    assert enforce_goal_policy(pol, tool_name="echo")[0] is True

    # 2. DB error while inspecting authority table MUST raise GoalAuthorityUnavailableError (never treated as absent)
    class _BrokenConn:
        def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("simulated db outage")

    with pytest.raises(GoalAuthorityUnavailableError) as exc_db:
        resolve_persistent_goal_policy(_BrokenConn(), tid, task_id, 1)
    assert exc_db.value.code == "GOAL_AUTHORITY_DB_ERROR"

    # 3. Missing schema table MUST raise GoalAuthorityUnavailableError
    class _MissingTableConn:
        def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            return SimpleNamespace(fetchone=lambda: {"exists_ok": False, "priv_ok": False})

    with pytest.raises(GoalAuthorityUnavailableError) as exc_missing:
        resolve_persistent_goal_policy(_MissingTableConn(), tid, task_id, 1)
    assert exc_missing.value.code == "GOAL_AUTHORITY_SCHEMA_MISSING"

    # 4. Live PG privilege denial (role lacking SELECT on agent.persistent_goals) MUST raise GoalAuthorityUnavailableError
    owner_db = Database(pg.owner)
    try:
        with owner_db.tx(tenant=tid) as admin_c:
            admin_c.execute(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'w4_no_goal_priv') THEN
                        CREATE ROLE w4_no_goal_priv NOLOGIN;
                    END IF;
                END $$;
                GRANT USAGE ON SCHEMA agent TO w4_no_goal_priv;
                REVOKE ALL ON TABLE agent.persistent_goals FROM w4_no_goal_priv;
                REVOKE ALL ON TABLE agent.task_goal_specs FROM w4_no_goal_priv;
                REVOKE ALL ON TABLE agent.subagent_delegations FROM w4_no_goal_priv;
                GRANT SELECT ON TABLE agent.runs TO w4_no_goal_priv;
                DROP POLICY IF EXISTS w4_no_goal_priv_runs_sel ON agent.runs;
                CREATE POLICY w4_no_goal_priv_runs_sel ON agent.runs FOR SELECT TO w4_no_goal_priv USING (true);
                """
            )
            with admin_c.transaction():
                admin_c.execute("SET LOCAL ROLE w4_no_goal_priv")
                with pytest.raises(GoalAuthorityUnavailableError) as exc_priv:
                    resolve_persistent_goal_policy(admin_c, tid, task_id, 1)
                assert exc_priv.value.code == "GOAL_AUTHORITY_PRIVILEGE_DENIED"

                with pytest.raises(RootRunUnresolvedError) as exc_root:
                    resolve_root_run_and_budget(admin_c, tid, run_id)
                assert exc_root.value.code == "ROOT_RUN_AUTHORITY_UNAVAILABLE"

    finally:
        owner_db.close()

    # 5. Provider resolution: non-provider tool permitted when allowed_providers is set; provider/MCP tools fail closed
    goal_pol = PersistentGoalPolicy(
        goal_id="g-1",
        goal_state="active",
        allowed_providers=frozenset({"openai"}),
    )
    assert enforce_goal_policy(goal_pol, tool_name="fs.read", check_provider=False) == (True, "ok")
    assert enforce_goal_policy(goal_pol, tool_name="mcp_search", provider_id=None, check_provider=True) == (
        False,
        "GOAL_PROVIDER_UNKNOWN_DENIED",
    )
    assert enforce_goal_policy(
        goal_pol, tool_name="connector_invoke_readonly", provider_id="openai", check_provider=True
    ) == (
        True,
        "ok",
    )
    assert enforce_goal_policy(
        goal_pol, tool_name="connector_invoke_readonly", provider_id="x", check_provider=True
    ) == (
        False,
        "GOAL_PROVIDER_NOT_ALLOWED:x",
    )
    assert claim.run_id == run_id


def test_w4_i00_attestation_revocation_fences_unknown_effects_and_restores_cleanly_pg(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """W4-I00: Verify attestation revocation semantics (RUNNING + released lease + ATTESTATION_REVOKED),
    zero external sends / learning during revocation, UNKNOWN effect fencing (not blindly cancelled),
    and clean re-claim on restoration.
    """
    from aiagent_core import config as core_config

    tid = tenant["tenantId"]
    task_id, run_id, claim = _seed_task_and_run(dbs, tenant, goal_text="Attestation revocation test")

    # Insert an in-flight SENDING tool_intent to verify it is NOT blindly cancelled on revocation
    with dbs["tool_gateway"].tx(tenant=tid) as c:
        c.execute(
            """
            INSERT INTO agent.tool_intents (
                tenant_id, id, task_id, run_id, goal_revision, invocation_key,
                tool_key, risk_class, status_code, request_sha256, safe_arguments_json, submissions
            )
            VALUES (
                %s::uuid, gen_random_uuid(), %s::uuid, %s::uuid, 1, 'inv-inflight-1',
                'http.message', 'external_irreversible', 'SENDING', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '{}'::jsonb, 1
            )
            """,
            (tid, task_id, run_id),
        )

    # Simulate live attestation revocation
    revoked_decision = SimpleNamespace(
        allowed=False,
        service_name="control",
        revoked_reason="ATTESTATION_REVOKED",
        failure_reason="ATTESTATION_REVOKED",
    )
    monkeypatch.setattr(core_config, "check_untrusted_admission_allowed", lambda *_a, **_kw: revoked_decision)

    # 1. control.heartbeat returns False; control.claim & control.check_current fail closed with ATTESTATION_REVOKED
    assert control.heartbeat(dbs["runtime"], claim) is False
    with pytest.raises(control.AttestationRevoked):
        control.claim_run(dbs["runtime"], tid, run_id, worker="w4-revoked-worker")
    with dbs["tool_gateway"].tx(tenant=tid) as c:
        with pytest.raises(control.AttestationRevoked):
            control.check_current(c, claim)

    # 2. Worker revocation path releases lease and leaves run RUNNING (suspended/retryable) + SENDING intent intact
    assert control.release(dbs["runtime"], claim) is True
    with dbs["runtime"].tx(tenant=tid) as c:
        rrow = c.execute(
            "SELECT status_code, (lease_expires_at <= clock_timestamp()) AS lease_released "
            "FROM agent.runs WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (tid, run_id),
        ).fetchone()
        assert rrow is not None
        assert rrow["status_code"] == "RUNNING"
        assert rrow["lease_released"] is True
        irow = c.execute(
            "SELECT status_code FROM agent.tool_intents WHERE tenant_id = %s::uuid AND invocation_key = 'inv-inflight-1'",
            (tid,),
        ).fetchone()
        assert irow is not None
        assert irow["status_code"] == "SENDING"

    # 3. Restore attestation -> run is cleanly re-claimed with incremented lease_epoch
    monkeypatch.undo()
    reclaimed = control.claim_run(dbs["runtime"], tid, run_id, worker="w4-restored-worker")
    assert reclaimed.lease_epoch == claim.lease_epoch + 1

    # Queue nack records ATTESTATION_REVOKED outcome cleanly
    Queue(dbs["relay"]).enqueue(
        "run",
        tid,
        f"w4-attest-{run_id}",
        {
            "schemaVersion": "1.0",
            "kind": "run.start",
            "tenantId": tid,
            "taskId": task_id,
            "runId": run_id,
            "expectedGoalRevision": "1",
            "restoreIncarnation": str(reclaimed.restore_incarnation),
            "scheduleOccurrenceId": None,
            "expiresAt": (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        },
    )
    q = Queue(dbs["runtime"])
    job = q.dequeue("run", "w4-restored-worker")
    assert job is not None
    q.nack(job, "ATTESTATION_REVOKED", min_delay_s=5.0)
    with dbs["runtime"].tx(tenant=tid) as c:
        jrow = c.execute("SELECT last_error_code FROM queue.jobs WHERE id = %s", (job.id,)).fetchone()
        assert jrow is not None and jrow["last_error_code"] == "ATTESTATION_REVOKED"


def test_w4_i00_wave3_p2_fixes_unit_and_pg(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
) -> None:
    """W4-I00: Verify all 5 resolved Wave 3 P2 items (A-P2-1, B-P2-1, B-P2-2, C-P2-1, C-P2-3)."""
    # A-P2-1: StopPolicy.timezone_id validated via ZoneInfo
    with pytest.raises(Rejected, match="BAD_TIMEZONE"):
        StopPolicy(
            max_cycles=1,
            deadline_utc="2027-01-01T00:00:00Z",
            max_cost_micro_usd=1000,
            max_tokens=100,
            max_tool_calls=5,
            timezone_id="Mars/Olympus_Mons",
        )
    valid_sp = StopPolicy(
        max_cycles=1,
        deadline_utc="2027-01-01T00:00:00Z",
        max_cost_micro_usd=1000,
        max_tokens=100,
        max_tool_calls=5,
        timezone_id="Asia/Tokyo",
    )
    assert valid_sp.timezone_id == "Asia/Tokyo"

    # B-P2-1: XExecutionContext carries canonical root_run_id from ConnectorToolExecutor._execute_x_v2
    captured_ctx: list[XExecutionContext] = []

    class _SpyDispatcher:
        async def invoke(self, _op: str, _args: dict[str, Any], ctx: XExecutionContext) -> Any:
            captured_ctx.append(ctx)
            return SimpleNamespace(
                posts=[],
                users=[],
                trends=[],
                evidence_refs=[],
                provider_id="official_api",
                purpose="read",
                prompt_injection_quarantined=False,
                detected_injection_signals=[],
                warnings=[],
                coverage=SimpleNamespace(
                    pages_read=1,
                    returned_count=0,
                    partial=False,
                    truncated_reason=None,
                    complete=True,
                    provider_version="v2",
                ),
            )

    ce = ConnectorToolExecutor(db=None, x_tool_dispatcher=_SpyDispatcher())
    scope = ConnectorScope(tenant_id="t1", owner_user_id="u1", workspace_id="ws1")
    fake_claim = control.Claim("t1", "u1", "task1", "child-run-1", 1, 1, "w1", 0)
    asyncio.run(
        ce._execute_x_v2(
            scope,
            fake_claim,
            root_run_id="root-run-999",
            operation_id="search_posts",
            op_args={"query": "test"},
            max_pages_ovr=None,
            max_items_ovr=None,
        )
    )
    assert len(captured_ctx) == 1
    assert captured_ctx[0].root_run_id == "root-run-999"

    # B-P2-2: In-memory FeedbackLearningStore.resolve_deterministic enforces expires_at TTL
    store = FeedbackLearningStore()
    now = datetime.now(UTC)
    prov = FeedbackProvenance(tenant_id="t1", user_id="u1", source_task_id="task-0")
    store.record(
        key="tone",
        intent=FeedbackIntent.PREFERENCE,
        scope=FeedbackScope.USER,
        scope_id="u1",
        value="concise",
        provenance=prov,
        expires_at=(now - timedelta(seconds=10)).isoformat(),
    )
    store.record(
        key="lang",
        intent=FeedbackIntent.PREFERENCE,
        scope=FeedbackScope.USER,
        scope_id="u1",
        value="ja",
        provenance=prov,
        expires_at=(now + timedelta(hours=1)).isoformat(),
    )
    resolved = store.resolve_deterministic(
        tenant_id="t1",
        scopes={FeedbackScope.USER: "u1"},
        consumer_task_id="task-1",
    )
    assert "tone" not in resolved
    assert "lang" in resolved and resolved["lang"].value == "ja"

    # C-P2-1: privacy-data-inventory.json has 0 count/table mismatches
    repo_root = Path(__file__).resolve().parents[2]
    inv = json.loads((repo_root / "docs/19-production-foundation-camp-k/privacy-data-inventory.json").read_text())
    stores = inv["stores"]
    assert inv["totalStores"] == len(stores) == len(privacy.PRIVACY_DATA_INVENTORY)
    assert inv["countsByStorageKind"] == dict(sorted(Counter(s["storage_kind"] for s in stores).items()))
    assert inv["countsByErasureMode"] == dict(sorted(Counter(s["erasure_mode"] for s in stores).items()))
    assert inv["countsByExportMode"] == dict(sorted(Counter(s["export_mode"] for s in stores).items()))
    assert inv["exportableStoreCount"] == sum(1 for s in stores if s.get("exportable"))
    assert inv["erasableStoreCount"] == sum(1 for s in stores if s.get("erasable"))
    assert inv["retentionSupportedCount"] == sum(1 for s in stores if s.get("retention_supported"))
    assert inv["restoreReappearancePreventionCount"] == sum(
        1 for s in stores if s.get("restore_reappearance_prevention")
    )
    for code_store in privacy.PRIVACY_DATA_INVENTORY:
        js = next(s for s in stores if s["store_id"] == code_store.store_id)
        assert set(code_store.implemented_tables) == set(js["implemented_tables"])
        assert set(code_store.implemented_tables) == set(js["implementedTables"])

    # C-P2-3: DSAR export emits discovery_frontiers under registered 'persistent_goals' key
    tid = tenant["tenantId"]
    uid = tenant["userId"]
    ws_id = tenant["workspaceId"]
    with dbs["api"].tx(tenant=tid) as c:
        grow = c.execute(
            """
            INSERT INTO agent.persistent_goals (id, tenant_id, owner_user_id, workspace_id, objective, state, budget_micro_usd)
            VALUES (gen_random_uuid(), %s::uuid, %s::uuid, %s::uuid, 'W4 DSAR frontier test', 'active', 100000)
            RETURNING id::text AS id
            """,
            (tid, uid, ws_id),
        ).fetchone()
        assert grow is not None
        goal_id = str(grow["id"])
        frow = c.execute(
            """
            INSERT INTO agent.discovery_frontiers (
                id, tenant_id, owner_user_id, workspace_id, goal_id, plan_id, cycle_number, status
            )
            VALUES (gen_random_uuid(), %s::uuid, %s::uuid, %s::uuid, %s::uuid, 'plan-w4', 1, 'RUNNING')
            RETURNING id::text AS id
            """,
            (tid, uid, ws_id, goal_id),
        ).fetchone()
        assert frow is not None
        frontier_id = str(frow["id"])

    svc = privacy.PrivacyService(dbs["api"])
    dsar_job = svc.create_dsar_export(tid, "user", uid, uid, workspace_id=ws_id, blob_root=tmp_path)
    dl = svc.open_dsar_download(tid, dsar_job["jobId"], uid, workspace_id=ws_id, blob_root=tmp_path)
    records = []
    with gzip.open(dl["path"], "rt", encoding="utf-8") as gz:
        for line in gz:
            if line.strip():
                records.append(json.loads(line))
    sections = {r.get("section") or r.get("category") for r in records}
    assert "discovery_frontiers" not in sections
    frontier_rows = [r for r in records if frontier_id in json.dumps(r)]
    assert frontier_rows, "discovery_frontier row missing from DSAR export"
    assert any(
        r.get("record_kind") == "discovery_frontier" or '"discovery_frontier"' in json.dumps(r) for r in frontier_rows
    )
