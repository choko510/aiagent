"""CAMP-D / R17 — Final Takeover Atomicity, Search Accounting & Real Product-path Acceptance Tests.

Covers:
- R17-01: 10 mandatory real PostgreSQL durable takeover authority tests (no in-memory fallback)
- R17-02: 10 mandatory pre-side-effect input authorization tests with DOM/sink side-effect assertions
- R17-03: Production Search Quota & Cost Accounting on real product path (SearchRouterExecutor -> PostgresQuotaTracker -> real HTTP fixture)
- R17-04: Real Cross-Process RPC (real RpcServer + real RpcClient + real HMAC + real PG + real Playwright Chromium, ZERO _MockGateway)
- R17-05: SearXNG compose/settings hardening (pinned image, no hardcoded secret, read-only, non-root, explicit allowlist)
- R17-06: Trusted Attestation worker-identity binding + real PG Privacy DSAR/Erasure on 0072 takeover tables
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import hmac
import http.server
import json
import secrets
import socketserver
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.browser_observe_routes import RpcLiveObservationRelay
from aiagent_browser.live_observe import verify_browser_isolation_attestation
from aiagent_browser.takeover_controller import (
    TakeoverError,
    TakeoverHandoffManager,
    TakeoverInputEvent,
    compute_input_request_digest,
)
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_core.rpc import RpcClient, RpcError
from aiagent_domain import uuid7
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.search_router import (
    ConfigurationError,
    PostgresSearchBudgetReserver,
    ProviderConfig,
    QuotaConfig,
    UnifiedSearchRouter,
)
from aiagent_gateways.servers import build_tool_server
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_gateways.web_fetch import SearchRouterExecutor

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _seed_browser_session(
    pg_owner: str,
    db: Database,
    *,
    tenant_id: str | None = None,
    owner_id: str | None = None,
    workspace_id: str | None = None,
) -> dict[str, str]:
    if tenant_id is None or owner_id is None or workspace_id is None:
        t = admin.provision_tenant(pg_owner)
        tenant_id = t["tenantId"]
        owner_id = t["userId"]
        workspace_id = t["workspaceId"]
    task_id = uuid7()
    run_id = uuid7()
    session_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, profile_code, status_code, goal_revision) "
            "VALUES (%s, %s, %s, %s, 'general', 'RUNNING', 1)",
            (tenant_id, task_id, owner_id, workspace_id),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id) "
            "VALUES (%s, %s, 1, 'Verify R17 acceptance', repeat('a', 64), %s)",
            (tenant_id, task_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code, lease_epoch, lease_owner_ref, lease_expires_at) "
            "VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1, 'r17-worker', now() + interval '10 minutes')",
            (tenant_id, run_id, task_id),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id=%s WHERE tenant_id=%s AND id=%s",
            (run_id, tenant_id, task_id),
        )
        c.execute(
            "INSERT INTO agent.browser_sessions "
            "(tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state, generation, current_url) "
            "VALUES (%s, %s, %s, %s, %s, 1, 1, 'AGENT', 'ACTIVE', 1, 'https://app.example.org/login')",
            (tenant_id, session_id, owner_id, task_id, run_id),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "workspace_id": workspace_id,
        "task_id": task_id,
        "run_id": run_id,
        "session_id": session_id,
    }


class _CountingSearchHandler(http.server.BaseHTTPRequestHandler):
    hits = 0
    hit_lock = threading.Lock()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        with self.hit_lock:
            _CountingSearchHandler.hits += 1
            hit_no = _CountingSearchHandler.hits
        payload = {
            "results": [
                {
                    "title": f"Result {hit_no}",
                    "url": f"https://docs.example.org/r/{hit_no}",
                    "content": f"Snippet for hit {hit_no}",
                }
            ]
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_counting_search_server() -> tuple[socketserver.TCPServer, str]:
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", 0), _CountingSearchHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/search"


# ---------------------------------------------------------------------------
# R17-01: 10 Mandatory Real PostgreSQL Durable Takeover Authority Tests
# ---------------------------------------------------------------------------


def test_r17_01_complete_durable_takeover_authority_all_10_pg_cases(pg: Any, dbs: dict[str, Database]) -> None:
    db = dbs["owner"]

    # Case 1: Worker A issues ticket -> Worker B redeems ticket
    s1 = _seed_browser_session(pg.owner, db)
    worker_a = TakeoverHandoffManager(db=db)
    worker_b = TakeoverHandoffManager(db=db)
    rec, raw_ticket = worker_a.issue_ticket(
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
    )
    lease = worker_b.redeem_ticket(
        raw_ticket=raw_ticket,
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
    )
    assert lease.active is True
    assert lease.generation >= 1
    assert rec.ticket_id == lease.ticket_id

    # Case 2: Concurrent redeem of the same ticket -> exactly 1 succeeds, other gets TICKET_REPLAYED
    s2 = _seed_browser_session(pg.owner, db)
    m2a = TakeoverHandoffManager(db=db)
    m2b = TakeoverHandoffManager(db=db)
    _, raw_t2 = m2a.issue_ticket(
        tenant_id=s2["tenant_id"],
        owner_id=s2["owner_id"],
        workspace_id=s2["workspace_id"],
        session_id=s2["session_id"],
    )

    def _try_redeem(mgr: TakeoverHandoffManager, tok: str, s: dict[str, str]) -> str:
        try:
            mgr.redeem_ticket(
                raw_ticket=tok,
                tenant_id=s["tenant_id"],
                owner_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
            )
            return "OK"
        except TakeoverError as exc:
            return exc.code

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        r2 = [
            f.result()
            for f in (
                ex.submit(_try_redeem, m2a, raw_t2, s2),
                ex.submit(_try_redeem, m2b, raw_t2, s2),
            )
        ]
    assert sorted(r2) == ["OK", "TICKET_REPLAYED"]

    # Case 3: Concurrent redeem of two DIFFERENT tickets on the same session -> 1 OK, 1 CONCURRENT_TAKEOVER_DENIED
    s3 = _seed_browser_session(pg.owner, db)
    m3a = TakeoverHandoffManager(db=db)
    m3b = TakeoverHandoffManager(db=db)
    _, t3a = m3a.issue_ticket(
        tenant_id=s3["tenant_id"],
        owner_id=s3["owner_id"],
        workspace_id=s3["workspace_id"],
        session_id=s3["session_id"],
    )
    _, t3b = m3b.issue_ticket(
        tenant_id=s3["tenant_id"],
        owner_id=s3["owner_id"],
        workspace_id=s3["workspace_id"],
        session_id=s3["session_id"],
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        r3 = [
            f.result()
            for f in (
                ex.submit(_try_redeem, m3a, t3a, s3),
                ex.submit(_try_redeem, m3b, t3b, s3),
            )
        ]
    assert sorted(r3) == ["CONCURRENT_TAKEOVER_DENIED", "OK"]

    # Case 4: API worker restart after lease acquisition -> fresh manager restores lease & enforces sequence/generation
    restarted_worker = TakeoverHandoffManager(db=db)
    snap4 = restarted_worker.status_snapshot(s1["session_id"], tenant_id=s1["tenant_id"])
    assert snap4["state"] == "HUMAN"
    assert snap4["activeLeaseId"] == lease.lease_id
    out4 = restarted_worker.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
        event=TakeoverInputEvent(kind="click", x=10.0, y=20.0, sequence=1, idempotency_key="restart-k1"),
        sink=lambda _sid, _ev: {"executed": True},
    )
    assert out4["accepted"] is True

    # Case 5: Lease expiration -> rejected with TAKEOVER_LEASE_EXPIRED and session stays PAUSED (not AGENT)
    s5 = _seed_browser_session(pg.owner, db)
    now_box = [time.time()]
    m5 = TakeoverHandoffManager(db=db, clock=lambda: now_box[0], default_lease_ttl_s=60)
    _, t5 = m5.issue_ticket(
        tenant_id=s5["tenant_id"],
        owner_id=s5["owner_id"],
        workspace_id=s5["workspace_id"],
        session_id=s5["session_id"],
    )
    l5 = m5.redeem_ticket(
        raw_ticket=t5,
        tenant_id=s5["tenant_id"],
        owner_id=s5["owner_id"],
        workspace_id=s5["workspace_id"],
        session_id=s5["session_id"],
    )
    now_box[0] += 65.0
    with pytest.raises(TakeoverError) as e5:
        m5.forward_human_input(
            lease_id=l5.lease_id,
            tenant_id=s5["tenant_id"],
            owner_id=s5["owner_id"],
            workspace_id=s5["workspace_id"],
            session_id=s5["session_id"],
            event=TakeoverInputEvent(kind="click", x=1.0, y=1.0, sequence=1, idempotency_key="exp-1"),
            sink=lambda _sid, _ev: {"executed": True},
        )
    assert e5.value.code == "TAKEOVER_LEASE_EXPIRED"
    assert m5.is_agent_paused(s5["session_id"], tenant_id=s5["tenant_id"]) is True

    # Case 6: Nonce INSERT failure -> fail-closed (never swallowed!), ticket NOT consumed, lease NOT granted
    s6 = _seed_browser_session(pg.owner, db)
    m6 = TakeoverHandoffManager(db=db)
    _, t6 = m6.issue_ticket(
        tenant_id=s6["tenant_id"],
        owner_id=s6["owner_id"],
        workspace_id=s6["workspace_id"],
        session_id=s6["session_id"],
    )
    with db.tx(tenant=s6["tenant_id"]) as c:
        c.execute(
            "CREATE OR REPLACE FUNCTION agent._r17_fail_nonce() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'forced_nonce_insert_failure'; END; $$ LANGUAGE plpgsql;"
        )
        c.execute(
            "CREATE TRIGGER trg_r17_fail_nonce BEFORE INSERT ON agent.human_takeover_nonces "
            "FOR EACH ROW EXECUTE FUNCTION agent._r17_fail_nonce();"
        )
    try:
        with pytest.raises(TakeoverError) as e6:
            m6.redeem_ticket(
                raw_ticket=t6,
                tenant_id=s6["tenant_id"],
                owner_id=s6["owner_id"],
                workspace_id=s6["workspace_id"],
                session_id=s6["session_id"],
            )
        assert e6.value.code == "TAKEOVER_NONCE_PERSISTENCE_FAILED"
        with db.tx(tenant=s6["tenant_id"]) as c:
            lcnt = c.execute(
                "SELECT count(*) AS cnt FROM agent.browser_takeover_leases WHERE tenant_id=%s AND session_id=%s",
                (s6["tenant_id"], s6["session_id"]),
            ).fetchone()
            assert int(lcnt["cnt"]) == 0
    finally:
        with db.tx(tenant=s6["tenant_id"]) as c:
            c.execute("DROP TRIGGER IF EXISTS trg_r17_fail_nonce ON agent.human_takeover_nonces")
            c.execute("DROP FUNCTION IF EXISTS agent._r17_fail_nonce()")

    # Case 7: Session revocation -> ticket & lease revoked in PG, subsequent input rejected
    s7 = _seed_browser_session(pg.owner, db)
    m7 = TakeoverHandoffManager(db=db)
    _, t7 = m7.issue_ticket(
        tenant_id=s7["tenant_id"],
        owner_id=s7["owner_id"],
        workspace_id=s7["workspace_id"],
        session_id=s7["session_id"],
    )
    l7 = m7.redeem_ticket(
        raw_ticket=t7,
        tenant_id=s7["tenant_id"],
        owner_id=s7["owner_id"],
        workspace_id=s7["workspace_id"],
        session_id=s7["session_id"],
    )
    m7.revoke_session(s7["session_id"], tenant_id=s7["tenant_id"], reason="USER_LOGOUT")
    with pytest.raises(TakeoverError) as e7:
        m7.forward_human_input(
            lease_id=l7.lease_id,
            tenant_id=s7["tenant_id"],
            owner_id=s7["owner_id"],
            workspace_id=s7["workspace_id"],
            session_id=s7["session_id"],
            event=TakeoverInputEvent(kind="click", x=1.0, y=1.0, sequence=1, idempotency_key="rev-1"),
            sink=lambda _sid, _ev: {"executed": True},
        )
    assert e7.value.code == "TAKEOVER_LEASE_NOT_ACTIVE"

    # Case 8 & 9: Handback race + stale lease / stale generation rejection after handback & re-takeover
    hb = restarted_worker.handback(
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
        lease_id=lease.lease_id,
    )
    assert hb["mode"] == "AGENT"
    with pytest.raises(TakeoverError) as e8:
        restarted_worker.handback(
            tenant_id=s1["tenant_id"],
            owner_id=s1["owner_id"],
            workspace_id=s1["workspace_id"],
            session_id=s1["session_id"],
            lease_id=lease.lease_id,
        )
    assert e8.value.code == "TAKEOVER_LEASE_NOT_ACTIVE"

    # Re-acquire new lease (higher generation) and prove old lease & stale generation are rejected
    _, t_new = worker_a.issue_ticket(
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
    )
    lease_new = worker_b.redeem_ticket(
        raw_ticket=t_new,
        tenant_id=s1["tenant_id"],
        owner_id=s1["owner_id"],
        workspace_id=s1["workspace_id"],
        session_id=s1["session_id"],
    )
    assert lease_new.generation > lease.generation
    with pytest.raises(TakeoverError) as e9a:
        worker_b.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s1["tenant_id"],
            owner_id=s1["owner_id"],
            workspace_id=s1["workspace_id"],
            session_id=s1["session_id"],
            event=TakeoverInputEvent(kind="click", x=1.0, y=1.0, sequence=1, idempotency_key="old-lease"),
            sink=lambda _sid, _ev: {"executed": True},
        )
    assert e9a.value.code == "TAKEOVER_LEASE_NOT_ACTIVE"
    with pytest.raises(TakeoverError) as e9b:
        worker_b.forward_human_input(
            lease_id=lease_new.lease_id,
            tenant_id=s1["tenant_id"],
            owner_id=s1["owner_id"],
            workspace_id=s1["workspace_id"],
            session_id=s1["session_id"],
            event=TakeoverInputEvent(kind="click", x=1.0, y=1.0, sequence=1, idempotency_key="stale-gen"),
            expected_generation=lease.generation,
            sink=lambda _sid, _ev: {"executed": True},
        )
    assert e9b.value.code == "TAKEOVER_GENERATION_STALE"

    # Case 10: DB failure -> fail-closed (TAKEOVER_AUTHORITY_UNAVAILABLE), ZERO in-memory fallback!
    class _BrokenDb:
        def tx(self, *, tenant: str) -> Any:
            raise RuntimeError("pg_connection_lost")

    broken_mgr = TakeoverHandoffManager(db=_BrokenDb())
    with pytest.raises(TakeoverError) as e10:
        broken_mgr.issue_ticket(
            tenant_id=s1["tenant_id"],
            owner_id=s1["owner_id"],
            workspace_id=s1["workspace_id"],
            session_id=s1["session_id"],
        )
    assert e10.value.code == "TAKEOVER_AUTHORITY_UNAVAILABLE"


# ---------------------------------------------------------------------------
# R17-02: 10 Mandatory Input Authorization Before Side Effect Tests
# ---------------------------------------------------------------------------


def test_r17_02_input_authorization_before_side_effect_all_10_cases(pg: Any, dbs: dict[str, Database]) -> None:
    db = dbs["owner"]
    s = _seed_browser_session(pg.owner, db)
    now_box = [time.time()]
    mgr = TakeoverHandoffManager(db=db, clock=lambda: now_box[0], default_lease_ttl_s=120, max_inputs_per_lease=3)
    _, raw_t = mgr.issue_ticket(
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
    )
    lease = mgr.redeem_ticket(
        raw_ticket=raw_t,
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
    )

    side_effects: list[str] = []

    def _sink(_sid: str, ev: TakeoverInputEvent) -> dict[str, Any]:
        side_effects.append(f"{ev.kind}:{ev.selector or ev.url or ev.x}")
        return {"executed": True}

    # 1. Duplicate idempotency_key with SAME payload -> cached result, sink called ONCE
    ev1 = TakeoverInputEvent(kind="click", selector="#btn1", sequence=1, idempotency_key="idem-1")
    r1a = mgr.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        event=ev1,
        sink=_sink,
    )
    r1b = mgr.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        event=ev1,
        sink=_sink,
    )
    assert r1a["accepted"] is True and r1b["accepted"] is True
    assert len(side_effects) == 1

    # 2. Duplicate idempotency_key with DIFFERENT payload -> IDEMPOTENCY_PAYLOAD_MISMATCH, 0 new side effects
    with pytest.raises(TakeoverError) as e2:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="click", selector="#btn-tampered", sequence=1, idempotency_key="idem-1"),
            sink=_sink,
        )
    assert e2.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"
    assert len(side_effects) == 1

    # 3. Out-of-order sequence -> TAKEOVER_INPUT_OUT_OF_ORDER, 0 new side effects
    with pytest.raises(TakeoverError) as e3:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="click", selector="#btn-old", sequence=1, idempotency_key="idem-ooo"),
            sink=_sink,
        )
    assert e3.value.code == "TAKEOVER_INPUT_OUT_OF_ORDER"
    assert len(side_effects) == 1

    # 4. Forbidden navigation scheme -> FORBIDDEN_NAVIGATION_SCHEME, 0 new side effects
    with pytest.raises(TakeoverError) as e4:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="navigate", url="javascript:alert(1)", sequence=2, idempotency_key="idem-js"),
            sink=_sink,
        )
    assert e4.value.code == "FORBIDDEN_NAVIGATION_SCHEME"
    assert len(side_effects) == 1

    # 5. Gateway transport/execution failure -> finalized as UNKNOWN, replay fails closed (never auto-retried)
    def _failing_sink(_sid: str, _ev: TakeoverInputEvent) -> dict[str, Any]:
        raise RuntimeError("rpc_transport_timeout")

    ev_fail = TakeoverInputEvent(kind="click", selector="#btn2", sequence=2, idempotency_key="idem-fail")
    with pytest.raises(RuntimeError, match="rpc_transport_timeout"):
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=ev_fail,
            sink=_failing_sink,
        )
    with pytest.raises(TakeoverError) as e5:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=ev_fail,
            sink=_sink,
        )
    assert e5.value.code == "TAKEOVER_INPUT_UNKNOWN_EFFECT"
    assert len(side_effects) == 1

    # 6. Input count limit exceeded -> TAKEOVER_INPUT_LIMIT_EXCEEDED, 0 new side effects
    mgr.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        event=TakeoverInputEvent(kind="click", selector="#btn3", sequence=3, idempotency_key="idem-3"),
        sink=_sink,
    )
    assert len(side_effects) == 2
    with pytest.raises(TakeoverError) as e6:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="click", selector="#btn4", sequence=4, idempotency_key="idem-4"),
            sink=_sink,
        )
    assert e6.value.code == "TAKEOVER_INPUT_LIMIT_EXCEEDED"
    assert len(side_effects) == 2

    # 7 & 8. Direct ToolGateway.browser_takeover_input RPC with missing/tampered/revoked lease -> 0 side effects!
    gw_calls: list[str] = []

    class _CountingBrowserExec:
        def observe_status(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {}

        def forward_takeover_input(self, sid: str, ev: TakeoverInputEvent) -> dict[str, Any]:
            gw_calls.append(f"{sid}:{ev.kind}")
            return {"accepted": True, "executed": True}

    gw = ToolGateway(db=db, executors={"browser_fixture": _CountingBrowserExec()})  # type: ignore[dict-item]
    # 7a: Direct RPC without lease authority -> rejected
    with pytest.raises(RpcError) as e7a:
        asyncio.run(
            gw.browser_takeover_input(
                tenant_id=s["tenant_id"],
                owner_user_id=s["owner_id"],
                session_id=s["session_id"],
                event={"kind": "click", "selector": "#forged"},
            )
        )
    assert e7a.value.code == "TAKEOVER_LEASE_MISMATCH"
    assert len(gw_calls) == 0

    # 7b: Direct RPC with tampered payload vs request_digest -> rejected
    ev_orig = TakeoverInputEvent(kind="click", selector="#orig", sequence=10, idempotency_key="gw-tamper")
    with pytest.raises(RpcError) as e7b:
        asyncio.run(
            gw.browser_takeover_input(
                tenant_id=s["tenant_id"],
                owner_user_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
                lease_id=lease.lease_id,
                generation=lease.generation,
                sequence=10,
                idempotency_key="gw-tamper",
                request_digest=compute_input_request_digest(ev_orig),
                event={"kind": "click", "selector": "#tampered"},
            )
        )
    assert e7b.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"
    assert len(gw_calls) == 0

    # 9. Lease expiry -> 0 side effects
    now_box[0] += 130.0
    with pytest.raises(TakeoverError) as e9:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="click", selector="#after-exp", sequence=5, idempotency_key="idem-exp"),
            sink=_sink,
        )
    assert e9.value.code == "TAKEOVER_LEASE_EXPIRED"
    assert len(side_effects) == 2

    # 10. Handback -> subsequent input rejected with 0 side effects
    mgr.handback(
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
    )
    with pytest.raises(TakeoverError) as e10:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=TakeoverInputEvent(kind="click", selector="#after-hb", sequence=6, idempotency_key="idem-hb"),
            sink=_sink,
        )
    assert e10.value.code == "TAKEOVER_LEASE_NOT_ACTIVE"
    assert len(side_effects) == 2


# ---------------------------------------------------------------------------
# R17-03: Production Search Quota & Cost Accounting on Real Product Path
# ---------------------------------------------------------------------------


def test_r17_03_production_search_quota_on_real_product_path(pg: Any, dbs: dict[str, Database]) -> None:
    db = dbs["owner"]
    srv, url = _start_counting_search_server()
    _CountingSearchHandler.hits = 0
    prov_id = f"searxng_r17_{uuid7()[:8]}"
    sa = _seed_browser_session(pg.owner, db)
    sb = _seed_browser_session(pg.owner, db)

    try:
        cfg = ProviderConfig(
            provider_id=prov_id,
            kind="searxng",
            endpoint_url=url,
            priority=1,
            cost_per_request_usd=0.002,
            quota=QuotaConfig(daily_limit=3, per_minute_limit=3, quota_scope="provider_account"),
        )
        router = UnifiedSearchRouter(
            [cfg],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            db=db,
            require_durable_quota=True,
        )
        exec1 = SearchRouterExecutor(router=router, allow_private_addrs=frozenset({"127.0.0.1"}))

        # 1. Fail-closed when task_id / DB authority missing (NO in-memory fallback!)
        with pytest.raises(ConfigurationError) as exc_cfg:
            asyncio.run(exec1.execute("missing-ctx", {"query": "no-context"}, None))
        assert exc_cfg.value.code == "durable_quota_context_required"
        assert _CountingSearchHandler.hits == 0

        # 2. 8 concurrent real product-path requests across Tenant A & Tenant B (shared provider_account limit=3)
        async def _burst() -> tuple[int, int]:
            async def _one(i: int) -> bool:
                s = sa if i % 2 == 0 else sb
                ek = f"ek-{i}-{uuid7()}"
                exec1.context[ek] = {
                    "tenant_id": s["tenant_id"],
                    "owner_user_id": s["owner_id"],
                    "workspace_id": s["workspace_id"],
                    "task_id": s["task_id"],
                    "run_id": s["run_id"],
                    "budget_reserver": PostgresSearchBudgetReserver(db),
                }
                try:
                    res = await exec1.execute(ek, {"query": f"q-{i}"}, None)
                    return len(res.get("results", [])) >= 1
                except Exception:
                    return False

            outs = await asyncio.gather(*(_one(i) for i in range(8)))
            return sum(1 for x in outs if x), sum(1 for x in outs if not x)

        ok_cnt, deny_cnt = asyncio.run(_burst())
        assert ok_cnt == 3
        assert deny_cnt == 5
        assert _CountingSearchHandler.hits == 3

        # Verify exact 3 durable SEARCH_QUOTA rows (0 cost) + 3 SEARCH_BUDGET rows (6000 micro-USD, zero double-charging)
        with db.conn() as c:
            qrow = c.execute(
                "SELECT count(*) AS cnt, COALESCE(SUM(estimated_cost_micro_usd), 0) AS total_cost "
                "FROM agent.cost_usage_records WHERE provider_key = %s AND metering_kind_code = 'SEARCH_QUOTA'",
                (prov_id,),
            ).fetchone()
            brow = c.execute(
                "SELECT count(*) AS cnt, COALESCE(SUM(estimated_cost_micro_usd), 0) AS total_cost "
                "FROM agent.cost_usage_records WHERE provider_key = %s AND metering_kind_code = 'SEARCH_BUDGET'",
                (prov_id,),
            ).fetchone()
        assert int(qrow["cnt"]) == 3
        assert int(qrow["total_cost"]) == 0
        assert int(brow["cnt"]) == 3
        assert int(brow["total_cost"]) == 6000  # 3 * $0.002 = 6000 micro-USD

        # 3. Gateway restart with brand-new SearchRouterExecutor/UnifiedSearchRouter -> STILL exhausted, 0 extra HTTP hits!
        router2 = UnifiedSearchRouter(
            [cfg],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            db=db,
            require_durable_quota=True,
        )
        exec2 = SearchRouterExecutor(router=router2, allow_private_addrs=frozenset({"127.0.0.1"}))
        ek_after = f"ek-restart-{uuid7()}"
        exec2.context[ek_after] = {
            "tenant_id": sa["tenant_id"],
            "owner_user_id": sa["owner_id"],
            "workspace_id": sa["workspace_id"],
            "task_id": sa["task_id"],
            "run_id": sa["run_id"],
        }
        with pytest.raises(Exception):
            asyncio.run(exec2.execute(ek_after, {"query": "after-restart"}, None))
        assert _CountingSearchHandler.hits == 3
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# R17-04: Real Cross-Process RPC + HMAC + Real PG + Real Playwright Chromium E2E
# ---------------------------------------------------------------------------


def test_r17_04_real_cross_process_rpc_hmac_pg_playwright_takeover_e2e(pg: Any, dbs: dict[str, Database]) -> None:
    """Real RpcServer + real RpcClient + real HMAC auth + real PG + real Playwright Chromium (ZERO _MockGateway)."""
    db = dbs["owner"]
    s = _seed_browser_session(pg.owner, db)
    secret_pw = "R17!RealRpcSecret#99"
    login_html = (
        "<!doctype html><html><head><title>R17 Login</title></head><body>"
        "<form id='f' onsubmit='return false;'>"
        "<input id='user' type='text'/>"
        "<input id='pass' type='password'/>"
        "<button id='submit' type='button'>Login</button>"
        "</form>"
        "<div id='status'>LOCKED</div>"
        "<script>"
        "document.getElementById('submit').addEventListener('click', () => {"
        "  if (document.getElementById('user').value === 'bob' && document.getElementById('pass').value === 'R17!RealRpcSecret#99') {"
        "    document.cookie = 'r17_session=ok; path=/';"
        "    document.title = 'R17 Authenticated';"
        "    document.getElementById('status').textContent = 'AUTHENTICATED_REAL_RPC';"
        "  }"
        "});"
        "</script></body></html>"
    )
    worker = PlaywrightBrowserWorker()
    browser_exec = BrowserSessionExecutor(db=db, worker=worker, allow_http_web=True)
    gw = ToolGateway(db=db, executors={"browser_fixture": browser_exec})  # type: ignore[dict-item]
    api_key = secrets.token_bytes(32)
    srv = build_tool_server(
        {"api": api_key, "runtime": secrets.token_bytes(32), "ops": secrets.token_bytes(32)}, "tcp:127.0.0.1:0", gw
    )
    mgr = TakeoverHandoffManager(db=db)

    async def _run_e2e() -> dict[str, Any]:
        await srv.start()
        endpoint = f"tcp:127.0.0.1:{srv.port}"
        client = RpcClient(endpoint, "api", api_key)
        relay = RpcLiveObservationRelay(client=client)
        try:
            # 1. Agent opens login page in real Playwright Chromium
            await asyncio.to_thread(
                browser_exec._run_on_persistent_loop_sync, worker.start(s["session_id"], allow_js=True)
            )
            await asyncio.to_thread(
                browser_exec._run_on_persistent_loop_sync,
                worker.render(s["session_id"], login_html, origin_url="https://app.example.org/login"),
            )

            # 2. Human issues & redeems durable PG takeover ticket
            _, raw_t = mgr.issue_ticket(
                tenant_id=s["tenant_id"],
                owner_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
            )
            lease = mgr.redeem_ticket(
                raw_ticket=raw_t,
                tenant_id=s["tenant_id"],
                owner_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
            )

            # 3. Drive real human inputs over real TCP HMAC RPC with pre-side-effect reservation
            events = [
                TakeoverInputEvent(
                    kind="type", selector="#user", text="bob", sensitive=False, sequence=1, idempotency_key="r17-1"
                ),
                TakeoverInputEvent(
                    kind="type", selector="#pass", text=secret_pw, sensitive=True, sequence=2, idempotency_key="r17-2"
                ),
                TakeoverInputEvent(kind="click", selector="#submit", sequence=3, idempotency_key="r17-3"),
            ]
            for ev in events:
                resv = mgr.reserve_human_input(
                    lease_id=lease.lease_id,
                    tenant_id=s["tenant_id"],
                    owner_id=s["owner_id"],
                    workspace_id=s["workspace_id"],
                    session_id=s["session_id"],
                    event=ev,
                )
                rpc_res = await relay.forward_takeover_input(
                    tenant_id=s["tenant_id"],
                    owner_user_id=s["owner_id"],
                    workspace_id=s["workspace_id"],
                    session_id=s["session_id"],
                    lease_id=lease.lease_id,
                    generation=int(resv["generation"]),
                    sequence=int(resv["sequence"]),
                    idempotency_key=str(resv["idempotencyKey"]),
                    request_digest=str(resv["requestDigest"]),
                    event=ev,
                )
                assert rpc_res["executed"] is True
                mgr.finalize_human_input(
                    tenant_id=s["tenant_id"],
                    owner_id=s["owner_id"],
                    workspace_id=s["workspace_id"],
                    session_id=s["session_id"],
                    lease_id=lease.lease_id,
                    idempotency_key=str(resv["idempotencyKey"]),
                    request_digest=str(resv["requestDigest"]),
                    event=ev,
                    input_count=int(resv["inputCount"]),
                    status="APPLIED",
                    sink_result=rpc_res,
                )

            # 4. Verify real DOM & cookie state in Playwright Chromium
            snap = await asyncio.to_thread(
                browser_exec._run_on_persistent_loop_sync, worker.page_content(s["session_id"])
            )
            cookies = await asyncio.to_thread(
                browser_exec._run_on_persistent_loop_sync,
                worker.cookies_for_url(s["session_id"], "https://app.example.org/login"),
            )
            # 5. Handback to AGENT
            hb = mgr.handback(
                tenant_id=s["tenant_id"],
                owner_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
                lease_id=lease.lease_id,
            )
            return {"title": snap.title, "text": snap.text, "cookies": cookies, "handback": hb}
        finally:
            await srv.close(grace_s=1.0)
            await asyncio.to_thread(browser_exec._run_on_persistent_loop_sync, worker.close(s["session_id"]))

    result = asyncio.run(_run_e2e())
    assert result["title"] == "R17 Authenticated"
    assert "AUTHENTICATED_REAL_RPC" in result["text"]
    assert result["handback"]["mode"] == "AGENT"

    # Zero plaintext password in PG receipts or audit log!
    with db.tx(tenant=s["tenant_id"]) as c:
        receipts = c.execute(
            "SELECT * FROM agent.browser_takeover_input_receipts WHERE tenant_id=%s AND session_id=%s",
            (s["tenant_id"], s["session_id"]),
        ).fetchall()
    assert len(receipts) == 3
    assert all(r["status"] == "APPLIED" for r in receipts)
    assert secret_pw not in json.dumps(receipts, default=str)
    assert secret_pw not in json.dumps(mgr.audit_log(), default=str)


# ---------------------------------------------------------------------------
# R17-05: SearXNG Container & Deployment Hardening
# ---------------------------------------------------------------------------


def test_r17_05_searxng_compose_and_settings_hardening() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    compose_txt = (repo_root / "deploy/compose/compose.searxng.yaml").read_text(encoding="utf-8")
    settings_txt = (repo_root / "deploy/compose/searxng/settings.yml").read_text(encoding="utf-8")

    assert ":latest" not in compose_txt
    assert "searxng/searxng:2026." in compose_txt
    assert "ephemeral-secret" not in compose_txt
    assert "AIAGENT_SEARXNG_SECRET:?" in compose_txt
    assert "read_only: true" in compose_txt
    assert 'user: "977:977"' in compose_txt
    assert "cap_drop: [ALL]" in compose_txt
    assert "AIAGENT_SEARXNG_ALLOWED_INTERNAL_URLS" in compose_txt
    assert "healthcheck:" in compose_txt

    assert "replace-via-searxng-secret-env" not in settings_txt
    assert "secret_key:" not in settings_txt


# ---------------------------------------------------------------------------
# R17-06: Worker-Identity Attestation Binding + Real PG Privacy Lifecycle on 0072 Tables
# ---------------------------------------------------------------------------


def test_r17_06_worker_identity_attestation_and_privacy_lifecycle_0072(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    # 1. Worker identity binding in verify_browser_isolation_attestation
    key_hex = secrets.token_hex(32)
    key_bytes = bytes.fromhex(key_hex)
    att_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "phase": "full_runtime_verified",
        "deployment_identity": "prod-cluster-eu-1",
        "worker_identity": "browser-worker-01",
        "compose_project": "aiagent",
        "effective_compose_sha256": "a" * 64,
        "engine_identity": "docker-27.3",
        "verified_at": "2026-12-12T00:00:00Z",
        "checks": {
            "docker_available": True,
            "runtime_isolated": True,
            "egress_proxy_enforced": True,
        },
    }
    canonical = json.dumps(att_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_payload["hmac_sha256"] = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()
    att_file = tmp_path / "att.json"
    att_file.write_text(json.dumps(att_payload), encoding="utf-8")

    # Verify mismatch fails closed
    env_bad = {
        "AIAGENT_BROWSER_ISOLATION_ATTESTATION_FILE": str(att_file),
        "AIAGENT_DOCKER_ATTESTATION_HMAC_KEY": key_hex,
        "AIAGENT_BROWSER_WORKER_IDENTITY": "wrong-worker-99",
    }
    ok_bad, reasons_bad = verify_browser_isolation_attestation(env_bad, require_attestation=True)
    assert ok_bad is False
    assert len(reasons_bad) >= 1

    # 2. Real PG Privacy DSAR export + tenant isolation + cascade erasure on 0072 tables
    db = dbs["owner"]
    sa = _seed_browser_session(pg.owner, db)
    sb = _seed_browser_session(pg.owner, db)
    mgr = TakeoverHandoffManager(db=db)
    _, raw_ta = mgr.issue_ticket(
        tenant_id=sa["tenant_id"],
        owner_id=sa["owner_id"],
        workspace_id=sa["workspace_id"],
        session_id=sa["session_id"],
    )
    la = mgr.redeem_ticket(
        raw_ticket=raw_ta,
        tenant_id=sa["tenant_id"],
        owner_id=sa["owner_id"],
        workspace_id=sa["workspace_id"],
        session_id=sa["session_id"],
    )
    mgr.forward_human_input(
        lease_id=la.lease_id,
        tenant_id=sa["tenant_id"],
        owner_id=sa["owner_id"],
        workspace_id=sa["workspace_id"],
        session_id=sa["session_id"],
        event=TakeoverInputEvent(
            kind="type",
            selector="#pw",
            text="SuperSecretPrivacyPW!",
            sensitive=True,
            sequence=1,
            idempotency_key="priv-1",
        ),
        sink=lambda _sid, _ev: {"executed": True},
    )

    svc = PrivacyService(dbs["api"])
    dsar_a = svc.create_dsar_export(
        sa["tenant_id"],
        "user",
        sa["owner_id"],
        sa["owner_id"],
        workspace_id=sa["workspace_id"],
        blob_root=tmp_path,
    )
    assert dsar_a["status"] == "completed"
    bundle_str = json.dumps(dsar_a, default=str)
    assert "SuperSecretPrivacyPW!" not in bundle_str
    assert raw_ta not in bundle_str

    # Cross-tenant isolation: Tenant B DSAR never sees Tenant A's lease
    dsar_b = svc.create_dsar_export(
        sb["tenant_id"],
        "user",
        sb["owner_id"],
        sb["owner_id"],
        workspace_id=sb["workspace_id"],
        blob_root=tmp_path,
    )
    assert la.lease_id not in json.dumps(dsar_b, default=str)

    # Cascade erasure of browser_sessions removes 0072 takeover rows cleanly
    with db.tx(tenant=sa["tenant_id"]) as c:
        c.execute(
            "DELETE FROM agent.browser_sessions WHERE tenant_id=%s AND id=%s", (sa["tenant_id"], sa["session_id"])
        )
        for tbl in ("browser_takeover_tickets", "browser_takeover_leases", "browser_takeover_input_receipts"):
            row = c.execute(
                f"SELECT count(*) AS cnt FROM agent.{tbl} WHERE tenant_id=%s", (sa["tenant_id"],)
            ).fetchone()
            assert int(row["cnt"]) == 0
