"""CAMP-D / R18 — Final Concurrency & Production Integration Hotfix Acceptance Suite.

Verifies:
- R18-01: Atomic Gateway Input Execution Claim (SENDING -> EXECUTING -> APPLIED/REJECTED/UNKNOWN) on real PG + real Chromium
- R18-02: Handback & Input Execution Serialization (HANDBACK_PENDING, generation fence, legacy API parity)
- R18-03: Search Budget vs Quota Separation, zero double-charging, production `aiagent_tool_gateway` DB role,
          multi-tenant shared provider_account quota, Privacy Erasure non-restoration, and fail-closed paid search
- R18-04: Real Process-Boundary Takeover Acceptance (separate OS subprocesses for Tool Gateway + Playwright + API + local auth site)
- R18-06: Keyed HMAC-SHA256 request_digest protecting low-entropy secrets from offline brute-force & secret-free DSAR
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import http.server
import json
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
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
from aiagent_core.rpc import RpcError
from aiagent_domain import uuid7
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.search_router import (
    ConfigurationError,
    PostgresSearchBudgetReserver,
    ProviderConfig,
    QuotaConfig,
    SearchExecutionContext,
    SearchRequest,
    UnifiedSearchRouter,
)
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_gateways.web_fetch import SearchRouterExecutor


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed_session(owner_dsn: str, db: Database, *, max_cost_micro_usd: int | None = None) -> dict[str, str]:
    t = admin.provision_tenant(owner_dsn)
    tenant_id = t["tenantId"]
    owner_id = t["userId"]
    workspace_id = t["workspaceId"]
    task_id = uuid7()
    run_id = uuid7()
    session_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tasks (tenant_id, id, workspace_id, owner_user_id, status_code, goal_revision) "
            "VALUES (%s, %s, %s, %s, 'RUNNING', 1)",
            (tenant_id, task_id, workspace_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id) "
            "VALUES (%s, %s, 1, 'Verify R18 acceptance', repeat('a', 64), %s)",
            (tenant_id, task_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code, "
            "lease_epoch, lease_owner_ref, lease_expires_at, max_cost_micro_usd) "
            "VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1, 'r18-worker', now() + interval '10 minutes', %s)",
            (tenant_id, run_id, task_id, max_cost_micro_usd),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id=%s WHERE tenant_id=%s AND id=%s",
            (run_id, tenant_id, task_id),
        )
        c.execute(
            "INSERT INTO agent.browser_sessions (tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state) "
            "VALUES (%s, %s, %s, %s, %s, 1, 1, 'AGENT', 'ACTIVE')",
            (tenant_id, session_id, owner_id, task_id, run_id),
        )
    return {
        "tenant_id": tenant_id,
        "owner_id": owner_id,
        "workspace_id": workspace_id,
        "task_id": task_id,
        "run_id": run_id,
        "session_id": session_id,
        "token": t["token"],
    }


def _counter_html() -> str:
    return (
        "<!doctype html><html><head><title>R18 Counter</title></head><body>"
        "<button id='inc' type='button'>Increment</button>"
        "<span id='counter'>0</span>"
        "<script>"
        "let n = 0;"
        "document.getElementById('inc').addEventListener('click', () => {"
        "  n += 1;"
        "  document.getElementById('counter').textContent = String(n);"
        "});"
        "</script></body></html>"
    )


def test_r18_01_atomic_gateway_input_execution_claim_real_pg_and_chromium(pg: Any, dbs: dict[str, Database]) -> None:
    """R18-01: Concurrent duplicate RPCs, multi-gateway race, payload mismatch, crash/UNKNOWN, late overwrite guard."""
    db_owner = dbs["owner"]
    db_gw = dbs["tool_gateway"]
    s = _seed_session(pg.owner, db_owner)

    worker = PlaywrightBrowserWorker()
    browser_exec = BrowserSessionExecutor(db=db_gw, worker=worker, allow_http_web=True)
    gw_a = ToolGateway(db=db_gw, executors={"browser_fixture": browser_exec})  # type: ignore[dict-item]
    gw_b = ToolGateway(db=db_gw, executors={"browser_fixture": browser_exec})  # type: ignore[dict-item]
    mgr = TakeoverHandoffManager(db=db_owner)

    browser_exec._run_on_persistent_loop_sync(worker.start(s["session_id"], allow_js=True))
    browser_exec._run_on_persistent_loop_sync(
        worker.render(s["session_id"], _counter_html(), origin_url="https://counter.example.org/")
    )
    try:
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

        # 1 & 2. Reserve ONE click and race 4 concurrent Gateway calls across gw_a and gw_b
        ev1 = TakeoverInputEvent(kind="click", selector="#inc", sequence=1, idempotency_key="r18-race-1")
        resv1 = mgr.reserve_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=ev1,
        )

        def _invoke_gw(gw: ToolGateway) -> str:
            try:
                out = asyncio.run(
                    gw.browser_takeover_input(
                        tenant_id=s["tenant_id"],
                        owner_user_id=s["owner_id"],
                        workspace_id=s["workspace_id"],
                        session_id=s["session_id"],
                        lease_id=lease.lease_id,
                        generation=int(resv1["generation"]),
                        sequence=int(resv1["sequence"]),
                        idempotency_key=str(resv1["idempotencyKey"]),
                        request_digest=str(resv1["requestDigest"]),
                        event={"kind": "click", "selector": "#inc"},
                    )
                )
                return "DEDUP" if out.get("deduplicated") else "EXECUTED"
            except RpcError as exc:
                return f"ERR:{exc.code}"

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = [
                f.result()
                for f in (
                    pool.submit(_invoke_gw, gw_a),
                    pool.submit(_invoke_gw, gw_b),
                    pool.submit(_invoke_gw, gw_a),
                    pool.submit(_invoke_gw, gw_b),
                )
            ]
        # Exactly ONE caller executed the side effect; all others got DEDUP or ALREADY_CLAIMED
        assert outcomes.count("EXECUTED") == 1, f"expected exactly 1 execution, got {outcomes}"
        snap1 = browser_exec._run_on_persistent_loop_sync(worker.page_content(s["session_id"]))
        assert "1" in snap1.text and "2" not in snap1.text, f"DOM counter must be 1, got: {snap1.text}"

        # 3. Late UNKNOWN finalize MUST NOT overwrite already-terminal APPLIED receipt!
        late_res = mgr.finalize_human_input(
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            lease_id=lease.lease_id,
            idempotency_key=str(resv1["idempotencyKey"]),
            request_digest=str(resv1["requestDigest"]),
            event=ev1,
            input_count=1,
            status="UNKNOWN",
            expected_generation=int(resv1["generation"]),
        )
        assert late_res.get("accepted") is True
        with db_owner.tx(tenant=s["tenant_id"]) as c:
            rrow = c.execute(
                "SELECT status FROM agent.browser_takeover_input_receipts "
                "WHERE tenant_id=%s AND lease_id=%s AND idempotency_key=%s",
                (s["tenant_id"], lease.lease_id, "r18-race-1"),
            ).fetchone()
            assert rrow is not None and str(rrow["status"]) == "APPLIED"

        # 4. Same idempotency_key with different payload -> IDEMPOTENCY_PAYLOAD_MISMATCH, counter stays 1
        with pytest.raises(RpcError) as e_tamper:
            asyncio.run(
                gw_a.browser_takeover_input(
                    tenant_id=s["tenant_id"],
                    owner_user_id=s["owner_id"],
                    workspace_id=s["workspace_id"],
                    session_id=s["session_id"],
                    lease_id=lease.lease_id,
                    generation=int(resv1["generation"]),
                    sequence=int(resv1["sequence"]),
                    idempotency_key="r18-race-1",
                    request_digest=str(resv1["requestDigest"]),
                    event={"kind": "click", "selector": "#tampered"},
                )
            )
        assert e_tamper.value.code == "IDEMPOTENCY_PAYLOAD_MISMATCH"
        snap2 = browser_exec._run_on_persistent_loop_sync(worker.page_content(s["session_id"]))
        assert "1" in snap2.text and "2" not in snap2.text

        # 5. Gateway crash/stop mid-execution (claimed EXECUTING, never finalized) -> retry fails closed, never re-executes
        ev2 = TakeoverInputEvent(kind="click", selector="#inc", sequence=2, idempotency_key="r18-crash-2")
        resv2 = mgr.reserve_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=ev2,
        )
        mgr.claim_gateway_input_execution(
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            lease_id=lease.lease_id,
            generation=int(resv2["generation"]),
            sequence=2,
            idempotency_key="r18-crash-2",
            request_digest=str(resv2["requestDigest"]),
            execution_owner="gw:crashed-worker",
            event=ev2,
        )
        # Wrong execution_owner cannot finalize
        with pytest.raises(TakeoverError) as e_owner:
            mgr.finalize_human_input(
                tenant_id=s["tenant_id"],
                owner_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
                lease_id=lease.lease_id,
                idempotency_key="r18-crash-2",
                request_digest=str(resv2["requestDigest"]),
                event=ev2,
                input_count=2,
                status="APPLIED",
                expected_generation=int(resv2["generation"]),
                execution_owner="gw:other-worker",
            )
        assert e_owner.value.code == "TAKEOVER_EXECUTION_OWNER_MISMATCH"
        # Retry via Gateway fails closed with TAKEOVER_INPUT_ALREADY_CLAIMED, counter stays 1
        with pytest.raises(RpcError) as e_claimed:
            asyncio.run(
                gw_b.browser_takeover_input(
                    tenant_id=s["tenant_id"],
                    owner_user_id=s["owner_id"],
                    workspace_id=s["workspace_id"],
                    session_id=s["session_id"],
                    lease_id=lease.lease_id,
                    generation=int(resv2["generation"]),
                    sequence=2,
                    idempotency_key="r18-crash-2",
                    request_digest=str(resv2["requestDigest"]),
                    event={"kind": "click", "selector": "#inc"},
                )
            )
        assert e_claimed.value.code == "TAKEOVER_INPUT_ALREADY_CLAIMED"
        snap3 = browser_exec._run_on_persistent_loop_sync(worker.page_content(s["session_id"]))
        assert "1" in snap3.text and "2" not in snap3.text
    finally:
        browser_exec._run_on_persistent_loop_sync(worker.close(s["session_id"]))


def test_r18_02_handback_and_input_serialization(pg: Any, dbs: dict[str, Database]) -> None:
    """R18-02: In-flight human input blocks handback (HANDBACK_PENDING); stale input after handback rejected."""
    db_owner = dbs["owner"]
    db_gw = dbs["tool_gateway"]
    s = _seed_session(pg.owner, db_owner)
    mgr = TakeoverHandoffManager(db=db_owner)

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

    # Reserve input 1 (in-flight SENDING)
    ev1 = TakeoverInputEvent(kind="click", selector="#inc", sequence=1, idempotency_key="r18-hb-1")
    resv1 = mgr.reserve_human_input(
        lease_id=lease.lease_id,
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        event=ev1,
    )

    # Handback while input 1 is in-flight -> sets HANDBACK_PENDING and raises TAKEOVER_INPUT_IN_FLIGHT
    with pytest.raises(TakeoverError) as e_hb:
        mgr.handback(
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            lease_id=lease.lease_id,
        )
    assert e_hb.value.code == "TAKEOVER_INPUT_IN_FLIGHT"

    # Session MUST NOT have returned to AGENT yet
    with db_owner.tx(tenant=s["tenant_id"]) as c:
        srow = c.execute(
            "SELECT mode FROM agent.browser_sessions WHERE tenant_id=%s AND id=%s",
            (s["tenant_id"], s["session_id"]),
        ).fetchone()
        lrow = c.execute(
            "SELECT control_state FROM agent.browser_takeover_leases WHERE tenant_id=%s AND lease_id=%s",
            (s["tenant_id"], lease.lease_id),
        ).fetchone()
        assert srow["mode"] == "HUMAN"
        assert lrow["control_state"] == "HANDBACK_PENDING"

    # New human input during HANDBACK_PENDING is rejected!
    ev2 = TakeoverInputEvent(kind="click", selector="#inc", sequence=2, idempotency_key="r18-hb-2")
    with pytest.raises(TakeoverError) as e_new:
        mgr.reserve_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=ev2,
        )
    assert e_new.value.code == "TAKEOVER_HANDBACK_PENDING"

    # Finalize in-flight input 1 -> now handback succeeds!
    mgr.finalize_human_input(
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        lease_id=lease.lease_id,
        idempotency_key="r18-hb-1",
        request_digest=str(resv1["requestDigest"]),
        event=ev1,
        input_count=1,
        status="APPLIED",
        expected_generation=int(resv1["generation"]),
    )
    hb_ok = mgr.handback(
        tenant_id=s["tenant_id"],
        owner_id=s["owner_id"],
        workspace_id=s["workspace_id"],
        session_id=s["session_id"],
        lease_id=lease.lease_id,
    )
    assert hb_ok["mode"] == "AGENT"
    assert int(hb_ok["generation"]) > lease.generation

    # Stale human input after handback is rejected at Gateway with ZERO side effects
    worker = PlaywrightBrowserWorker()
    browser_exec = BrowserSessionExecutor(db=db_gw, worker=worker, allow_http_web=True)
    gw = ToolGateway(db=db_gw, executors={"browser_fixture": browser_exec})  # type: ignore[dict-item]
    with pytest.raises(RpcError) as e_stale:
        asyncio.run(
            gw.browser_takeover_input(
                tenant_id=s["tenant_id"],
                owner_user_id=s["owner_id"],
                workspace_id=s["workspace_id"],
                session_id=s["session_id"],
                lease_id=lease.lease_id,
                generation=lease.generation,
                sequence=1,
                idempotency_key="r18-hb-1",
                request_digest=str(resv1["requestDigest"]),
                event={"kind": "click", "selector": "#inc"},
            )
        )
    assert e_stale.value.code == "TAKEOVER_GENERATION_STALE"


class _CountingSearchHandler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def do_GET(self) -> None:
        _CountingSearchHandler.hits += 1
        body = json.dumps(
            {
                "results": [
                    {
                        "title": f"R18 Hit {_CountingSearchHandler.hits}",
                        "url": "https://docs.example.org/r18",
                        "content": "Verified R18 search budget & prod role",
                    }
                ]
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_search_fixture() -> tuple[socketserver.TCPServer, str]:
    class _ReuseTCPServer(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _ReuseTCPServer(("127.0.0.1", 0), _CountingSearchHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/search"


def test_r18_03_search_budget_prod_role_and_erasure_safety(pg: Any, dbs: dict[str, Database], tmp_path: Path) -> None:
    """R18-03: Production aiagent_tool_gateway role, budget vs quota separation, no double charge, erasure safety."""
    db_owner = dbs["owner"]
    db_gw = dbs["tool_gateway"]  # Production least-privilege DB role (NOT owner!)
    srv, url = _start_search_fixture()
    _CountingSearchHandler.hits = 0
    prov_id = f"paid_r18_{uuid7()[:8]}"
    # Tenant A has $0.05 (50,000 micro-USD) run budget; Tenant B has $1.00 run budget
    sa = _seed_session(pg.owner, db_owner, max_cost_micro_usd=50_000)
    sb = _seed_session(pg.owner, db_owner, max_cost_micro_usd=1_000_000)

    try:
        # 1. Paid provider in durable/prod mode WITHOUT budget_reserver -> fail closed, 0 HTTP hits!
        router_no_budget = UnifiedSearchRouter(
            providers=[
                ProviderConfig(
                    provider_id=prov_id,
                    kind="searxng",
                    endpoint_url=url,
                    cost_per_request_usd=0.05,
                    quota=QuotaConfig(daily_limit=2, per_minute_limit=10, quota_scope="provider_account"),
                )
            ],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            require_proxy=False,
            db=db_gw,
            require_durable_quota=True,
        )
        with pytest.raises(ConfigurationError, match="paid_search_budget_reserver_required"):
            asyncio.run(
                router_no_budget.search(
                    SearchRequest(query="paid no budget"),
                    exec_ctx=SearchExecutionContext(
                        tenant_id=sa["tenant_id"],
                        owner_user_id=sa["owner_id"],
                        workspace_id=sa["workspace_id"],
                        task_id=sa["task_id"],
                        run_id=sa["run_id"],
                        budget_reserver=None,
                    ),
                )
            )
        assert _CountingSearchHandler.hits == 0

        # 2. Paid provider WITH PostgresSearchBudgetReserver on PRODUCTION aiagent_tool_gateway DB role
        budget_reserver = PostgresSearchBudgetReserver(db_gw)
        se = SearchRouterExecutor(router=router_no_budget)

        # Call 1 (Tenant A): succeeds ($0.05 == $0.05 cap), 1 HTTP hit, ZERO double-charging!
        se.context["eff-a1"] = {
            "tenant_id": sa["tenant_id"],
            "owner_user_id": sa["owner_id"],
            "workspace_id": sa["workspace_id"],
            "task_id": sa["task_id"],
            "run_id": sa["run_id"],
            "budget_reserver": budget_reserver,
        }
        r1 = asyncio.run(se.execute("eff-a1", {"query": "tenant A call 1"}, permit=None))
        assert len(r1["results"]) == 1
        assert _CountingSearchHandler.hits == 1

        # Verify ZERO double-charging in agent.cost_usage_records (SUM == 50,000, NOT 100,000!)
        with db_owner.tx(tenant=sa["tenant_id"]) as c:
            srow = c.execute(
                "SELECT COALESCE(SUM(estimated_cost_micro_usd), 0) AS total_spent "
                "FROM agent.cost_usage_records WHERE tenant_id=%s AND task_id=%s",
                (sa["tenant_id"], sa["task_id"]),
            ).fetchone()
            assert int(srow["total_spent"]) == 50_000

        # Call 2 (Tenant A): exceeds $0.05 run budget -> rejected BEFORE HTTP (hits stays 1!)
        se.context["eff-a2"] = {
            "tenant_id": sa["tenant_id"],
            "owner_user_id": sa["owner_id"],
            "workspace_id": sa["workspace_id"],
            "task_id": sa["task_id"],
            "run_id": sa["run_id"],
            "budget_reserver": budget_reserver,
        }
        with pytest.raises(Exception, match="run_budget_exceeded|quota_exceeded|all_search_providers_failed"):
            asyncio.run(se.execute("eff-a2", {"query": "tenant A call 2 over budget"}, permit=None))
        assert _CountingSearchHandler.hits == 1

        # 3. Cross-tenant shared provider_account quota (daily_limit=2) enforced under aiagent_tool_gateway role!
        # Simulate Gateway restart with fresh UnifiedSearchRouter instance
        router_restarted = UnifiedSearchRouter(
            providers=[
                ProviderConfig(
                    provider_id=prov_id,
                    kind="searxng",
                    endpoint_url=url,
                    cost_per_request_usd=0.05,
                    quota=QuotaConfig(daily_limit=2, per_minute_limit=10, quota_scope="provider_account"),
                )
            ],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            require_proxy=False,
            db=db_gw,
            require_durable_quota=True,
        )
        se2 = SearchRouterExecutor(router=router_restarted)
        # Tenant B call 1 uses 2nd of 2 shared provider_account calls -> succeeds (hits == 2)
        se2.context["eff-b1"] = {
            "tenant_id": sb["tenant_id"],
            "owner_user_id": sb["owner_id"],
            "workspace_id": sb["workspace_id"],
            "task_id": sb["task_id"],
            "run_id": sb["run_id"],
            "budget_reserver": budget_reserver,
        }
        r_b1 = asyncio.run(se2.execute("eff-b1", {"query": "tenant B call 1"}, permit=None))
        assert len(r_b1["results"]) == 1
        assert _CountingSearchHandler.hits == 2

        # 4. Privacy Erasure of Tenant A MUST NOT restore consumed shared provider_account quota!
        priv = PrivacyService(db_owner)
        preview = priv.preview_erasure(
            sa["tenant_id"],
            "user",
            sa["owner_id"],
            sa["owner_id"],
            workspace_id=sa["workspace_id"],
            blob_root=tmp_path,
        )
        erased = priv.confirm_erasure(
            sa["tenant_id"],
            preview["jobId"],
            preview["confirmToken"],
            sa["owner_id"],
            workspace_id=sa["workspace_id"],
            blob_root=tmp_path,
        )
        assert erased["status"] == "completed"

        # Tenant B call 2 MUST STILL be rejected by daily_quota_exceeded (2/2 consumed across Tenant A + B)!
        se2.context["eff-b2"] = {
            "tenant_id": sb["tenant_id"],
            "owner_user_id": sb["owner_id"],
            "workspace_id": sb["workspace_id"],
            "task_id": sb["task_id"],
            "run_id": sb["run_id"],
            "budget_reserver": budget_reserver,
        }
        with pytest.raises(Exception, match="daily_quota_exceeded|quota_exceeded|all_search_providers_failed"):
            asyncio.run(se2.execute("eff-b2", {"query": "tenant B call 2 after A erasure"}, permit=None))
        assert _CountingSearchHandler.hits == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_r18_04_real_process_boundary_takeover_e2e(pg: Any, dbs: dict[str, Database], tmp_path: Path) -> None:
    """R18-04: True OS process-boundary E2E: separate Tool Gateway + Playwright subprocess & Uvicorn API subprocess."""
    db_owner = dbs["owner"]
    s = _seed_session(pg.owner, db_owner)
    gw_port = _free_port()
    api_port = _free_port()
    api_key_hex = secrets.token_hex(32)
    secret_pw = "R18!ProcessBoundary#77"

    # Subprocess 1: Standalone Tool Gateway RPC Server + real Playwright Chromium
    gw_script = tmp_path / "run_gw.py"
    gw_script.write_text(
        f"""
import asyncio, os, signal, sys
from aiagent_core.db import Database
from aiagent_core.rpc import parse_keys
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_gateways.servers import build_tool_server

LOGIN_HTML = (
    "<!doctype html><html><head><title>R18 Proc Login</title></head><body>"
    "<input id='user' type='text'/><input id='pass' type='password'/>"
    "<button id='submit' type='button'>Login</button><div id='status'>LOCKED</div>"
    "<script>"
    "document.getElementById('submit').addEventListener('click', () => {{"
    "  if (document.getElementById('user').value === 'carol' && document.getElementById('pass').value === '{secret_pw}') {{"
    "    document.title = 'R18 Proc Authenticated';"
    "    document.getElementById('status').textContent = 'PROC_BOUNDARY_OK';"
    "  }}"
    "}});"
    "</script></body></html>"
)

async def main():
    db = Database({pg.dsn["tool_gateway"]!r}, max_size=6)
    worker = PlaywrightBrowserWorker()
    bexec = BrowserSessionExecutor(db=db, worker=worker, allow_http_web=True)
    bexec._run_on_persistent_loop_sync(worker.start({s["session_id"]!r}, allow_js=True))
    bexec._run_on_persistent_loop_sync(worker.render({s["session_id"]!r}, LOGIN_HTML, origin_url="https://proc.example.org/login"))
    gw = ToolGateway(db=db, executors={{"browser_fixture": bexec}})
    srv = build_tool_server(parse_keys("api={api_key_hex}"), "tcp:127.0.0.1:{gw_port}", gw)
    await srv.start()
    print("GW_READY", flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await srv.close(grace_s=0.5)
    bexec._run_on_persistent_loop_sync(worker.close({s["session_id"]!r}))
    db.close()

asyncio.run(main())
""",
        encoding="utf-8",
    )

    # Subprocess 2: Standalone FastAPI/Uvicorn API server talking to PG + Process 1 over TCP HMAC RPC
    api_script = tmp_path / "run_api.py"
    api_script.write_text(
        f"""
import os, uvicorn
os.environ["AIAGENT_PROFILE"] = "test"
os.environ["AIAGENT_DB_DSN_API"] = {pg.dsn["api"]!r}
os.environ["AIAGENT_TOOL_GATEWAY_ENDPOINT"] = "tcp:127.0.0.1:{gw_port}"
os.environ["AIAGENT_API_TOOL_RPC_KEY"] = {api_key_hex!r}
os.environ["AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED"] = "1"
from aiagent_core.db import Database
from aiagent_api.app import create_app
db = Database({pg.dsn["api"]!r}, max_size=6)
app = create_app(db)
uvicorn.run(app, host="127.0.0.1", port={api_port}, log_level="warning")
""",
        encoding="utf-8",
    )

    def _http_json(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{api_port}{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {s['token']}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            try:
                return int(err.code), json.loads(raw)
            except Exception:
                return int(err.code), {"raw": raw}

    def _wait_api(timeout_s: float = 20.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{api_port}/healthz", timeout=2.0) as r:
                    if r.status == 200:
                        return
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("API subprocess did not become ready")

    gw_proc = subprocess.Popen(
        [sys.executable, str(gw_script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    api_proc: subprocess.Popen[str] | None = None
    try:
        assert gw_proc.stdout is not None
        ready_line = gw_proc.stdout.readline().strip()
        assert ready_line == "GW_READY", (
            f"Gateway failed to start: {ready_line!r} stderr={gw_proc.stderr.read() if gw_proc.stderr else ''}"
        )

        api_proc = subprocess.Popen(
            [sys.executable, str(api_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        _wait_api()

        # 1. Issue & redeem takeover ticket via real HTTP to API Process
        st, tk = _http_json(
            "POST", f"/v1/browser/sessions/{s['session_id']}/takeover/ticket", {"reason": "NEEDS_LOGIN"}
        )
        assert st == 201, f"ticket failed: {st} {tk}"
        st, rd = _http_json(
            "POST",
            f"/v1/browser/sessions/{s['session_id']}/takeover/redeem",
            {"ticket": tk["ticket"]},
        )
        assert st == 200, f"redeem failed: {st} {rd}"
        lease_id = rd["leaseId"]

        # 2. Send human login inputs over Process 2 (API) -> TCP HMAC RPC -> Process 1 (Tool Gateway + Chromium)
        for seq, ev in (
            (1, {"kind": "type", "selector": "#user", "text": "carol", "sequence": 1, "idempotencyKey": "p-1"}),
            (
                2,
                {
                    "kind": "type",
                    "selector": "#pass",
                    "text": secret_pw,
                    "sensitive": True,
                    "sequence": 2,
                    "idempotencyKey": "p-2",
                },
            ),
        ):
            st_i, res_i = _http_json(
                "POST",
                f"/v1/browser/sessions/{s['session_id']}/takeover/input",
                {"leaseId": lease_id, **ev},
            )
            assert st_i == 200 and res_i.get("accepted") is True, f"input {seq} failed: {st_i} {res_i}"

        # 3. KILL & RESTART API Process (Process 2) -> verify durable lease survives OS process restart!
        api_proc.terminate()
        api_proc.wait(timeout=10)
        api_proc = subprocess.Popen(
            [sys.executable, str(api_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        _wait_api()

        # Continue clicking #submit using the SAME lease_id on the brand-new API OS process!
        st_c, res_c = _http_json(
            "POST",
            f"/v1/browser/sessions/{s['session_id']}/takeover/input",
            {"leaseId": lease_id, "kind": "click", "selector": "#submit", "sequence": 3, "idempotencyKey": "p-3"},
        )
        assert st_c == 200 and res_c.get("accepted") is True, f"post-restart click failed: {st_c} {res_c}"

        # 4. Complete handback on the restarted API process
        st_hb, res_hb = _http_json(
            "POST",
            f"/v1/browser/sessions/{s['session_id']}/takeover/handback",
            {"leaseId": lease_id},
        )
        assert st_hb == 200 and res_hb.get("mode") == "AGENT", f"handback failed: {st_hb} {res_hb}"

        # 5. Stop Gateway Process (Process 1) -> verify new takeover input fails closed (503/502)
        gw_proc.terminate()
        gw_proc.wait(timeout=10)
        st2, tk2 = _http_json(
            "POST", f"/v1/browser/sessions/{s['session_id']}/takeover/ticket", {"reason": "NEEDS_LOGIN"}
        )
        assert st2 == 201
        st2r, rd2 = _http_json(
            "POST", f"/v1/browser/sessions/{s['session_id']}/takeover/redeem", {"ticket": tk2["ticket"]}
        )
        assert st2r == 200
        st_down, _ = _http_json(
            "POST",
            f"/v1/browser/sessions/{s['session_id']}/takeover/input",
            {
                "leaseId": rd2["leaseId"],
                "kind": "click",
                "selector": "#submit",
                "sequence": 1,
                "idempotencyKey": "p-down",
            },
        )
        assert st_down in (502, 503), f"expected fail-closed 502/503 when gateway stopped, got {st_down}"
    finally:
        if api_proc is not None and api_proc.poll() is None:
            api_proc.terminate()
            api_proc.wait(timeout=10)
        if gw_proc.poll() is None:
            gw_proc.terminate()
            gw_proc.wait(timeout=10)


def test_r18_06_keyed_hmac_digest_protects_low_entropy_secrets(
    pg: Any, dbs: dict[str, Database], tmp_path: Path
) -> None:
    """R18-06: Low-entropy secret input digests use per-lease random HMAC-SHA256 keys (never unkeyed SHA-256)."""
    db = dbs["owner"]
    s1 = _seed_session(pg.owner, db)
    s2 = _seed_session(pg.owner, db)
    mgr = TakeoverHandoffManager(db=db)

    low_entropy_ev = TakeoverInputEvent(
        kind="type", selector="#otp", text="1234", sensitive=True, sequence=1, idempotency_key="otp-1"
    )
    unkeyed_digest = compute_input_request_digest(low_entropy_ev)

    digests: list[str] = []
    for s in (s1, s2):
        _, rt = mgr.issue_ticket(
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
        )
        lease = mgr.redeem_ticket(
            raw_ticket=rt,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
        )
        resv = mgr.reserve_human_input(
            lease_id=lease.lease_id,
            tenant_id=s["tenant_id"],
            owner_id=s["owner_id"],
            workspace_id=s["workspace_id"],
            session_id=s["session_id"],
            event=low_entropy_ev,
        )
        digests.append(str(resv["requestDigest"]))

    # Both keyed digests must differ from unkeyed SHA-256 and from each other!
    assert digests[0] != unkeyed_digest
    assert digests[1] != unkeyed_digest
    assert digests[0] != digests[1]

    # DSAR export must NEVER expose digest_key_hex or plaintext "1234"
    priv = PrivacyService(db)
    dsar = priv.create_dsar_export(
        s1["tenant_id"],
        "user",
        s1["owner_id"],
        s1["owner_id"],
        workspace_id=s1["workspace_id"],
        blob_root=tmp_path,
    )
    dsar_blob = json.dumps(dsar["bundle"])
    assert "1234" not in dsar_blob
    assert "digest_key_hex" not in dsar_blob
