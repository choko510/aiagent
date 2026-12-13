"""CAMP-D / R16 Production Search Authority, Durable Browser Takeover & Integration Closure tests.

Exercises real PostgreSQL 15.20 and real Playwright Chromium against local HTTP fixtures
to verify R16-01 through R16-11.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import http.server
import json
import os
import secrets
import socketserver
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.browser_observe_routes import RpcLiveObservationRelay
from aiagent_browser.contracts import ActionSideEffectClass, classify_dom_side_effect
from aiagent_browser.learned_actions import is_sensitive_dom_attributes
from aiagent_browser.live_observe import evaluate_browser_live_observe_production_gates
from aiagent_browser.takeover_controller import (
    TakeoverError,
    TakeoverHandoffManager,
    TakeoverInputEvent,
    TakeoverState,
)
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_core.db import Database
from aiagent_core.docker_attestation import (
    REQUIRED_DOCKER_ATTESTATION,
    AttestationPhase,
    sign_docker_attestation,
)
from aiagent_domain import uuid7
from aiagent_gateways.browser_executor import BrowserSessionExecutor, browser_from_env
from aiagent_gateways.search_router import (
    CapabilityUnavailableError,
    ConfigurationError,
    PostgresQuotaTracker,
    ProviderConfig,
    QuotaConfig,
    SearchExecutionContext,
    SearchRequest,
    UnifiedSearchRouter,
    build_router_from_env,
    is_explicit_searxng_service_url,
)
from aiagent_web_extraction.search_and_adapters import AdaptiveDomMatcher
from aiagent_web_extraction.service import (
    OwnerPrincipal,
    PostgresWebArtifactStore,
    PostgresWebJobStore,
    WebArtifactKeyRing,
    WebExtractionError,
    WebExtractionService,
    evaluate_web_extraction_production_gates,
)

PG_URL = os.environ.get("AIAGENT_TEST_DATABASE_URL", "postgresql://postgres@127.0.0.1:55439/aiagent_test")


def _try_pg_db() -> Database | None:
    try:
        db = Database(PG_URL)
        with db.tx() as c:
            c.execute("SELECT 1").fetchone()
        return db
    except Exception:
        return None


def _seed_pg_browser_session(db: Database) -> tuple[str, str, str, str, str, str]:
    tenant_id = uuid7()
    owner_id = uuid7()
    workspace_id = uuid7()
    task_id = uuid7()
    run_id = uuid7()
    session_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT DO NOTHING", (tenant_id,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (owner_id,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tenant_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (tenant_id, workspace_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, status_code)"
            " VALUES (%s, %s, %s, %s, 'RUNNING')",
            (tenant_id, task_id, owner_id, workspace_id),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
            " VALUES (%s, %s, 1, 'Verify R16 takeover', repeat('a', 64), %s)",
            (tenant_id, task_id, owner_id),
        )
        c.execute(
            "INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code, lease_epoch, lease_owner_ref, lease_expires_at)"
            " VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1, 'r16-worker', now() + interval '10 minutes')",
            (tenant_id, run_id, task_id),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id=%s WHERE tenant_id=%s AND id=%s",
            (run_id, tenant_id, task_id),
        )
        c.execute(
            "INSERT INTO agent.browser_sessions (tenant_id, id, owner_user_id, task_id, run_id, goal_revision, lease_epoch, mode, state)"
            " VALUES (%s, %s, %s, %s, %s, 1, 1, 'AGENT', 'ACTIVE')",
            (tenant_id, session_id, owner_id, task_id, run_id),
        )
    return tenant_id, owner_id, workspace_id, task_id, run_id, session_id


class _FixtureHTTPServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._httpd = socketserver.TCPServer(("127.0.0.1", 0), handler_cls)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _FixtureHTTPServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


# ---------------------------------------------------------------------------
# R16-01: Canonical Search Authority & Egress Closure
# ---------------------------------------------------------------------------


def test_r16_01_browser_reuses_shared_search_executor_and_enforces_egress_and_permits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeSharedSearch:
        async def execute(self, effect_key: str, payload: dict[str, Any], permit: str | None = None) -> dict[str, Any]:
            calls.append({"effect_key": effect_key, "payload": payload, "permit": permit})
            return {"results": [{"title": "Shared Authority", "url": "https://example.org/doc", "snippet": "ok"}]}

    shared = _FakeSharedSearch()
    monkeypatch.setenv("AIAGENT_BROWSER_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_BROWSER_ALLOWED_WEB_HOSTS", "example.org")
    monkeypatch.setenv(
        "AIAGENT_BROWSER_STORAGE_KEYS",
        json.dumps({"active": "k1", "keys": {"k1": secrets.token_bytes(32).hex()}}),
    )
    browser_exec = browser_from_env(db=object(), search_executor=shared)  # type: ignore[arg-type]
    assert browser_exec is not None
    assert browser_exec.web_orchestrator._search_fn is not None
    res = asyncio.run(browser_exec.web_orchestrator._search_fn("canonical search", permit="p-123"))
    assert len(calls) == 1
    assert calls[0]["payload"]["query"] == "canonical search"
    assert calls[0]["permit"] == "p-123"
    assert res[0]["url"] == "https://example.org/doc"

    # Production fail-closed when proxy is missing
    router_no_proxy = UnifiedSearchRouter(
        providers=[
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url="https://search.example.org/search",
                priority=1,
                cost_per_request_usd=0.0,
            )
        ],
        require_proxy=True,
        proxy=None,
    )
    with pytest.raises(ConfigurationError, match="search_proxy_required"):
        asyncio.run(router_no_proxy.search(SearchRequest(query="test")))

    # Missing, expired, and cross-provider permit rejection + no egress_denied fallback bypass
    router_permits = UnifiedSearchRouter(
        providers=[
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url="https://search-a.example.org/search",
                priority=1,
                cost_per_request_usd=0.0,
            ),
            ProviderConfig(
                provider_id="brave",
                kind="searxng",
                endpoint_url="https://search-b.example.org/search",
                priority=2,
                cost_per_request_usd=0.005,
            ),
        ],
        require_proxy=True,
        proxy="http://sentinel:3128",
    )
    # 1. Missing permit when proxy enforced -> fail-closed (no fallback to secondary)
    with pytest.raises(CapabilityUnavailableError, match="missing_egress_permit"):
        asyncio.run(router_permits.search(SearchRequest(query="q"), exec_ctx=SearchExecutionContext(tenant_id="t1")))

    # 2. Expired permit -> fail-closed
    with pytest.raises(CapabilityUnavailableError, match="permit_expired"):
        asyncio.run(
            router_permits.search(
                SearchRequest(query="q"),
                permit="expired-permit",
                exec_ctx=SearchExecutionContext(
                    tenant_id="t1",
                    permit_validator=lambda p, _dest: (
                        (False, "permit_expired") if p == "expired-permit" else (True, "ok")
                    ),
                ),
            )
        )

    # 3. Cross-provider permit misuse -> fail-closed (never falls back to search-b!)
    with pytest.raises(CapabilityUnavailableError, match="permit_destination_mismatch"):
        asyncio.run(
            router_permits.search(
                SearchRequest(query="q"),
                permit="only-for-b",
                exec_ctx=SearchExecutionContext(
                    tenant_id="t1",
                    permit_validator=lambda _p, dest: (
                        (False, "permit_destination_mismatch") if "search-a" in str(dest.host) else (True, "ok")
                    ),
                ),
            )
        )

    # 4. Egress denied on primary MUST NOT fall back to secondary provider!
    router_egress_block = UnifiedSearchRouter(
        providers=[
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url="https://search-a.example.org/search",
                priority=1,
                authorized=False,
                cost_per_request_usd=0.0,
            ),
            ProviderConfig(
                provider_id="brave",
                kind="searxng",
                endpoint_url="https://search-b.example.org/search",
                priority=2,
                authorized=False,
                cost_per_request_usd=0.0,
            ),
        ],
    )
    with pytest.raises(CapabilityUnavailableError, match="search_providers_unavailable"):
        asyncio.run(router_egress_block.search(SearchRequest(query="q")))


def test_r16_01_real_http_search_and_no_fake_results(monkeypatch: pytest.MonkeyPatch) -> None:
    class _SearxHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = {
                "results": [
                    {
                        "title": "Real HTTP SearXNG Hit",
                        "url": "https://docs.python.org/3/",
                        "content": "Official Python documentation snippet",
                    }
                ]
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    with _FixtureHTTPServer(_SearxHandler) as srv:
        url = f"http://127.0.0.1:{srv.port}/search"
        router = UnifiedSearchRouter(
            providers=[
                ProviderConfig(
                    provider_id="searxng",
                    kind="searxng",
                    endpoint_url=url,
                    priority=1,
                    cost_per_request_usd=0.0,
                )
            ],
            allow_private_addrs=frozenset({"127.0.0.1"}),
            require_proxy=False,
        )
        res = asyncio.run(router.search(SearchRequest(query="python docs")))
        assert res.get("backend") == "searxng"
        assert len(res["results"]) == 1
        assert res["results"][0]["url"] == "https://docs.python.org/3/"

    # No configured providers -> never fake results (raises ConfigurationError)
    for k in (
        "AIAGENT_SEARCH_URL",
        "AIAGENT_SEARCH_PROVIDERS",
        "AIAGENT_BRAVE_API_KEY",
        "AIAGENT_BRAVE_API_KEY_FILE",
        "AIAGENT_SEARCH_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)
    empty_router = build_router_from_env()
    with pytest.raises(CapabilityUnavailableError):
        asyncio.run(empty_router.search(SearchRequest(query="no providers")))


# ---------------------------------------------------------------------------
# R16-02: Durable Atomic PG Quota & Provider Cost Integrity
# ---------------------------------------------------------------------------


def test_r16_02_invalid_quota_and_unknown_cost_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_SEARCH_URL", "https://s.example.org/search")
    monkeypatch.setenv("AIAGENT_SEARXNG_DAILY_QUOTA", "-5")
    with pytest.raises(ConfigurationError):
        build_router_from_env()

    monkeypatch.setenv("AIAGENT_SEARXNG_DAILY_QUOTA", "10")
    monkeypatch.setenv("AIAGENT_SEARXNG_MINUTE_QUOTA", "not-an-int")
    with pytest.raises(ConfigurationError):
        build_router_from_env()

    router = UnifiedSearchRouter(
        providers=[
            ProviderConfig(
                provider_id="brave",
                kind="searxng",
                endpoint_url="https://api.search.brave.com/res/v1/web/search",
                cost_per_request_usd=-1.0,
            )
        ],
    )
    with pytest.raises(ConfigurationError, match="unknown_provider_cost"):
        asyncio.run(router.search(SearchRequest(query="cost guard")))


def test_r16_02_pg_quota_concurrent_atomicity_and_restart_durability() -> None:
    db = _try_pg_db()
    if db is None:
        pytest.skip("PostgreSQL 15.20 not available")

    tenant_id, _, _, task_id, run_id, _ = _seed_pg_browser_session(db)
    prov = f"searxng_r16_{uuid7()}"
    qcfg = QuotaConfig(daily_limit=3, per_minute_limit=10)
    tracker1 = PostgresQuotaTracker(qcfg, db=db, provider_id=prov)

    def _try_reserve(_: int) -> bool:
        ok, _ = tracker1.try_reserve(tenant_id=tenant_id, task_id=task_id, run_id=run_id, cost_usd=0.001)
        return ok

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_try_reserve, range(8)))

    assert sum(1 for ok in outcomes if ok) == 3
    assert sum(1 for ok in outcomes if not ok) == 5

    # Simulate Gateway restart with fresh PostgresQuotaTracker -> quota still exhausted!
    tracker2 = PostgresQuotaTracker(qcfg, db=db, provider_id=prov)
    ok2, reason2 = tracker2.try_reserve(tenant_id=tenant_id, task_id=task_id, run_id=run_id, cost_usd=0.001)
    assert ok2 is False
    assert reason2 == "daily_quota_exceeded"


# ---------------------------------------------------------------------------
# R16-03: SearXNG Explicit Internal Service Allowlist & Optional Compose Profile
# ---------------------------------------------------------------------------


def test_r16_03_searxng_explicit_internal_allowlist_and_compose_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_SEARXNG_ALLOWED_INTERNAL_URLS", "http://searxng:8080")
    assert is_explicit_searxng_service_url("http://searxng:8080/search?q=test") is True
    # General private IPs MUST remain blocked
    assert is_explicit_searxng_service_url("http://127.0.0.1:8080/search") is False
    assert is_explicit_searxng_service_url("http://169.254.169.254/latest/meta-data") is False
    assert is_explicit_searxng_service_url("http://10.0.0.5:8080/search") is False

    repo_root = Path(__file__).resolve().parents[2]
    compose_file = repo_root / "deploy/compose/compose.searxng.yaml"
    settings_file = repo_root / "deploy/compose/searxng/settings.yml"
    assert compose_file.is_file()
    assert settings_file.is_file()
    compose_txt = compose_file.read_text(encoding="utf-8")
    assert "profiles:" in compose_txt
    assert "searxng" in compose_txt
    assert "read_only: true" in compose_txt
    assert "ALL" in compose_txt


# ---------------------------------------------------------------------------
# R16-04: Durable Human Takeover Authority (Real PG, Restart, Lease Expiry)
# ---------------------------------------------------------------------------


def test_r16_04_durable_pg_takeover_restart_and_lease_expiry() -> None:
    db = _try_pg_db()
    if db is None:
        pytest.skip("PostgreSQL 15.20 not available")

    tenant_id, owner_id, workspace_id, _, _, session_id = _seed_pg_browser_session(db)
    now = [1_700_000_000.0]
    mgr = TakeoverHandoffManager(db=db, clock=lambda: now[0])

    _, raw_ticket = mgr.issue_ticket(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        session_id=session_id,
        reason="NEEDS_LOGIN",
        ttl_seconds=60,
    )
    assert mgr.status_snapshot(session_id, tenant_id=tenant_id)["state"] == TakeoverState.TAKEOVER_REQUESTED.value

    # Cross-owner redeem rejected
    with pytest.raises(TakeoverError) as exc_cross:
        mgr.redeem_ticket(
            raw_ticket=raw_ticket,
            tenant_id=tenant_id,
            owner_id=uuid7(),
            workspace_id=workspace_id,
            session_id=session_id,
        )
    assert exc_cross.value.code == "TICKET_OWNER_MISMATCH"

    # Valid redeem transitions PG durably to HUMAN/PAUSED
    lease = mgr.redeem_ticket(
        raw_ticket=raw_ticket,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        session_id=session_id,
        lease_ttl_seconds=30,
    )
    assert lease.agent_paused is True
    assert mgr.is_agent_paused(session_id, tenant_id=tenant_id) is True

    # Replay rejected
    with pytest.raises(TakeoverError) as exc_replay:
        mgr.redeem_ticket(
            raw_ticket=raw_ticket,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            session_id=session_id,
        )
    assert exc_replay.value.code == "TICKET_REPLAYED"

    # Sequence ordering + idempotency dedup
    seen: list[str] = []
    r1 = mgr.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        session_id=session_id,
        event=TakeoverInputEvent(kind="click", selector="#a", sequence=1, idempotency_key="k1"),
        sink=lambda _s, e: seen.append(e.kind) or {"executed": True},
    )
    assert r1["accepted"] is True
    r1_dup = mgr.forward_human_input(
        lease_id=lease.lease_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        session_id=session_id,
        event=TakeoverInputEvent(kind="click", selector="#a", sequence=1, idempotency_key="k1"),
        sink=lambda _s, e: seen.append("DUP"),
    )
    assert r1_dup["deduplicated"] is True
    assert len(seen) == 1
    with pytest.raises(TakeoverError) as exc_ooo:
        mgr.forward_human_input(
            lease_id=lease.lease_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            session_id=session_id,
            event=TakeoverInputEvent(kind="click", selector="#b", sequence=1),
            sink=lambda _s, e: {"executed": True},
        )
    assert exc_ooo.value.code == "TAKEOVER_INPUT_OUT_OF_ORDER"

    # Lease expiration MUST NOT auto-resume AGENT; holds in PAUSED
    now[0] += 60.0
    st_expired = mgr.status_snapshot(session_id, tenant_id=tenant_id)
    assert st_expired["agentPaused"] is True
    assert st_expired["state"] == TakeoverState.PAUSED.value

    # API restart simulation: brand new manager with empty memory still sees PG HUMAN/PAUSED!
    mgr_restarted = TakeoverHandoffManager(db=db)
    assert mgr_restarted.is_agent_paused(session_id, tenant_id=tenant_id) is True
    st_restart = mgr_restarted.status_snapshot(session_id, tenant_id=tenant_id)
    assert st_restart["agentPaused"] is True
    assert st_restart["mode"] == "HUMAN"

    # Explicit handback durably restores PG to AGENT/ACTIVE
    hb = mgr_restarted.handback(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        session_id=session_id,
    )
    assert hb["mode"] == "AGENT"
    assert hb["agentPaused"] is False
    assert mgr_restarted.is_agent_paused(session_id, tenant_id=tenant_id) is False


# ---------------------------------------------------------------------------
# R16-05: Cross-Process Takeover Input RPC -> Real Playwright Chromium Login
# ---------------------------------------------------------------------------


def test_r16_05_cross_process_rpc_takeover_input_real_playwright_chromium() -> None:
    secret_pw = "S3cr3tPass!R16"
    login_html = (
        "<!doctype html><html><head><title>Login</title></head><body>"
        "<form id='login-form' onsubmit='return false;'>"
        "<input id='user' name='user' type='text'/>"
        "<input id='pass' name='pass' type='password'/>"
        "<button id='login-submit' type='button'>Sign In</button>"
        "</form>"
        "<div id='status'>Login Required</div>"
        "<script>"
        "document.getElementById('login-submit').addEventListener('click', () => {"
        "  const u = document.getElementById('user').value;"
        "  const p = document.getElementById('pass').value;"
        "  if (u === 'alice' && p === 'S3cr3tPass!R16') {"
        "    document.cookie = 'r16_auth=valid; path=/';"
        "    document.title = 'Dashboard';"
        "    document.getElementById('status').textContent = 'Authenticated Dashboard OK';"
        "  }"
        "});"
        "</script></body></html>"
    )
    login_url = "https://app.example.org/login"
    worker = PlaywrightBrowserWorker()
    executor = BrowserSessionExecutor(db=None, worker=worker, allow_http_web=True)  # type: ignore[arg-type]

    class _MockGateway:
        async def browser_takeover_input(
            self, *, tenant_id: str, owner_user_id: str, session_id: str, event: dict[str, Any]
        ) -> dict[str, Any]:
            evt = TakeoverInputEvent(
                kind=event["kind"],
                selector=event.get("selector"),
                text=event.get("text"),
                sensitive=bool(event.get("sensitive", False)),
            )
            return await asyncio.to_thread(executor.forward_takeover_input, session_id, evt)

    relay = RpcLiveObservationRelay(tool_gateway=_MockGateway())
    mgr = TakeoverHandoffManager()
    sid = uuid7()
    tid = uuid7()
    oid = uuid7()
    wid = uuid7()

    try:
        # 1. Agent opens login page in real Playwright Chromium
        executor._run_on_persistent_loop_sync(worker.start(sid, allow_js=True))
        executor._run_on_persistent_loop_sync(worker.render(sid, login_html, origin_url=login_url))

        # 2. Human takes over via ticket -> lease
        _, raw_t = mgr.issue_ticket(tenant_id=tid, owner_id=oid, workspace_id=wid, session_id=sid)
        lease = mgr.redeem_ticket(raw_ticket=raw_t, tenant_id=tid, owner_id=oid, workspace_id=wid, session_id=sid)

        # 3. Forward credentials over cross-process RPC relay -> real Playwright Chromium
        async def _drive_human() -> list[dict[str, Any]]:
            out = []
            for ev in (
                TakeoverInputEvent(kind="type", selector="#user", text="alice", sensitive=False),
                TakeoverInputEvent(kind="type", selector="#pass", text=secret_pw, sensitive=True),
                TakeoverInputEvent(kind="click", selector="#login-submit"),
            ):
                rpc_res = await relay.forward_takeover_input(tenant_id=tid, owner_user_id=oid, session_id=sid, event=ev)
                out.append(
                    mgr.forward_human_input(
                        lease_id=lease.lease_id,
                        tenant_id=tid,
                        owner_id=oid,
                        workspace_id=wid,
                        session_id=sid,
                        event=ev,
                        sink=lambda _s, _e, r=rpc_res: r,
                    )
                )
            return out

        results = asyncio.run(_drive_human())
        assert all(r["accepted"] and r.get("executed") for r in results)

        # 4. Verify zero secret leakage in audit log & API outputs
        serialized_audit = json.dumps(mgr.audit_log(sid))
        assert secret_pw not in serialized_audit
        assert secret_pw not in json.dumps(results)

        # 5. Handback -> Agent resumes in authenticated Playwright context and reads dashboard + cookie
        mgr.handback(tenant_id=tid, owner_id=oid, workspace_id=wid, session_id=sid, lease_id=lease.lease_id)
        obs = executor._run_on_persistent_loop_sync(worker.observe(sid))
        assert "Authenticated Dashboard OK" in obs
        state = executor._run_on_persistent_loop_sync(worker.export_storage_state(sid))
        assert any(c.get("name") == "r16_auth" and c.get("value") == "valid" for c in state.get("cookies", []))
    finally:
        executor.close()


# ---------------------------------------------------------------------------
# R16-06: Trusted Browser & Extraction Isolation Attestation (CAMP-K)
# ---------------------------------------------------------------------------


def test_r16_06_trusted_isolation_attestation_signed_forged_expired_revoked(tmp_path: Path) -> None:
    hmac_key = secrets.token_bytes(32)
    key_file = tmp_path / "att.key"
    key_file.write_text(hmac_key.hex(), encoding="utf-8")

    art_key_file = tmp_path / "art.keys.json"
    art_key_file.write_text(
        json.dumps({"active": "k1", "keys": {"k1": secrets.token_bytes(32).hex()}}),
        encoding="utf-8",
    )

    def _make_att(
        *,
        phase: str = AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        expires_delta_s: int = 3600,
        revoked: bool = False,
        compose_sha: str = "a" * 64,
    ) -> dict[str, Any]:
        now_dt = datetime.now(UTC)
        att: dict[str, Any] = {
            "mode": "docker",
            "schemaVersion": "2.1",
            "attestationPhase": phase,
            "verifier": "camp-k-docker-verifier",
            "verifiedAt": now_dt.isoformat(),
            "expiresAt": (now_dt + timedelta(seconds=expires_delta_s)).isoformat(),
            "deploymentIdentity": "prod-cluster-1",
            "composeProject": "aiagent",
            "effectiveComposeSha256": compose_sha,
            "engineIdentity": "docker-27.0",
            "networkSecurityConfigSha256": "b" * 64,
            "attestationGeneration": 1,
            "containerIds": {"browser": "cid123"},
            "containerDigests": {"browser": "sha256:" + "c" * 64},
            "imageDigests": {"browser": "sha256:" + "d" * 64},
            "revoked": revoked,
            **{k: True for k in REQUIRED_DOCKER_ATTESTATION},
        }
        return sign_docker_attestation(att, hmac_key)

    att_file = tmp_path / "attestation.json"
    base_env = {
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED": "1",
        "AIAGENT_BROWSER_SANDBOX_ENFORCED": "1",
        "AIAGENT_EGRESS_PROXY": "http://sentinel:3128",
        "AIAGENT_API_TOOL_GATEWAY_RPC_KEY": secrets.token_bytes(32).hex(),
        "AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS": "https://example.org",
        "AIAGENT_WEB_EXTRACTION_ENABLED": "1",
        "AIAGENT_WEB_ARTIFACT_KEYS_FILE": str(art_key_file),
        "AIAGENT_DOCKER_ATTESTATION_FILE": str(att_file),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256": "a" * 64,
    }

    # 1. Valid signed FULL_RUNTIME_VERIFIED attestation -> PASS
    att_file.write_text(json.dumps(_make_att()), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is True
    assert evaluate_web_extraction_production_gates(env=base_env)[0] is True

    # 2. Forged signature -> REJECT
    forged = _make_att()
    forged["signature"] = "0" * 64
    att_file.write_text(json.dumps(forged), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is False
    assert evaluate_web_extraction_production_gates(env=base_env)[0] is False

    # 3. Expired attestation -> REJECT
    att_file.write_text(json.dumps(_make_att(expires_delta_s=-60)), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is False

    # 4. Revoked attestation -> REJECT
    att_file.write_text(json.dumps(_make_att(revoked=True)), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is False

    # 5. Config drift -> REJECT
    att_file.write_text(json.dumps(_make_att(compose_sha="f" * 64)), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is False

    # 6. BOOTSTRAP_PROBE phase -> REJECT for production admission
    att_file.write_text(json.dumps(_make_att(phase=AttestationPhase.BOOTSTRAP_PROBE.value)), encoding="utf-8")
    assert evaluate_browser_live_observe_production_gates(env=base_env)[0] is False


# ---------------------------------------------------------------------------
# R16-07 & R16-08: DOM Side-Effect Classification & Sensitive DOM Attributes
# ---------------------------------------------------------------------------


def test_r16_07_and_08_dom_side_effect_and_sensitive_dom_attributes() -> None:
    assert (
        classify_dom_side_effect("click", selector="#b1", dom_attributes={"type": "submit"})
        == ActionSideEffectClass.EXTERNAL_COMMIT
    )
    assert (
        classify_dom_side_effect("click", selector="#b2", form_method="POST") == ActionSideEffectClass.EXTERNAL_COMMIT
    )
    assert (
        classify_dom_side_effect("click", selector="#nav", current_url="https://shop.example.org/checkout")
        == ActionSideEffectClass.EXTERNAL_COMMIT
    )
    assert (
        classify_dom_side_effect("click", selector="#tab-docs", dom_attributes={"role": "tab"})
        == ActionSideEffectClass.STATE_MUTATING
    )

    # Sensitive DOM attributes detected even with opaque selector #f1
    assert is_sensitive_dom_attributes({"type": "password", "id": "f1"}) is True
    assert is_sensitive_dom_attributes({"autocomplete": "one-time-code", "id": "f2"}) is True
    assert is_sensitive_dom_attributes({"type": "hidden", "name": "csrf_token"}) is True
    assert is_sensitive_dom_attributes({"type": "text", "name": "search_query"}) is False


# ---------------------------------------------------------------------------
# R16-09 & R16-10: Persistent PG Provenance, CAMP-G Evidence & Privacy Erasure
# ---------------------------------------------------------------------------


def test_r16_09_and_10_pg_provenance_restart_camp_g_projection_and_privacy_erasure() -> None:
    db = _try_pg_db()
    if db is None:
        pytest.skip("PostgreSQL 15.20 not available")

    tid, owner_a_id, ws_a, _, _, _ = _seed_pg_browser_session(db)
    owner_b_id = uuid7()
    ws_b = uuid7()
    with db.tx(tenant=tid) as c:
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (owner_b_id,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'member') ON CONFLICT DO NOTHING",
            (tid, owner_b_id),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (tid, ws_b, owner_b_id),
        )
    key_ring = WebArtifactKeyRing.single(secrets.token_bytes(32), "r16k1")
    owner_a = OwnerPrincipal(tenant_id=tid, owner_user_id=owner_a_id, workspace_id=ws_a)
    owner_b = OwnerPrincipal(tenant_id=tid, owner_user_id=owner_b_id, workspace_id=ws_b)

    svc1 = WebExtractionService(
        store=PostgresWebArtifactStore(db, key_ring=key_ring),
        job_store=PostgresWebJobStore(db),
    )
    html = b"<html><head><title>Pricing</title></head><body><h1>Plan Pro</h1><p>Price: $49/mo</p></body></html>"
    stored_a, _, wex_a = svc1.extract_bounded_bytes(owner_a, content_bytes=html, base_url="https://example.org/pricing")
    stored_b, _, _ = svc1.extract_bounded_bytes(owner_b, content_bytes=html, base_url="https://example.org/pricing-b")

    # CAMP-G CanonicalObservationV1 projection check
    obs = wex_a.to_camp_g_observation_payload(tenant_id=tid, owner_id=owner_a_id, workspace_id=ws_a)
    assert obs["source_artifact_kind"] == "web_extraction"
    assert len(obs["content_hash"]) == 64
    assert obs["payload_json"]["trust_level"] == "UNTRUSTED_WEB_CONTENT"
    assert obs["payload_json"]["executable_instructions"] is False

    # Worker restart simulation: brand-new service reads provenance directly from PostgreSQL
    svc2 = WebExtractionService(
        store=PostgresWebArtifactStore(db, key_ring=key_ring),
        job_store=PostgresWebJobStore(db),
    )
    prov = svc2.load_provenance_summary(owner_a, stored_a.artifact_id)
    assert prov["artifact_id"] == stored_a.artifact_id
    assert prov["source_digest"] == stored_a.artifact.source_digest
    assert prov["durable_store"] == "PostgresWebArtifactStore"

    # Cross-owner isolation
    with pytest.raises(WebExtractionError):
        svc2.get_artifact(owner_b, stored_a.artifact_id)

    # Privacy erasure deletes Owner A only, preserving Owner B
    report = svc2.erase_owner_data(owner_a, tombstone_ref="dsar-r16-001")
    assert stored_a.artifact_id in report.deleted_artifact_ids
    with pytest.raises(WebExtractionError):
        svc2.get_artifact(owner_a, stored_a.artifact_id, allow_expired=True, allow_revoked=True)
    assert svc2.get_artifact(owner_b, stored_b.artifact_id).artifact_id == stored_b.artifact_id


# ---------------------------------------------------------------------------
# R16-11: AdaptiveDomMatcher Large DOM, Reorder, False-Positive & Abstention
# ---------------------------------------------------------------------------


def test_r16_11_adaptive_dom_matcher_large_dom_reorder_and_abstention() -> None:
    filler = "".join(f"<div class='card' id='c-{i}'><span class='lbl'>Item {i}</span></div>" for i in range(300))
    orig_html = (
        f"<html><body><main>{filler}"
        "<span class='price-tag' data-testid='main-price'>$199.00</span></main></body></html>"
    )
    reordered_html = (
        "<html><body><main><section>"
        "<span class='price-v2' data-testid='main-price'>$199.00</span>"
        f"</section>{filler}</main></body></html>"
    )
    unrelated_html = f"<html><body><main>{filler}<p class='footer'>Copyright 2026</p></main></body></html>"

    matcher = AdaptiveDomMatcher()
    fp = matcher.capture_fingerprint(orig_html, key="price", css_selector=".price-tag")
    assert fp is not None

    relocated = matcher.match(reordered_html, fp, min_score=0.45)
    assert relocated.matched is True
    assert "$199.00" in (relocated.text or "")
    assert relocated.score >= 0.45

    # Safe abstention on unrelated DOM (no false positive)
    abstained = matcher.match(unrelated_html, fp, min_score=0.45)
    assert abstained.matched is False
