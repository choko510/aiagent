"""D3, D6 & R1 Optimization, Production Wiring, On-Demand Browser, Lazy Memory & Benchmark Tests."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_browser.contracts import BrowserError
from aiagent_browser.lifecycle_manager import BrowserCapacityError, OnDemandBrowserManager
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_context.models import Scope
from aiagent_core import resources
from aiagent_memory.feedback_learning import FeedbackScope
from aiagent_memory.lazy_runtime import BoundedMemoryCache, ExtractionDeduplicator, LazyResource
from aiagent_memory.managed_mem0 import (
    HybridMemoryRetriever,
    ManagedMem0Extractor,
    MemoryPolicyMode,
    RetrievalItem,
    extract_from_conversation_via_gateway,
)
from aiagent_memory.mem0_adapter import InMemorySemanticVectorStore, Mem0SemanticAdapter
from aiagent_memory.retrieval import MemoryRecord
from aiagent_sandbox.docker_lifecycle import SandboxAdmissionError, SandboxLifecycleManager

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_tool_module(name: str, rel_path: str) -> Any:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_canonical_docker_first_resource_profile_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    for alias, canonical in (
        ("core-2g", "development-core-2g"),
        ("standard-4g", "development-4g"),
        ("expanded-8g", "standard-8g"),
    ):
        monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", alias)
        assert resources.active_resource_profile_name() == canonical
        assert resources.db_pool_max_size("api") == resources.RESOURCE_PROFILES[canonical].db_pools["api"]


def test_on_demand_browser_manager_isolation_takeover_protection_and_idle_zero() -> None:
    launched: list[str] = []
    terminated: list[str] = []
    mgr = OnDemandBrowserManager(
        max_sessions=2,
        idle_timeout_s=60.0,
        launcher=lambda sid, _t, _u, _k: (launched.append(sid), 1000 + len(launched))[1],
        terminator=lambda h: terminated.append(h.session_id),
    )
    assert mgr.status()["idleZeroChromium"] is True

    h1 = mgr.acquire(session_id="s1", tenant_id="t1", user_id="u1", task_id="k1", now=100.0)
    h1_again = mgr.acquire(session_id="s1", tenant_id="t1", user_id="u1", task_id="k1", now=110.0)
    assert h1 is h1_again
    assert len(launched) == 1

    # Cross-tenant reuse denied
    with pytest.raises(PermissionError, match="cross-tenant"):
        mgr.acquire(session_id="s1", tenant_id="t2", user_id="u2", task_id="k2", now=120.0)

    # Second session succeeds; third fails closed with capacity error
    mgr.acquire(session_id="s2", tenant_id="t2", user_id="u2", task_id="k2", now=100.0)
    with pytest.raises(BrowserCapacityError):
        mgr.acquire(session_id="s3", tenant_id="t3", user_id="u3", task_id="k3", now=100.0)

    # Protect s1 with Human Takeover; idle reaper closes s2 only
    mgr.set_human_takeover("s1", True, now=110.0)
    reaped = mgr.reap_idle(now=250.0)
    assert reaped == ["s2"]
    assert terminated == ["s2"]
    assert mgr.status()["activeChromiumSessions"] == 1

    # End takeover -> idle reaper closes s1 -> returns to 0 Chromium at idle
    mgr.set_human_takeover("s1", False, now=250.0)
    reaped2 = mgr.reap_idle(now=400.0)
    assert reaped2 == ["s1"]
    assert mgr.status()["idleZeroChromium"] is True


def test_browser_worker_on_demand_wiring_idle_reap_and_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_BROWSER_IDLE_TIMEOUT_S", "45")
    monkeypatch.setenv("AIAGENT_BROWSER_MAX_SESSIONS", "2")

    class _FakePage:
        def __init__(self) -> None:
            self.url = "about:blank"
            self._closed = False

        def is_closed(self) -> bool:
            return self._closed

        async def close(self) -> None:
            self._closed = True

    class _FakeContext:
        def __init__(self) -> None:
            self.closed = False
            self.routes: list[str] = []

        async def route(self, pattern: str, _handler: Any) -> None:
            self.routes.append(pattern)

        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            self.closed = True

    class _FakeBrowser:
        def __init__(self) -> None:
            self.connected = True
            self.contexts: list[_FakeContext] = []

        def is_connected(self) -> bool:
            return self.connected

        async def new_context(self, **_kwargs: Any) -> _FakeContext:
            ctx = _FakeContext()
            self.contexts.append(ctx)
            return ctx

        async def close(self) -> None:
            self.connected = False

    launches = 0

    async def _run() -> None:
        nonlocal launches
        worker = PlaywrightBrowserWorker()
        init_status = worker.lifecycle_status()
        assert init_status["idleZeroChromium"] is True
        assert init_status["browserProcessRunning"] is False
        assert init_status["idleTimeoutSeconds"] == 45.0
        assert init_status["maxSessions"] == 2

        async def _fake_browser_or_start() -> Any:
            nonlocal launches
            if worker._browser is not None and worker._browser.is_connected():
                return worker._browser
            launches += 1
            worker._browser = _FakeBrowser()  # type: ignore[assignment]
            return worker._browser

        monkeypatch.setattr(worker, "_browser_or_start", _fake_browser_or_start)

        # Lazy launch on first start()
        await worker.start("sess-1", tenant_id="t1", user_id="u1", task_id="k1")
        assert launches == 1
        assert worker.lifecycle_status()["browserProcessRunning"] is True
        assert worker.lifecycle_status()["activeChromiumSessions"] == 1

        # Second session allowed; third fails closed with BROWSER_CAPACITY_EXCEEDED
        await worker.start("sess-2", tenant_id="t2", user_id="u2", task_id="k2")
        with pytest.raises(BrowserError) as exc_info:
            await worker.start("sess-3", tenant_id="t3", user_id="u3", task_id="k3")
        assert exc_info.value.code == "BROWSER_CAPACITY_EXCEEDED"

        # Protect sess-1 with Human Takeover -> idle reap closes only sess-2
        worker.set_human_takeover("sess-1", True, now=100.0)
        worker._lifecycle.touch("sess-2", now=100.0)
        reaped = await worker.reap_idle_sessions(now=200.0)
        assert reaped == ["sess-2"]
        assert worker.lifecycle_status()["activeChromiumSessions"] == 1
        assert worker.lifecycle_status()["browserProcessRunning"] is True

        # End takeover, then reap sess-1 -> Chromium shuts down automatically
        worker.set_human_takeover("sess-1", False, now=200.0)
        reaped2 = await worker.reap_idle_sessions(now=300.0)
        assert reaped2 == ["sess-1"]
        end_status = worker.lifecycle_status()
        assert end_status["idleZeroChromium"] is True
        assert end_status["browserProcessRunning"] is False

    asyncio.run(_run())


def test_lazy_memory_cache_and_extraction_dedup() -> None:
    calls = 0

    def load() -> str:
        nonlocal calls
        calls += 1
        return "embedder-instance"

    lazy = LazyResource(load)
    assert not lazy.is_loaded and calls == 0
    assert lazy.get() == "embedder-instance"
    assert lazy.get() == "embedder-instance"
    assert lazy.is_loaded and calls == 1

    cache = BoundedMemoryCache(max_entries=2, ttl_seconds=30.0)
    cache.put("t1", "q1", ["a"], now=10.0)
    cache.put("t1", "q2", ["b"], now=10.0)
    cache.put("t2", "q3", ["c"], now=10.0)  # evicts t1/q1
    assert cache.get("t1", "q1", now=15.0) is None
    assert cache.get("t1", "q2", now=15.0) == ["b"]
    # TTL expiration
    assert cache.get("t1", "q2", now=45.0) is None
    assert cache.invalidate_tenant("t2") == 1
    assert cache.get("t2", "q3", now=15.0) is None

    dedup = ExtractionDeduplicator(max_digests=4, window_seconds=60.0)
    assert dedup.should_extract("t1", "c1", "   ", now=10.0) is False
    assert dedup.should_extract("t1", "c1", "user prefers dark mode", now=10.0) is True
    assert dedup.should_extract("t1", "c1", "user prefers dark mode", now=30.0) is False
    # After dedup window elapses, re-extraction is allowed
    assert dedup.should_extract("t1", "c1", "user prefers dark mode", now=75.0) is True


def test_mem0_adapter_lazy_init_bounded_cache_and_invalidation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")

    class _CountingEmbedder:
        model_version = "test-embed-v1"
        dimensions = 4

        def __init__(self) -> None:
            self.calls = 0

        def embed(
            self,
            text: str,
            *,
            purpose: Any,
            tenant_id: str,
            owner_id: str,
            task_id: str,
            deadline_ms: int = 1500,
        ) -> tuple[float, ...]:
            del purpose, tenant_id, owner_id, task_id, deadline_ms
            self.calls += 1
            base = float(len(text) % 7 + 1)
            return (base, 1.0, 0.5, 0.25)

    embedder = _CountingEmbedder()
    store = InMemorySemanticVectorStore()
    adapter = Mem0SemanticAdapter(embedder, store, min_score=0.1, cache_max_entries=16, cache_ttl_seconds=60.0)

    # Genuinely deferred before first read/write
    assert adapter.runtime_stats()["vectorStoreBridgeLoaded"] is False

    now = datetime.now(UTC)
    rec = MemoryRecord(
        ref="mem-1",
        tenant_id="tenant-a",
        owner_id="user-1",
        scope_task_id="task-1",
        revision=1,
        text="prefer concise responses",
        source_refs=("task-1",),
        observed_at=now.isoformat(),
        expires_at=(now + timedelta(days=7)).isoformat(),
        status="active",
    )
    adapter.index_record(rec, task_id="task-1", source_epoch=1)
    assert adapter.runtime_stats()["vectorStoreBridgeLoaded"] is True
    assert embedder.calls == 1

    scope = Scope(tenant_id="tenant-a", owner_id="user-1", task_id="task-1", run_id="run-1")
    first = adapter.search_candidates(scope, "concise responses")
    assert len(first) == 1
    assert embedder.calls == 2

    # Second identical search hits BoundedMemoryCache (0 additional embedder calls)
    second = adapter.search_candidates(scope, "concise responses")
    assert second == first
    assert embedder.calls == 2
    assert adapter.runtime_stats()["retrievalCache"]["hits"] == 1

    # Delete invalidates tenant cache so deleted/tombstoned memory is NEVER served stale
    adapter.delete_record(tenant_id="tenant-a", memory_id="mem-1")
    after_delete = adapter.search_candidates(scope, "concise responses")
    assert after_delete == ()
    assert embedder.calls == 3


def test_managed_mem0_extraction_dedup_and_hybrid_cache_wiring() -> None:
    extractor = ManagedMem0Extractor(mode=MemoryPolicyMode.EXTRACT_CANDIDATES, dedup_window_seconds=120.0)
    gateway_calls = 0

    def _fake_gateway(_sys_prompt: str, user_text: str) -> str:
        nonlocal gateway_calls
        gateway_calls += 1
        return json.dumps({"facts": [f"fact:{user_text}"]})

    # First extraction calls gateway
    c1 = extract_from_conversation_via_gateway(
        extractor=extractor,
        conversation_text="User prefers concise Japanese summaries",
        model_gateway_complete=_fake_gateway,
        tenant_id="t1",
        owner_user_id="u1",
        workspace_id="w1",
        scope=FeedbackScope.USER,
        scope_id="conv-1",
        source_ref="task-1",
        source_revision=1,
        server_verified_consent=True,
        server_verified_trusted_source=True,
        existing_entries={},
        now=100.0,
    )
    assert len(c1) == 1
    assert gateway_calls == 1

    # Identical turn within dedup window skips LLM call completely
    c2 = extract_from_conversation_via_gateway(
        extractor=extractor,
        conversation_text="User prefers concise Japanese summaries",
        model_gateway_complete=_fake_gateway,
        tenant_id="t1",
        owner_user_id="u1",
        workspace_id="w1",
        scope=FeedbackScope.USER,
        scope_id="conv-1",
        source_ref="task-2",
        source_revision=2,
        server_verified_consent=True,
        server_verified_trusted_source=True,
        existing_entries={},
        now=150.0,
    )
    assert c2 == []
    assert gateway_calls == 1
    assert extractor.dedup_stats()["skippedDuplicates"] == 1

    # Distinct update is NOT dropped
    c3 = extract_from_conversation_via_gateway(
        extractor=extractor,
        conversation_text="User switched to English technical summaries",
        model_gateway_complete=_fake_gateway,
        tenant_id="t1",
        owner_user_id="u1",
        workspace_id="w1",
        scope=FeedbackScope.USER,
        scope_id="conv-1",
        source_ref="task-3",
        source_revision=3,
        server_verified_consent=True,
        server_verified_trusted_source=True,
        existing_entries={},
        now=160.0,
    )
    assert len(c3) == 1
    assert gateway_calls == 2

    # HybridMemoryRetriever caches per tenant and never serves revoked items stale
    from aiagent_memory.feedback_learning import FeedbackIntent

    retriever = HybridMemoryRetriever(cache_max_entries=16, cache_ttl_seconds=60.0)
    active_item = RetrievalItem(
        entry_id="e1",
        key="summary_lang",
        value="Japanese concise",
        scope=FeedbackScope.USER,
        intent=FeedbackIntent.PREFERENCE,
        version=1,
        score=0.0,
        explicit_preference=True,
        active=True,
        revoked=False,
    )
    r1, _ = retriever.retrieve(query="Japanese summary", canonical_items=[active_item], tenant_id="t1")
    r2, _ = retriever.retrieve(query="Japanese summary", canonical_items=[active_item], tenant_id="t1")
    assert len(r1) == 1 and r1 == r2
    assert retriever.cache_stats()["hits"] == 1

    revoked_item = RetrievalItem(
        entry_id="e1",
        key="summary_lang",
        value="Japanese concise",
        scope=FeedbackScope.USER,
        intent=FeedbackIntent.PREFERENCE,
        version=2,
        score=0.0,
        explicit_preference=True,
        active=False,
        revoked=True,
    )
    r3, _ = retriever.retrieve(query="Japanese summary", canonical_items=[revoked_item], tenant_id="t1")
    assert r3 == []


def test_sandbox_lifecycle_manager_env_lease_and_expired_reap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_SANDBOX_MAX_CONCURRENCY", "1")
    monkeypatch.setenv("AIAGENT_SANDBOX_ORPHAN_TTL_S", "120")

    mgr = SandboxLifecycleManager.from_env(tmp_path / "cells")
    assert mgr.max_concurrency == 1
    assert mgr.orphan_ttl_seconds == 120.0

    with mgr.execution_lease(
        execution_id="exec-1", tenant_id="t1", task_id="k1", wall_seconds=10.0, now=100.0
    ) as active:
        (active.workspace / ".tmp").mkdir(exist_ok=True)
        (active.workspace / ".tmp" / "scratch.txt").write_text("x", encoding="utf-8")
        assert mgr.stats_snapshot()["activeExecutions"] == 1
        with pytest.raises(SandboxAdmissionError) as exc_info:
            mgr.admit(execution_id="exec-2", tenant_id="t1", task_id="k2", wall_seconds=10.0, now=101.0)
        assert exc_info.value.code == "SANDBOX_BUSY"

    assert mgr.stats_snapshot()["idle"] is True
    assert not (tmp_path / "cells" / "t1" / "k1" / ".tmp").exists()

    # Leaked slot past deadline is reclaimed cleanly
    mgr.admit(execution_id="exec-leak", tenant_id="t1", task_id="k3", wall_seconds=5.0, now=200.0)
    reaped = mgr.reap_expired_executions(now=210.0)
    assert reaped == ["exec-leak"]
    assert mgr.stats_snapshot()["totalExpiredReaped"] == 1
    assert mgr.stats_snapshot()["idle"] is True


def test_in_process_microbenchmark_classification_and_no_fabricated_llm_fields() -> None:
    soak_mod = _load_tool_module("docker_soak_bench", "backend/tools/docker_soak_bench.py")
    report = soak_mod.run_benchmark(profile="core-2g", mode="smoke", burst_tasks=5)
    assert report["benchmarkKind"] == "in_process_microbenchmark"
    assert report["scope"] == "in_process_python_components_only"
    assert "idleLlmCalls" not in report["idle"]
    assert "idleLlmTokens" not in report["idle"]


def test_docker_compose_bench_parsers_and_zero_fabrication_invariants() -> None:
    bench = _load_tool_module("docker_compose_bench", "backend/tools/docker_compose_bench.py")

    assert bench.parse_human_bytes("128.5MiB") == int(round(128.5 * 1024 * 1024))
    assert bench.parse_human_bytes("2GB") == 2_000_000_000
    assert bench.parse_human_bytes("0B") == 0
    assert bench.parse_human_bytes("--") is None

    stat_line = json.dumps(
        {
            "ID": "abc123",
            "Name": "aiagent-bench-api-1",
            "CPUPerc": "3.45%",
            "MemUsage": "142.5MiB / 512MiB",
            "MemPerc": "27.83%",
            "NetIO": "12.4kB / 8.1kB",
            "BlockIO": "4.0MB / 1.5MB",
            "PIDs": "14",
        }
    )
    parsed_stat = bench.parse_docker_stats_line(stat_line)
    assert parsed_stat is not None
    assert parsed_stat["name"] == "aiagent-bench-api-1"
    assert parsed_stat["cpuPercent"] == 3.45
    assert parsed_stat["memUsedBytes"] == int(round(142.5 * 1024 * 1024))
    assert parsed_stat["memLimitBytes"] == 512 * 1024 * 1024
    assert parsed_stat["pids"] == 14

    cg = bench.parse_cgroup_memory_metrics("104857600\n", "125829120\n", "max\n")
    assert cg == {
        "memoryCurrentBytes": 104857600,
        "memoryPeakBytes": 125829120,
        "memoryMaxBytes": "unlimited",
    }
    assert bench.parse_cgroup_memory_metrics(None, "", None) == {
        "memoryCurrentBytes": None,
        "memoryPeakBytes": None,
        "memoryMaxBytes": None,
    }

    proc = bench.parse_proc_rss_pss("Rss: 20480 kB\nPss: 15360 kB\n", "VmRSS:\t20480 kB\n")
    assert proc == {"rssBytes": 20480 * 1024, "pssBytes": 15360 * 1024}
    assert bench.parse_proc_rss_pss(None, "VmRSS: 4096 kB\n") == {"rssBytes": 4096 * 1024, "pssBytes": None}

    pg = bench.parse_pg_stat_database_row("4|120|1|9800|15|4500\n")
    assert pg == {
        "activeConnections": 4,
        "xactCommit": 120,
        "xactRollback": 1,
        "tupFetched": 9800,
        "blksRead": 15,
        "blksHit": 4500,
    }

    # Zero-fabrication invariants for LLM usage, daemon RSS, and pgrep
    assert bench.parse_llm_usage_row("0|0|0\n", source="postgres.agent.model_usage_attempts") == {
        "source": "postgres.agent.model_usage_attempts",
        "executedCalls": 0,
        "inputTokens": 0,
        "outputTokens": 0,
        "totalTokens": 0,
    }
    unavail_llm = bench.parse_llm_usage_row(None, source="postgres.agent.model_usage_attempts")
    assert unavail_llm["executedCalls"] == bench.UNAVAILABLE
    assert unavail_llm["totalTokens"] == bench.UNAVAILABLE

    assert bench.parse_daemon_rss_kb("102400\n") == 102400 * 1024
    assert bench.parse_daemon_rss_kb("") == bench.UNAVAILABLE
    assert bench.parse_daemon_rss_kb(None) == bench.UNAVAILABLE

    assert bench.parse_pgrep_count("3\n", 0) == 3
    assert bench.parse_pgrep_count("", 1) == 0
    assert bench.parse_pgrep_count("", 127) == bench.UNAVAILABLE

    insp = bench.parse_docker_inspect_containers(
        json.dumps(
            [
                {
                    "Name": "/aiagent-bench-api-1",
                    "RestartCount": 0,
                    "State": {"Status": "running", "OOMKilled": False, "ExitCode": 0},
                    "Config": {
                        "Image": "aiagent-api:latest",
                        "Labels": {"com.docker.compose.service": "api"},
                    },
                }
            ]
        )
    )
    assert insp[0]["oomKilled"] is False
    assert insp[0]["service"] == "api"

    imgs = bench.parse_docker_image_inspect(
        json.dumps([{"Id": "sha256:123", "RepoTags": ["aiagent-api:latest"], "Size": 250_000_000}])
    )
    assert imgs[0]["sizeBytes"] == 250_000_000

    df_rows = bench.parse_docker_system_df(
        json.dumps({"Type": "Images", "TotalCount": "5", "Active": "5", "Size": "1.2GB", "Reclaimable": "0B"})
    )
    assert df_rows[0]["sizeBytes"] == 1_200_000_000

    report = bench.aggregate_profile_report(
        profile="core-2g",
        project="aiagent-bench",
        compose_files=["deploy/compose/compose.yaml", "deploy/compose/compose.core-2g.yaml"],
        startup_readyz_seconds=12.34,
        idle_baseline={"totalContainerMemUsedBytes": 600_000_000},
        active_workload={"totalContainerMemUsedBytes": 720_000_000},
        post_idle_reclaim={"totalContainerMemUsedBytes": 610_000_000},
        postgres_delta={"xactCommit": 42},
        llm_usage=unavail_llm,
        docker_daemon_rss_bytes=bench.UNAVAILABLE,
        disk_usage=df_rows,
        images=imgs,
        containers=insp,
    )
    assert report["benchmarkKind"] == "docker_compose_fullstack"
    assert report["dockerDaemonMemoryBytes"] == bench.UNAVAILABLE
    assert report["reliabilitySummary"] == {"anyOomKilled": False, "totalRestartCount": 0, "containerCount": 1}


class _ComposeLoader(yaml.SafeLoader):
    pass


_ComposeLoader.add_constructor("!reset", lambda loader, node: loader.construct_sequence(node))
_ComposeLoader.add_constructor("!override", lambda loader, node: loader.construct_sequence(node))


def test_production_compose_and_overlays_preserve_security_and_features() -> None:
    compose = yaml.load(
        (REPO_ROOT / "deploy" / "compose" / "compose.yaml").read_text(encoding="utf-8"),
        Loader=_ComposeLoader,
    )
    services = compose["services"]
    # Docker-first production includes cell on sandbox-rpc, uses pgvector, and has zero dev fakes
    assert "cell" in services
    assert "receiver" not in services
    assert "pgvector/pgvector:pg16" in str(services["postgres"]["image"])
    assert services["cell"]["networks"] == ["sandbox-rpc"]
    assert compose["networks"]["sandbox-rpc"]["internal"] is True
    assert compose["networks"]["db"]["internal"] is True
    assert compose["networks"]["rpc"]["internal"] is True
    # No seccomp=unconfined anywhere in production compose
    for svc_name, svc_cfg in services.items():
        assert svc_cfg.get("privileged") is not True, svc_name
        for opt in svc_cfg.get("security_opt", []):
            assert "seccomp=unconfined" not in str(opt), svc_name
        for vol in svc_cfg.get("volumes", []):
            assert "docker.sock" not in str(vol), svc_name

    # Core 2GB overlay must NOT disable Mem0, Browser Observe, Watch, or Event Ingestion
    core_2g = (REPO_ROOT / "deploy" / "compose" / "compose.core-2g.yaml").read_text(encoding="utf-8")
    assert 'AIAGENT_MEMORY_SEMANTIC_ENABLED: "0"' not in core_2g
    assert 'AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED: "0"' not in core_2g
    assert 'AIAGENT_WATCH_AUTO_DISPATCH_ENABLED: "0"' not in core_2g
    assert 'AIAGENT_EVENT_INGESTION_AUTO_WORKER: "0"' not in core_2g


# ---------------------------------------------------------------------------
# R3-04 & R3-05: Negative Controls, Peak Separation, Latency Categories,
# Mock Provider tool_use SSE, Sweep-Line Concurrency, & Dynamic Schema Discovery
# ---------------------------------------------------------------------------


def _make_passing_mixed_report(bench: Any) -> dict[str, Any]:
    return bench.aggregate_profile_report(
        profile="core-2g",
        project="aiagent-bench-r3",
        compose_files=["deploy/compose/compose.yaml", "deploy/compose/compose.core-2g.yaml"],
        startup_readyz_seconds=8.5,
        idle_baseline={"totalContainerMemUsedBytes": 500_000_000},
        active_workload={"totalContainerMemUsedBytes": 700_000_000},
        post_idle_reclaim={"processCounts": {"chromiumInCell": 0}},
        postgres_delta={"xactCommit": 120},
        llm_usage={"executedCalls": 6, "inputTokens": 240, "outputTokens": 96, "totalTokens": 336},
        docker_daemon_rss_bytes=bench.UNAVAILABLE,
        disk_usage=[],
        images=[],
        containers=[{"name": "aiagent-api-1", "service": "api", "oomKilled": False, "restartCount": 0, "exitCode": 0}],
        benchmark_classification=bench.BenchmarkClass.MIXED_WORKLOAD_SOAK,
        executed_classifications=[
            bench.BenchmarkClass.IDLE_STACK_BENCHMARK,
            bench.BenchmarkClass.AGENT_WORKLOAD_BENCHMARK,
            bench.BenchmarkClass.MEMORY_WORKLOAD_BENCHMARK,
            bench.BenchmarkClass.SANDBOX_WORKLOAD_BENCHMARK,
            bench.BenchmarkClass.BROWSER_WORKLOAD_BENCHMARK,
            bench.BenchmarkClass.CONCURRENT_WORKLOAD_BENCHMARK,
            bench.BenchmarkClass.HTTP_READ_BENCHMARK,
            bench.BenchmarkClass.MIXED_WORKLOAD_SOAK,
        ],
        workload_mode="mixed",
        workload_phases={
            "agentMemory": {
                "classification": bench.AGENT_EXECUTION_BENCHMARK,
                "memoryClassification": bench.MEMORY_API_BENCHMARK,
                "status": bench.PhaseStatus.PASS.value,
                "runState": "SUCCEEDED",
                "leaseEpoch": 1,
                "completedModelAttempts": 2,
                "confirmedSandboxExecAttempts": 1,
                "agentExecutionVerified": True,
                "tombstoneLogVerified": True,
            },
            "sandbox": {"status": bench.PhaseStatus.PASS.value},
            "browser": {"status": bench.PhaseStatus.PASS.value, "cgroupEnforced": True},
            "concurrent": {
                "classification": bench.CONCURRENT_AGENT_BENCHMARK,
                "status": bench.PhaseStatus.PASS.value,
                "maxSimultaneousRunning": 2,
                "succeededCount": 4,
                "failedCount": 0,
                "cancelledCount": 0,
                "nonTerminalCount": 0,
            },
            "httpRead": {"status": bench.PhaseStatus.PASS.value, "requestsSent": 12},
        },
        task_success_rate=1.0,
        latency_ms=bench.compute_latency_percentiles([12.0, 25.0]),
        latency_by_category_ms=bench.build_latency_by_category(
            {
                "httpAdmissionMs": [15.0, 20.0],
                "httpReadMs": [5.0, 8.0],
                "queueWaitMs": [45.0, 80.0],
                "agentExecutionMs": [420.0],
                "toolExecutionMs": [110.0],
                "sandboxRpcMs": [130.0],
                "browserDebugMs": [950.0],
                "endToEndTaskMs": [650.0],
            }
        ),
        provider_mode=bench.PROVIDER_MODE_FIXTURE,
        live_external_provider_verified=False,
    )


def test_r3_04_benchmark_gate_positive_and_negative_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bench = _load_tool_module("docker_compose_bench_r3", "backend/tools/docker_compose_bench.py")

    # Positive control: clean mixed report passes gate and main() exits 0
    good = _make_passing_mixed_report(bench)
    gate_ok = bench.evaluate_benchmark_gate(good)
    assert gate_ok["ok"] is True
    assert gate_ok["status"] == "PASS"
    assert gate_ok["failures"] == []
    assert good["providerMode"] == "local_test_fixture_via_sentinel"
    assert good["liveExternalProviderVerified"] is False

    out_ok = tmp_path / "bench-ok.json"
    monkeypatch.setattr(bench, "benchmark_profile", lambda **_kw: good)
    rc_ok = bench.main(
        ["--profiles", "core-2g", "--workload-mode", "mixed", "--provider-fixture", "--output-json", str(out_ok)]
    )
    assert rc_ok == 0
    saved_ok = json.loads(out_ok.read_text(encoding="utf-8"))
    assert saved_ok["gate"]["ok"] is True
    assert saved_ok["providerMode"] == "local_test_fixture_via_sentinel"
    assert saved_ok["liveExternalProviderVerified"] is False

    # Negative Control 1: Failed phase
    r_fail_phase = json.loads(json.dumps(good))
    r_fail_phase["workloadPhases"]["sandbox"]["status"] = bench.PhaseStatus.FAIL.value
    g1 = bench.evaluate_benchmark_gate(r_fail_phase)
    assert g1["ok"] is False
    assert any("phase_failed:sandbox" in f for f in g1["failures"])

    # Negative Control 2: NOT_VERIFIED required phase in mixed mode
    r_not_ver = json.loads(json.dumps(good))
    r_not_ver["workloadPhases"]["browser"]["status"] = bench.PhaseStatus.NOT_VERIFIED.value
    g2 = bench.evaluate_benchmark_gate(r_not_ver)
    assert g2["ok"] is False
    assert any("required_phase_not_verified:browser" in f for f in g2["failures"])

    # Negative Control 3: Failed Tombstone verification
    r_tomb = json.loads(json.dumps(good))
    r_tomb["workloadPhases"]["agentMemory"]["tombstoneLogVerified"] = False
    g3 = bench.evaluate_benchmark_gate(r_tomb)
    assert g3["ok"] is False
    assert "tombstone_verification_failed" in g3["failures"]

    # Negative Control 4: Failed Chromium reclaim
    r_chrom = json.loads(json.dumps(good))
    r_chrom["workloadMetrics"]["postIdleChromiumReclaimed"] = False
    g4 = bench.evaluate_benchmark_gate(r_chrom)
    assert g4["ok"] is False
    assert "post_idle_chromium_not_reclaimed" in g4["failures"]

    # Negative Control 5: OOM kill
    r_oom = json.loads(json.dumps(good))
    r_oom["reliabilitySummary"]["anyOomKilled"] = True
    g5 = bench.evaluate_benchmark_gate(r_oom)
    assert g5["ok"] is False
    assert "container_oom_killed" in g5["failures"]

    # Negative Control 6: Uncompleted Agent task (runState != SUCCEEDED)
    r_uncomp = json.loads(json.dumps(good))
    r_uncomp["workloadPhases"]["agentMemory"]["runState"] = "RUNNING"
    g6 = bench.evaluate_benchmark_gate(r_uncomp)
    assert g6["ok"] is False
    assert any("agent_run_not_succeeded:RUNNING" in f for f in g6["failures"])

    # Verify main() exits non-zero (1) on every negative control
    for idx, bad_report in enumerate((r_fail_phase, r_not_ver, r_tomb, r_chrom, r_oom, r_uncomp), start=1):
        out_bad = tmp_path / f"bench-bad-{idx}.json"
        monkeypatch.setattr(bench, "benchmark_profile", lambda _r=bad_report, **_kw: _r)
        rc_bad = bench.main(["--profiles", "core-2g", "--workload-mode", "mixed", "--output-json", str(out_bad)])
        assert rc_bad == 1
        saved_bad = json.loads(out_bad.read_text(encoding="utf-8"))
        assert saved_bad["gate"]["ok"] is False


def test_r3_04_simultaneous_peaks_vs_lifetime_peak_sums_and_latency_categories() -> None:
    bench = _load_tool_module("docker_compose_bench_peaks", "backend/tools/docker_compose_bench.py")

    # Staggered peaks: container A peaks at t1 (300MB), container B peaks at t2 (400MB).
    # Simultaneous peak = max(300+100, 100+400) = 500MB at t2,
    # whereas lifetime peak sum = 300 + 400 = 700MB!
    samples = [
        {
            "capturedAt": "2026-12-09T10:00:01Z",
            "containers": [
                {
                    "name": "aiagent-api-1",
                    "memUsedBytes": 300_000_000,
                    "cpuPercent": 50.0,
                    "pids": 20,
                    "cgroup": {"memoryCurrentBytes": 290_000_000, "memoryPeakBytes": 320_000_000},
                    "proc": {"rssBytes": 280_000_000, "pssBytes": 250_000_000, "threads": 16},
                },
                {
                    "name": "aiagent-cell-1",
                    "memUsedBytes": 100_000_000,
                    "cpuPercent": 10.0,
                    "pids": 8,
                    "cgroup": {"memoryCurrentBytes": 95_000_000, "memoryPeakBytes": 110_000_000},
                    "proc": {"rssBytes": 90_000_000, "pssBytes": 80_000_000, "threads": 6},
                },
            ],
            "postgres": {"activeConnections": 4, "xactCommit": 10, "xactRollback": 0},
            "processCounts": {"chromiumInToolGateway": 0, "chromiumInCell": 0, "sandboxSupervisorInCell": 1},
        },
        {
            "capturedAt": "2026-12-09T10:00:03Z",
            "containers": [
                {
                    "name": "aiagent-api-1",
                    "memUsedBytes": 100_000_000,
                    "cpuPercent": 15.0,
                    "pids": 12,
                    "cgroup": {"memoryCurrentBytes": 95_000_000, "memoryPeakBytes": 320_000_000},
                    "proc": {"rssBytes": 90_000_000, "pssBytes": 80_000_000, "threads": 10},
                },
                {
                    "name": "aiagent-cell-1",
                    "memUsedBytes": 400_000_000,
                    "cpuPercent": 80.0,
                    "pids": 40,
                    "cgroup": {"memoryCurrentBytes": 390_000_000, "memoryPeakBytes": 450_000_000},
                    "proc": {"rssBytes": 380_000_000, "pssBytes": 360_000_000, "threads": 30},
                },
            ],
            "postgres": {"activeConnections": 9, "xactCommit": 45, "xactRollback": 1},
            "processCounts": {"chromiumInToolGateway": 0, "chromiumInCell": 5, "sandboxSupervisorInCell": 2},
        },
    ]

    agg = bench.aggregate_continuous_samples(samples)
    sim = agg["simultaneousPeaks"]
    life = agg["lifetimePeakSums"]

    assert sim["peakTimestamp"] == "2026-12-09T10:00:03Z"
    assert sim["peakTotalContainerMemUsedBytes"] == 500_000_000
    assert sim["peakTotalCgroupCurrentBytes"] == 485_000_000
    assert sim["peakCgroupCurrentTimestamp"] == "2026-12-09T10:00:03Z"
    assert life["sumOfPerContainerMemUsedPeakBytes"] == 700_000_000
    assert life["sumOfPerContainerCgroupPeakBytes"] == 770_000_000
    assert sim["peakTotalContainerMemUsedBytes"] < life["sumOfPerContainerMemUsedPeakBytes"]

    # Latency categories cover all 8 distinct domains
    cats = bench.build_latency_by_category(
        {
            "httpAdmissionMs": [10.0, 20.0],
            "httpReadMs": [3.0, 5.0],
            "queueWaitMs": [100.0],
            "agentExecutionMs": [500.0],
            "toolExecutionMs": [80.0],
            "sandboxRpcMs": [90.0],
            "browserDebugMs": [800.0],
            "endToEndTaskMs": [650.0],
        }
    )
    assert set(cats.keys()) == {
        "httpAdmissionMs",
        "httpReadMs",
        "queueWaitMs",
        "agentExecutionMs",
        "toolExecutionMs",
        "sandboxRpcMs",
        "browserDebugMs",
        "endToEndTaskMs",
    }
    assert cats["agentExecutionMs"]["p50"] == 500.0
    assert cats["browserDebugMs"]["p95"] == 800.0

    # Sweep-line concurrency calculation
    sweep = bench.compute_sweep_line_concurrency(
        [
            {
                "taskId": "t1",
                "statusCode": "SUCCEEDED",
                "createdAtEpoch": 100.0,
                "startedAtEpoch": 100.2,
                "endedAtEpoch": 102.0,
            },
            {
                "taskId": "t2",
                "statusCode": "SUCCEEDED",
                "createdAtEpoch": 100.0,
                "startedAtEpoch": 100.4,
                "endedAtEpoch": 102.2,
            },
            {
                "taskId": "t3",
                "statusCode": "SUCCEEDED",
                "createdAtEpoch": 100.0,
                "startedAtEpoch": 101.0,
                "endedAtEpoch": 103.0,
            },
            {
                "taskId": "t4",
                "statusCode": "CANCELLED",
                "createdAtEpoch": 100.0,
                "startedAtEpoch": 102.5,
                "endedAtEpoch": 103.5,
            },
        ]
    )
    assert sweep["maxSimultaneousRunning"] == 3
    assert sweep["succeededCount"] == 3
    assert sweep["cancelledCount"] == 1
    assert sweep["failedCount"] == 0
    assert sweep["queueWaitMs"]["status"] == "VERIFIED"


def test_r3_04_mock_llm_provider_bench_tool_use_sse_and_delay(tmp_path: Path) -> None:
    import time

    from aiagent_core.config import Secret
    from aiagent_gateways.providers import AnthropicProvider

    mock_mod = _load_tool_module("mock_llm_provider_r3", "backend/tools/mock_llm_provider.py")
    assert mock_mod.PROVIDER_MODE == "local_test_fixture_via_sentinel"
    assert mock_mod.LIVE_EXTERNAL_PROVIDER_VERIFIED is False

    # Delay directive clamping
    assert mock_mod.extract_bench_delay_ms([{"role": "user", "content": "[BENCH_DELAY_MS:1200] hi"}]) == 1200
    assert mock_mod.extract_bench_delay_ms([{"role": "user", "content": "[BENCH_DELAY_MS:99999] hi"}]) == 5000
    assert mock_mod.extract_bench_delay_ms([{"role": "user", "content": "[BENCH_DELAY_MS:-50] hi"}]) == 0

    srv, _thread = mock_mod.start_mock_server("127.0.0.1", 0, request_log=tmp_path / "req.jsonl")
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        provider = AnthropicProvider(
            Secret("sk-ant-r3-unit-key"),
            proxy=None,
            url=f"{base}/v1/messages",
            external_recipient=False,
        )

        # Turn 1: [BENCH_TOOL:sandbox_exec] without tool_result -> tool_use SSE stream
        async def _turn1() -> tuple[str | None, str, bool]:
            tool_name: str | None = None
            arg_chunks: list[str] = []
            stopped = False
            async for ev in provider.stream(
                "claude-sonnet-5-5",
                "sys",
                [{"kind": "user", "content": "[BENCH_TOOL:sandbox_exec] run tool"}],
                [],
            ):
                if ev.type == "tool_start":
                    tool_name = ev.tool_name
                elif ev.type == "tool_args":
                    arg_chunks.append(ev.text)
                elif ev.type == "stop":
                    stopped = True
            return tool_name, "".join(arg_chunks), stopped

        t_name, raw_args, stopped = asyncio.run(_turn1())
        assert t_name == "sandbox_exec"
        assert json.loads(raw_args) == {"argv": ["python", "-c", "print('r3-tool-ok')"], "cwdRelative": "."}
        assert stopped is True

        # Turn 2: tool_result present -> final text + end_turn
        async def _turn2() -> tuple[str, bool]:
            texts: list[str] = []
            stopped2 = False
            async for ev in provider.stream(
                "claude-sonnet-5-5",
                "sys",
                [
                    {"kind": "user", "content": "[BENCH_TOOL:sandbox_exec] run tool"},
                    {
                        "kind": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "toolu_1",
                                "name": "sandbox_exec",
                                "args": {"argv": ["python", "-c", "print('r3-tool-ok')"], "cwdRelative": "."},
                            }
                        ],
                    },
                    {"kind": "tool", "tool_call_id": "toolu_1", "tool_name": "sandbox_exec", "content": "r3-tool-ok"},
                ],
                [],
            ):
                if ev.type == "text":
                    texts.append(ev.text)
                elif ev.type == "stop":
                    stopped2 = True
            return "".join(texts), stopped2

        final_txt, stopped2 = asyncio.run(_turn2())
        assert final_txt == "R3 benchmark agent completed tool execution."
        assert stopped2 is True

        # Turn 3: [BENCH_DELAY_MS:120] sleeps at least ~100ms
        t0 = time.monotonic()

        async def _turn3() -> str:
            out: list[str] = []
            async for ev in provider.stream(
                "claude-sonnet-5-5",
                "sys",
                [{"kind": "user", "content": "[BENCH_DELAY_MS:120] overlap test"}],
                [],
            ):
                if ev.type == "text":
                    out.append(ev.text)
            return "".join(out)

        asyncio.run(_turn3())
        assert (time.monotonic() - t0) >= 0.1
    finally:
        srv.shutdown()
        srv.server_close()


def test_r3_05_dynamic_schema_version_discovery(tmp_path: Path) -> None:
    prod_e2e = _load_tool_module("docker_prod_e2e_r3", "backend/tools/docker_prod_e2e.py")
    inst_e2e = _load_tool_module("docker_installer_e2e_r3", "backend/tools/docker_installer_e2e.py")

    # Current repo has squashed baseline 0001_initial.up.sql (or newer)
    assert prod_e2e.discover_expected_schema_version(REPO_ROOT) >= 1
    assert inst_e2e.discover_expected_schema_version(REPO_ROOT) >= 1

    # Compatible with #168's Schema 65 automatically
    mig_dir = tmp_path / "backend" / "migrations"
    mig_dir.mkdir(parents=True)
    (mig_dir / "0062_base.up.sql").write_text("-- 62\n", encoding="utf-8")
    (mig_dir / "0065_mobile_productization.up.sql").write_text("-- 65\n", encoding="utf-8")
    (mig_dir / "0065_mobile_productization.down.sql").write_text("-- down\n", encoding="utf-8")
    assert prod_e2e.discover_expected_schema_version(tmp_path) == 65
    assert inst_e2e.discover_expected_schema_version(tmp_path) == 65

    # Missing migrations dir falls back to 1
    assert prod_e2e.discover_expected_schema_version(tmp_path / "nonexistent") == 1
    assert inst_e2e.discover_expected_schema_version(tmp_path / "nonexistent") == 1
