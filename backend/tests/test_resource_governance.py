"""Unit and fixture tests for W4-AI-02 Resource Governance & Memory Leak Protection (RES-01..RES-07)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_api.browser_observe_routes import ObserveAdmissionSnapshot, ObserveTicketRegistry
from aiagent_browser.worker import PlaywrightBrowserWorker
from aiagent_core import config, resources
from aiagent_core.db import Database
from aiagent_core.resources import (
    RESOURCE_PROFILES,
    LeakDetector,
    ResourceExhaustedError,
    ResourceGovernor,
    build_resource_projection,
    check_profile_feasibility,
    collect_resource_snapshot,
    db_pool_max_size,
    enforce_startup_feasibility,
    read_cgroup_v2,
    read_process_snapshot,
    worker_concurrency_limit,
)
from aiagent_core.service import Lifecycle
from aiagent_gateways.browser_executor import BrowserSessionExecutor
from aiagent_gateways.tool_gateway import ToolGateway

_BACKEND_ROOT = str(Path(__file__).resolve().parents[1])
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)

from tools.measure_resources import measure_baseline  # noqa: E402  # type: ignore[import-not-found]


def _write_cgroup_v2_fixture(
    root: Path,
    *,
    rel_path: str = "aiagent/runtime",
    memory_current: int = 512 * 1024 * 1024,
    memory_max: int | str = 1024 * 1024 * 1024,
    oom: int = 0,
    oom_kill: int = 0,
    high: int = 0,
    pids_current: int = 12,
    pids_max: int = 128,
) -> tuple[Path, Path]:
    cg_dir = root / "cgroup" / rel_path
    cg_dir.mkdir(parents=True, exist_ok=True)
    (cg_dir / "memory.current").write_text(f"{memory_current}\n", encoding="utf-8")
    (cg_dir / "memory.max").write_text(f"{memory_max}\n", encoding="utf-8")
    (cg_dir / "memory.events").write_text(
        f"low 0\nhigh {high}\nmax 0\noom {oom}\noom_kill {oom_kill}\n",
        encoding="utf-8",
    )
    (cg_dir / "memory.stat").write_text("anon 268435456\nfile 134217728\nkernel 33554432\n", encoding="utf-8")
    (cg_dir / "memory.pressure").write_text(
        "some avg10=1.25 avg60=0.50 avg300=0.10 total=1000\nfull avg10=0.20 avg60=0.10 avg300=0.05 total=200\n",
        encoding="utf-8",
    )
    (cg_dir / "pids.current").write_text(f"{pids_current}\n", encoding="utf-8")
    (cg_dir / "pids.max").write_text(f"{pids_max}\n", encoding="utf-8")
    (cg_dir / "cpu.stat").write_text("usage_usec 987654\n", encoding="utf-8")
    (cg_dir / "cpu.max").write_text("100000 100000\n", encoding="utf-8")

    proc_cg = root / "proc_self_cgroup"
    proc_cg.write_text(f"0::/{rel_path}\n", encoding="utf-8")
    return root / "cgroup", proc_cg


def _write_proc_fixture(
    root: Path,
    *,
    mem_total_kb: int = 2097152,
    mem_avail_kb: int = 1048576,
    vm_rss_kb: int = 65536,
    pss_kb: int = 49152,
    fd_count: int = 10,
) -> Path:
    proc = root / "proc"
    self_dir = proc / "self"
    fd_dir = self_dir / "fd"
    fd_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(fd_count):
        (fd_dir / str(idx)).write_text("", encoding="utf-8")
    (proc / "meminfo").write_text(
        f"MemTotal:       {mem_total_kb} kB\nMemAvailable:   {mem_avail_kb} kB\n",
        encoding="utf-8",
    )
    (self_dir / "status").write_text(
        f"Pid:\t{os.getpid()}\nPPid:\t1\nVmRSS:\t{vm_rss_kb} kB\nThreads:\t4\n",
        encoding="utf-8",
    )
    (self_dir / "smaps_rollup").write_text(
        f"Rss:\t{vm_rss_kb} kB\nPss:\t{pss_kb} kB\n",
        encoding="utf-8",
    )
    child_dir = proc / "99991"
    child_dir.mkdir(parents=True, exist_ok=True)
    (child_dir / "status").write_text(f"Pid:\t99991\nPPid:\t{os.getpid()}\n", encoding="utf-8")
    return proc


# --------------------------------------------------------------------------- RES-01
def test_res01_cgroup_v2_and_proc_separation_without_double_counting(tmp_path: Path) -> None:
    cg_root, proc_cg = _write_cgroup_v2_fixture(
        tmp_path,
        memory_current=400 * 1024 * 1024,
        memory_max=1024 * 1024 * 1024,
        oom=1,
        oom_kill=0,
        high=3,
    )
    proc_root = _write_proc_fixture(tmp_path, vm_rss_kb=65536, pss_kb=49152, fd_count=11)

    snap = collect_resource_snapshot(cgroup_root=cg_root, proc_root=proc_root, proc_self_cgroup=proc_cg)
    assert snap.cgroup.available is True
    assert snap.cgroup.version == "v2"
    assert snap.cgroup.memory_current_bytes == 400 * 1024 * 1024
    assert snap.cgroup.memory_max_bytes == 1024 * 1024 * 1024
    assert snap.cgroup.memory_events is not None
    assert snap.cgroup.memory_events.oom == 1
    assert snap.cgroup.memory_events.high == 3
    assert snap.cgroup.psi_some_avg10 == pytest.approx(1.25)
    assert snap.cgroup.pids_current == 12
    assert snap.cgroup.pids_max == 128
    assert snap.cgroup.cpu_quota_us == 100000

    # RSS/PSS and cgroup usage stay distinct and are never summed.
    assert snap.process.rss_bytes == 65536 * 1024
    assert snap.process.pss_bytes == 49152 * 1024
    assert snap.process.open_fds == 11
    assert snap.process.child_processes == 1
    assert snap.cgroup.memory_current_bytes != snap.process.rss_bytes


def test_res01_unavailable_cgroup_and_proc_degrade_safely(tmp_path: Path) -> None:
    cg = read_cgroup_v2(cgroup_root=tmp_path / "missing_cg", proc_self_cgroup=tmp_path / "missing_proc_cg")
    assert cg.available is False
    assert cg.version == "unavailable"
    assert cg.unavailable_reason is not None

    proc = read_process_snapshot(proc_root=tmp_path / "missing_proc")
    assert proc.pid == os.getpid()
    if sys.platform != "win32":
        assert proc.rss_bytes is None
    assert proc.open_fds is None


# --------------------------------------------------------------------------- RES-02
def test_res02_profiles_pool_bounds_and_feasibility(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "development-core-2g")
    assert config.profile() == "production"  # separate axis from security profile
    assert db_pool_max_size("api") == 4
    assert db_pool_max_size("relay") == 2
    assert db_pool_max_size("checkpointer") == 2
    assert worker_concurrency_limit() == 1
    assert resources.optional_workers_allowed() is False

    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "invalid-profile-xyz")
    with pytest.raises(config.ConfigError, match="unknown AIAGENT_RESOURCE_PROFILE"):
        resources.active_resource_profile_name()

    # Feasibility: 2048 MiB cannot run standard-8g -> recommends development-core-2g.
    cg_root, proc_cg = _write_cgroup_v2_fixture(tmp_path, memory_max=2048 * 1024 * 1024)
    snap_2g = collect_resource_snapshot(
        cgroup_root=cg_root, proc_root=_write_proc_fixture(tmp_path), proc_self_cgroup=proc_cg
    )
    feas_8g = check_profile_feasibility(RESOURCE_PROFILES["standard-8g"], snap_2g)
    assert feas_8g.feasible is False
    assert feas_8g.action == "degrade"
    assert feas_8g.recommended_profile == "development-core-2g"

    # Feasibility: 1024 MiB cannot even satisfy development-core-2g -> refuse when enforced.
    cg_root_1g, proc_cg_1g = _write_cgroup_v2_fixture(tmp_path / "small", memory_max=1024 * 1024 * 1024)
    snap_1g = collect_resource_snapshot(
        cgroup_root=cg_root_1g,
        proc_root=_write_proc_fixture(tmp_path / "small", mem_total_kb=1048576),
        proc_self_cgroup=proc_cg_1g,
    )
    feas_2g = check_profile_feasibility(RESOURCE_PROFILES["development-core-2g"], snap_1g)
    assert feas_2g.feasible is False
    assert feas_2g.action == "refuse"

    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "development-core-2g")
    monkeypatch.setenv("AIAGENT_RESOURCE_ENFORCE_STARTUP", "1")
    with pytest.raises(config.ConfigError, match="infeasible"):
        enforce_startup_feasibility("runtime_worker", snapshot=snap_1g)


def test_res02_compose_overlays_valid_and_within_budget() -> None:
    compose_dir = Path(__file__).resolve().parents[2] / "deploy" / "compose"
    core_2g = yaml.safe_load((compose_dir / "compose.core-2g.yaml").read_text(encoding="utf-8"))
    dev_4g = yaml.safe_load((compose_dir / "compose.dev-4g.yaml").read_text(encoding="utf-8"))
    std_8g = yaml.safe_load((compose_dir / "compose.standard-8g.yaml").read_text(encoding="utf-8"))

    def _mem_mib(spec: str) -> int:
        s = spec.strip().lower()
        return int(s[:-1]) * 1024 if s.endswith("g") else int(s[:-1])

    control_services = ("postgres", "sentinel", "app")
    total_2g_control = sum(
        _mem_mib(core_2g["services"][svc]["deploy"]["resources"]["limits"]["memory"]) for svc in control_services
    )
    total_2g_all = total_2g_control + _mem_mib(core_2g["services"]["cell"]["deploy"]["resources"]["limits"]["memory"])
    assert total_2g_control <= 1700
    assert total_2g_all <= 2048
    assert core_2g["services"]["app"]["environment"]["AIAGENT_WORKER_CONCURRENCY"] == "1"
    assert "fsync=off" not in (compose_dir / "compose.core-2g.yaml").read_text(encoding="utf-8")

    assert dev_4g["services"]["app"]["environment"]["AIAGENT_RESOURCE_PROFILE"] == "development-4g"
    assert std_8g["services"]["app"]["environment"]["AIAGENT_RESOURCE_PROFILE"] == "standard-8g"


# --------------------------------------------------------------------------- RES-03
def test_res03_pressure_hysteresis_cooldown_and_oom_emergency(tmp_path: Path) -> None:
    prof = RESOURCE_PROFILES["development-core-2g"]
    gov = ResourceGovernor(prof)

    def _snap(pct: float, *, oom: int = 0) -> Any:
        sub = tmp_path / f"s_{int(pct * 100)}_{oom}"
        cg_root, proc_cg = _write_cgroup_v2_fixture(
            sub,
            memory_current=int(1000 * 1024 * 1024 * pct),
            memory_max=1000 * 1024 * 1024,
            oom=oom,
        )
        return collect_resource_snapshot(
            cgroup_root=cg_root, proc_root=_write_proc_fixture(sub), proc_self_cgroup=proc_cg
        )

    # Single spike at 75% must not flap into SOFT_PRESSURE (sustained=3).
    d1 = gov.evaluate(_snap(0.75), now=10.0)
    assert d1.pressure_level == "NORMAL"
    d2 = gov.evaluate(_snap(0.50), now=11.0)
    assert d2.pressure_level == "NORMAL"

    # 3 consecutive samples >= 70% -> SOFT_PRESSURE throttles heavy classes but allows light run/tool.
    for i in range(3):
        dec = gov.evaluate(_snap(0.74), now=20.0 + i)
    assert dec.pressure_level == "SOFT_PRESSURE"
    with pytest.raises(ResourceExhaustedError) as exc_info:
        gov.admit("browser", owner_key="u1", task_id="t1", run_id="r1", lease_epoch=1, now=25.0)
    assert exc_info.value.http_status == 429
    assert exc_info.value.retry_after_s >= 1
    light = gov.admit("run", owner_key="u1", task_id="t1", run_id="r1", lease_epoch=1, now=25.0)
    assert gov.release(light, run_id="r1", lease_epoch=1) is True

    # 3 consecutive samples >= 85% -> DRAINING stops new claims.
    for i in range(3):
        dec = gov.evaluate(_snap(0.88), now=30.0 + i)
    assert dec.pressure_level == "DRAINING"
    assert dec.draining is True
    with pytest.raises(ResourceExhaustedError):
        gov.admit("run", owner_key="u1", task_id="t2", run_id="r2", lease_epoch=1, now=33.0)

    # Hysteresis: dropping to 78% (above drain_clear_ratio=0.75) stays DRAINING.
    dec_stay = gov.evaluate(_snap(0.78), now=55.0)
    assert dec_stay.pressure_level == "DRAINING"

    # Dropping below 75% after cooldown steps down to SOFT_PRESSURE, then < 60% after cooldown -> NORMAL.
    dec_step1 = gov.evaluate(_snap(0.70), now=60.0)
    assert dec_step1.pressure_level == "SOFT_PRESSURE"
    dec_step2 = gov.evaluate(_snap(0.50), now=80.0)
    assert dec_step2.pressure_level == "NORMAL"

    # OOM event increase triggers immediate EMERGENCY_STOP regardless of sustained streak.
    dec_oom = gov.evaluate(_snap(0.60, oom=1), now=90.0)
    assert dec_oom.pressure_level == "EMERGENCY_STOP"
    assert dec_oom.blocked is True


# --------------------------------------------------------------------------- RES-04
def test_res04_admission_fairness_ownership_and_expiry_reap() -> None:
    gov = ResourceGovernor(RESOURCE_PROFILES["standard-8g"])
    # standard-8g run: max_concurrency=4, max_per_owner=2
    l1 = gov.admit("run", owner_key="ownerA", task_id="t1", run_id="r1", lease_epoch=1, deadline_s=10.0, now=100.0)
    l2 = gov.admit("run", owner_key="ownerA", task_id="t2", run_id="r2", lease_epoch=1, deadline_s=10.0, now=100.0)
    with pytest.raises(ResourceExhaustedError, match="OWNER_FAIRNESS_LIMIT"):
        gov.admit("run", owner_key="ownerA", task_id="t3", run_id="r3", lease_epoch=1, deadline_s=10.0, now=100.0)

    # Different owner can still claim remaining slots fairly.
    l3 = gov.admit("run", owner_key="ownerB", task_id="t4", run_id="r4", lease_epoch=1, deadline_s=10.0, now=100.0)

    # Wrong run_id / lease_epoch cannot release another run's lease.
    assert gov.release(l1, run_id="r999", lease_epoch=1) is False
    assert gov.release(l1, run_id="r1", lease_epoch=2) is False
    assert gov.release(l1, run_id="r1", lease_epoch=1) is True
    assert gov.release(l1, run_id="r1", lease_epoch=1) is False  # idempotent

    # Expired leases from crashed owners are reaped on next admission.
    l4 = gov.admit("run", owner_key="ownerA", task_id="t5", run_id="r5", lease_epoch=1, deadline_s=10.0, now=115.0)
    assert l4.run_id == "r5"
    gov.release(l2)
    gov.release(l3)
    gov.release(l4)


# --------------------------------------------------------------------------- RES-05
def test_res05_leak_detector_ignores_warmup_and_catches_monotonic_growth() -> None:
    ld = LeakDetector(warmup_jobs=3, window_samples=4, min_growth_bytes=32 * 1024 * 1024, min_growth_ratio=1.25)

    # Warmup jobs do not trigger leak suspicion even as cache warms up.
    for rss_mib in (80, 110, 140):
        assert ld.record_job_completed(rss_bytes=rss_mib * 1024 * 1024, open_fds=20, inflight_jobs=0) is False
    assert ld.suspected is False

    # Non-zero inflight samples are ignored (not idle baseline).
    assert ld.record_job_completed(rss_bytes=400 * 1024 * 1024, open_fds=20, inflight_jobs=1) is False

    # Monotonic post-job idle growth triggers leak suspicion.
    for rss_mib in (100, 120, 145, 175):
        ld.record_job_completed(rss_bytes=rss_mib * 1024 * 1024, open_fds=20, inflight_jobs=0)
    assert ld.suspected is True
    assert ld.reason == "IDLE_BASELINE_RSS_MONOTONIC_GROWTH"


def test_res05_recycle_respects_min_uptime_to_avoid_restart_storm(tmp_path: Path) -> None:
    prof = RESOURCE_PROFILES["development-core-2g"]
    gov = ResourceGovernor(prof)
    t0 = gov._started_at
    # Immediately after startup, soft max jobs or draining waits for min_uptime_before_recycle_s (unless EMERGENCY_STOP).
    gov.leak_detector._jobs_processed = prof.soft_max_jobs + 1
    recycle_early, _ = gov.should_recycle(now=t0 + 2.0)
    assert recycle_early is False

    recycle_ok, reason = gov.should_recycle(now=t0 + prof.min_uptime_before_recycle_s + 1.0)
    assert recycle_ok is True
    assert reason == "SOFT_MAX_JOBS"


# --------------------------------------------------------------------------- RES-06
def test_res06_cleanup_and_upper_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) ObserveTicketRegistry prunes expired idempotency records.
    reg = ObserveTicketRegistry(ticket_ttl_seconds=10, max_viewers_per_session=2)
    snap = ObserveAdmissionSnapshot(
        tenant_id="t1",
        owner_user_id="u1",
        workspace_id="w1",
        task_id="task1",
        run_id="run1",
        session_id="sess1",
        state="ACTIVE",
        mode="AGENT",
        session_generation=1,
        lease_epoch="1",
        restore_incarnation="1",
        current_incarnation="1",
        lease_alive=True,
        task_active=True,
        scope_active=True,
    )
    rec, _ = reg.mint(
        snap,
        tab_id="tab-1",
        page_generation=1,
        revocation_counter=0,
        fps=2.0,
        image_format="jpeg",
        idem_key="k1",
        payload_sha="a" * 64,
    )
    assert len(reg._idempotency) == 1
    rec.ended = True
    reg.prune_expired()
    assert len(reg._idempotency) == 0

    # 2) PlaywrightBrowserWorker.shutdown_if_idle shuts down only when no active pages exist.
    pw = PlaywrightBrowserWorker()
    closed = {"called": False}

    async def fake_shutdown() -> None:
        closed["called"] = True

    monkeypatch.setattr(pw, "_shutdown_browser", fake_shutdown)
    pw._pages["active"] = object()  # type: ignore[assignment]
    assert asyncio.run(pw.shutdown_if_idle()) is False
    assert closed["called"] is False
    pw._pages.clear()
    assert asyncio.run(pw.shutdown_if_idle()) is True
    assert closed["called"] is True

    # 3) ToolGateway.close calls close() on executors and clears _mcp_pending.
    class FakeExecutor:
        def __init__(self) -> None:
            self.closed = False

        def destination(self) -> None:
            return None

        async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
            return {}

        async def query(self, effect_key: str, permit: str | None = None) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    ex = FakeExecutor()
    db = Database("postgresql://postgres:pw@127.0.0.1:55432/postgres")
    gw = ToolGateway(db, {"fake": ex})
    gw._mcp_pending[("t", "r", "c1")] = ("s", "c")  # type: ignore[assignment]
    gw.close()
    assert ex.closed is True
    assert gw._mcp_pending == {}
    db.close()

    # 4) BrowserSessionExecutor._bounded_put keeps dicts bounded.
    d: dict[str, int] = {}
    for i in range(300):
        BrowserSessionExecutor._bounded_put(d, f"k{i}", i, max_entries=16)
    assert len(d) == 16
    assert "k299" in d and "k0" not in d


# --------------------------------------------------------------------------- RES-07
def test_res07_secret_free_projection_and_benchmark(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AIAGENT_API_DSN", "postgresql://secret_user:SUPER_SECRET_PASSWORD@127.0.0.1:55432/db")
    monkeypatch.setenv("AIAGENT_ANTHROPIC_API_KEY", "sk-ant-secret-token-value")
    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "development-core-2g")

    cg_root, proc_cg = _write_cgroup_v2_fixture(tmp_path)
    snap = collect_resource_snapshot(
        cgroup_root=cg_root, proc_root=_write_proc_fixture(tmp_path), proc_self_cgroup=proc_cg
    )
    proj = build_resource_projection(role="api", snapshot=snap)
    serialized = json.dumps(proj)

    assert "SUPER_SECRET_PASSWORD" not in serialized
    assert "sk-ant-secret-token-value" not in serialized
    assert proj["resourceProfile"] == "development-core-2g"
    assert proj["memory"]["source"] == "cgroup_v2"
    assert proj["pools"]["dbPoolMax"] == 4

    life = Lifecycle("api", governor=ResourceGovernor())
    assert life.resource_projection() is not None

    bench = measure_baseline(profile="development-core-2g", tasks=20)
    assert bench["tasksExecuted"] == 20
    assert bench["pools"]["dbPoolMax"] == 4
    assert bench["steadyPostBurst"]["leakSuspected"] is False
