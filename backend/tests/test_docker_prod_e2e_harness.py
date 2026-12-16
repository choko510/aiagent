"""Unit tests for the R1-04 Real Production Compose E2E harness, overlay, and mock LLM provider."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml  # type: ignore[import-untyped]
from aiagent_core.config import Secret
from aiagent_gateways.providers import AnthropicProvider, validate_provider_endpoint

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "backend" / "tools"
OVERLAY_PATH = REPO_ROOT / "deploy" / "compose" / "compose.prod-e2e.test.yaml"


def _load_tool_module(name: str) -> Any:
    path = TOOLS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"e2e_tool_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


e2e_mod = _load_tool_module("docker_prod_e2e")
mock_mod = _load_tool_module("mock_llm_provider")


# ------------------------------------------------------------------ 20-step checklist & report contract
def test_step_manifest_covers_all_20_mandatory_steps() -> None:
    manifest = e2e_mod.STEP_MANIFEST
    assert len(manifest) == 21
    assert [n for n, _ in manifest] == list(range(1, 22))
    names = [name for _, name in manifest]
    assert len(set(names)) == 21

    harness = e2e_mod.ProdComposeE2EHarness(repo_root=REPO_ROOT)
    dispatch = harness._step_dispatch()
    assert [(n, name) for n, name, _ in dispatch] == list(manifest)
    assert all(callable(fn) for _, _, fn in dispatch)


def test_required_production_images_and_honesty_constants() -> None:
    assert set(e2e_mod.REQUIRED_IMAGES) == {"api", "runtime", "gateways", "sentinel", "migrate", "cell"}
    assert e2e_mod.EXPECTED_SCHEMA_VERSION == e2e_mod.discover_expected_schema_version()
    assert e2e_mod.EXPECTED_SCHEMA_VERSION >= 1
    assert e2e_mod.PROVIDER_MODE == "local_test_fixture_via_sentinel"
    assert e2e_mod.LIVE_EXTERNAL_PROVIDER_VERIFIED is False


def test_build_report_schema_and_honesty_fields() -> None:
    steps = [
        e2e_mod.StepResult(step=n, name=name, status="PASS", duration_s=0.1, evidence={"ok": True})
        for n, name in e2e_mod.STEP_MANIFEST
    ]
    report = e2e_mod.build_report(
        steps=steps,
        profile="core-2g",
        image_prefix="aiagent",
        tag="dev",
        project="aiagent-r1e2e-test",
        started_at="2026-12-09T00:00:00Z",
        finished_at="2026-12-09T00:01:00Z",
        duration_s=60.0,
    )
    assert report["campaign"] == "R1-04"
    assert report["providerMode"] == "local_test_fixture_via_sentinel"
    assert report["liveExternalProviderVerified"] is False
    assert report["ok"] is True
    assert report["passedCount"] == 21
    assert report["failedCount"] == 0
    assert len(report["steps"]) == 21
    for idx, entry in enumerate(report["steps"], start=1):
        assert set(entry.keys()) == {"step", "name", "status", "durationS", "evidence"}
        assert entry["step"] == idx
        assert entry["status"] == "PASS"


def test_harness_run_all_success_and_cli_exit_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    harness = e2e_mod.ProdComposeE2EHarness(repo_root=REPO_ROOT, project="aiagent-unit-ok")
    for _, _, fn in harness._step_dispatch():
        monkeypatch.setattr(harness, fn.__name__, lambda: {"mocked": True})

    report = harness.run_all()
    assert report["ok"] is True
    assert report["passedCount"] == 21
    assert report["failedCount"] == 0
    assert report["providerMode"] == "local_test_fixture_via_sentinel"
    assert report["liveExternalProviderVerified"] is False

    out_file = tmp_path / "report.json"
    monkeypatch.setattr(e2e_mod, "ProdComposeE2EHarness", lambda **_kw: harness)
    rc = e2e_mod.main(["--out", str(out_file)])
    assert rc == 0
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["passedCount"] == 21


def test_harness_run_all_failure_runs_teardown_and_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    harness = e2e_mod.ProdComposeE2EHarness(repo_root=REPO_ROOT, project="aiagent-unit-fail")
    teardown_called = False

    for step_num, _, fn in harness._step_dispatch():
        if step_num == 5:

            def _boom() -> dict[str, Any]:
                raise RuntimeError("attestation probe failed")

            monkeypatch.setattr(harness, fn.__name__, _boom)
        elif step_num == 21:

            def _teardown() -> dict[str, Any]:
                nonlocal teardown_called
                teardown_called = True
                return {"composeDownRc": 0, "workdirRemoved": True}

            monkeypatch.setattr(harness, fn.__name__, _teardown)
        else:
            monkeypatch.setattr(harness, fn.__name__, lambda: {"ok": True})

    report = harness.run_all()
    assert teardown_called is True
    assert report["ok"] is False
    assert report["failedCount"] == 16  # steps 5..20
    assert report["passedCount"] == 5  # steps 1..4 + step 21 teardown
    assert report["steps"][4]["status"] == "FAIL"
    assert "attestation probe failed" in report["steps"][4]["evidence"]["error"]
    assert report["steps"][20]["status"] == "PASS"

    out_file = tmp_path / "fail-report.json"
    monkeypatch.setattr(e2e_mod, "ProdComposeE2EHarness", lambda **_kw: harness)
    rc = e2e_mod.main(["--out", str(out_file)])
    assert rc == 1


# ------------------------------------------------------------------ Production-profile overlay invariants
def test_prod_e2e_overlay_preserves_production_invariants() -> None:
    assert OVERLAY_PATH.is_file()
    summary = e2e_mod.validate_overlay_production_invariants(OVERLAY_PATH)
    assert summary["e2eNetworkInternal"] is True
    assert summary["e2eNetworkServices"] == ["e2e-world", "sentinel"]
    assert summary["fakeModelEnabled"] is False
    assert summary["profilePreserved"] == "production"
    # Verify the configured Anthropic URL passes production SSRF/HTTPS validation!
    validated = validate_provider_endpoint(summary["anthropicUrl"], external_recipient=True, profile="production")
    assert validated == "https://e2e-world:8443/v1/messages"


def test_overlay_validator_rejects_dev_profile_or_fakemodel(tmp_path: Path) -> None:
    base = yaml.safe_load(OVERLAY_PATH.read_text(encoding="utf-8"))

    # Reject AIAGENT_PROFILE=development
    bad_prof = json.loads(json.dumps(base))
    bad_prof["services"]["model-gateway"]["environment"]["AIAGENT_PROFILE"] = "development"
    p1 = tmp_path / "bad_prof.yaml"
    p1.write_text(yaml.safe_dump(bad_prof), encoding="utf-8")
    with pytest.raises(ValueError, match="AIAGENT_PROFILE"):
        e2e_mod.validate_overlay_production_invariants(p1)

    # Reject FakeModel
    bad_fake = json.loads(json.dumps(base))
    bad_fake["services"]["model-gateway"]["environment"]["AIAGENT_MODEL"] = "fake-gateway"
    p2 = tmp_path / "bad_fake.yaml"
    p2.write_text(yaml.safe_dump(bad_fake), encoding="utf-8")
    with pytest.raises(ValueError, match="FakeModel"):
        e2e_mod.validate_overlay_production_invariants(p2)

    # Reject attaching runtime to e2e-egress
    bad_net = json.loads(json.dumps(base))
    bad_net["services"]["runtime"] = {"networks": ["e2e-egress"]}
    p3 = tmp_path / "bad_net.yaml"
    p3.write_text(yaml.safe_dump(bad_net), encoding="utf-8")
    with pytest.raises(ValueError, match="sentinel and e2e-world"):
        e2e_mod.validate_overlay_production_invariants(p3)

    # Reject plain HTTP Anthropic URL
    bad_http = json.loads(json.dumps(base))
    bad_http["services"]["model-gateway"]["environment"]["AIAGENT_ANTHROPIC_URL"] = "http://e2e-world:8099/v1/messages"
    p4 = tmp_path / "bad_http.yaml"
    p4.write_text(yaml.safe_dump(bad_http), encoding="utf-8")
    with pytest.raises(ValueError, match="https://e2e-world:"):
        e2e_mod.validate_overlay_production_invariants(p4)


# ------------------------------------------------------------------ Mock LLM provider HTTP protocol tests
def test_mock_llm_provider_http_and_anthropic_streaming_protocol(tmp_path: Path) -> None:
    log_path = tmp_path / "requests.jsonl"
    srv, _thread = mock_mod.start_mock_server("127.0.0.1", 0, request_log=log_path)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    secret_key = "sk-ant-e2e-unit-secret-do-not-log"

    try:
        with httpx.Client(base_url=base, timeout=5.0) as client:
            # 1. /healthz and /allowed-probe
            hz = client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["providerMode"] == "local_test_fixture_via_sentinel"

            probe = client.get("/allowed-probe")
            assert probe.status_code == 200
            assert probe.json()["ok"] is True

            # 2. /v1/models requires x-api-key
            assert client.get("/v1/models").status_code == 401
            models_resp = client.get("/v1/models", headers={"x-api-key": secret_key, "anthropic-version": "2023-06-01"})
            assert models_resp.status_code == 200
            model_ids = [m["id"] for m in models_resp.json()["data"]]
            assert "claude-sonnet-5-5" in model_ids

            # 3. /v1/messages requires x-api-key
            assert (
                client.post(
                    "/v1/messages",
                    json={
                        "model": "claude-sonnet-5-5",
                        "max_tokens": 64,
                        "messages": [{"role": "user", "content": "hi"}],
                    },
                ).status_code
                == 401
            )

            # 4. Non-streaming JSON response
            non_stream = client.post(
                "/v1/messages",
                headers={"x-api-key": secret_key, "anthropic-version": "2023-06-01"},
                json={
                    "model": "claude-sonnet-5-5",
                    "max_tokens": 64,
                    "stream": False,
                    "messages": [{"role": "user", "content": "ping"}],
                },
            )
            assert non_stream.status_code == 200
            ns_data = non_stream.json()
            assert ns_data["role"] == "assistant"
            assert ns_data["content"][0]["text"] == mock_mod.DEFAULT_RESPONSE_TEXT

        # 5. Real AnthropicProvider streaming SSE integration!
        provider = AnthropicProvider(
            Secret(secret_key),
            proxy=None,
            url=f"{base}/v1/messages",
            external_recipient=False,
        )

        async def _collect() -> tuple[list[str], list[dict[str, int]], bool]:
            texts: list[str] = []
            usages: list[dict[str, int]] = []
            stopped = False
            async for ev in provider.stream(
                "claude-sonnet-5-5",
                "system prompt",
                [{"kind": "user", "content": "hello"}],
                [],
            ):
                if ev.type == "text":
                    texts.append(ev.text)
                elif ev.type == "usage":
                    usages.append(ev.usage)
                elif ev.type == "stop":
                    stopped = True
            return texts, usages, stopped

        texts, usages, stopped = asyncio.run(_collect())
        assert "".join(texts) == mock_mod.DEFAULT_RESPONSE_TEXT
        assert stopped is True
        assert any(u.get("input_tokens") == 42 for u in usages)
        assert any(u.get("output_tokens") == 16 for u in usages)

        # 6. Request log never leaks API key
        log_text = log_path.read_text(encoding="utf-8")
        assert secret_key not in log_text
        entries = [json.loads(line) for line in log_text.strip().splitlines()]
        assert any(e.get("path") == "/v1/messages" and e.get("stream") is True for e in entries)
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------------------ R2-06 docker_compose_bench classification & peak sampling
bench_mod = _load_tool_module("docker_compose_bench")
installer_mod = _load_tool_module("docker_installer_e2e")


def test_r2_06_benchmark_classification_enum_and_not_verified_honesty() -> None:
    expected = {
        "COMPONENT_MICROBENCHMARK",
        "IDLE_STACK_BENCHMARK",
        "HTTP_READ_BENCHMARK",
        "AGENT_WORKLOAD_BENCHMARK",
        "BROWSER_WORKLOAD_BENCHMARK",
        "SANDBOX_WORKLOAD_BENCHMARK",
        "MEMORY_WORKLOAD_BENCHMARK",
        "CONCURRENT_WORKLOAD_BENCHMARK",
        "MIXED_WORKLOAD_SOAK",
    }
    assert set(bench_mod.BENCHMARK_CLASSIFICATIONS) == expected
    assert len(bench_mod.BENCHMARK_CLASSIFICATIONS) == 9
    assert bench_mod.NOT_VERIFIED == "NOT_VERIFIED"

    # Strict honesty: missing metrics emit NOT_VERIFIED, never padded with 0
    empty_lat = bench_mod.compute_latency_percentiles([])
    assert empty_lat["p50"] == "NOT_VERIFIED"
    assert empty_lat["p95"] == "NOT_VERIFIED"
    assert empty_lat["status"] == "NOT_VERIFIED"
    assert bench_mod.compute_task_success_rate(0, 0) == "NOT_VERIFIED"
    assert bench_mod.compute_task_success_rate(3, 4) == 0.75

    lat = bench_mod.compute_latency_percentiles([10.0, 20.0, 30.0, 40.0, 100.0])
    assert lat["status"] == "VERIFIED"
    assert lat["p50"] == 30.0
    assert lat["p95"] == 100.0

    assert bench_mod.parse_proc_threads("Name:\tpython\nThreads:\t12\n") == 12
    assert bench_mod.parse_proc_threads("Name:\tpython\n") is None
    assert bench_mod.parse_proc_threads(None) is None

    empty_agg = bench_mod.aggregate_continuous_samples([])
    assert empty_agg["status"] == "NOT_VERIFIED"
    assert empty_agg["peakTotalContainerMemUsedBytes"] == "NOT_VERIFIED"
    assert empty_agg["peakTotalCgroupPeakBytes"] == "NOT_VERIFIED"
    assert empty_agg["peakProcessCounts"]["chromiumInCell"] == "NOT_VERIFIED"
    assert empty_agg["peakPostgresActiveConnections"] == "NOT_VERIFIED"


def test_r2_06_continuous_peak_sampler_aggregates_true_peaks() -> None:
    samples = [
        {
            "capturedAt": "2026-12-09T00:00:01Z",
            "containers": [
                {
                    "name": "aiagent-api-1",
                    "memUsedBytes": 100_000_000,
                    "cpuPercent": 10.5,
                    "pids": 12,
                    "netRxBytes": 1000,
                    "netTxBytes": 2000,
                    "blockReadBytes": 4096,
                    "blockWriteBytes": 8192,
                    "cgroup": {"memoryCurrentBytes": 95_000_000, "memoryPeakBytes": 110_000_000},
                    "proc": {"rssBytes": 90_000_000, "pssBytes": 75_000_000, "threads": 8},
                },
                {
                    "name": "aiagent-cell-1",
                    "memUsedBytes": 50_000_000,
                    "cpuPercent": 2.0,
                    "pids": 5,
                    "netRxBytes": 100,
                    "netTxBytes": 200,
                    "blockReadBytes": 0,
                    "blockWriteBytes": 0,
                    "cgroup": {"memoryCurrentBytes": 48_000_000, "memoryPeakBytes": 60_000_000},
                    "proc": {"rssBytes": 45_000_000, "pssBytes": 40_000_000, "threads": 4},
                },
            ],
            "postgres": {"activeConnections": 5, "xactCommit": 100, "xactRollback": 0},
            "processCounts": {
                "chromiumInToolGateway": 0,
                "chromiumInCell": 0,
                "sandboxSupervisorInCell": 1,
            },
        },
        {
            "capturedAt": "2026-12-09T00:00:03Z",
            "containers": [
                {
                    "name": "aiagent-api-1",
                    "memUsedBytes": 160_000_000,
                    "cpuPercent": 45.25,
                    "pids": 20,
                    "netRxBytes": 5500,
                    "netTxBytes": 9000,
                    "blockReadBytes": 12288,
                    "blockWriteBytes": 20480,
                    "cgroup": {"memoryCurrentBytes": 155_000_000, "memoryPeakBytes": 180_000_000},
                    "proc": {"rssBytes": 140_000_000, "pssBytes": 120_000_000, "threads": 14},
                },
                {
                    "name": "aiagent-cell-1",
                    "memUsedBytes": 220_000_000,
                    "cpuPercent": 80.0,
                    "pids": 38,
                    "netRxBytes": 100,
                    "netTxBytes": 200,
                    "blockReadBytes": 4096,
                    "blockWriteBytes": 8192,
                    "cgroup": {"memoryCurrentBytes": 215_000_000, "memoryPeakBytes": 250_000_000},
                    "proc": {"rssBytes": 200_000_000, "pssBytes": 185_000_000, "threads": 28},
                },
            ],
            "postgres": {"activeConnections": 11, "xactCommit": 165, "xactRollback": 2},
            "processCounts": {
                "chromiumInToolGateway": 0,
                "chromiumInCell": 7,
                "sandboxSupervisorInCell": 2,
            },
        },
    ]

    idx = {"n": 0}

    def _fake_sample() -> dict[str, Any]:
        i = min(idx["n"], len(samples) - 1)
        idx["n"] += 1
        return samples[i]

    sampler = bench_mod.ContinuousResourceSampler(_fake_sample, interval_s=0.05)
    sampler.start()
    import time

    time.sleep(0.18)
    peaks = sampler.stop()

    assert peaks["status"] == "VERIFIED"
    assert peaks["sampleCount"] >= 2
    assert peaks["peakTotalContainerMemUsedBytes"] == 380_000_000
    assert peaks["peakTotalCgroupCurrentBytes"] == 370_000_000
    assert peaks["peakTotalCgroupPeakBytes"] == 430_000_000
    assert peaks["peakTotalRssBytes"] == 340_000_000
    assert peaks["peakTotalPssBytes"] == 305_000_000
    assert peaks["peakTotalCpuPercent"] == 125.25
    assert peaks["peakTotalPids"] == 58
    assert peaks["peakTotalThreads"] == 42
    assert peaks["peakProcessCounts"]["chromiumInCell"] == 7
    assert peaks["peakProcessCounts"]["sandboxSupervisorInCell"] == 2
    assert peaks["peakPostgresActiveConnections"] == 11
    assert peaks["postgresTxnsDelta"] == {"xactCommit": 65, "xactRollback": 2}
    assert peaks["ioDelta"] == {
        "netRxBytes": 4500,
        "netTxBytes": 7000,
        "blockReadBytes": 12288,
        "blockWriteBytes": 20480,
    }
    assert peaks["perContainerPeaks"]["aiagent-cell-1"]["cgroupMemoryPeakBytes"] == 250_000_000

    # Report builder validates classification and preserves post-idle reclaim check
    report = bench_mod.aggregate_profile_report(
        profile="core-2g",
        project="aiagent-bench",
        compose_files=["deploy/compose/compose.yaml"],
        startup_readyz_seconds=None,
        idle_baseline={},
        active_workload={},
        post_idle_reclaim={"processCounts": {"chromiumInCell": 0}},
        postgres_delta={"xactCommit": 65},
        llm_usage={"executedCalls": bench_mod.UNAVAILABLE},
        docker_daemon_rss_bytes=bench_mod.UNAVAILABLE,
        disk_usage=[],
        images=[],
        containers=[],
        benchmark_classification=bench_mod.BenchmarkClass.MIXED_WORKLOAD_SOAK,
        executed_classifications=[
            bench_mod.BenchmarkClass.IDLE_STACK_BENCHMARK,
            bench_mod.BenchmarkClass.AGENT_WORKLOAD_BENCHMARK,
            bench_mod.BenchmarkClass.MIXED_WORKLOAD_SOAK,
        ],
        workload_mode="mixed",
        continuous_peaks=peaks,
        task_success_rate=1.0,
        latency_ms=bench_mod.compute_latency_percentiles([12.0, 25.0]),
    )
    assert report["benchmarkClassification"] == "MIXED_WORKLOAD_SOAK"
    assert report["startupReadyzSeconds"] == "NOT_VERIFIED"
    assert report["workloadMetrics"]["postIdleChromiumReclaimed"] is True
    assert report["workloadMetrics"]["taskSuccessRate"] == 1.0

    with pytest.raises(ValueError, match="invalid benchmarkClassification"):
        bench_mod.aggregate_profile_report(
            profile="core-2g",
            project="p",
            compose_files=[],
            startup_readyz_seconds=1.0,
            idle_baseline={},
            active_workload={},
            post_idle_reclaim={},
            postgres_delta={},
            llm_usage={},
            docker_daemon_rss_bytes=bench_mod.UNAVAILABLE,
            disk_usage=[],
            images=[],
            containers=[],
            benchmark_classification="FAKE_BENCH_TYPE",
        )


# ------------------------------------------------------------------ R2-05 User-Facing Installer E2E harness tests
def test_r2_05_installer_manifest_and_invariants(tmp_path: Path) -> None:
    manifest = installer_mod.INSTALLER_STEP_MANIFEST
    assert len(manifest) == 7
    assert [n for n, _ in manifest] == list(range(1, 8))
    assert len({name for _, name in manifest}) == 7
    assert installer_mod.EXPECTED_SCHEMA_VERSION == installer_mod.discover_expected_schema_version()
    assert installer_mod.EXPECTED_SCHEMA_VERSION >= 1
    assert installer_mod.LIVE_EXTERNAL_PROVIDER_VERIFIED is False

    harness = installer_mod.UserFacingInstallerE2EHarness(repo_root=REPO_ROOT)
    dispatch = harness._step_dispatch()
    assert [(n, name) for n, name, _ in dispatch] == list(manifest)
    assert all(callable(fn) for _, _, fn in dispatch)

    # Clean-state invariant validator
    clean_dir = tmp_path / "clean_repo"
    (clean_dir / "deploy" / "compose").mkdir(parents=True)
    res = installer_mod.verify_clean_repo_state(clean_dir)
    assert res["cleanStateVerified"] is True

    (clean_dir / "deploy" / "compose" / "isolation.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="NOT clean"):
        installer_mod.verify_clean_repo_state(clean_dir)

    # Secret hash idempotency validator
    sec_dir = tmp_path / "secrets"
    sec_dir.mkdir()
    (sec_dir / "api_dsn").write_text("postgresql://a:b@postgres/aiagent", encoding="utf-8")
    (sec_dir / "attestation_hmac_key").write_text("aa" * 32, encoding="utf-8")
    h1 = installer_mod.hash_secrets_directory(sec_dir)
    h2 = installer_mod.hash_secrets_directory(sec_dir)
    idem = installer_mod.verify_secret_hashes_unchanged(h1, h2)
    assert idem["idempotent"] is True
    assert idem["secretsPreservedCount"] == 2

    (sec_dir / "api_dsn").write_text("mutated", encoding="utf-8")
    h3 = installer_mod.hash_secrets_directory(sec_dir)
    with pytest.raises(ValueError, match="secrets mutated"):
        installer_mod.verify_secret_hashes_unchanged(h1, h3)


def test_r2_05_installer_harness_run_all_success_and_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    harness = installer_mod.UserFacingInstallerE2EHarness(repo_root=REPO_ROOT, project="aiagent-r2inst-ok")
    harness_fail = installer_mod.UserFacingInstallerE2EHarness(repo_root=REPO_ROOT, project="aiagent-r2inst-fail")
    for _, _, fn in harness._step_dispatch():
        monkeypatch.setattr(harness, fn.__name__, lambda: {"ok": True})

    out_ok = tmp_path / "inst-ok.json"
    monkeypatch.setattr(installer_mod, "UserFacingInstallerE2EHarness", lambda **_kw: harness)
    rc_ok = installer_mod.main(["--out", str(out_ok)])
    assert rc_ok == 0
    rep_ok = json.loads(out_ok.read_text(encoding="utf-8"))
    assert rep_ok["campaign"] == "R2-05"
    assert rep_ok["installerEntrypoint"] == "deploy/scripts/install.sh"
    assert rep_ok["opsEntrypoint"] == "deploy/scripts/aiagent-ops"
    assert rep_ok["ok"] is True
    assert rep_ok["passedCount"] == 7

    # Failure in step 3 still executes step 7 teardown and exits 1
    teardown_ran = False
    for num, _, fn in harness_fail._step_dispatch():
        if num == 3:

            def _fail() -> dict[str, Any]:
                raise RuntimeError("schema mismatch")

            monkeypatch.setattr(harness_fail, fn.__name__, _fail)
        elif num == 7:

            def _td() -> dict[str, Any]:
                nonlocal teardown_ran
                teardown_ran = True
                return {"composeDownRc": 0, "workdirRemoved": True}

            monkeypatch.setattr(harness_fail, fn.__name__, _td)
        else:
            monkeypatch.setattr(harness_fail, fn.__name__, lambda: {"ok": True})

    out_fail = tmp_path / "inst-fail.json"
    monkeypatch.setattr(installer_mod, "UserFacingInstallerE2EHarness", lambda **_kw: harness_fail)
    rc_fail = installer_mod.main(["--out", str(out_fail)])
    assert rc_fail == 1
    assert teardown_ran is True
    rep_fail = json.loads(out_fail.read_text(encoding="utf-8"))
    assert rep_fail["ok"] is False
    assert rep_fail["passedCount"] == 3  # steps 1, 2, 7
    assert rep_fail["failedCount"] == 4  # steps 3..6


# ------------------------------------------------------------------ Hotfix Item 4: Binding Env Parity & Step 20 Live Revocation
def test_mandatory_binding_env_parity_across_all_three_docker_harnesses(tmp_path: Path) -> None:
    expected_keys = (
        "AIAGENT_DEPLOYMENT_IDENTITY",
        "AIAGENT_COMPOSE_PROJECT",
        "AIAGENT_ENGINE_IDENTITY",
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256",
    )
    assert e2e_mod.REQUIRED_BINDING_ENV_VARS == expected_keys
    assert installer_mod.REQUIRED_BINDING_ENV_VARS == expected_keys
    assert bench_mod.REQUIRED_BINDING_ENV_VARS == expected_keys

    # 1. docker_prod_e2e
    prod_h = e2e_mod.ProdComposeE2EHarness(repo_root=REPO_ROOT, project="aiagent-parity-prod")
    prod_h.compose_dir = tmp_path / "prod" / "deploy" / "compose"
    prod_h._engine_identity = "eng-prod-123"
    prod_h._effective_compose_sha = "a" * 64
    prod_env = prod_h._compose_env()
    for k in expected_keys:
        assert prod_env.get(k), f"docker_prod_e2e missing {k}"
    assert prod_env["AIAGENT_DEPLOYMENT_IDENTITY"] == "e2e-aiagent-parity-prod"
    assert prod_env["AIAGENT_COMPOSE_PROJECT"] == "aiagent-parity-prod"
    assert prod_env["AIAGENT_ENGINE_IDENTITY"] == "eng-prod-123"
    assert prod_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] == "a" * 64
    assert prod_env["AIAGENT_ATTESTATION_HOST_DIR"] == str(prod_h.compose_dir / "attestation")

    # 2. docker_installer_e2e (synced from .aiagent-deploy.json and attestation/isolation.json)
    inst_h = installer_mod.UserFacingInstallerE2EHarness(repo_root=REPO_ROOT, project="aiagent-parity-inst")
    inst_h.workdir = tmp_path / "inst"
    inst_compose = inst_h.workdir / "deploy" / "compose"
    (inst_compose / "attestation").mkdir(parents=True)
    (inst_compose / ".aiagent-deploy.json").write_text(
        json.dumps({"deploymentIdentity": "dep-inst-uuid", "dockerEngineId": "eng-inst-456"}),
        encoding="utf-8",
    )
    (inst_compose / "attestation" / "isolation.json").write_text(
        json.dumps(
            {
                "deploymentIdentity": "dep-inst-uuid",
                "engineIdentity": "eng-inst-456",
                "effectiveComposeSha256": "b" * 64,
            }
        ),
        encoding="utf-8",
    )
    inst_env = inst_h._base_env()
    for k in expected_keys:
        assert inst_env.get(k), f"docker_installer_e2e missing {k}"
    assert inst_env["AIAGENT_DEPLOYMENT_IDENTITY"] == "dep-inst-uuid"
    assert inst_env["AIAGENT_COMPOSE_PROJECT"] == "aiagent-parity-inst"
    assert inst_env["AIAGENT_ENGINE_IDENTITY"] == "eng-inst-456"
    assert inst_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] == "b" * 64
    assert inst_env["AIAGENT_ATTESTATION_HOST_DIR"] == str(inst_compose / "attestation")

    # 3. docker_compose_bench
    bench_compose = tmp_path / "bench" / "deploy" / "compose"
    bench_env = bench_mod.build_bench_binding_env(
        project="aiagent-parity-bench",
        compose_dir=bench_compose,
        engine_identity="eng-bench-789",
        effective_compose_sha256="c" * 64,
    )
    for k in expected_keys:
        assert bench_env.get(k), f"docker_compose_bench missing {k}"
    assert bench_env["AIAGENT_DEPLOYMENT_IDENTITY"] == "bench-aiagent-parity-bench"
    assert bench_env["AIAGENT_COMPOSE_PROJECT"] == "aiagent-parity-bench"
    assert bench_env["AIAGENT_ENGINE_IDENTITY"] == "eng-bench-789"
    assert bench_env["AIAGENT_EFFECTIVE_COMPOSE_SHA256"] == "c" * 64
    assert bench_env["AIAGENT_ATTESTATION_HOST_DIR"] == str(bench_compose / "attestation")


def test_step_20_live_revocation_and_recovery_report_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from aiagent_core import docker_attestation, ops

    workdir = tmp_path / "e2e-work"
    compose_dir = workdir / "deploy" / "compose"
    att_dir = compose_dir / "attestation"
    att_dir.mkdir(parents=True)
    att_dir_iso = att_dir / "isolation.json"
    root_iso = compose_dir / "isolation.json"

    initial_att = {
        "schemaVersion": "1.0",
        "mode": "docker",
        "attestationPhase": "full-runtime",
        "deploymentIdentity": "e2e-aiagent-step20",
        "engineIdentity": "eng-step20",
        "composeProject": "aiagent-step20",
        "effectiveComposeSha256": "d" * 64,
    }
    att_dir_iso.write_text(json.dumps(initial_att), encoding="utf-8")
    root_iso.write_text(json.dumps(initial_att), encoding="utf-8")

    harness = e2e_mod.ProdComposeE2EHarness(repo_root=REPO_ROOT, project="aiagent-step20")
    harness.workdir = workdir
    harness.compose_dir = compose_dir
    harness.compose_files = (
        compose_dir / "compose.yaml",
        compose_dir / "compose.core-2g.yaml",
        compose_dir / "compose.prod-e2e.test.yaml",
    )
    harness.bearer_token = "tok-step20-unit"
    harness.task_id = "01950000-0000-7000-8000-000000000010"
    harness._engine_identity = "eng-step20"
    harness._effective_compose_sha = "d" * 64

    monkeypatch.setattr(harness, "_load_attestation_keys", lambda: (b"k" * 32, b"k" * 32, "ed25519"))
    monkeypatch.setattr(harness, "_query_engine_identity", lambda: "eng-step20")
    monkeypatch.setattr(harness, "_effective_compose_sha256", lambda: "d" * 64)
    monkeypatch.setattr(e2e_mod.time, "sleep", lambda _s: None)

    req_counts = iter([2, 3, 3])
    monkeypatch.setattr(harness, "_count_e2e_world_requests", lambda: next(req_counts))
    monkeypatch.setattr(
        harness, "_probe_tool_gateway_revoked", lambda: ("ATTESTATION_REQUIRED", "ATTESTATION_REQUIRED")
    )
    monkeypatch.setattr(harness, "_check_cell_active_procs", lambda: {"browserProcs": [], "sandboxChildren": []})

    def _fake_psql(sql: str, *, timeout_s: int = 20) -> str:
        del timeout_s
        if "started_at IS NOT NULL" in sql:
            return "01950000-0000-7000-8000-000000000021|RUNNING|true"
        if "owner_user_id" in sql and "workspace_id" in sql and "FROM agent.tasks" in sql:
            return "01950000-0000-7000-8000-000000000001|01950000-0000-7000-8000-000000000002|01950000-0000-7000-8000-000000000003"
        if "gen_random_uuid()" in sql:
            return "01950000-0000-7000-8000-000000000099"
        if "INSERT INTO agent.schedules" in sql or "UPDATE agent.schedules" in sql:
            return ""
        if "agent.schedule_occurrences" in sql or "WHERE created_from_schedule_id =" in sql:
            return "0"
        if "queue.job_attempts" in sql:
            return "RUNNING|true|ATTESTATION_REVOKED|ATTESTATION_REVOKED"
        if "SELECT status_code FROM agent.runs" in sql:
            return "SUCCEEDED"
        raise AssertionError(f"unexpected SQL in test: {sql}")

    monkeypatch.setattr(harness, "_psql", _fake_psql)

    post_tasks_calls = {"n": 0}

    def _fake_http(
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_s: float = 15.0,
    ) -> tuple[int, dict[str, str], bytes]:
        del headers, body, timeout_s
        if method == "POST" and url.endswith("/v1/tasks"):
            post_tasks_calls["n"] += 1
            n = post_tasks_calls["n"]
            if n == 1:
                return 201, {}, json.dumps({"taskId": "01950000-0000-7000-8000-000000000020"}).encode("utf-8")
            if n == 2:
                return 503, {}, json.dumps({"code": "ATTESTATION_REQUIRED"}).encode("utf-8")
            if n == 3:
                # Legacy fallback prohibition check: attestation/isolation.json must have been unlinked!
                assert not att_dir_iso.exists()
                assert root_iso.exists()
                return 503, {}, json.dumps({"code": "ATTESTATION_REQUIRED"}).encode("utf-8")
            return 201, {}, json.dumps({"taskId": "01950000-0000-7000-8000-000000000030"}).encode("utf-8")
        if method == "GET" and url.endswith("/v1/tasks/01950000-0000-7000-8000-000000000020"):
            return (
                200,
                {},
                json.dumps({"run": {"id": "01950000-0000-7000-8000-000000000021", "state": "RUNNING"}}).encode("utf-8"),
            )
        return 200, {}, b"{}"

    monkeypatch.setattr(e2e_mod, "_http_request", _fake_http)

    def _fake_dc(*args: str, timeout_s: int = 240) -> subprocess.CompletedProcess[str]:
        del timeout_s
        if "api" in args:
            return subprocess.CompletedProcess(
                list(args), 0, stdout='["api_dsn", "attestation_verify_key"]\n', stderr=""
            )
        if "cell" in args:
            return subprocess.CompletedProcess(list(args), 0, stdout='["sandbox_rpc_key"]\n', stderr="")
        return subprocess.CompletedProcess(list(args), 0, stdout="", stderr="")

    monkeypatch.setattr(harness, "_dc", _fake_dc)
    monkeypatch.setattr(docker_attestation, "inspect_running_compose_project", lambda *_a, **_kw: ([], set()))
    monkeypatch.setattr(
        docker_attestation,
        "probe_live_compose_isolation",
        lambda *_a, **_kw: {
            "direct_egress_blocked": True,
            "rpc_authenticated": True,
            "landlock_enforced": True,
            "cgroup_enforced": True,
            "workspace_isolated": True,
            "details": {},
        },
    )
    monkeypatch.setattr(docker_attestation, "evaluate_container_posture", lambda *_a, **_kw: dict(initial_att))
    monkeypatch.setattr(docker_attestation, "sign_docker_attestation", lambda att, _k: {**att, "signature": "sig"})

    def _fake_write_att(target: Path, att: dict[str, Any], **_kw: Any) -> tuple[bool, tuple[str, ...]]:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(att), encoding="utf-8")
        return True, ()

    monkeypatch.setattr(docker_attestation, "write_attestation_atomically", _fake_write_att)
    monkeypatch.setattr(
        ops,
        "check_docker_attestation_drift",
        lambda *_a, **_kw: {"ok": True, "driftDetected": False, "reasons": []},
    )

    evidence = harness.step_20_verify_live_revocation_and_recovery()
    for key in e2e_mod.STEP_20_REQUIRED_EVIDENCE_KEYS:
        assert key in evidence, f"missing Step 20 evidence key: {key}"

    assert evidence["revokedPostTasksStatus"] == 503
    assert evidence["revokedPostTasksErrorCode"] == "ATTESTATION_REQUIRED"
    assert evidence["revokedGetTaskStatus"] == 200
    assert evidence["revocationAuditCode"] == "ATTESTATION_REVOKED"
    assert evidence["schedulerRejectedWhileRevoked"] is True
    assert evidence["schedulerOccurrencesWhileRevoked"] == 0
    assert evidence["toolGatewayBrowserCapRejectedCode"] == "ATTESTATION_REQUIRED"
    assert evidence["toolGatewaySandboxSubmitRejectedCode"] == "ATTESTATION_REQUIRED"
    assert evidence["cellActiveBrowserProcs"] == 0
    assert evidence["cellOrphanedSandboxProcs"] == 0
    assert evidence["noDuplicateExternalSideEffects"] is True
    assert evidence["legacyFallbackBlockedStatus"] == 503
    assert evidence["legacyFallbackProhibited"] is True
    assert evidence["recoveredPostTasksStatus"] == 201
    assert evidence["recoveredRunStatus"] == "SUCCEEDED"
    assert evidence["recoveredTaskCompleted"] is True
    assert evidence["driftDetected"] is False
    assert evidence["driftCheckElapsedMs"] >= 0.0
    assert evidence["signingKeyAbsentInApi"] is True
    assert evidence["signingKeyAbsentInCell"] is True
    assert evidence["verifyKeyPresentInApi"] is True
    assert evidence["usedEd25519"] is True
