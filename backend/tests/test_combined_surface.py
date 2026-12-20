"""Combined integration tests (INT-J01..J04): unified migrations, flag-off baseline, and additive tool surface."""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import config, migrate
from aiagent_domain import tools as domain_tools
from aiagent_runtime import adapter as runtime_adapter
from aiagent_runtime.agent import (
    STUBS,
    build_graph,
    format_multimodal_catalog,
    format_skill_catalog,
    make_mcp_tools,
    tool_surface,
)


def test_migrations_sequential_0001_to_latest() -> None:
    mig_dir = migrate.default_dir()
    files = sorted(p.name for p in mig_dir.iterdir() if p.is_file())
    ups: dict[int, str] = {}
    downs: dict[int, str] = {}
    for name in files:
        match = re.fullmatch(r"(\d{4})_(.+)\.(up|down)\.sql", name)
        assert match is not None, f"unexpected migration file name: {name}"
        ver = int(match.group(1))
        slug = match.group(2)
        kind = match.group(3)
        bucket = ups if kind == "up" else downs
        assert ver not in bucket, f"duplicate migration version {ver:04d} ({kind})"
        bucket[ver] = slug
    latest = migrate.APP_SCHEMA_VERSION
    assert latest >= 1
    expected = list(range(1, latest + 1))
    assert sorted(ups) == expected
    assert sorted(downs) == expected
    assert ups == downs
    assert ups[1] == "initial"


def test_combined_flag_off_and_production_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.browser_observe_routes import browser_live_observe_enabled
    from aiagent_api.change_routes import change_intelligence_enabled
    from aiagent_api.marketplace_routes import marketplace_availability_decision
    from aiagent_api.skills import skill_lifecycle_enabled
    from aiagent_artifact_generation.contracts import artgen_availability_decision
    from aiagent_automation.watch_runner import watch_auto_dispatch_availability_decision
    from aiagent_connectors.service import connector_availability_decision
    from aiagent_core.config import semantic_autosave_availability_decision, semantic_memory_availability_decision
    from aiagent_event_ingestion.contracts import event_ingestion_availability_decision
    from aiagent_gateways.device_executor import device_real_drivers_enabled
    from aiagent_gateways.executors import from_env as executors_from_env
    from aiagent_gateways.mcp_executor import mcp_from_env
    from aiagent_intelligence import intelligence_availability_decision
    from aiagent_multimodal.limits import mmi_availability_decision
    from aiagent_web_extraction.service import web_extraction_availability_decision

    for var in (
        "AIAGENT_MCP_ENABLED",
        "MCP_ADAPTER_ENABLED",
        "AIAGENT_SKILLS_ENABLED",
        "AIAGENT_MMI_ENABLED",
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        "AIAGENT_DEVICE_GATEWAY_ATTESTED",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED",
        "AIAGENT_ARTIFACT_GEN_ENABLED",
        "AIAGENT_ARTIFACT_GEN_ATTESTED_WORKER",
        "AIAGENT_CONNECTORS_ENABLED",
        "AIAGENT_WEB_EXTRACTION_ENABLED",
        "AIAGENT_WEB_EXTRACTION_ISOLATED_ATTESTED",
        "AIAGENT_INTELLIGENCE_ENABLED",
        "AIAGENT_INTELLIGENCE_ALLOW_PRODUCTION",
        "AIAGENT_CHANGE_INTELLIGENCE_ENABLED",
        "AIAGENT_EVENT_INGESTION_ENABLED",
        "AIAGENT_EVENT_INGESTION_ALLOW_PRODUCTION",
        "AIAGENT_WATCH_AUTO_DISPATCH_ENABLED",
        "AIAGENT_MARKETPLACE_ENABLED",
        "AIAGENT_MEMORY_SEMANTIC_ENABLED",
        "AIAGENT_MEMORY_AUTOSAVE_ENABLED",
        "AIAGENT_PROFILE",
    ):
        monkeypatch.delenv(var, raising=False)

    assert skill_lifecycle_enabled() is False
    assert browser_live_observe_enabled() is False
    assert change_intelligence_enabled() is False
    assert watch_auto_dispatch_availability_decision(profile="development") == (
        False,
        "WATCH_AUTO_DISPATCH_DISABLED",
    )
    assert watch_auto_dispatch_availability_decision(profile="production", enabled=True) == (
        False,
        "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED",
    )
    assert semantic_memory_availability_decision(profile="development") == (False, "MEMORY_SEMANTIC_DISABLED")
    assert semantic_memory_availability_decision(profile="production", enabled=True) == (
        False,
        "MEMORY_SEMANTIC_PRODUCTION_DISABLED",
    )
    assert semantic_autosave_availability_decision(profile="development") == (False, "MEMORY_SEMANTIC_DISABLED")
    assert semantic_autosave_availability_decision(profile="production", enabled=True) == (
        False,
        "MEMORY_SEMANTIC_DISABLED",
    )
    assert marketplace_availability_decision(profile="development") == (False, "MARKETPLACE_DISABLED")
    assert marketplace_availability_decision(profile="production", enabled=True) == (
        False,
        "MARKETPLACE_PRODUCTION_DISABLED",
    )
    assert mcp_from_env(None, None) is None
    assert mmi_availability_decision(profile="production") == (False, "MMI_PRODUCTION_DISABLED")
    assert device_real_drivers_enabled(profile="production") == (False, "DEVICE_REAL_DRIVERS_DISABLED")
    assert artgen_availability_decision(profile="development") == (False, "ARTGEN_DISABLED")
    assert artgen_availability_decision(profile="production", enabled_env="1") == (False, "ARTGEN_PRODUCTION_DISABLED")
    assert connector_availability_decision(profile="production") == (False, "CONNECTORS_DISABLED")
    assert web_extraction_availability_decision(profile="development") == (False, "WEB_EXTRACTION_DISABLED")
    assert web_extraction_availability_decision(profile="production", enabled=True) == (
        False,
        "WEB_EXTRACTION_PRODUCTION_DISABLED",
    )
    assert intelligence_availability_decision(profile="development") == (False, "INTELLIGENCE_DISABLED")
    assert intelligence_availability_decision(profile="production", enabled=True) == (
        False,
        "INTELLIGENCE_PRODUCTION_DISABLED",
    )
    assert event_ingestion_availability_decision(profile="development") == (False, "EVENT_INGESTION_DISABLED")
    assert event_ingestion_availability_decision(profile="production", enabled=True) == (
        False,
        "EVENT_INGESTION_PRODUCTION_DISABLED",
    )

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    execs_off = executors_from_env(db=None, sentinel=None)
    assert "mcp" not in execs_off
    assert "skill" not in execs_off
    assert "multimodal" not in execs_off
    assert "device" not in execs_off
    assert "web_extraction" not in execs_off
    assert "artifact_gen" not in execs_off
    assert "connector" not in execs_off
    assert "intelligence" not in execs_off

    # Device real drivers are NOT wired into the normal runtime factory even when enabled in development (M1 / R2-02).
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    dev_execs = executors_from_env(db=object(), sentinel=None)  # type: ignore[arg-type]
    assert "device" not in dev_execs
    assert "dev_github_pr" in dev_execs

    # Production with valid fixture isolation attestation + vault + proxy + ALL *_ENABLED=1 MUST FAIL CLOSED (M1).
    att_file = tmp_path / "isolation.json"
    att_file.write_text(json.dumps({k: True for k in config.REQUIRED_ATTESTATION}), encoding="utf-8")
    key_file = tmp_path / "connector.keys"
    key_file.write_text(json.dumps({"active": "v1", "keys": {"v1": "00" * 32}}), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    monkeypatch.setenv("AIAGENT_CONNECTOR_KEYS_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_EGRESS_PROXY", "http://127.0.0.1:9999")
    for k in (
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED",
        "AIAGENT_DEVICE_GATEWAY_ATTESTED",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED",
        "AIAGENT_ARTIFACT_GEN_ENABLED",
        "AIAGENT_ARTIFACT_GEN_ATTESTED_WORKER",
        "AIAGENT_CONNECTORS_ENABLED",
        "AIAGENT_WEB_EXTRACTION_ENABLED",
        "AIAGENT_WEB_EXTRACTION_ISOLATED_ATTESTED",
        "AIAGENT_INTELLIGENCE_ENABLED",
        "AIAGENT_INTELLIGENCE_ALLOW_PRODUCTION",
        "AIAGENT_CHANGE_INTELLIGENCE_ENABLED",
        "AIAGENT_EVENT_INGESTION_ENABLED",
        "AIAGENT_EVENT_INGESTION_ALLOW_PRODUCTION",
        "AIAGENT_WATCH_AUTO_DISPATCH_ENABLED",
        "AIAGENT_MARKETPLACE_ENABLED",
        "AIAGENT_MEMORY_SEMANTIC_ENABLED",
        "AIAGENT_MEMORY_AUTOSAVE_ENABLED",
    ):
        monkeypatch.setenv(k, "1")
    assert connector_availability_decision(profile="production") == (False, "CONNECTORS_PRODUCTION_DISABLED")
    assert marketplace_availability_decision(profile="production") == (False, "MARKETPLACE_PRODUCTION_DISABLED")
    assert artgen_availability_decision(profile="production") == (False, "ARTGEN_PRODUCTION_DISABLED")
    assert web_extraction_availability_decision(profile="production") == (False, "WEB_EXTRACTION_PRODUCTION_DISABLED")
    assert intelligence_availability_decision(profile="production") == (False, "INTELLIGENCE_PRODUCTION_DISABLED")
    assert change_intelligence_enabled(profile="production") is False
    assert watch_auto_dispatch_availability_decision(profile="production") == (
        False,
        "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED",
    )
    assert semantic_memory_availability_decision(profile="production") == (
        False,
        "MEMORY_SEMANTIC_PRODUCTION_DISABLED",
    )
    assert semantic_autosave_availability_decision(profile="production") == (
        False,
        "MEMORY_SEMANTIC_PRODUCTION_DISABLED",
    )
    assert event_ingestion_availability_decision(profile="production") == (
        False,
        "EVENT_INGESTION_PRODUCTION_DISABLED",
    )
    assert device_real_drivers_enabled(profile="production") == (False, "DEVICE_PRODUCTION_DISABLED")
    assert browser_live_observe_enabled() is False
    prod_execs = executors_from_env(db=object(), sentinel=None)  # type: ignore[arg-type]
    assert not {"device", "web_extraction", "artifact_gen", "connector", "intelligence"} & set(prod_execs)
    assert {"mock_search", "http_fetch", "dev_github_pr"}.issubset(prod_execs)

    # Default / development baseline graph tool surfaces are preserved intact.
    assert tool_surface(build_graph("default", None)) == {"tools": ["read_file", "search", "send_message", "task"]}
    assert tool_surface(build_graph("development", None)) == {
        "tools": ["dev_github_pr", "read_file", "sandbox_exec", "search", "task"]
    }
    assert {
        "dev_github_pr",
        "skill_read",
        "ingest_file_readonly",
        "device_inspect_readonly",
        "device_action",
        "web_extract_artifact",
        "generate_artifact",
        "connector_invoke_readonly",
        "intelligence_analyze",
    }.issubset(domain_tools.TOOLS)


def test_combined_surface_composes_mcp_skill_and_multimodal_additively(monkeypatch: pytest.MonkeyPatch) -> None:
    mcp_specs = [
        {
            "name": "mcp_demo_echo",
            "description": "Echo tool from MCP provider.",
            "parameters": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
        }
    ]
    skills = [
        {
            "installationId": "01940000-0000-7000-8000-000000000001",
            "name": "repo-guide",
            "version": "1.0.0",
            "description": "Style guide",
        }
    ]
    artifacts = [
        {
            "artifactId": "01940000-0000-7000-8000-000000000002",
            "format": "pdf",
            "displayName": "spec.pdf",
        }
    ]

    extra_tools = [
        *make_mcp_tools(mcp_specs),
        STUBS["skill_read"],
        STUBS["ingest_file_readonly"],
    ]
    prompt = "\n\n".join([format_skill_catalog(skills), format_multimodal_catalog(artifacts)])
    graph = build_graph("default", None, extra_tools=extra_tools, extra_system_prompt=prompt)
    assert tool_surface(graph) == {
        "tools": ["ingest_file_readonly", "mcp_demo_echo", "read_file", "search", "send_message", "skill_read", "task"]
    }

    # Verify adapter.run_segment composes MCP + Skills + Multimodal into a single build_graph invocation.
    captured: dict[str, Any] = {}

    class _FakeGraph:
        async def ainvoke(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {}

    def _capture_build_graph(
        profile: str,
        checkpointer: Any,
        *,
        max_input_tokens: int = 200_000,
        extra_tools: Any = None,
        extra_system_prompt: str = "",
    ) -> _FakeGraph:
        captured["profile"] = profile
        captured["extra_tools"] = [t.name for t in (extra_tools or ())]
        captured["extra_system_prompt"] = extra_system_prompt
        return _FakeGraph()

    class _FakeToolRpc:
        async def call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
            del payload
            if method == "tool.list_mcp_tools":
                return {"tools": mcp_specs}
            if method == "tool.list_run_skills":
                return {"skills": skills}
            if method == "tool.list_run_multimodal_artifacts":
                return {"artifacts": artifacts}
            raise AssertionError(f"unexpected rpc method: {method}")

    class _FakeGw:
        tool = _FakeToolRpc()

    class _FakeDb:
        @contextmanager
        def conn(self) -> Any:
            yield None

    class _StopAfterGraphBuild(RuntimeError):
        pass

    async def _fake_context_eligible(_rc: Any) -> Any:
        return None

    async def _fake_maybe_compact(_rc: Any, *, auto_if_needed: bool = True) -> Any:
        del auto_if_needed
        return None

    monkeypatch.setattr(runtime_adapter, "build_graph", _capture_build_graph)
    monkeypatch.setattr(runtime_adapter, "context_eligible", _fake_context_eligible)
    monkeypatch.setattr(runtime_adapter, "maybe_compact_context", _fake_maybe_compact)
    monkeypatch.setattr(runtime_adapter.control, "framework_ref", lambda *_args: None)
    monkeypatch.setattr(runtime_adapter.control, "discard_framework_ref", lambda *_args: None)
    monkeypatch.setattr(
        runtime_adapter.control, "transcript", lambda *_args: (_ for _ in ()).throw(_StopAfterGraphBuild())
    )

    class _Claim:
        tenant_id = "t1"
        owner_user_id = "u1"
        task_id = "task1"
        run_id = "run1"
        lease_epoch = 1
        goal_revision = 1
        worker_ref = "w1"
        restore_incarnation = 1

        def to_wire(self) -> dict[str, Any]:
            return {
                "tenantId": self.tenant_id,
                "ownerUserId": self.owner_user_id,
                "taskId": self.task_id,
                "runId": self.run_id,
                "leaseEpoch": self.lease_epoch,
                "goalRevision": self.goal_revision,
                "workerRef": self.worker_ref,
                "restoreIncarnation": self.restore_incarnation,
            }

    rt = runtime_adapter.DeepAgentsRuntime(_FakeDb(), "postgresql://unused", _FakeGw())  # type: ignore[arg-type]
    outcome = asyncio.run(rt.run_segment(_Claim(), "default"))  # type: ignore[arg-type]
    assert outcome.status == "REBUILD"

    assert captured["profile"] == "default"
    assert sorted(captured["extra_tools"]) == ["ingest_file_readonly", "mcp_demo_echo", "skill_read"]
    assert "<enabled_skills>" in captured["extra_system_prompt"]
    assert "repo-guide@1.0.0" in captured["extra_system_prompt"]
    assert "spec.pdf" in captured["extra_system_prompt"]
    assert "ingest_file_readonly" in captured["extra_system_prompt"]

    # INT-01: When Next-Wave tool flags are enabled, run_segment queries tool.list_run_capabilities additively
    # (never exposing device_* stubs and preserving flag-off defaults above).
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")

    class _FakeToolRpcNextWave:
        async def call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
            del payload
            if method == "tool.list_mcp_tools":
                return {"tools": []}
            if method == "tool.list_run_skills":
                return {"skills": []}
            if method == "tool.list_run_multimodal_artifacts":
                return {"artifacts": []}
            if method == "tool.list_run_capabilities":
                return {"tools": ["generate_artifact", "web_extract_artifact", "intelligence_analyze"]}
            raise AssertionError(f"unexpected rpc method: {method}")

    class _FakeGwNextWave:
        tool = _FakeToolRpcNextWave()

    rt_nw = runtime_adapter.DeepAgentsRuntime(_FakeDb(), "postgresql://unused", _FakeGwNextWave())  # type: ignore[arg-type]
    assert asyncio.run(rt_nw.run_segment(_Claim(), "default")).status == "REBUILD"  # type: ignore[arg-type]
    assert sorted(captured["extra_tools"]) == ["generate_artifact", "intelligence_analyze", "web_extract_artifact"]
    assert "device_action" not in captured["extra_tools"]
    assert "device_inspect_readonly" not in captured["extra_tools"]


def test_mcp_from_env_rejects_duplicate_and_mismatched_provider_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json

    from aiagent_core.config import ConfigError
    from aiagent_gateways.mcp_executor import mcp_from_env

    class _ReadyAuthority:
        def __init__(self, _db: Any, *, require_core_run: bool = True) -> None:
            self.require_core_run = require_core_run

        def schema_ready(self) -> bool:
            return True

    monkeypatch.setattr("aiagent_gateways.mcp_authority.PostgresMcpAuthority", _ReadyAuthority)
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
    monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EGRESS_PROXY", "http://127.0.0.1:3128")

    prov = {
        "provider_id": "dup_p",
        "tenant_id": "01940000-0000-7000-8000-000000000001",
        "owner_user_id": "01940000-0000-7000-8000-000000000002",
        "display_name": "Dup MCP",
        "endpoint": "http://127.0.0.1:18080/mcp",
        "allow_loopback_for_tests": True,
    }
    monkeypatch.setenv("AIAGENT_MCP_PROVIDERS_JSON", _json.dumps([prov, prov]))
    with pytest.raises(ConfigError, match="duplicate MCP provider_id"):
        mcp_from_env(object(), object())

    monkeypatch.setenv("AIAGENT_MCP_PROVIDERS_JSON", _json.dumps({"other_key": prov}))
    with pytest.raises(ConfigError, match="mismatches provider_id"):
        mcp_from_env(object(), object())


def test_skill_executor_capability_is_advisory_and_dev_pr_receipt_url_strict() -> None:
    from types import SimpleNamespace

    from aiagent_gateways.dev_github_executor import validate_pr_receipt
    from aiagent_gateways.skill_executor import SkillToolExecutor

    release = SimpleNamespace(
        manifest=SimpleNamespace(requested_capabilities=["tool:search", "tool:dev_github_pr", "tool:nonexistent"])
    )
    decision = SkillToolExecutor._effective_decision(release, "default")
    # Default profile exposes search & send_message; dev_github_pr and nonexistent must not survive.
    assert sorted(decision.effective) == ["tool:search"]

    common_kwargs = {
        "expected_repo": "org/repo",
        "expected_branch": "feat/x",
        "expected_sha": "a" * 40,
        "expected_base": "main",
        "expected_draft": True,
        "expected_title": "PR",
        "expected_body": "Body",
        "api_host": "api.github.com",
    }
    base_item = {
        "number": 12,
        "html_url": "https://github.com/org/repo/pull/12",
        "head": {"sha": "a" * 40, "ref": "feat/x", "repo": {"full_name": "org/repo"}},
        "base": {"ref": "main", "repo": {"full_name": "org/repo"}},
        "draft": True,
        "title": "PR",
        "body": "Body",
    }
    assert validate_pr_receipt(base_item, **common_kwargs) == (12, "https://github.com/org/repo/pull/12")
    for bad_url in (
        "http://github.com/org/repo/pull/12",
        "https://user@github.com/org/repo/pull/12",
        "https://github.com:8443/org/repo/pull/12",
        "https://github.com/org/repo/pull/12?x=1",
        "https://github.com/org/repo/pull/12#frag",
        "https://github.com:[invalid/org/repo/pull/12",
    ):
        assert validate_pr_receipt({**base_item, "html_url": bad_url}, **common_kwargs) is None


def test_wave3_cross_area_wiring_wex_to_automation_marketplace_and_mem0(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from datetime import UTC, datetime, timedelta

    from aiagent_automation.change_adapters import DefaultObservationProjectionAdapter
    from aiagent_connectors.adapters import make_https_json_manifest
    from aiagent_connectors.contracts import ConnectorScope
    from aiagent_connectors.credentials import CredentialVaultCrypto, SecretMaterial
    from aiagent_connectors.service import ConnectorService
    from aiagent_connectors.store import InMemoryConnectorStore
    from aiagent_context import Scope
    from aiagent_gateways.providers import FakeEmbeddingProvider
    from aiagent_memory import (
        MemoryRecord,
        MemoryRetriever,
        MockConsent,
        MockMemoryRepository,
        MockRetention,
        MockSources,
    )
    from aiagent_memory.mem0_adapter import InMemorySemanticVectorStore, Mem0SemanticAdapter
    from aiagent_web_extraction.contracts import ResponseArtifact, WebExtractionError
    from aiagent_web_extraction.service import InMemoryWebArtifactStore, OwnerPrincipal, WebExtractionService

    # 1) AI-04/05 -> AI-06: Verified WEX ExtractResult + StoredWebArtifact projects to canonical ChangeSnapshot.
    wex_store = InMemoryWebArtifactStore()
    wex_svc = WebExtractionService(store=wex_store)
    owner = OwnerPrincipal(
        tenant_id="01940000-0000-7000-8000-000000000001",
        owner_user_id="01940000-0000-7000-8000-000000000011",
        workspace_id="01940000-0000-7000-8000-000000000002",
    )
    html_bytes = b'<html><body><span class="price">3,500\xe5\x86\x86</span></body></html>'
    server_art = ResponseArtifact.from_bytes(
        content_bytes=html_bytes,
        base_url="https://shop.example.test/item/combined",
        provenance_kind="SERVER_FETCH",
    )
    stored_srv = wex_svc.register_artifact(owner, server_art)
    job_srv = wex_svc.create_job(owner, stored_srv.artifact_id)
    finished_srv = wex_svc.run_job(owner, job_srv.job_id)
    assert finished_srv.status == "SUCCEEDED" and finished_srv.result is not None

    obs_adapter = DefaultObservationProjectionAdapter()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    snap, _policy = obs_adapter.project_observation(
        watch_id="w-combined-1",
        watch_definition_revision=1,
        tenant_id=owner.tenant_id,
        owner_user_id=owner.owner_user_id,
        payload={
            "wexExtractResult": finished_srv.result,
            "wexStoredArtifact": stored_srv,
            "workspaceId": owner.workspace_id,
            "targetId": "hotel-a",
            "currency": "JPY",
        },
        default_now=now,
        provenance="SERVER_OBSERVATION",
    )
    assert snap.provenance == "SERVER_OBSERVATION"
    assert snap.raw_html_sha256 == server_art.source_digest

    user_art = ResponseArtifact.from_bytes(
        content_bytes=html_bytes,
        base_url="https://shop.example.test/item/user",
        provenance_kind="USER_PROVIDED",
    )
    stored_user = wex_svc.register_artifact(owner, user_art)
    job_user = wex_svc.create_job(owner, stored_user.artifact_id)
    finished_user = wex_svc.run_job(owner, job_user.job_id)
    assert finished_user.result is not None
    with pytest.raises(WebExtractionError, match="UNVERIFIED_ACQUISITION"):
        obs_adapter.project_observation(
            watch_id="w-combined-2",
            watch_definition_revision=1,
            tenant_id=owner.tenant_id,
            owner_user_id=owner.owner_user_id,
            payload={
                "wexExtractResult": finished_user.result,
                "wexStoredArtifact": stored_user,
                "workspaceId": owner.workspace_id,
                "targetId": "hotel-a",
                "currency": "JPY",
            },
            default_now=now,
            provenance="SERVER_OBSERVATION",
        )

    # 2) AI-03 -> AI-07: ConnectorService exposes secret-free marketplace provider summaries.
    conn_scope = ConnectorScope(owner.tenant_id, owner.owner_user_id, owner.workspace_id)
    conn_svc = ConnectorService(store=InMemoryConnectorStore(), crypto=CredentialVaultCrypto({"v1": b"K" * 32}, "v1"))
    manifest = make_https_json_manifest(
        provider_id="gh_combined",
        display_name="GitHub Combined",
        origin="https://api.github.com",
        operation_id="get_repo",
        path_pattern="/repos/{owner}/{repo}",
        input_schema={"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}}},
        credential_type="oauth2",
        scope="repo:status",
    )
    conn_svc.publish_staged_manifest(conn_scope, manifest, reviewer_id="sec-admin")
    conn_svc.bind_credential(
        conn_scope,
        provider_id="gh_combined",
        material=SecretMaterial(credential_type="oauth2", _access_token="tok_secret_value"),
        granted_scopes=("repo:status",),
    )
    summaries = conn_svc.list_marketplace_provider_summaries(conn_scope)
    by_id = {s["providerId"]: s for s in summaries}
    assert "gh_combined" in by_id
    assert "tok_secret_value" not in json.dumps(summaries)

    # 3) AI-08 -> Memory/Context: Mem0 semantic adapter retrieves canonical MEMORY_DATA without ~/.mem0 leakage.
    fake_home = tmp_path / "isolated-home"
    fake_home.mkdir()
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MEM0_DIR", str(tmp_path / "mem0-dir"))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    class _EmbedPort:
        model_version = "fake:embed-v1:64"
        dimensions = 64

        def __init__(self) -> None:
            self._prov = FakeEmbeddingProvider(dimensions=64)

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
            del tenant_id, owner_id, task_id, deadline_ms
            vec, _ = self._prov.embed_sync("embed-v1", text, purpose=purpose)
            return tuple(vec)

    mem_scope = Scope("tenant-1", "owner-1", "task-1", "run-1")
    rec = MemoryRecord(
        ref="mem:combined",
        tenant_id="tenant-1",
        owner_id="owner-1",
        scope_task_id="task-1",
        text="likes scenic walking",
        source_refs=("source:known",),
        observed_at="2026-11-10T00:00:00Z",
        expires_at=(datetime.now(UTC) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        status="active",
        revision=1,
    )
    repo = MockMemoryRepository((rec,))
    sem_adapter = Mem0SemanticAdapter(_EmbedPort(), InMemorySemanticVectorStore(), restore_incarnation=1, min_score=0.2)
    sem_adapter.index_record(rec, task_id="task-1", source_epoch=2)
    retriever = MemoryRetriever(
        repo,
        consent=MockConsent(True),
        retention=MockRetention(True),
        sources=MockSources({"source:known"}),
        semantic=sem_adapter,
    )
    ret = retriever.read(mem_scope, query="morning stroll", recipient="fake", now=now)
    assert [p.ref for p in ret.projections] == ["mem:combined"]
    assert ret.projections[0].trust_tier == "MEMORY_DATA"
    assert not (fake_home / ".mem0").exists()
