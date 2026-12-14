"""Combined PostgreSQL integration suite (INT-J01..04): v28->v32 upgrade, role grants/RLS, multi-feature wiring & E2E."""

from __future__ import annotations

import asyncio
import hashlib
import http.server
import io
import json
import os
import secrets
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import admin, commands, control, migrate
from aiagent_core.commands import Scope
from aiagent_core.config import ConfigError
from aiagent_core.db import Database, connect
from aiagent_domain.rpcwire import RpcError
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.executors import from_env as executors_from_env
from aiagent_gateways.mcp_authority import SnapshotKey
from aiagent_gateways.mcp_executor import McpToolExecutor
from aiagent_gateways.model_gateway import ModelGateway, Route, SealedModelRequest
from aiagent_gateways.multimodal_executor import MultimodalToolExecutor
from aiagent_gateways.providers import FakeModelProvider
from aiagent_gateways.sentinel_port import LocalSentinel
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_mcp_adapter.egress import EgressRequest, ForwardProxyEgress, parse_target
from aiagent_mcp_adapter.errors import ErrorCode, McpError
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.limits import MmiLimits, mmi_availability_decision
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.service import MultimodalService
from aiagent_multimodal.store import PostgresStore, Principal
from aiagent_sentinel.authority import EgressConfig, Sentinel
from aiagent_sentinel.egress import EgressProxy
from aiagent_skills.digest import capability_digest
from aiagent_skills.pg_store import PostgresSkillStore, run_is_owned
from aiagent_skills.policy import validate_requested
from aiagent_skills.quarantine import QuarantineStore
from aiagent_skills.registry import SkillRegistry
from aiagent_skills.sources import upload_source
from conftest import PgEnv, drop_database, make_database
from mcp_adapter.helpers import entry, provider, snapshot

pytestmark = pytest.mark.pg


def test_combined_upgrade_from_v28_to_v52_and_role_grants(pg: PgEnv) -> None:
    del pg
    env = make_database("aiagent_v28_48")
    try:
        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        latest = migrate.APP_SCHEMA_VERSION
        assert latest == 80
        assert migrate.down(env.owner, 28) == list(range(latest, 28, -1))
        upgraded = migrate.up(env.owner)
        assert upgraded == list(range(29, latest + 1))
        assert migrate.down(env.owner, 32) == list(range(latest, 32, -1))
        assert migrate.up(env.owner) == list(range(33, latest + 1))
        with connect(env.owner) as c:
            migrate.check_compatible(c)
            rows = c.execute(
                "SELECT version, name FROM aiagent_meta.schema_migrations WHERE version >= 29 ORDER BY version"
            ).fetchall()
            assert [(int(r["version"]), str(r["name"])) for r in rows] == [
                (29, "autonomous_development"),
                (30, "mcp_authority"),
                (31, "skill_lifecycle"),
                (32, "multimodal_ingestion"),
                (33, "device_gateway_authority"),
                (34, "artifact_generation"),
                (35, "connector_framework"),
                (36, "intelligence_foundation"),
                (37, "change_intelligence"),
                (38, "event_ingestion"),
                (39, "next_wave_hardening"),
                (40, "next_wave_r2_hardening"),
                (41, "device_live_relay"),
                (42, "connector_mcp_live"),
                (43, "artifact_storage_and_mmi_verification"),
                (44, "intelligence_wex_canonical"),
                (45, "watch_event_automation_live"),
                (46, "marketplace_catalog_and_mcp_registry"),
                (47, "mem0_semantic_index"),
                (48, "wave3_r1_remediation"),
                (49, "ntlint_channel"),
                (50, "ntlint_dry_run_history"),
                (51, "ntlint_recipe_scope_metadata"),
                (52, "ntlint_dry_run_history_get"),
                (53, "backend_completion_durable"),
                (54, "r2_authority_and_settlement"),
                (55, "r4_goal_kinds_and_cost_fn"),
                (56, "r5_unknown_usage_guard"),
                (57, "r6_residual_closure"),
                (58, "r6_memory_and_c_closure"),
                (59, "r7_execution_closure"),
                (60, "r8_idempotent_memory_commit"),
                (61, "r9_extraction_idempotency_and_authority"),
                (62, "r9_final_safety_hotfix"),
                (63, "ui_spaces_v8"),
                (64, "ui_customization_releases"),
                (65, "ui_chat_runtime_and_cursor"),
                (66, "ui_customization_platform_v2"),
                (67, "r17_x_connector_sentinel_authority"),
                (68, "device_consents_workspace_read_native"),
                (69, "mmi_artifacts_audio_video_formats"),
                (70, "device_gateway_pairing_rls"),
                (71, "camp_k2_privacy_lifecycle"),
                (72, "camp_a_agent_runtime_closure"),
                (73, "camp_g_canonical_evidence"),
                (74, "camp_d_durable_takeover_authority"),
                (75, "camp_b_self_improvement_hooks_recipes_plugins"),
                (76, "camp_c_autonomy_closure"),
                (77, "camp_f_connector_quota_authority"),
                (78, "camp_e_software_factory_closure"),
                (79, "camp_h_external_channels_closure"),
                (80, "camp_j_device_routing_and_handoff"),
            ]
        # Verify least-privilege role connections succeed against the migrated schema.
        for role in ("api", "tool_gateway", "model_gateway", "runtime", "ops"):
            role_db = env.db(role, max_size=2)
            try:
                with role_db.conn() as rc:
                    assert rc.execute("SELECT 1").fetchone() is not None
            finally:
                role_db.close()
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env.name)


def test_combined_from_env_flag_off_vs_multi_enabled_and_production(
    pg: PgEnv,
    dbs: dict[str, Database],
    tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del pg
    cfg = EgressConfig.from_json(
        json.dumps(
            {
                "destinations": {
                    "mcp-loopback": {
                        "scheme": "http",
                        "host": "127.0.0.1",
                        "port": 18080,
                        "methods": ["POST", "GET", "DELETE"],
                        "allow_private": ["127.0.0.1"],
                        "identities": ["tool_gateway"],
                        "needs_permit": True,
                    }
                }
            }
        ),
        production=False,
    )
    sentinel = LocalSentinel(Sentinel(dbs["sentinel"], cfg, secrets.token_bytes(32)))

    # 1. Flags off + development profile keeps dev_github_pr only (MCP/Skills off, MMI test-disabled).
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_TOOL_ENABLED", "0")
    monkeypatch.delenv("AIAGENT_MCP_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_SKILLS_ENABLED", raising=False)
    off = executors_from_env(db=dbs["tool_gateway"], sentinel=sentinel)
    assert "dev_github_pr" in off
    assert "mcp" not in off and "skill" not in off and "multimodal" not in off

    # 2. All extensions enabled simultaneously do not overwrite each other.
    prov = provider(
        provider_id="combined_env_p",
        tenant_id=tenant["tenantId"],
        owner_user_id=tenant["userId"],
        endpoint="https://mcp.example.com/mcp",
        allow_loopback_for_tests=False,
    )
    monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
    monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EGRESS_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("AIAGENT_MCP_PROVIDERS_JSON", json.dumps([prov.model_dump(mode="json")]))
    monkeypatch.setenv("AIAGENT_SKILLS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_SKILL_QUARANTINE_DIR", str(tmp_path / "skill-q"))
    monkeypatch.setenv("AIAGENT_MULTIMODAL_TOOL_ENABLED", "1")

    multi = executors_from_env(db=dbs["tool_gateway"], sentinel=sentinel)
    assert {"dev_github_pr", "mcp", "skill", "multimodal"}.issubset(multi)
    assert isinstance(multi["mcp"], McpToolExecutor)
    assert multi["mcp"].allow_write_tools is False
    assert multi["mcp"].authority is not None
    assert multi["mcp"].authority.require_core_run is True

    # 3. Duplicate MCP provider_id fails closed at startup.
    monkeypatch.setenv(
        "AIAGENT_MCP_PROVIDERS_JSON",
        json.dumps([prov.model_dump(mode="json"), prov.model_dump(mode="json")]),
    )
    with pytest.raises(ConfigError, match="duplicate MCP provider_id"):
        executors_from_env(db=dbs["tool_gateway"], sentinel=sentinel)

    # 4. Production fails closed: MMI disabled + MCP loopback forbidden.
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    assert mmi_availability_decision(profile="production") == (False, "MMI_PRODUCTION_DISABLED")
    loopback_raw = {
        **prov.model_dump(mode="json"),
        "endpoint": "http://127.0.0.1:18080/mcp",
        "allow_loopback_for_tests": True,
    }
    monkeypatch.setenv("AIAGENT_MCP_PROVIDERS_JSON", json.dumps([loopback_raw]))
    with pytest.raises((ConfigError, ValueError)):
        executors_from_env(db=dbs["tool_gateway"], sentinel=sentinel)
    monkeypatch.delenv("AIAGENT_MCP_ENABLED", raising=False)
    prod_execs = executors_from_env(db=dbs["tool_gateway"], sentinel=sentinel)
    assert "multimodal" not in prod_execs


def test_combined_cross_feature_gateway_and_scope_isolation_on_pg(
    memory_pg: PgEnv,
    memory_dbs: dict[str, Database],
    memory_tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_MULTIMODAL_TOOL_ENABLED", "1")

    tenant_id = memory_tenant["tenantId"]
    owner_id = memory_tenant["userId"]
    workspace_id = memory_tenant["workspaceId"]

    # Setup Skill lifecycle (upload -> approve install -> approve enable).
    skill_store = PostgresSkillStore(memory_dbs["api"])
    quarantine = QuarantineStore(tmp_path / "skill-q")
    reg = SkillRegistry(
        skill_store,
        quarantine=quarantine,
        run_authorizer=lambda t, r, o: run_is_owned(memory_dbs["api"], t, r, o),
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "SKILL.md",
            f"---\nname: comb-skill-{tenant_id[-6:]}\ndescription: Combined PG skill\nversion: 1.0.0\n"
            "allowed-tools: tool:search\n---\n\n# Combined Skill Body\n\nSECRET-GUIDE-OK\n",
        )
    rel_id = reg.ingest(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        actor_user_id=owner_id,
        source=upload_source(buf.getvalue()).source,
        archive=buf.getvalue(),
        request_id="comb-ingest",
    ).release_id
    assert rel_id is not None
    rel = skill_store.get_release(tenant_id, rel_id)
    cap_dig = capability_digest(validate_requested(rel.manifest.requested_capabilities))
    app_inst = reg.record_approval(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        actor_user_id=owner_id,
        action="install",
        release_id=rel.id,
        expected_content_digest=rel.content_digest,
        policy_revision="policy:comb",
        expected_installation_revision=0,
        request_id="comb-app-i",
    )
    inst_id = reg.install(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        actor_user_id=owner_id,
        release_id=rel.id,
        approval=skill_store.get_approval(tenant_id, app_inst.result["approvalId"])[0],  # type: ignore[index]
        capability_digest_value=cap_dig,
        policy_revision="policy:comb",
        request_id="comb-inst",
    ).installation_id
    assert inst_id is not None
    inst = skill_store.get_installation(tenant_id, inst_id)
    app_en = reg.record_approval(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        actor_user_id=owner_id,
        action="enable",
        release_id=rel.id,
        expected_content_digest=rel.content_digest,
        policy_revision="policy:comb",
        expected_installation_revision=inst.record_version,
        installation_id=inst_id,
        request_id="comb-app-e",
    )
    reg.enable(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        actor_user_id=owner_id,
        installation_id=inst_id,
        approval=skill_store.get_approval(tenant_id, app_en.result["approvalId"])[0],  # type: ignore[index]
        capability_digest_value=cap_dig,
        policy_revision="policy:comb",
        expected_revision=inst.record_version,
        request_id="comb-en",
    )

    # Setup Multimodal CSV upload & succeeded parse job.
    mmi_store = PostgresStore(memory_dbs["api"])
    mmi_svc = MultimodalService(
        store=mmi_store,
        blobs=QuarantineBlobStore(tmp_path / "mmi-blobs", max_file_bytes=MmiLimits().max_file_bytes),
        executor=InProcessParserExecutor(),
    )
    principal = Principal(tenant_id, owner_id, workspace_id)
    csv_data = b"item,price\nwidget,420\n"
    csv_sha = hashlib.sha256(csv_data).hexdigest()
    up = mmi_svc.begin_upload(
        principal,
        original_filename="prices.csv",
        declared_media_type="text/csv",
        expected_bytes=len(csv_data),
        content_sha256=csv_sha,
        idempotency_key="comb-mmi-up",
    )
    mmi_svc.put_chunk(principal, up["uploadId"], 0, csv_data, csv_sha)
    art_id = mmi_svc.complete_upload(principal, up["uploadId"])["artifactId"]
    job = mmi_svc.start_parse(
        principal,
        art_id,
        request=MmiRequestV1(
            source_artifact_id=art_id,
            source=MmiSource(kind="user_upload", acquired_at="2026-01-01T00:00:00Z"),
            requested_fields=("amount",),
            idempotency_key="comb-mmi-req",
            deadline_at="2099-01-01T00:00:00Z",
        ),
        idempotency_key="comb-mmi-job",
    )
    finished = mmi_svc.run_job(principal, job.id, lease_owner="comb-worker")
    assert finished.status == "succeeded"

    # Setup MCP loopback HTTP upstream + Sentinel + EgressProxy + combined executors_from_env.
    seen_mcp_methods: list[str] = []

    class _McpServer(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            del format, args

        def do_GET(self) -> None:
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            msg = json.loads(body)
            method = str(msg.get("method", ""))
            seen_mcp_methods.append(method)
            req_id = msg.get("id")
            if method == "initialize":
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "comb-mcp", "version": "1.0"},
                        },
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "comb-sess-1")
            elif method == "notifications/initialized":
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            elif method == "tools/call":
                payload = json.dumps(
                    {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "comb-mcp-ok"}]}}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            else:
                payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _McpServer)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    up_port = int(upstream.server_address[1])
    up_url = f"http://127.0.0.1:{up_port}/mcp"

    ids = commands.submit_task(memory_dbs["api"], Scope(tenant_id, owner_id, workspace_id), "Combined cross-feature PG")
    claim = control.claim_run(memory_dbs["runtime"], tenant_id, ids["runId"], "w-comb")

    async def _run() -> None:
        cfg = EgressConfig.from_json(
            json.dumps(
                {
                    "destinations": {
                        "mcp-loopback": {
                            "scheme": "http",
                            "host": "127.0.0.1",
                            "port": up_port,
                            "methods": ["POST", "GET", "DELETE"],
                            "allow_private": ["127.0.0.1"],
                            "identities": ["tool_gateway"],
                            "needs_permit": True,
                        }
                    }
                }
            ),
            production=False,
        )
        sentinel = Sentinel(memory_dbs["sentinel"], cfg, secrets.token_bytes(32))
        proxy = EgressProxy(sentinel, cfg, resolver=lambda _h, _p: asyncio.sleep(0, result=["127.0.0.1"]))  # type: ignore[arg-type]
        proxy_port = await proxy.start("127.0.0.1", 0)
        try:
            prov = provider(
                provider_id="comb_mcp",
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                endpoint=up_url,
                allow_loopback_for_tests=True,
            )
            e = entry(
                provider_id="comb_mcp",
                tenant_id=tenant_id,
                owner_user_id=owner_id,
                risk_class="read",
                approval_required=False,
            )
            monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
            monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
            monkeypatch.setenv("AIAGENT_EGRESS_PROXY", f"http://127.0.0.1:{proxy_port}")
            monkeypatch.setenv("AIAGENT_MCP_PROVIDERS_JSON", json.dumps([prov.model_dump(mode="json")]))
            monkeypatch.setenv("AIAGENT_SKILLS_ENABLED", "1")
            monkeypatch.setenv("AIAGENT_SKILL_QUARANTINE_DIR", str(tmp_path / "skill-q"))

            local_sentinel = LocalSentinel(sentinel)
            wired = executors_from_env(db=memory_dbs["tool_gateway"], sentinel=local_sentinel)
            mcp_exec = wired["mcp"]
            assert isinstance(mcp_exec, McpToolExecutor)
            assert mcp_exec.authority is not None
            snap = snapshot(e, generation=1, config_epoch=1, endpoint_fingerprint=prov.endpoint_fingerprint)
            mcp_exec.authority.publish(SnapshotKey(tenant_id, owner_id, "comb_mcp"), snap, expected_generation=0)

            tool_gw = ToolGateway(memory_dbs["tool_gateway"], wired, sentinel=local_sentinel)
            model_gw = ModelGateway(
                memory_dbs["model_gateway"],
                {"fake": FakeModelProvider()},
                {"fake-gateway": [Route("fake", "f")]},
                mcp_authority=mcp_exec.authority,
            )

            assert len(tool_gw.list_run_skills(claim)) == 1
            assert [a["artifactId"] for a in tool_gw.list_run_multimodal_artifacts(claim)] == [art_id]

            # ModelGateway accepts Skill + Multimodal simultaneously on main stream, rejects on subagent.
            main_req = SealedModelRequest.from_wire(
                {
                    "claim": claim.to_wire(),
                    "stream": "main",
                    "system": "sys",
                    "model": "fake-gateway",
                    "messages": [{"kind": "user", "content": "hi"}],
                    "tools": ["search", "send_message", "skill_read", "ingest_file_readonly"],
                }
            )
            assert (await model_gw.complete(main_req))["message"]["kind"] == "assistant"
            sub_req = SealedModelRequest.from_wire(
                {
                    "claim": claim.to_wire(),
                    "stream": "subagent:researcher",
                    "system": "sys",
                    "model": "fake-gateway",
                    "messages": [{"kind": "user", "content": "hi"}],
                    "tools": ["search", "skill_read", "ingest_file_readonly"],
                }
            )
            with pytest.raises(RpcError, match="TOOL_SURFACE"):
                await model_gw.complete(sub_req)

            def _propose(call_id: str, name: str, args: dict[str, Any]) -> None:
                with memory_dbs["model_gateway"].tx() as c:
                    control.append_head(
                        c,
                        claim,
                        "assistant",
                        {
                            "kind": "assistant",
                            "content": "",
                            "tool_calls": [{"id": call_id, "name": name, "args": args}],
                        },
                        writer="test",
                        request_key=secrets.token_hex(32),
                    )

            # 1. Skill read with explicit capabilitiesAdvisoryOnly marker
            _propose("c-skill", "skill_read", {"installationId": inst_id})
            s_out = await tool_gw.submit(claim, "c-skill", "skill_read", {"installationId": inst_id})
            assert s_out["status"] == "DONE" and s_out["result"]["capabilitiesAdvisoryOnly"] is True
            assert "SECRET-GUIDE-OK" in s_out["result"]["text"]

            # 2. Multimodal read for same owner OK; other owner refused
            _propose("c-mmi", "ingest_file_readonly", {"artifactId": art_id, "query": "widget"})
            m_out = await tool_gw.submit(
                claim, "c-mmi", "ingest_file_readonly", {"artifactId": art_id, "query": "widget"}
            )
            assert m_out["status"] == "DONE" and m_out["result"]["untrustedData"] is True

            other = admin.add_user(memory_pg.owner, tenant_id)
            other_task = commands.submit_task(
                memory_dbs["api"], Scope(tenant_id, other["userId"], other["workspaceId"]), "cross owner mmi"
            )
            other_claim = control.claim_run(memory_dbs["runtime"], tenant_id, other_task["runId"], "w-other")
            assert tool_gw.list_run_multimodal_artifacts(other_claim) == []
            mmi_direct = MultimodalToolExecutor(memory_dbs["tool_gateway"])
            mmi_direct.context["eff-cross"] = {
                "tenant_id": other_claim.tenant_id,
                "owner_user_id": other_claim.owner_user_id,
                "task_id": other_claim.task_id,
                "run_id": other_claim.run_id,
                "lease_epoch": other_claim.lease_epoch,
                "goal_revision": other_claim.goal_revision,
                "worker_ref": other_claim.worker_ref,
                "restore_incarnation": other_claim.restore_incarnation,
            }
            with pytest.raises(ExecutorFailed, match="POLICY_DENIED"):
                await mmi_direct.execute("eff-cross", {"artifactId": art_id, "query": "widget"}, None)

            # 3. MCP single-use Sentinel permit + control permit smuggling block
            _propose("c-mcp", e.alias, {"text": "comb"})
            mcp_out = await tool_gw.submit(claim, "c-mcp", e.alias, {"text": "comb"})
            assert mcp_out["status"] == "DONE" and mcp_out["result"]["mcp"]["text"] == "comb-mcp-ok"
            assert seen_mcp_methods.count("tools/call") == 1

            ctrl_tok = sentinel.authorize_mcp_control(
                tenant_id, owner_id, "comb_mcp", "http", "127.0.0.1", up_port, "POST", "mcp_initialize"
            )
            raw_egress = ForwardProxyEgress(
                f"http://127.0.0.1:{proxy_port}",
                permit_issuer=mcp_exec.sessions.transport._permit_issuer,
                allowed_origins=frozenset({f"http://127.0.0.1:{up_port}"}),
                allow_loopback=True,
            )
            with pytest.raises(McpError) as smuggle_err:
                await raw_egress.send(
                    EgressRequest(
                        method="POST",
                        target=parse_target(up_url, allow_loopback=True),
                        headers=(("Accept", "application/json"), ("Content-Type", "application/json")),
                        body=json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call"}).encode(),
                    ),
                    permit=ctrl_tok,
                    timeout_s=5.0,
                    max_bytes=65536,
                )
            assert smuggle_err.value.code is ErrorCode.EGRESS_PRE_SEND_DENIED
        finally:
            await proxy.close()
            upstream.shutdown()
            upstream.server_close()

    asyncio.run(_run())


def test_combined_next_wave_end_to_end_pg(
    memory_pg: PgEnv,
    memory_dbs: dict[str, Database],
    memory_tenant: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime

    from aiagent_automation.change_intelligence import (
        ChangePolicy,
        ChangeSeriesKey,
        ChangeSnapshot,
        ChangeVersionConflict,
        FieldObservation,
        MoneyValue,
    )
    from aiagent_automation.change_store import PostgresChangeStore
    from aiagent_automation.pg_store import PostgresWatchStore
    from aiagent_automation.watch import DailyWatch
    from aiagent_domain import uuid7
    from aiagent_event_ingestion import (
        EventIngestionService,
        PostgresEventIngestionStore,
        load_secret_ring_from_env,
        sign_github_body,
    )
    from aiagent_gateways.extraction_executor import WebExtractionToolExecutor
    from aiagent_web_extraction.contracts import WebExtractionError
    from aiagent_web_extraction.service import OwnerPrincipal, PostgresWebArtifactStore

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", str(tmp_path / "artgen-blobs"))
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "1")

    tenant_id = memory_tenant["tenantId"]
    owner_id = memory_tenant["userId"]
    workspace_id = memory_tenant["workspaceId"]

    ids = commands.submit_task(memory_dbs["api"], Scope(tenant_id, owner_id, workspace_id), "Combined next-wave PG")
    claim = control.claim_run(memory_dbs["runtime"], tenant_id, ids["runId"], "w-next-wave")

    other = admin.add_user(memory_pg.owner, tenant_id)
    other_task = commands.submit_task(
        memory_dbs["api"], Scope(tenant_id, other["userId"], other["workspaceId"]), "Other owner next-wave PG"
    )
    other_claim = control.claim_run(memory_dbs["runtime"], tenant_id, other_task["runId"], "w-other-nw")

    # 1. WEX-01: Cross-process PG persistence & RLS owner isolation.
    wex_gw = WebExtractionToolExecutor(memory_dbs["tool_gateway"])
    fetch_ctx = {
        "tenant_id": claim.tenant_id,
        "owner_user_id": claim.owner_user_id,
        "task_id": claim.task_id,
        "run_id": claim.run_id,
        "lease_epoch": claim.lease_epoch,
        "goal_revision": claim.goal_revision,
        "worker_ref": claim.worker_ref,
        "restore_incarnation": claim.restore_incarnation,
    }
    wex_art_id = wex_gw.record_fetch_response(
        fetch_ctx,
        {
            "finalUrl": "https://example.com/item-pg",
            "status": 200,
            "html": '<html><head><title>Widget PG</title></head><body><span class="price">¥1,200</span></body></html>',
        },
    )
    assert wex_art_id is not None

    api_wex_store = PostgresWebArtifactStore(memory_dbs["api"])
    stored_wex = api_wex_store.get(OwnerPrincipal(tenant_id, owner_id, workspace_id), wex_art_id)
    assert stored_wex.artifact_id == wex_art_id
    with pytest.raises(WebExtractionError, match="NOT_FOUND"):
        api_wex_store.get(OwnerPrincipal(tenant_id, other["userId"], other["workspaceId"]), wex_art_id)

    # 2. INT-01: list_run_capabilities, ModelGateway main allow / subagent deny, ToolGateway dispatch.
    async def _run_gateway() -> None:
        wired = executors_from_env(db=memory_dbs["tool_gateway"])
        assert {"web_extraction", "intelligence", "artifact_gen"}.issubset(wired)
        tool_gw = ToolGateway(memory_dbs["tool_gateway"], wired)
        caps = tool_gw.list_run_capabilities(claim)
        assert sorted(caps) == ["generate_artifact", "intelligence_analyze", "web_extract_artifact"]

        model_gw = ModelGateway(
            memory_dbs["model_gateway"],
            {"fake": FakeModelProvider()},
            {"fake-gateway": [Route("fake", "f")]},
        )
        main_req = SealedModelRequest.from_wire(
            {
                "claim": claim.to_wire(),
                "stream": "main",
                "system": "sys",
                "model": "fake-gateway",
                "messages": [{"kind": "user", "content": "hi"}],
                "tools": ["search", "web_extract_artifact", "intelligence_analyze", "generate_artifact"],
            }
        )
        assert (await model_gw.complete(main_req))["message"]["kind"] == "assistant"
        for nw_tool in ("web_extract_artifact", "intelligence_analyze", "generate_artifact"):
            sub_req = SealedModelRequest.from_wire(
                {
                    "claim": claim.to_wire(),
                    "stream": "subagent:researcher",
                    "system": "sys",
                    "model": "fake-gateway",
                    "messages": [{"kind": "user", "content": "hi"}],
                    "tools": ["search", nw_tool],
                }
            )
            with pytest.raises(RpcError, match="TOOL_SURFACE"):
                await model_gw.complete(sub_req)

        def _propose(call_id: str, name: str, args: dict[str, Any]) -> None:
            with memory_dbs["model_gateway"].tx() as c:
                control.append_head(
                    c,
                    claim,
                    "assistant",
                    {"kind": "assistant", "content": "", "tool_calls": [{"id": call_id, "name": name, "args": args}]},
                    writer="test",
                    request_key=secrets.token_hex(32),
                )

        wex_args = {
            "artifactId": wex_art_id,
            "expectedFields": [
                {"key": "price", "kind": "money", "selectorKind": "css", "selector": "span.price"},
            ],
        }
        _propose("c-nw-wex", "web_extract_artifact", wex_args)
        wex_out = await tool_gw.submit(claim, "c-nw-wex", "web_extract_artifact", wex_args)
        assert wex_out["status"] == "DONE"
        assert wex_out["result"]["provenanceKind"] == "SERVER_FETCH"
        assert wex_out["result"]["evidence"] and wex_out["result"]["evidence"][0]["verifiedAcquisition"] is True

        now_iso = datetime.now(UTC).isoformat()
        intl_args = {
            "action": "analyze",
            "entityKind": "product",
            "records": [
                {
                    "source_id": "src-pg-1",
                    "listing_id": "list-pg-1",
                    "title": "Widget PG",
                    "extractor_revision": "v1",
                    "fetched_at": now_iso,
                    "currency": "JPY",
                    "price_minor": 1200,
                    "evidence_ref": {
                        "evidence_id": "ev-pg-1",
                        "source_id": "src-pg-1",
                        "fetched_at": now_iso,
                    },
                }
            ],
        }
        _propose("c-nw-intl", "intelligence_analyze", intl_args)
        intl_out = await tool_gw.submit(claim, "c-nw-intl", "intelligence_analyze", intl_args)
        assert intl_out["status"] == "DONE"

        art_args = {
            "format": "html",
            "fileName": "next_wave_pg.html",
            "plan": {
                "title": "Next Wave PG",
                "language": "en",
                "sections": [{"heading": "Summary", "paragraphs": ["Verified PG integration."]}],
            },
        }
        _propose("c-nw-art", "generate_artifact", art_args)
        art_out = await tool_gw.submit(claim, "c-nw-art", "generate_artifact", art_args)
        assert art_out["status"] == "CONFIRMED"
        gen_art_id = art_out["result"]["artifact"]["artifactId"]
        with memory_dbs["api"].tx(tenant=tenant_id) as c:
            job_row = c.execute(
                "SELECT idempotency_key, request_digest FROM agent.generated_artifact_jobs"
                " WHERE tenant_id=%s AND artifact_id=%s",
                (tenant_id, gen_art_id),
            ).fetchone()
            assert job_row is not None
            assert str(job_row["idempotency_key"]).startswith("tool:")
            assert job_row["request_digest"] is not None

        assert other_claim.owner_user_id != claim.owner_user_id

    asyncio.run(_run_gateway())

    # 3. CHG-01: Server provenance requirement, digest conflict 409/412, and cross-owner 404 on PG.
    now_utc = datetime.now(UTC)
    watch_id = str(uuid7())
    PostgresWatchStore(memory_dbs["api"], owner_user_id=owner_id, workspace_id=workspace_id).register(
        DailyWatch(watch_id, tenant_id, 1, "Asia/Tokyo", 9, 0, now_utc.isoformat(), 5)
    )
    chg_store = PostgresChangeStore(memory_dbs["api"])
    skey = ChangeSeriesKey(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        target_id="target-pg-1",
        entity_mapping_ref="map-pg-1",
        locale="ja-JP",
        region="JP",
        session_profile="anon",
        condition="new",
        currency="JPY",
        extractor_revision="v1",
    )
    snap_ok = ChangeSnapshot(
        snapshot_id="snap-pg-1",
        observation_id="obs-pg-1",
        watch_id=watch_id,
        watch_definition_revision=1,
        series_key=skey,
        status="ok",
        retrieved_at=now_utc,
        observed_at=now_utc,
        fields=(FieldObservation("price", "price", MoneyValue(1200, "JPY")),),
        provenance="SERVER_OBSERVATION",
    )
    first_dec = chg_store.evaluate_and_record(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        workspace_id=workspace_id,
        watch_id=watch_id,
        snapshot=snap_ok,
        policy=ChangePolicy(),
        now=now_utc,
    )
    assert first_dec["baseline"]["version"] == 1

    snap_tampered = ChangeSnapshot(
        snapshot_id="snap-pg-1",
        observation_id="obs-pg-1",
        watch_id=watch_id,
        watch_definition_revision=1,
        series_key=skey,
        status="ok",
        retrieved_at=now_utc,
        observed_at=now_utc,
        fields=(FieldObservation("price", "price", MoneyValue(999, "JPY")),),
        provenance="SERVER_OBSERVATION",
    )
    with pytest.raises(ChangeVersionConflict, match="OBSERVATION_DIGEST_CONFLICT"):
        chg_store.evaluate_and_record(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            workspace_id=workspace_id,
            watch_id=watch_id,
            snapshot=snap_tampered,
            policy=ChangePolicy(),
            now=now_utc,
        )

    assert chg_store.get_watch_detail(tenant_id=tenant_id, owner_user_id=other["userId"], watch_id=watch_id) is None

    # 4. EVT-02/03: PG replay dedupe, wrong-owner lease fencing, and valid dispatch creating 1 task.
    evt_store = PostgresEventIngestionStore(
        memory_dbs["api"],
        key_ring=load_secret_ring_from_env(profile="test"),
    )
    evt_svc = EventIngestionService(evt_store)
    sub, secret = evt_svc.create_subscription(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        workspace_id=workspace_id,
        provider="github",
        provider_stable_identity="octo/pg-repo",
        event_types=["push"],
        goal_template="Review PG push update.",
        now=now_utc,
    )
    assert secret is not None
    evt_svc.transition_status(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        subscription_id=sub.subscription_id,
        action="enable",
        now=now_utc,
    )
    gh_body = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "deadbeef1234",
            "repository": {"id": 42, "full_name": "octo/pg-repo"},
            "sender": {"id": 99},
            "head_commit": {
                "message": "release pg-v1",
                "timestamp": now_utc.isoformat(),
                "url": "https://github.com/octo/pg-repo/commit/deadbeef",
            },
        }
    ).encode("utf-8")
    sig = sign_github_body(secret, gh_body)
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta

    from aiagent_event_ingestion import EventValidationError
    from aiagent_gateways.artifact_gen_executor import ArtifactGenToolExecutor

    # M2 / R2-03: Concurrent GitHub webhooks with identical body + distinct delivery IDs deduplicate atomically.
    barrier = threading.Barrier(2)

    def _concurrent_ingest(delivery_id: str) -> Any:
        barrier.wait(timeout=5)
        return evt_svc.ingest_webhook(
            sub.subscription_ref,
            raw_body=gh_body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "push",
                "X-GitHub-Delivery": delivery_id,
                "X-Hub-Signature-256": sig,
            },
            now=now_utc,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        conc = list(pool.map(_concurrent_ingest, ["deliv-pg-conc-1", "deliv-pg-conc-2"]))
    assert sorted(r.status for r in conc) == ["accepted", "duplicate"]
    assert len({r.receipt.receipt_id for r in conc}) == 1

    # Replay after 24h (>600s) stays persistently deduplicated, and tampered event header fails closed.
    in_late = evt_svc.ingest_webhook(
        sub.subscription_ref,
        raw_body=gh_body,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "deliv-pg-late",
            "X-Hub-Signature-256": sig,
        },
        now=now_utc + timedelta(hours=24),
    )
    assert in_late.status == "duplicate"
    assert in_late.receipt.receipt_id == conc[0].receipt.receipt_id

    with pytest.raises(EventValidationError, match="GITHUB_EVENT_PAYLOAD_MISMATCH"):
        evt_svc.ingest_webhook(
            sub.subscription_ref,
            raw_body=gh_body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "release",
                "X-GitHub-Delivery": "deliv-pg-tamper",
                "X-Hub-Signature-256": sig,
            },
            now=now_utc,
        )

    with memory_dbs["api"].tx(tenant=tenant_id) as c:
        rec_cnt = c.execute(
            "SELECT count(*) AS n FROM agent.event_ingress_receipts WHERE tenant_id=%s AND subscription_id=%s",
            (tenant_id, sub.subscription_id),
        ).fetchone()
        assert rec_cnt is not None and int(rec_cnt["n"]) == 1

    leased = evt_store.claim_next_receipt(
        worker_id="pg-worker-a",
        lease_seconds=60.0,
        max_attempts=3,
        tenant_id=tenant_id,
        subscription_id=sub.subscription_id,
    )
    assert leased is not None
    assert (
        evt_store.settle_receipt_tx(
            leased,
            expected_lease_epoch=leased.lease_epoch,
            expected_claim_owner="pg-worker-wrong",
            now=now_utc,
        )
        is None
    )
    dispatched = evt_store.settle_receipt_tx(
        leased,
        expected_lease_epoch=leased.lease_epoch,
        expected_claim_owner="pg-worker-a",
        now=now_utc,
    )
    assert dispatched is not None and dispatched.decision == "dispatch" and dispatched.task_id is not None
    with memory_dbs["api"].tx(tenant=tenant_id) as c:
        task_row = c.execute(
            "SELECT id, owner_user_id FROM agent.tasks WHERE tenant_id=%s AND id=%s",
            (tenant_id, dispatched.task_id),
        ).fetchone()
        assert task_row is not None and str(task_row["owner_user_id"]) == owner_id

    # 5. M3 / R2-04: Single-TX publish fence rejects cancel between blob write and DB commit on PG.
    task2 = commands.submit_task(memory_dbs["api"], Scope(tenant_id, owner_id, workspace_id), "M3 artgen fence PG")
    claim2 = control.claim_run(memory_dbs["runtime"], tenant_id, task2["runId"], "w-art-fence")
    art_exec = ArtifactGenToolExecutor(memory_dbs["tool_gateway"], blob_root=tmp_path / "artgen-fence")
    svc_art = art_exec._get_service()
    orig_put_blob = svc_art.blobs.put_blob

    def _cancel_after_blob(principal: Any, artifact_id: str, data: bytes) -> tuple[str, str, int]:
        res = orig_put_blob(principal, artifact_id, data)
        commands.cancel(memory_dbs["api"], Scope(tenant_id, owner_id, workspace_id), task2["taskId"])
        return res

    svc_art.blobs.put_blob = _cancel_after_blob  # type: ignore[method-assign]
    art_exec.context["eff-m3-fence"] = {
        "tenant_id": claim2.tenant_id,
        "owner_user_id": claim2.owner_user_id,
        "task_id": claim2.task_id,
        "run_id": claim2.run_id,
        "lease_epoch": claim2.lease_epoch,
        "goal_revision": claim2.goal_revision,
        "worker_ref": claim2.worker_ref,
        "restore_incarnation": claim2.restore_incarnation,
    }
    with pytest.raises(ExecutorFailed, match="CANCELLED"):
        asyncio.run(
            art_exec.execute(
                "eff-m3-fence",
                {
                    "format": "html",
                    "fileName": "fenced_pg.html",
                    "plan": {
                        "title": "Fenced",
                        "language": "en",
                        "sections": [{"heading": "H", "paragraphs": ["P"]}],
                    },
                },
                None,
            )
        )
    with memory_dbs["api"].tx(tenant=tenant_id) as c:
        pub_cnt = c.execute(
            "SELECT count(*) AS n FROM agent.generated_artifacts WHERE tenant_id=%s AND run_id=%s",
            (tenant_id, claim2.run_id),
        ).fetchone()
        assert pub_cnt is not None and int(pub_cnt["n"]) == 0
        fjob = c.execute(
            "SELECT status, artifact_id FROM agent.generated_artifact_jobs WHERE tenant_id=%s AND run_id=%s",
            (tenant_id, claim2.run_id),
        ).fetchone()
        assert fjob is not None and fjob["status"] == "cancelled" and fjob["artifact_id"] is None
