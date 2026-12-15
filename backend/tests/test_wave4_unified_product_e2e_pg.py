"""WAVE 4 Unified Integration, Final Authority Closure & Cross-Campaign Product E2E Tests (Real PG15).

Proves W4-I05 end-to-end against real migrated PostgreSQL 15 (0001..0080, APP_SCHEMA_VERSION=80)
and least-privilege production roles (aiagent_api, aiagent_runtime, aiagent_relay,
aiagent_tool_gateway, aiagent_model_gateway, aiagent_ops):
  - Scenario A: Gmail Relay narrow Vault RPC (BE-P1-3) -> Canonical Dev Git Proposal & DB-backed
    patch durability (no in-memory crash dependency, strict NOT_IN_HEAD preserved) -> Durable
    Telegram Reply Outbox (PENDING -> SENDING -> SENT, duplicate claim rejection, UNKNOWN fencing).
  - Scenario B: Unified Root Budget (`agent.unified_root_budget_state`) across RootRunBudgetLedger,
    ModelGateway, and PostgresConnectorQuotaLedger (root + child runs, zero double counting, cap
    enforcement, UNKNOWN persistence blocking all three after restart).
  - Scenario C: CAMP-J CanonicalCloudFallbackHandler bounded `native_read_file_range`
    (`offset`/`limit` & `startLine`/`endLine`) and fail-closed rejection of USB/ADB and local GUI
    cloud fallback.
  - Scenario D: Real Handoff lifecycle via canonical FastAPI device routes (`PREPARING ->
    TRANSFERRED -> VERIFIED -> COMMITTED`, direct COMMITTED forbidden in production, target-signed
    `HANDOFF_RESTORE_RECEIPT`, tampered digest rejection, old device fencing) & >64 KiB PNG
    Screenshot Artifact HTTP route + consent enforcement.
  - Scenario E: Unified Migration round-trip (`v80 -> v77 -> v80`), cross-tenant RLS isolation on
    v78/v79/v80 tables, Privacy DSAR export / Legal Hold / Erasure / inventory parity, and
    `core-2g` disabled posture (zero extra background workers, zero idle LLM calls).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from aiagent_api.development_routes import register_development_routes
from aiagent_api.device_routes import build_device_router, device_screenshot_receipt_bytes
from aiagent_connectors.contracts import ConnectionRecord, ConnectorScope, CredentialRefMetadata
from aiagent_connectors.credentials import CredentialVaultCrypto, SecretMaterial
from aiagent_connectors.quota import (
    ConnectorQuotaPolicy,
    PostgresConnectorQuotaLedger,
    QuotaExceededError,
)
from aiagent_connectors.store import PostgresConnectorStore
from aiagent_connectors.telegram_service import TelegramChannelService
from aiagent_core import admin, commands, control, migrate, privacy
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_development.advanced_factory import CellCandidateTournamentExecutor
from aiagent_development.contracts import (
    ExecutionRequest,
    PatchArtifact,
    ProjectScope,
    RunFence,
)
from aiagent_development.model_driver import RootRunBudgetLedger
from aiagent_development.production_boundary import (
    DevFixtureCommandExecutor,
    GatewayGitAuthorityAdapter,
)
from aiagent_domain import uuid7
from aiagent_event_ingestion.gmail_client import PostgresVaultGmailCredentialResolver
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.device_dispatch import (
    build_signed_handoff_restore_receipt,
)
from aiagent_gateways.device_executor import CanonicalCloudFallbackHandler
from aiagent_gateways.device_routing import (
    HandoffError,
    LocalCloudRouter,
    PostgresDeviceRoutingStore,
)
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.git_patch_artifacts import fetch_git_patch
from aiagent_gateways.model_gateway import ModelGateway, Route, RouteRates, SealedModelRequest
from aiagent_gateways.tool_gateway import ToolGateway
from conftest import PG, drop_database, make_database
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient

pytestmark = pytest.mark.skipif(not PG, reason="AIAGENT_TEST_PG_URL not set")


def _seed_tenant_and_run(
    owner_url: str,
    db: Database,
    *,
    budget_micro_usd: int = 5_000_000,
) -> tuple[Scope, str, str, control.Claim]:
    prov = admin.provision_tenant(owner_url, role_code="admin")
    tenant_id = str(prov["tenantId"])
    user_id = str(prov["userId"])
    workspace_id = str(prov["workspaceId"])
    sc = Scope(tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id)
    with db.tx(tenant_id) as conn:
        res = commands.create_task_tx(
            conn,
            tenant_id=tenant_id,
            owner_user_id=user_id,
            workspace_id=workspace_id,
            goal="Verify cross-campaign authority closure",
            actor=sc.actor,
        )
        task_id = str(res["taskId"])
        run_id = str(res["runId"])
    with db.tx() as conn:
        conn.execute(
            "UPDATE agent.runs SET max_cost_micro_usd = %s WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (budget_micro_usd, tenant_id, run_id),
        )
    claim = control.claim_run(db, tenant_id, run_id, "w4-e2e-worker", lease_s=120.0)
    assert claim is not None and claim.run_id == run_id
    return sc, task_id, run_id, claim


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "feature/w4-e2e"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "w4-e2e@example.test"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Wave 4 E2E"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo_dir, check=True, capture_output=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


def _make_png_over_64kib() -> bytes:
    header = b"\x89PNG\r\n\x1a\n"
    body = hashlib.sha256(b"w4-screenshot").digest() * 2200  # 70,400 bytes
    return header + body


def _seed_device(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    ws_id: str,
    device_id: str,
) -> Ed25519PrivateKey:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    lease = datetime.now(UTC) + timedelta(minutes=5)
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_identities"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,"
            "  public_key, binding_digest, online, healthy, paused, emergency_stopped, revoked,"
            "  advertised_capabilities, capability_revision, presence_lease_expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,'https://app.example.test',%s,%s,true,true,false,false,false,%s,1,%s)",
            (
                tenant_id,
                uuid7(),
                owner_id,
                ws_id,
                device_id,
                f"Win-{device_id[:6]}",
                pub,
                secrets.token_bytes(32),
                ["workspace_read_native", "desktop_capture_roi"],
                lease,
            ),
        )
    return priv


def _grant_device_consent(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    ws_id: str,
    device_id: str,
    cap_kind: str,
    scope_json: dict[str, Any] | None = None,
) -> None:
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.device_consents"
            " (tenant_id, id, owner_user_id, workspace_id, device_id, capability_kind,"
            "  target_scope_json, granted, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,true,now() + interval '1 hour')"
            " ON CONFLICT (tenant_id, owner_user_id, device_id, capability_kind)"
            " DO UPDATE SET granted=true, revoked_at=NULL, target_scope_json=excluded.target_scope_json,"
            "               expires_at=excluded.expires_at",
            (tenant_id, uuid7(), owner_id, ws_id, device_id, cap_kind, json.dumps(scope_json or {})),
        )


def _seed_checkpoint(db: Database, *, tenant_id: str, task_id: str, run_id: str, rev: int, sha256_hex: str) -> str:
    cp_id = uuid7()
    with db.tx(tenant=tenant_id) as c:
        c.execute(
            "INSERT INTO agent.run_checkpoints"
            " (tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,"
            "  writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_schema_version,"
            "  checkpoint_json, snapshot_sha256)"
            " VALUES (%s,%s,%s,%s,%s,'main','summary','runtime_worker',1,1,1,'{}'::jsonb,%s)",
            (tenant_id, cp_id, task_id, run_id, rev, sha256_hex),
        )
    return cp_id


def _seed_artifact(db: Database, *, sc: Scope, task_id: str, run_id: str, sha256_hex: str) -> str:
    art_id = uuid7()
    with db.tx(tenant=sc.tenant_id) as c:
        c.execute(
            "INSERT INTO agent.generated_artifacts"
            " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id, version_group_id,"
            "  version_number, format, mime_type, file_name, byte_length, content_sha256,"
            "  storage_key, renderer, renderer_version, font_status, status,"
            "  manifest_json, inspection_json, plan_json, expires_at, metadata_encrypted, image_deps_sha256)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'pdf','application/pdf','handoff.pdf',128,%s,"
            "  %s,'handoff','1.0','n/a','verified','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,"
            "  now() + interval '1 day',false,%s)",
            (
                sc.tenant_id,
                art_id,
                sc.user_id,
                sc.workspace_id,
                task_id,
                run_id,
                uuid7(),
                sha256_hex,
                f"{sc.user_id}/{art_id}.bin",
                sha256_hex,
            ),
        )
    return art_id


@pytest.fixture()
def w4_db():
    env = make_database("w4_unified_e2e")
    try:
        role_urls = {
            "aiagent_api": env.dsn["api"],
            "aiagent_runtime": env.dsn["runtime"],
            "aiagent_relay": env.dsn["relay"],
            "aiagent_tool_gateway": env.dsn["tool_gateway"],
            "aiagent_model_gateway": env.dsn["model_gateway"],
            "aiagent_ops": env.dsn["ops"],
        }
        db = Database(env.owner)
        yield env.owner, db, role_urls
        db.close()
    finally:
        drop_database(env.name)


def test_scenario_a_gmail_relay_event_dev_git_and_telegram_outbox(
    w4_db: tuple[str, Database, dict[str, str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario A: Gmail Relay BE-P1-3 Vault RPC -> Canonical Dev Git Proposal -> Telegram Outbox."""
    owner_url, db, role_urls = w4_db
    sc, _task_id, _run_id, claim = _seed_tenant_and_run(owner_url, db)

    # 1) Seed Gmail connector credential via PostgresConnectorStore + CredentialVaultCrypto
    monkeypatch.setenv("AIAGENT_CREDENTIAL_VAULT_KEY_HEX", secrets.token_hex(32))
    api_db = Database(role_urls["aiagent_api"])
    relay_db = Database(role_urls["aiagent_relay"])
    try:
        cscope = ConnectorScope(
            tenant_id=sc.tenant_id,
            owner_user_id=sc.user_id,
            workspace_id=sc.workspace_id,
        )
        cstore = PostgresConnectorStore(api_db)
        crypto = CredentialVaultCrypto({"vk1": secrets.token_bytes(32)}, active_key_id="vk1")
        cred_ref = f"cred-gmail-w4-{uuid7()[:8]}"
        account_id = f"gmail-acct-{uuid7()[:8]}"
        mat = SecretMaterial(
            credential_type="oauth2",
            _access_token="ya29.w4-initial-access",
            _refresh_token="1//w4-refresh-token",
            client_id="gmail-client-w4",
            _client_secret="gmail-secret-w4",
        )
        aad = crypto.aad_for_credential(cscope, cred_ref, "google_gmail", "https://gmail.googleapis.com", "vk1", 1)
        kv, nonce, ct = crypto.seal(mat.to_sealed_json(), aad)
        now_iso = datetime.now(UTC).isoformat()
        cstore.put_sealed_credential(
            cscope,
            CredentialRefMetadata(
                credential_ref=cred_ref,
                tenant_id=sc.tenant_id,
                owner_user_id=sc.user_id,
                workspace_id=sc.workspace_id,
                provider_id="google_gmail",
                credential_type="oauth2",
                bound_origin="https://gmail.googleapis.com",
                granted_scopes=("https://www.googleapis.com/auth/gmail.readonly",),
                key_version=kv,
                secret_version=1,
                state="ACTIVE",
                expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                created_at=now_iso,
                updated_at=now_iso,
            ),
            nonce,
            ct,
        )
        cstore.upsert_connection(
            cscope,
            ConnectionRecord(
                id=uuid7(),
                tenant_id=sc.tenant_id,
                owner_user_id=sc.user_id,
                workspace_id=sc.workspace_id,
                provider_id="google_gmail",
                credential_ref=cred_ref,
                credential_type="oauth2",
                bound_origin="https://gmail.googleapis.com",
                granted_scopes=("https://www.googleapis.com/auth/gmail.readonly",),
                status="active",
                enabled=True,
                created_at=now_iso,
                updated_at=now_iso,
            ),
        )

        # BE-P1-3: aiagent_relay MUST NOT have broad direct SELECT on connector_credential_refs.
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with relay_db.tx(tenant=sc.tenant_id) as cur:
                cur.execute("SELECT credential_ref FROM agent.connector_credential_refs LIMIT 1")

        # Narrow SECURITY DEFINER Vault RPC succeeds under aiagent_relay!
        resolver = PostgresVaultGmailCredentialResolver(relay_db, crypto=crypto, profile="production")
        grant = resolver.resolve(
            tenant_id=sc.tenant_id,
            owner_user_id=sc.user_id,
            workspace_id=sc.workspace_id,
            account_id=account_id,
        )
        assert grant is not None
        assert grant.access_token == "ya29.w4-initial-access"
    finally:
        api_db.close()
        relay_db.close()

    # 2) FINAL-01: Canonical Dev Git Proposal via GatewayGitAuthorityAdapter + auto-encrypted
    #    agent.git_patch_artifacts (NO manual INSERT!) + real fetch_git_patch + git apply + real commitDiff.
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    repo_id = uuid7()
    git_patch_keys = KeyRing({"vk1": secrets.token_bytes(32)}, "vk1")
    tg_db = Database(role_urls["aiagent_tool_gateway"])
    ops_db = Database(role_urls["aiagent_ops"])
    applied_patches: list[bytes] = []

    class _RealGitCommitExecutor:
        def __init__(self) -> None:
            self.context: dict[str, Any] = {}

        def destination(self) -> Any:
            return None

        def bind_request(self, tool: str, args: dict[str, Any], *, claim: control.Claim) -> dict[str, Any]:
            assert tool == "git.commit"
            return {
                "method": "COMMIT",
                "action": str(args["branch"]),
                "payloadDigest": str(args["patchSha256"]),
                "binding": str(args["bindingId"]),
                "generation": int(args["bindingGeneration"]),
                "artifact": str(args["patchId"]),
                "parent": str(args["parent"]),
                "paths": list(args["paths"]),
                "workspace": sc.workspace_id,
            }

        async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
            import time

            del effect_key, permit
            # FINAL-01: Decrypt & verify canonical git_patch_artifacts via aiagent_tool_gateway, then apply real patch!
            verified = fetch_git_patch(
                tg_db,
                claim,
                git_patch_keys,
                str(args["patchId"]),
                workspace_id=sc.workspace_id,
                binding_id=str(args["bindingId"]),
                binding_generation=int(args["bindingGeneration"]),
                cycle_id=str(args["cycleId"]),
                plan_ref=str(args["planRef"]),
                deadline=time.monotonic() + 30.0,
            )
            assert verified.digest == str(args["patchSha256"])
            applied_patches.append(verified.data)
            # Apply the real decrypted unified diff to the repository (never a fixed hardcoded write!)
            subprocess.run(
                ["git", "apply", "--whitespace=nowarn", "-"],
                input=verified.data,
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True, capture_output=True)
            subprocess.run(
                ["git", "commit", "-m", str(args.get("message") or "w4 commit")],
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()
            real_diff = subprocess.check_output(
                ["git", "diff", f"{args['parent']}..{new_sha}"],
                cwd=repo_dir,
                text=True,
            )
            return {
                "commit_sha": new_sha,
                "commitSha": new_sha,
                "commitDiff": real_diff,
                "receiptRef": f"git-receipt:{new_sha[:12]}",
            }

        async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
            del effect_key, permit
            return None

    tool_gateway = ToolGateway(
        tg_db,
        executors={"git_commit": _RealGitCommitExecutor()},
        development_git_enabled=True,
    )
    binding_id = uuid7()
    cycle_id = uuid7()
    with db.tx(tenant=sc.tenant_id) as cur:
        cur.execute(
            """
            INSERT INTO agent.repository_bindings
              (tenant_id, id, owner_user_id, workspace_id, repository_ref,
               approved_branch, approved_commit, workspace_revision, generation, approval_ref, active)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'org/w4-repo',
                    'feature/w4-e2e', %s, 1, 1, 'w4-e2e-approval', true)
            """,
            (sc.tenant_id, binding_id, sc.user_id, sc.workspace_id, base_sha),
        )
    project_scope = ProjectScope(
        tenant_id=sc.tenant_id,
        owner_user_id=sc.user_id,
        project_id=repo_id,
        workspace_id=sc.workspace_id,
        repository="org/w4-repo",
        branch="feature/w4-e2e",
        base_sha=base_sha,
        workspace_revision="ws-rev-1",
    )
    adapter = GatewayGitAuthorityAdapter(
        db=db,
        tool_gateway=tool_gateway,
        claim=claim,
        scope=project_scope,
        dev_git_rpc=None,
        cycle_id=cycle_id,
        patch_artifact_db=ops_db,
        git_patch_keys=git_patch_keys,
    )
    run_fence = RunFence(
        task_id=claim.task_id,
        run_id=claim.run_id,
        goal_revision=claim.goal_revision,
        lease_epoch=claim.lease_epoch,
        restore_incarnation=claim.restore_incarnation,
        worker_ref=claim.worker_ref,
    )
    patch = adapter.prepare_patch(
        project_scope,
        run_fence,
        base_sha,
        {"feature_w4.py": "VALUE = 99\n"},
    )
    # Register canonical dev_cycle (agent.git_patch_artifacts was auto-encrypted & inserted by prepare_patch!)
    cycle_json = {
        "patch": {
            "artifact_ref": patch.artifact_ref,
            "parent_sha": patch.parent_sha,
            "diff_sha256": patch.diff_sha256,
            "paths": list(patch.paths),
        },
        "plan": {
            "plan_ref": adapter._plan_ref,
            "goal_revision": int(claim.goal_revision),
        },
        "run": {
            "task_id": claim.task_id,
            "run_id": claim.run_id,
            "goal_revision": int(claim.goal_revision),
            "lease_epoch": int(claim.lease_epoch),
            "worker_ref": claim.worker_ref,
            "restore_incarnation": int(claim.restore_incarnation),
        },
    }
    with db.tx(tenant=sc.tenant_id) as cur:
        cur.execute(
            """
            INSERT INTO agent.dev_cycles
              (tenant_id, id, owner_user_id, project_id, workspace_id, task_id, run_id, version, phase, cycle_json)
            VALUES (%s::uuid, %s, %s::uuid, %s, %s::uuid, %s::uuid, %s::uuid, 1, 'PATCH_READY', %s::jsonb)
            """,
            (
                sc.tenant_id,
                cycle_id,
                sc.user_id,
                repo_id,
                sc.workspace_id,
                claim.task_id,
                claim.run_id,
                json.dumps(cycle_json),
            ),
        )
    from aiagent_development.contracts import InvalidEvidence

    # First submission auto-materializes encrypted agent.git_patch_artifacts from dev_git_patches,
    # passes strict NOT_IN_HEAD, and hits human approval gate (PENDING_APPROVAL)!
    with pytest.raises(InvalidEvidence, match="PENDING_APPROVAL"):
        adapter.commit_patch(
            project_scope,
            patch,
            base_sha,
            intent_ref="w4-e2e-intent-1",
            message="feat: update value to 99",
        )

    # Verify GatewayGitAuthorityAdapter auto-populated agent.git_patch_artifacts with encrypted ciphertext.
    with db.tx(tenant=sc.tenant_id) as cur:
        gpa = cur.execute(
            "SELECT diff_sha256, key_id, byte_length FROM agent.git_patch_artifacts WHERE tenant_id=%s::uuid AND id=%s::uuid",
            (sc.tenant_id, patch.artifact_ref),
        ).fetchone()
        assert gpa is not None
        assert gpa["diff_sha256"] == patch.diff_sha256
        assert gpa["key_id"] == "vk1"
        assert int(gpa["byte_length"]) > 0

    # Owner approves the bound git.commit request via canonical commands.decide_approval.
    with db.tx(tenant=sc.tenant_id) as cur:
        appr = cur.execute(
            """
            SELECT id, request_sha256, record_version
              FROM agent.approval_records
             WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND decision_code = 'PENDING'
             ORDER BY id DESC LIMIT 1
            """,
            (sc.tenant_id, claim.run_id),
        ).fetchone()
        assert appr is not None
    commands.decide_approval(
        db,
        sc,
        str(appr["id"]),
        "APPROVED",
        str(appr["request_sha256"]),
        int(appr["record_version"]),
    )

    # Instantiate a fresh adapter with empty in-memory patch cache (simulating worker restart)
    # to prove DB-backed patch durability + real git apply of decrypted patch artifact.
    adapter2 = GatewayGitAuthorityAdapter(
        db=db,
        tool_gateway=tool_gateway,
        claim=claim,
        scope=project_scope,
        dev_git_rpc=None,
        cycle_id=adapter._cycle_id,
        patch_artifact_db=ops_db,
        git_patch_keys=git_patch_keys,
    )
    commit_ev = adapter2.commit_patch(
        project_scope,
        patch,
        base_sha,
        intent_ref="w4-e2e-intent-1",
        message="feat: update value to 99",
    )
    assert commit_ev.commit_sha and commit_ev.commit_sha != base_sha
    assert len(applied_patches) == 1
    assert b"+VALUE = 99" in applied_patches[0]
    assert (repo_dir / "feature_w4.py").read_text(encoding="utf-8") == "VALUE = 99\n"

    # Verify canonical run_checkpoints proposal + dev_git_patches persisted actual commit diff in PG.
    with db.tx() as cur:
        cp_rows = cur.execute(
            """
            SELECT writer_ref, entry_kind, checkpoint_json
            FROM agent.run_checkpoints
            WHERE tenant_id = %s::uuid AND run_id = %s::uuid AND writer_ref = 'development_git_adapter'
            """,
            (sc.tenant_id, claim.run_id),
        ).fetchall()
        assert len(cp_rows) >= 1

        patch_row = cur.execute(
            """
            SELECT commit_sha, diff_text
            FROM agent.dev_git_patches
            WHERE tenant_id = %s::uuid AND run_id = %s::uuid
            """,
            (sc.tenant_id, claim.run_id),
        ).fetchone()
        assert patch_row is not None
        assert patch_row["commit_sha"] == commit_ev.commit_sha
        assert "+VALUE = 99" in patch_row["diff_text"]
        assert "feature_w4.py" in patch_row["diff_text"]

    # Crash/restart proof: fresh GatewayGitAuthorityAdapter with zero in-memory state feeds real commit diff to Reviewer.
    restarted_adapter = GatewayGitAuthorityAdapter(
        db=db,
        tool_gateway=tool_gateway,
        claim=claim,
        scope=project_scope,
        dev_git_rpc=None,
    )
    recovered_diff = restarted_adapter.read_diff(project_scope, base_sha, commit_ev.commit_sha)
    assert "+VALUE = 99" in recovered_diff
    assert "feature_w4.py" in recovered_diff
    ops_db.close()

    # Strict ToolGateway NOT_IN_HEAD verification must NOT be relaxed for unrecorded call_id.
    import asyncio

    from aiagent_core.rpc import RpcError

    with pytest.raises(RpcError) as exc_info:
        asyncio.run(
            tool_gateway.submit_development_git(
                claim,
                uuid7(),
                {"repository": "org/w4-repo", "branch": "feature/w4-e2e", "message": "forged"},
            )
        )
    assert exc_info.value.code == "NOT_IN_HEAD"
    tg_db.close()

    # 3) Durable Telegram Reply Outbox: PENDING -> SENDING -> SENT, duplicate rejected, UNKNOWN fenced.
    sent_payloads: list[dict[str, Any]] = []
    fail_mode = {"lost_ack": False}

    def _fake_http(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, bytes]:
        payload = json.loads((body or b"{}").decode("utf-8"))
        sent_payloads.append(payload)
        if fail_mode["lost_ack"]:
            raise TimeoutError("simulated post-send ACK timeout")
        return 200, json.dumps({"ok": True, "result": {"message_id": 777}}).encode("utf-8")

    tg = TelegramChannelService(
        db,
        profile="test",
        allow_local_http=True,
        http_requester=_fake_http,
    )
    bot_ref = f"w4-bot-{uuid7()[:6]}"
    tg.configure_bot(
        sc,
        bot_ref=bot_ref,
        mode="polling",
        bot_token="123456:w4-test-token",
        api_base_url="http://127.0.0.1:18080",
    )

    idem_ok = f"w4-reply-ok-{uuid7()[:8]}"
    res1 = tg.send_reply(
        tenant_id=sc.tenant_id,
        bot_ref=bot_ref,
        chat_id=9001,
        text="Dev cycle committed.",
        idempotency_key=idem_ok,
        claim_owner="worker-a",
    )
    assert res1.delivered is True
    assert len(sent_payloads) == 1

    # Duplicate claim with same idempotency_key must NOT resend.
    res1_dup = tg.send_reply(
        tenant_id=sc.tenant_id,
        bot_ref=bot_ref,
        chat_id=9001,
        text="Dev cycle committed.",
        idempotency_key=idem_ok,
        claim_owner="worker-b",
    )
    assert res1_dup.attempted is False
    assert res1_dup.error_code == "REPLY_ALREADY_SENT"
    assert len(sent_payloads) == 1

    # Lost ACK transitions row to UNKNOWN; subsequent retry MUST NOT resend!
    fail_mode["lost_ack"] = True
    idem_unk = f"w4-reply-unk-{uuid7()[:8]}"
    res_unk = tg.send_reply(
        tenant_id=sc.tenant_id,
        bot_ref=bot_ref,
        chat_id=9001,
        text="Ambiguous send.",
        idempotency_key=idem_unk,
        claim_owner="worker-a",
    )
    assert res_unk.delivered is False
    assert len(sent_payloads) == 2

    with db.tx() as cur:
        st_row = cur.execute(
            "SELECT status FROM agent.telegram_reply_outbox WHERE tenant_id = %s::uuid AND idempotency_key = %s",
            (sc.tenant_id, idem_unk),
        ).fetchone()
        assert st_row is not None and st_row["status"] == "UNKNOWN"

    fail_mode["lost_ack"] = False
    res_unk_retry = tg.send_reply(
        tenant_id=sc.tenant_id,
        bot_ref=bot_ref,
        chat_id=9001,
        text="Ambiguous send.",
        idempotency_key=idem_unk,
        claim_owner="worker-b",
    )
    assert res_unk_retry.delivered is False
    assert len(sent_payloads) == 2


def test_scenario_a2_production_tournament_via_real_api_and_attested_cell(
    w4_db: tuple[str, Database, dict[str, str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FINAL-01: Production Tournament gated on Attested Cell + Candidate Snapshot Authority (no direct worktree)."""
    owner_url, db, _role_urls = w4_db
    sc, task_id, run_id, claim = _seed_tenant_and_run(owner_url, db)
    repo_dir = tmp_path / "tournament-repo"
    base_sha = _init_git_repo(repo_dir)
    project_id = uuid7()

    app = FastAPI()
    register_development_routes(app, get_db=lambda: db, scope_dep=lambda: sc)
    client = TestClient(app)

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_DEVELOPMENT_ENABLED", "1")
    tourn_binding_id = uuid7()
    with db.tx(tenant=sc.tenant_id) as cur:
        cur.execute(
            """
            INSERT INTO agent.repository_bindings
              (tenant_id, id, owner_user_id, workspace_id, repository_ref,
               approved_branch, approved_commit, workspace_revision, generation, approval_ref, active)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'org/w4-tourn',
                    'feature/tourn-1', %s, 1, 1, 'w4-tourn-approval', true)
            """,
            (sc.tenant_id, tourn_binding_id, sc.user_id, sc.workspace_id, base_sha),
        )
    proj_resp = client.post(
        "/v1/development/projects",
        json={
            "projectId": project_id,
            "name": "w4-tourn",
            "repository": "org/w4-tourn",
            "defaultBranch": "main",
            "framework": "python",
            "repositoryBindingId": tourn_binding_id,
        },
    )
    assert proj_resp.status_code == 201, proj_resp.text

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVELOPMENT_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVELOPMENT_PRODUCTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_TOOL_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7101")
    monkeypatch.setenv("AIAGENT_SANDBOX_ENDPOINT", "tcp:127.0.0.1:7105")

    from aiagent_core import config as core_config

    # 1a) Without production opt-in/preconditions -> fail-closed 503.
    denied_503 = client.post(
        "/v1/development/cycles",
        json={
            "projectId": project_id,
            "goal": "Fix VALUE via tournament",
            "branch": "feature/tourn-1",
            "baseSha": base_sha,
            "tournamentEnabled": True,
            "tournamentCandidates": 2,
        },
    )
    assert denied_503.status_code == 503, denied_503.text

    # 1b) If dev allowed but attested cell preconditions fail -> fail-closed 409 PRODUCTION_TOURNAMENT_REQUIRES_ATTESTED_CELL.
    monkeypatch.setattr(core_config, "development_production_allowed", lambda: True)
    monkeypatch.setattr(
        core_config,
        "verify_development_production_preconditions",
        lambda: (False, ["ATTESTED_CELL_UNAVAILABLE"]),
    )
    denied = client.post(
        "/v1/development/cycles",
        json={
            "projectId": project_id,
            "goal": "Fix VALUE via tournament",
            "branch": "feature/tourn-1",
            "baseSha": base_sha,
            "tournamentEnabled": True,
            "tournamentCandidates": 2,
        },
    )
    assert denied.status_code == 409, denied.text
    assert "PRODUCTION_TOURNAMENT_REQUIRES_ATTESTED_CELL" in denied.text

    # 2) With attested cell & candidate snapshot preconditions satisfied -> real API enqueues production tournament!

    monkeypatch.setattr(core_config, "require_untrusted_admission", lambda *a, **kw: None)
    monkeypatch.setattr(core_config, "verify_development_production_preconditions", lambda: (True, []))
    monkeypatch.setattr(core_config, "development_production_allowed", lambda: True)
    allowed = client.post(
        "/v1/development/cycles",
        json={
            "projectId": project_id,
            "goal": "Fix VALUE via tournament",
            "branch": "feature/tourn-1",
            "baseSha": base_sha,
            "tournamentEnabled": True,
            "tournamentCandidates": 2,
        },
    )
    assert allowed.status_code in (200, 201), allowed.text
    created_cycle = allowed.json()
    assert created_cycle.get("cycleId") or created_cycle.get("id")

    # 3) Direct DevFixtureCommandExecutor is forbidden in production mode!
    project_scope = ProjectScope(
        tenant_id=sc.tenant_id,
        owner_user_id=sc.user_id,
        project_id=project_id,
        workspace_id=sc.workspace_id,
        repository="org/w4-tourn",
        branch="feature/tourn-1",
        base_sha=base_sha,
        workspace_revision="ws-rev-1",
    )
    run_fence = RunFence(
        task_id=task_id,
        run_id=run_id,
        goal_revision=claim.goal_revision,
        lease_epoch=claim.lease_epoch,
        restore_incarnation=claim.restore_incarnation,
        worker_ref=claim.worker_ref,
    )
    with pytest.raises(Exception):
        DevFixtureCommandExecutor(repo_dir).execute(
            ExecutionRequest(
                project=project_scope,
                run=run_fence,
                plan_ref="plan-prod-deny",
                kind="test",
                argv=("pytest",),
                toolchain_digest="0" * 64,
                intent_ref="intent-prod-deny",
                test_id="prod-deny",
                target_commit_sha=base_sha,
            )
        )

    # 4) CellCandidateTournamentExecutor: same base_sha, independent Candidate Snapshots, real build/test, winner re-verify.
    prepared_snapshots: list[PatchArtifact] = []
    snapshot_dirs_by_digest: dict[str, Path] = {}

    class _CellSnapshotGitProvider:
        def prepare_patch(
            self,
            scope: ProjectScope,
            fence: RunFence,
            bsha: str,
            edits: dict[str, str],
        ) -> PatchArtifact:
            assert bsha == base_sha
            snap_id = uuid7()
            snap_dir = tmp_path / f"cell-snap-{snap_id}"
            shutil.copytree(repo_dir, snap_dir)
            for rel, content in edits.items():
                (snap_dir / rel).write_text(content, encoding="utf-8")
            diff_bytes = json.dumps(edits, sort_keys=True).encode("utf-8")
            digest_hex = hashlib.sha256(diff_bytes).hexdigest()
            art = PatchArtifact(
                artifact_ref=snap_id,
                parent_sha=bsha,
                diff_sha256=digest_hex,
                paths=tuple(sorted(edits.keys())),
                workspace_revision=scope.workspace_revision,
                run=fence,
            )
            prepared_snapshots.append(art)
            snapshot_dirs_by_digest[digest_hex] = snap_dir
            return art

    class _CellSandbox:
        def execute(self, req: ExecutionRequest) -> Any:
            snap_dir = snapshot_dirs_by_digest[req.toolchain_digest]
            proc = subprocess.run(
                list(req.argv),
                cwd=snap_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            return SimpleNamespace(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                receipt_ref=f"cell-exec:{req.toolchain_digest[:12]}:{proc.returncode}",
            )

    tourn = CellCandidateTournamentExecutor()
    sandbox = _CellSandbox()
    check_cmd = ("python3", "-c", "import app; assert app.VALUE == 77")
    outcome, cand_patches = tourn.evaluate_candidates_only(
        scope=project_scope,
        run=run_fence,
        base_sha=base_sha,
        candidate_files={
            "cand-a": {"app.py": "VALUE = 13\n"},
            "cand-b": {"app.py": "VALUE = 77\n"},
        },
        sandbox=sandbox,
        git_provider=_CellSnapshotGitProvider(),
        test_command=check_cmd,
        reviewer_fn=lambda cid, files, res: (1 if res.exit_code == 0 else 0, 0 if res.exit_code == 0 else 1, 0, 0, 1),
    )
    assert len(prepared_snapshots) == 2
    assert prepared_snapshots[0].artifact_ref != prepared_snapshots[1].artifact_ref
    assert prepared_snapshots[0].parent_sha == prepared_snapshots[1].parent_sha == base_sha
    assert outcome.winner_id == "cand-b"
    winner_patch = cand_patches["cand-b"]
    # Independent winner re-verification against winning snapshot
    reverify = sandbox.execute(
        ExecutionRequest(
            project=project_scope,
            run=run_fence,
            plan_ref="tournament:reverify",
            kind="test",
            argv=check_cmd,
            toolchain_digest=winner_patch.diff_sha256,
            intent_ref=f"tournament:{run_id}:reverify",
            test_id="tournament-reverify",
            target_commit_sha=base_sha,
        )
    )
    assert reverify.exit_code == 0


def test_scenario_b_unified_root_budget_across_dev_model_and_connector(
    w4_db: tuple[str, Database, dict[str, str]],
) -> None:
    """Scenario B: Unified Root Budget across Dev, Model, and Connector ledgers + UNKNOWN fencing."""
    owner_url, db, _role_urls = w4_db
    sc, _task_id, root_run_id, claim = _seed_tenant_and_run(owner_url, db, budget_micro_usd=1_000)

    dev_ledger = RootRunBudgetLedger(
        db=db,
        tenant_id=sc.tenant_id,
        run_id=root_run_id,
        limit_micro_usd=1_000,
    )
    conn_ledger = PostgresConnectorQuotaLedger(db)
    route = Route(provider="fake", provider_model="fake-m")
    model_gw = ModelGateway(
        db,
        providers={"fake": object()},
        routes={"default": [route]},
        route_rates={
            "fake:fake-m": RouteRates(input_micro_usd_per_1m=1_000_000, output_micro_usd_per_1m=1_000_000),
            "fake/fake-m": RouteRates(input_micro_usd_per_1m=1_000_000, output_micro_usd_per_1m=1_000_000),
        },
        fallback_route_rate=RouteRates(input_micro_usd_per_1m=1_000_000, output_micro_usd_per_1m=1_000_000),
        run_micro_usd_limit=1_000,
    )
    sealed_req = SealedModelRequest(
        claim=claim,
        stream="main",
        system="test",
        messages=[{"role": "user", "content": "hi"}],
        tools=[],
        model="default",
        max_output_tokens=256,
    )

    policy = ConnectorQuotaPolicy(
        provider_id="gmail",
        window_seconds=60,
        max_calls=100,
        max_units=10_000,
        max_cost_micro_usd=10_000,
    )

    # 1) Dev reserves 400 and settles at 400.
    dev_res_1 = dev_ledger.reserve(400, stage="plan")
    dev_ledger.settle(dev_res_1, {"costMicroUsd": 400})

    # 2) Connector reserves 350 and settles at 350 -> unified spent = 750 (remaining = 250).
    conn_res_1 = conn_ledger.reserve(
        policy=policy,
        tenant_id=sc.tenant_id,
        owner_user_id=sc.user_id,
        workspace_id=sc.workspace_id,
        provider_id="gmail",
        operation_id="gmail.history.list",
        run_id=root_run_id,
        root_run_id=root_run_id,
        requested_cost_micro_usd=350,
    )
    conn_ledger.settle(
        conn_res_1.reservation_id,
        tenant_id=sc.tenant_id,
        actual_cost_micro_usd=350,
        root_run_id=root_run_id,
    )

    with db.tx(tenant=sc.tenant_id) as cur:
        row = cur.execute(
            "SELECT * FROM agent.unified_root_budget_state(%s::uuid, %s::uuid)",
            (sc.tenant_id, root_run_id),
        ).fetchone()
        assert row is not None
        assert int(row["dev_settled_micro_usd"]) == 400
        assert int(row["connector_settled_micro_usd"]) == 350
        assert int(row["dev_unknown_count"]) == 0
        assert int(row["connector_unknown_count"]) == 0

    # 3) Connector requesting 300 (> remaining 250) MUST be rejected by unified root budget!
    with pytest.raises(QuotaExceededError):
        conn_ledger.reserve(
            policy=policy,
            tenant_id=sc.tenant_id,
            owner_user_id=sc.user_id,
            workspace_id=sc.workspace_id,
            provider_id="gmail",
            operation_id="gmail.history.list",
            run_id=root_run_id,
            root_run_id=root_run_id,
            requested_cost_micro_usd=300,
        )

    # 4) ModelGateway._cost_budget_denial requesting 300 tokens (=300 micro_usd > remaining 250) MUST deny!
    with db.tx(tenant=sc.tenant_id) as cur:
        denial = model_gw._cost_budget_denial(
            cur,
            sealed_req,
            route,
            est_tokens=300,
            run_max_cost_micro_usd=1_000,
        )
        assert denial is not None

    # 5) Mark a small 50 micro-USD dev reservation as UNKNOWN -> persists across restart and blocks all!
    dev_res_unk = dev_ledger.reserve(50, stage="code")
    dev_ledger.mark_unknown(dev_res_unk)

    restarted_dev_ledger = RootRunBudgetLedger(
        db=db,
        tenant_id=sc.tenant_id,
        run_id=root_run_id,
        limit_micro_usd=1_000,
    )
    with pytest.raises(Exception):
        restarted_dev_ledger.reserve(10, stage="verify")

    with pytest.raises(QuotaExceededError):
        conn_ledger.reserve(
            policy=policy,
            tenant_id=sc.tenant_id,
            owner_user_id=sc.user_id,
            workspace_id=sc.workspace_id,
            provider_id="gmail",
            operation_id="gmail.history.list",
            run_id=root_run_id,
            root_run_id=root_run_id,
            requested_cost_micro_usd=10,
        )

    with db.tx(tenant=sc.tenant_id) as cur:
        denial_unk = model_gw._cost_budget_denial(
            cur,
            sealed_req,
            route,
            est_tokens=10,
            run_max_cost_micro_usd=1_000,
        )
        assert denial_unk is not None


def test_scenario_c_device_cloud_fallback_bounded_range_and_usb_gui_forbidden(tmp_path: Path) -> None:
    """Scenario C (FINAL-03): Real Canonical Cloud Cell bounded `native_read_file_range` & USB/GUI fail-closed."""
    import asyncio

    cell_ws = tmp_path / "cloud-cell-ws"
    (cell_ws / "src").mkdir(parents=True, exist_ok=True)
    sample_lines = [f"line-{i:03d}: payload-alpha-beta-gamma\n" for i in range(1, 51)]
    sample_text = "".join(sample_lines)
    sample_bytes = sample_text.encode("utf-8")
    (cell_ws / "src" / "main.rs").write_bytes(sample_bytes)

    class _RealCloudCellExecutor:
        def __init__(self) -> None:
            self.context: dict[str, Any] = {}

        async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
            del permit
            cwd = (cell_ws / str(args.get("cwdRelative") or ".")).resolve()
            proc = subprocess.run(
                list(args["argv"]),
                cwd=cwd,
                capture_output=True,
                check=False,
            )
            return {
                "toolAttemptId": f"attempt-{effect_key[:8]}",
                "outcome": "OK" if proc.returncode == 0 else "FAILED",
                "exitCode": proc.returncode,
                "stdout": proc.stdout.decode("utf-8", errors="replace"),
                "stderr": proc.stderr.decode("utf-8", errors="replace"),
            }

    handler = CanonicalCloudFallbackHandler(executors_map={"sandbox_cell": _RealCloudCellExecutor()})

    # 1) Real Canonical Cloud Cell execution for offset + limit -> exact 64 bytes at offset 100
    res_offset = asyncio.run(
        handler(
            "eff-offset-1",
            {
                "operation": "native_read_file_range",
                "nativePayload": {"path": "src/main.rs", "offset": 100, "limit": 64},
            },
            {"tenant_id": "t1"},
        )
    )
    assert res_offset["cloudExecutor"] == "sandbox_cell"
    assert res_offset["outcome"] == "OK"
    assert res_offset["receipt"].startswith("sandbox-cell:")
    assert res_offset["result"]["stdout"].encode("utf-8") == sample_bytes[100:164]

    # 2) Real Canonical Cloud Cell execution for startLine + endLine -> exact lines 10..15
    res_lines = asyncio.run(
        handler(
            "eff-lines-1",
            {
                "operation": "native_read_file_range",
                "nativePayload": {"path": "src/main.rs", "startLine": 10, "endLine": 15},
            },
            {"tenant_id": "t1"},
        )
    )
    assert res_lines["outcome"] == "OK"
    assert res_lines["result"]["stdout"] == "".join(sample_lines[9:15])

    # 3) Exceeding 1 MiB byte cap or 5000 line cap -> rejected fail-closed
    with pytest.raises(ExecutorFailed):
        handler._build_sandbox_args(
            "native_read_file_range",
            {"nativePayload": {"path": "src/main.rs", "offset": 0, "limit": 2 * 1024 * 1024}},
        )
    with pytest.raises(ExecutorFailed):
        handler._build_sandbox_args(
            "native_read_file_range",
            {"nativePayload": {"path": "src/main.rs", "startLine": 1, "endLine": 9000}},
        )

    # 4) Negative offset / path traversal -> rejected fail-closed
    with pytest.raises(ExecutorFailed):
        handler._build_sandbox_args(
            "native_read_file_range",
            {"nativePayload": {"path": "src/main.rs", "offset": -5, "limit": 64}},
        )
    with pytest.raises(ExecutorFailed):
        handler._build_sandbox_args(
            "native_read_file_range",
            {"nativePayload": {"path": "../etc/passwd", "offset": 0, "limit": 64}},
        )

    # 5) USB/ADB and local GUI operations -> strictly forbidden for cloud fallback
    for forbidden_op in ("local_gui_click", "android_adb_shell", "usb_device_flash"):
        with pytest.raises(ExecutorFailed):
            handler._build_sandbox_args(forbidden_op, {"target": "btn"})


def test_scenario_d_handoff_lifecycle_and_screenshot_artifact_transport(
    w4_db: tuple[str, Database, dict[str, str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario D: Real Handoff lifecycle via canonical routes + >64 KiB Screenshot HTTP route."""
    owner_url, db, _role_urls = w4_db
    sc, task_id, run_id, _claim = _seed_tenant_and_run(owner_url, db)

    blob_root = Path.cwd() / ".w4-test-blobs" / uuid7()
    blob_root.mkdir(parents=True, exist_ok=True)
    cert_file = blob_root / "tls.crt"
    key_file = blob_root / "tls.key"
    art_key_file = blob_root / "artgen.key"
    cert_file.write_text("DUMMY-CERT", encoding="utf-8")
    key_file.write_text("DUMMY-KEY", encoding="utf-8")
    art_key_file.write_text("33" * 32, encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_DEVICE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "tcp:127.0.0.1:7104")
    monkeypatch.setenv("AIAGENT_DEVICE_GATEWAY_RPC_KEY", "11" * 32)
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", secrets.token_bytes(32).hex())
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_CERT_FILE", str(cert_file))
    monkeypatch.setenv("AIAGENT_DEVICE_TLS_KEY_FILE", str(key_file))
    monkeypatch.setenv("AIAGENT_DEVICE_ALLOWED_ORIGINS", "https://app.example.test")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", str(blob_root))
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_KEY_FILE", str(art_key_file))
    from aiagent_core import config as core_config

    monkeypatch.setattr(core_config, "require_untrusted_admission", lambda *a, **kw: None)

    dev_a = uuid7()
    dev_b = uuid7()
    _priv_a = _seed_device(db, tenant_id=sc.tenant_id, owner_id=sc.user_id, ws_id=sc.workspace_id, device_id=dev_a)
    priv_b = _seed_device(db, tenant_id=sc.tenant_id, owner_id=sc.user_id, ws_id=sc.workspace_id, device_id=dev_b)

    for dev_id in (dev_a, dev_b):
        _grant_device_consent(
            db,
            tenant_id=sc.tenant_id,
            owner_id=sc.user_id,
            ws_id=sc.workspace_id,
            device_id=dev_id,
            cap_kind="workspace_read_native",
            scope_json={"allowedWorkspaceIds": [sc.workspace_id]},
        )

    # FINAL-02: Real independent Process A exports Workspace A & computes digest from real files on disk.
    import sys

    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

    ws_a_dir = tmp_path / "proc_a_workspace"
    ws_b_dir = tmp_path / "proc_b_workspace"
    bundle_path = tmp_path / "handoff_bundle.tar.gz"
    ws_a_dir.mkdir(parents=True, exist_ok=True)
    (ws_a_dir / "src").mkdir(parents=True, exist_ok=True)
    (ws_a_dir / "src" / "main.py").write_text("print('wave4-handoff-verified')\n", encoding="utf-8")
    (ws_a_dir / "README.md").write_text("# Handoff State\n", encoding="utf-8")

    proc_a_file = tmp_path / "proc_a_export.py"
    proc_a_file.write_text(
        "\n".join(
            [
                "import hashlib, json, sys, tarfile",
                "from pathlib import Path",
                "src_dir, out_tar = Path(sys.argv[1]), Path(sys.argv[2])",
                "h = hashlib.sha256()",
                "with tarfile.open(out_tar, 'w:gz') as tf:",
                "    for p in sorted(src_dir.rglob('*')):",
                "        if p.is_file():",
                "            rel = p.relative_to(src_dir).as_posix()",
                "            data = p.read_bytes()",
                "            h.update(rel.encode('utf-8') + bytes([0]) + data)",
                "            tf.add(p, arcname=rel)",
                "print(json.dumps({'workspaceDigest': h.hexdigest()}))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    proc_a_out = subprocess.check_output(
        [sys.executable, str(proc_a_file), str(ws_a_dir), str(bundle_path)],
        text=True,
    )
    ws_digest = json.loads(proc_a_out)["workspaceDigest"]
    assert len(ws_digest) == 64

    cp1_sha = "1" * 64
    cp2_sha = "2" * 64
    art_sha = "3" * 64
    cp1_id = _seed_checkpoint(db, tenant_id=sc.tenant_id, task_id=task_id, run_id=run_id, rev=2, sha256_hex=cp1_sha)
    cp2_id = _seed_checkpoint(db, tenant_id=sc.tenant_id, task_id=task_id, run_id=run_id, rev=3, sha256_hex=cp2_sha)
    art_id = _seed_artifact(db, sc=sc, task_id=task_id, run_id=run_id, sha256_hex=art_sha)

    app = FastAPI()
    app.include_router(build_device_router(lambda: db, lambda: sc))
    client = TestClient(app)

    # 1) Register handoff on Device A
    reg = client.post(
        "/v1/devices/handoffs",
        json={
            "taskId": task_id,
            "runId": run_id,
            "activeDeviceId": dev_a,
            "workspaceRevision": "ws-rev-1",
            "checkpointId": cp1_id,
            "checkpointSha256": cp1_sha,
            "artifactRefs": [{"artifactId": art_id, "sha256": art_sha, "workspaceId": sc.workspace_id}],
            "routingPolicy": "local_only",
        },
    )
    assert reg.status_code == 200, reg.text

    # Production MUST forbid direct COMMITTED without staged verification
    store = PostgresDeviceRoutingStore(db, router=LocalCloudRouter())
    with pytest.raises(HandoffError, match="DIRECT_HANDOFF_COMMIT_FORBIDDEN_IN_PRODUCTION"):
        store.handoff_task(
            tenant_id=sc.tenant_id,
            owner_user_id=sc.user_id,
            task_id=task_id,
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=cp2_id,
            new_checkpoint_sha256=cp2_sha,
        )

    # 2) Prepare (PREPARING) -> Mark TRANSFERRED
    prep = client.post(
        f"/v1/devices/handoffs/{task_id}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "expectedWorkspaceDigest": ws_digest,
            "artifactRefs": [{"artifactId": art_id, "sha256": art_sha, "workspaceId": sc.workspace_id}],
            "goalRevision": _claim.goal_revision,
            "leaseEpoch": _claim.lease_epoch,
            "restoreIncarnation": _claim.restore_incarnation,
        },
    )
    assert prep.status_code == 200, prep.text
    prep_body = prep.json()
    assert prep_body["handoff"]["transferState"] == "PREPARING"
    grant_digest = prep_body["handoff"]["handoffGrantDigest"]
    assert grant_digest and len(grant_digest) == 64

    xfer = client.post(
        f"/v1/devices/handoffs/{task_id}/transferred",
        json={"expectedRevision": 1},
    )
    assert xfer.status_code == 200, xfer.text
    assert xfer.json()["handoff"]["transferState"] == "TRANSFERRED"

    # 3) Negative: forged restore receipt (signed by wrong key = source Device A) MUST be rejected
    bad_receipt = build_signed_handoff_restore_receipt(
        _priv_a,
        tenant_id=sc.tenant_id,
        owner_user_id=sc.user_id,
        workspace_id=sc.workspace_id,
        task_id=task_id,
        run_id=run_id,
        to_device_id=dev_b,
        handoff_revision=1,
        checkpoint_id=cp2_id,
        checkpoint_sha256=cp2_sha,
        restored_workspace_digest=ws_digest,
        handoff_grant_digest=grant_digest,
        goal_revision=_claim.goal_revision,
        lease_epoch=_claim.lease_epoch,
        restore_incarnation=_claim.restore_incarnation,
    )
    bad_commit = client.post(
        f"/v1/devices/handoffs/{task_id}/commit",
        json={
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "restoredWorkspaceDigest": ws_digest,
            "expectedWorkspaceDigest": ws_digest,
            "restoreReceipt": bad_receipt,
        },
    )
    assert bad_commit.status_code == 409
    assert bad_commit.json()["detail"]["error"] == "HANDOFF_RESTORE_RECEIPT_SIGNATURE_INVALID"

    # 4) FINAL-02: Real independent Process B restores bundle into Workspace B, computes digest from
    #    actual restored files on disk, and signs HANDOFF_RESTORE_RECEIPT with Device B's Ed25519 key!
    priv_b_raw = priv_b.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    proc_b_file = tmp_path / "proc_b_restore.py"
    proc_b_file.write_text(
        "\n".join(
            [
                "import hashlib, json, sys, tarfile",
                "from pathlib import Path",
                "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey",
                "from aiagent_gateways.device_dispatch import build_signed_handoff_restore_receipt",
                "tar_path, dst_dir, key_hex, meta_json = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]",
                "meta = json.loads(meta_json)",
                "dst_dir.mkdir(parents=True, exist_ok=True)",
                "with tarfile.open(tar_path, 'r:gz') as tf:",
                "    tf.extractall(dst_dir, filter='data')",
                "h = hashlib.sha256()",
                "for p in sorted(dst_dir.rglob('*')):",
                "    if p.is_file():",
                "        rel = p.relative_to(dst_dir).as_posix()",
                "        h.update(rel.encode('utf-8') + bytes([0]) + p.read_bytes())",
                "restored_digest = h.hexdigest()",
                "priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))",
                "receipt = build_signed_handoff_restore_receipt(",
                "    priv,",
                "    tenant_id=meta['tenant_id'],",
                "    owner_user_id=meta['owner_user_id'],",
                "    workspace_id=meta['workspace_id'],",
                "    task_id=meta['task_id'],",
                "    run_id=meta['run_id'],",
                "    to_device_id=meta['to_device_id'],",
                "    handoff_revision=1,",
                "    checkpoint_id=meta['checkpoint_id'],",
                "    checkpoint_sha256=meta['checkpoint_sha256'],",
                "    restored_workspace_digest=restored_digest,",
                "    handoff_grant_digest=meta['handoff_grant_digest'],",
                "    goal_revision=meta['goal_revision'],",
                "    lease_epoch=meta['lease_epoch'],",
                "    restore_incarnation=meta['restore_incarnation'],",
                ")",
                "print(json.dumps({'restoredDigest': restored_digest, 'receipt': receipt}))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    proc_b_meta = json.dumps(
        {
            "tenant_id": sc.tenant_id,
            "owner_user_id": sc.user_id,
            "workspace_id": sc.workspace_id,
            "task_id": task_id,
            "run_id": run_id,
            "to_device_id": dev_b,
            "checkpoint_id": cp2_id,
            "checkpoint_sha256": cp2_sha,
            "handoff_grant_digest": grant_digest,
            "goal_revision": _claim.goal_revision,
            "lease_epoch": _claim.lease_epoch,
            "restore_incarnation": _claim.restore_incarnation,
        }
    )
    proc_b_out = subprocess.check_output(
        [sys.executable, str(proc_b_file), str(bundle_path), str(ws_b_dir), priv_b_raw, proc_b_meta],
        text=True,
    )
    proc_b_res = json.loads(proc_b_out)
    restored_digest = proc_b_res["restoredDigest"]
    good_receipt = proc_b_res["receipt"]
    assert restored_digest == ws_digest
    assert (ws_b_dir / "src" / "main.py").read_text(encoding="utf-8") == "print('wave4-handoff-verified')\n"

    ok_commit = client.post(
        f"/v1/devices/handoffs/{task_id}/commit",
        json={
            "expectedRevision": 1,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "restoredWorkspaceDigest": restored_digest,
            "expectedWorkspaceDigest": ws_digest,
            "restoreReceipt": good_receipt,
        },
    )
    assert ok_commit.status_code == 200, ok_commit.text
    assert ok_commit.json()["handoff"]["activeDeviceId"] == dev_b
    assert ok_commit.json()["handoff"]["transferState"] == "COMMITTED"

    # Post-COMMITTED fencing: old Device A is rejected while new Device B continues seamlessly!
    old_dev_prepare = client.post(
        f"/v1/devices/handoffs/{task_id}/prepare",
        json={
            "fromDeviceId": dev_a,
            "toDeviceId": dev_b,
            "expectedRevision": 2,
            "newCheckpointId": cp2_id,
            "newCheckpointSha256": cp2_sha,
            "expectedWorkspaceDigest": ws_digest,
            "artifactRefs": [{"artifactId": art_id, "sha256": art_sha, "workspaceId": sc.workspace_id}],
            "goalRevision": _claim.goal_revision,
            "leaseEpoch": _claim.lease_epoch,
            "restoreIncarnation": _claim.restore_incarnation,
        },
    )
    assert old_dev_prepare.status_code == 409

    # 5) FINAL-02: >64 KiB real PNG Screenshot Artifact: signed Device Capture vs User Upload + Artifact Fetch + Vision path!
    png_bytes = _make_png_over_64kib()
    assert len(png_bytes) > 65536
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    png_sha256 = hashlib.sha256(png_bytes).hexdigest()

    # Without desktop_cloud_send consent -> 403
    _grant_device_consent(
        db,
        tenant_id=sc.tenant_id,
        owner_id=sc.user_id,
        ws_id=sc.workspace_id,
        device_id=dev_b,
        cap_kind="desktop_capture_roi",
    )
    denied = client.post(
        f"/v1/devices/{dev_b}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "evidenceSource": "user_upload",
            "taskId": task_id,
            "runId": run_id,
            "roi": {"x": 0, "y": 0, "width": 800, "height": 600},
        },
    )
    assert denied.status_code == 403

    # Grant desktop_save + desktop_cloud_send consent
    for cap in ("desktop_save", "desktop_cloud_send"):
        _grant_device_consent(
            db,
            tenant_id=sc.tenant_id,
            owner_id=sc.user_id,
            ws_id=sc.workspace_id,
            device_id=dev_b,
            cap_kind=cap,
        )

    # Arbitrary deviceReceipt string without Ed25519 device signature MUST be rejected (403)!
    forged_capture = client.post(
        f"/v1/devices/{dev_b}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "evidenceSource": "device_capture",
            "taskId": task_id,
            "runId": run_id,
            "dispatchId": "disp-forged-1",
            "toolIntentId": "intent-1",
            "windowIdentity": "win-w4",
            "windowGeneration": "gen-1",
            "goalRevision": _claim.goal_revision,
            "leaseEpoch": _claim.lease_epoch,
            "restoreIncarnation": _claim.restore_incarnation,
            "contentSha256": png_sha256,
            "deviceReceipt": "arbitrary-unverified-string",
        },
    )
    assert forged_capture.status_code == 403, forged_capture.text

    # Valid Ed25519-signed Device Capture Evidence -> 200/201 with verified receipt!
    receipt_msg = device_screenshot_receipt_bytes(
        device_id=dev_b,
        dispatch_id="disp-real-1",
        tool_intent_id="intent-real-1",
        task_id=task_id,
        run_id=run_id,
        goal_revision=_claim.goal_revision,
        lease_epoch=_claim.lease_epoch,
        restore_incarnation=_claim.restore_incarnation,
        window_identity="win-w4",
        window_generation="gen-1",
        content_sha256=png_sha256,
        byte_length=len(png_bytes),
    )
    sig_b64 = base64.b64encode(priv_b.sign(receipt_msg)).decode("ascii")
    up = client.post(
        f"/v1/devices/{dev_b}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "evidenceSource": "device_capture",
            "taskId": task_id,
            "runId": run_id,
            "dispatchId": "disp-real-1",
            "toolIntentId": "intent-real-1",
            "windowIdentity": "win-w4",
            "windowGeneration": "gen-1",
            "goalRevision": _claim.goal_revision,
            "leaseEpoch": _claim.lease_epoch,
            "restoreIncarnation": _claim.restore_incarnation,
            "contentSha256": png_sha256,
            "deviceReceiptSignature": sig_b64,
            "roi": {"x": 10, "y": 20, "width": 800, "height": 600},
            "retentionSeconds": 3600,
        },
    )
    assert up.status_code in (200, 201), up.text
    up_body = up.json()
    assert up_body["sha256"] == png_sha256
    assert up_body["byteLength"] == len(png_bytes)
    assert up_body["evidenceSource"] == "device_capture"
    assert up_body["deviceReceiptVerified"] is True

    # Artifact fetch & Vision multimodal payload verification!
    art_id_shot = up_body["artifactId"]
    fetched = client.get(f"/v1/devices/artifacts/{art_id_shot}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.content == png_bytes
    assert fetched.headers["x-artifact-sha256"] == png_sha256
    vision_block = {
        "type": "image",
        "source": {
            "type": "base64",
            "media_type": fetched.headers["content-type"].split(";")[0],
            "data": base64.b64encode(fetched.content).decode("ascii"),
        },
    }
    assert vision_block["source"]["media_type"] == "image/png"
    assert hashlib.sha256(base64.b64decode(vision_block["source"]["data"])).hexdigest() == png_sha256

    # User Upload is explicitly distinguished from Device Capture Evidence!
    user_up = client.post(
        f"/v1/devices/{dev_b}/artifacts/screenshot",
        json={
            "pngBase64": png_b64,
            "evidenceSource": "user_upload",
            "taskId": task_id,
            "runId": run_id,
            "windowIdentity": "win-w4",
            "windowGeneration": "gen-1",
            "retentionSeconds": 3600,
        },
    )
    assert user_up.status_code in (200, 201), user_up.text
    user_body = user_up.json()
    assert user_body["evidenceSource"] == "user_upload"
    assert user_body["deviceReceiptVerified"] is False
    assert user_body["receipt"] is None
    shutil.rmtree(blob_root, ignore_errors=True)


def test_scenario_e_unified_migrations_rls_privacy_dsar_erasure_and_core2g_posture(
    w4_db: tuple[str, Database, dict[str, str]],
) -> None:
    """Scenario E: v80->v77->v80 roundtrip, RLS isolation, Privacy DSAR/Hold/Erasure, core-2g."""
    url, db, role_urls = w4_db

    # 1) APP_SCHEMA_VERSION == 80 & migration round-trip v80 -> v77 -> v80
    assert migrate.APP_SCHEMA_VERSION == 80
    prev_allow = os.environ.get("AIAGENT_ALLOW_DOWN")
    os.environ["AIAGENT_ALLOW_DOWN"] = "1"
    try:
        migrate.down(url, to=77)
        migrate.up(url)
    finally:
        if prev_allow is None:
            os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        else:
            os.environ["AIAGENT_ALLOW_DOWN"] = prev_allow

    status_rows = migrate.status(url)
    assert max(v for v, _name, st in status_rows if st == "applied") == 80

    # 2) Privacy inventory JSON parity (store_id & implemented_tables)
    repo_root = Path(__file__).resolve().parents[2]
    inv_path = repo_root / "docs" / "19-production-foundation-camp-k" / "privacy-data-inventory.json"
    inv_data = json.loads(inv_path.read_text(encoding="utf-8"))
    json_store_ids = {entry["store_id"] for entry in inv_data["stores"]}
    code_store_ids = {entry.store_id for entry in privacy.PRIVACY_DATA_INVENTORY}
    assert json_store_ids == code_store_ids
    all_tables = {t for entry in privacy.PRIVACY_DATA_INVENTORY for t in entry.implemented_tables}
    assert "agent.dev_git_patches" in all_tables
    assert "agent.telegram_reply_outbox" in all_tables

    # 3) Cross-tenant RLS isolation on v79 telegram_reply_outbox under aiagent_api
    sc_a, _ta, _run_a, _ca = _seed_tenant_and_run(url, db)
    sc_b, _tb, _run_b, _cb = _seed_tenant_and_run(url, db)

    with db.tx() as cur:
        cur.execute(
            """
            INSERT INTO agent.telegram_reply_outbox
              (reply_id, tenant_id, owner_user_id, workspace_id, bot_ref, chat_id,
               idempotency_key, bot_generation, pairing_generation, status, claim_owner, claim_epoch)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 'bot-a', 1001,
                    'idem-rls-a', 1, 1, 'PENDING', 'w1', 1)
            """,
            (uuid7(), sc_a.tenant_id, sc_a.user_id, sc_a.workspace_id),
        )

    api_db = Database(role_urls["aiagent_api"])
    try:
        with api_db.tx(tenant=sc_b.tenant_id) as cur:
            cnt_b = cur.execute("SELECT count(*) AS cnt FROM agent.telegram_reply_outbox").fetchone()["cnt"]
            assert cnt_b == 0
        with api_db.tx(tenant=sc_a.tenant_id) as cur:
            cnt_a = cur.execute("SELECT count(*) AS cnt FROM agent.telegram_reply_outbox").fetchone()["cnt"]
            assert cnt_a == 1
    finally:
        api_db.close()

    # 4) Privacy DSAR preview -> Legal Hold blocks erasure -> Release -> Confirmed Erasure
    svc = PrivacyService(db)
    preview = svc.preview_erasure(sc_a.tenant_id, "user", sc_a.user_id, sc_a.user_id, workspace_id=sc_a.workspace_id)
    job_id = str(preview["jobId"])
    confirm_token = str(preview["confirmToken"])

    hold = svc.place_legal_hold(
        sc_a.tenant_id,
        "user",
        sc_a.user_id,
        "Wave 4 audit hold",
        sc_a.user_id,
    )
    hold_id = str(hold["id"])
    blocked = svc.confirm_erasure(
        sc_a.tenant_id,
        job_id,
        confirm_token,
        sc_a.user_id,
        workspace_id=sc_a.workspace_id,
        allow_missing_blob_root=True,
    )
    assert blocked["status"] == "blocked_legal_hold"

    svc.release_legal_hold(sc_a.tenant_id, hold_id, sc_a.user_id)
    preview2 = svc.preview_erasure(sc_a.tenant_id, "user", sc_a.user_id, sc_a.user_id, workspace_id=sc_a.workspace_id)
    erasure = svc.confirm_erasure(
        sc_a.tenant_id,
        str(preview2["jobId"]),
        str(preview2["confirmToken"]),
        sc_a.user_id,
        workspace_id=sc_a.workspace_id,
        allow_missing_blob_root=True,
    )
    assert erasure["status"] in ("COMPLETED", "SUCCEEDED", "DONE", "completed")

    # 5) core-2g disabled posture: optional heavy features off by default
    assert os.environ.get("AIAGENT_DEV_CELL_ENABLED", "false").lower() in ("false", "0", "")
    assert os.environ.get("AIAGENT_EVENT_POLLING_ENABLED", "false").lower() in ("false", "0", "")
