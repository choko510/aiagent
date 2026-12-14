"""CAMP-J PG15 integration tests: R1 (0094), R2 (0095), R4 (0097), R5 (0098/0100/0101)."""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_core import migrate, ops, relay_main, resources
from aiagent_core.db import Database
from aiagent_core.resource_governor import HostResourceGovernor
from aiagent_gateways.device_gates import evaluate_device_production_gates
from aiagent_gateways.device_routing import (
    ExecutionRequirement,
    HandoffError,
    PostgresDeviceRoutingStore,
    RouteTarget,
    RoutingPolicy,
)
from fastapi.testclient import TestClient


def _pg_url() -> str:
    url = os.environ.get("AIAGENT_TEST_PG_URL", "").strip()
    if not url:
        pytest.skip("AIAGENT_TEST_PG_URL not set")
    return url


@pytest.fixture(scope="module")
def pg_db() -> Any:
    url = _pg_url()
    migrate.up(url)
    db = Database(url)
    yield db
    db.close()


def _seed_tenant_owner_device(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str,
    device_id: str,
) -> None:
    with db.conn() as c:
        c.execute(
            "INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT (id) DO NOTHING",
            (tenant_id,),
        )
        c.execute(
            "INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT (id) DO NOTHING",
            (owner_id,),
        )
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tenant_id, owner_id),
        )
        c.execute(
            """
            INSERT INTO agent.workspaces (tenant_id, id, owner_user_id)
            VALUES (%s, %s, %s)
            ON CONFLICT (tenant_id, id) DO NOTHING
            """,
            (tenant_id, workspace_id, owner_id),
        )
        c.execute(
            """
            INSERT INTO agent.device_identities (
                tenant_id, id, owner_user_id, workspace_id, device_id,
                display_name, origin, public_key,
                connection_generation, revocation_generation,
                device_claim_epoch, online, paused, emergency_stopped, revoked
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, 0, 1, TRUE, FALSE, FALSE, FALSE)
            ON CONFLICT DO NOTHING
            """,
            (
                tenant_id,
                str(uuid.uuid4()),
                owner_id,
                workspace_id,
                device_id,
                f"win-{device_id[:8]}",
                "https://gateway.example.test",
                secrets.token_bytes(32),
            ),
        )
        for cap in ("desktop_capture_roi", "workspace_read_native", "build_recipe"):
            c.execute(
                """
                INSERT INTO agent.device_consents (
                    tenant_id, id, owner_user_id, workspace_id, device_id,
                    capability_kind, granted
                ) VALUES (%s, %s, %s, %s, %s, %s, TRUE)
                ON CONFLICT DO NOTHING
                """,
                (tenant_id, str(uuid.uuid4()), owner_id, workspace_id, device_id, cap),
            )


def _seed_task_and_run(
    db: Database,
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str,
    task_id: str,
    run_id: str,
) -> None:
    goal_text = "camp-j handoff task"
    goal_sha = hashlib.sha256(goal_text.encode("utf-8")).hexdigest()
    with db.tx(tenant=tenant_id) as c:
        c.execute("SET CONSTRAINTS ALL DEFERRED")
        c.execute(
            """
            INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, status_code)
            VALUES (%s, %s, %s, %s, 'RUNNING')
            ON CONFLICT (tenant_id, id) DO NOTHING
            """,
            (tenant_id, task_id, owner_id, workspace_id),
        )
        c.execute(
            """
            INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
            VALUES (%s, %s, 1, %s, %s, %s)
            ON CONFLICT (tenant_id, task_id, revision) DO NOTHING
            """,
            (tenant_id, task_id, goal_text, goal_sha, owner_id),
        )
        c.execute(
            """
            INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code)
            VALUES (%s, %s, %s, 1, 1, 'RUNNING')
            ON CONFLICT (tenant_id, id) DO NOTHING
            """,
            (tenant_id, run_id, task_id),
        )


def test_r1_device_production_default_off_and_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_DEVICE_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_DEVICE_GATEWAY_SIGNING_KEY_FILE", raising=False)

    gate_off = evaluate_device_production_gates(profile="production")
    assert gate_off.allowed is False
    assert "DEVICE_PRODUCTION_DISABLED" in gate_off.reason

    feats = {f["feature"]: f for f in ops.evaluate_features("production", os.environ)}
    assert feats["device_relay"]["enabled"] is False
    assert feats["device_relay"]["productionAllowed"] is True


def test_r2_persistent_capability_routing_no_silent_fallback_and_cas_handoff(
    pg_db: Database,
) -> None:
    tenant_id = str(uuid.uuid4())
    owner_id = str(uuid.uuid4())
    other_owner_id = str(uuid.uuid4())
    workspace_id = str(uuid.uuid4())
    dev_a = str(uuid.uuid4())
    dev_b = str(uuid.uuid4())

    _seed_tenant_owner_device(
        pg_db, tenant_id=tenant_id, owner_id=owner_id, workspace_id=workspace_id, device_id=dev_a
    )
    _seed_tenant_owner_device(
        pg_db, tenant_id=tenant_id, owner_id=owner_id, workspace_id=workspace_id, device_id=dev_b
    )

    store = PostgresDeviceRoutingStore(pg_db)

    # 1. Publish capability ad with monotonic revision fencing
    ad_a = store.publish_capability_ad(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        device_id=dev_a,
        capability_revision=2,
        advertised_capabilities=("desktop_capture_roi", "workspace_read_native", "build_recipe"),
        os_name="windows",
        free_ram_mb=8192,
        healthy=True,
        lease_ttl_s=120,
    )
    assert ad_a["capabilityRevision"] == 2

    # Stale revision (1 <= 2) must be rejected
    with pytest.raises(HandoffError, match="STALE_CAPABILITY_REVISION"):
        store.publish_capability_ad(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            device_id=dev_a,
            capability_revision=1,
            advertised_capabilities=("workspace_read_native",),
            lease_ttl_s=120,
        )

    # 2. Live routing picks dev_a for local capability
    req_local = ExecutionRequirement(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        required_capability="desktop_capture_roi",
        min_ram_mb=2048,
        allow_cloud_fallback=False,
        routing_policy=RoutingPolicy.LOCAL_ONLY,
    )
    dec = store.route_for_task(req=req_local)
    assert dec.target == RouteTarget.LOCAL_DEVICE
    assert dec.selected_device_id == dev_a

    # 3. Expire presence lease on dev_a -> LOCAL_ONLY must PAUSE_ASK_USER (never silent cloud fallback!)
    with pg_db.conn() as c:
        c.execute(
            "UPDATE agent.device_identities SET presence_lease_expires_at = now() - interval '60 seconds' WHERE device_id IN (%s, %s)",
            (dev_a, dev_b),
        )
    dec_expired = store.route_for_task(req=req_local)
    assert dec_expired.target in {RouteTarget.REJECTED, RouteTarget.PAUSE_ASK_USER}
    assert dec_expired.selected_device_id is None

    # 4. Privacy/billing change prevents silent cloud fallback even when allow_cloud_fallback=True
    req_privacy = ExecutionRequirement(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        required_capability="desktop_capture_roi",
        allow_cloud_fallback=True,
        routing_policy=RoutingPolicy.PREFER_LOCAL_ALLOW_CLOUD,
        changes_privacy_or_billing_on_cloud=True,
    )
    dec_privacy = store.route_for_task(req=req_privacy)
    assert dec_privacy.target == RouteTarget.PAUSE_ASK_USER
    assert dec_privacy.provenance.get("changes_privacy_or_billing") is True

    # 5. Explicit cloud-allowed fallback without privacy/billing change routes to CLOUD_CONTROL_PLANE
    req_cloud_ok = ExecutionRequirement(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        required_capability="workspace_read_native",
        allow_cloud_fallback=True,
        routing_policy=RoutingPolicy.PREFER_LOCAL_ALLOW_CLOUD,
        changes_privacy_or_billing_on_cloud=False,
    )
    dec_cloud = store.route_for_task(req=req_cloud_ok)
    assert dec_cloud.target == RouteTarget.CLOUD_FALLBACK

    # 6. Persistent CAS-fenced handoff with SHA-256 artifact refs, restart survival, two-device race, expired grant, and revoke
    store.publish_capability_ad(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        device_id=dev_a,
        capability_revision=3,
        advertised_capabilities=("desktop_capture_roi", "workspace_read_native", "build_recipe"),
        free_ram_mb=8192,
        lease_ttl_s=120,
    )
    store.publish_capability_ad(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        device_id=dev_b,
        capability_revision=1,
        advertised_capabilities=("desktop_capture_roi", "workspace_read_native", "build_recipe"),
        free_ram_mb=16384,
        lease_ttl_s=120,
    )
    task_id = str(uuid.uuid4())
    run_id = str(uuid.uuid4())
    _seed_task_and_run(
        pg_db,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        task_id=task_id,
        run_id=run_id,
    )
    ckpt_sha = hashlib.sha256(b"checkpoint-v1").hexdigest()
    art_sha = hashlib.sha256(b"artifact-v1").hexdigest()

    rec = store.register_task_handoff(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        workspace_id=workspace_id,
        task_id=task_id,
        run_id=run_id,
        active_device_id=dev_a,
        workspace_revision="rev-1",
        checkpoint_id=f"ckpt-{task_id[:8]}-1",
        checkpoint_sha256=ckpt_sha,
        artifact_refs=({"artifactId": "art-1", "sha256": art_sha, "workspaceId": workspace_id},),
        routing_policy=RoutingPolicy.LOCAL_ONLY,
    )
    assert rec.handoff_revision == 1
    assert rec.active_device_id == dev_a

    # Restart simulation: fresh store instance reads persisted record from PG
    restarted_store = PostgresDeviceRoutingStore(pg_db)
    loaded = restarted_store.get_task_handoff(
        tenant_id=tenant_id, owner_user_id=owner_id, task_id=task_id
    )
    assert loaded is not None
    assert loaded.checkpoint_sha256 == ckpt_sha
    assert loaded.handoff_revision == 1

    # Expired grant blocks handoff
    with pytest.raises(HandoffError, match="EXPIRED_GRANT"):
        restarted_store.handoff_task(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            task_id=task_id,
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=f"ckpt-{task_id[:8]}-exp",
            new_checkpoint_sha256=hashlib.sha256(b"exp").hexdigest(),
            grant_expires_at_ms=1,
        )

    # Cross-owner / owner-switch denial
    with pytest.raises(HandoffError):
        restarted_store.handoff_task(
            tenant_id=tenant_id,
            owner_user_id=other_owner_id,
            task_id=task_id,
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=f"ckpt-{task_id[:8]}-x",
            new_checkpoint_sha256=hashlib.sha256(b"x").hexdigest(),
        )

    # Valid CAS handoff dev_a -> dev_b succeeds (revision 1 -> 2)
    transferred = restarted_store.handoff_task(
        tenant_id=tenant_id,
        owner_user_id=owner_id,
        task_id=task_id,
        from_device_id=dev_a,
        to_device_id=dev_b,
        expected_revision=1,
        new_checkpoint_id=f"ckpt-{task_id[:8]}-2",
        new_checkpoint_sha256=hashlib.sha256(b"checkpoint-v2").hexdigest(),
    )
    assert transferred.handoff_revision == 2
    assert transferred.active_device_id == dev_b

    # Two-device race: stale expected_revision=1 is rejected by CAS fencing
    with pytest.raises(HandoffError, match="stale device|CAS"):
        restarted_store.handoff_task(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            task_id=task_id,
            from_device_id=dev_a,
            to_device_id=dev_b,
            expected_revision=1,
            new_checkpoint_id=f"ckpt-{task_id[:8]}-race",
            new_checkpoint_sha256=hashlib.sha256(b"race").hexdigest(),
        )

    # Revoke on target device blocks handoff
    with pg_db.conn() as c:
        c.execute(
            "UPDATE agent.device_identities SET revoked = TRUE WHERE device_id = %s",
            (dev_a,),
        )
    with pytest.raises(HandoffError):
        restarted_store.handoff_task(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            task_id=task_id,
            from_device_id=dev_b,
            to_device_id=dev_a,
            expected_revision=2,
            new_checkpoint_id=f"ckpt-{task_id[:8]}-rev",
            new_checkpoint_sha256=hashlib.sha256(b"rev").hexdigest(),
        )


def test_r4_rust_web_production_headers_immutable_wasm_and_csp(
    pg_db: Database, tmp_path: Path
) -> None:
    dist = tmp_path / "rust-web-dist"
    (dist / "pkg").mkdir(parents=True)
    (dist / "index.html").write_text(
        '<!doctype html><html><body><div id="rust-v8-root"></div></body></html>',
        encoding="utf-8",
    )
    (dist / "bootstrap.mjs").write_text("console.log('boot');\n", encoding="utf-8")
    (dist / "pkg" / "client_app_web.js").write_text(
        "export default async () => {};\n", encoding="utf-8"
    )
    (dist / "pkg" / "client_app_web_bg.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")

    app = create_app(pg_db, rust_web_dist_dir=dist, rust_web_enabled=True)
    with TestClient(app) as client:
        r_idx = client.get("/")
        assert r_idx.status_code == 200
        assert "no-cache" in r_idx.headers["cache-control"]
        assert "'wasm-unsafe-eval'" in r_idx.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in r_idx.headers["content-security-policy"]
        assert "react" not in r_idx.text.lower()

        r_wasm = client.get("/pkg/client_app_web_bg.wasm")
        assert r_wasm.status_code == 200
        assert r_wasm.headers["content-type"].startswith("application/wasm")
        assert "immutable" in r_wasm.headers["cache-control"]
        assert r_wasm.content.startswith(b"\x00asm")

        r_rec = client.get("/recovery")
        assert r_rec.status_code == 200
        assert "no-store" in r_rec.headers["cache-control"]


def test_r5_deployment_flags_core2g_default_off_and_single_resource_governor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 0098: core-2g forces optional watch & event workers OFF even if env flags are set
    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "core-2g")
    monkeypatch.setenv("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_AUTO_WORKER", "1")
    assert resources.optional_workers_allowed() is False
    watch_runner, event_runner = relay_main._build_optional_runners(None, None)
    assert watch_runner is None
    assert event_runner is None

    feats = {f["feature"]: f for f in ops.evaluate_features("production", os.environ)}
    assert feats["watch_auto_dispatch"]["enabled"] is False
    assert feats["event_ingestion"]["enabled"] is False

    # 0100: HostResourceGovernor is a single-authority delegating shim over ResourceGovernor
    with pytest.warns(DeprecationWarning, match="ResourceGovernor"):
        gov = HostResourceGovernor()
    assert isinstance(gov.governor, resources.ResourceGovernor)
