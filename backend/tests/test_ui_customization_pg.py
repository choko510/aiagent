"""Real PostgreSQL integration tests for AI Customization Studio (`0064_ui_customization_releases`)."""

from __future__ import annotations

import os
from pathlib import Path

import psycopg
import pytest
from aiagent_api.app import create_app
from aiagent_api.ui_customization_routes import PostgresUiCustomizationStore
from aiagent_core import admin, migrate, ops
from aiagent_core.commands import Scope
from aiagent_core.db import Database, connect
from aiagent_domain import uuid7
from conftest import PgEnv, drop_database, make_database
from fastapi.testclient import TestClient
from stack import Stack

pytestmark = pytest.mark.pg


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_ui_customization_end_to_end_on_pg(pg: PgEnv, dbs: dict[str, Database]) -> None:
    t1 = admin.provision_tenant(pg.owner)
    t2 = admin.provision_tenant(pg.owner)
    h1 = _hdr(t1["token"])
    h2 = _hdr(t2["token"])

    app = create_app(dbs["api"])
    with TestClient(app) as client:
        # 1. Generate, approve, install, activate theme v1 and v2
        g1 = client.post(
            "/v1/ui/studio/generate",
            headers=h1,
            json={
                "packageKind": "client-theme",
                "prompt": "PG Dark Ocean theme",
                "extensionId": "pg.theme",
                "version": "1.0.0",
            },
        )
        assert g1.status_code == 201
        r1 = g1.json()["release"]
        r1_id = r1["id"]
        r1_sha = r1["artifactSha256"]
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r1_id}/approve",
                headers=h1,
                json={"expectedArtifactSha256": r1_sha, "approvedCapabilities": r1["requestedCapabilities"]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r1_id}/install", headers=h1, json={"expectedArtifactSha256": r1_sha}
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r1_id}/activate", headers=h1, json={"expectedArtifactSha256": r1_sha}
            ).status_code
            == 200
        )

        g2 = client.post(
            "/v1/ui/studio/generate",
            headers=h1,
            json={
                "packageKind": "client-theme",
                "prompt": "PG Light Forest theme",
                "extensionId": "pg.theme",
                "version": "2.0.0",
            },
        )
        assert g2.status_code == 201
        r2 = g2.json()["release"]
        r2_id = r2["id"]
        r2_sha = r2["artifactSha256"]
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r2_id}/approve",
                headers=h1,
                json={"expectedArtifactSha256": r2_sha, "approvedCapabilities": r2["requestedCapabilities"]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r2_id}/install", headers=h1, json={"expectedArtifactSha256": r2_sha}
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/v1/ui/studio/releases/{r2_id}/activate", headers=h1, json={"expectedArtifactSha256": r2_sha}
            ).status_code
            == 200
        )

        st = client.get("/v1/ui/studio/state", headers=h1).json()
        assert st["activeThemeRelease"]["id"] == r2_id
        assert st["lkgThemeRelease"]["id"] == r1_id
        ops.assert_secret_free_payload(st)

        # 2. Quarantine r2 -> atomically restores r1
        q_res = client.post(f"/v1/ui/studio/releases/{r2_id}/quarantine", headers=h1, json={"reason": "PG crash"})
        assert q_res.status_code == 200
        assert q_res.json()["restoredRelease"]["id"] == r1_id

        # 3. Export sanitized JSON
        exp_res = client.get(f"/v1/ui/studio/releases/{r1_id}/export", headers=h1)
        assert exp_res.status_code == 200
        assert exp_res.json()["artifactSha256"] == r1_sha
        assert "tenantId" not in exp_res.json()

        # 4. Revoke r1 -> increments revocationEpoch & blocks future use
        rev = client.post(f"/v1/ui/studio/releases/{r1_id}/revoke", headers=h1, json={"reason": "PG revoke"})
        assert rev.status_code == 200
        assert rev.json()["revocationEpoch"] == 2
        assert client.post(f"/v1/ui/studio/releases/{r1_id}/activate", headers=h1, json={}).status_code == 410

        # 5. Cross-tenant 404 isolation
        assert client.get("/v1/ui/studio/releases", headers=h2).json()["items"] == []
        assert client.get(f"/v1/ui/studio/releases/{r1_id}/export", headers=h2).status_code == 404

    # 6. Direct FORCED RLS fail-closed check (missing aiagent.owner_user_id must fail closed!)
    with dbs["api"].tx(tenant=t1["tenantId"]) as c:
        assert c.execute("SELECT count(*) AS n FROM agent.ui_customization_releases").fetchone()["n"] == 0  # type: ignore[index]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with dbs["api"].tx(tenant=t1["tenantId"]) as c:
            c.execute(
                "INSERT INTO agent.ui_customization_drafts"
                " (id, tenant_id, owner_user_id, workspace_id, package_kind, prompt_text, status)"
                " VALUES (%s,%s,%s,%s,'client-theme','unauth','DRAFT')",
                (uuid7(), t1["tenantId"], t1["userId"], t1["workspaceId"]),
            )

    # 7. Same-tenant different-owner RLS isolation via PostgresUiCustomizationStore
    same_t_other_u = uuid7()
    same_t_other_w = uuid7()
    with dbs["owner"].conn() as oc, oc.transaction():
        oc.execute("INSERT INTO agent.users(id) VALUES (%s)", (same_t_other_u,))
        oc.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,'member')",
            (t1["tenantId"], same_t_other_u),
        )
        oc.execute(
            "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)",
            (t1["tenantId"], same_t_other_w, same_t_other_u),
        )
    pg_store = PostgresUiCustomizationStore(dbs["api"])
    other_scope = Scope(t1["tenantId"], same_t_other_u, same_t_other_w)
    assert pg_store.list_releases(other_scope) == []

    # 8. aiagent_ops has SELECT only
    with dbs["ops"].conn() as ops_c:
        assert ops_c.execute("SELECT count(*) AS n FROM agent.ui_customization_releases").fetchone()["n"] >= 1  # type: ignore[index]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with dbs["ops"].conn() as ops_c:
            ops_c.execute(
                "INSERT INTO agent.ui_customization_drafts"
                " (id, tenant_id, owner_user_id, workspace_id, package_kind, prompt_text, status)"
                " VALUES (%s,%s,%s,%s,'client-theme','ops-denied','DRAFT')",
                (uuid7(), t1["tenantId"], t1["userId"], t1["workspaceId"]),
            )


def test_migration_0064_down_up_roundtrip(pg: PgEnv) -> None:
    del pg
    env = make_database("aiagent_ui54")
    try:
        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        expected_down = list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        expected_up = list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        assert migrate.down(env.owner, 0) == expected_down
        assert migrate.up(env.owner) == expected_up
        with connect(env.owner) as c:
            migrate.check_compatible(c)
            for tbl in (
                "ui_customization_drafts",
                "ui_customization_releases",
                "ui_customization_installs",
                "ui_customization_revocations",
            ):
                row = c.execute("SELECT to_regclass(%s) AS reg", (f"agent.{tbl}",)).fetchone()
                assert row is not None and row["reg"] is not None
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(env.name)


def test_ui_customization_llm_gateway_rpc_on_pg(
    pg: PgEnv,
    dbs: dict[str, Database],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real PostgreSQL + ModelGateway subprocess RPC (`model.studio_complete` -> FakeModelProvider)."""
    t1 = admin.provision_tenant(pg.owner)
    h1 = _hdr(t1["token"])

    stack = Stack(pg.dsn, tmp_path)
    stack.init_tombstone_log()
    stack.start("model")
    try:
        monkeypatch.setenv("AIAGENT_MODEL_GATEWAY_ENDPOINT", f"tcp:127.0.0.1:{stack.ports['model']}")
        monkeypatch.setenv("AIAGENT_API_MODEL_RPC_KEY", stack.keys["api_model"])

        app = create_app(dbs["api"])
        with TestClient(app) as client:
            st = client.get("/v1/ui/studio/state", headers=h1)
            assert st.status_code == 200
            gen_pol = st.json()["policy"]["generation"]
            assert gen_pol["llmAvailable"] is True
            assert gen_pol["gatewayConnected"] is True
            assert gen_pol["mode"] == "llm_gateway"
            assert gen_pol["defaultModel"] == "fake-gateway"

            # 1. Generate v1 via real ModelGateway RPC with bounded repair loop ([STUDIO_DEFECT_ONCE])
            g1 = client.post(
                "/v1/ui/studio/generate",
                headers=h1,
                json={
                    "packageKind": "client-theme",
                    "prompt": "[STUDIO_DEFECT_ONCE] PG Ocean dark compact theme",
                    "extensionId": "pg.llm.theme",
                    "version": "1.0.0",
                    "generationMode": "llm",
                },
            )
            assert g1.status_code == 201
            d1 = g1.json()
            assert d1["status"] == "PREVIEW_READY"
            assert d1["generationMode"] == "llm_gateway"
            assert d1["aiGenerated"] is True
            assert d1["modelUsed"] == "fake-gateway"
            assert d1["provider"] == "fake"
            assert d1["repairAttempts"] == 1
            assert len(d1["errorLog"]) == 1
            assert d1["errorLog"][0]["code"] == "THEME_CONTRAST_TOO_LOW"
            r1 = d1["release"]
            r1_id, r1_sha = r1["id"], r1["artifactSha256"]

            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r1_id}/approve",
                    headers=h1,
                    json={"expectedArtifactSha256": r1_sha, "approvedCapabilities": r1["requestedCapabilities"]},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r1_id}/install", headers=h1, json={"expectedArtifactSha256": r1_sha}
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r1_id}/activate", headers=h1, json={"expectedArtifactSha256": r1_sha}
                ).status_code
                == 200
            )

            # 2. Generate & activate v2, then rollback to v1
            g2 = client.post(
                "/v1/ui/studio/generate",
                headers=h1,
                json={
                    "packageKind": "client-theme",
                    "prompt": "PG Forest light theme",
                    "extensionId": "pg.llm.theme",
                    "version": "2.0.0",
                    "generationMode": "llm",
                },
            )
            assert g2.status_code == 201
            r2 = g2.json()["release"]
            r2_id, r2_sha = r2["id"], r2["artifactSha256"]
            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r2_id}/approve",
                    headers=h1,
                    json={"expectedArtifactSha256": r2_sha, "approvedCapabilities": r2["requestedCapabilities"]},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r2_id}/install", headers=h1, json={"expectedArtifactSha256": r2_sha}
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/v1/ui/studio/releases/{r2_id}/activate", headers=h1, json={"expectedArtifactSha256": r2_sha}
                ).status_code
                == 200
            )

            rb = client.post("/v1/ui/studio/rollback", headers=h1, json={"confirmReauth": True})
            assert rb.status_code == 200
            assert rb.json()["activeRelease"]["id"] == r1_id

            # 3. Read-only space proposal via real ModelGateway RPC
            prop = client.post(
                "/v1/ui/studio/space-proposal",
                headers=h1,
                json={"prompt": "Plan winter travel and Kyoto hotel comparison", "generationMode": "llm"},
            )
            assert prop.status_code == 200
            pd = prop.json()
            assert pd["readOnly"] is True
            assert pd["mutated"] is False
            assert pd["aiGenerated"] is True
            assert pd["generationMode"] == "llm_gateway"
            assert pd["modelUsed"] == "fake-gateway"
            assert len(pd["proposal"]["suggestedChannels"]) >= 2
            ops.assert_secret_free_payload(pd)

            # 4. Fail-closed WASM model response over real RPC -> 403 WASM_DISABLED_WAVE5
            wasm_res = client.post(
                "/v1/ui/studio/generate",
                headers=h1,
                json={
                    "packageKind": "client-ui",
                    "prompt": "[STUDIO_WASM_INJECTION] Safe prompt",
                    "generationMode": "llm",
                },
            )
            assert wasm_res.status_code == 403
            assert wasm_res.json()["detail"]["error"] == "WASM_DISABLED_WAVE5"
    finally:
        stack.close()
