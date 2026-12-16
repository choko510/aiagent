"""Real PostgreSQL 15.20 integration tests for Migration 0066 (AI Customization Platform 2.0)."""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import conftest
import psycopg
import pytest
from aiagent_core import admin, migrate
from aiagent_core.db import Database, connect
from aiagent_domain import uuid7
from conftest import PgEnv, _with_db, drop_database

pytestmark = pytest.mark.pg

V2_TABLES = (
    "ui_workspace_config_head",
    "ui_extension_installations",
    "ui_config_snapshots",
    "ui_release_dependencies",
    "ui_device_sync_state",
    "ui_extension_storage",
    "ui_extension_marketplace_packages",
)

V1_TABLES = (
    "ui_customization_drafts",
    "ui_customization_releases",
    "ui_customization_installs",
    "ui_customization_revocations",
)


@contextmanager
def _api_tx(db: Database, tenant_id: str, owner_user_id: str | None) -> Iterator[psycopg.Connection]:
    with db.tx(tenant=tenant_id) as c:
        if owner_user_id is not None:
            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (owner_user_id,))
        yield c


def _sha(fill: str) -> str:
    return (fill * 64)[:64]


def _insert_release(
    c: psycopg.Connection,
    *,
    release_id: str,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    package_kind: str,
    extension_id: str,
    version: str,
    title: str,
    status: str = "ACTIVE",
    quarantine_reason: str | None = None,
    crash_count: int = 0,
) -> None:
    c.execute(
        """
        INSERT INTO agent.ui_customization_releases (
          id, tenant_id, owner_user_id, workspace_id, package_kind,
          extension_id, version, title, status, artifact_json,
          artifact_sha256, quarantine_reason, crash_count
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,'{}'::jsonb,%s,%s,%s)
        """,
        (
            release_id,
            tenant_id,
            owner_user_id,
            workspace_id,
            package_kind,
            extension_id,
            version,
            title,
            status,
            _sha("a"),
            quarantine_reason,
            crash_count,
        ),
    )


def test_migration_0066_backfill_from_0064_and_down_roundtrip(pg: PgEnv) -> None:
    """Verify squashed baseline creates V1+V2 customization tables and down/up roundtrips cleanly."""
    del pg
    assert conftest.PG
    dbname = f"aiagent_m0066_{secrets.token_hex(4)}"
    with connect(conftest.PG) as c:
        c.execute(f'CREATE DATABASE "{dbname}"')
    owner = _with_db(conftest.PG, dbname)
    try:
        applied = migrate.up(owner)
        assert applied == list(range(1, migrate.APP_SCHEMA_VERSION + 1))

        with connect(owner) as c:
            migrate.check_compatible(c)
            for tbl in (*V1_TABLES, *V2_TABLES):
                reg = c.execute("SELECT to_regclass(%s) AS reg", (f"agent.{tbl}",)).fetchone()
                assert reg is not None and reg["reg"] is not None, f"Expected agent.{tbl} to exist"

        os.environ["AIAGENT_ALLOW_DOWN"] = "1"
        assert migrate.down(owner, 0) == list(range(migrate.APP_SCHEMA_VERSION, 0, -1))
        with connect(owner) as c:
            for tbl in (*V1_TABLES, *V2_TABLES):
                reg = c.execute("SELECT to_regclass(%s) AS reg", (f"agent.{tbl}",)).fetchone()
                assert reg is not None and reg["reg"] is None, f"Expected agent.{tbl} to be dropped"

        assert migrate.up(owner) == list(range(1, migrate.APP_SCHEMA_VERSION + 1))
        with connect(owner) as c:
            migrate.check_compatible(c)
            for tbl in (*V1_TABLES, *V2_TABLES):
                reg = c.execute("SELECT to_regclass(%s) AS reg", (f"agent.{tbl}",)).fetchone()
                assert reg is not None and reg["reg"] is not None
    finally:
        os.environ.pop("AIAGENT_ALLOW_DOWN", None)
        drop_database(dbname)


def test_migration_0066_forced_rls_all_seven_tables(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify FORCED RLS blocks missing-owner, cross-tenant, and same-tenant cross-user reads/writes on all 7 tables."""
    t1 = admin.provision_tenant(pg.owner)
    t2 = admin.provision_tenant(pg.owner)

    # Create a second user + workspace inside t1's tenant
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

    tid, uid, wid = t1["tenantId"], t1["userId"], t1["workspaceId"]
    rel_id = uuid7()
    snap_id = uuid7()
    pkg_id = uuid7()

    # Seed one row in every 0066 table as t1 (aiagent_api)
    with _api_tx(dbs["api"], tid, uid) as c:
        _insert_release(
            c,
            release_id=rel_id,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            package_kind="client-ui",
            extension_id="rls.ext",
            version="1.0.0",
            title="RLS Test Extension",
        )
        c.execute(
            "INSERT INTO agent.ui_workspace_config_head (tenant_id, owner_user_id, workspace_id) VALUES (%s,%s,%s)",
            (tid, uid, wid),
        )
        c.execute(
            """
            INSERT INTO agent.ui_extension_installations
              (tenant_id, owner_user_id, workspace_id, extension_id, active_release_id, package_kind, enabled)
            VALUES (%s,%s,%s,'rls.ext',%s,'client-ui',true)
            """,
            (tid, uid, wid, rel_id),
        )
        c.execute(
            """
            INSERT INTO agent.ui_config_snapshots
              (id, tenant_id, owner_user_id, workspace_id, config_revision, snapshot_sha256, status)
            VALUES (%s,%s,%s,%s,1,%s,'ACTIVE')
            """,
            (snap_id, tid, uid, wid, _sha("b")),
        )
        c.execute(
            """
            INSERT INTO agent.ui_release_dependencies
              (tenant_id, owner_user_id, workspace_id, release_id, depends_on_extension_id, version_range)
            VALUES (%s,%s,%s,%s,'core.base','^1.0.0')
            """,
            (tid, uid, wid, rel_id),
        )
        c.execute(
            """
            INSERT INTO agent.ui_device_sync_state
              (tenant_id, owner_user_id, workspace_id, device_id, platform, applied_snapshot_id)
            VALUES (%s,%s,%s,'dev-1','windows',%s)
            """,
            (tid, uid, wid, snap_id),
        )
        c.execute(
            """
            INSERT INTO agent.ui_extension_storage
              (tenant_id, owner_user_id, workspace_id, extension_id, storage_key, value_json)
            VALUES (%s,%s,%s,'rls.ext','prefs','{"compact":true}'::jsonb)
            """,
            (tid, uid, wid),
        )
        c.execute(
            """
            INSERT INTO agent.ui_extension_marketplace_packages
              (id, tenant_id, owner_user_id, workspace_id, extension_id, version,
               package_kind, publisher, artifact_sha256)
            VALUES (%s,%s,%s,%s,'rls.ext','1.0.0','client-ui','pub-1',%s)
            """,
            (pkg_id, tid, uid, wid, _sha("c")),
        )

    # Owner t1 can read all 7 tables
    with _api_tx(dbs["api"], tid, uid) as c:
        for tbl in V2_TABLES:
            row = c.execute(f"SELECT count(*) AS n FROM agent.{tbl}").fetchone()
            assert row is not None and row["n"] == 1, f"Owner should read 1 row from agent.{tbl}"

    def _forbidden_inserts(
        target_tid: str, target_uid: str, target_wid: str
    ) -> list[tuple[str, str, tuple[object, ...]]]:
        return [
            (
                "ui_workspace_config_head",
                "INSERT INTO agent.ui_workspace_config_head (tenant_id, owner_user_id, workspace_id) VALUES (%s,%s,%s)",
                (target_tid, target_uid, target_wid),
            ),
            (
                "ui_extension_installations",
                "INSERT INTO agent.ui_extension_installations"
                " (tenant_id, owner_user_id, workspace_id, extension_id, package_kind)"
                " VALUES (%s,%s,%s,'unauth.ext','client-ui')",
                (target_tid, target_uid, target_wid),
            ),
            (
                "ui_config_snapshots",
                "INSERT INTO agent.ui_config_snapshots"
                " (id, tenant_id, owner_user_id, workspace_id, config_revision, snapshot_sha256, status)"
                " VALUES (%s,%s,%s,%s,99,%s,'CANDIDATE')",
                (uuid7(), target_tid, target_uid, target_wid, _sha("d")),
            ),
            (
                "ui_release_dependencies",
                "INSERT INTO agent.ui_release_dependencies"
                " (tenant_id, owner_user_id, workspace_id, release_id, depends_on_extension_id, version_range)"
                " VALUES (%s,%s,%s,%s,'other.dep','^1.0.0')",
                (target_tid, target_uid, target_wid, rel_id),
            ),
            (
                "ui_device_sync_state",
                "INSERT INTO agent.ui_device_sync_state"
                " (tenant_id, owner_user_id, workspace_id, device_id, platform)"
                " VALUES (%s,%s,%s,'unauth-dev','web')",
                (target_tid, target_uid, target_wid),
            ),
            (
                "ui_extension_storage",
                "INSERT INTO agent.ui_extension_storage"
                " (tenant_id, owner_user_id, workspace_id, extension_id, storage_key, value_json)"
                " VALUES (%s,%s,%s,'rls.ext','unauth','{}'::jsonb)",
                (target_tid, target_uid, target_wid),
            ),
            (
                "ui_extension_marketplace_packages",
                "INSERT INTO agent.ui_extension_marketplace_packages"
                " (id, tenant_id, owner_user_id, workspace_id, extension_id, version,"
                "  package_kind, publisher, artifact_sha256)"
                " VALUES (%s,%s,%s,%s,'unauth.pkg','1.0.0','client-ui','pub',%s)",
                (uuid7(), target_tid, target_uid, target_wid, _sha("e")),
            ),
            (
                "ui_capability_runtime_guard",
                "INSERT INTO agent.ui_capability_runtime_guard"
                " (tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at)"
                " VALUES (%s,%s,%s,'rate_limit','rls.ext:rl','{}'::jsonb,now() + interval '1 minute')",
                (target_tid, target_uid, target_wid),
            ),
        ]

    # Unauthorized contexts: (1) missing owner_user_id, (2) cross-tenant t2, (3) same-tenant different user
    unauth_contexts = [
        ("missing_owner", tid, None),
        ("cross_tenant", t2["tenantId"], t2["userId"]),
        ("same_tenant_other_user", tid, same_t_other_u),
    ]
    for label, ctx_tid, ctx_uid in unauth_contexts:
        with _api_tx(dbs["api"], ctx_tid, ctx_uid) as c:
            for tbl in V2_TABLES:
                row = c.execute(f"SELECT count(*) AS n FROM agent.{tbl}").fetchone()
                assert row is not None and row["n"] == 0, f"{label} leaked rows in agent.{tbl}"

        for tbl, sql, params in _forbidden_inserts(tid, uid, wid):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                with _api_tx(dbs["api"], ctx_tid, ctx_uid) as c:
                    c.execute(sql, params)

    # aiagent_ops has SELECT only across all 7 tables
    with dbs["ops"].conn() as ops_c:
        for tbl in V2_TABLES:
            row = ops_c.execute(f"SELECT count(*) AS n FROM agent.{tbl}").fetchone()
            assert row is not None and row["n"] >= 1, f"aiagent_ops should read agent.{tbl}"

    for tbl, sql, params in _forbidden_inserts(tid, uid, wid):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with dbs["ops"].conn() as ops_c:
                ops_c.execute(sql, params)


def test_migration_0066_concurrent_multi_extension_installs(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify 6+ extensions can be simultaneously enabled alongside 1 active theme + dependency reverse index."""
    t1 = admin.provision_tenant(pg.owner)
    tid, uid, wid = t1["tenantId"], t1["userId"], t1["workspaceId"]

    theme_rel = uuid7()
    ext_ids = [f"acme.ext.{i}" for i in range(1, 8)]  # 7 concurrent client-ui extensions
    ext_rels = {ext_id: uuid7() for ext_id in ext_ids}

    with _api_tx(dbs["api"], tid, uid) as c:
        _insert_release(
            c,
            release_id=theme_rel,
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            package_kind="client-theme",
            extension_id="acme.theme.ocean",
            version="2.1.0",
            title="Ocean Theme",
        )
        c.execute(
            """
            INSERT INTO agent.ui_extension_installations
              (tenant_id, owner_user_id, workspace_id, extension_id, active_release_id, package_kind, enabled)
            VALUES (%s,%s,%s,'acme.theme.ocean',%s,'client-theme',true)
            """,
            (tid, uid, wid, theme_rel),
        )

        for idx, ext_id in enumerate(ext_ids, start=1):
            rel_id = ext_rels[ext_id]
            _insert_release(
                c,
                release_id=rel_id,
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=wid,
                package_kind="client-ui",
                extension_id=ext_id,
                version=f"1.{idx}.0",
                title=f"Extension {idx}",
            )
            c.execute(
                """
                INSERT INTO agent.ui_extension_installations
                  (tenant_id, owner_user_id, workspace_id, extension_id, active_release_id, package_kind, enabled)
                VALUES (%s,%s,%s,%s,%s,'client-ui',true)
                """,
                (tid, uid, wid, ext_id, rel_id),
            )
            if idx > 1:
                c.execute(
                    """
                    INSERT INTO agent.ui_release_dependencies
                      (tenant_id, owner_user_id, workspace_id, release_id, depends_on_extension_id, version_range)
                    VALUES (%s,%s,%s,%s,'acme.ext.1','^1.0.0')
                    """,
                    (tid, uid, wid, rel_id),
                )

    with _api_tx(dbs["api"], tid, uid) as c:
        enabled_ui = c.execute(
            """
            SELECT count(*) AS n FROM agent.ui_extension_installations
            WHERE workspace_id = %s AND package_kind = 'client-ui' AND enabled = true
            """,
            (wid,),
        ).fetchone()
        assert enabled_ui is not None and enabled_ui["n"] == 7

        enabled_theme = c.execute(
            """
            SELECT count(*) AS n FROM agent.ui_extension_installations
            WHERE workspace_id = %s AND package_kind = 'client-theme' AND enabled = true
            """,
            (wid,),
        ).fetchone()
        assert enabled_theme is not None and enabled_theme["n"] == 1

        # Reverse dependency lookup (used for cascade-disable on revoke/quarantine)
        dependents = c.execute(
            """
            SELECT count(*) AS n FROM agent.ui_release_dependencies
            WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
              AND depends_on_extension_id = 'acme.ext.1'
            """,
            (tid, uid, wid),
        ).fetchone()
        assert dependents is not None and dependents["n"] == 6


def test_migration_0066_snapshot_cas_and_storage_cap(pg: PgEnv, dbs: dict[str, Database]) -> None:
    """Verify unique CAS config_revision on ui_config_snapshots and 16384-byte cap on ui_extension_storage."""
    t1 = admin.provision_tenant(pg.owner)
    tid, uid, wid = t1["tenantId"], t1["userId"], t1["workspaceId"]

    # 1. Snapshot unique CAS config_revision
    with _api_tx(dbs["api"], tid, uid) as c:
        c.execute(
            """
            INSERT INTO agent.ui_config_snapshots
              (id, tenant_id, owner_user_id, workspace_id, config_revision, snapshot_sha256, status)
            VALUES (%s,%s,%s,%s,42,%s,'ACTIVE')
            """,
            (uuid7(), tid, uid, wid, _sha("f")),
        )

    with pytest.raises(psycopg.errors.UniqueViolation):
        with _api_tx(dbs["api"], tid, uid) as c:
            c.execute(
                """
                INSERT INTO agent.ui_config_snapshots
                  (id, tenant_id, owner_user_id, workspace_id, config_revision, snapshot_sha256, status)
                VALUES (%s,%s,%s,%s,42,%s,'CANDIDATE')
                """,
                (uuid7(), tid, uid, wid, _sha("0")),
            )

    # Invalid sha256 length rejected
    with pytest.raises(psycopg.errors.CheckViolation):
        with _api_tx(dbs["api"], tid, uid) as c:
            c.execute(
                """
                INSERT INTO agent.ui_config_snapshots
                  (id, tenant_id, owner_user_id, workspace_id, config_revision, snapshot_sha256, status)
                VALUES (%s,%s,%s,%s,43,'short_hash','CANDIDATE')
                """,
                (uuid7(), tid, uid, wid),
            )

    # 2. Storage 16384-byte cap (jsonb::text adds a space after ':' -> '{"v": "..."}', 9 bytes overhead)
    ok_payload = json.dumps({"v": "x" * 16375})
    assert len(ok_payload) == 16384
    with _api_tx(dbs["api"], tid, uid) as c:
        c.execute(
            """
            INSERT INTO agent.ui_extension_storage
              (tenant_id, owner_user_id, workspace_id, extension_id, storage_key, value_json)
            VALUES (%s,%s,%s,'cap.ext','max_ok',%s::jsonb)
            """,
            (tid, uid, wid, ok_payload),
        )
        sz = c.execute(
            "SELECT octet_length(value_json::text) AS sz FROM agent.ui_extension_storage"
            " WHERE workspace_id = %s AND storage_key = 'max_ok'",
            (wid,),
        ).fetchone()
        assert sz is not None and sz["sz"] == 16384

    too_large_payload = json.dumps({"v": "x" * 16376})
    with pytest.raises(psycopg.errors.CheckViolation):
        with _api_tx(dbs["api"], tid, uid) as c:
            c.execute(
                """
                INSERT INTO agent.ui_extension_storage
                  (tenant_id, owner_user_id, workspace_id, extension_id, storage_key, value_json)
                VALUES (%s,%s,%s,'cap.ext','too_big',%s::jsonb)
                """,
                (tid, uid, wid, too_large_payload),
            )


def test_0066_head_snapshot_foreign_keys_enforced(
    dbs: dict[str, Database],
    tenant: dict[str, str],
) -> None:
    """P1-6: ui_workspace_config_head.active_snapshot_id & lkg_snapshot_id FKs reference ui_config_snapshots(id)."""
    tid, uid, wid = tenant["tenantId"], tenant["userId"], tenant["workspaceId"]

    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        with _api_tx(dbs["api"], tid, uid) as c:
            c.execute(
                """
                INSERT INTO agent.ui_workspace_config_head
                  (tenant_id, owner_user_id, workspace_id, active_snapshot_id)
                VALUES (%s, %s, %s, %s)
                """,
                (tid, uid, wid, uuid7()),
            )

    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        with _api_tx(dbs["api"], tid, uid) as c:
            c.execute(
                """
                INSERT INTO agent.ui_workspace_config_head
                  (tenant_id, owner_user_id, workspace_id, lkg_snapshot_id)
                VALUES (%s, %s, %s, %s)
                """,
                (tid, uid, wid, uuid7()),
            )


def test_postgres_ui_customization_v2_store_full_persistence_and_rls(
    dbs: dict[str, Database],
    tenant: dict[str, str],
    pg: PgEnv,
) -> None:
    """P0-1 & P1-6: Standalone PostgresUiCustomizationV2Store persists across all 7 tables + RLS."""
    from aiagent_core.commands import Scope
    from aiagent_core.ui_customization_v2 import (
        REFERENCE_EXTENSIONS,
        InMemoryUiCustomizationV2Store,
        PostgresUiCustomizationV2Store,
        UiCustomizationV2Error,
    )

    assert not issubclass(PostgresUiCustomizationV2Store, InMemoryUiCustomizationV2Store)

    tid1, uid1, wid1 = tenant["tenantId"], tenant["userId"], tenant["workspaceId"]
    t2 = admin.provision_tenant(pg.owner)
    tid2, uid2, wid2 = t2["tenantId"], t2["userId"], t2["workspaceId"]

    s1 = Scope(tenant_id=tid1, user_id=uid1, workspace_id=wid1)
    s2 = Scope(tenant_id=tid2, user_id=uid2, workspace_id=wid2)

    store = PostgresUiCustomizationV2Store(dbs["api"])

    # 1. Create, approve, activate base extension
    base_rel = store.create_release(
        s1,
        extension_id="ext.cost-tracker",
        version="1.0.0",
        package_kind="client-ui",
        manifest=REFERENCE_EXTENSIONS["ext.cost-tracker"],
    )
    approved = store.approve_release(
        s1,
        release_id=base_rel["releaseId"],
        expected_artifact_sha256=base_rel["artifactSha256"],
        approved_capabilities=base_rel["permissions"],
    )
    assert approved["status"] == "APPROVED"

    # Stale CAS fails with 409
    with pytest.raises(UiCustomizationV2Error) as exc_cas:
        store.activate_release(
            s1,
            release_id=base_rel["releaseId"],
            expected_artifact_sha256=base_rel["artifactSha256"],
            expected_config_revision=99,
        )
    assert exc_cas.value.http_status == 409

    act1 = store.activate_release(
        s1,
        release_id=base_rel["releaseId"],
        expected_artifact_sha256=base_rel["artifactSha256"],
        expected_config_revision=1,
    )
    assert act1["configRevision"] == 2

    # 2. Fresh store instance reads back exact persisted state from PostgreSQL (zero in-memory state)
    fresh_store = PostgresUiCustomizationV2Store(dbs["api"])
    st = fresh_store.get_state(s1)
    assert st["configRevision"] == 2
    assert st["activeSnapshotId"] == act1["snapshot"]["id"]
    assert any(i["extensionId"] == "ext.cost-tracker" and i["enabled"] for i in st["installations"])

    # Cross-tenant isolation via FORCED RLS
    assert fresh_store.list_releases(s2) == []
    with pytest.raises(UiCustomizationV2Error) as exc_rls:
        fresh_store.get_release(s2, base_rel["releaseId"])
    assert exc_rls.value.http_status == 404

    # 3. Dependent extension + LKG + disable cascade + rollback + revoke cascade
    child_manifest = {
        "schemaVersion": 2,
        "tier": 1,
        "extensionId": "acme.pg-child",
        "publisher": "acme",
        "name": "pg-child",
        "displayName": "PG Child",
        "version": "1.0.0",
        "minHostVersion": "2.0.0",
        "kind": "ui-extension",
        "platforms": ["desktop_egui", "web_wasm_dom", "android", "ios"],
        "permissions": ["ui.slot.home_widgets"],
        "dependencies": {"ext.cost-tracker": "^1.0.0"},
        "contributes": {
            "slots": [{"contributionId": "pg-c", "slotId": "home.widgets", "mutation": "append", "title": "PG Child"}]
        },
        "integrity": {"catalogId": "aiagent.rich.v2", "wasmAllowed": False, "scriptAllowed": False},
    }
    c_rel = fresh_store.create_release(
        s1,
        extension_id="acme.pg-child",
        version="1.0.0",
        package_kind="client-ui",
        manifest=child_manifest,
    )
    fresh_store.approve_release(
        s1,
        release_id=c_rel["releaseId"],
        expected_artifact_sha256=c_rel["artifactSha256"],
        approved_capabilities=c_rel["permissions"],
    )
    act2 = fresh_store.activate_release(
        s1,
        release_id=c_rel["releaseId"],
        expected_artifact_sha256=c_rel["artifactSha256"],
        expected_config_revision=2,
    )
    assert act2["configRevision"] == 3

    lkg = fresh_store.promote_lkg(s1, expected_config_revision=3)
    assert lkg["lkgSnapshotId"] == act2["snapshot"]["id"]

    dis = fresh_store.disable_extension(s1, extension_id="ext.cost-tracker", expected_config_revision=3)
    assert dis["cascadeDisabled"] == ["acme.pg-child"]
    assert dis["configRevision"] == 4

    rb = fresh_store.rollback(s1, confirm_reauth=True, expected_config_revision=4)
    assert rb["configRevision"] == 5
    assert rb["rolledBackToRevision"] == 3

    rev = fresh_store.revoke_release(s1, release_id=base_rel["releaseId"], reason="pg_test", expected_config_revision=5)
    assert rev["revocationEpoch"] == 2
    assert rev["cascadeDisabled"] == ["acme.pg-child"]

    # 4. Device sync persistence & revocation purge flag
    ds = fresh_store.sync_device(
        s1,
        device_id="pg-dev-1",
        platform="web",
        applied_config_revision=2,
        applied_revocation_epoch=1,
        device_overrides={"density": "compact"},
    )
    assert ds["mustPurgeRevokedState"] is True
    assert ds["desiredRevocationEpoch"] == 2

    # 5. Transactional KV persistence & 64 KiB / 32-key quota enforcement
    kv1 = fresh_store.kv_set(s1, extension_id="ext.quick-prompts", key="p1", value={"text": "hello"})
    assert kv1["revision"] == 1
    assert fresh_store.kv_get(s1, extension_id="ext.quick-prompts", key="p1")["value"] == {"text": "hello"}
    assert len(fresh_store.kv_list(s1, extension_id="ext.quick-prompts")) == 1
    assert fresh_store.kv_delete(s1, extension_id="ext.quick-prompts", key="p1") is True

    # 32-key quota in PG
    for i in range(32):
        fresh_store.kv_set(s1, extension_id="acme.pg-kv", key=f"k_{i}", value=i)
    with pytest.raises(UiCustomizationV2Error) as exc_kv:
        fresh_store.kv_set(s1, extension_id="acme.pg-kv", key="k_32", value=32)
    assert exc_kv.value.http_status == 413

    # 6. Marketplace publish, list, and install persistence
    pkg = fresh_store.publish_marketplace_package(
        s1, release_id=c_rel["releaseId"], visibility="workspace", license_name="MIT"
    )
    assert len(fresh_store.list_marketplace_packages(s1, visibility="workspace")) == 1
    installed = fresh_store.install_marketplace_package(s1, package_id=pkg["id"])
    assert installed["extensionId"] == "acme.pg-child"
    assert installed["status"] == "PENDING_APPROVAL"


def test_r10_01_pg_multi_worker_rate_limit_idempotency_and_real_adapters(
    pg: PgEnv, dbs: dict[str, Database], tenant: dict[str, str]
) -> None:
    """Verify P2-1 multi-worker PG rate-limit/idempotency + R10-01 real PG capability adapters."""
    import copy

    from aiagent_core.commands import Scope
    from aiagent_core.ui_customization_v2 import (
        REFERENCE_EXTENSIONS,
        CapabilityDispatcherV2,
        CapabilityRuntimeTracker,
        PostgresUiCustomizationV2Store,
        UiCustomizationV2Error,
        build_production_capability_services,
    )

    owner_db = dbs["owner"]
    api_db = dbs["api"]
    t1, u1, w1 = tenant["tenantId"], tenant["userId"], tenant["workspaceId"]
    t2_info = admin.provision_tenant(pg.owner)
    t2, u2, w2 = t2_info["tenantId"], t2_info["userId"], t2_info["workspaceId"]
    s1 = Scope(tenant_id=t1, user_id=u1, workspace_id=w1)
    s2 = Scope(tenant_id=t2, user_id=u2, workspace_id=w2)

    # Seed real channel, messages, task, run, and model_attempt in PostgreSQL for s1
    space_id, ch_id, msg_id = uuid7(), uuid7(), uuid7()
    task_id, run_id, ma_id = uuid7(), uuid7(), uuid7()
    with owner_db.tx() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name)
            VALUES (%s, %s, %s, %s, 'personal', 'PG Prod Chat')
            """,
            (space_id, t1, u1, w1),
        )
        cur.execute(
            """
            INSERT INTO agent.ui_channels (id, tenant_id, owner_user_id, workspace_id, space_id, kind, name, is_default)
            VALUES (%s, %s, %s, %s, %s, 'main', 'general', true)
            """,
            (ch_id, t1, u1, w1, space_id),
        )
        cur.execute(
            """
            INSERT INTO agent.ui_messages (id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, role, content)
            VALUES (%s, %s, %s, %s, %s, %s, 'user', 'Real PG message for context usage metering')
            """,
            (msg_id, space_id, ch_id, t1, u1, w1),
        )
        cur.execute(
            """
            INSERT INTO agent.tasks (tenant_id, id, owner_user_id, workspace_id, status_code)
            VALUES (%s, %s, %s, %s, 'RUNNING')
            """,
            (t1, task_id, u1, w1),
        )
        cur.execute(
            """
            INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)
            VALUES (%s, %s, 1, 'Analyze telemetry', %s, %s)
            """,
            (t1, task_id, "a" * 64, u1),
        )
        cur.execute(
            """
            INSERT INTO agent.runs (tenant_id, id, task_id, attempt_no, input_goal_revision, status_code, tokens_used, model_calls)
            VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1500, 3)
            """,
            (t1, run_id, task_id),
        )
        cur.execute(
            "UPDATE agent.tasks SET active_run_id = %s WHERE tenant_id = %s AND id = %s",
            (run_id, t1, task_id),
        )
        cur.execute(
            """
            INSERT INTO agent.model_attempts
              (tenant_id, id, task_id, run_id, stream, request_identity, model_key, run_lease_epoch,
               goal_revision, admitted, status_code, input_tokens, output_tokens, usage_quality)
            VALUES (%s, %s, %s, %s, 'default', %s, 'gemini-2.5-pro', 1, 1, true, 'COMPLETED', 1000, 500, 'MEASURED')
            """,
            (t1, ma_id, task_id, run_id, "b" * 64),
        )

    class _FakeModelInvoker:
        def __init__(self) -> None:
            self.calls = 0

        def studio_complete(self, **kwargs: object) -> dict[str, object]:
            self.calls += 1
            return {"text": f"訳文-{self.calls}", "model": "gemini-2.5-flash"}

    inv = _FakeModelInvoker()
    # Two independent worker instances (separate PostgresUiCustomizationV2Store & separate in-memory trackers!)
    store_w1 = PostgresUiCustomizationV2Store(api_db)
    store_w2 = PostgresUiCustomizationV2Store(api_db)

    rels: dict[str, dict[str, object]] = {}
    for ext_id in (
        "ext.context-meter",
        "ext.cost-tracker",
        "ext.message-translator",
        "ext.quick-prompts",
        "ext.agent-progress",
    ):
        r = store_w1.create_release(
            s1,
            extension_id=ext_id,
            version="1.0.0",
            package_kind="client-ui",
            manifest=copy.deepcopy(REFERENCE_EXTENSIONS[ext_id]),
        )
        store_w1.approve_release(
            s1,
            release_id=str(r["releaseId"]),
            expected_artifact_sha256=str(r["artifactSha256"]),
            approved_capabilities=list(r["permissions"]),
        )
        st_rev = store_w1.get_state(s1)["configRevision"]
        store_w1.activate_release(
            s1,
            release_id=str(r["releaseId"]),
            expected_artifact_sha256=str(r["artifactSha256"]),
            expected_config_revision=st_rev,
        )
        rels[ext_id] = r

    svcs = build_production_capability_services(lambda: api_db, model_studio_invoker=inv)
    disp_w1 = CapabilityDispatcherV2(store_w1, tracker=CapabilityRuntimeTracker(), **svcs)
    disp_w2 = CapabilityDispatcherV2(store_w2, tracker=CapabilityRuntimeTracker(), **svcs)

    # 1. Real PG ProductionUsageService, ProductionAgentService, ProductionContextService, ProductionChatService
    usage_res = disp_w1.execute(
        s1,
        extension_id="ext.cost-tracker",
        capability_id="usage.summary.read",
        release_sha256=str(rels["ext.cost-tracker"]["artifactSha256"]),
        revocation_epoch=1,
    )["result"]
    assert usage_res["totalTasks"] == 1
    assert usage_res["totalRuns"] == 1
    assert usage_res["totalModelCalls"] == 3
    assert usage_res["inputTokens"] == 1000
    assert usage_res["outputTokens"] == 500
    assert usage_res["totalTokens"] == 1500
    assert usage_res["source"] == "postgres"

    agent_res = disp_w2.execute(
        s1,
        extension_id="ext.agent-progress",
        capability_id="agent.task.read",
        release_sha256=str(rels["ext.agent-progress"]["artifactSha256"]),
        revocation_epoch=1,
    )["result"]
    assert agent_res["total"] == 1
    assert agent_res["tasks"][0]["taskId"] == task_id
    assert agent_res["tasks"][0]["tokensUsed"] == 1500

    ctx_res = disp_w1.execute(
        s1,
        extension_id="ext.context-meter",
        capability_id="context.usage.read",
        release_sha256=str(rels["ext.context-meter"]["artifactSha256"]),
        revocation_epoch=1,
    )["result"]
    assert ctx_res["channelId"] == ch_id
    assert ctx_res["messageCount"] == 1
    assert ctx_res["estimatedTokens"] > 0
    assert ctx_res["source"] == "postgres"

    def _pg_confirm_token(
        disp: Any,
        *,
        ext_id: str,
        cap_id: str,
        rel_sha: str,
        epoch: int,
        payload: dict[str, Any],
    ) -> str:
        with pytest.raises(UiCustomizationV2Error) as exc_c:
            disp.execute(
                s1,
                extension_id=ext_id,
                capability_id=cap_id,
                release_sha256=rel_sha,
                revocation_epoch=epoch,
                payload=payload,
                user_confirmed=True,
            )
        assert exc_c.value.http_status == 409
        assert exc_c.value.code == "USER_CONFIRMATION_REQUIRED"
        chal = exc_c.value.detail["confirmationChallenge"]
        conf = disp.confirm_challenge(
            s1,
            challenge_id=chal["challengeId"],
            extension_id=chal["extensionId"],
            capability_id=chal["capabilityId"],
            artifact_sha256=chal["artifactSha256"],
            payload_sha256=chal["payloadSha256"],
            config_revision=chal["configRevision"],
            revocation_epoch=chal["revocationEpoch"],
        )
        return str(conf["confirmationToken"])

    send_tok = _pg_confirm_token(
        disp_w2,
        ext_id="ext.quick-prompts",
        cap_id="chat.messages.send",
        rel_sha=str(rels["ext.quick-prompts"]["artifactSha256"]),
        epoch=1,
        payload={"channelId": ch_id, "text": "PG real message send"},
    )
    send_res = disp_w2.execute(
        s1,
        extension_id="ext.quick-prompts",
        capability_id="chat.messages.send",
        release_sha256=str(rels["ext.quick-prompts"]["artifactSha256"]),
        revocation_epoch=1,
        payload={"channelId": ch_id, "text": "PG real message send"},
        confirmation_token=send_tok,
        idempotency_key="pg-send-idem-1",
    )["result"]
    assert send_res["sent"] is True
    assert send_res["source"] == "postgres"

    # 2. Multi-worker PG idempotency replay: Worker 1 compacts, Worker 2 replays identical Idempotency-Key
    cmp_tok1 = _pg_confirm_token(
        disp_w1,
        ext_id="ext.context-meter",
        cap_id="context.compact.run",
        rel_sha=str(rels["ext.context-meter"]["artifactSha256"]),
        epoch=1,
        payload={"channelId": ch_id},
    )
    cmp1 = disp_w1.execute(
        s1,
        extension_id="ext.context-meter",
        capability_id="context.compact.run",
        release_sha256=str(rels["ext.context-meter"]["artifactSha256"]),
        revocation_epoch=1,
        payload={"channelId": ch_id},
        confirmation_token=cmp_tok1,
        idempotency_key="pg-compact-idem-1",
    )
    cmp_tok2 = _pg_confirm_token(
        disp_w2,
        ext_id="ext.context-meter",
        cap_id="context.compact.run",
        rel_sha=str(rels["ext.context-meter"]["artifactSha256"]),
        epoch=1,
        payload={"channelId": ch_id},
    )
    cmp2 = disp_w2.execute(
        s1,
        extension_id="ext.context-meter",
        capability_id="context.compact.run",
        release_sha256=str(rels["ext.context-meter"]["artifactSha256"]),
        revocation_epoch=1,
        payload={"channelId": ch_id},
        confirmation_token=cmp_tok2,
        idempotency_key="pg-compact-idem-1",
    )
    assert cmp2 == cmp1
    assert cmp1["result"]["messagesSummarized"] == 2

    # 3. Multi-worker PG T-11 rate limit: 12 on Worker 1 + 8 on Worker 2 = 20 OK; 21st on Worker 2 -> 429
    tr_sha = str(rels["ext.message-translator"]["artifactSha256"])
    for i in range(12):
        r = disp_w1.execute(
            s1,
            extension_id="ext.message-translator",
            capability_id="chat.message.translate",
            release_sha256=tr_sha,
            revocation_epoch=1,
            payload={"text": f"w1 msg {i}", "targetLanguage": "ja"},
        )
        assert r["ok"] is True
    for i in range(8):
        r = disp_w2.execute(
            s1,
            extension_id="ext.message-translator",
            capability_id="chat.message.translate",
            release_sha256=tr_sha,
            revocation_epoch=1,
            payload={"text": f"w2 msg {i}", "targetLanguage": "ja"},
        )
        assert r["ok"] is True
    with pytest.raises(UiCustomizationV2Error) as exc_rl:
        disp_w2.execute(
            s1,
            extension_id="ext.message-translator",
            capability_id="chat.message.translate",
            release_sha256=tr_sha,
            revocation_epoch=1,
            payload={"text": "w2 msg 21", "targetLanguage": "ja"},
        )
    assert exc_rl.value.http_status == 429
    assert exc_rl.value.code == "RATE_LIMITED"

    # 4. Cross-tenant isolation: s2 sees zero usage/tasks
    assert svcs["usage_service"].read_summary(s2, {})["totalTasks"] == 0
    assert svcs["agent_service"].read_tasks(s2, {})["total"] == 0
