"""SPEC-GAP-0087: Durable atomic Extension Uninstall tests (InMemory + Postgres + HTTP API)."""

from __future__ import annotations

import copy
from contextlib import contextmanager
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_core.commands import Scope
from aiagent_core.ui_customization_v2 import (
    REFERENCE_EXTENSIONS,
    InMemoryUiCustomizationV2Store,
    PostgresUiCustomizationV2Store,
    UiCustomizationV2Error,
)
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from fastapi.testclient import TestClient


class _AuthDb:
    def __init__(self) -> None:
        self.tokens: dict[bytes, dict[str, str]] = {}

    def register_token(self, token: str, *, tenant_id: str, user_id: str, workspace_id: str) -> None:
        self.tokens[sha256_bytes(token.encode("utf-8"))] = {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "workspace_id": workspace_id,
        }

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "resolve_api_token" in sql and params:
            return self.tokens.get(params[0])
        return None

    @contextmanager
    def tx(self, tenant: str | None = None):
        class _Cur:
            def execute(self, sql: str, params: Any = None):
                return self

            def fetchone(self) -> dict[str, Any] | None:
                return None

            def fetchall(self) -> list[dict[str, Any]]:
                return []

        yield _Cur()

    @contextmanager
    def conn(self):
        class _Cur:
            def execute(self, sql: str, params: Any = None):
                return self

            def fetchone(self) -> dict[str, Any] | None:
                return None

            def fetchall(self) -> list[dict[str, Any]]:
                return []

        yield _Cur()

    def close(self) -> None:
        return None


def _make_client() -> tuple[TestClient, dict[str, str], InMemoryUiCustomizationV2Store, Scope]:
    db = _AuthDb()
    tenant_id = uuid7()
    user_id = uuid7()
    workspace_id = uuid7()
    token = "tok-uninstall-test"
    db.register_token(token, tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id)
    app = create_app(db=db)
    store = InMemoryUiCustomizationV2Store()
    app.state.ui_customization_v2_store = store
    client = TestClient(app)
    client.__enter__()
    headers = {"Authorization": f"Bearer {token}"}
    scope = Scope(tenant_id=tenant_id, user_id=user_id, workspace_id=workspace_id)
    return client, headers, store, scope


def _install_extension(
    client: TestClient,
    headers: dict[str, str],
    manifest: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    state = client.get("/v1/ui/v2/state", headers=headers).json()
    rev = state["configRevision"]
    created = client.post(
        "/v1/ui/v2/releases",
        headers=headers,
        json={
            "extensionId": manifest["extensionId"],
            "version": manifest["version"],
            "packageKind": manifest.get("packageKind", "client-ui"),
            "manifest": manifest,
        },
    )
    assert created.status_code == 201, created.text
    rel = created.json()["release"]
    approved = client.post(
        f"/v1/ui/v2/releases/{rel['releaseId']}/approve",
        headers=headers,
        json={
            "expectedArtifactSha256": rel["artifactSha256"],
            "approvedCapabilities": manifest.get("permissions", []),
        },
    )
    assert approved.status_code == 200, approved.text
    activated = client.post(
        f"/v1/ui/v2/releases/{rel['releaseId']}/activate",
        headers=headers,
        json={
            "expectedArtifactSha256": rel["artifactSha256"],
            "expectedConfigRevision": rev,
        },
    )
    assert activated.status_code == 200, activated.text
    return rel, activated.json()["configRevision"]


def test_uninstall_atomic_evicts_installation_purges_storage_and_syncs_devices() -> None:
    client, headers, store, scope = _make_client()
    manifest = copy.deepcopy(REFERENCE_EXTENSIONS["ext.quick-prompts"])
    rel, rev = _install_extension(client, headers, manifest)
    ext_id = manifest["extensionId"]

    # Write a scoped KV entry
    put_kv = client.put(
        f"/v1/ui/v2/kv/{ext_id}/saved_prompts",
        headers=headers,
        json={"value": ["summarize", "translate"]},
    )
    assert put_kv.status_code == 200, put_kv.text

    # Stale CAS revision must fail closed with 409
    stale = client.post(
        f"/v1/ui/v2/extensions/{ext_id}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev - 1},
    )
    assert stale.status_code == 409

    # Uninstall with matching CAS revision
    resp = client.post(
        f"/v1/ui/v2/extensions/{ext_id}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev, "purgeStorage": True},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["uninstalled"] == ext_id
    assert body["revokedReleaseId"] == rel["releaseId"]
    assert body["configRevision"] == rev + 1
    assert body["revocationEpoch"] >= 2
    assert body["purgedStorage"] is True
    assert body["purgedStorageKeys"] == 1
    assert body["cascadeDisabled"] == []

    # Installation is removed from /state
    state = client.get("/v1/ui/v2/state", headers=headers).json()
    assert all(i["extensionId"] != ext_id for i in state["installations"])
    assert state["configRevision"] == rev + 1
    assert state["revocationEpoch"] == body["revocationEpoch"]

    # KV storage is purged
    assert store.kv_list(scope, extension_id=ext_id) == []

    # Device sync evicts uninstalled extension and includes revokedReleaseId
    sync = client.post(
        "/v1/ui/v2/devices/sync",
        headers=headers,
        json={
            "deviceId": "dev-ios-1",
            "platform": "ios",
            "appliedConfigRevision": rev,
            "appliedRevocationEpoch": 1,
        },
    )
    assert sync.status_code == 200, sync.text
    sync_body = sync.json()
    assert sync_body["desiredConfigRevision"] == rev + 1
    assert sync_body["desiredRevocationEpoch"] == body["revocationEpoch"]
    assert sync_body["mustPurgeRevokedState"] is True
    desired_active = sync_body["desiredSnapshot"]["activeReleases"]
    assert all(r["extensionId"] != ext_id for r in desired_active)

    # Second uninstall returns 404 NOT_FOUND
    again = client.post(f"/v1/ui/v2/extensions/{ext_id}/uninstall", headers=headers, json={})
    assert again.status_code == 404


def test_uninstall_preserve_storage_when_purge_false() -> None:
    client, headers, store, scope = _make_client()
    manifest = copy.deepcopy(REFERENCE_EXTENSIONS["ext.quick-prompts"])
    _, rev = _install_extension(client, headers, manifest)
    ext_id = manifest["extensionId"]

    client.put(
        f"/v1/ui/v2/kv/{ext_id}/draft",
        headers=headers,
        json={"value": {"note": "keep me"}},
    )
    resp = client.post(
        f"/v1/ui/v2/extensions/{ext_id}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev, "purgeStorage": False},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["purgedStorage"] is False
    assert body["purgedStorageKeys"] == 0
    assert len(store.kv_list(scope, extension_id=ext_id)) == 1


def test_uninstall_reverse_dependency_guard_and_force_cascade() -> None:
    client, headers, _, _ = _make_client()
    base_manifest = copy.deepcopy(REFERENCE_EXTENSIONS["ext.context-meter"])
    dep_manifest = copy.deepcopy(REFERENCE_EXTENSIONS["ext.cost-tracker"])
    dep_manifest["dependencies"] = {base_manifest["extensionId"]: ">=1.0.0"}

    _, _ = _install_extension(client, headers, base_manifest)
    _, rev = _install_extension(client, headers, dep_manifest)

    # Without force=true, uninstalling base_manifest is blocked with 409 EXTENSION_HAS_DEPENDENTS
    blocked = client.post(
        f"/v1/ui/v2/extensions/{base_manifest['extensionId']}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev, "force": False},
    )
    assert blocked.status_code == 409, blocked.text
    detail = blocked.json()["detail"]
    assert detail["error"] == "EXTENSION_HAS_DEPENDENTS"
    assert dep_manifest["extensionId"] in detail["dependents"]

    # With force=true, uninstall succeeds and cascade-disables dependent
    forced = client.post(
        f"/v1/ui/v2/extensions/{base_manifest['extensionId']}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev, "force": True},
    )
    assert forced.status_code == 200, forced.text
    body = forced.json()
    assert body["uninstalled"] == base_manifest["extensionId"]
    assert dep_manifest["extensionId"] in body["cascadeDisabled"]

    state = client.get("/v1/ui/v2/state", headers=headers).json()
    assert all(i["extensionId"] != base_manifest["extensionId"] for i in state["installations"])
    dep_inst = next(i for i in state["installations"] if i["extensionId"] == dep_manifest["extensionId"])
    assert dep_inst["enabled"] is False


def test_postgres_store_uninstall_executes_atomic_sql_sequence() -> None:
    """Verify PostgresUiCustomizationV2Store.uninstall_extension issues exact v80 SQL without migration 0081."""
    rel_id = uuid7()
    snap_id = uuid7()
    executed: list[tuple[str, Any]] = []

    class _FakeCur:
        def __init__(self) -> None:
            self._last_sql = ""
            self.rowcount = 0

        def __enter__(self):
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None):
            self._last_sql = sql
            executed.append((sql.strip(), params))
            if "DELETE FROM agent.ui_extension_storage" in sql:
                self.rowcount = 2
            else:
                self.rowcount = 1
            return self

        def fetchone(self) -> dict[str, Any] | None:
            if "FROM agent.ui_workspace_config_head" in self._last_sql:
                return {
                    "config_revision": 4,
                    "revocation_epoch": 2,
                    "active_snapshot_id": None,
                    "lkg_snapshot_id": None,
                    "host_policy_version": "2.0.0",
                    "updated_at": None,
                }
            if "SELECT extension_id, active_release_id FROM agent.ui_extension_installations" in self._last_sql:
                return {"extension_id": "ext.quick-prompts", "active_release_id": rel_id}
            if "INSERT INTO agent.ui_config_snapshots" in self._last_sql:
                return {
                    "id": snap_id,
                    "parent_revision": 4,
                    "config_revision": 5,
                    "snapshot_sha256": "a" * 64,
                    "theme_release_id": None,
                    "theme_sha256": None,
                    "active_releases_json": [],
                    "composition_plan_json": {},
                    "diagnostics_json": [],
                    "host_policy_version": "2.0.0",
                    "revocation_epoch": 3,
                    "status": "ACTIVE",
                    "is_lkg": False,
                    "created_at": "2026-12-15T00:00:00Z",
                    "activated_at": "2026-12-15T00:00:00Z",
                }
            return None

        def fetchall(self) -> list[dict[str, Any]]:
            return []

    class _FakeConn:
        def cursor(self) -> _FakeCur:
            return _FakeCur()

    class _FakeDb:
        @contextmanager
        def tx(self, tenant: str | None = None):
            yield _FakeConn()

    store = PostgresUiCustomizationV2Store(_FakeDb())  # type: ignore[arg-type]
    scope = Scope(tenant_id=uuid7(), user_id=uuid7(), workspace_id=uuid7())
    res = store.uninstall_extension(
        scope,
        extension_id="ext.quick-prompts",
        expected_config_revision=4,
        force=False,
        purge_storage=True,
    )
    assert res["uninstalled"] == "ext.quick-prompts"
    assert res["revokedReleaseId"] == rel_id
    assert res["configRevision"] == 5
    assert res["revocationEpoch"] == 3
    assert res["purgedStorage"] is True
    assert res["purgedStorageKeys"] == 2

    sql_blob = "\n".join(sql for sql, _ in executed)
    assert "FOR UPDATE" in sql_blob
    assert "JOIN agent.ui_release_dependencies" in sql_blob
    assert "UPDATE agent.ui_customization_releases" in sql_blob
    assert "DELETE FROM agent.ui_extension_installations" in sql_blob
    assert "DELETE FROM agent.ui_extension_storage" in sql_blob
    assert "INSERT INTO agent.ui_config_snapshots" in sql_blob
    assert "UPDATE agent.ui_workspace_config_head" in sql_blob


def test_postgres_store_uninstall_blocks_on_reverse_dependency() -> None:
    rel_id = uuid7()

    class _DepCur:
        def __init__(self) -> None:
            self._last_sql = ""
            self.rowcount = 0

        def __enter__(self):
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None):
            self._last_sql = sql
            return self

        def fetchone(self) -> dict[str, Any] | None:
            if "FROM agent.ui_workspace_config_head" in self._last_sql:
                return {
                    "config_revision": 4,
                    "revocation_epoch": 2,
                    "active_snapshot_id": None,
                    "lkg_snapshot_id": None,
                    "host_policy_version": "2.0.0",
                    "updated_at": None,
                }
            if "SELECT extension_id, active_release_id FROM agent.ui_extension_installations" in self._last_sql:
                return {"extension_id": "ext.base", "active_release_id": rel_id}
            return None

        def fetchall(self) -> list[dict[str, Any]]:
            if "JOIN agent.ui_release_dependencies" in self._last_sql:
                return [
                    {
                        "extension_id": "ext.dependent",
                        "depends_on_extension_id": "ext.base",
                        "optional": False,
                    }
                ]
            return []

    class _DepConn:
        def cursor(self) -> _DepCur:
            return _DepCur()

    class _DepDb:
        @contextmanager
        def tx(self, tenant: str | None = None):
            yield _DepConn()

    store = PostgresUiCustomizationV2Store(_DepDb())  # type: ignore[arg-type]
    scope = Scope(tenant_id=uuid7(), user_id=uuid7(), workspace_id=uuid7())
    with pytest.raises(UiCustomizationV2Error) as exc_info:
        store.uninstall_extension(scope, extension_id="ext.base", expected_config_revision=4, force=False)
    assert exc_info.value.http_status == 409
    assert exc_info.value.code == "EXTENSION_HAS_DEPENDENTS"
    assert exc_info.value.detail["dependents"] == ["ext.dependent"]


def test_uninstall_revokes_all_historical_releases_and_blocks_rollback_inmemory() -> None:
    """C-P1-01: v1.0.0 -> v2.0.0 -> uninstall must revoke BOTH v1.0.0 and v2.0.0 and fail rollback with 410."""
    client, headers, store, scope = _make_client()
    m1 = copy.deepcopy(REFERENCE_EXTENSIONS["ext.quick-prompts"])
    m1["version"] = "1.0.0"
    rel1, rev1 = _install_extension(client, headers, m1)
    ext_id = m1["extensionId"]

    # Mark rev1 as LKG so we can also test LKG rollback
    store.promote_lkg(scope, expected_config_revision=rev1)

    m2 = copy.deepcopy(REFERENCE_EXTENSIONS["ext.quick-prompts"])
    m2["version"] = "2.0.0"
    rel2, rev2 = _install_extension(client, headers, m2)

    resp = client.post(
        f"/v1/ui/v2/extensions/{ext_id}/uninstall",
        headers=headers,
        json={"expectedConfigRevision": rev2, "purgeStorage": True},
    )
    assert resp.status_code == 200, resp.text
    revocation_epoch = resp.json()["revocationEpoch"]

    # Both v1.0.0 and v2.0.0 must be REVOKED with the new revocation epoch
    releases = {r["releaseId"]: r for r in store.list_releases(scope, extension_id=ext_id)}
    assert releases[rel1["releaseId"]]["status"] == "REVOKED"
    assert releases[rel2["releaseId"]]["status"] == "REVOKED"
    assert releases[rel1["releaseId"]].get("revocationEpoch") == revocation_epoch
    assert releases[rel2["releaseId"]].get("revocationEpoch") == revocation_epoch

    # Rollback to rev=1 must fail closed with 410
    rb_rev1 = client.post(
        "/v1/ui/v2/rollback",
        headers=headers,
        json={"confirmReauth": True, "targetRevision": rev1},
    )
    assert rb_rev1.status_code == 410, rb_rev1.text

    # Rollback to LKG (no targetRevision) must also fail closed with 410
    rb_lkg = client.post(
        "/v1/ui/v2/rollback",
        headers=headers,
        json={"confirmReauth": True},
    )
    assert rb_lkg.status_code == 410, rb_lkg.text

    # Defensive check: even if a historical release were somehow not marked REVOKED,
    # rollback must fail closed with 410 ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION.
    ws = store._ws(scope)
    ws.releases[rel1["releaseId"]]["status"] = "ACTIVE"
    rb_uninstalled = client.post(
        "/v1/ui/v2/rollback",
        headers=headers,
        json={"confirmReauth": True, "targetRevision": rev1},
    )
    assert rb_uninstalled.status_code == 410, rb_uninstalled.text
    assert rb_uninstalled.json()["detail"]["error"] == "ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION"


def test_postgres_store_uninstall_revokes_all_extension_releases_and_rollback_rejects_uninstalled() -> None:
    """C-P1-01 (Postgres): uninstall updates all non-revoked releases by extension_id; rollback checks installations."""
    rel1_id = uuid7()
    rel2_id = uuid7()
    snap_id = uuid7()
    executed: list[tuple[str, Any]] = []

    class _PgCur:
        def __init__(self, *, mode: str) -> None:
            self._mode = mode
            self._last_sql = ""
            self.rowcount = 0

        def __enter__(self):
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None):
            self._last_sql = sql
            executed.append((sql.strip(), params))
            self.rowcount = 2 if "UPDATE agent.ui_customization_releases" in sql else 1
            return self

        def fetchone(self) -> dict[str, Any] | None:
            if "FROM agent.ui_workspace_config_head" in self._last_sql:
                return {
                    "config_revision": 2,
                    "revocation_epoch": 1,
                    "active_snapshot_id": snap_id,
                    "lkg_snapshot_id": snap_id,
                    "host_policy_version": "2.0.0",
                    "updated_at": None,
                }
            if "SELECT extension_id, active_release_id FROM agent.ui_extension_installations" in self._last_sql:
                return {"extension_id": "ext.quick-prompts", "active_release_id": rel2_id}
            if "FROM agent.ui_config_snapshots" in self._last_sql and "SELECT" in self._last_sql:
                return {
                    "id": snap_id,
                    "parent_revision": 0,
                    "config_revision": 1,
                    "snapshot_sha256": "b" * 64,
                    "theme_release_id": None,
                    "theme_sha256": None,
                    "active_releases_json": [{"extensionId": "ext.quick-prompts", "releaseId": rel1_id}],
                    "composition_plan_json": {},
                    "diagnostics_json": [],
                    "host_policy_version": "2.0.0",
                    "revocation_epoch": 1,
                    "status": "ACTIVE",
                    "is_lkg": True,
                    "created_at": "2026-12-16T00:00:00Z",
                    "activated_at": "2026-12-16T00:00:00Z",
                }
            if "FROM agent.ui_customization_releases" in self._last_sql and "SELECT" in self._last_sql:
                status = "REVOKED" if self._mode == "rollback_revoked" else "ACTIVE"
                return {
                    "id": rel1_id,
                    "extension_id": "ext.quick-prompts",
                    "version": "1.0.0",
                    "package_kind": "client-ui",
                    "status": status,
                    "artifact_json": {"extensionId": "ext.quick-prompts", "version": "1.0.0"},
                    "artifact_sha256": "c" * 64,
                    "requested_capabilities_json": [],
                    "approved_capabilities_json": [],
                    "created_at": "2026-12-16T00:00:00Z",
                    "approved_at": "2026-12-16T00:00:00Z",
                    "revoked_at": "2026-12-16T00:01:00Z" if status == "REVOKED" else None,
                }
            if "INSERT INTO agent.ui_config_snapshots" in self._last_sql:
                return {
                    "id": uuid7(),
                    "parent_revision": 2,
                    "config_revision": 3,
                    "snapshot_sha256": "d" * 64,
                    "theme_release_id": None,
                    "theme_sha256": None,
                    "active_releases_json": [],
                    "composition_plan_json": {},
                    "diagnostics_json": [],
                    "host_policy_version": "2.0.0",
                    "revocation_epoch": 2,
                    "status": "ACTIVE",
                    "is_lkg": False,
                    "created_at": "2026-12-16T00:01:00Z",
                    "activated_at": "2026-12-16T00:01:00Z",
                }
            return None

        def fetchall(self) -> list[dict[str, Any]]:
            # Uninstalled extension is absent from ui_extension_installations
            return []

    class _PgConn:
        def __init__(self, mode: str) -> None:
            self._mode = mode

        def cursor(self) -> _PgCur:
            return _PgCur(mode=self._mode)

    class _PgDb:
        def __init__(self, mode: str) -> None:
            self._mode = mode

        @contextmanager
        def tx(self, tenant: str | None = None):
            yield _PgConn(self._mode)

    scope = Scope(tenant_id=uuid7(), user_id=uuid7(), workspace_id=uuid7())

    # 1. Uninstall must revoke ALL non-revoked releases for extension_id (not just active_release_id)
    store_uninstall = PostgresUiCustomizationV2Store(_PgDb("uninstall"))  # type: ignore[arg-type]
    store_uninstall.uninstall_extension(scope, extension_id="ext.quick-prompts", expected_config_revision=2)
    update_rels = [(sql, params) for sql, params in executed if "UPDATE agent.ui_customization_releases" in sql]
    assert len(update_rels) == 1
    sql_text, params = update_rels[0]
    assert "extension_id = %s" in sql_text
    assert "status <> 'REVOKED'" in sql_text
    assert "revocation_epoch = %s" in sql_text
    assert "ext.quick-prompts" in params

    # 2. Rollback with revoked v1.0.0 fails with 410 ROLLBACK_CONTAINS_REVOKED_RELEASE
    store_rb_revoked = PostgresUiCustomizationV2Store(_PgDb("rollback_revoked"))  # type: ignore[arg-type]
    with pytest.raises(UiCustomizationV2Error) as exc1:
        store_rb_revoked.rollback(scope, confirm_reauth=True, target_revision=1)
    assert exc1.value.http_status == 410
    assert exc1.value.code == "ROLLBACK_CONTAINS_REVOKED_RELEASE"

    # 3. Rollback defensive check: even if release status were ACTIVE, missing installation fails with 410
    store_rb_uninstalled = PostgresUiCustomizationV2Store(_PgDb("rollback_uninstalled"))  # type: ignore[arg-type]
    with pytest.raises(UiCustomizationV2Error) as exc2:
        store_rb_uninstalled.rollback(scope, confirm_reauth=True, target_revision=1)
    assert exc2.value.http_status == 410
    assert exc2.value.code == "ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION"
