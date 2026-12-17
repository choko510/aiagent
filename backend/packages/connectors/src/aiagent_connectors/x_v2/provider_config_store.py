"""R17-04: PostgreSQL-backed durable X Provider configuration store.

Persists per-tenant enable/disable toggles for `twifork`, `twscrape`, and `official_x_api`
in `agent.connector_connections` (`provider_id = f"x-cfg-{provider_id}"`) so API, Tool Gateway,
Intelligence Executor, Event Worker, and Relay all observe the exact same durable truth with
optimistic concurrency control (`version`), restart recovery, and PostgreSQL tenant isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from aiagent_domain import uuid7

from aiagent_connectors.x_v2.contracts import XErrorCode, XProviderError, XProviderId


def _cfg_provider_key(provider_id: XProviderId) -> str:
    return f"x-cfg-{provider_id}"


@dataclass(frozen=True, slots=True)
class XProviderConfigState:
    tenant_id: str
    provider_id: XProviderId
    enabled: bool
    version: int


class XProviderConfigStore(Protocol):
    def get_provider_enabled(self, tenant_id: str, provider_id: XProviderId) -> XProviderConfigState | None: ...

    def set_provider_enabled(
        self,
        tenant_id: str,
        provider_id: XProviderId,
        enabled: bool,
        *,
        actor_user_id: str | None = None,
        workspace_id: str | None = None,
        expected_version: int | None = None,
    ) -> XProviderConfigState: ...


class PostgresXProviderConfigStore:
    """Durable PostgreSQL provider toggle store backed by `agent.connector_connections` (R17-04)."""

    def __init__(self, db: Any) -> None:
        self._db = db

    def get_provider_enabled(self, tenant_id: str, provider_id: XProviderId) -> XProviderConfigState | None:
        if not tenant_id or tenant_id == "__default__":
            return None
        key = _cfg_provider_key(provider_id)
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT enabled, version FROM agent.connector_connections"
                " WHERE tenant_id=%s AND provider_id=%s"
                " ORDER BY version DESC, updated_at DESC LIMIT 1",
                (tenant_id, key),
            ).fetchone()
        if row is None:
            return None
        return XProviderConfigState(
            tenant_id=tenant_id,
            provider_id=provider_id,
            enabled=bool(row["enabled"]),
            version=int(row["version"]),
        )

    def set_provider_enabled(
        self,
        tenant_id: str,
        provider_id: XProviderId,
        enabled: bool,
        *,
        actor_user_id: str | None = None,
        workspace_id: str | None = None,
        expected_version: int | None = None,
    ) -> XProviderConfigState:
        key = _cfg_provider_key(provider_id)
        with self._db.tx(tenant=tenant_id) as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"x_provider_cfg:{tenant_id}:{key}",))
            existing = c.execute(
                "SELECT id, owner_user_id, workspace_id, version FROM agent.connector_connections"
                " WHERE tenant_id=%s AND provider_id=%s"
                " ORDER BY version DESC, updated_at DESC LIMIT 1 FOR UPDATE",
                (tenant_id, key),
            ).fetchone()

            if existing is not None:
                cur_ver = int(existing["version"])
                if expected_version is not None and cur_ver != expected_version:
                    raise XProviderError(
                        XErrorCode.BLOCKED_POLICY,
                        f"PROVIDER_CONFIG_VERSION_CONFLICT: expected version={expected_version}, current={cur_ver}",
                        provider_id=provider_id,
                    )
                next_ver = cur_ver + 1
                c.execute(
                    "UPDATE agent.connector_connections"
                    " SET enabled=%s, status=%s, version=%s, updated_at=clock_timestamp()"
                    " WHERE tenant_id=%s AND id=%s",
                    (
                        bool(enabled),
                        "active" if enabled else "disconnected",
                        next_ver,
                        tenant_id,
                        existing["id"],
                    ),
                )
                return XProviderConfigState(
                    tenant_id=tenant_id,
                    provider_id=provider_id,
                    enabled=bool(enabled),
                    version=next_ver,
                )

            if expected_version is not None and expected_version != 0:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"PROVIDER_CONFIG_VERSION_CONFLICT: expected version={expected_version}, current=0",
                    provider_id=provider_id,
                )

            eff_owner: str | None = None
            eff_ws: str | None = None
            if actor_user_id and workspace_id and workspace_id != "default":
                exact = c.execute(
                    "SELECT owner_user_id, id FROM agent.workspaces"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND disabled_at IS NULL",
                    (tenant_id, workspace_id, actor_user_id),
                ).fetchone()
                if exact is not None:
                    eff_owner = str(exact["owner_user_id"])
                    eff_ws = str(exact["id"])
            if not eff_owner or not eff_ws:
                ws_row = c.execute(
                    "SELECT owner_user_id, id FROM agent.workspaces"
                    " WHERE tenant_id=%s AND disabled_at IS NULL"
                    " ORDER BY (owner_user_id = %s) DESC, created_at ASC LIMIT 1",
                    (tenant_id, actor_user_id or "00000000-0000-0000-0000-000000000000"),
                ).fetchone()
                if ws_row is None:
                    raise XProviderError(
                        XErrorCode.BLOCKED_POLICY,
                        "Cannot persist X provider config without an active workspace for tenant",
                        provider_id=provider_id,
                    )
                eff_owner = str(ws_row["owner_user_id"])
                eff_ws = str(ws_row["id"])

            c.execute(
                "INSERT INTO agent.connector_connections("
                " tenant_id, id, owner_user_id, workspace_id, provider_id,"
                " credential_ref, credential_type, bound_origin, granted_scopes,"
                " status, enabled, version)"
                " VALUES (%s,%s,%s,%s,%s,NULL,'none','https://x.com',%s,%s,%s,1)",
                (
                    tenant_id,
                    str(uuid7()),
                    eff_owner,
                    eff_ws,
                    key,
                    [f"provider={provider_id}", f"enabled={str(bool(enabled)).lower()}"],
                    "active" if enabled else "disconnected",
                    bool(enabled),
                ),
            )
            return XProviderConfigState(
                tenant_id=tenant_id,
                provider_id=provider_id,
                enabled=bool(enabled),
                version=1,
            )
