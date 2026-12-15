"""Integrated Extension Marketplace, Sentinel Egress, and MCP Provider Registry routes."""

import asyncio
import importlib
import json
import os
import secrets
import sys
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import urlencode, urlsplit

from aiagent_core import config
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.egress_http import ForwardProxyError, send_via_forward_proxy_raw
from aiagent_domain import is_uuid7, uuid7
from aiagent_domain.canonical import canonical_json, sha256_hex
from aiagent_domain.ids import utc_instant
from aiagent_domain.tools import SKILLS_DIR
from aiagent_gateways.executors import Destination
from aiagent_gateways.mcp_authority import PostgresMcpAuthority
from aiagent_gateways.mcp_executor import (
    SentinelControlPermitIssuer,
    VaultMcpCredentialBroker,
    mcp_vault_availability_decision,
    mcp_vault_crypto_from_env,
)
from aiagent_mcp_adapter.config import AdapterLimits, ProviderConfig, adapter_enabled, parse_endpoint
from aiagent_mcp_adapter.credentials import CredentialBroker, RefusingCredentialBroker
from aiagent_mcp_adapter.discovery import discover_descriptors
from aiagent_mcp_adapter.egress import ForwardProxyEgress
from aiagent_mcp_adapter.errors import ErrorCode, McpError
from aiagent_mcp_adapter.sdk_transport import SdkStreamableHttpTransport
from aiagent_mcp_adapter.session_manager import SessionManager
from aiagent_mcp_adapter.transport import GenerationCounter
from aiagent_skills.errors import SkillError
from aiagent_skills.pg_store import PostgresSkillStore, run_is_owned
from aiagent_skills.quarantine import QuarantineStore
from aiagent_skills.registry import InMemorySkillStore, SkillRegistry
from aiagent_skills.sources import (
    EgressPort,
    GitHubResolver,
    parse_pinned_github_locator,
    resolve_clawhub_source,
)
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .mcp_registry import (
    ConnectorStatusProviderPort,
    InMemoryMcpRegistryStore,
    McpRegistryError,
    PostgresMcpRegistryStore,
    compute_tool_schemas_digest,
    read_connector_summaries,
)


def _load_canonical_marketplace_catalog() -> Any:
    """Resolve canonical `aiagent_marketplace.catalog` from installed package or repo-local `backend/marketplace/src`."""
    try:
        return importlib.import_module("aiagent_marketplace.catalog")
    except ModuleNotFoundError:
        candidate = Path(__file__).resolve().parents[4] / "marketplace" / "src"
        if candidate.is_dir():
            cand_str = str(candidate)
            if cand_str not in sys.path:
                sys.path.insert(0, cand_str)
        return importlib.import_module("aiagent_marketplace.catalog")


_canonical_catalog = _load_canonical_marketplace_catalog()

CATALOG_BASE_URLS: dict[str, str] = _canonical_catalog.BASE_URLS
MAX_CATALOG_RESPONSE_BYTES: int = _canonical_catalog.MAX_RESPONSE_BYTES
MAX_QUERY_LENGTH: int = _canonical_catalog.MAX_QUERY_LENGTH
MAX_CURSOR_LENGTH: int = _canonical_catalog.MAX_CURSOR_LENGTH
MAX_ID_LENGTH: int = _canonical_catalog.MAX_ID_LENGTH
CURSOR_TTL_SECONDS: int = _canonical_catalog.CURSOR_TTL_SECONDS
_SLUG_RE = _canonical_catalog._SLUG
MarketplaceCatalogError = _canonical_catalog.CatalogError
CatalogTransportPort = _canonical_catalog.JSONTransport
CachedCatalogTransport = _canonical_catalog.CachedJSONTransport
_CanonicalCatalogService = _canonical_catalog.CatalogService
_text = _canonical_catalog._text
_catalog_id = _canonical_catalog._catalog_id
_read_id = _canonical_catalog._read_id
_mcp_item = _canonical_catalog._mcp_item
_clawhub_item = _canonical_catalog._clawhub_item

ALLOWED_MARKETPLACE_ORIGINS: frozenset[str] = frozenset(
    {
        "https://registry.modelcontextprotocol.io:443",
        "https://clawhub.ai:443",
        "https://api.github.com:443",
        "https://codeload.github.com:443",
    }
)
MAX_SOURCE_ARCHIVE_BYTES = 2 * 1024 * 1024


def marketplace_availability_decision(*, profile: str | None = None, enabled: bool | None = None) -> tuple[bool, str]:
    """Fail-closed availability gate: default-off everywhere and hard-off in production."""
    if enabled is None:
        raw = os.environ.get("AIAGENT_MARKETPLACE_ENABLED", "0").strip().lower()
        is_enabled = raw in {"1", "true", "yes", "on"}
    else:
        is_enabled = bool(enabled)
    if not is_enabled:
        return False, "MARKETPLACE_DISABLED"
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    if eff_profile == "production":
        return False, "MARKETPLACE_PRODUCTION_DISABLED"
    return True, "OK"


def marketplace_enabled(*, profile: str | None = None) -> bool:
    return marketplace_availability_decision(profile=profile)[0]


class SentinelMarketplaceEgress:
    """Routes Marketplace catalog GETs and Skill source fetches exclusively through Sentinel Forward Proxy."""

    def __init__(
        self,
        *,
        sentinel: Any,
        proxy_url: str,
        scope: Scope,
        base_urls: Mapping[str, str] | None = None,
        extra_allowed_origins: frozenset[str] = frozenset(),
        allow_loopback_for_tests: bool = False,
        timeout_s: float = 10.0,
    ) -> None:
        self._sentinel = sentinel
        self._proxy_url = proxy_url
        self._scope = scope
        self._base_urls = dict(base_urls or CATALOG_BASE_URLS)
        self._allowed = ALLOWED_MARKETPLACE_ORIGINS | extra_allowed_origins
        self._allow_loopback = allow_loopback_for_tests
        self._timeout_s = timeout_s

    def _validate_url(self, url: str) -> tuple[str, str, int, str, str]:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("https", "http") or not host or parts.username is not None or parts.password is not None:
            raise MarketplaceCatalogError("INVALID_SOURCE_URL", 400)
        if parts.fragment:
            raise MarketplaceCatalogError("INVALID_SOURCE_URL", 400)
        port = parts.port or (443 if scheme == "https" else 80)
        if not (1 <= port <= 65535):
            raise MarketplaceCatalogError("INVALID_SOURCE_URL", 400)
        if scheme != "https" and not (self._allow_loopback and config.profile() == "test"):
            raise MarketplaceCatalogError("HTTPS_REQUIRED", 403)
        origin = f"{scheme}://{host}:{port}"
        if origin not in self._allowed:
            raise MarketplaceCatalogError("ORIGIN_NOT_ALLOWED", 403)
        target_path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        default_port = 443 if scheme == "https" else 80
        host_net = f"[{host}]" if ":" in host else host
        host_hdr = host_net if port == default_port else f"{host_net}:{port}"
        return scheme, host, port, target_path, host_hdr

    async def _get_bytes_async(self, url: str, *, max_bytes: int) -> bytes:
        if self._sentinel is None or not self._proxy_url:
            raise MarketplaceCatalogError("MARKETPLACE_EGRESS_UNCONFIGURED", 503)
        scheme, host, port, target_path, host_hdr = self._validate_url(url)
        dest = Destination(scheme=scheme, host=host, port=port, method="GET", target_path=target_path)
        permit = await asyncio.to_thread(
            self._sentinel.authorize_marketplace_read,
            self._scope.tenant_id,
            self._scope.user_id,
            self._scope.workspace_id,
            dest,
            target_path=target_path,
        )
        try:
            resp = await send_via_forward_proxy_raw(
                self._proxy_url,
                identity="marketplace_read",
                permit=str(permit),
                method="GET",
                target_url=url,
                host_header=host_hdr,
                headers={"Accept": "application/json, application/zip, application/octet-stream"},
                body=None,
                timeout_s=self._timeout_s,
                max_response_bytes=max_bytes,
            )
        except ForwardProxyError as exc:
            if exc.code == "RESPONSE_TOO_LARGE":
                raise MarketplaceCatalogError("UPSTREAM_RESPONSE_TOO_LARGE", 503) from exc
            if exc.http_status == 403:
                raise MarketplaceCatalogError("EGRESS_DENIED", 403) from exc
            raise MarketplaceCatalogError("UPSTREAM_UNAVAILABLE", 503) from exc
        if 300 <= resp.status <= 399:
            # Never follow arbitrary upstream redirects (SSRF / OAuth redirect protection).
            raise MarketplaceCatalogError("REDIRECT_FORBIDDEN", 503)
        if resp.status == 429:
            ra = (resp.header("Retry-After") or "").strip()
            retry_after = min(120, max(1, int(ra))) if len(ra) <= 5 and ra.isascii() and ra.isdigit() else None
            raise MarketplaceCatalogError("RATE_LIMITED", 503, retry_after=retry_after)
        if resp.status == 404:
            raise MarketplaceCatalogError("ITEM_NOT_FOUND", 404)
        if resp.status != 200:
            raise MarketplaceCatalogError("UPSTREAM_UNAVAILABLE", 503)
        if len(resp.body) > max_bytes:
            raise MarketplaceCatalogError("UPSTREAM_RESPONSE_TOO_LARGE", 503)
        return resp.body

    async def get(self, source: str, path: str, params: Mapping[str, Any]) -> dict[str, Any]:
        if source not in self._base_urls:
            raise MarketplaceCatalogError("INVALID_SOURCE", 400)
        if not path.startswith("/") or path.startswith("//") or len(path) > 600 or any(c in path for c in "\r\n\\"):
            raise MarketplaceCatalogError("INVALID_PATH", 400)
        query = urlencode({str(k): str(v) for k, v in params.items() if v is not None})
        url = self._base_urls[source].rstrip("/") + path + (f"?{query}" if query else "")
        raw = await self._get_bytes_async(url, max_bytes=MAX_CATALOG_RESPONSE_BYTES)
        try:
            payload = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MarketplaceCatalogError("UPSTREAM_INVALID_JSON", 503) from exc
        if not isinstance(payload, dict):
            raise MarketplaceCatalogError("UPSTREAM_INVALID_SCHEMA", 503)
        return payload

    def as_egress_port(self) -> EgressPort:
        parent = self

        class _SyncBridge:
            def fetch_json(self, url: str, *, max_bytes: int) -> Mapping[str, object]:
                raw = asyncio.run(parent._get_bytes_async(url, max_bytes=max_bytes))
                try:
                    data = json.loads(raw.decode("utf-8", "strict"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise MarketplaceCatalogError("UPSTREAM_INVALID_JSON", 503) from exc
                if not isinstance(data, dict):
                    raise MarketplaceCatalogError("UPSTREAM_INVALID_SCHEMA", 503)
                return data

            def fetch_bytes(self, url: str, *, max_bytes: int) -> bytes:
                return asyncio.run(parent._get_bytes_async(url, max_bytes=max_bytes))

        return _SyncBridge()


def _normalize_mcp_entry(entry: Any) -> dict[str, Any] | None:
    return _mcp_item(entry, live_install_mode=True)


def _normalize_clawhub_entry(entry: Any, *, detail_owner: str | None = None) -> dict[str, Any] | None:
    return _clawhub_item(entry, detail_owner=detail_owner, live_install_mode=True)


class MarketplaceCatalogService(_CanonicalCatalogService):
    """Integrated live-install Marketplace catalog service backed by canonical `aiagent_marketplace.catalog.CatalogService`."""

    def __init__(self, transport: CatalogTransportPort, *, secret: bytes | None = None) -> None:
        super().__init__(transport, secret=secret, live_install_mode=True)


_TERMINAL_JOB_STATUSES = frozenset({"succeeded", "failed", "cancelled"})


class MarketplaceJobStore(Protocol):
    def create_or_replay(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        kind: str,
        idempotency_key: str,
        request_payload: dict[str, Any],
        target_ref: str,
    ) -> tuple[dict[str, Any], bool]: ...

    def get(self, tenant_id: str, owner_user_id: str, job_id: str) -> dict[str, Any] | None: ...

    def update(
        self,
        tenant_id: str,
        owner_user_id: str,
        job_id: str,
        *,
        status: str,
        progress_pct: int,
        result: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_detail: str | None = None,
        expected_statuses: tuple[str, ...] | None = None,
    ) -> dict[str, Any]: ...


class InMemoryMarketplaceJobStore:
    def __init__(self) -> None:
        self._jobs: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._idem: dict[tuple[str, str, str], str] = {}
        self._lock = threading.Lock()

    def create_or_replay(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        kind: str,
        idempotency_key: str,
        request_payload: dict[str, Any],
        target_ref: str,
    ) -> tuple[dict[str, Any], bool]:
        req_hash = sha256_hex(canonical_json(request_payload))
        existing_id = self._idem.get((tenant_id, owner_user_id, idempotency_key))
        if existing_id is not None:
            job = self._jobs[(tenant_id, owner_user_id, existing_id)]
            if job["requestSha256"] != req_hash or job["kind"] != kind:
                raise HTTPException(409, detail={"error": "IDEMPOTENCY_KEY_REUSED"})
            return dict(job), True
        now = utc_instant()
        job_id = uuid7()
        job = {
            "id": job_id,
            "tenantId": tenant_id,
            "ownerUserId": owner_user_id,
            "workspaceId": workspace_id,
            "kind": kind,
            "status": "queued",
            "idempotencyKey": idempotency_key,
            "requestSha256": req_hash,
            "targetRef": target_ref,
            "progressPct": 0,
            "result": {},
            "errorCode": None,
            "errorDetail": None,
            "createdAt": now,
            "updatedAt": now,
        }
        self._jobs[(tenant_id, owner_user_id, job_id)] = job
        self._idem[(tenant_id, owner_user_id, idempotency_key)] = job_id
        return dict(job), False

    def get(self, tenant_id: str, owner_user_id: str, job_id: str) -> dict[str, Any] | None:
        job = self._jobs.get((tenant_id, owner_user_id, job_id))
        return dict(job) if job is not None else None

    def update(
        self,
        tenant_id: str,
        owner_user_id: str,
        job_id: str,
        *,
        status: str,
        progress_pct: int,
        result: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_detail: str | None = None,
        expected_statuses: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get((tenant_id, owner_user_id, job_id))
            if job is None:
                raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
            cur_status = str(job["status"])
            if cur_status in _TERMINAL_JOB_STATUSES:
                raise HTTPException(409, detail={"error": "JOB_ALREADY_TERMINAL", "status": cur_status})
            if expected_statuses is not None and cur_status not in expected_statuses:
                raise HTTPException(409, detail={"error": "JOB_STATE_CONFLICT", "status": cur_status})
            job["status"] = status
            job["progressPct"] = progress_pct
            if result is not None:
                job["result"] = result
            job["errorCode"] = error_code
            job["errorDetail"] = error_detail
            job["updatedAt"] = utc_instant()
            return dict(job)


class PostgresMarketplaceJobStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _from_row(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenantId": str(row["tenant_id"]),
            "ownerUserId": str(row["owner_user_id"]),
            "workspaceId": str(row["workspace_id"]),
            "kind": str(row["kind"]),
            "status": str(row["status"]),
            "idempotencyKey": str(row["idempotency_key"]),
            "requestSha256": str(row["request_sha256"]),
            "targetRef": str(row["target_ref"]),
            "progressPct": int(row["progress_pct"]),
            "result": dict(row["result_json"] or {}),
            "errorCode": str(row["error_code"]) if row["error_code"] is not None else None,
            "errorDetail": str(row["error_detail"]) if row["error_detail"] is not None else None,
            "createdAt": utc_instant(row["created_at"]),
            "updatedAt": utc_instant(row["updated_at"]),
        }

    def create_or_replay(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        kind: str,
        idempotency_key: str,
        request_payload: dict[str, Any],
        target_ref: str,
    ) -> tuple[dict[str, Any], bool]:
        req_hash = sha256_hex(canonical_json(request_payload))
        job_id = uuid7()
        with self.db.tx(tenant_id) as c:
            row = c.execute(
                "INSERT INTO agent.marketplace_jobs"
                " (id, tenant_id, owner_user_id, workspace_id, kind, status, idempotency_key, request_sha256, target_ref)"
                " VALUES (%s,%s,%s,%s,%s,'queued',%s,%s,%s)"
                " ON CONFLICT (tenant_id, owner_user_id, idempotency_key) DO NOTHING RETURNING *",
                (job_id, tenant_id, owner_user_id, workspace_id, kind, idempotency_key, req_hash, target_ref[:512]),
            ).fetchone()
            if row is not None:
                return self._from_row(row), False
            existing = c.execute(
                "SELECT * FROM agent.marketplace_jobs WHERE tenant_id=%s AND owner_user_id=%s AND idempotency_key=%s",
                (tenant_id, owner_user_id, idempotency_key),
            ).fetchone()
            assert existing is not None
            if str(existing["request_sha256"]) != req_hash or str(existing["kind"]) != kind:
                raise HTTPException(409, detail={"error": "IDEMPOTENCY_KEY_REUSED"})
            return self._from_row(existing), True

    def get(self, tenant_id: str, owner_user_id: str, job_id: str) -> dict[str, Any] | None:
        with self.db.tx(tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.marketplace_jobs WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                (tenant_id, owner_user_id, job_id),
            ).fetchone()
        return self._from_row(row) if row is not None else None

    def update(
        self,
        tenant_id: str,
        owner_user_id: str,
        job_id: str,
        *,
        status: str,
        progress_pct: int,
        result: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_detail: str | None = None,
        expected_statuses: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        allowed_from = (
            [s for s in expected_statuses if s not in _TERMINAL_JOB_STATUSES]
            if expected_statuses is not None
            else ["queued", "running"]
        )
        if not allowed_from:
            raise HTTPException(409, detail={"error": "JOB_STATE_CONFLICT"})
        with self.db.tx(tenant_id) as c:
            row = c.execute(
                "UPDATE agent.marketplace_jobs SET status=%s, progress_pct=%s,"
                " result_json=COALESCE(%s, result_json), error_code=%s, error_detail=%s,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s AND status = ANY(%s) RETURNING *",
                (
                    status,
                    progress_pct,
                    Jsonb(result) if result is not None else None,
                    error_code,
                    error_detail,
                    tenant_id,
                    owner_user_id,
                    job_id,
                    allowed_from,
                ),
            ).fetchone()
            if row is not None:
                return self._from_row(row)
            existing = c.execute(
                "SELECT status FROM agent.marketplace_jobs WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                (tenant_id, owner_user_id, job_id),
            ).fetchone()
        if existing is None:
            raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
        cur_status = str(existing["status"])
        err = "JOB_ALREADY_TERMINAL" if cur_status in _TERMINAL_JOB_STATUSES else "JOB_STATE_CONFLICT"
        raise HTTPException(409, detail={"error": err, "status": cur_status})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class StageSkillRequest(_Strict):
    source_kind: Literal["clawhub", "github"] = Field(alias="sourceKind")
    locator: str | None = Field(default=None, max_length=512)
    owner_handle: str | None = Field(default=None, alias="ownerHandle", max_length=128)
    slug: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=128)
    expected_publisher_id: str | None = Field(default=None, alias="expectedPublisherId", max_length=128)
    expected_publisher_handle: str | None = Field(default=None, alias="expectedPublisherHandle", max_length=128)
    async_mode: bool = Field(default=False, alias="asyncMode")


class RegisterMcpProviderRequest(_Strict):
    provider_id: str = Field(alias="providerId", min_length=3, max_length=64)
    display_name: str = Field(alias="displayName", min_length=1, max_length=128)
    source_kind: Literal["official_mcp_registry", "manual", "connector_linked"] = Field(
        default="manual", alias="sourceKind"
    )
    catalog_identity: str | None = Field(default=None, alias="catalogIdentity", max_length=256)
    source_url: str | None = Field(default=None, alias="sourceUrl", max_length=2048)
    endpoint_url: str = Field(alias="endpointUrl", min_length=8, max_length=2048)
    transport: str = Field(default="streamable_http")
    pinned_version: str = Field(alias="pinnedVersion", min_length=1, max_length=128)
    manifest: dict[str, Any] = Field(default_factory=dict)
    allowed_tools: list[str] = Field(default_factory=list, alias="allowedTools")
    tool_schemas: list[dict[str, Any]] | None = Field(default=None, alias="toolSchemas")
    auth_mode: Literal["none", "bearer", "api_key_header", "oauth2"] = Field(default="none", alias="authMode")
    connector_provider_id: str | None = Field(default=None, alias="connectorProviderId", max_length=128)
    credential_binding_ref: str | None = Field(default=None, alias="credentialBindingRef", max_length=256)
    vetting_status: Literal["pending", "vetted", "rejected", "quarantined"] = Field(
        default="pending", alias="vettingStatus"
    )


class ApproveMcpProviderRequest(_Strict):
    expected_record_version: int = Field(alias="expectedRecordVersion", ge=1)
    expected_manifest_digest: str = Field(alias="expectedManifestDigest", min_length=64, max_length=64)
    expected_schema_digest: str = Field(alias="expectedSchemaDigest", min_length=64, max_length=64)
    actor_role: Literal["owner", "human_admin"] = Field(default="owner", alias="actorRole")
    actor_type: str = Field(default="owner", alias="actorType", max_length=32)
    self_approved: bool = Field(default=False, alias="selfApproved")


class PinMcpProviderRequest(_Strict):
    expected_record_version: int = Field(alias="expectedRecordVersion", ge=1)
    expected_schema_digest: str = Field(alias="expectedSchemaDigest", min_length=64, max_length=64)
    tools: list[dict[str, Any]] = Field(min_length=1, max_length=128)
    protocol_revision: str = Field(default="2025-11-25", alias="protocolRevision", max_length=64)
    ttl_seconds: int = Field(default=600, alias="ttlSeconds", ge=60, le=1800)


class EnableMcpProviderRequest(_Strict):
    expected_record_version: int = Field(alias="expectedRecordVersion", ge=1)
    expected_manifest_digest: str = Field(alias="expectedManifestDigest", min_length=64, max_length=64)
    expected_schema_digest: str = Field(alias="expectedSchemaDigest", min_length=64, max_length=64)


class DisableMcpProviderRequest(_Strict):
    expected_record_version: int = Field(alias="expectedRecordVersion", ge=1)


class UpgradeMcpProviderRequest(_Strict):
    expected_record_version: int = Field(alias="expectedRecordVersion", ge=1)
    endpoint_url: str = Field(alias="endpointUrl", min_length=8, max_length=2048)
    pinned_version: str = Field(alias="pinnedVersion", min_length=1, max_length=128)
    manifest: dict[str, Any] = Field(default_factory=dict)
    allowed_tools: list[str] = Field(default_factory=list, alias="allowedTools")
    tool_schemas: list[dict[str, Any]] | None = Field(default=None, alias="toolSchemas")


class DiscoverMcpEndpointRequest(_Strict):
    endpoint_url: str = Field(alias="endpointUrl", min_length=8, max_length=2048)
    provider_id: str = Field(default="mcp_discovery_probe", alias="providerId", min_length=3, max_length=64)
    auth_mode: Literal["none", "bearer", "api_key_header"] = Field(default="none", alias="authMode")
    credential_binding_ref: str | None = Field(default=None, alias="credentialBindingRef", max_length=256)
    credential_header: str | None = Field(default=None, alias="credentialHeader", max_length=64)


class BindMcpCredentialRequest(_Strict):
    secret: str = Field(min_length=1, max_length=8192)
    header_name: str | None = Field(default=None, alias="headerName", max_length=64)
    credential_binding_ref: str | None = Field(default=None, alias="credentialBindingRef", max_length=256)
    expires_at: str | None = Field(default=None, alias="expiresAt", max_length=64)


def _raise_mcp(exc: McpRegistryError) -> None:
    raise HTTPException(exc.http_status, detail={"error": exc.code, "message": exc.detail}) from None


def _key_or_400(key: str | None) -> str:
    if not key or len(key) > 128:
        raise HTTPException(400, detail={"error": "IDEMPOTENCY_KEY_REQUIRED"})
    return key


def register_marketplace_routes(
    app: FastAPI,
    *,
    get_db: Callable[[], Database] | None = None,
    scope_dep: Callable[..., Any],
    sentinel: Any = None,
    egress_proxy: str | None = None,
    marketplace_transport: CatalogTransportPort | None = None,
    skill_egress: EgressPort | None = None,
    skill_registry_factory: Callable[[], SkillRegistry] | None = None,
    mcp_registry_store: Any = None,
    job_store: MarketplaceJobStore | None = None,
    connector_status_provider: ConnectorStatusProviderPort | Any = None,
    allow_loopback_for_tests: bool = False,
) -> None:
    """Register `/v1/marketplace/...`, `/api/v1/marketplace/...`, and `/v1/mcp/providers...` routes."""
    cache_holder: dict[str, CachedCatalogTransport] = {}
    in_mem_mcp = InMemoryMcpRegistryStore(allow_loopback_for_tests=allow_loopback_for_tests)
    in_mem_jobs = InMemoryMarketplaceJobStore()
    in_mem_skills = SkillRegistry(InMemorySkillStore())
    catalog_secret = secrets.token_bytes(32)

    def _require_enabled() -> None:
        ok, reason = marketplace_availability_decision(profile=config.profile())
        if not ok:
            raise HTTPException(503, detail={"error": reason})

    def _scope_ids(s: Scope) -> tuple[str, str, str]:
        if not s.tenant_id or not s.user_id or not s.workspace_id:
            raise HTTPException(401, detail={"error": "UNAUTHENTICATED"})
        return str(s.tenant_id), str(s.user_id), str(s.workspace_id)

    def _mcp_store() -> Any:
        if mcp_registry_store is not None:
            return mcp_registry_store
        if get_db is not None:
            db = get_db()
            return PostgresMcpRegistryStore(
                db,
                authority=PostgresMcpAuthority(db, require_core_run=True),
                allow_loopback_for_tests=allow_loopback_for_tests,
            )
        return in_mem_mcp

    def _skills_registry() -> SkillRegistry:
        if skill_registry_factory is not None:
            return skill_registry_factory()
        if get_db is not None:
            db = get_db()
            root = os.environ.get("AIAGENT_SKILL_QUARANTINE_DIR")
            from pathlib import Path

            q_root = Path(root).expanduser() if root else Path.home() / ".aiagent" / "skill-quarantine"
            return SkillRegistry(
                PostgresSkillStore(db),
                quarantine=QuarantineStore(q_root, forbidden_roots=(SKILLS_DIR,)),
                run_authorizer=lambda tenant, run, owner: run_is_owned(db, tenant, run, owner),
            )
        return in_mem_skills

    def _jobs() -> MarketplaceJobStore:
        if job_store is not None:
            return job_store
        if get_db is not None:
            return PostgresMarketplaceJobStore(get_db())
        return in_mem_jobs

    def _catalog_service(s: Scope) -> MarketplaceCatalogService:
        if marketplace_transport is not None:
            inner = marketplace_transport
        else:
            proxy = egress_proxy or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
            inner = SentinelMarketplaceEgress(
                sentinel=sentinel,
                proxy_url=proxy,
                scope=s,
                allow_loopback_for_tests=allow_loopback_for_tests,
            )
        # Key cache per transport identity so mock transports don't leak across scopes
        cache_key = str(s.tenant_id)
        cached = cache_holder.get(cache_key)
        if cached is None or marketplace_transport is not None:
            cached = CachedCatalogTransport(inner)
            cache_holder[cache_key] = cached
        return MarketplaceCatalogService(cached, secret=catalog_secret)

    def _egress_port(s: Scope) -> EgressPort:
        if skill_egress is not None:
            return skill_egress
        proxy = egress_proxy or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
        if sentinel is None or not proxy:
            raise HTTPException(503, detail={"error": "MARKETPLACE_EGRESS_UNCONFIGURED"})
        return SentinelMarketplaceEgress(
            sentinel=sentinel,
            proxy_url=proxy,
            scope=s,
            allow_loopback_for_tests=allow_loopback_for_tests,
        ).as_egress_port()

    def _enrich_catalog_items(items: list[dict[str, Any]], s: Scope) -> list[dict[str, Any]]:
        tenant_id, user_id, ws_id = _scope_ids(s)
        reg = _skills_registry()
        installed_skills = {
            inst.skill_name: inst
            for inst in reg.store.list_installations(tenant_id, user_id)
            if inst.effective.value not in ("REMOVED", "REVOKED")
        }
        mcp_store = _mcp_store()
        mcp_items = {
            rec.catalog_identity or rec.provider_id: (rec, snap)
            for rec, snap in mcp_store.list_providers(tenant_id, user_id, ws_id)
        }
        conn_summaries = read_connector_summaries(connector_status_provider, s)
        out: list[dict[str, Any]] = []
        for item in items:
            enriched = dict(item)
            if item.get("kind") == "SKILL":
                slug = str(item.get("slug") or "")
                inst = installed_skills.get(slug)
                if inst is not None:
                    enriched["installed"] = True
                    enriched["enabled"] = inst.effective.value == "ENABLED"
                    enriched["installationId"] = inst.id
                    enriched["effectiveState"] = inst.effective.value
            elif item.get("kind") == "MCP":
                ident = str(item.get("identity") or "")
                pair = mcp_items.get(ident)
                if pair is not None:
                    rec, snap = pair
                    cs = conn_summaries.get(rec.connector_provider_id or rec.provider_id)
                    rt_cfg, rt_ver = _mcp_runtime_flags(mcp_store, rec, snap, s)
                    wire = rec.to_wire(
                        connector_summary=cs,
                        snapshot=snap,
                        runtime_configured=rt_cfg,
                        runtime_verified=rt_ver,
                    )
                    enriched["installed"] = wire["installed"]
                    enriched["enabled"] = wire["enabled"]
                    enriched["connected"] = wire["connected"]
                    enriched["authState"] = wire["authState"]
                    enriched["providerId"] = rec.provider_id
                    enriched["effectiveState"] = rec.effective_state
            out.append(enriched)
        return out

    router = APIRouter(tags=["marketplace"])

    @router.get("/v1/marketplace/status")
    async def marketplace_status(_s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        ok, reason = marketplace_availability_decision(profile=config.profile())
        return {
            "enabled": ok,
            "reason": reason,
            "profile": config.profile(),
            "productionReady": False,
        }

    async def _list_items_impl(
        s: Scope,
        q: str,
        kind: str,
        source: str,
        limit: int,
        cursor: str | None,
    ) -> dict[str, Any]:
        _require_enabled()
        svc = _catalog_service(s)
        try:
            res = await svc.list_items(q=q, kind=kind, source=source, limit=limit, cursor=cursor)
        except MarketplaceCatalogError as exc:
            headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
            raise HTTPException(status_code=exc.status, detail={"error": exc.code}, headers=headers) from exc
        res["items"] = await run_in_threadpool(_enrich_catalog_items, res["items"], s)
        return res

    async def _get_item_impl(s: Scope, item_id: str) -> dict[str, Any]:
        _require_enabled()
        svc = _catalog_service(s)
        try:
            item = await svc.detail(item_id)
        except MarketplaceCatalogError as exc:
            raise HTTPException(status_code=exc.status, detail={"error": exc.code}) from exc
        enriched = await run_in_threadpool(_enrich_catalog_items, [item], s)
        return enriched[0]

    @router.get("/v1/marketplace/items")
    @router.get("/api/v1/marketplace/items")
    async def list_marketplace_items(
        s: Annotated[Scope, Depends(scope_dep)],
        q: str = Query(default="", max_length=200),
        kind: str = Query(default="all"),
        source: str = Query(default="all"),
        limit: int = Query(default=20, ge=1, le=50),
        cursor: str | None = Query(default=None, max_length=4096),
    ) -> dict[str, Any]:
        return await _list_items_impl(s, q, kind, source, limit, cursor)

    @router.get("/v1/marketplace/items/{item_id}")
    @router.get("/api/v1/marketplace/items/{item_id}")
    async def get_marketplace_item(item_id: str, s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        return await _get_item_impl(s, item_id)

    def _run_stage_sync(
        *,
        tenant_id: str,
        user_id: str,
        egress: EgressPort,
        body: StageSkillRequest,
        request_id: str,
    ) -> dict[str, Any]:
        reg = _skills_registry()
        if body.source_kind == "github":
            if not body.locator:
                raise HTTPException(422, detail={"error": "GITHUB_LOCATOR_REQUIRED"})
            locator = parse_pinned_github_locator(body.locator)
            resolved = GitHubResolver(egress).resolve(
                locator,
                expected_publisher_id=body.expected_publisher_id,
                expected_publisher_handle=body.expected_publisher_handle,
                max_archive_bytes=MAX_SOURCE_ARCHIVE_BYTES,
            )
        else:
            if not body.owner_handle or not body.slug:
                raise HTTPException(422, detail={"error": "CLAWHUB_OWNER_AND_SLUG_REQUIRED"})
            resolved = resolve_clawhub_source(
                owner_handle=body.owner_handle,
                slug=body.slug,
                version=body.version,
                egress=egress,
                expected_publisher_id=body.expected_publisher_id,
                max_archive_bytes=MAX_SOURCE_ARCHIVE_BYTES,
            )
        receipt = reg.ingest(
            tenant_id=tenant_id,
            owner_user_id=user_id,
            actor_user_id=user_id,
            source=resolved.source,
            archive=resolved.archive,
            request_id=request_id,
        )
        return {
            "receipt": receipt.to_wire(),
            "release": receipt.result.get("release"),
            "scan": receipt.result.get("scan"),
        }

    @router.post("/v1/marketplace/skills/stage")
    async def stage_marketplace_skill(
        body: StageSkillRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> Response:
        _require_enabled()
        if body.async_mode:
            raise HTTPException(
                400,
                detail={
                    "error": "ASYNC_MODE_UNSUPPORTED",
                    "message": "async marketplace staging is disabled; omit asyncMode or set asyncMode=false",
                },
            )
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        egress = _egress_port(s)
        jobs = _jobs()
        target_ref = body.locator or f"clawhub:{body.owner_handle}/{body.slug}@{body.version or 'latest'}"
        req_payload = body.model_dump(by_alias=True)
        job, replayed = await asyncio.to_thread(
            jobs.create_or_replay,
            tenant_id=tenant_id,
            owner_user_id=user_id,
            workspace_id=ws_id,
            kind="skill_ingest",
            idempotency_key=key,
            request_payload=req_payload,
            target_ref=target_ref,
        )
        if replayed:
            status_code = 202 if job["status"] in ("queued", "running") else 201
            return JSONResponse({"job": job, **job["result"]}, status_code=status_code)

        def _fail_job(code: str, detail: str) -> None:
            try:
                jobs.update(
                    tenant_id,
                    user_id,
                    job["id"],
                    status="failed",
                    progress_pct=100,
                    error_code=code,
                    error_detail=detail,
                    expected_statuses=("queued", "running"),
                )
            except HTTPException as exc:
                if exc.status_code != 409:
                    raise

        try:
            await asyncio.to_thread(
                jobs.update,
                tenant_id,
                user_id,
                job["id"],
                status="running",
                progress_pct=40,
                expected_statuses=("queued",),
            )
            res = await run_in_threadpool(
                _run_stage_sync,
                tenant_id=tenant_id,
                user_id=user_id,
                egress=egress,
                body=body,
                request_id=key,
            )
            done_job = await asyncio.to_thread(
                jobs.update,
                tenant_id,
                user_id,
                job["id"],
                status="succeeded",
                progress_pct=100,
                result=res,
                expected_statuses=("running",),
            )
            return JSONResponse({"job": done_job, **res}, status_code=201)
        except SkillError as exc:
            await asyncio.to_thread(_fail_job, exc.code, exc.detail)
            raise HTTPException(exc.http_status, detail={"error": exc.code, "message": exc.detail}) from None
        except MarketplaceCatalogError as exc:
            await asyncio.to_thread(_fail_job, exc.code, exc.code)
            raise HTTPException(exc.status, detail={"error": exc.code}) from None
        except HTTPException as exc:
            await asyncio.to_thread(_fail_job, "STAGE_HTTP_ERROR", str(exc.detail)[:256])
            raise
        except Exception as exc:
            await asyncio.to_thread(_fail_job, "STAGE_INTERNAL_ERROR", type(exc).__name__)
            raise HTTPException(500, detail={"error": "STAGE_INTERNAL_ERROR"}) from None

    @router.get("/v1/marketplace/jobs/{job_id}")
    async def get_marketplace_job(job_id: str, s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        _require_enabled()
        tenant_id, user_id, _ = _scope_ids(s)
        if not is_uuid7(job_id):
            raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
        job = await asyncio.to_thread(_jobs().get, tenant_id, user_id, job_id)
        if job is None:
            raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
        return {"job": job, **job["result"]}

    @router.post("/v1/marketplace/jobs/{job_id}/cancel")
    async def cancel_marketplace_job(job_id: str, s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        _require_enabled()
        tenant_id, user_id, _ = _scope_ids(s)
        if not is_uuid7(job_id):
            raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
        jobs = _jobs()
        job = await asyncio.to_thread(jobs.get, tenant_id, user_id, job_id)
        if job is None:
            raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"})
        if job["status"] in _TERMINAL_JOB_STATUSES:
            return {"job": job}
        if job["status"] == "running":
            raise HTTPException(
                409,
                detail={
                    "error": "JOB_IN_PROGRESS",
                    "message": "Synchronous marketplace staging is already running and cannot be cancelled; wait for completion.",
                    "job": job,
                },
            )
        try:
            updated = await asyncio.to_thread(
                jobs.update,
                tenant_id,
                user_id,
                job_id,
                status="cancelled",
                progress_pct=job["progressPct"],
                expected_statuses=("queued",),
            )
            return {"job": updated}
        except HTTPException as exc:
            if exc.status_code != 409:
                raise
            latest = await asyncio.to_thread(jobs.get, tenant_id, user_id, job_id)
            if latest is None:
                raise HTTPException(404, detail={"error": "JOB_NOT_FOUND"}) from None
            if latest["status"] == "running":
                raise HTTPException(
                    409,
                    detail={
                        "error": "JOB_IN_PROGRESS",
                        "message": "Synchronous marketplace staging is already running and cannot be cancelled; wait for completion.",
                        "job": latest,
                    },
                ) from None
            return {"job": latest}

    def _mcp_runtime_flags(store: Any, rec: Any, snap: Any, s: Scope) -> tuple[bool | None, bool]:
        if not isinstance(store, PostgresMcpRegistryStore):
            return None, False
        rt_ver = store.is_runtime_verified(str(s.tenant_id), str(s.user_id), rec, snap)
        if os.environ.get("AIAGENT_MCP_PROVIDERS_JSON", "").strip():
            return None, rt_ver
        eff_prof = config.profile()
        vault_ok = rec.auth_mode == "none" or (eff_prof != "production" and mcp_vault_crypto_from_env() is not None)
        rt_cfg = os.environ.get("AIAGENT_MCP_ENABLED", "").strip() == "1" and adapter_enabled() and vault_ok
        return rt_cfg, rt_ver

    async def _discover_mcp_endpoint(
        *,
        s: Scope,
        provider_id: str,
        endpoint_url: str,
        auth_mode: str,
        credential_binding_ref: str | None,
        credential_header: str | None,
        credential_version: int = 1,
    ) -> dict[str, Any]:
        eff_profile = config.profile()
        if eff_profile == "production" and auth_mode != "none":
            raise HTTPException(503, detail={"error": "MCP_VAULT_PRODUCTION_DISABLED"})
        if sentinel is None or not hasattr(sentinel, "authorize_mcp_control"):
            raise HTTPException(503, detail={"error": "MCP_DISCOVERY_SENTINEL_UNWIRED"})
        proxy = egress_proxy or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
        if not proxy:
            raise HTTPException(503, detail={"error": "MCP_EGRESS_UNCONFIGURED"})
        tenant_id, user_id, _ = _scope_ids(s)
        try:
            origin = parse_endpoint(endpoint_url, allow_loopback=allow_loopback_for_tests)
        except McpError as exc:
            raise HTTPException(422, detail={"error": str(exc.code), "message": exc.detail}) from None
        is_loopback = origin.scheme == "http" or origin.host in ("127.0.0.1", "::1", "localhost")
        try:
            prov_cfg = ProviderConfig(
                provider_id=provider_id,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                display_name=provider_id,
                endpoint=endpoint_url,
                transport="streamable_http",
                enabled=True,
                auth_mode=auth_mode,  # type: ignore[arg-type]
                credential_binding_ref=credential_binding_ref if auth_mode != "none" else None,
                credential_header=credential_header if auth_mode != "none" else None,
                credential_version=credential_version,
                policy_revision=1,
                allow_loopback_for_tests=allow_loopback_for_tests and is_loopback,
            )
        except Exception as exc:
            raise HTTPException(422, detail={"error": "INVALID_MCP_PROVIDER", "message": str(exc)}) from None
        limits = AdapterLimits()
        control_issuer = SentinelControlPermitIssuer(sentinel, {prov_cfg.provider_id: prov_cfg})
        egress = ForwardProxyEgress(
            proxy,
            permit_issuer=control_issuer,
            allowed_origins=frozenset({prov_cfg.endpoint_origin.origin}),
            allow_loopback=allow_loopback_for_tests and is_loopback,
            connect_timeout_s=limits.connect_timeout_s,
        )
        transport = SdkStreamableHttpTransport(egress, permit_issuer=control_issuer)
        vault_allowed, _ = mcp_vault_availability_decision(profile=eff_profile)
        vault_crypto = mcp_vault_crypto_from_env() if vault_allowed else None
        if auth_mode != "none":
            if get_db is None or vault_crypto is None:
                raise HTTPException(503, detail={"error": "MCP_VAULT_KEY_MISSING"})
            broker: CredentialBroker = VaultMcpCredentialBroker(get_db(), vault_crypto)
        else:
            broker = RefusingCredentialBroker()
        sessions = SessionManager(transport, broker, limits)
        counter = GenerationCounter()

        async def _on_list_changed() -> None:
            counter.bump()

        try:
            async with sessions.session(prov_cfg, on_list_changed=_on_list_changed) as sess:
                scan = await discover_descriptors(
                    session=sess,
                    limits=limits,
                    generation_marker=counter.value,
                )
        except McpError as exc:
            status = (
                403
                if exc.code
                in (
                    "EGRESS_DENIED",
                    "EGRESS_PRE_SEND_DENIED",
                    "POLICY_DENIED",
                    "ENDPOINT_DENIED",
                )
                else 502
            )
            raise HTTPException(status, detail={"error": str(exc.code), "message": exc.detail}) from None

        # Untrusted MCP server metadata must NEVER auto-grant `read` or `approvalRequired=False`.
        tools_wire: list[dict[str, Any]] = []
        for desc in scan.descriptors:
            tool_obj: dict[str, Any] = {
                "name": desc.source_name,
                "description": desc.description,
                "descriptorRevision": desc.revision,
                "inputSchema": desc.input_schema,
                "riskClass": "external_irreversible",
                "approvalRequired": True,
            }
            if desc.output_schema is not None:
                tool_obj["outputSchema"] = desc.output_schema
            tools_wire.append(tool_obj)
        return {
            "untrustedData": True,
            "providerId": provider_id,
            "endpointUrl": prov_cfg.endpoint_origin.url,
            "protocolRevision": scan.protocol_revision,
            "serverName": scan.server_name,
            "serverVersion": scan.server_version,
            "pages": scan.pages,
            "bytes": scan.bytes,
            "toolCount": len(tools_wire),
            "tools": tools_wire,
            "schemaDigest": compute_tool_schemas_digest(tools_wire),
        }

    # ------------------------------------------------------------------ MCP Provider Registry (/v1/mcp/providers)
    def _mcp_vault_summary(rec: Any, s: Scope) -> dict[str, Any] | None:
        if (
            rec.auth_mode == "none"
            or not rec.credential_binding_ref
            or get_db is None
            or config.profile() == "production"
            or mcp_vault_crypto_from_env() is None
        ):
            return None
        try:
            with get_db().tx(tenant=str(s.tenant_id)) as c:
                row = c.execute(
                    "SELECT state, expires_at FROM agent.mcp_credential_refs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s"
                    " AND provider_id=%s AND auth_mode=%s AND credential_version=%s",
                    (
                        str(s.tenant_id),
                        str(s.user_id),
                        str(rec.credential_binding_ref),
                        str(rec.provider_id),
                        str(rec.auth_mode),
                        int(rec.credential_version),
                    ),
                ).fetchone()
        except Exception:
            return None
        if row is None or str(row["state"]) != "ACTIVE":
            return None
        from datetime import UTC, datetime

        exp = row.get("expires_at")
        if exp is not None:
            exp_utc = exp if exp.tzinfo is not None else exp.replace(tzinfo=UTC)
            if exp_utc <= datetime.now(UTC):
                return None
        return {"connected": True, "authState": "connected"}

    def _wire_provider(rec: Any, snap: Any, s: Scope) -> dict[str, Any]:
        summaries = read_connector_summaries(connector_status_provider, s)
        cs = summaries.get(rec.connector_provider_id or rec.provider_id)
        if cs is None:
            cs = _mcp_vault_summary(rec, s)
        rt_cfg, rt_ver = _mcp_runtime_flags(_mcp_store(), rec, snap, s)
        return dict(
            rec.to_wire(
                connector_summary=cs,
                snapshot=snap,
                runtime_configured=rt_cfg,
                runtime_verified=rt_ver,
            )
        )

    @router.post("/v1/mcp/providers/discover")
    async def discover_mcp_endpoint(
        body: DiscoverMcpEndpointRequest,
        s: Annotated[Scope, Depends(scope_dep)],
    ) -> dict[str, Any]:
        _require_enabled()
        return await _discover_mcp_endpoint(
            s=s,
            provider_id=body.provider_id,
            endpoint_url=body.endpoint_url,
            auth_mode=body.auth_mode,
            credential_binding_ref=body.credential_binding_ref,
            credential_header=body.credential_header,
        )

    @router.get("/v1/mcp/providers")
    async def list_mcp_providers(s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        _require_enabled()
        tenant_id, user_id, ws_id = _scope_ids(s)
        rows = await asyncio.to_thread(_mcp_store().list_providers, tenant_id, user_id, ws_id)
        return {"providers": [_wire_provider(rec, snap, s) for rec, snap in rows]}

    @router.get("/v1/mcp/providers/{provider_id}")
    async def get_mcp_provider(provider_id: str, s: Annotated[Scope, Depends(scope_dep)]) -> dict[str, Any]:
        _require_enabled()
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(_mcp_store().get_provider, tenant_id, user_id, ws_id, provider_id)
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers", status_code=201)
    async def register_mcp_provider(
        body: RegisterMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().register,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=body.provider_id,
                display_name=body.display_name,
                source_kind=body.source_kind,
                endpoint_url=body.endpoint_url,
                transport=body.transport,
                pinned_version=body.pinned_version,
                manifest=body.manifest,
                allowed_tools=body.allowed_tools,
                tool_schemas=body.tool_schemas,
                auth_mode=body.auth_mode,
                catalog_identity=body.catalog_identity,
                source_url=body.source_url,
                connector_provider_id=body.connector_provider_id,
                credential_binding_ref=body.credential_binding_ref,
                vetting_status=body.vetting_status,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/approve")
    async def approve_mcp_provider(
        provider_id: str,
        body: ApproveMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().approve,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                actor_user_id=user_id,
                actor_role=body.actor_role,
                actor_type=body.actor_type,
                self_approved=body.self_approved,
                provider_id=provider_id,
                expected_record_version=body.expected_record_version,
                expected_manifest_digest=body.expected_manifest_digest,
                expected_schema_digest=body.expected_schema_digest,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/pin")
    async def pin_mcp_provider(
        provider_id: str,
        body: PinMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().pin,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                expected_record_version=body.expected_record_version,
                expected_schema_digest=body.expected_schema_digest,
                tools=body.tools,
                protocol_revision=body.protocol_revision,
                ttl_seconds=body.ttl_seconds,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        except McpError as exc:
            raise HTTPException(409, detail={"error": str(exc.code), "message": exc.detail}) from None
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/enable")
    async def enable_mcp_provider(
        provider_id: str,
        body: EnableMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        store = _mcp_store()
        try:
            cur_rec, _ = await asyncio.to_thread(store.get_provider, tenant_id, user_id, ws_id, provider_id)
            summaries = read_connector_summaries(connector_status_provider, s)
            cs = summaries.get(cur_rec.connector_provider_id or cur_rec.provider_id)
            vault_bound = False
            if cur_rec.credential_binding_ref and cur_rec.connector_provider_id is None:
                if isinstance(store, PostgresMcpRegistryStore):
                    vault_bound = await asyncio.to_thread(
                        store.has_active_vault_credential, tenant_id, user_id, cur_rec.credential_binding_ref
                    )
                else:
                    vault_bound = True
            connector_connected = bool(cs and cs.get("connected")) or vault_bound
            rec, snap = await asyncio.to_thread(
                store.enable,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                expected_record_version=body.expected_record_version,
                expected_manifest_digest=body.expected_manifest_digest,
                expected_schema_digest=body.expected_schema_digest,
                connector_connected=connector_connected,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/disable")
    async def disable_mcp_provider(
        provider_id: str,
        body: DisableMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().disable,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                expected_record_version=body.expected_record_version,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/revoke")
    async def revoke_mcp_provider(
        provider_id: str,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().revoke,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/upgrade")
    async def upgrade_mcp_provider(
        provider_id: str,
        body: UpgradeMcpProviderRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        tenant_id, user_id, ws_id = _scope_ids(s)
        try:
            rec, snap = await asyncio.to_thread(
                _mcp_store().upgrade,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                expected_record_version=body.expected_record_version,
                endpoint_url=body.endpoint_url,
                pinned_version=body.pinned_version,
                manifest=body.manifest,
                allowed_tools=body.allowed_tools,
                tool_schemas=body.tool_schemas,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        return {"provider": _wire_provider(rec, snap, s)}

    @router.post("/v1/mcp/providers/{provider_id}/discover")
    async def discover_registered_mcp_provider(
        provider_id: str,
        s: Annotated[Scope, Depends(scope_dep)],
    ) -> dict[str, Any]:
        _require_enabled()
        tenant_id, user_id, ws_id = _scope_ids(s)
        store = _mcp_store()
        try:
            rec, snap = await asyncio.to_thread(store.get_provider, tenant_id, user_id, ws_id, provider_id)
        except McpRegistryError as exc:
            _raise_mcp(exc)
        if rec.effective_state == "revoked":
            raise HTTPException(409, detail={"error": "PROVIDER_REVOKED"})
        if rec.auth_mode == "oauth2":
            raise HTTPException(422, detail={"error": "AUTH_MODE_UNSUPPORTED_FOR_DIRECT_DISCOVERY"})
        manifest_json = rec.manifest_json if isinstance(rec.manifest_json, dict) else {}
        cred_header = (
            str(manifest_json["credentialHeader"])
            if isinstance(manifest_json.get("credentialHeader"), str)
            else (
                "Authorization"
                if rec.auth_mode == "bearer"
                else ("X-Api-Key" if rec.auth_mode == "api_key_header" else None)
            )
        )
        disc = await _discover_mcp_endpoint(
            s=s,
            provider_id=rec.provider_id,
            endpoint_url=rec.endpoint_url,
            auth_mode=rec.auth_mode,
            credential_binding_ref=rec.credential_binding_ref,
            credential_header=cred_header,
            credential_version=rec.credential_version,
        )
        discovered_by_name = {str(t["name"]): str(t["descriptorRevision"]) for t in disc["tools"]}
        matches_pinned = False
        if snap is not None and len(snap.entries) > 0:
            pinned_revs = {e.source_name: e.descriptor_revision for e in snap.entries}
            matches_pinned = all(discovered_by_name.get(name) == rev for name, rev in pinned_revs.items())
        if matches_pinned and rec.effective_state == "enabled" and isinstance(store, PostgresMcpRegistryStore):
            await asyncio.to_thread(
                store.record_runtime_verification,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                discovered_schema_digest=str(disc["schemaDigest"]),
                tool_count=int(disc["toolCount"]),
            )
            rec, snap = await asyncio.to_thread(store.get_provider, tenant_id, user_id, ws_id, provider_id)
        disc["matchesPinnedSchema"] = matches_pinned
        disc["provider"] = _wire_provider(rec, snap, s)
        return disc

    @router.post("/v1/mcp/providers/{provider_id}/credentials", status_code=201)
    async def bind_mcp_provider_credential(
        provider_id: str,
        body: BindMcpCredentialRequest,
        s: Annotated[Scope, Depends(scope_dep)],
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        _require_enabled()
        key = _key_or_400(idempotency_key)
        eff_profile = config.profile()
        if eff_profile == "production":
            raise HTTPException(503, detail={"error": "MCP_VAULT_PRODUCTION_DISABLED"})
        vault_crypto = mcp_vault_crypto_from_env()
        if vault_crypto is None:
            raise HTTPException(503, detail={"error": "MCP_VAULT_KEY_MISSING"})
        if get_db is None:
            raise HTTPException(503, detail={"error": "MCP_VAULT_DB_REQUIRED"})
        tenant_id, user_id, ws_id = _scope_ids(s)
        store = _mcp_store()
        if not isinstance(store, PostgresMcpRegistryStore):
            raise HTTPException(503, detail={"error": "MCP_VAULT_DB_REQUIRED"})
        try:
            rec, _ = await asyncio.to_thread(store.get_provider, tenant_id, user_id, ws_id, provider_id)
        except McpRegistryError as exc:
            _raise_mcp(exc)
        if rec.effective_state == "revoked":
            raise HTTPException(409, detail={"error": "PROVIDER_REVOKED"})
        if rec.auth_mode not in ("bearer", "api_key_header"):
            raise HTTPException(422, detail={"error": "CREDENTIAL_MODE_UNSUPPORTED"})
        binding_ref = (
            body.credential_binding_ref.strip()
            if body.credential_binding_ref and body.credential_binding_ref.strip()
            else (rec.credential_binding_ref or f"mcp-cred-{provider_id}-{uuid7()}")
        )
        header_name = (
            body.header_name.strip()
            if body.header_name and body.header_name.strip()
            else ("Authorization" if rec.auth_mode == "bearer" else "X-Api-Key")
        )
        try:
            origin = parse_endpoint(rec.endpoint_url, allow_loopback=allow_loopback_for_tests)
            is_loopback = origin.scheme == "http" or origin.host in ("127.0.0.1", "::1", "localhost")
            prov_cfg = ProviderConfig(
                provider_id=rec.provider_id,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                display_name=rec.display_name,
                endpoint=rec.endpoint_url,
                transport="streamable_http",
                enabled=True,
                auth_mode=rec.auth_mode,
                credential_binding_ref=binding_ref,
                credential_header=header_name,
                credential_version=rec.credential_version,
                policy_revision=rec.policy_revision,
                allowed_tools=rec.allowed_tools,
                allow_loopback_for_tests=allow_loopback_for_tests and is_loopback,
            )
            broker = VaultMcpCredentialBroker(get_db(), vault_crypto)
            await asyncio.to_thread(broker.store_credential, prov_cfg, body.secret, expires_at=body.expires_at)
            updated, snap = await asyncio.to_thread(
                store.bind_credential_ref,
                tenant_id=tenant_id,
                owner_user_id=user_id,
                workspace_id=ws_id,
                provider_id=provider_id,
                credential_binding_ref=binding_ref,
                credential_header=header_name,
                request_id=key,
            )
        except McpRegistryError as exc:
            _raise_mcp(exc)
        except McpError as exc:
            raise HTTPException(
                409 if exc.code == ErrorCode.POLICY_DENIED else 422,
                detail={"error": str(exc.code), "message": exc.detail},
            ) from None
        except Exception as exc:
            raise HTTPException(422, detail={"error": "INVALID_CREDENTIAL_BINDING", "message": str(exc)}) from None
        return {"provider": _wire_provider(updated, snap, s)}

    app.include_router(router)


__all__ = [
    "CachedCatalogTransport",
    "InMemoryMarketplaceJobStore",
    "MarketplaceCatalogError",
    "MarketplaceCatalogService",
    "PostgresMarketplaceJobStore",
    "SentinelMarketplaceEgress",
    "marketplace_availability_decision",
    "marketplace_enabled",
    "register_marketplace_routes",
]
