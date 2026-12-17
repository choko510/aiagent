"""MCP Provider Registry & Authority integration (0041 + 0030 PostgresMcpAuthority + AI-03 read-only status)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from aiagent_core import config
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_domain.canonical import canonical_json, sha256_hex
from aiagent_domain.ids import utc_instant
from aiagent_gateways.mcp_authority import PostgresMcpAuthority
from aiagent_mcp_adapter.config import AdapterLimits, adapter_enabled, parse_endpoint
from aiagent_mcp_adapter.contracts import (
    RISK_CLASSES,
    RegistrySnapshot,
    RiskClass,
    ToolEntry,
    build_entry,
    descriptor_from_tool,
    snapshot_from_entries,
)
from aiagent_mcp_adapter.errors import McpError
from aiagent_mcp_adapter.registry_snapshot import SnapshotKey
from aiagent_mcp_adapter.schema_validation import compile_schema
from psycopg.types.json import Jsonb

_PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{2,63}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_FORBIDDEN_SELF_ACTOR_TYPES = frozenset({"agent", "llm", "auto", "system", "model"})


class McpRegistryError(Exception):
    def __init__(self, code: str, detail: str = "", *, http_status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.http_status = http_status


class ConnectorStatusProviderPort(Protocol):
    """Read-only port matching AI-03 ConnectorService.list_marketplace_provider_summaries(scope)."""

    def list_marketplace_provider_summaries(self, scope: Any) -> Sequence[Mapping[str, Any]]: ...


def _is_connector_connected(summary: Mapping[str, Any]) -> tuple[bool, str]:
    if "connected" in summary:
        connected = bool(summary.get("connected"))
        auth_state = str(summary.get("authState") or ("connected" if connected else "auth_required"))
        return connected, auth_state
    eligibility = str(summary.get("eligibility") or "disabled")
    raw_conn = summary.get("connection")
    conn: Mapping[str, Any] = raw_conn if isinstance(raw_conn, Mapping) else {}
    status = str(conn.get("status") or summary.get("status") or "disconnected")
    cred_ref = conn.get("credentialRef") or summary.get("credentialRef")
    enabled = bool(conn.get("enabled", summary.get("enabled", False)))
    if status == "revoked" or eligibility == "auth_revoked":
        return False, "revoked"
    if eligibility == "ready" and enabled and status == "active" and bool(cred_ref):
        return True, "connected"
    if status == "auth_required" or eligibility == "auth_required":
        return False, "auth_required"
    return False, "unverified"


def read_connector_summaries(
    provider: Any,
    scope: Any,
) -> dict[str, dict[str, Any]]:
    """Safely read AI-03 connector summaries without storing or leaking any secret material."""
    if provider is None:
        return {}
    raw_items: Sequence[Mapping[str, Any]] = ()
    try:
        if hasattr(provider, "list_marketplace_provider_summaries"):
            raw_items = provider.list_marketplace_provider_summaries(scope)
        elif hasattr(provider, "list_providers"):
            from aiagent_connectors.contracts import ConnectorScope

            conn_scope = ConnectorScope(
                tenant_id=str(scope.tenant_id),
                owner_user_id=str(scope.user_id),
                workspace_id=str(scope.workspace_id),
            )
            raw_items = provider.list_providers(conn_scope)
    except Exception:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in raw_items:
        pid = str(item.get("providerId") or "")
        if not pid:
            continue
        connected, auth_state = _is_connector_connected(item)
        raw_conn_obj = item.get("connection")
        conn_obj: Mapping[str, Any] = raw_conn_obj if isinstance(raw_conn_obj, Mapping) else {}
        out[pid] = {
            "providerId": pid,
            "displayName": str(item.get("displayName") or pid),
            "stage": str(item.get("stage") or "unknown"),
            "eligibility": str(item.get("eligibility") or "unknown"),
            "connected": connected,
            "credentialBound": bool(
                item.get("credentialBound") if "credentialBound" in item else conn_obj.get("credentialRef")
            ),
            "credentialVerified": bool(item.get("credentialVerified", connected)),
            "authState": auth_state,
            "lastHealthAt": item.get("lastHealthAt") or conn_obj.get("lastHealthAt"),
            "lastErrorCode": item.get("lastErrorCode") or conn_obj.get("lastErrorCode"),
            "connectorSetupTab": "connectors",
        }
    return out


def compute_tool_schemas_digest(tool_schemas: Sequence[Mapping[str, Any]]) -> str:
    """Compute a deterministic SHA-256 digest over pinned MCP tool descriptors."""
    limits = AdapterLimits()
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for raw in tool_schemas:
        if not isinstance(raw, Mapping):
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "tool schema entry must be an object", http_status=422)
        name = raw.get("name")
        if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "invalid MCP tool name", http_status=422)
        if name in seen:
            raise McpRegistryError("DUPLICATE_TOOL_NAME", f"duplicate tool name {name}", http_status=422)
        seen.add(name)
        desc = raw.get("description", "")
        if not isinstance(desc, str):
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "tool description must be a string", http_status=422)
        inp = raw.get("inputSchema")
        if not isinstance(inp, dict) or inp.get("type") != "object":
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "inputSchema must be a JSON object schema", http_status=422)
        out = raw.get("outputSchema")
        if out is not None and not isinstance(out, dict):
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "outputSchema must be a JSON object schema", http_status=422)
        risk_class = raw.get("riskClass")
        if risk_class is not None and risk_class not in RISK_CLASSES:
            raise McpRegistryError("INVALID_RISK_CLASS", "unsupported riskClass", http_status=422)
        approval_required = raw.get("approvalRequired")
        if approval_required is not None and type(approval_required) is not bool:
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "approvalRequired must be a boolean", http_status=422)
        try:
            compile_schema(inp, limits, where="input")
            if out is not None:
                compile_schema(out, limits, where="output")
            descriptor = descriptor_from_tool(
                name=name,
                description=desc,
                input_schema=inp,
                output_schema=out,
            )
        except McpError as exc:
            raise McpRegistryError("INVALID_TOOL_SCHEMA", exc.detail, http_status=422) from exc
        normalized.append(
            {
                "name": descriptor.source_name,
                "descriptorRevision": descriptor.revision,
                "inputSchema": descriptor.input_schema,
                "outputSchema": descriptor.output_schema,
                "riskClass": risk_class or "external_irreversible",
                "approvalRequired": True if approval_required is None else bool(approval_required),
            }
        )
    normalized.sort(key=lambda item: item["name"])
    return sha256_hex(canonical_json(normalized))


def _normalized_origin(endpoint_url: str) -> str:
    try:
        u = urlsplit(endpoint_url.strip())
    except ValueError:
        return ""
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return ""
    port = u.port or (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{port}"


def _normalized_endpoint(endpoint_url: str) -> str:
    stripped = endpoint_url.strip()
    if not stripped or any(ch in stripped for ch in ("\\", "\r", "\n", "\0", " ")):
        return ""
    try:
        u = urlsplit(stripped)
        port = u.port
    except ValueError:
        return ""
    scheme = u.scheme.lower()
    host = (u.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        return ""
    if u.username is not None or u.password is not None or u.query or u.fragment:
        return ""
    eff_port = port or (443 if scheme == "https" else 80)
    if not 1 <= eff_port <= 65535:
        return ""
    path = u.path or "/"
    return f"{scheme}://{host}:{eff_port}{path}"


def configured_runtime_mcp_provider(
    *,
    tenant_id: str,
    owner_user_id: str,
    provider_id: str,
    endpoint_url: str,
    auth_mode: str = "none",
    credential_binding_ref: str | None = None,
    credential_version: int | None = None,
    policy_revision: int | None = None,
    allowed_tools: Sequence[str] | None = None,
    endpoint_fingerprint: str | None = None,
) -> tuple[bool, str]:
    """Check whether static runtime `AIAGENT_MCP_PROVIDERS_JSON` matches this provider's bound endpoint/auth/policy/tools."""
    eff_profile = config.profile()
    _unlock_all = config.unlock_all_enabled()
    if eff_profile == "production" and auth_mode != "none" and not _unlock_all:
        return False, "MCP_VAULT_PRODUCTION_DISABLED"
    if not _unlock_all and (os.environ.get("AIAGENT_MCP_ENABLED", "").strip() != "1" or not adapter_enabled()):
        return False, "MCP_RUNTIME_DISABLED"
    raw = os.environ.get("AIAGENT_MCP_PROVIDERS_JSON", "").strip()
    if not raw:
        return False, "CONFIG_REQUIRED"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return False, "CONFIG_REQUIRED"
    if isinstance(parsed, dict):
        items = [{"provider_id": str(k), **v} for k, v in parsed.items() if isinstance(v, Mapping)]
    elif isinstance(parsed, list):
        items = [dict(v) for v in parsed if isinstance(v, Mapping)]
    else:
        return False, "CONFIG_REQUIRED"
    want_ep = _normalized_endpoint(endpoint_url)
    if not want_ep:
        return False, "ENDPOINT_MISMATCH"
    want_fp = endpoint_fingerprint or hashlib.sha256(want_ep.encode()).hexdigest()[:32]
    if auth_mode not in ("none", "bearer", "api_key_header"):
        return False, "AUTH_MODE_MISMATCH"
    mismatch_reason = "CONFIG_REQUIRED"
    for item in items:
        if (
            str(item.get("provider_id") or "") != provider_id
            or str(item.get("tenant_id") or "") != tenant_id
            or str(item.get("owner_user_id") or "") != owner_user_id
            or not bool(item.get("enabled", False))
        ):
            continue
        item_ep = _normalized_endpoint(str(item.get("endpoint") or item.get("endpointUrl") or ""))
        if not item_ep or item_ep != want_ep:
            mismatch_reason = "ENDPOINT_MISMATCH"
            continue
        if hashlib.sha256(item_ep.encode()).hexdigest()[:32] != want_fp:
            mismatch_reason = "ENDPOINT_MISMATCH"
            continue
        item_auth = str(item.get("auth_mode") or item.get("authMode") or "none")
        if item_auth != auth_mode:
            mismatch_reason = "AUTH_MODE_MISMATCH"
            continue
        item_cred_ref = item.get("credential_binding_ref") or item.get("credentialBindingRef")
        if auth_mode == "none":
            if item_cred_ref or credential_binding_ref:
                mismatch_reason = "CREDENTIAL_BINDING_MISMATCH"
                continue
        elif not credential_binding_ref or str(item_cred_ref or "") != credential_binding_ref:
            mismatch_reason = "CREDENTIAL_BINDING_MISMATCH"
            continue
        if (
            credential_version is not None
            and "credential_version" in item
            and int(item["credential_version"]) != credential_version
        ):
            mismatch_reason = "POLICY_OR_CREDENTIAL_VERSION_MISMATCH"
            continue
        if (
            policy_revision is not None
            and "policy_revision" in item
            and int(item["policy_revision"]) != policy_revision
        ):
            mismatch_reason = "POLICY_OR_CREDENTIAL_VERSION_MISMATCH"
            continue
        if allowed_tools is not None and len(allowed_tools) > 0:
            raw_tools = item.get("allowed_tools") if "allowed_tools" in item else item.get("allowedTools")
            if not isinstance(raw_tools, list | tuple) or not all(isinstance(t, str) and t for t in raw_tools):
                mismatch_reason = "ALLOWED_TOOLS_MISMATCH"
                continue
            if set(raw_tools) != set(allowed_tools):
                mismatch_reason = "ALLOWED_TOOLS_MISMATCH"
                continue
        return True, "CONFIG_MATCHES_UNVERIFIED"
    return False, mismatch_reason


@dataclass(frozen=True, slots=True)
class McpRegisteredProvider:
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    provider_id: str
    display_name: str
    source_kind: Literal["official_mcp_registry", "manual", "connector_linked"]
    catalog_identity: str | None
    source_url: str | None
    endpoint_url: str
    endpoint_fingerprint: str
    transport: Literal["streamable_http"]
    pinned_version: str
    manifest_digest: str
    schema_digest: str
    manifest_json: dict[str, Any]
    allowed_tools: tuple[str, ...]
    vetting_status: Literal["pending", "vetted", "rejected", "quarantined"]
    approval_status: Literal["pending", "approved", "rejected", "revoked"]
    approved_by_user_id: str | None
    approved_by_role: str | None
    approved_at: str | None
    approval_digest: str | None
    desired_state: Literal["disabled", "enabled"]
    effective_state: Literal["registered_disabled", "enabled", "disabled", "revoked", "quarantined", "auth_required"]
    auth_mode: Literal["none", "bearer", "api_key_header", "oauth2"]
    connector_provider_id: str | None
    credential_binding_ref: str | None
    credential_version: int
    policy_revision: int
    record_version: int
    revocation_epoch: int
    generation: int
    revoked_at: str | None
    created_at: str
    updated_at: str

    def to_wire(
        self,
        *,
        connector_summary: Mapping[str, Any] | None = None,
        snapshot: RegistrySnapshot | None = None,
        runtime_configured: bool | None = None,
        runtime_verified: bool = False,
    ) -> dict[str, Any]:
        installed = self.effective_state != "revoked"
        if self.effective_state == "revoked":
            base_connected = False
            auth_state = "revoked"
        elif self.auth_mode == "none":
            base_connected = installed and self.effective_state == "enabled"
            auth_state = "not_required"
        elif connector_summary is not None:
            base_connected = bool(connector_summary.get("connected", False))
            auth_state = str(connector_summary.get("authState") or ("connected" if base_connected else "auth_required"))
        elif self.credential_binding_ref:
            base_connected = False
            auth_state = "binding_unverified"
        else:
            base_connected = False
            auth_state = "auth_required"

        now_utc = datetime.now(UTC)
        snapshot_exp = (
            None
            if snapshot is None
            else (
                snapshot.expires_at
                if snapshot.expires_at.tzinfo is not None
                else snapshot.expires_at.replace(tzinfo=UTC)
            )
        )
        snapshot_ok = bool(
            snapshot is not None
            and snapshot.tenant_id == self.tenant_id
            and snapshot.owner_user_id == self.owner_user_id
            and snapshot.provider_id == self.provider_id
            and snapshot.endpoint_fingerprint == self.endpoint_fingerprint
            and snapshot.policy_revision == self.policy_revision
            and snapshot.credential_version == self.credential_version
            and snapshot.generation == self.generation
            and snapshot.invalidation_epoch == self.revocation_epoch
            and len(snapshot.entries) > 0
            and snapshot_exp is not None
            and snapshot_exp > now_utc
            and (not self.allowed_tools or {e.source_name for e in snapshot.entries}.issubset(set(self.allowed_tools)))
        )

        if runtime_configured is None:
            runtime_ok, runtime_reason = configured_runtime_mcp_provider(
                tenant_id=self.tenant_id,
                owner_user_id=self.owner_user_id,
                provider_id=self.provider_id,
                endpoint_url=self.endpoint_url,
                auth_mode=self.auth_mode,
                credential_binding_ref=self.credential_binding_ref,
                credential_version=self.credential_version,
                policy_revision=self.policy_revision,
                allowed_tools=self.allowed_tools,
                endpoint_fingerprint=self.endpoint_fingerprint,
            )
        else:
            runtime_ok = bool(runtime_configured)
            runtime_reason = "CONFIG_MATCHES_UNVERIFIED" if runtime_ok else "CONFIG_REQUIRED"

        if self.effective_state == "revoked":
            execution_readiness = "revoked"
        elif self.effective_state == "auth_required":
            execution_readiness = "credential_required"
        elif self.effective_state != "enabled":
            execution_readiness = "registered_disabled"
        elif self.auth_mode != "none" and not base_connected:
            execution_readiness = "credential_required"
        elif not snapshot_ok:
            execution_readiness = "snapshot_required"
        elif not runtime_ok:
            execution_readiness = "config_required"
        elif not runtime_verified:
            execution_readiness = "configured_unverified"
        else:
            execution_readiness = "ready"

        runtime_executable = execution_readiness == "ready"
        return {
            "id": self.id,
            "providerId": self.provider_id,
            "displayName": self.display_name,
            "sourceKind": self.source_kind,
            "catalogIdentity": self.catalog_identity,
            "sourceUrl": self.source_url,
            "endpointUrl": self.endpoint_url,
            "endpointFingerprint": self.endpoint_fingerprint,
            "transport": self.transport,
            "pinnedVersion": self.pinned_version,
            "manifestDigest": self.manifest_digest,
            "schemaDigest": self.schema_digest,
            "manifest": self.manifest_json,
            "allowedTools": list(self.allowed_tools),
            "vettingStatus": self.vetting_status,
            "approvalStatus": self.approval_status,
            "approvedByUserId": self.approved_by_user_id,
            "approvedByRole": self.approved_by_role,
            "approvedAt": self.approved_at,
            "approvalDigest": self.approval_digest,
            "desiredState": self.desired_state,
            "desiredEnabled": self.desired_state == "enabled",
            "effectiveState": self.effective_state,
            "executionReadiness": execution_readiness,
            "runtimeConfigured": runtime_ok,
            "runtimeConfigReason": runtime_reason,
            "runtimeVerified": bool(runtime_verified and runtime_executable),
            "runtimeExecutable": runtime_executable,
            "installed": installed,
            "enabled": runtime_executable,
            "connected": runtime_executable,
            "authMode": self.auth_mode,
            "authState": auth_state,
            "connectorProviderId": self.connector_provider_id,
            "connectorSummary": dict(connector_summary) if connector_summary is not None else None,
            "connectorSetupTab": "connectors",
            "credentialBindingRef": self.credential_binding_ref,
            "credentialVersion": self.credential_version,
            "policyRevision": self.policy_revision,
            "recordVersion": self.record_version,
            "revocationEpoch": self.revocation_epoch,
            "generation": self.generation,
            "revokedAt": self.revoked_at,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "pinnedTools": (
                [
                    {
                        "toolId": e.tool_id,
                        "alias": e.alias,
                        "sourceName": e.source_name,
                        "descriptorRevision": e.descriptor_revision,
                        "riskClass": e.risk_class,
                        "approvalRequired": e.approval_required,
                    }
                    for e in snapshot.entries
                ]
                if snapshot is not None
                else []
            ),
        }


def _validate_provider_inputs(
    *,
    provider_id: str,
    display_name: str,
    source_kind: str,
    endpoint_url: str,
    transport: str,
    pinned_version: str,
    manifest: Mapping[str, Any],
    allowed_tools: Sequence[str],
    tool_schemas: Sequence[Mapping[str, Any]] | None,
    auth_mode: str,
    allow_loopback_for_tests: bool = False,
) -> tuple[str, str, str, dict[str, Any], tuple[str, ...], str]:
    if not _PROVIDER_ID_RE.fullmatch(provider_id):
        raise McpRegistryError("INVALID_PROVIDER_ID", "providerId must match ^[a-z][a-z0-9_-]{2,63}$", http_status=422)
    if not display_name.strip() or len(display_name.strip()) > 128:
        raise McpRegistryError("INVALID_DISPLAY_NAME", "displayName is required", http_status=422)
    if source_kind not in ("official_mcp_registry", "manual", "connector_linked"):
        raise McpRegistryError("INVALID_SOURCE_KIND", "unsupported sourceKind", http_status=422)
    if transport != "streamable_http":
        raise McpRegistryError(
            "UNSUPPORTED_TRANSPORT", "only streamable_http MCP transport is supported in v1", http_status=422
        )
    clean_ver = pinned_version.strip()
    if not clean_ver or len(clean_ver) > 128 or clean_ver.lower() == "latest":
        raise McpRegistryError(
            "VERSION_NOT_PINNED", "pinnedVersion must be an exact non-latest version", http_status=422
        )
    if auth_mode not in ("none", "bearer", "api_key_header", "oauth2"):
        raise McpRegistryError("INVALID_AUTH_MODE", "unsupported authMode", http_status=422)
    try:
        origin = parse_endpoint(endpoint_url, allow_loopback=allow_loopback_for_tests)
    except McpError as exc:
        raise McpRegistryError("INVALID_ENDPOINT", exc.detail, http_status=422) from exc
    fingerprint = hashlib.sha256(f"{origin.scheme}://{origin.host}:{origin.port}{origin.path}".encode()).hexdigest()[
        :32
    ]
    if not isinstance(manifest, Mapping):
        raise McpRegistryError("INVALID_MANIFEST", "manifest must be an object", http_status=422)
    manifest_dict = json.loads(canonical_json(dict(manifest)))
    clean_tools: list[str] = []
    seen_tools: set[str] = set()
    for name in allowed_tools:
        if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name) or name in seen_tools:
            raise McpRegistryError(
                "INVALID_ALLOWED_TOOLS", "allowedTools contains invalid or duplicate tool", http_status=422
            )
        seen_tools.add(name)
        clean_tools.append(name)
    manifest_digest = sha256_hex(canonical_json(manifest_dict))
    if tool_schemas is not None:
        schema_digest = compute_tool_schemas_digest(tool_schemas)
    else:
        schema_digest = compute_tool_schemas_digest([])
    return origin.url, fingerprint, clean_ver, manifest_dict, tuple(clean_tools), manifest_digest + "|" + schema_digest


def _build_snapshot_entries(
    *,
    provider: McpRegisteredProvider,
    tools: Sequence[Mapping[str, Any]],
    generation: int,
    policy_revision: int,
) -> list[ToolEntry]:
    limits = AdapterLimits()
    seen: set[str] = set()
    entries: list[ToolEntry] = []
    allowset = set(provider.allowed_tools)
    for raw in tools:
        name = str(raw.get("name") or "")
        if not _TOOL_NAME_RE.fullmatch(name) or name in seen:
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "invalid or duplicate tool name", http_status=422)
        seen.add(name)
        if allowset and name not in allowset:
            raise McpRegistryError("TOOL_NOT_ALLOWLISTED", f"tool {name} is not in allowedTools", http_status=403)
        risk_class_raw = raw.get("riskClass")
        if risk_class_raw not in RISK_CLASSES:
            raise McpRegistryError(
                "EXPLICIT_RISK_CLASS_REQUIRED",
                "MCP tool pinning requires explicit riskClass; readOnlyHint never grants read classification",
                http_status=422,
            )
        risk_class: RiskClass = risk_class_raw  # type: ignore[assignment]
        approval_req = raw.get("approvalRequired")
        if type(approval_req) is not bool:
            raise McpRegistryError(
                "EXPLICIT_APPROVAL_REQUIRED_FLAG", "approvalRequired boolean is required", http_status=422
            )
        if risk_class == "external_irreversible" and not approval_req:
            raise McpRegistryError(
                "POLICY_DENIED", "external_irreversible MCP tools must require approval", http_status=403
            )
        inp = raw.get("inputSchema")
        out = raw.get("outputSchema")
        if not isinstance(inp, dict):
            raise McpRegistryError("INVALID_TOOL_SCHEMA", "inputSchema must be an object", http_status=422)
        try:
            compile_schema(inp, limits, where="input")
            if out is not None:
                if not isinstance(out, dict):
                    raise McpRegistryError("INVALID_TOOL_SCHEMA", "outputSchema must be an object", http_status=422)
                compile_schema(out, limits, where="output")
            descriptor = descriptor_from_tool(
                name=name,
                description=str(raw.get("description") or ""),
                input_schema=inp,
                output_schema=out,
            )
        except McpError as exc:
            raise McpRegistryError("INVALID_TOOL_SCHEMA", exc.detail, http_status=422) from exc
        entries.append(
            build_entry(
                descriptor=descriptor,
                provider_id=provider.provider_id,
                tenant_id=provider.tenant_id,
                owner_user_id=provider.owner_user_id,
                risk_class=risk_class,
                approval_required=approval_req,
                policy_revision=policy_revision,
                credential_version=provider.credential_version,
                generation=generation,
            )
        )
    return entries


class InMemoryMcpRegistryStore:
    """In-memory MCP provider registry + authority bridge for unit tests without PostgreSQL."""

    def __init__(self, *, allow_loopback_for_tests: bool = False) -> None:
        self._providers: dict[tuple[str, str, str], McpRegisteredProvider] = {}
        self._snapshots: dict[tuple[str, str, str], RegistrySnapshot] = {}
        self._revoked_flags: dict[tuple[str, str, str], bool] = {}
        self._receipts: dict[tuple[str, str, str], tuple[str, str, dict[str, Any]]] = {}
        self._audit: list[dict[str, Any]] = []
        self._lock = threading.RLock()
        self.allow_loopback_for_tests = allow_loopback_for_tests

    def _replay(
        self, tenant_id: str, owner_user_id: str, request_id: str, action: str, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        payload_hash = sha256_hex(canonical_json(payload))
        hit = self._receipts.get((tenant_id, owner_user_id, request_id))
        if hit is None:
            return None
        if hit[0] != action or hit[1] != payload_hash:
            raise McpRegistryError(
                "IDEMPOTENCY_KEY_REUSED", "Idempotency-Key reused with different payload", http_status=409
            )
        return hit[2]

    def _save_receipt(
        self,
        tenant_id: str,
        owner_user_id: str,
        request_id: str,
        action: str,
        payload: dict[str, Any],
        result: dict[str, Any],
    ) -> None:
        self._receipts[(tenant_id, owner_user_id, request_id)] = (
            action,
            sha256_hex(canonical_json(payload)),
            result,
        )

    def list_providers(
        self, tenant_id: str, owner_user_id: str, workspace_id: str
    ) -> list[tuple[McpRegisteredProvider, RegistrySnapshot | None]]:
        with self._lock:
            items = [
                (
                    p,
                    None
                    if self._revoked_flags.get((tenant_id, owner_user_id, p.provider_id), False)
                    else self._snapshots.get((tenant_id, owner_user_id, p.provider_id)),
                )
                for (t, u, _), p in sorted(self._providers.items())
                if t == tenant_id and u == owner_user_id and p.workspace_id == workspace_id
            ]
            return items

    def get_provider(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, provider_id: str
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        with self._lock:
            p = self._providers.get((tenant_id, owner_user_id, provider_id))
            if p is None or p.workspace_id != workspace_id:
                raise McpRegistryError("PROVIDER_NOT_FOUND", "MCP provider not found", http_status=404)
            snap = (
                None
                if self._revoked_flags.get((tenant_id, owner_user_id, provider_id), False)
                else self._snapshots.get((tenant_id, owner_user_id, provider_id))
            )
            return p, snap

    def list_active_run_tools(self, tenant_id: str, owner_user_id: str) -> list[ToolEntry]:
        with self._lock:
            out: list[ToolEntry] = []
            for key, p in self._providers.items():
                if key[0] != tenant_id or key[1] != owner_user_id:
                    continue
                if p.effective_state != "enabled" or self._revoked_flags.get(key, False):
                    continue
                snap = self._snapshots.get(key)
                if snap is not None and not snap.is_expired():
                    out.extend(snap.entries)
            return out

    def register(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        display_name: str,
        source_kind: Literal["official_mcp_registry", "manual", "connector_linked"],
        endpoint_url: str,
        transport: str,
        pinned_version: str,
        manifest: Mapping[str, Any],
        allowed_tools: Sequence[str],
        tool_schemas: Sequence[Mapping[str, Any]] | None,
        auth_mode: Literal["none", "bearer", "api_key_header", "oauth2"],
        catalog_identity: str | None = None,
        source_url: str | None = None,
        connector_provider_id: str | None = None,
        credential_binding_ref: str | None = None,
        vetting_status: Literal["pending", "vetted", "rejected", "quarantined"] = "pending",
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        payload = {
            "providerId": provider_id,
            "displayName": display_name,
            "sourceKind": source_kind,
            "endpointUrl": endpoint_url,
            "transport": transport,
            "pinnedVersion": pinned_version,
            "manifest": dict(manifest),
            "allowedTools": list(allowed_tools),
            "toolSchemas": list(tool_schemas) if tool_schemas is not None else None,
            "authMode": auth_mode,
            "catalogIdentity": catalog_identity,
            "sourceUrl": source_url,
            "connectorProviderId": connector_provider_id,
            "credentialBindingRef": credential_binding_ref,
        }
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "register", payload)
            if replayed is not None:
                return self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            norm_url, fp, ver, manifest_dict, clean_tools, digests = _validate_provider_inputs(
                provider_id=provider_id,
                display_name=display_name,
                source_kind=source_kind,
                endpoint_url=endpoint_url,
                transport=transport,
                pinned_version=pinned_version,
                manifest=manifest,
                allowed_tools=allowed_tools,
                tool_schemas=tool_schemas,
                auth_mode=auth_mode,
                allow_loopback_for_tests=self.allow_loopback_for_tests,
            )
            manifest_digest, schema_digest = digests.split("|", 1)
            if (tenant_id, owner_user_id, provider_id) in self._providers:
                raise McpRegistryError("PROVIDER_ALREADY_EXISTS", "provider already registered", http_status=409)
            now = utc_instant()
            rec = McpRegisteredProvider(
                id=uuid7(),
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                display_name=display_name.strip(),
                source_kind=source_kind,
                catalog_identity=catalog_identity,
                source_url=source_url,
                endpoint_url=norm_url,
                endpoint_fingerprint=fp,
                transport="streamable_http",
                pinned_version=ver,
                manifest_digest=manifest_digest,
                schema_digest=schema_digest,
                manifest_json=manifest_dict,
                allowed_tools=clean_tools,
                vetting_status=vetting_status,
                approval_status="pending",
                approved_by_user_id=None,
                approved_by_role=None,
                approved_at=None,
                approval_digest=None,
                desired_state="disabled",
                effective_state="registered_disabled",
                auth_mode=auth_mode,
                connector_provider_id=connector_provider_id,
                credential_binding_ref=credential_binding_ref,
                credential_version=1,
                policy_revision=1,
                record_version=1,
                revocation_epoch=0,
                generation=0,
                revoked_at=None,
                created_at=now,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = rec
            self._save_receipt(tenant_id, owner_user_id, request_id, "register", payload, {"providerId": provider_id})
            return rec, None

    def approve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        actor_user_id: str,
        actor_role: str,
        actor_type: str,
        self_approved: bool,
        provider_id: str,
        expected_record_version: int,
        expected_manifest_digest: str,
        expected_schema_digest: str,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        if self_approved or actor_type.strip().lower() in _FORBIDDEN_SELF_ACTOR_TYPES:
            raise McpRegistryError("SELF_APPROVAL_FORBIDDEN", "agent/self-approval is forbidden", http_status=403)
        if actor_role not in ("owner", "human_admin"):
            raise McpRegistryError("INVALID_APPROVAL_ROLE", "actorRole must be owner or human_admin", http_status=422)
        payload = {
            "providerId": provider_id,
            "expectedRecordVersion": expected_record_version,
            "expectedManifestDigest": expected_manifest_digest,
            "expectedSchemaDigest": expected_schema_digest,
            "actorRole": actor_role,
        }
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "approve", payload)
            if replayed is not None:
                return self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            rec, snap = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be approved", http_status=409)
            if rec.vetting_status in ("rejected", "quarantined"):
                raise McpRegistryError("PROVIDER_VETTING_REJECTED", "provider failed vetting", http_status=403)
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            if rec.manifest_digest != expected_manifest_digest or rec.schema_digest != expected_schema_digest:
                raise McpRegistryError(
                    "TAMPERED_MANIFEST_OR_SCHEMA", "manifest/schema digest mismatch", http_status=409
                )
            now = utc_instant()
            approval_digest = sha256_hex(
                canonical_json(
                    {
                        "tenantId": tenant_id,
                        "ownerUserId": owner_user_id,
                        "providerId": provider_id,
                        "manifestDigest": rec.manifest_digest,
                        "schemaDigest": rec.schema_digest,
                        "approvedBy": actor_user_id,
                        "actorRole": actor_role,
                    }
                )
            )
            updated = replace(
                rec,
                approval_status="approved",
                approved_by_user_id=actor_user_id,
                approved_by_role=actor_role,
                approved_at=now,
                approval_digest=approval_digest,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._save_receipt(tenant_id, owner_user_id, request_id, "approve", payload, {"providerId": provider_id})
            return updated, snap

    def pin(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        expected_schema_digest: str,
        tools: Sequence[Mapping[str, Any]],
        protocol_revision: str = "2025-11-25",
        ttl_seconds: int = 600,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot]:
        payload = {
            "providerId": provider_id,
            "expectedRecordVersion": expected_record_version,
            "expectedSchemaDigest": expected_schema_digest,
            "tools": [dict(t) for t in tools],
            "protocolRevision": protocol_revision,
        }
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "pin", payload)
            if replayed is not None:
                rec, snap = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
                assert snap is not None
                return rec, snap
            rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be pinned", http_status=409)
            if rec.approval_status != "approved":
                raise McpRegistryError("APPROVAL_REQUIRED", "provider must be approved before pinning", http_status=403)
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            computed_schema = compute_tool_schemas_digest(tools)
            if computed_schema != expected_schema_digest or (
                rec.schema_digest != compute_tool_schemas_digest([]) and computed_schema != rec.schema_digest
            ):
                raise McpRegistryError("TAMPERED_SCHEMA", "pinned tool schema digest mismatch", http_status=409)
            next_gen = rec.generation + 1
            next_policy_rev = rec.policy_revision + 1
            entries = _build_snapshot_entries(
                provider=rec,
                tools=tools,
                generation=next_gen,
                policy_revision=next_policy_rev,
            )
            snapshot = snapshot_from_entries(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                provider_id=provider_id,
                generation=next_gen,
                policy_revision=next_policy_rev,
                credential_version=rec.credential_version,
                protocol_revision=protocol_revision,
                endpoint_fingerprint=rec.endpoint_fingerprint,
                entries=entries,
                ttl_s=float(ttl_seconds),
                invalidation_epoch=rec.revocation_epoch,
                config_epoch=rec.record_version,
            )
            now = utc_instant()
            updated = replace(
                rec,
                schema_digest=computed_schema,
                generation=next_gen,
                policy_revision=next_policy_rev,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._snapshots[(tenant_id, owner_user_id, provider_id)] = snapshot
            self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = False
            self._save_receipt(tenant_id, owner_user_id, request_id, "pin", payload, {"generation": next_gen})
            return updated, snapshot

    def enable(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        expected_manifest_digest: str,
        expected_schema_digest: str,
        connector_connected: bool = False,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        payload = {
            "providerId": provider_id,
            "expectedRecordVersion": expected_record_version,
            "expectedManifestDigest": expected_manifest_digest,
            "expectedSchemaDigest": expected_schema_digest,
        }
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "enable", payload)
            if replayed is not None:
                return self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be re-enabled", http_status=409)
            if rec.approval_status != "approved":
                raise McpRegistryError(
                    "APPROVAL_REQUIRED", "provider must be approved before enabling", http_status=403
                )
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            if rec.manifest_digest != expected_manifest_digest or rec.schema_digest != expected_schema_digest:
                raise McpRegistryError(
                    "TAMPERED_MANIFEST_OR_SCHEMA", "manifest/schema digest mismatch", http_status=409
                )
            raw_snap = self._snapshots.get((tenant_id, owner_user_id, provider_id))
            if rec.generation < 1 or raw_snap is None:
                raise McpRegistryError("PROVIDER_NOT_PINNED", "pin tool schemas before enabling", http_status=409)
            if rec.auth_mode != "none" and not connector_connected:
                eff: Literal["enabled", "auth_required"] = "auth_required"
                self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = True
            else:
                eff = "enabled"
                self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = False
            now = utc_instant()
            updated = replace(
                rec,
                desired_state="enabled",
                effective_state=eff,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._save_receipt(tenant_id, owner_user_id, request_id, "enable", payload, {"effectiveState": eff})
            return updated, None if eff != "enabled" else raw_snap

    def disable(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        payload = {"providerId": provider_id, "expectedRecordVersion": expected_record_version}
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "disable", payload)
            if replayed is not None:
                return self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be disabled", http_status=409)
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            now = utc_instant()
            updated = replace(
                rec,
                desired_state="disabled",
                effective_state="disabled",
                revocation_epoch=rec.revocation_epoch + 1,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = True
            self._save_receipt(tenant_id, owner_user_id, request_id, "disable", payload, {"effectiveState": "disabled"})
            return updated, None

    def revoke(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, None]:
        payload = {"providerId": provider_id}
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "revoke", payload)
            if replayed is not None:
                rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
                return rec, None
            rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                return rec, None
            now = utc_instant()
            updated = replace(
                rec,
                desired_state="disabled",
                effective_state="revoked",
                approval_status="revoked",
                revoked_at=now,
                revocation_epoch=rec.revocation_epoch + 1,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = True
            self._save_receipt(tenant_id, owner_user_id, request_id, "revoke", payload, {"effectiveState": "revoked"})
            return updated, None

    def upgrade(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        endpoint_url: str,
        pinned_version: str,
        manifest: Mapping[str, Any],
        allowed_tools: Sequence[str],
        tool_schemas: Sequence[Mapping[str, Any]] | None,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, None]:
        payload = {
            "providerId": provider_id,
            "expectedRecordVersion": expected_record_version,
            "endpointUrl": endpoint_url,
            "pinnedVersion": pinned_version,
            "manifest": dict(manifest),
            "allowedTools": list(allowed_tools),
            "toolSchemas": list(tool_schemas) if tool_schemas is not None else None,
        }
        with self._lock:
            replayed = self._replay(tenant_id, owner_user_id, request_id, "upgrade", payload)
            if replayed is not None:
                rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
                return rec, None
            rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be upgraded", http_status=409)
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            norm_url, fp, ver, manifest_dict, clean_tools, digests = _validate_provider_inputs(
                provider_id=provider_id,
                display_name=rec.display_name,
                source_kind=rec.source_kind,
                endpoint_url=endpoint_url,
                transport=rec.transport,
                pinned_version=pinned_version,
                manifest=manifest,
                allowed_tools=allowed_tools,
                tool_schemas=tool_schemas,
                auth_mode=rec.auth_mode,
                allow_loopback_for_tests=self.allow_loopback_for_tests,
            )
            manifest_digest, schema_digest = digests.split("|", 1)
            now = utc_instant()
            updated = replace(
                rec,
                endpoint_url=norm_url,
                endpoint_fingerprint=fp,
                pinned_version=ver,
                manifest_digest=manifest_digest,
                schema_digest=schema_digest,
                manifest_json=manifest_dict,
                allowed_tools=clean_tools,
                approval_status="pending",
                approved_by_user_id=None,
                approved_by_role=None,
                approved_at=None,
                approval_digest=None,
                desired_state="disabled",
                effective_state="registered_disabled",
                revocation_epoch=rec.revocation_epoch + 1,
                record_version=rec.record_version + 1,
                updated_at=now,
            )
            self._providers[(tenant_id, owner_user_id, provider_id)] = updated
            self._revoked_flags[(tenant_id, owner_user_id, provider_id)] = True
            self._save_receipt(tenant_id, owner_user_id, request_id, "upgrade", payload, {"pinnedVersion": ver})
            return updated, None


class PostgresMcpRegistryStore:
    """PostgreSQL-backed MCP registered providers store wired to PostgresMcpAuthority (0030)."""

    def __init__(
        self,
        db: Database,
        *,
        authority: PostgresMcpAuthority | None = None,
        allow_loopback_for_tests: bool = False,
    ) -> None:
        self.db = db
        self.authority = authority or PostgresMcpAuthority(db, require_core_run=True)
        self.allow_loopback_for_tests = allow_loopback_for_tests

    @staticmethod
    def _from_row(row: Mapping[str, Any]) -> McpRegisteredProvider:
        def _ts(v: Any) -> str | None:
            if v is None:
                return None
            return utc_instant(v)

        return McpRegisteredProvider(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            provider_id=str(row["provider_id"]),
            display_name=str(row["display_name"]),
            source_kind=row["source_kind"],
            catalog_identity=str(row["catalog_identity"]) if row["catalog_identity"] is not None else None,
            source_url=str(row["source_url"]) if row["source_url"] is not None else None,
            endpoint_url=str(row["endpoint_url"]),
            endpoint_fingerprint=str(row["endpoint_fingerprint"]),
            transport=row["transport"],
            pinned_version=str(row["pinned_version"]),
            manifest_digest=str(row["manifest_digest"]),
            schema_digest=str(row["schema_digest"]),
            manifest_json=dict(row["manifest_json"]),
            allowed_tools=tuple(row["allowed_tools"] or ()),
            vetting_status=row["vetting_status"],
            approval_status=row["approval_status"],
            approved_by_user_id=str(row["approved_by_user_id"]) if row["approved_by_user_id"] is not None else None,
            approved_by_role=str(row["approved_by_role"]) if row["approved_by_role"] is not None else None,
            approved_at=_ts(row["approved_at"]),
            approval_digest=str(row["approval_digest"]) if row["approval_digest"] is not None else None,
            desired_state=row["desired_state"],
            effective_state=row["effective_state"],
            auth_mode=row["auth_mode"],
            connector_provider_id=(
                str(row["connector_provider_id"]) if row["connector_provider_id"] is not None else None
            ),
            credential_binding_ref=(
                str(row["credential_binding_ref"]) if row["credential_binding_ref"] is not None else None
            ),
            credential_version=int(row["credential_version"]),
            policy_revision=int(row["policy_revision"]),
            record_version=int(row["record_version"]),
            revocation_epoch=int(row["revocation_epoch"]),
            generation=int(row["generation"]),
            revoked_at=_ts(row["revoked_at"]),
            created_at=_ts(row["created_at"]) or utc_instant(),
            updated_at=_ts(row["updated_at"]) or utc_instant(),
        )

    def _audit(
        self,
        conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        actor_user_id: str,
        provider_id: str,
        action: str,
        record_version: int,
        revocation_epoch: int,
        detail: Mapping[str, Any],
    ) -> None:
        conn.execute(
            "INSERT INTO agent.mcp_provider_audit_events"
            " (tenant_id, owner_user_id, actor_user_id, provider_id, action, record_version, revocation_epoch, detail)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                tenant_id,
                owner_user_id,
                actor_user_id,
                provider_id,
                action,
                record_version,
                revocation_epoch,
                Jsonb(dict(detail)),
            ),
        )

    def _authority_snapshot(self, tenant_id: str, owner_user_id: str, provider_id: str) -> RegistrySnapshot | None:
        key = SnapshotKey(tenant_id, owner_user_id, provider_id)
        try:
            state = self.authority.provider_state(key)
            if state is None or bool(state["revoked"]):
                return None
            return self.authority.current(key)
        except Exception:
            return None

    def has_active_vault_credential(self, tenant_id: str, owner_user_id: str, credential_binding_ref: str) -> bool:
        if not credential_binding_ref:
            return False
        with self.db.tx(tenant_id) as c:
            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (owner_user_id,))
            row = c.execute(
                "SELECT state, expires_at FROM agent.mcp_credential_refs"
                " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s",
                (tenant_id, owner_user_id, credential_binding_ref),
            ).fetchone()
        if row is None or str(row["state"]) != "ACTIVE":
            return False
        exp = row.get("expires_at")
        if exp is not None:
            exp_dt = exp if isinstance(exp, datetime) else datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=UTC)
            if exp_dt.astimezone(UTC) <= datetime.now(UTC):
                return False
        return True

    def bind_credential_ref(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        credential_binding_ref: str,
        credential_header: str | None = None,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot bind credentials", http_status=409)
        if rec.auth_mode not in ("bearer", "api_key_header"):
            raise McpRegistryError(
                "CREDENTIAL_MODE_UNSUPPORTED",
                "Vault credentials apply only to bearer or api_key_header MCP providers",
                http_status=422,
            )
        manifest_json = dict(rec.manifest_json)
        if credential_header:
            manifest_json["credentialHeader"] = credential_header
        with self.db.tx(tenant_id) as c:
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET credential_binding_ref=%s, manifest_json=%s, record_version=record_version+1,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s RETURNING *",
                (credential_binding_ref, Jsonb(manifest_json), tenant_id, owner_user_id, provider_id),
            ).fetchone()
            assert upd is not None
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="credential_bind",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id, "credentialBindingRef": credential_binding_ref},
            )
            return new_rec, self._authority_snapshot(tenant_id, owner_user_id, provider_id)

    def record_runtime_verification(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        discovered_schema_digest: str,
        tool_count: int,
    ) -> None:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state != "enabled" or rec.generation < 1:
            return
        with self.db.tx(tenant_id) as c:
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="verify",
                record_version=rec.record_version,
                revocation_epoch=rec.revocation_epoch,
                detail={
                    "endpointFingerprint": rec.endpoint_fingerprint,
                    "schemaDigest": rec.schema_digest,
                    "discoveredSchemaDigest": discovered_schema_digest,
                    "generation": rec.generation,
                    "toolCount": tool_count,
                },
            )

    def is_runtime_verified(
        self,
        tenant_id: str,
        owner_user_id: str,
        rec: McpRegisteredProvider,
        snap: RegistrySnapshot | None,
    ) -> bool:
        if rec.effective_state != "enabled" or snap is None or rec.generation < 1:
            return False
        with self.db.tx(tenant_id) as c:
            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (owner_user_id,))
            row = c.execute(
                "SELECT action, revocation_epoch, detail FROM agent.mcp_provider_audit_events"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s"
                " AND action IN ('verify', 'pin', 'disable', 'revoke', 'upgrade')"
                " ORDER BY id DESC LIMIT 1",
                (tenant_id, owner_user_id, rec.provider_id),
            ).fetchone()
        if row is None or str(row["action"]) != "verify":
            return False
        if int(row["revocation_epoch"]) != rec.revocation_epoch:
            return False
        raw_detail = row.get("detail")
        detail: dict[str, Any] = raw_detail if isinstance(raw_detail, dict) else {}
        return (
            str(detail.get("endpointFingerprint") or "") == rec.endpoint_fingerprint
            and str(detail.get("schemaDigest") or "") == rec.schema_digest
            and int(detail.get("generation") or 0) == rec.generation
        )

    def list_providers(
        self, tenant_id: str, owner_user_id: str, workspace_id: str
    ) -> list[tuple[McpRegisteredProvider, RegistrySnapshot | None]]:
        with self.db.tx(tenant_id) as c:
            rows = c.execute(
                "SELECT * FROM agent.mcp_registered_providers"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " ORDER BY created_at DESC",
                (tenant_id, owner_user_id, workspace_id),
            ).fetchall()
        out: list[tuple[McpRegisteredProvider, RegistrySnapshot | None]] = []
        for row in rows:
            rec = self._from_row(row)
            snap = self._authority_snapshot(tenant_id, owner_user_id, rec.provider_id)
            out.append((rec, snap))
        return out

    def get_provider(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, provider_id: str
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        with self.db.tx(tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.mcp_registered_providers"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s",
                (tenant_id, owner_user_id, workspace_id, provider_id),
            ).fetchone()
        if row is None:
            raise McpRegistryError("PROVIDER_NOT_FOUND", "MCP provider not found", http_status=404)
        rec = self._from_row(row)
        return rec, self._authority_snapshot(tenant_id, owner_user_id, provider_id)

    def register(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        display_name: str,
        source_kind: Literal["official_mcp_registry", "manual", "connector_linked"],
        endpoint_url: str,
        transport: str,
        pinned_version: str,
        manifest: Mapping[str, Any],
        allowed_tools: Sequence[str],
        tool_schemas: Sequence[Mapping[str, Any]] | None,
        auth_mode: Literal["none", "bearer", "api_key_header", "oauth2"],
        catalog_identity: str | None = None,
        source_url: str | None = None,
        connector_provider_id: str | None = None,
        credential_binding_ref: str | None = None,
        vetting_status: Literal["pending", "vetted", "rejected", "quarantined"] = "pending",
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        norm_url, fp, ver, manifest_dict, clean_tools, digests = _validate_provider_inputs(
            provider_id=provider_id,
            display_name=display_name,
            source_kind=source_kind,
            endpoint_url=endpoint_url,
            transport=transport,
            pinned_version=pinned_version,
            manifest=manifest,
            allowed_tools=allowed_tools,
            tool_schemas=tool_schemas,
            auth_mode=auth_mode,
            allow_loopback_for_tests=self.allow_loopback_for_tests,
        )
        manifest_digest, schema_digest = digests.split("|", 1)
        row_id = uuid7()
        with self.db.tx(tenant_id) as c:
            existing = c.execute(
                "SELECT * FROM agent.mcp_registered_providers WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s",
                (tenant_id, owner_user_id, provider_id),
            ).fetchone()
            if existing is not None:
                raise McpRegistryError("PROVIDER_ALREADY_EXISTS", "provider already registered", http_status=409)
            row = c.execute(
                "INSERT INTO agent.mcp_registered_providers"
                " (id, tenant_id, owner_user_id, workspace_id, provider_id, display_name, source_kind,"
                "  catalog_identity, source_url, endpoint_url, endpoint_fingerprint, transport, pinned_version,"
                "  manifest_digest, schema_digest, manifest_json, allowed_tools, vetting_status, approval_status,"
                "  desired_state, effective_state, auth_mode, connector_provider_id, credential_binding_ref)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'streamable_http',%s,%s,%s,%s,%s,%s,'pending',"
                " 'disabled','registered_disabled',%s,%s,%s) RETURNING *",
                (
                    row_id,
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    provider_id,
                    display_name.strip(),
                    source_kind,
                    catalog_identity,
                    source_url,
                    norm_url,
                    fp,
                    ver,
                    manifest_digest,
                    schema_digest,
                    Jsonb(manifest_dict),
                    list(clean_tools),
                    vetting_status,
                    auth_mode,
                    connector_provider_id,
                    credential_binding_ref,
                ),
            ).fetchone()
            assert row is not None
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="register",
                record_version=1,
                revocation_epoch=0,
                detail={"requestId": request_id, "pinnedVersion": ver, "manifestDigest": manifest_digest},
            )
            return self._from_row(row), None

    def approve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        actor_user_id: str,
        actor_role: str,
        actor_type: str,
        self_approved: bool,
        provider_id: str,
        expected_record_version: int,
        expected_manifest_digest: str,
        expected_schema_digest: str,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        if self_approved or actor_type.strip().lower() in _FORBIDDEN_SELF_ACTOR_TYPES:
            raise McpRegistryError("SELF_APPROVAL_FORBIDDEN", "agent/self-approval is forbidden", http_status=403)
        if actor_role not in ("owner", "human_admin"):
            raise McpRegistryError("INVALID_APPROVAL_ROLE", "actorRole must be owner or human_admin", http_status=422)
        with self.db.tx(tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.mcp_registered_providers"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s FOR UPDATE",
                (tenant_id, owner_user_id, workspace_id, provider_id),
            ).fetchone()
            if row is None:
                raise McpRegistryError("PROVIDER_NOT_FOUND", "MCP provider not found", http_status=404)
            rec = self._from_row(row)
            if rec.effective_state == "revoked":
                raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be approved", http_status=409)
            if rec.vetting_status in ("rejected", "quarantined"):
                raise McpRegistryError("PROVIDER_VETTING_REJECTED", "provider failed vetting", http_status=403)
            if rec.record_version != expected_record_version:
                raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
            if rec.manifest_digest != expected_manifest_digest or rec.schema_digest != expected_schema_digest:
                raise McpRegistryError(
                    "TAMPERED_MANIFEST_OR_SCHEMA", "manifest/schema digest mismatch", http_status=409
                )
            approval_digest = sha256_hex(
                canonical_json(
                    {
                        "tenantId": tenant_id,
                        "ownerUserId": owner_user_id,
                        "providerId": provider_id,
                        "manifestDigest": rec.manifest_digest,
                        "schemaDigest": rec.schema_digest,
                        "approvedBy": actor_user_id,
                        "actorRole": actor_role,
                    }
                )
            )
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET approval_status='approved', approved_by_user_id=%s, approved_by_role=%s,"
                " approved_at=clock_timestamp(), approval_digest=%s, record_version=record_version+1,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND record_version=%s RETURNING *",
                (
                    actor_user_id,
                    actor_role,
                    approval_digest,
                    tenant_id,
                    owner_user_id,
                    provider_id,
                    expected_record_version,
                ),
            ).fetchone()
            if upd is None:
                raise McpRegistryError("STALE_REVISION", "concurrent update", http_status=409)
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=actor_user_id,
                provider_id=provider_id,
                action="approve",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id, "approvalDigest": approval_digest, "actorRole": actor_role},
            )
            return new_rec, self._authority_snapshot(tenant_id, owner_user_id, provider_id)

    def pin(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        expected_schema_digest: str,
        tools: Sequence[Mapping[str, Any]],
        protocol_revision: str = "2025-11-25",
        ttl_seconds: int = 600,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be pinned", http_status=409)
        if rec.approval_status != "approved":
            raise McpRegistryError("APPROVAL_REQUIRED", "provider must be approved before pinning", http_status=403)
        if rec.record_version != expected_record_version:
            raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
        computed_schema = compute_tool_schemas_digest(tools)
        if computed_schema != expected_schema_digest or (
            rec.schema_digest != compute_tool_schemas_digest([]) and computed_schema != rec.schema_digest
        ):
            raise McpRegistryError("TAMPERED_SCHEMA", "pinned tool schema digest mismatch", http_status=409)
        key = SnapshotKey(tenant_id, owner_user_id, provider_id)
        cur_state = self.authority.provider_state(key)
        if cur_state is not None and bool(cur_state["revoked"]):
            self.authority.unrevoke_provider(key)
            cur_state = self.authority.provider_state(key)
        expected_gen = int(cur_state["generation"]) if cur_state is not None else 0
        next_gen = expected_gen + 1
        pol_rev, pol_dig = self.authority.policy_state(key)
        next_pol_rev = pol_rev
        entries = _build_snapshot_entries(
            provider=rec,
            tools=tools,
            generation=next_gen,
            policy_revision=max(1, pol_rev + len(tools)),
        )
        for entry in entries:
            next_pol_rev, pol_dig = self.authority.install_policy_record(
                key,
                {
                    "provider_id": provider_id,
                    "tenant_id": tenant_id,
                    "owner_user_id": owner_user_id,
                    "tool_name": entry.source_name,
                    "descriptor_revision": entry.descriptor_revision,
                    "input_digest": entry.input_digest,
                    "output_digest": entry.output_digest,
                    "risk_class": entry.risk_class,
                    "approval_required": entry.approval_required,
                    "enabled": True,
                    "approved_by": rec.approved_by_user_id or owner_user_id,
                    "approved_at": utc_instant(),
                    "policy_revision": next_pol_rev + 1,
                },
                expected_revision=next_pol_rev,
                expected_digest=pol_dig,
                actor_id=rec.approved_by_user_id or owner_user_id,
                actor_type=rec.approved_by_role or "owner",
            )
        final_entries = _build_snapshot_entries(
            provider=rec,
            tools=tools,
            generation=next_gen,
            policy_revision=max(1, next_pol_rev),
        )
        cur_cfg_epoch = int(cur_state["config_epoch"]) if cur_state is not None else 0
        cur_inv_epoch = int(cur_state["invalidation_epoch"]) if cur_state is not None else 0
        snap = snapshot_from_entries(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            provider_id=provider_id,
            generation=next_gen,
            policy_revision=max(1, next_pol_rev),
            credential_version=rec.credential_version,
            protocol_revision=protocol_revision,
            endpoint_fingerprint=rec.endpoint_fingerprint,
            entries=final_entries,
            ttl_s=float(ttl_seconds),
            invalidation_epoch=cur_inv_epoch,
            config_epoch=cur_cfg_epoch + 1,
        )
        published = self.authority.publish(key, snap, expected_generation=expected_gen)
        with self.db.tx(tenant_id) as c:
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET schema_digest=%s, generation=%s, policy_revision=%s, record_version=record_version+1,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND record_version=%s RETURNING *",
                (
                    computed_schema,
                    next_gen,
                    max(1, next_pol_rev),
                    tenant_id,
                    owner_user_id,
                    provider_id,
                    expected_record_version,
                ),
            ).fetchone()
            if upd is None:
                raise McpRegistryError("STALE_REVISION", "concurrent update", http_status=409)
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="pin",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id, "generation": next_gen, "surfaceDigest": published.surface_digest},
            )
            return new_rec, published

    def enable(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        expected_manifest_digest: str,
        expected_schema_digest: str,
        connector_connected: bool = False,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, RegistrySnapshot | None]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be re-enabled", http_status=409)
        if rec.approval_status != "approved":
            raise McpRegistryError("APPROVAL_REQUIRED", "provider must be approved before enabling", http_status=403)
        if rec.record_version != expected_record_version:
            raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
        if rec.manifest_digest != expected_manifest_digest or rec.schema_digest != expected_schema_digest:
            raise McpRegistryError("TAMPERED_MANIFEST_OR_SCHEMA", "manifest/schema digest mismatch", http_status=409)
        if rec.generation < 1:
            raise McpRegistryError("PROVIDER_NOT_PINNED", "pin tool schemas before enabling", http_status=409)
        key = SnapshotKey(tenant_id, owner_user_id, provider_id)
        if rec.auth_mode != "none" and not connector_connected:
            eff = "auth_required"
            self.authority.revoke_provider(key)
        else:
            eff = "enabled"
            cur_state = self.authority.provider_state(key)
            if cur_state is not None and bool(cur_state["revoked"]):
                self.authority.unrevoke_provider(key)
        with self.db.tx(tenant_id) as c:
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET desired_state='enabled', effective_state=%s, record_version=record_version+1,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND record_version=%s RETURNING *",
                (eff, tenant_id, owner_user_id, provider_id, expected_record_version),
            ).fetchone()
            if upd is None:
                raise McpRegistryError("STALE_REVISION", "concurrent update", http_status=409)
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="enable",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id, "effectiveState": eff},
            )
            return new_rec, self._authority_snapshot(tenant_id, owner_user_id, provider_id)

    def disable(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, None]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be disabled", http_status=409)
        if rec.record_version != expected_record_version:
            raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
        self.authority.revoke_provider(SnapshotKey(tenant_id, owner_user_id, provider_id))
        with self.db.tx(tenant_id) as c:
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET desired_state='disabled', effective_state='disabled', revocation_epoch=revocation_epoch+1,"
                " record_version=record_version+1, updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND record_version=%s RETURNING *",
                (tenant_id, owner_user_id, provider_id, expected_record_version),
            ).fetchone()
            if upd is None:
                raise McpRegistryError("STALE_REVISION", "concurrent update", http_status=409)
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="disable",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id},
            )
            return new_rec, None

    def revoke(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, None]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            return rec, None
        self.authority.revoke_provider(SnapshotKey(tenant_id, owner_user_id, provider_id))
        with self.db.tx(tenant_id) as c:
            if rec.credential_binding_ref:
                c.execute(
                    "UPDATE agent.mcp_credential_refs SET state='REVOKED', credential_version=credential_version+1,"
                    " sealed_nonce=NULL, sealed_ciphertext=NULL, revoked_at=COALESCE(revoked_at, clock_timestamp()),"
                    " updated_at=clock_timestamp()"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s AND state<>'REVOKED'",
                    (tenant_id, owner_user_id, rec.credential_binding_ref),
                )
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET desired_state='disabled', effective_state='revoked', approval_status='revoked',"
                " revoked_at=COALESCE(revoked_at, clock_timestamp()), revocation_epoch=revocation_epoch+1,"
                " record_version=record_version+1, updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s RETURNING *",
                (tenant_id, owner_user_id, provider_id),
            ).fetchone()
            assert upd is not None
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="revoke",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id},
            )
            return new_rec, None

    def upgrade(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        expected_record_version: int,
        endpoint_url: str,
        pinned_version: str,
        manifest: Mapping[str, Any],
        allowed_tools: Sequence[str],
        tool_schemas: Sequence[Mapping[str, Any]] | None,
        request_id: str,
    ) -> tuple[McpRegisteredProvider, None]:
        rec, _ = self.get_provider(tenant_id, owner_user_id, workspace_id, provider_id)
        if rec.effective_state == "revoked":
            raise McpRegistryError("PROVIDER_REVOKED", "revoked provider cannot be upgraded", http_status=409)
        if rec.record_version != expected_record_version:
            raise McpRegistryError("STALE_REVISION", "recordVersion changed concurrently", http_status=409)
        norm_url, fp, ver, manifest_dict, clean_tools, digests = _validate_provider_inputs(
            provider_id=provider_id,
            display_name=rec.display_name,
            source_kind=rec.source_kind,
            endpoint_url=endpoint_url,
            transport=rec.transport,
            pinned_version=pinned_version,
            manifest=manifest,
            allowed_tools=allowed_tools,
            tool_schemas=tool_schemas,
            auth_mode=rec.auth_mode,
            allow_loopback_for_tests=self.allow_loopback_for_tests,
        )
        manifest_digest, schema_digest = digests.split("|", 1)
        self.authority.revoke_provider(SnapshotKey(tenant_id, owner_user_id, provider_id))
        with self.db.tx(tenant_id) as c:
            upd = c.execute(
                "UPDATE agent.mcp_registered_providers"
                " SET endpoint_url=%s, endpoint_fingerprint=%s, pinned_version=%s, manifest_digest=%s,"
                " schema_digest=%s, manifest_json=%s, allowed_tools=%s, approval_status='pending',"
                " approved_by_user_id=NULL, approved_by_role=NULL, approved_at=NULL, approval_digest=NULL,"
                " desired_state='disabled', effective_state='registered_disabled',"
                " revocation_epoch=revocation_epoch+1, record_version=record_version+1,"
                " updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND record_version=%s RETURNING *",
                (
                    norm_url,
                    fp,
                    ver,
                    manifest_digest,
                    schema_digest,
                    Jsonb(manifest_dict),
                    list(clean_tools),
                    tenant_id,
                    owner_user_id,
                    provider_id,
                    expected_record_version,
                ),
            ).fetchone()
            if upd is None:
                raise McpRegistryError("STALE_REVISION", "concurrent update", http_status=409)
            new_rec = self._from_row(upd)
            self._audit(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                actor_user_id=owner_user_id,
                provider_id=provider_id,
                action="upgrade",
                record_version=new_rec.record_version,
                revocation_epoch=new_rec.revocation_epoch,
                detail={"requestId": request_id, "pinnedVersion": ver, "manifestDigest": manifest_digest},
            )
            return new_rec, None
