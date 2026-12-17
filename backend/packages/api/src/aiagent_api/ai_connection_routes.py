"""FastAPI routes for v0.4 AI Connection Management, Model Catalog Sync, Local Allowlist,
and Official CLI Connections / One-Time Import Tickets.

Security invariants:
- Tenant, owner user, and workspace are derived EXCLUSIVELY from `scope_dep` (`Scope`).
- Secrets (`encrypted_secret`, `secret_key_id`, raw keys/tokens) are NEVER returned in any
  API response or error message.
- `device_only` storage target is rejected by server secret storage endpoints.
- `allowAutonomous` and `allowMeteredFallback` default to False on registration.
- OpenAI-compatible endpoints (external & local) pass through `validate_openai_compat_endpoint`.
- Endpoint changes on secret-bearing connections require `reenterSecret` + `confirmEndpointChange`.
- Official CLI connections use 120s one-time tickets bound to owner/device/server/generation and
  are NEVER registered in normal chat auto-fallback.
- Never imports `litellm` during API startup or request handling.
"""

import asyncio
import copy
import json
import threading
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Protocol

import httpx
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_gateways.ai_connections_crypto import AiConnectionCrypto, AiConnectionCryptoError, redact_secrets
from aiagent_gateways.ai_provider_registry import (
    ProviderSchemaRegistry,
    SchemaRevisionMismatchError,
    SubmissionValidationError,
)
from aiagent_gateways.catalog_sync import (
    BUNDLED_LITELLM_STATIC_MODELS,
    BUNDLED_MODELS_DEV_SNAPSHOT,
    CAPABILITY_KEYS,
    CatalogSyncError,
    ModelCatalogSyncService,
    ModelMetadataRecord,
    PricingInfo,
    SyncCooldownError,
    record_from_dict,
)
from aiagent_gateways.official_cli_runner import (
    CodexAuthValidationError,
    FeatureDisabledError,
    IsolationCheckError,
    OfficialCodexRunner,
    is_claude_code_enabled,
    validate_claude_setup_token,
    validate_codex_auth_json,
)
from aiagent_gateways.ssrf_guard import (
    BLOCKED_INTERNAL_PORTS,
    BLOCKED_METADATA_HOSTS,
    LocalAllowlistRule,
    SSRFGuardError,
    _is_metadata_ip,
    _unwrap_ip,
    validate_openai_compat_endpoint,
    verify_connected_ip,
)
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse

_MAX_BODY_BYTES = 512 * 1024
_CLI_IMPORT_TICKET_TTL_S = 120
_VALID_VERIFY_STATUSES: frozenset[str] = frozenset(
    {"connected", "unverified", "offline", "permission_denied", "invalid_key", "quota_exhausted"}
)
_PROTECTED_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "max_budget_micro_usd",
        "maxBudgetMicroUsd",
        "budget_cap",
        "budgetCap",
        "permission_level",
        "permissionLevel",
        "allow_autonomous",
        "allowAutonomous",
        "bypass_approval",
        "bypassApproval",
        "provider_hard_cap_verified",
        "providerHardCapVerified",
        "can_run_autonomous",
        "canRunAutonomous",
    }
)
_UPSTREAM_API_KEY_REVOCATION_NOTE = "提供元側でのAPIキー失効は各プロバイダーの管理画面から別途行ってください。"
_UPSTREAM_CLI_REVOCATION_NOTE = (
    "提供元側（ChatGPT / Claude）のセッション管理画面からも必要に応じてサインアウト・失効を行ってください。"
)
_DEFAULT_PROVIDER_REGISTRY = ProviderSchemaRegistry()


class TicketConsumeError(RuntimeError):
    """Raised when atomic one-time CLI import ticket consumption fails."""

    def __init__(self, status_code: int, error_code: str) -> None:
        super().__init__(error_code)
        self.status_code = status_code
        self.error_code = error_code


def _is_external_recipient(provider_id: str, registry: ProviderSchemaRegistry | None = None) -> bool:
    reg = registry if registry is not None else _DEFAULT_PROVIDER_REGISTRY
    try:
        defn = reg.get_provider(provider_id)
        return not bool(defn.get("isLocal", False))
    except Exception:
        return True


def _now_utc(clock_fn: Callable[[], float] | None = None) -> datetime:
    if clock_fn is not None:
        return datetime.fromtimestamp(clock_fn(), tz=UTC)
    return datetime.now(UTC)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _parse_uuid_or_404(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(404, detail={"error": "NOT_FOUND"})
    try:
        return str(uuid.UUID(raw.strip())).lower()
    except ValueError:
        raise HTTPException(404, detail={"error": "NOT_FOUND"}) from None


async def _parse_json_body(request: Request, *, allow_empty: bool = False) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > _MAX_BODY_BYTES:
        raise HTTPException(413, detail={"error": "PAYLOAD_TOO_LARGE"})
    if not raw.strip():
        if allow_empty:
            return {}
        raise HTTPException(400, detail={"error": "INVALID_JSON"})
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(400, detail={"error": "INVALID_JSON"}) from None
    if not isinstance(parsed, dict):
        raise HTTPException(400, detail={"error": "INVALID_JSON"})
    return parsed


def _secret_field_ids(provider_defn: Mapping[str, Any]) -> set[str]:
    fields = provider_defn.get("fields") or []
    return {str(f["id"]) for f in fields if isinstance(f, Mapping) and f.get("type") == "secret"}


def _pricing_to_dict(pricing: PricingInfo | None) -> dict[str, Any] | None:
    if pricing is None:
        return None
    return {
        "inputMicroUsdPer1M": pricing.input_micro_usd_per_1m,
        "outputMicroUsdPer1M": pricing.output_micro_usd_per_1m,
        "cachedMicroUsdPer1M": pricing.cached_micro_usd_per_1m,
        "currency": pricing.currency,
        "unit": pricing.unit,
        "region": pricing.region,
        "contract": pricing.contract,
        "pricingGeneration": pricing.pricing_generation,
        "known": pricing.is_known(),
    }


def _pricing_from_dict(raw: Mapping[str, Any] | None) -> PricingInfo | None:
    if not raw:
        return None
    inp = raw.get("inputMicroUsdPer1M", raw.get("input_micro_usd_per_1m"))
    outp = raw.get("outputMicroUsdPer1M", raw.get("output_micro_usd_per_1m"))
    cached = raw.get("cachedMicroUsdPer1M", raw.get("cached_micro_usd_per_1m"))
    return PricingInfo(
        input_micro_usd_per_1m=int(inp) if isinstance(inp, int) and not isinstance(inp, bool) else None,
        output_micro_usd_per_1m=int(outp) if isinstance(outp, int) and not isinstance(outp, bool) else None,
        cached_micro_usd_per_1m=int(cached) if isinstance(cached, int) and not isinstance(cached, bool) else None,
        currency=str(raw.get("currency", "USD")),
        unit=str(raw.get("unit", "1M_tokens")),
        region=str(raw.get("region", "global")),
        contract=str(raw.get("contract", "standard")),
        pricing_generation=int(raw.get("pricingGeneration", raw.get("pricing_generation", 1))),
    )


def _model_record_to_dto(
    rec: ModelMetadataRecord,
    *,
    allowed_purposes_override: list[str] | None = None,
) -> dict[str, Any]:
    overrides_out = copy.deepcopy(rec.manual_overrides)
    if allowed_purposes_override is not None:
        overrides_out["allowedPurposes"] = list(allowed_purposes_override)
    return {
        "modelId": rec.model_id,
        "versionId": rec.version_id,
        "displayName": rec.display_name,
        "providerId": rec.provider_id,
        "source": rec.source,
        "observedAt": rec.observed_at,
        "availability": rec.availability,
        "isNew": rec.is_new,
        "changed": rec.changed,
        "deprecated": rec.deprecated,
        "deprecationDate": rec.deprecation_date,
        "replacementModel": rec.replacement_model,
        "capabilities": dict(rec.capabilities),
        "maxContextTokens": rec.max_context_tokens,
        "maxOutputTokens": rec.max_output_tokens,
        "pricing": _pricing_to_dict(rec.pricing),
        "manualOverrides": overrides_out,
        "hasManualOverride": bool(overrides_out),
        "canRunAutonomous": rec.can_run_autonomous(),
        "conflicts": copy.deepcopy(rec.conflicts),
    }


# ---------------------------------------------------------------------------
# Stored records (internal; NEVER serialized directly to API responses)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class StoredAiConnection:
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    display_name: str
    provider_id: str
    route_kind: str
    storage_target: str = "server"
    normalized_endpoint: str | None = None
    auth_mode: str = "api_key"
    encrypted_secret: bytes | None = None
    secret_key_id: str | None = None
    secret_generation: int = 1
    default_model: str | None = None
    allowed_purposes: list[str] = field(default_factory=lambda: ["chat"])
    allow_autonomous: bool = False
    allow_metered_fallback: bool = False
    status: str = "unverified"
    last_verified_at: datetime | None = None
    last_error_code: str | None = None
    schema_revision: int = 1
    config_json: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    deleted_at: datetime | None = None

    def to_safe_dto(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "displayName": self.display_name,
            "providerId": self.provider_id,
            "routeKind": self.route_kind,
            "storageTarget": self.storage_target,
            "normalizedEndpoint": self.normalized_endpoint,
            "authMode": self.auth_mode,
            "status": self.status,
            "lastVerifiedAt": _iso(self.last_verified_at),
            "lastErrorCode": self.last_error_code,
            "defaultModel": self.default_model,
            "allowedPurposes": list(self.allowed_purposes),
            "allowAutonomous": self.allow_autonomous,
            "allowMeteredFallback": self.allow_metered_fallback,
            "secretGeneration": self.secret_generation,
            "hasSecret": self.encrypted_secret is not None,
            "schemaRevision": self.schema_revision,
            "config": copy.deepcopy(self.config_json),
            "createdAt": _iso(self.created_at),
            "updatedAt": _iso(self.updated_at),
        }


@dataclass(slots=True)
class StoredAllowlistRule:
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    scheme: str
    host: str
    port: int
    path_prefix: str = "/"
    allow_unauthenticated_http: bool = False
    approved_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = None

    def to_guard_rule(self) -> LocalAllowlistRule:
        return LocalAllowlistRule(
            scheme=self.scheme,
            host=self.host,
            port=self.port,
            path_prefix=self.path_prefix,
            allow_unauthenticated_http=self.allow_unauthenticated_http,
        )

    def to_dto(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "pathPrefix": self.path_prefix,
            "allowUnauthenticatedHttp": self.allow_unauthenticated_http,
            "approvedAt": _iso(self.approved_at),
        }


@dataclass(slots=True)
class StoredCliConnection:
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    cli_kind: str
    server_label: str
    status: str = "connected"
    encrypted_secret: bytes | None = None
    secret_key_id: str | None = None
    secret_generation: int = 1
    quota_remaining: dict[str, Any] | str | None = None
    quota_observed_at: datetime | None = None
    last_verified_at: datetime | None = None
    last_error_code: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    deleted_at: datetime | None = None

    def to_safe_dto(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "cliKind": self.cli_kind,
            "serverLabel": self.server_label,
            "ownerUserId": self.owner_user_id,
            "status": self.status,
            "secretGeneration": self.secret_generation,
            "lastVerifiedAt": _iso(self.last_verified_at),
            "quotaRemaining": copy.deepcopy(self.quota_remaining),
            "quotaObservedAt": _iso(self.quota_observed_at),
            "lastErrorCode": self.last_error_code,
            "normalChatFallback": False,
            "dedicatedTaskDelegation": True,
        }


@dataclass(slots=True)
class StoredCliImportTicket:
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    cli_kind: str
    device_id: str
    server_id: str
    server_label: str
    purpose: str
    target_connection_id: str | None
    target_generation: int
    status: str
    expires_at: datetime
    consumed_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(slots=True)
class PendingJobRecord:
    job_id: str
    connection_id: str
    tenant_id: str
    owner_user_id: str
    status: str = "pending"
    error_code: str | None = None


# ---------------------------------------------------------------------------
# Store Protocol, InMemoryAiConnectionStore, PostgresAiConnectionStore
# ---------------------------------------------------------------------------


class AiConnectionStore(Protocol):
    def create_connection(self, conn: StoredAiConnection) -> StoredAiConnection: ...
    def list_connections(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAiConnection]: ...
    def get_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredAiConnection | None: ...
    def save_connection(self, conn: StoredAiConnection) -> StoredAiConnection: ...
    def revoke_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]: ...
    def get_connection_generation(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> int | None: ...

    def list_connection_models(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> list[tuple[ModelMetadataRecord, list[str] | None]]: ...
    def upsert_connection_models(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        records: Sequence[ModelMetadataRecord],
        sync_generation: int,
    ) -> None: ...
    def get_connection_model(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, model_id: str
    ) -> tuple[ModelMetadataRecord, list[str] | None] | None: ...
    def save_connection_model(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        record: ModelMetadataRecord,
        allowed_purposes_override: list[str] | None,
    ) -> None: ...
    def get_sync_state(self, tenant_id: str, scope_key: str) -> dict[str, Any]: ...
    def set_sync_state(
        self,
        tenant_id: str,
        scope_key: str,
        connection_id: str | None,
        *,
        status: str,
        last_success_at: datetime | None,
        last_attempt_at: datetime | None,
        last_error_code: str | None,
        model_count: int,
    ) -> None: ...

    def list_allowlist(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAllowlistRule]: ...
    def create_allowlist_rule(self, rule: StoredAllowlistRule) -> StoredAllowlistRule: ...
    def delete_allowlist_rule(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, rule_id: str, now: datetime
    ) -> bool: ...

    def create_import_ticket(self, ticket: StoredCliImportTicket) -> StoredCliImportTicket: ...
    def get_import_ticket_any_owner(
        self, ticket_id: str, *, tenant_id: str | None = None
    ) -> StoredCliImportTicket | None: ...
    def mark_ticket_status(
        self,
        ticket_id: str,
        status: str,
        consumed_at: datetime | None = None,
        *,
        tenant_id: str | None = None,
    ) -> None: ...
    def consume_ticket_and_save_cli_connection(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        ticket_id: str,
        now: datetime,
        conn: StoredCliConnection,
        expected_generation: int | None = None,
    ) -> StoredCliConnection: ...
    def list_cli_connections(
        self, tenant_id: str, owner_user_id: str, workspace_id: str
    ) -> list[StoredCliConnection]: ...
    def get_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredCliConnection | None: ...
    def save_cli_connection(self, conn: StoredCliConnection) -> StoredCliConnection: ...
    def revoke_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]: ...

    def list_models_for_selector(
        self, tenant_id: str, owner_user_id: str, workspace_id: str
    ) -> list[dict[str, Any]]: ...


class InMemoryAiConnectionStore:
    """Thread-safe deterministic in-memory store for unit and FastAPI TestClient suites."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._connections: dict[tuple[str, str], StoredAiConnection] = {}
        self._models: dict[tuple[str, str], dict[str, tuple[ModelMetadataRecord, list[str] | None]]] = {}
        self._sync_state: dict[tuple[str, str], dict[str, Any]] = {}
        self._allowlist: dict[tuple[str, str], StoredAllowlistRule] = {}
        self._cli_connections: dict[tuple[str, str], StoredCliConnection] = {}
        self._cli_tickets: dict[str, StoredCliImportTicket] = {}
        self._pending_jobs: dict[str, PendingJobRecord] = {}

    # --- Pending job helpers (for revocation tests) ---

    def register_pending_job(
        self, *, job_id: str, connection_id: str, tenant_id: str, owner_user_id: str
    ) -> PendingJobRecord:
        rec = PendingJobRecord(
            job_id=job_id,
            connection_id=connection_id,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
        )
        self._pending_jobs[job_id] = rec
        return rec

    def get_pending_job(self, job_id: str) -> PendingJobRecord | None:
        return self._pending_jobs.get(job_id)

    def _cancel_jobs(self, tenant_id: str, owner_user_id: str, connection_id: str) -> int:
        count = 0
        for job in self._pending_jobs.values():
            if (
                job.tenant_id == tenant_id
                and job.owner_user_id == owner_user_id
                and job.connection_id == connection_id
                and job.status == "pending"
            ):
                job.status = "rejected"
                job.error_code = "CONNECTION_REVOKED"
                count += 1
        return count

    # --- AI Connections ---

    def create_connection(self, conn: StoredAiConnection) -> StoredAiConnection:
        self._connections[(conn.tenant_id, conn.id)] = conn
        return conn

    def list_connections(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAiConnection]:
        out = [
            c
            for (tid, _), c in self._connections.items()
            if tid == tenant_id
            and c.owner_user_id == owner_user_id
            and c.workspace_id == workspace_id
            and c.deleted_at is None
            and c.status != "revoked"
        ]
        out.sort(key=lambda c: c.updated_at, reverse=True)
        return out

    def get_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredAiConnection | None:
        c = self._connections.get((tenant_id, connection_id))
        if (
            c is None
            or c.owner_user_id != owner_user_id
            or c.workspace_id != workspace_id
            or c.deleted_at is not None
            or c.status == "revoked"
        ):
            return None
        return c

    def save_connection(self, conn: StoredAiConnection) -> StoredAiConnection:
        self._connections[(conn.tenant_id, conn.id)] = conn
        return conn

    def revoke_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]:
        c = self._connections.get((tenant_id, connection_id))
        if (
            c is None
            or c.owner_user_id != owner_user_id
            or c.workspace_id != workspace_id
            or c.deleted_at is not None
            or c.status == "revoked"
        ):
            return False, 0
        c.status = "revoked"
        c.encrypted_secret = None
        c.secret_key_id = None
        c.deleted_at = now
        c.updated_at = now
        cancelled = self._cancel_jobs(tenant_id, owner_user_id, connection_id)
        return True, cancelled

    def get_connection_generation(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> int | None:
        c = self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id)
        return c.secret_generation if c is not None else None

    # --- Connection Models ---

    def list_connection_models(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> list[tuple[ModelMetadataRecord, list[str] | None]]:
        if self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id) is None:
            return []
        bucket = self._models.get((tenant_id, connection_id), {})
        return list(bucket.values())

    def upsert_connection_models(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        records: Sequence[ModelMetadataRecord],
        sync_generation: int,
    ) -> None:
        del owner_user_id, sync_generation
        existing = self._models.get((tenant_id, connection_id), {})
        updated: dict[str, tuple[ModelMetadataRecord, list[str] | None]] = {}
        for rec in records:
            prev_pair = existing.get(rec.model_id)
            cloned = copy.deepcopy(rec)
            allowed_purposes_ov: list[str] | None = None
            if prev_pair is not None:
                prev_rec, prev_purposes = prev_pair
                if prev_rec.manual_overrides:
                    cloned.apply_manual_overrides(prev_rec.manual_overrides)
                allowed_purposes_ov = list(prev_purposes) if prev_purposes is not None else None
            updated[rec.model_id] = (cloned, allowed_purposes_ov)
        self._models[(tenant_id, connection_id)] = updated

    def get_connection_model(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, model_id: str
    ) -> tuple[ModelMetadataRecord, list[str] | None] | None:
        if self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id) is None:
            return None
        return self._models.get((tenant_id, connection_id), {}).get(model_id)

    def save_connection_model(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        record: ModelMetadataRecord,
        allowed_purposes_override: list[str] | None,
    ) -> None:
        del owner_user_id
        bucket = self._models.setdefault((tenant_id, connection_id), {})
        bucket[record.model_id] = (record, allowed_purposes_override)

    def get_sync_state(self, tenant_id: str, scope_key: str) -> dict[str, Any]:
        return dict(
            self._sync_state.get(
                (tenant_id, scope_key),
                {"status": "idle", "lastSyncAt": None, "lastErrorCode": None, "modelCount": 0},
            )
        )

    def set_sync_state(
        self,
        tenant_id: str,
        scope_key: str,
        connection_id: str | None,
        *,
        status: str,
        last_success_at: datetime | None,
        last_attempt_at: datetime | None,
        last_error_code: str | None,
        model_count: int,
    ) -> None:
        prev = self._sync_state.get((tenant_id, scope_key), {})
        self._sync_state[(tenant_id, scope_key)] = {
            "connectionId": connection_id,
            "status": status,
            "lastSyncAt": _iso(last_success_at) if last_success_at is not None else prev.get("lastSyncAt"),
            "lastAttemptAt": _iso(last_attempt_at),
            "lastErrorCode": last_error_code,
            "modelCount": model_count,
        }

    # --- Local Allowlist ---

    def list_allowlist(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAllowlistRule]:
        return [
            r
            for (tid, _), r in self._allowlist.items()
            if tid == tenant_id
            and r.owner_user_id == owner_user_id
            and r.workspace_id == workspace_id
            and r.revoked_at is None
        ]

    def create_allowlist_rule(self, rule: StoredAllowlistRule) -> StoredAllowlistRule:
        self._allowlist[(rule.tenant_id, rule.id)] = rule
        return rule

    def delete_allowlist_rule(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, rule_id: str, now: datetime
    ) -> bool:
        rule = self._allowlist.get((tenant_id, rule_id))
        if (
            rule is None
            or rule.owner_user_id != owner_user_id
            or rule.workspace_id != workspace_id
            or rule.revoked_at is not None
        ):
            return False
        rule.revoked_at = now
        return True

    # --- Official CLI Connections & Tickets ---

    def create_import_ticket(self, ticket: StoredCliImportTicket) -> StoredCliImportTicket:
        self._cli_tickets[ticket.id] = ticket
        return ticket

    def get_import_ticket_any_owner(
        self, ticket_id: str, *, tenant_id: str | None = None
    ) -> StoredCliImportTicket | None:
        del tenant_id
        return self._cli_tickets.get(ticket_id)

    def mark_ticket_status(
        self,
        ticket_id: str,
        status: str,
        consumed_at: datetime | None = None,
        *,
        tenant_id: str | None = None,
    ) -> None:
        del tenant_id
        t = self._cli_tickets.get(ticket_id)
        if t is not None:
            t.status = status
            if consumed_at is not None:
                t.consumed_at = consumed_at

    def consume_ticket_and_save_cli_connection(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        ticket_id: str,
        now: datetime,
        conn: StoredCliConnection,
        expected_generation: int | None = None,
    ) -> StoredCliConnection:
        with self._lock:
            t = self._cli_tickets.get(ticket_id)
            if t is None:
                raise TicketConsumeError(404, "TICKET_NOT_FOUND")
            if t.tenant_id != tenant_id or t.owner_user_id != owner_user_id or t.workspace_id != workspace_id:
                raise TicketConsumeError(403, "TICKET_OWNER_MISMATCH")
            if t.status == "rejected":
                raise TicketConsumeError(409, "TICKET_REJECTED")
            if t.status == "consumed":
                raise TicketConsumeError(409, "TICKET_ALREADY_USED")
            if t.status == "expired" or now > t.expires_at:
                t.status = "expired"
                raise TicketConsumeError(410, "TICKET_EXPIRED")
            if t.status != "issued":
                raise TicketConsumeError(409, "TICKET_INVALID_STATE")
            if expected_generation is not None:
                existing = self._cli_connections.get((conn.tenant_id, conn.id))
                if (
                    existing is None
                    or existing.owner_user_id != owner_user_id
                    or existing.workspace_id != workspace_id
                    or existing.secret_generation != expected_generation
                ):
                    raise TicketConsumeError(409, "GENERATION_MISMATCH")
            t.status = "consumed"
            t.consumed_at = now
            self._cli_connections[(conn.tenant_id, conn.id)] = conn
            return conn

    def list_cli_connections(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredCliConnection]:
        out = [
            c
            for (tid, _), c in self._cli_connections.items()
            if tid == tenant_id
            and c.owner_user_id == owner_user_id
            and c.workspace_id == workspace_id
            and c.deleted_at is None
            and c.status != "revoked"
        ]
        out.sort(key=lambda c: c.updated_at, reverse=True)
        return out

    def get_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredCliConnection | None:
        c = self._cli_connections.get((tenant_id, connection_id))
        if c is None or c.owner_user_id != owner_user_id or c.workspace_id != workspace_id or c.deleted_at is not None:
            return None
        return c

    def save_cli_connection(self, conn: StoredCliConnection) -> StoredCliConnection:
        self._cli_connections[(conn.tenant_id, conn.id)] = conn
        return conn

    def revoke_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]:
        c = self._cli_connections.get((tenant_id, connection_id))
        if (
            c is None
            or c.owner_user_id != owner_user_id
            or c.workspace_id != workspace_id
            or c.deleted_at is not None
            or c.status == "revoked"
        ):
            return False, 0
        c.status = "revoked"
        c.encrypted_secret = None
        c.secret_key_id = None
        c.deleted_at = now
        c.updated_at = now
        cancelled = self._cancel_jobs(tenant_id, owner_user_id, connection_id)
        return True, cancelled

    # --- Model selector projection ---

    def list_models_for_selector(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for conn in self.list_connections(tenant_id, owner_user_id, workspace_id):
            selectable = conn.status not in ("invalid_key", "permission_denied", "revoked")
            ext_recipient = _is_external_recipient(conn.provider_id)
            synced = self.list_connection_models(tenant_id, owner_user_id, workspace_id, conn.id)
            if synced:
                for rec, _ in synced:
                    entries.append(
                        {
                            "model": rec.model_id,
                            "displayName": rec.display_name,
                            "providerId": conn.provider_id,
                            "connectionId": conn.id,
                            "executionTarget": conn.route_kind,
                            "normalChatFallback": True,
                            "enabled": selectable,
                            "selectable": selectable and rec.availability != "unavailable",
                            "status": conn.status.upper(),
                            "capabilities": dict(rec.capabilities),
                            "pricing": _pricing_to_dict(rec.pricing),
                            "externalRecipient": ext_recipient,
                        }
                    )
            elif conn.default_model:
                entries.append(
                    {
                        "model": conn.default_model,
                        "displayName": f"{conn.display_name} ({conn.default_model})",
                        "providerId": conn.provider_id,
                        "connectionId": conn.id,
                        "executionTarget": conn.route_kind,
                        "normalChatFallback": True,
                        "enabled": selectable,
                        "selectable": selectable,
                        "status": conn.status.upper(),
                        "capabilities": None,
                        "externalRecipient": ext_recipient,
                    }
                )
        for cli_conn in self.list_cli_connections(tenant_id, owner_user_id, workspace_id):
            entries.append(
                {
                    "model": f"{cli_conn.cli_kind}:{cli_conn.id}",
                    "displayName": cli_conn.server_label,
                    "providerId": cli_conn.cli_kind,
                    "connectionId": cli_conn.id,
                    "executionTarget": cli_conn.cli_kind,
                    "normalChatFallback": False,
                    "dedicatedTaskDelegation": True,
                    "enabled": cli_conn.status == "connected",
                    "selectable": cli_conn.status == "connected",
                    "status": cli_conn.status.upper(),
                    "capabilities": None,
                    "externalRecipient": True,
                }
            )
        return entries


class PostgresAiConnectionStore:
    """PostgreSQL store backed by `0002_ai_connections.up.sql` with RLS tenant scoping."""

    def __init__(self, get_db: Callable[[], Database]) -> None:
        self._get_db = get_db

    @staticmethod
    def _row_to_connection(row: Mapping[str, Any]) -> StoredAiConnection:
        raw_enc = row["encrypted_secret"]
        enc_bytes = bytes(raw_enc) if raw_enc is not None else None
        return StoredAiConnection(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            display_name=str(row["display_name"]),
            provider_id=str(row["provider_id"]),
            route_kind=str(row["route_kind"]),
            storage_target=str(row["storage_target"]),
            normalized_endpoint=str(row["normalized_endpoint"]) if row["normalized_endpoint"] is not None else None,
            auth_mode=str(row["auth_mode"]),
            encrypted_secret=enc_bytes,
            secret_key_id=str(row["secret_key_id"]) if row["secret_key_id"] is not None else None,
            secret_generation=int(row["secret_generation"]),
            default_model=str(row["default_model"]) if row["default_model"] is not None else None,
            allowed_purposes=list(row["allowed_purposes"] or ["chat"]),
            allow_autonomous=bool(row["allow_autonomous"]),
            allow_metered_fallback=bool(row["allow_metered_fallback"]),
            status=str(row["status"]),
            last_verified_at=row["last_verified_at"],
            last_error_code=str(row["last_error_code"]) if row["last_error_code"] is not None else None,
            schema_revision=int(row["schema_revision"]),
            config_json=dict(row["config_json"] or {}),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            deleted_at=row["deleted_at"],
        )

    def create_connection(self, conn: StoredAiConnection) -> StoredAiConnection:
        with self._get_db().tx(tenant=conn.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.ai_connections (
                    id, tenant_id, owner_user_id, workspace_id, display_name, provider_id, route_kind,
                    storage_target, normalized_endpoint, auth_mode, encrypted_secret, secret_key_id,
                    secret_generation, default_model, allowed_purposes, allow_autonomous,
                    allow_metered_fallback, status, last_verified_at, last_error_code, schema_revision,
                    config_json, created_at, updated_at, deleted_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s::jsonb, %s,
                    %s, %s, %s, %s, %s,
                    %s::jsonb, %s, %s, %s
                )
                """,
                (
                    conn.id,
                    conn.tenant_id,
                    conn.owner_user_id,
                    conn.workspace_id,
                    conn.display_name,
                    conn.provider_id,
                    conn.route_kind,
                    conn.storage_target,
                    conn.normalized_endpoint,
                    conn.auth_mode,
                    conn.encrypted_secret,
                    conn.secret_key_id,
                    conn.secret_generation,
                    conn.default_model,
                    json.dumps(conn.allowed_purposes),
                    conn.allow_autonomous,
                    conn.allow_metered_fallback,
                    conn.status,
                    conn.last_verified_at,
                    conn.last_error_code,
                    conn.schema_revision,
                    json.dumps(conn.config_json),
                    conn.created_at,
                    conn.updated_at,
                    conn.deleted_at,
                ),
            )
        return conn

    def list_connections(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAiConnection]:
        db = self._get_db()
        if db is None:
            return []
        with db.tx(tenant=tenant_id) as c:
            rows = c.execute(
                """
                SELECT * FROM agent.ai_connections
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND deleted_at IS NULL AND status <> 'revoked'
                ORDER BY updated_at DESC
                """,
                (tenant_id, owner_user_id, workspace_id),
            ).fetchall()
        return [self._row_to_connection(r) for r in rows]

    def get_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredAiConnection | None:
        with self._get_db().tx(tenant=tenant_id) as c:
            row = c.execute(
                """
                SELECT * FROM agent.ai_connections
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s
                  AND deleted_at IS NULL AND status <> 'revoked'
                """,
                (tenant_id, owner_user_id, workspace_id, connection_id),
            ).fetchone()
        return self._row_to_connection(row) if row is not None else None

    def save_connection(self, conn: StoredAiConnection) -> StoredAiConnection:
        with self._get_db().tx(tenant=conn.tenant_id) as c:
            c.execute(
                """
                UPDATE agent.ai_connections
                SET display_name=%s, normalized_endpoint=%s, encrypted_secret=%s, secret_key_id=%s,
                    secret_generation=%s, default_model=%s, allowed_purposes=%s::jsonb,
                    allow_autonomous=%s, allow_metered_fallback=%s, status=%s, last_verified_at=%s,
                    last_error_code=%s, config_json=%s::jsonb, updated_at=%s, deleted_at=%s
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s
                """,
                (
                    conn.display_name,
                    conn.normalized_endpoint,
                    conn.encrypted_secret,
                    conn.secret_key_id,
                    conn.secret_generation,
                    conn.default_model,
                    json.dumps(conn.allowed_purposes),
                    conn.allow_autonomous,
                    conn.allow_metered_fallback,
                    conn.status,
                    conn.last_verified_at,
                    conn.last_error_code,
                    json.dumps(conn.config_json),
                    conn.updated_at,
                    conn.deleted_at,
                    conn.tenant_id,
                    conn.owner_user_id,
                    conn.workspace_id,
                    conn.id,
                ),
            )
        return conn

    def revoke_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]:
        with self._get_db().tx(tenant=tenant_id) as c:
            cur = c.execute(
                """
                UPDATE agent.ai_connections
                SET status='revoked', encrypted_secret=NULL, secret_key_id=NULL, deleted_at=%s, updated_at=%s
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s
                  AND deleted_at IS NULL AND status <> 'revoked'
                """,
                (now, now, tenant_id, owner_user_id, workspace_id, connection_id),
            )
            return bool(cur.rowcount and cur.rowcount > 0), 0

    def get_connection_generation(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> int | None:
        conn = self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id)
        return conn.secret_generation if conn is not None else None

    @staticmethod
    def _row_to_model(row: Mapping[str, Any]) -> tuple[ModelMetadataRecord, list[str] | None]:
        limits = dict(row["limits_json"] or {})
        overrides = dict(row["manual_overrides_json"] or {})
        purposes_ov = overrides.pop("allowedPurposes", None)
        raw_base = row.get("base_snapshot_json")
        base_snap: dict[str, Any] = dict(raw_base) if isinstance(raw_base, Mapping) and raw_base else {}
        base_display_name = str(base_snap.get("display_name") or row["display_name"])
        base_caps = (
            dict(base_snap["capabilities"])
            if isinstance(base_snap.get("capabilities"), Mapping)
            else dict(row["capabilities_json"] or {})
        )
        base_max_ctx = base_snap.get("max_context_tokens", limits.get("max_context_tokens"))
        base_max_out = base_snap.get("max_output_tokens", limits.get("max_output_tokens"))
        rec = ModelMetadataRecord(
            provider_id=str(row["provider_id"]),
            model_id=str(row["model_id"]),
            version_id=str(row["version_id"] or "")[:128],
            display_name=base_display_name,
            source=str(row["source"]),
            observed_at=row["observed_at"].isoformat()
            if isinstance(row["observed_at"], datetime)
            else str(row["observed_at"]),
            availability=row["availability"],
            is_new=bool(row["is_new"]),
            changed=bool(row["changed"]),
            deprecated=bool(row["deprecated"]),
            deprecation_date=row["deprecation_date"],
            replacement_model=row["replacement_model"],
            capabilities=base_caps,
            max_context_tokens=base_max_ctx,
            max_output_tokens=base_max_out,
            pricing=_pricing_from_dict(row["pricing_json"]),
            conflicts=list(row["conflicts_json"] or []),
            _base_snapshot=base_snap,
        )
        if overrides:
            rec.apply_manual_overrides(overrides)
        return rec, list(purposes_ov) if isinstance(purposes_ov, list) else None

    def list_connection_models(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> list[tuple[ModelMetadataRecord, list[str] | None]]:
        if self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id) is None:
            return []
        with self._get_db().tx(tenant=tenant_id) as c:
            rows = c.execute(
                """
                SELECT * FROM agent.ai_connection_models
                WHERE tenant_id=%s AND owner_user_id=%s AND connection_id=%s
                ORDER BY model_id ASC
                """,
                (tenant_id, owner_user_id, connection_id),
            ).fetchall()
        return [self._row_to_model(r) for r in rows]

    def upsert_connection_models(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        records: Sequence[ModelMetadataRecord],
        sync_generation: int,
    ) -> None:
        now = datetime.now(UTC)
        with self._get_db().tx(tenant=tenant_id) as c:
            for rec in records:
                ver_id = str(rec.version_id or "")[:128]
                limits = {
                    "max_context_tokens": rec.max_context_tokens,
                    "max_output_tokens": rec.max_output_tokens,
                }
                base_snap = (
                    dict(rec._base_snapshot)
                    if rec._base_snapshot
                    else {
                        "display_name": rec.display_name,
                        "capabilities": dict(rec.capabilities),
                        "max_context_tokens": rec.max_context_tokens,
                        "max_output_tokens": rec.max_output_tokens,
                    }
                )
                c.execute(
                    """
                    INSERT INTO agent.ai_connection_models (
                        tenant_id, connection_id, owner_user_id, provider_id, model_id, version_id,
                        display_name, source, observed_at, availability, is_new, changed, deprecated,
                        deprecation_date, replacement_model, capabilities_json, limits_json,
                        pricing_json, pricing_generation, manual_overrides_json, base_snapshot_json,
                        conflicts_json, sync_generation, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s::jsonb, %s::jsonb,
                        %s::jsonb, %s, %s::jsonb, %s::jsonb,
                        %s::jsonb, %s, %s
                    )
                    ON CONFLICT (tenant_id, connection_id, model_id, version_id) DO UPDATE SET
                        display_name=EXCLUDED.display_name,
                        source=EXCLUDED.source,
                        observed_at=EXCLUDED.observed_at,
                        availability=EXCLUDED.availability,
                        is_new=EXCLUDED.is_new,
                        changed=EXCLUDED.changed,
                        deprecated=EXCLUDED.deprecated,
                        deprecation_date=EXCLUDED.deprecation_date,
                        replacement_model=EXCLUDED.replacement_model,
                        capabilities_json=EXCLUDED.capabilities_json,
                        limits_json=EXCLUDED.limits_json,
                        pricing_json=EXCLUDED.pricing_json,
                        pricing_generation=EXCLUDED.pricing_generation,
                        base_snapshot_json=EXCLUDED.base_snapshot_json,
                        conflicts_json=EXCLUDED.conflicts_json,
                        sync_generation=EXCLUDED.sync_generation,
                        updated_at=EXCLUDED.updated_at
                    """,
                    (
                        tenant_id,
                        connection_id,
                        owner_user_id,
                        rec.provider_id,
                        rec.model_id,
                        ver_id,
                        rec.display_name,
                        rec.source,
                        rec.observed_at,
                        rec.availability,
                        rec.is_new,
                        rec.changed,
                        rec.deprecated,
                        rec.deprecation_date,
                        rec.replacement_model,
                        json.dumps(rec.capabilities),
                        json.dumps(limits),
                        json.dumps(_pricing_to_dict(rec.pricing) or {}),
                        rec.pricing.pricing_generation if rec.pricing is not None else 1,
                        json.dumps(rec.manual_overrides),
                        json.dumps(base_snap),
                        json.dumps(rec.conflicts),
                        sync_generation,
                        now,
                    ),
                )

    def get_connection_model(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, model_id: str
    ) -> tuple[ModelMetadataRecord, list[str] | None] | None:
        if self.get_connection(tenant_id, owner_user_id, workspace_id, connection_id) is None:
            return None
        with self._get_db().tx(tenant=tenant_id) as c:
            row = c.execute(
                """
                SELECT * FROM agent.ai_connection_models
                WHERE tenant_id=%s AND owner_user_id=%s AND connection_id=%s AND model_id=%s
                LIMIT 1
                """,
                (tenant_id, owner_user_id, connection_id, model_id),
            ).fetchone()
        return self._row_to_model(row) if row is not None else None

    def save_connection_model(
        self,
        tenant_id: str,
        owner_user_id: str,
        connection_id: str,
        record: ModelMetadataRecord,
        allowed_purposes_override: list[str] | None,
    ) -> None:
        overrides = dict(record.manual_overrides)
        if allowed_purposes_override is not None:
            overrides["allowedPurposes"] = list(allowed_purposes_override)
        limits = {
            "max_context_tokens": record.max_context_tokens,
            "max_output_tokens": record.max_output_tokens,
        }
        ver_id = str(record.version_id or "")[:128]
        with self._get_db().tx(tenant=tenant_id) as c:
            c.execute(
                """
                UPDATE agent.ai_connection_models
                SET display_name=%s, capabilities_json=%s::jsonb, limits_json=%s::jsonb,
                    manual_overrides_json=%s::jsonb, updated_at=%s
                WHERE tenant_id=%s AND owner_user_id=%s AND connection_id=%s AND model_id=%s AND version_id=%s
                """,
                (
                    record.display_name,
                    json.dumps(record.capabilities),
                    json.dumps(limits),
                    json.dumps(overrides),
                    datetime.now(UTC),
                    tenant_id,
                    owner_user_id,
                    connection_id,
                    record.model_id,
                    ver_id,
                ),
            )

    def get_sync_state(self, tenant_id: str, scope_key: str) -> dict[str, Any]:
        with self._get_db().tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.ai_catalog_sync_state WHERE tenant_id=%s AND scope_key=%s",
                (tenant_id, scope_key),
            ).fetchone()
        if row is None:
            return {"status": "idle", "lastSyncAt": None, "lastErrorCode": None, "modelCount": 0}
        return {
            "status": str(row["status"]),
            "lastSyncAt": _iso(row["last_success_at"]),
            "lastErrorCode": row["last_error_code"],
            "modelCount": int(row["model_count"]),
        }

    def set_sync_state(
        self,
        tenant_id: str,
        scope_key: str,
        connection_id: str | None,
        *,
        status: str,
        last_success_at: datetime | None,
        last_attempt_at: datetime | None,
        last_error_code: str | None,
        model_count: int,
    ) -> None:
        now = datetime.now(UTC)
        with self._get_db().tx(tenant=tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.ai_catalog_sync_state (
                    tenant_id, scope_key, connection_id, status, last_success_at,
                    last_attempt_at, last_error_code, model_count, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, scope_key) DO UPDATE SET
                    status=EXCLUDED.status,
                    last_success_at=COALESCE(EXCLUDED.last_success_at, agent.ai_catalog_sync_state.last_success_at),
                    last_attempt_at=EXCLUDED.last_attempt_at,
                    last_error_code=EXCLUDED.last_error_code,
                    model_count=EXCLUDED.model_count,
                    updated_at=EXCLUDED.updated_at
                """,
                (
                    tenant_id,
                    scope_key,
                    connection_id,
                    status,
                    last_success_at,
                    last_attempt_at,
                    last_error_code,
                    model_count,
                    now,
                ),
            )

    def list_allowlist(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredAllowlistRule]:
        with self._get_db().tx(tenant=tenant_id) as c:
            rows = c.execute(
                """
                SELECT * FROM agent.ai_local_host_allowlist
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND revoked_at IS NULL
                ORDER BY approved_at DESC
                """,
                (tenant_id, owner_user_id, workspace_id),
            ).fetchall()
        return [
            StoredAllowlistRule(
                id=str(r["id"]),
                tenant_id=str(r["tenant_id"]),
                owner_user_id=str(r["owner_user_id"]),
                workspace_id=str(r["workspace_id"]),
                scheme=str(r["scheme"]),
                host=str(r["host"]),
                port=int(r["port"]),
                path_prefix=str(r["path_prefix"]),
                allow_unauthenticated_http=bool(r["allow_unauthenticated_http"]),
                approved_at=r["approved_at"],
                revoked_at=r["revoked_at"],
            )
            for r in rows
        ]

    def create_allowlist_rule(self, rule: StoredAllowlistRule) -> StoredAllowlistRule:
        with self._get_db().tx(tenant=rule.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.ai_local_host_allowlist (
                    id, tenant_id, owner_user_id, workspace_id, scheme, host, port,
                    path_prefix, allow_unauthenticated_http, approved_at, revoked_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    rule.id,
                    rule.tenant_id,
                    rule.owner_user_id,
                    rule.workspace_id,
                    rule.scheme,
                    rule.host,
                    rule.port,
                    rule.path_prefix,
                    rule.allow_unauthenticated_http,
                    rule.approved_at,
                    rule.revoked_at,
                ),
            )
        return rule

    def delete_allowlist_rule(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, rule_id: str, now: datetime
    ) -> bool:
        with self._get_db().tx(tenant=tenant_id) as c:
            cur = c.execute(
                """
                UPDATE agent.ai_local_host_allowlist
                SET revoked_at=%s
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s AND revoked_at IS NULL
                """,
                (now, tenant_id, owner_user_id, workspace_id, rule_id),
            )
            return bool(cur.rowcount and cur.rowcount > 0)

    def create_import_ticket(self, ticket: StoredCliImportTicket) -> StoredCliImportTicket:
        with self._get_db().tx(tenant=ticket.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.ai_cli_import_tickets (
                    id, tenant_id, owner_user_id, workspace_id, cli_kind, device_id, server_id,
                    server_label, purpose, target_connection_id, target_generation, status,
                    expires_at, consumed_at, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    ticket.id,
                    ticket.tenant_id,
                    ticket.owner_user_id,
                    ticket.workspace_id,
                    ticket.cli_kind,
                    ticket.device_id,
                    ticket.server_id,
                    ticket.server_label,
                    ticket.purpose,
                    ticket.target_connection_id,
                    ticket.target_generation,
                    ticket.status,
                    ticket.expires_at,
                    ticket.consumed_at,
                    ticket.created_at,
                ),
            )
        return ticket

    def get_import_ticket_any_owner(
        self, ticket_id: str, *, tenant_id: str | None = None
    ) -> StoredCliImportTicket | None:
        if not tenant_id:
            return None
        with self._get_db().tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.ai_cli_import_tickets WHERE tenant_id=%s AND id=%s",
                (tenant_id, ticket_id),
            ).fetchone()
        if row is None:
            return None
        return StoredCliImportTicket(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            cli_kind=str(row["cli_kind"]),
            device_id=str(row["device_id"]),
            server_id=str(row["server_id"]),
            server_label=str(row["server_label"]),
            purpose=str(row["purpose"]),
            target_connection_id=str(row["target_connection_id"]) if row["target_connection_id"] is not None else None,
            target_generation=int(row["target_generation"]),
            status=str(row["status"]),
            expires_at=row["expires_at"],
            consumed_at=row["consumed_at"],
            created_at=row["created_at"],
        )

    def mark_ticket_status(
        self,
        ticket_id: str,
        status: str,
        consumed_at: datetime | None = None,
        *,
        tenant_id: str | None = None,
    ) -> None:
        if not tenant_id:
            return
        with self._get_db().tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.ai_cli_import_tickets SET status=%s, consumed_at=COALESCE(%s, consumed_at) "
                "WHERE tenant_id=%s AND id=%s",
                (status, consumed_at, tenant_id, ticket_id),
            )

    def consume_ticket_and_save_cli_connection(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        ticket_id: str,
        now: datetime,
        conn: StoredCliConnection,
        expected_generation: int | None = None,
    ) -> StoredCliConnection:
        with self._get_db().tx(tenant=tenant_id) as c:
            updated = c.execute(
                """
                UPDATE agent.ai_cli_import_tickets
                SET status='consumed', consumed_at=%s
                WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s
                  AND status='issued' AND expires_at >= %s
                RETURNING id
                """,
                (now, tenant_id, ticket_id, owner_user_id, workspace_id, now),
            ).fetchone()
            if updated is None:
                cur_row = c.execute(
                    "SELECT status, expires_at FROM agent.ai_cli_import_tickets WHERE tenant_id=%s AND id=%s",
                    (tenant_id, ticket_id),
                ).fetchone()
                if cur_row is None:
                    raise TicketConsumeError(404, "TICKET_NOT_FOUND")
                cur_status = str(cur_row["status"])
                if cur_status == "rejected":
                    raise TicketConsumeError(409, "TICKET_REJECTED")
                if cur_status == "consumed":
                    raise TicketConsumeError(409, "TICKET_ALREADY_USED")
                if cur_status == "expired" or now > cur_row["expires_at"]:
                    raise TicketConsumeError(410, "TICKET_EXPIRED")
                raise TicketConsumeError(409, "TICKET_ALREADY_USED")

            if expected_generation is not None:
                cas_row = c.execute(
                    """
                    UPDATE agent.ai_cli_connections
                    SET server_label=%s,
                        status=%s,
                        encrypted_secret=%s,
                        secret_key_id=%s,
                        secret_generation=%s,
                        quota_remaining_json=%s::jsonb,
                        quota_observed_at=%s,
                        last_verified_at=%s,
                        last_error_code=%s,
                        updated_at=%s,
                        deleted_at=%s
                    WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s AND secret_generation=%s
                    RETURNING id
                    """,
                    (
                        conn.server_label,
                        conn.status,
                        conn.encrypted_secret,
                        conn.secret_key_id,
                        conn.secret_generation,
                        json.dumps(conn.quota_remaining) if conn.quota_remaining is not None else None,
                        conn.quota_observed_at,
                        conn.last_verified_at,
                        conn.last_error_code,
                        conn.updated_at,
                        conn.deleted_at,
                        conn.tenant_id,
                        conn.id,
                        conn.owner_user_id,
                        conn.workspace_id,
                        expected_generation,
                    ),
                ).fetchone()
                if cas_row is None:
                    raise TicketConsumeError(409, "GENERATION_MISMATCH")
            else:
                c.execute(
                    """
                    INSERT INTO agent.ai_cli_connections (
                        id, tenant_id, owner_user_id, workspace_id, cli_kind, server_label, status,
                        encrypted_secret, secret_key_id, secret_generation, quota_remaining_json,
                        quota_observed_at, last_verified_at, last_error_code, created_at, updated_at, deleted_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s::jsonb,
                        %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        conn.id,
                        conn.tenant_id,
                        conn.owner_user_id,
                        conn.workspace_id,
                        conn.cli_kind,
                        conn.server_label,
                        conn.status,
                        conn.encrypted_secret,
                        conn.secret_key_id,
                        conn.secret_generation,
                        json.dumps(conn.quota_remaining) if conn.quota_remaining is not None else None,
                        conn.quota_observed_at,
                        conn.last_verified_at,
                        conn.last_error_code,
                        conn.created_at,
                        conn.updated_at,
                        conn.deleted_at,
                    ),
                )
        return conn

    @staticmethod
    def _row_to_cli_conn(row: Mapping[str, Any]) -> StoredCliConnection:
        raw_enc = row["encrypted_secret"]
        return StoredCliConnection(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            cli_kind=str(row["cli_kind"]),
            server_label=str(row["server_label"]),
            status=str(row["status"]),
            encrypted_secret=bytes(raw_enc) if raw_enc is not None else None,
            secret_key_id=str(row["secret_key_id"]) if row["secret_key_id"] is not None else None,
            secret_generation=int(row["secret_generation"]),
            quota_remaining=row["quota_remaining_json"],
            quota_observed_at=row["quota_observed_at"],
            last_verified_at=row["last_verified_at"],
            last_error_code=str(row["last_error_code"]) if row["last_error_code"] is not None else None,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            deleted_at=row["deleted_at"],
        )

    def list_cli_connections(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[StoredCliConnection]:
        db = self._get_db()
        if db is None:
            return []
        with db.tx(tenant=tenant_id) as c:
            rows = c.execute(
                """
                SELECT * FROM agent.ai_cli_connections
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s
                  AND deleted_at IS NULL AND status <> 'revoked'
                ORDER BY updated_at DESC
                """,
                (tenant_id, owner_user_id, workspace_id),
            ).fetchall()
        return [self._row_to_cli_conn(r) for r in rows]

    def get_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str
    ) -> StoredCliConnection | None:
        with self._get_db().tx(tenant=tenant_id) as c:
            row = c.execute(
                """
                SELECT * FROM agent.ai_cli_connections
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s AND deleted_at IS NULL
                """,
                (tenant_id, owner_user_id, workspace_id, connection_id),
            ).fetchone()
        return self._row_to_cli_conn(row) if row is not None else None

    def save_cli_connection(self, conn: StoredCliConnection) -> StoredCliConnection:
        with self._get_db().tx(tenant=conn.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.ai_cli_connections (
                    id, tenant_id, owner_user_id, workspace_id, cli_kind, server_label, status,
                    encrypted_secret, secret_key_id, secret_generation, quota_remaining_json,
                    quota_observed_at, last_verified_at, last_error_code, created_at, updated_at, deleted_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s::jsonb,
                    %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (tenant_id, id) DO UPDATE SET
                    server_label=EXCLUDED.server_label,
                    status=EXCLUDED.status,
                    encrypted_secret=EXCLUDED.encrypted_secret,
                    secret_key_id=EXCLUDED.secret_key_id,
                    secret_generation=EXCLUDED.secret_generation,
                    quota_remaining_json=EXCLUDED.quota_remaining_json,
                    quota_observed_at=EXCLUDED.quota_observed_at,
                    last_verified_at=EXCLUDED.last_verified_at,
                    last_error_code=EXCLUDED.last_error_code,
                    updated_at=EXCLUDED.updated_at,
                    deleted_at=EXCLUDED.deleted_at
                """,
                (
                    conn.id,
                    conn.tenant_id,
                    conn.owner_user_id,
                    conn.workspace_id,
                    conn.cli_kind,
                    conn.server_label,
                    conn.status,
                    conn.encrypted_secret,
                    conn.secret_key_id,
                    conn.secret_generation,
                    json.dumps(conn.quota_remaining) if conn.quota_remaining is not None else None,
                    conn.quota_observed_at,
                    conn.last_verified_at,
                    conn.last_error_code,
                    conn.created_at,
                    conn.updated_at,
                    conn.deleted_at,
                ),
            )
        return conn

    def revoke_cli_connection(
        self, tenant_id: str, owner_user_id: str, workspace_id: str, connection_id: str, now: datetime
    ) -> tuple[bool, int]:
        with self._get_db().tx(tenant=tenant_id) as c:
            cur = c.execute(
                """
                UPDATE agent.ai_cli_connections
                SET status='revoked', encrypted_secret=NULL, secret_key_id=NULL, deleted_at=%s, updated_at=%s
                WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s
                  AND deleted_at IS NULL AND status <> 'revoked'
                """,
                (now, now, tenant_id, owner_user_id, workspace_id, connection_id),
            )
            return bool(cur.rowcount and cur.rowcount > 0), 0

    def list_models_for_selector(self, tenant_id: str, owner_user_id: str, workspace_id: str) -> list[dict[str, Any]]:
        if self._get_db() is None:
            return []
        entries: list[dict[str, Any]] = []
        for conn in self.list_connections(tenant_id, owner_user_id, workspace_id):
            selectable = conn.status not in ("invalid_key", "permission_denied", "revoked")
            ext_recipient = _is_external_recipient(conn.provider_id)
            synced = self.list_connection_models(tenant_id, owner_user_id, workspace_id, conn.id)
            if synced:
                for rec, _ in synced:
                    entries.append(
                        {
                            "model": rec.model_id,
                            "displayName": rec.display_name,
                            "providerId": conn.provider_id,
                            "connectionId": conn.id,
                            "executionTarget": conn.route_kind,
                            "normalChatFallback": True,
                            "enabled": selectable,
                            "selectable": selectable and rec.availability != "unavailable",
                            "status": conn.status.upper(),
                            "capabilities": dict(rec.capabilities),
                            "pricing": _pricing_to_dict(rec.pricing),
                            "externalRecipient": ext_recipient,
                        }
                    )
            elif conn.default_model:
                entries.append(
                    {
                        "model": conn.default_model,
                        "displayName": f"{conn.display_name} ({conn.default_model})",
                        "providerId": conn.provider_id,
                        "connectionId": conn.id,
                        "executionTarget": conn.route_kind,
                        "normalChatFallback": True,
                        "enabled": selectable,
                        "selectable": selectable,
                        "status": conn.status.upper(),
                        "capabilities": None,
                        "externalRecipient": ext_recipient,
                    }
                )
        for cli_conn in self.list_cli_connections(tenant_id, owner_user_id, workspace_id):
            entries.append(
                {
                    "model": f"{cli_conn.cli_kind}:{cli_conn.id}",
                    "displayName": cli_conn.server_label,
                    "providerId": cli_conn.cli_kind,
                    "connectionId": cli_conn.id,
                    "executionTarget": cli_conn.cli_kind,
                    "normalChatFallback": False,
                    "dedicatedTaskDelegation": True,
                    "enabled": cli_conn.status == "connected",
                    "selectable": cli_conn.status == "connected",
                    "status": cli_conn.status.upper(),
                    "capabilities": None,
                    "externalRecipient": True,
                }
            )
        return entries


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _validate_allowlist_rule_input(body: dict[str, Any]) -> tuple[str, str, int, str, bool]:
    scheme = str(body.get("scheme") or "").strip().lower()
    if scheme not in ("http", "https"):
        raise HTTPException(400, detail={"error": "INVALID_SCHEME", "message": "scheme must be 'http' or 'https'"})

    host = str(body.get("host") or "").strip().lower().strip("[]").rstrip(".")
    if not host or len(host) > 255 or any(ch.isspace() for ch in host):
        raise HTTPException(400, detail={"error": "INVALID_HOST", "message": "host must be a valid hostname or IP"})

    raw_port = body.get("port")
    if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
        raise HTTPException(400, detail={"error": "INVALID_PORT", "message": "port must be an integer in 1..65535"})

    # Always block cloud metadata hosts/IPs and internal management ports even on allowlist creation.
    if host in BLOCKED_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise HTTPException(400, detail={"error": "METADATA_BLOCKED", "message": "cloud metadata host is forbidden"})
    try:
        ip_obj = _unwrap_ip(host)
        if _is_metadata_ip(ip_obj):
            raise HTTPException(
                400, detail={"error": "METADATA_BLOCKED", "message": "cloud metadata or link-local IP is forbidden"}
            )
    except ValueError:
        pass

    if raw_port in BLOCKED_INTERNAL_PORTS:
        raise HTTPException(
            400, detail={"error": "FORBIDDEN_PORT", "message": f"internal management/RPC port {raw_port} is forbidden"}
        )

    path_prefix = str(body.get("pathPrefix") or "/").strip() or "/"
    low_pref = path_prefix.lower()
    if (
        not path_prefix.startswith("/")
        or len(path_prefix) > 256
        or ".." in path_prefix
        or "%2e" in low_pref
        or "\\" in path_prefix
        or "%5c" in low_pref
    ):
        raise HTTPException(400, detail={"error": "INVALID_PATH_PREFIX"})

    allow_http = body.get("allowUnauthenticatedHttp", False)
    if type(allow_http) is not bool:
        raise HTTPException(400, detail={"error": "INVALID_ALLOW_UNAUTHENTICATED_HTTP"})

    return scheme, host, raw_port, path_prefix, allow_http


def _default_bundled_models_for_connection(conn: StoredAiConnection, now_iso: str) -> list[ModelMetadataRecord]:
    out: list[ModelMetadataRecord] = []
    for item in (*BUNDLED_LITELLM_STATIC_MODELS, *BUNDLED_MODELS_DEV_SNAPSHOT):
        if str(item.get("provider_id")) == conn.provider_id:
            out.append(record_from_dict(item))
    if not out and conn.default_model:
        out.append(
            ModelMetadataRecord(
                provider_id=conn.provider_id,
                model_id=conn.default_model,
                version_id=conn.default_model[:128],
                display_name=conn.default_model,
                source="verified_connection",
                observed_at=now_iso,
                availability="unverified",
            )
        )
    return out


def _resolve_models_probe_target(
    conn: StoredAiConnection,
    *,
    registry: ProviderSchemaRegistry,
    allowlist_rules: Sequence[LocalAllowlistRule],
    dns_resolver: Callable[[str, int], list[str]] | None,
) -> tuple[str, set[str], bool, dict[str, str]] | None:
    try:
        defn = registry.get_provider(conn.provider_id)
    except Exception:
        defn = {}
    is_local = bool(defn.get("isLocal", False))

    if conn.route_kind == "openai_compatible" and conn.normalized_endpoint:
        norm = validate_openai_compat_endpoint(
            conn.normalized_endpoint,
            is_local=is_local,
            auth_mode=conn.auth_mode,
            allowlist=allowlist_rules,
            resolver=dns_resolver,
        )
        return norm.models_url, set(norm.resolved_ips), norm.is_local, {}

    if conn.route_kind == "native" and conn.provider_id == "openai":
        norm = validate_openai_compat_endpoint(
            "https://api.openai.com/v1",
            is_local=False,
            auth_mode=conn.auth_mode,
            allowlist=(),
            resolver=dns_resolver,
        )
        return norm.models_url, set(norm.resolved_ips), False, {}

    if conn.route_kind == "native" and conn.provider_id == "anthropic":
        norm = validate_openai_compat_endpoint(
            "https://api.anthropic.com/v1",
            is_local=False,
            auth_mode=conn.auth_mode,
            allowlist=(),
            resolver=dns_resolver,
        )
        return norm.models_url, set(norm.resolved_ips), False, {"anthropic-version": "2023-06-01"}

    return None


def _verify_httpx_connected_ip(resp: httpx.Response, *, is_local: bool, allowed_ips: set[str]) -> None:
    net_stream = resp.extensions.get("network_stream")
    if net_stream is not None and hasattr(net_stream, "get_extra_info"):
        peer = net_stream.get_extra_info("peername")
        if isinstance(peer, tuple) and peer and isinstance(peer[0], str):
            verify_connected_ip(peer[0], is_local=is_local, allowed_ips=allowed_ips)


async def _default_verify_connection(
    conn: StoredAiConnection,
    secret_plain: str | None,
    *,
    paid_test: bool = False,
    registry: ProviderSchemaRegistry,
    allowlist_rules: Sequence[LocalAllowlistRule],
    dns_resolver: Callable[[str, int], list[str]] | None,
) -> dict[str, Any]:
    del paid_test
    try:
        target = _resolve_models_probe_target(
            conn,
            registry=registry,
            allowlist_rules=allowlist_rules,
            dns_resolver=dns_resolver,
        )
    except SSRFGuardError as exc:
        return {"status": "offline", "errorCode": exc.code}
    if target is None:
        return {"status": "unverified", "errorCode": None}

    models_url, allowed_ips, is_local, extra_headers = target
    headers: dict[str, str] = {"Accept": "application/json", **extra_headers}
    if secret_plain:
        if conn.provider_id == "anthropic":
            headers["x-api-key"] = secret_plain
        else:
            headers["Authorization"] = f"Bearer {secret_plain}"

    try:
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=10.0) as client:
            resp = await client.get(models_url, headers=headers)
            _verify_httpx_connected_ip(resp, is_local=is_local, allowed_ips=allowed_ips)
    except SSRFGuardError as exc:
        return {"status": "offline", "errorCode": exc.code}
    except (httpx.HTTPError, OSError):
        return {"status": "offline", "errorCode": "NETWORK_UNREACHABLE"}

    if 200 <= resp.status_code < 300:
        return {"status": "connected", "errorCode": None}
    if resp.status_code == 401:
        return {"status": "invalid_key", "errorCode": "HTTP_401"}
    if resp.status_code == 403:
        return {"status": "permission_denied", "errorCode": "HTTP_403"}
    if resp.status_code == 429:
        return {"status": "quota_exhausted", "errorCode": "HTTP_429"}
    if 300 <= resp.status_code < 400:
        return {"status": "offline", "errorCode": "REDIRECT_BLOCKED"}
    if resp.status_code == 404:
        return {"status": "unverified", "errorCode": "MODELS_ENDPOINT_UNSUPPORTED"}
    return {"status": "offline", "errorCode": f"HTTP_{resp.status_code}"}


async def _default_fetch_models(
    conn: StoredAiConnection,
    secret_plain: str | None,
    *,
    now_iso: str,
    registry: ProviderSchemaRegistry,
    allowlist_rules: Sequence[LocalAllowlistRule],
    dns_resolver: Callable[[str, int], list[str]] | None,
) -> list[ModelMetadataRecord]:
    try:
        target = _resolve_models_probe_target(
            conn,
            registry=registry,
            allowlist_rules=allowlist_rules,
            dns_resolver=dns_resolver,
        )
    except SSRFGuardError:
        return _default_bundled_models_for_connection(conn, now_iso)
    if target is None:
        return _default_bundled_models_for_connection(conn, now_iso)

    models_url, allowed_ips, is_local, extra_headers = target
    headers: dict[str, str] = {"Accept": "application/json", **extra_headers}
    if secret_plain:
        if conn.provider_id == "anthropic":
            headers["x-api-key"] = secret_plain
        else:
            headers["Authorization"] = f"Bearer {secret_plain}"

    try:
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=10.0) as client:
            resp = await client.get(models_url, headers=headers)
            _verify_httpx_connected_ip(resp, is_local=is_local, allowed_ips=allowed_ips)
        if not (200 <= resp.status_code < 300):
            return _default_bundled_models_for_connection(conn, now_iso)
        payload = resp.json()
    except (SSRFGuardError, httpx.HTTPError, OSError, ValueError):
        return _default_bundled_models_for_connection(conn, now_iso)

    raw_items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(raw_items, list):
        raw_items = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(raw_items, list):
        return _default_bundled_models_for_connection(conn, now_iso)

    records: list[ModelMetadataRecord] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        mid = str(item.get("id") or item.get("name") or "").strip()
        if not mid or len(mid) > 256:
            continue
        dname = str(item.get("display_name") or item.get("displayName") or mid).strip()[:256]
        records.append(
            ModelMetadataRecord(
                provider_id=conn.provider_id,
                model_id=mid,
                version_id=mid[:128],
                display_name=dname,
                source="verified_connection",
                observed_at=now_iso,
                availability="verified",
            )
        )
    return records if records else _default_bundled_models_for_connection(conn, now_iso)


# ---------------------------------------------------------------------------
# Router Builder
# ---------------------------------------------------------------------------


def build_ai_connection_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    *,
    store: AiConnectionStore | None = None,
    registry: ProviderSchemaRegistry | None = None,
    crypto: AiConnectionCrypto | None = None,
    sync_service: ModelCatalogSyncService | None = None,
    cli_runner: OfficialCodexRunner | None = None,
    verify_fn: Callable[..., Any] | None = None,
    model_fetcher: Callable[[StoredAiConnection], Awaitable[list[dict[str, Any]] | list[ModelMetadataRecord]]]
    | None = None,
    dns_resolver: Callable[[str, int], list[str]] | None = None,
    clock_fn: Callable[[], float] | None = None,
    reauth_checker: Callable[[Request, Scope], bool] | None = None,
) -> APIRouter:
    router = APIRouter()
    S = Annotated[Scope, Depends(scope_dep)]

    fallback_mem_store = InMemoryAiConnectionStore()
    active_registry = registry if registry is not None else ProviderSchemaRegistry()
    crypto_box: list[AiConnectionCrypto | None] = [crypto]
    cli_runner_box: list[OfficialCodexRunner | None] = [cli_runner]
    active_sync = sync_service if sync_service is not None else ModelCatalogSyncService(now_fn=clock_fn)
    inflight_cli_tasks: dict[str, set[asyncio.Task[Any]]] = {}

    def _resolve_crypto() -> AiConnectionCrypto:
        inst = crypto_box[0]
        if inst is None:
            inst = AiConnectionCrypto.from_env()
            crypto_box[0] = inst
        return inst

    def _resolve_cli_runner() -> OfficialCodexRunner:
        inst = cli_runner_box[0]
        if inst is None:
            inst = OfficialCodexRunner(crypto=_resolve_crypto())
            cli_runner_box[0] = inst
        return inst

    def _resolve_store() -> AiConnectionStore:
        if store is not None:
            return store
        try:
            db = get_db()
            if db is not None:
                return PostgresAiConnectionStore(get_db)
        except (KeyError, RuntimeError):
            pass
        return fallback_mem_store

    def _conn_aad(s: Scope, connection_id: str, generation: int, *, purpose: str = "ai_connection") -> dict[str, Any]:
        return {
            "tenant_id": s.tenant_id,
            "owner_user_id": s.user_id,
            "workspace_id": s.workspace_id,
            "connection_id": connection_id,
            "generation": generation,
            "purpose": purpose,
        }

    def _default_reauth_check(request: Request, s: Scope) -> bool:
        reauth_at = getattr(request.state, "reauthenticated_at", None)
        if reauth_at is not None:
            now_dt = _now_utc(clock_fn)
            if isinstance(reauth_at, (int, float)) and not isinstance(reauth_at, bool):
                reauth_dt: datetime | None = datetime.fromtimestamp(float(reauth_at), tz=UTC)
            elif isinstance(reauth_at, datetime):
                reauth_dt = reauth_at if reauth_at.tzinfo is not None else reauth_at.replace(tzinfo=UTC)
            else:
                reauth_dt = None
            if reauth_dt is not None:
                age_s = (now_dt - reauth_dt).total_seconds()
                if 0 <= age_s <= 300:
                    return True
        return bool(getattr(s, "reauthenticated", False))

    # ------------------------------------------------------------------
    # 1. Dynamic Provider Schema Registry
    # ------------------------------------------------------------------

    @router.get("/v1/ai-providers")
    async def get_ai_providers(
        s: S,
        revision: int | None = Query(default=None),
        if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    ) -> Response:
        del s
        payload = active_registry.get_providers_payload()
        current_rev = int(payload["revision"])
        etag = f'"rev-{current_rev}"'
        if revision is not None and revision == current_rev:
            return Response(status_code=304, headers={"ETag": etag})
        if if_none_match:
            cleaned = if_none_match.strip()
            if cleaned in (etag, f"W/{etag}", str(current_rev), f'"{current_rev}"'):
                return Response(status_code=304, headers={"ETag": etag})
        return JSONResponse(content=payload, headers={"ETag": etag})

    # ------------------------------------------------------------------
    # 2. AI Connections CRUD + Verify + Rotate
    # ------------------------------------------------------------------

    @router.post("/v1/ai-connections", status_code=201)
    async def create_ai_connection(request: Request, s: S) -> JSONResponse:
        body = await _parse_json_body(request)
        provider_id = body.get("providerId")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise HTTPException(400, detail={"error": "PROVIDER_ID_REQUIRED"})
        provider_id = provider_id.strip()

        storage_target = str(body.get("storageTarget") or "server").strip()
        if storage_target == "device_only":
            raise HTTPException(
                400,
                detail={
                    "error": "DEVICE_ONLY_NOT_ALLOWED_ON_SERVER",
                    "message": "device_only credentials must remain on the client device and cannot be stored on server",
                },
            )
        if storage_target != "server":
            raise HTTPException(400, detail={"error": "INVALID_STORAGE_TARGET"})

        try:
            pre_defn = active_registry.get_provider(provider_id)
        except Exception:
            pre_defn = None
        if pre_defn is not None:
            if not pre_defn.get("enabledForExecution", False):
                raise HTTPException(
                    403,
                    detail={
                        "error": "PROVIDER_NOT_ENABLED",
                        "message": f"provider {provider_id!r} is not enabled for execution",
                    },
                )
            if str(pre_defn.get("routeKind") or "") in ("official_cli", "official_oauth"):
                raise HTTPException(
                    400,
                    detail={
                        "error": "USE_CLI_OR_OAUTH_ENDPOINT",
                        "message": "CLI and OAuth connections must use their dedicated import/OAuth endpoints",
                    },
                )

        raw_rev = body.get("schemaRevision", active_registry.schema_revision)
        if isinstance(raw_rev, bool) or not isinstance(raw_rev, int):
            raise HTTPException(400, detail={"error": "INVALID_SCHEMA_REVISION"})

        if isinstance(body.get("fields"), dict):
            submission_fields: dict[str, Any] = dict(body["fields"])
        else:
            control_keys = {
                "providerId",
                "schemaRevision",
                "storageTarget",
                "allowedPurposes",
                "allowAutonomous",
                "allowMeteredFallback",
            }
            submission_fields = {k: v for k, v in body.items() if k not in control_keys}

        try:
            sanitized = active_registry.validate_submission(
                provider_id,
                submission_fields,
                submitted_revision=raw_rev,
                is_edit=False,
            )
        except SchemaRevisionMismatchError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "SCHEMA_REVISION_MISMATCH",
                    "submittedRevision": exc.submitted_revision,
                    "currentRevision": exc.current_revision,
                    "latestSchema": exc.latest_schema,
                },
            )
        except SubmissionValidationError as exc:
            raise HTTPException(
                400,
                detail={"error": exc.code, "field": exc.field, "message": exc.message},
            ) from None

        defn = active_registry.get_provider(provider_id)
        route_kind = str(defn["routeKind"])
        is_local = bool(defn.get("isLocal", False))
        secret_ids = _secret_field_ids(defn)

        secret_value: str | None = None
        config_json: dict[str, Any] = {}
        for k, v in sanitized.items():
            if k in secret_ids:
                if isinstance(v, str) and v:
                    secret_value = v
            else:
                config_json[k] = v

        auth_mode = str(config_json.get("authMode") or ("api_key" if secret_value is not None else "none"))
        if auth_mode not in ("api_key", "none", "oauth", "cli_transfer"):
            auth_mode = "api_key"

        active_store = _resolve_store()
        normalized_endpoint: str | None = None
        if route_kind == "openai_compatible":
            base_url = str(config_json.get("baseUrl") or "")
            allowlist_rules = [
                r.to_guard_rule() for r in active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
            ]
            try:
                norm = validate_openai_compat_endpoint(
                    base_url,
                    is_local=is_local,
                    auth_mode=auth_mode,
                    allowlist=allowlist_rules,
                    resolver=dns_resolver,
                )
            except SSRFGuardError as exc:
                raise HTTPException(
                    400,
                    detail={"error": exc.code, "message": exc.message},
                ) from None
            normalized_endpoint = norm.base_url
            config_json["baseUrl"] = norm.base_url
        elif isinstance(defn.get("fixedHost"), str):
            normalized_endpoint = str(defn["fixedHost"])

        connection_id = str(uuid7())
        encrypted_secret: bytes | None = None
        secret_key_id: str | None = None
        if secret_value is not None:
            try:
                encrypted_secret, secret_key_id = _resolve_crypto().seal(
                    secret_value,
                    aad=_conn_aad(s, connection_id, 1, purpose="ai_connection"),
                )
            except AiConnectionCryptoError as exc:
                raise HTTPException(500, detail={"error": exc.code}) from None

        raw_dn = config_json.get("displayName")
        dn_clean = raw_dn.strip() if isinstance(raw_dn, str) else ""
        fallback_dn = str(defn.get("displayName") or provider_id).strip() or provider_id
        display_name = (dn_clean or fallback_dn)[:120]
        default_model_raw = config_json.get("defaultModel") or config_json.get("modelId")
        default_model = (
            str(default_model_raw).strip() if isinstance(default_model_raw, str) and default_model_raw.strip() else None
        )

        now = _now_utc(clock_fn)
        stored = StoredAiConnection(
            id=connection_id,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            display_name=display_name,
            provider_id=provider_id,
            route_kind=route_kind,
            storage_target="server",
            normalized_endpoint=normalized_endpoint,
            auth_mode=auth_mode,
            encrypted_secret=encrypted_secret,
            secret_key_id=secret_key_id,
            secret_generation=1,
            default_model=default_model,
            allowed_purposes=["chat"],
            allow_autonomous=False,
            allow_metered_fallback=False,
            status="unverified",
            schema_revision=raw_rev,
            config_json=config_json,
            created_at=now,
            updated_at=now,
        )
        active_store.create_connection(stored)
        return JSONResponse(status_code=201, content=stored.to_safe_dto())

    @router.get("/v1/ai-connections")
    async def list_ai_connections(s: S) -> dict[str, Any]:
        active_store = _resolve_store()
        conns = active_store.list_connections(s.tenant_id, s.user_id, s.workspace_id)
        return {"connections": [c.to_safe_dto() for c in conns]}

    @router.post("/v1/ai-connections/{connection_id}/verify")
    async def verify_ai_connection(connection_id: str, request: Request, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        body = await _parse_json_body(request, allow_empty=True)
        paid_test = bool(body.get("paidTest", False))
        confirm_paid = bool(body.get("confirmPaidTest", False))
        if paid_test and not confirm_paid:
            raise HTTPException(
                400,
                detail={
                    "error": "PAID_TEST_APPROVAL_REQUIRED",
                    "message": "Paid test inference requires explicit confirmPaidTest=true",
                },
            )

        active_store = _resolve_store()
        conn = active_store.get_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})

        secret_plain: str | None = None
        if conn.encrypted_secret is not None and conn.secret_key_id is not None:
            try:
                secret_plain = _resolve_crypto().unseal(
                    conn.encrypted_secret,
                    key_id=conn.secret_key_id,
                    aad=_conn_aad(s, conn.id, conn.secret_generation, purpose="ai_connection"),
                )
            except AiConnectionCryptoError:
                raise HTTPException(500, detail={"error": "CREDENTIAL_UNSEAL_FAILED"}) from None

        secrets_list = [secret_plain] if secret_plain else []
        new_status = "unverified"
        err_code: str | None = None
        if verify_fn is not None:
            try:
                res = verify_fn(conn, secret_plain, paid_test=paid_test)
                if hasattr(res, "__await__"):
                    res = await res
                if isinstance(res, dict):
                    cand = str(res.get("status") or "unverified")
                    err_code = str(res["errorCode"]) if res.get("errorCode") else None
                else:
                    cand = str(res)
                new_status = cand if cand in _VALID_VERIFY_STATUSES else "unverified"
            except Exception as exc:
                new_status = "offline"
                err_code = redact_secrets(type(exc).__name__, secrets_list)[:128]
        else:
            allowlist_rules = [
                r.to_guard_rule() for r in active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
            ]
            default_res = await _default_verify_connection(
                conn,
                secret_plain,
                paid_test=paid_test,
                registry=active_registry,
                allowlist_rules=allowlist_rules,
                dns_resolver=dns_resolver,
            )
            cand = str(default_res.get("status") or "unverified")
            err_code = str(default_res["errorCode"]) if default_res.get("errorCode") else None
            new_status = cand if cand in _VALID_VERIFY_STATUSES else "unverified"

        now = _now_utc(clock_fn)
        conn.status = new_status
        conn.last_error_code = redact_secrets(err_code, secrets_list)[:128] if err_code else None
        if new_status == "connected":
            conn.last_verified_at = now
            conn.last_error_code = None
        conn.updated_at = now
        active_store.save_connection(conn)
        return {
            "connection": conn.to_safe_dto(),
            "status": conn.status,
            "errorCode": conn.last_error_code,
        }

    @router.put("/v1/ai-connections/{connection_id}/secret")
    async def rotate_ai_connection_secret(connection_id: str, request: Request, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        body = await _parse_json_body(request)

        expected_gen = body.get("expectedGeneration")
        if isinstance(expected_gen, bool) or not isinstance(expected_gen, int) or expected_gen < 1:
            raise HTTPException(400, detail={"error": "INVALID_EXPECTED_GENERATION"})
        new_secret = body.get("secret")
        if not isinstance(new_secret, str) or not new_secret.strip():
            raise HTTPException(400, detail={"error": "SECRET_REQUIRED"})
        verify_before_commit = bool(body.get("verify", False))

        active_store = _resolve_store()
        conn = active_store.get_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        if conn.auth_mode == "none" or (conn.normalized_endpoint or "").startswith("http://"):
            raise HTTPException(
                400,
                detail={
                    "error": "PLAINTEXT_HTTP_SECRET_FORBIDDEN",
                    "message": "Secrets cannot be attached to unauthenticated or plaintext HTTP connections",
                },
            )
        if conn.secret_generation != expected_gen:
            raise HTTPException(
                409,
                detail={"error": "GENERATION_MISMATCH", "currentGeneration": conn.secret_generation},
            )

        if verify_before_commit:
            if verify_fn is not None:
                try:
                    res = verify_fn(conn, new_secret, paid_test=False)
                    if hasattr(res, "__await__"):
                        res = await res
                    status_val = str(res.get("status") if isinstance(res, dict) else res)
                except Exception:
                    status_val = "offline"
            else:
                allowlist_rules = [
                    r.to_guard_rule() for r in active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
                ]
                try:
                    default_res = await _default_verify_connection(
                        conn,
                        new_secret,
                        paid_test=False,
                        registry=active_registry,
                        allowlist_rules=allowlist_rules,
                        dns_resolver=dns_resolver,
                    )
                    status_val = str(default_res.get("status") or "unverified")
                except Exception:
                    status_val = "offline"
            if status_val != "connected":
                # Keep old secret & generation completely intact!
                raise HTTPException(
                    400,
                    detail={
                        "error": "SECRET_VERIFICATION_FAILED",
                        "status": status_val if status_val in _VALID_VERIFY_STATUSES else "invalid_key",
                        "currentGeneration": conn.secret_generation,
                    },
                )

        next_gen = conn.secret_generation + 1
        try:
            ct, kid = _resolve_crypto().seal(
                new_secret,
                aad=_conn_aad(s, conn.id, next_gen, purpose="ai_connection"),
            )
        except AiConnectionCryptoError as exc:
            raise HTTPException(500, detail={"error": exc.code}) from None

        now = _now_utc(clock_fn)
        conn.encrypted_secret = ct
        conn.secret_key_id = kid
        conn.secret_generation = next_gen
        if verify_before_commit:
            conn.status = "connected"
            conn.last_verified_at = now
            conn.last_error_code = None
        else:
            conn.status = "unverified"
        conn.updated_at = now
        active_store.save_connection(conn)
        return conn.to_safe_dto()

    @router.patch("/v1/ai-connections/{connection_id}")
    async def update_ai_connection(connection_id: str, request: Request, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        body = await _parse_json_body(request)

        active_store = _resolve_store()
        conn = active_store.get_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})

        # Check endpoint change first (Section 6.4).
        new_endpoint_raw = body.get("baseUrl", body.get("normalizedEndpoint"))
        if new_endpoint_raw is not None:
            if conn.route_kind != "openai_compatible":
                raise HTTPException(
                    400,
                    detail={
                        "error": "ENDPOINT_IMMUTABLE",
                        "message": "Endpoint cannot be modified on native or litellm connections",
                    },
                )
            if not isinstance(new_endpoint_raw, str) or not new_endpoint_raw.strip():
                raise HTTPException(400, detail={"error": "INVALID_ENDPOINT"})
            new_endpoint_str = new_endpoint_raw.strip()
            if len(new_endpoint_str) > 1024:
                raise HTTPException(400, detail={"error": "ENDPOINT_TOO_LONG"})
            defn = active_registry.get_provider(conn.provider_id)
            is_local = bool(defn.get("isLocal", False))
            allowlist_rules = [
                r.to_guard_rule() for r in active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
            ]
            try:
                norm = validate_openai_compat_endpoint(
                    new_endpoint_str,
                    is_local=is_local,
                    auth_mode=conn.auth_mode,
                    allowlist=allowlist_rules,
                    resolver=dns_resolver,
                )
            except SSRFGuardError as exc:
                raise HTTPException(400, detail={"error": exc.code, "message": exc.message}) from None
            new_endpoint_str = norm.base_url
            if len(new_endpoint_str) > 1024:
                raise HTTPException(400, detail={"error": "ENDPOINT_TOO_LONG"})

            if new_endpoint_str != conn.normalized_endpoint:
                if conn.encrypted_secret is not None:
                    reenter_secret = body.get("reenterSecret")
                    confirm_change = body.get("confirmEndpointChange")
                    if not isinstance(reenter_secret, str) or not reenter_secret.strip() or confirm_change is not True:
                        raise HTTPException(
                            400,
                            detail={
                                "error": "ENDPOINT_CHANGE_REQUIRES_SECRET_REENTRY",
                                "message": "Changing endpoint on a connection with a secret requires reenterSecret and confirmEndpointChange=true",
                            },
                        )
                    next_gen = conn.secret_generation + 1
                    ct, kid = _resolve_crypto().seal(
                        reenter_secret,
                        aad=_conn_aad(s, conn.id, next_gen, purpose="ai_connection"),
                    )
                    conn.encrypted_secret = ct
                    conn.secret_key_id = kid
                    conn.secret_generation = next_gen
                    conn.status = "unverified"
                conn.normalized_endpoint = new_endpoint_str
                conn.config_json["baseUrl"] = new_endpoint_str

        if "displayName" in body:
            dn = body["displayName"]
            if not isinstance(dn, str) or not dn.strip() or len(dn.strip()) > 120:
                raise HTTPException(400, detail={"error": "INVALID_DISPLAY_NAME"})
            conn.display_name = dn.strip()

        if "defaultModel" in body:
            dm = body["defaultModel"]
            if dm is not None and (not isinstance(dm, str) or not dm.strip() or len(dm.strip()) > 256):
                raise HTTPException(400, detail={"error": "INVALID_DEFAULT_MODEL"})
            conn.default_model = dm.strip() if isinstance(dm, str) else None

        if "allowedPurposes" in body:
            ap = body["allowedPurposes"]
            if not isinstance(ap, list) or not all(isinstance(x, str) and x.strip() for x in ap):
                raise HTTPException(400, detail={"error": "INVALID_ALLOWED_PURPOSES"})
            conn.allowed_purposes = [x.strip() for x in ap]

        if "allowMeteredFallback" in body:
            if type(body["allowMeteredFallback"]) is not bool:
                raise HTTPException(400, detail={"error": "INVALID_ALLOW_METERED_FALLBACK"})
            conn.allow_metered_fallback = bool(body["allowMeteredFallback"])

        def _autonomous_eligible() -> tuple[bool, str]:
            synced_models = active_store.list_connection_models(s.tenant_id, s.user_id, s.workspace_id, conn.id)
            if not synced_models:
                return False, "Autonomous execution requires synced model metadata with known pricing"
            target_model = conn.default_model
            if target_model:
                matched = [rec for rec, _ in synced_models if rec.model_id == target_model]
                if not matched or not matched[0].can_run_autonomous():
                    return (
                        False,
                        "Selected model has unknown/conflicting pricing or is not eligible for autonomous use",
                    )
                return True, ""
            if not any(rec.can_run_autonomous() for rec, _ in synced_models):
                return False, "No synced model on this connection has verified pricing for autonomous use"
            return True, ""

        if "allowAutonomous" in body:
            if type(body["allowAutonomous"]) is not bool:
                raise HTTPException(400, detail={"error": "INVALID_ALLOW_AUTONOMOUS"})
            if body["allowAutonomous"] is True:
                # Unknown pricing or pricing conflict blocks autonomous execution (P0-D).
                ok, reason = _autonomous_eligible()
                if not ok:
                    raise HTTPException(
                        400,
                        detail={"error": "UNKNOWN_PRICING_BLOCKS_AUTONOMOUS", "message": reason},
                    )
            conn.allow_autonomous = bool(body["allowAutonomous"])
        elif "defaultModel" in body and conn.allow_autonomous:
            ok, _ = _autonomous_eligible()
            if not ok:
                conn.allow_autonomous = False

        conn.updated_at = _now_utc(clock_fn)
        active_store.save_connection(conn)
        return conn.to_safe_dto()

    @router.delete("/v1/ai-connections/{connection_id}")
    async def delete_ai_connection(connection_id: str, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        active_store = _resolve_store()
        deleted, cancelled_jobs = active_store.revoke_connection(
            s.tenant_id, s.user_id, s.workspace_id, cid, _now_utc(clock_fn)
        )
        if not deleted:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        return {
            "deleted": True,
            "connectionId": cid,
            "cancelledJobs": cancelled_jobs,
            "upstreamRevocationNote": _UPSTREAM_API_KEY_REVOCATION_NOTE,
        }

    # ------------------------------------------------------------------
    # 3. Connection Models & Manual Sync & Overrides
    # ------------------------------------------------------------------

    @router.get("/v1/ai-connections/{connection_id}/models")
    async def list_ai_connection_models(
        connection_id: str,
        s: S,
        q: str | None = Query(default=None),
        provider: str | None = Query(default=None),
        capability: str | None = Query(default=None),
    ) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        active_store = _resolve_store()
        conn = active_store.get_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})

        items = active_store.list_connection_models(s.tenant_id, s.user_id, s.workspace_id, cid)
        q_low = q.strip().lower() if q else None
        prov_low = provider.strip().lower() if provider else None
        cap_key = capability.strip() if capability else None

        models_out: list[dict[str, Any]] = []
        for rec, purposes_ov in items:
            if prov_low and rec.provider_id.lower() != prov_low:
                continue
            if q_low and q_low not in rec.model_id.lower() and q_low not in rec.display_name.lower():
                continue
            if cap_key and rec.capabilities.get(cap_key) != "supported":
                continue
            models_out.append(_model_record_to_dto(rec, allowed_purposes_override=purposes_ov))

        scope_key = f"conn:{s.tenant_id}:{cid}"
        sync_state = active_store.get_sync_state(s.tenant_id, scope_key)
        return {
            "connectionId": cid,
            "lastSyncAt": sync_state.get("lastSyncAt"),
            "syncStatus": sync_state.get("status", "idle"),
            "models": models_out,
        }

    @router.post("/v1/ai-connections/{connection_id}/models/sync")
    async def sync_ai_connection_models(connection_id: str, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        active_store = _resolve_store()
        conn = active_store.get_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})

        scope_key = f"conn:{s.tenant_id}:{cid}"
        expected_gen = conn.secret_generation
        now = _now_utc(clock_fn)

        async def _fetch() -> list[dict[str, Any]] | list[ModelMetadataRecord]:
            if model_fetcher is not None:
                return await model_fetcher(conn)
            secret_plain: str | None = None
            if conn.encrypted_secret is not None and conn.secret_key_id is not None:
                try:
                    secret_plain = _resolve_crypto().unseal(
                        conn.encrypted_secret,
                        key_id=conn.secret_key_id,
                        aad=_conn_aad(s, conn.id, conn.secret_generation, purpose="ai_connection"),
                    )
                except AiConnectionCryptoError:
                    secret_plain = None
            allowlist_rules = [
                r.to_guard_rule() for r in active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
            ]
            return await _default_fetch_models(
                conn,
                secret_plain,
                now_iso=now.isoformat(),
                registry=active_registry,
                allowlist_rules=allowlist_rules,
                dns_resolver=dns_resolver,
            )

        try:
            res = await active_sync.sync_scope(
                scope_key,
                _fetch,
                is_public=False,
                manual=True,
                expected_generation=expected_gen,
                generation_check=lambda: active_store.get_connection_generation(
                    s.tenant_id, s.user_id, s.workspace_id, cid
                ),
            )
        except SyncCooldownError as exc:
            raise HTTPException(
                429,
                detail={"error": "SYNC_COOLDOWN", "retryAfterSeconds": exc.retry_after_s},
            ) from None
        except CatalogSyncError as exc:
            raise HTTPException(400, detail={"error": exc.code, "message": str(exc)}) from None

        if res.status == "fenced_discarded":
            raise HTTPException(
                409,
                detail={"error": "SYNC_FENCED_DISCARDED", "reason": res.reason},
            )
        if res.status == "rate_limited":
            raise HTTPException(
                429,
                detail={"error": "RATE_LIMITED", "retryAfterSeconds": res.retry_after_s},
            )

        snap = active_sync.get_snapshot(scope_key)
        records = list(snap.values())
        if res.status == "synced":
            active_store.upsert_connection_models(s.tenant_id, s.user_id, cid, records, expected_gen)
            active_store.set_sync_state(
                s.tenant_id,
                scope_key,
                cid,
                status="ok",
                last_success_at=now,
                last_attempt_at=now,
                last_error_code=None,
                model_count=len(records),
            )
        else:
            active_store.set_sync_state(
                s.tenant_id,
                scope_key,
                cid,
                status="degraded",
                last_success_at=None,
                last_attempt_at=now,
                last_error_code=res.reason,
                model_count=res.model_count,
            )

        return {
            "connectionId": cid,
            "status": res.status,
            "modelCount": res.model_count,
            "lastSyncAt": _iso(now) if res.status == "synced" else None,
        }

    @router.put("/v1/ai-connections/{connection_id}/models/{model_id:path}/override")
    async def set_model_override(connection_id: str, model_id: str, request: Request, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        body = await _parse_json_body(request)
        active_store = _resolve_store()
        pair = active_store.get_connection_model(s.tenant_id, s.user_id, s.workspace_id, cid, model_id)
        if pair is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        rec, purposes_ov = pair

        for key in body:
            if key in _PROTECTED_OVERRIDE_KEYS:
                raise HTTPException(
                    400,
                    detail={"error": "OVERRIDE_FORBIDDEN", "message": f"protected key {key!r} cannot be overridden"},
                )

        mapped: dict[str, Any] = {}
        new_purposes_ov = purposes_ov
        for key, value in body.items():
            if key in ("displayName", "display_name"):
                mapped["display_name"] = value
            elif key in ("maxOutputTokens", "max_output_tokens"):
                mapped["max_output_tokens"] = value
            elif key in ("maxContextTokens", "max_context_tokens"):
                mapped["max_context_tokens"] = value
            elif key == "capabilities":
                mapped["capabilities"] = value
            elif key in ("optedIn", "opted_in"):
                mapped["opted_in"] = value
            elif key in ("allowedPurposes", "allowed_purposes"):
                if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
                    raise HTTPException(400, detail={"error": "INVALID_ALLOWED_PURPOSES"})
                new_purposes_ov = [x.strip() for x in value]
            else:
                raise HTTPException(400, detail={"error": "INVALID_OVERRIDE", "message": f"unknown override {key!r}"})

        if mapped:
            try:
                rec.apply_manual_overrides(mapped)
            except CatalogSyncError as exc:
                raise HTTPException(400, detail={"error": exc.code, "message": str(exc)}) from None

        active_store.save_connection_model(s.tenant_id, s.user_id, cid, rec, new_purposes_ov)
        return _model_record_to_dto(rec, allowed_purposes_override=new_purposes_ov)

    @router.delete("/v1/ai-connections/{connection_id}/models/{model_id:path}/override")
    async def delete_model_override(connection_id: str, model_id: str, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        active_store = _resolve_store()
        pair = active_store.get_connection_model(s.tenant_id, s.user_id, s.workspace_id, cid, model_id)
        if pair is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        rec, _ = pair
        rec.reset_manual_overrides()
        active_store.save_connection_model(s.tenant_id, s.user_id, cid, rec, None)
        return _model_record_to_dto(rec, allowed_purposes_override=None)

    # ------------------------------------------------------------------
    # 4. Local Host Allowlist
    # ------------------------------------------------------------------

    @router.get("/v1/ai-local-allowlist")
    async def list_local_allowlist(s: S) -> dict[str, Any]:
        active_store = _resolve_store()
        rules = active_store.list_allowlist(s.tenant_id, s.user_id, s.workspace_id)
        return {"rules": [r.to_dto() for r in rules]}

    @router.post("/v1/ai-local-allowlist", status_code=201)
    async def create_local_allowlist_rule(request: Request, s: S) -> JSONResponse:
        body = await _parse_json_body(request)
        scheme, host, port, path_prefix, allow_http = _validate_allowlist_rule_input(body)
        rule = StoredAllowlistRule(
            id=str(uuid7()),
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            scheme=scheme,
            host=host,
            port=port,
            path_prefix=path_prefix,
            allow_unauthenticated_http=allow_http,
            approved_at=_now_utc(clock_fn),
        )
        _resolve_store().create_allowlist_rule(rule)
        return JSONResponse(status_code=201, content=rule.to_dto())

    @router.delete("/v1/ai-local-allowlist/{rule_id}")
    async def delete_local_allowlist_rule(rule_id: str, s: S) -> dict[str, Any]:
        rid = _parse_uuid_or_404(rule_id)
        deleted = _resolve_store().delete_allowlist_rule(
            s.tenant_id, s.user_id, s.workspace_id, rid, _now_utc(clock_fn)
        )
        if not deleted:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        return {"deleted": True, "id": rid}

    # ------------------------------------------------------------------
    # 5. Official CLI Connections & One-Time Import Tickets (Section 4)
    # ------------------------------------------------------------------

    @router.post("/v1/cli-connections/imports", status_code=201)
    async def create_cli_import_ticket(request: Request, s: S) -> JSONResponse:
        body = await _parse_json_body(request)
        checker = reauth_checker if reauth_checker is not None else _default_reauth_check
        if not checker(request, s):
            raise HTTPException(403, detail={"error": "REAUTHENTICATION_REQUIRED"})

        cli_kind = str(body.get("cliKind") or "").strip()
        if cli_kind == "claude_code_cli":
            if not is_claude_code_enabled():
                raise HTTPException(403, detail={"error": "CLAUDE_CODE_CLI_DISABLED"})
        elif cli_kind != "codex_cli":
            raise HTTPException(400, detail={"error": "INVALID_CLI_KIND"})

        device_id = str(body.get("deviceId") or "").strip()
        server_id = str(body.get("serverId") or "").strip()
        server_label = str(body.get("serverLabel") or "").strip()
        if not device_id or len(device_id) > 128:
            raise HTTPException(400, detail={"error": "INVALID_DEVICE_ID"})
        if not server_id or len(server_id) > 128:
            raise HTTPException(400, detail={"error": "INVALID_SERVER_ID"})
        if not server_label or len(server_label) > 120:
            raise HTTPException(400, detail={"error": "INVALID_SERVER_LABEL"})

        purpose = str(body.get("purpose") or "initial_import").strip()
        if purpose not in ("initial_import", "reconnect"):
            raise HTTPException(400, detail={"error": "INVALID_PURPOSE"})

        active_store = _resolve_store()
        target_conn_id: str | None = None
        if body.get("targetConnectionId") is not None:
            target_conn_id = _parse_uuid_or_404(str(body["targetConnectionId"]))
        if purpose == "reconnect":
            if target_conn_id is None:
                raise HTTPException(400, detail={"error": "TARGET_CONNECTION_ID_REQUIRED"})
            existing = active_store.get_cli_connection(s.tenant_id, s.user_id, s.workspace_id, target_conn_id)
            if existing is None or existing.status == "revoked":
                raise HTTPException(404, detail={"error": "NOT_FOUND"})

        raw_gen = body.get("targetGeneration", 1)
        if isinstance(raw_gen, bool) or not isinstance(raw_gen, int) or raw_gen < 1:
            raise HTTPException(400, detail={"error": "INVALID_TARGET_GENERATION"})

        now = _now_utc(clock_fn)
        expires_at = now + timedelta(seconds=_CLI_IMPORT_TICKET_TTL_S)
        ticket = StoredCliImportTicket(
            id=str(uuid7()),
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            cli_kind=cli_kind,
            device_id=device_id,
            server_id=server_id,
            server_label=server_label,
            purpose=purpose,
            target_connection_id=target_conn_id,
            target_generation=raw_gen,
            status="issued",
            expires_at=expires_at,
            created_at=now,
        )
        active_store.create_import_ticket(ticket)
        return JSONResponse(
            status_code=201,
            content={
                "ticketId": ticket.id,
                "cliKind": ticket.cli_kind,
                "purpose": ticket.purpose,
                "targetConnectionId": ticket.target_connection_id,
                "targetGeneration": ticket.target_generation,
                "expiresAt": _iso(ticket.expires_at),
                "ttlSeconds": _CLI_IMPORT_TICKET_TTL_S,
            },
        )

    @router.put("/v1/cli-connections/imports/{ticket_id}")
    async def consume_cli_import_ticket(ticket_id: str, request: Request, s: S) -> dict[str, Any]:
        tid = _parse_uuid_or_404(ticket_id)
        body = await _parse_json_body(request)
        active_store = _resolve_store()
        ticket = active_store.get_import_ticket_any_owner(tid, tenant_id=s.tenant_id)
        if ticket is None:
            raise HTTPException(404, detail={"error": "TICKET_NOT_FOUND"})

        if (
            ticket.tenant_id != s.tenant_id
            or ticket.owner_user_id != s.user_id
            or ticket.workspace_id != s.workspace_id
        ):
            raise HTTPException(403, detail={"error": "TICKET_OWNER_MISMATCH"})

        if ticket.status == "rejected":
            raise HTTPException(409, detail={"error": "TICKET_REJECTED"})
        if ticket.status == "consumed":
            raise HTTPException(409, detail={"error": "TICKET_ALREADY_USED"})

        now = _now_utc(clock_fn)
        if ticket.status == "expired" or now > ticket.expires_at:
            active_store.mark_ticket_status(ticket.id, "expired", tenant_id=s.tenant_id)
            raise HTTPException(410, detail={"error": "TICKET_EXPIRED"})
        if ticket.status != "issued":
            raise HTTPException(409, detail={"error": "TICKET_INVALID_STATE"})

        device_id = str(body.get("deviceId") or "").strip()
        server_id = str(body.get("serverId") or "").strip()
        if device_id != ticket.device_id or server_id != ticket.server_id:
            raise HTTPException(403, detail={"error": "TICKET_BINDING_MISMATCH"})

        if "targetGeneration" in body:
            req_gen = body["targetGeneration"]
            if isinstance(req_gen, bool) or not isinstance(req_gen, int) or req_gen != ticket.target_generation:
                raise HTTPException(409, detail={"error": "GENERATION_MISMATCH"})

        existing_conn: StoredCliConnection | None = None
        if ticket.purpose == "reconnect":
            if ticket.target_connection_id is None:
                raise HTTPException(400, detail={"error": "TARGET_CONNECTION_ID_REQUIRED"})
            existing_conn = active_store.get_cli_connection(
                s.tenant_id, s.user_id, s.workspace_id, ticket.target_connection_id
            )
            if existing_conn is None or existing_conn.status == "revoked":
                raise HTTPException(404, detail={"error": "NOT_FOUND"})
            if existing_conn.secret_generation != ticket.target_generation:
                raise HTTPException(
                    409,
                    detail={"error": "GENERATION_MISMATCH", "currentGeneration": existing_conn.secret_generation},
                )

        # Validate secret payload BEFORE mutating existing connection or consuming ticket!
        raw_secret = body.get("authJson", body.get("setupToken", body.get("secret")))
        if ticket.cli_kind == "codex_cli":
            if isinstance(raw_secret, dict):
                auth_str = json.dumps(raw_secret, separators=(",", ":"))
            elif isinstance(raw_secret, str):
                auth_str = raw_secret
            else:
                raise HTTPException(400, detail={"error": "INVALID_AUTH_FORMAT", "message": "authJson is required"})
            try:
                validate_codex_auth_json(auth_str.encode("utf-8"))
            except CodexAuthValidationError as exc:
                raise HTTPException(
                    400,
                    detail={"error": "INVALID_AUTH_FORMAT", "code": exc.code, "message": exc.message},
                ) from None
            aad_purpose = "codex_cli_auth"
        else:
            if not isinstance(raw_secret, str):
                raise HTTPException(400, detail={"error": "INVALID_AUTH_FORMAT", "message": "setupToken is required"})
            try:
                auth_str = validate_claude_setup_token(raw_secret)
            except FeatureDisabledError as exc:
                raise HTTPException(403, detail={"error": exc.code, "message": exc.message}) from None
            except CodexAuthValidationError as exc:
                raise HTTPException(
                    400,
                    detail={"error": "INVALID_AUTH_FORMAT", "code": exc.code, "message": exc.message},
                ) from None
            aad_purpose = "claude_code_cli_auth"

        if existing_conn is not None:
            conn_id = existing_conn.id
            next_gen = existing_conn.secret_generation + 1
            target_conn = StoredCliConnection(
                id=existing_conn.id,
                tenant_id=existing_conn.tenant_id,
                owner_user_id=existing_conn.owner_user_id,
                workspace_id=existing_conn.workspace_id,
                cli_kind=existing_conn.cli_kind,
                server_label=existing_conn.server_label,
                status="connected",
                encrypted_secret=None,
                secret_key_id=None,
                secret_generation=next_gen,
                quota_remaining=existing_conn.quota_remaining,
                quota_observed_at=existing_conn.quota_observed_at,
                last_verified_at=existing_conn.last_verified_at,
                last_error_code=None,
                created_at=existing_conn.created_at,
                updated_at=now,
                deleted_at=None,
            )
        else:
            conn_id = str(uuid7())
            next_gen = 1
            target_conn = StoredCliConnection(
                id=conn_id,
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                cli_kind=ticket.cli_kind,
                server_label=ticket.server_label,
                status="connected",
                encrypted_secret=None,
                secret_key_id=None,
                secret_generation=next_gen,
                created_at=now,
                updated_at=now,
            )

        try:
            ct, kid = _resolve_crypto().seal(
                auth_str,
                aad=_conn_aad(s, conn_id, next_gen, purpose=aad_purpose),
            )
        except AiConnectionCryptoError as exc:
            raise HTTPException(500, detail={"error": exc.code}) from None

        target_conn.encrypted_secret = ct
        target_conn.secret_key_id = kid

        # Atomically mark ticket consumed and activate new generation in a single transaction/lock.
        try:
            saved = active_store.consume_ticket_and_save_cli_connection(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                ticket_id=ticket.id,
                now=now,
                conn=target_conn,
                expected_generation=existing_conn.secret_generation if existing_conn is not None else None,
            )
        except TicketConsumeError as exc:
            raise HTTPException(exc.status_code, detail={"error": exc.error_code}) from None
        return saved.to_safe_dto()

    @router.get("/v1/cli-connections")
    async def list_cli_connections(s: S) -> dict[str, Any]:
        conns = _resolve_store().list_cli_connections(s.tenant_id, s.user_id, s.workspace_id)
        return {"connections": [c.to_safe_dto() for c in conns]}

    @router.delete("/v1/cli-connections/{connection_id}")
    async def delete_cli_connection(connection_id: str, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        active_store = _resolve_store()
        deleted, cancelled_jobs = active_store.revoke_cli_connection(
            s.tenant_id, s.user_id, s.workspace_id, cid, _now_utc(clock_fn)
        )
        if not deleted:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})

        # Immediately terminate any in-flight tasks for this CLI connection.
        running = list(inflight_cli_tasks.pop(cid, set()))
        terminated = 0
        for task in running:
            if not task.done():
                task.cancel()
                terminated += 1

        return {
            "deleted": True,
            "connectionId": cid,
            "terminatedInFlight": terminated,
            "cancelledJobs": cancelled_jobs,
            "upstreamRevocationNote": _UPSTREAM_CLI_REVOCATION_NOTE,
        }

    @router.post("/v1/cli-connections/{connection_id}/tasks")
    async def delegate_cli_task(connection_id: str, request: Request, s: S) -> dict[str, Any]:
        cid = _parse_uuid_or_404(connection_id)
        body = await _parse_json_body(request)
        prompt = body.get("prompt")
        allowed_scope = body.get("allowedScope")
        if not isinstance(prompt, str) or not prompt.strip():
            raise HTTPException(400, detail={"error": "PROMPT_REQUIRED"})
        if (
            not allowed_scope
            or (isinstance(allowed_scope, str) and not allowed_scope.strip())
            or (isinstance(allowed_scope, list) and not any(isinstance(x, str) and x.strip() for x in allowed_scope))
        ):
            raise HTTPException(400, detail={"error": "ALLOWED_SCOPE_REQUIRED"})
        raw_timeout = body.get("timeoutSeconds", 300.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)) or raw_timeout <= 0:
            raise HTTPException(400, detail={"error": "INVALID_TIMEOUT"})

        active_store = _resolve_store()
        conn = active_store.get_cli_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        if conn is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        if conn.cli_kind == "claude_code_cli" and not is_claude_code_enabled():
            raise HTTPException(403, detail={"error": "CLAUDE_CODE_CLI_DISABLED"})
        if conn.cli_kind != "codex_cli":
            raise HTTPException(
                400,
                detail={
                    "error": "UNSUPPORTED_CLI_KIND",
                    "message": f"CLI kind {conn.cli_kind!r} is not supported for delegated task execution",
                },
            )
        if conn.status == "revoked":
            raise HTTPException(410, detail={"error": "CONNECTION_REVOKED"})
        if conn.status in ("reconnect_required", "quota_exhausted", "cli_incompatible"):
            raise HTTPException(409, detail={"error": f"CLI_CONNECTION_{conn.status.upper()}"})
        if conn.encrypted_secret is None or conn.secret_key_id is None:
            raise HTTPException(409, detail={"error": "CLI_CREDENTIAL_MISSING"})

        def _mark_reconnect(_conn_id: str) -> None:
            cur = active_store.get_cli_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
            if cur is not None and cur.status != "revoked":
                cur.status = "reconnect_required"
                cur.last_error_code = "RECONNECT_REQUIRED"
                cur.updated_at = _now_utc(clock_fn)
                active_store.save_cli_connection(cur)

        run_coro = _resolve_cli_runner().run_task(
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            connection_id=conn.id,
            generation=conn.secret_generation,
            sealed_auth_ciphertext=conn.encrypted_secret,
            sealed_auth_key_id=conn.secret_key_id,
            prompt=prompt.strip(),
            timeout_s=float(raw_timeout),
            allowed_scope=allowed_scope,
            on_reconnect_required=_mark_reconnect,
        )
        task: asyncio.Task[Any] = asyncio.create_task(run_coro)
        inflight_cli_tasks.setdefault(cid, set()).add(task)
        try:
            result = await task
        except asyncio.CancelledError:
            raise HTTPException(409, detail={"error": "CONNECTION_REVOKED"}) from None
        except IsolationCheckError as exc:
            raise HTTPException(403, detail={"error": exc.code}) from None
        except ValueError as exc:
            raise HTTPException(400, detail={"error": str(exc)}) from None
        finally:
            bucket = inflight_cli_tasks.get(cid)
            if bucket is not None:
                bucket.discard(task)
                if not bucket:
                    inflight_cli_tasks.pop(cid, None)

        # Re-check connection state after run (guard against revocation mid-flight).
        refreshed = active_store.get_cli_connection(s.tenant_id, s.user_id, s.workspace_id, cid)
        now = _now_utc(clock_fn)
        if refreshed is not None and refreshed.status != "revoked":
            if (
                result.status == "completed"
                and result.sealed_auth_ciphertext is not None
                and result.sealed_auth_key_id is not None
                and result.next_generation is not None
            ):
                refreshed.encrypted_secret = result.sealed_auth_ciphertext
                refreshed.secret_key_id = result.sealed_auth_key_id
                refreshed.secret_generation = result.next_generation
                refreshed.last_verified_at = now
                refreshed.last_error_code = None
            elif result.reconnect_required:
                refreshed.status = "reconnect_required"
                refreshed.last_error_code = "RECONNECT_REQUIRED"
            elif result.failure is not None:
                if result.failure.classification == "QUOTA_EXHAUSTED_HOLD":
                    refreshed.status = "quota_exhausted"
                    refreshed.last_error_code = "QUOTA_EXHAUSTED"
                elif result.failure.classification == "CLI_INCOMPATIBLE":
                    refreshed.status = "cli_incompatible"
                    refreshed.last_error_code = "CLI_INCOMPATIBLE"
            refreshed.updated_at = now
            active_store.save_cli_connection(refreshed)

        return {
            "connectionId": cid,
            "status": result.status,
            "exitCode": result.exit_code,
            "events": [{"type": e.type, "payload": e.payload} for e in result.events],
            "reconnectRequired": result.reconnect_required,
            "toolsDisabled": result.tools_disabled,
            "normalChatFallback": False,
        }

    return router


__all__ = [
    "CAPABILITY_KEYS",
    "AiConnectionStore",
    "InMemoryAiConnectionStore",
    "PendingJobRecord",
    "PostgresAiConnectionStore",
    "StoredAiConnection",
    "StoredAllowlistRule",
    "StoredCliConnection",
    "StoredCliImportTicket",
    "TicketConsumeError",
    "build_ai_connection_router",
]
