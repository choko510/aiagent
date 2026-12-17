"""Executor behind the existing Tool Gateway.

The Gateway owns admission, approval, the attempt row and the side-effect ledger. This executor receives
only already-admitted arguments plus the Sentinel permit it issued for the exact destination. It re-checks
the immutable ToolRef, the pinned schema digest and the argument digest, performs one MCP call, and maps
every ambiguity to `ExecutorUnknown` so the Gateway records UNKNOWN and never auto-retries.

`destination_for_tool` cannot work with the current Gateway call order (destination is resolved before the
admitted identity is placed in `executor.context`). Use `destination_for_entry` from an integration layer
that resolves the tenant-scoped entry first; see docs/03-tools/mcp-adapter-implementation.md.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from aiagent_mcp_adapter.canonical import digest
from aiagent_mcp_adapter.config import AdapterLimits, ProviderConfig, adapter_enabled, parse_endpoint
from aiagent_mcp_adapter.contracts import (
    CallBinding,
    CallRequest,
    NormalizedResult,
    RegistrySnapshot,
    ToolEntry,
    ToolRef,
)
from aiagent_mcp_adapter.credentials import CredentialBroker, RefusingCredentialBroker
from aiagent_mcp_adapter.egress import EgressTarget, ForwardProxyEgress
from aiagent_mcp_adapter.errors import ErrorCode, McpError
from aiagent_mcp_adapter.normalization import normalize_result, result_fingerprint
from aiagent_mcp_adapter.registry_snapshot import SnapshotKey, SnapshotStore, ref_from_entry
from aiagent_mcp_adapter.schema_validation import clone_arguments, compile_schema, validate_arguments
from aiagent_mcp_adapter.sdk_transport import SdkStreamableHttpTransport
from aiagent_mcp_adapter.session_manager import SessionManager
from aiagent_mcp_adapter.telemetry import InMemoryTelemetry, TelemetrySink
from aiagent_mcp_adapter.transport import Credential

from .executors import Destination, ExecutorFailed, ExecutorUnknown

WriteEffectVerifier = Callable[[ToolEntry, NormalizedResult], bool]


@dataclass(frozen=True, slots=True)
class McpCallContext:
    effect_key: str
    tool_ref: ToolRef
    run_id: str
    intent_id: str
    arguments_digest: str
    entry: ToolEntry | None = None
    admission: Any | None = None
    deadline_epoch_s: float | None = None
    write_contract: Any | None = None


@dataclass(slots=True)
class McpToolExecutor:
    store: SnapshotStore
    sessions: SessionManager
    providers: dict[str, ProviderConfig]
    limits: AdapterLimits
    telemetry: TelemetrySink
    authority: Any = None
    allow_write_tools: bool = True
    write_effect_verifier: WriteEffectVerifier | None = None
    provider_resolver: Callable[[str, str, str | None], ProviderConfig | None] | None = None
    write_contract_resolver: Callable[[ToolEntry, McpCallContext], Any] | None = None
    db: Any = None
    profile: str | None = None
    env: Mapping[str, str] | None = None
    context: dict[str, McpCallContext] = field(default_factory=dict)

    def _effective_profile(self) -> str:
        if self.profile is not None:
            return self.profile.strip().lower()
        from aiagent_core import config

        eff_env = self.env if self.env is not None else os.environ
        return config.profile(eff_env).strip().lower()

    def _validate_tool_safety(self, entry: ToolEntry) -> None:
        from .mcp_rollout import validate_mcp_tool_safety

        safety = validate_mcp_tool_safety(
            tool_name=entry.source_name,
            description=entry.description,
            input_schema=entry.input_schema,
        )
        if not safety.safe:
            raise McpError(
                ErrorCode.POLICY_DENIED,
                f"{safety.reason}:{','.join(safety.violations)}",
            )

    def _effective_db(self) -> Any:
        if self.db is not None:
            return self.db
        return getattr(self.authority, "db", None)

    def _check_persistent_write_idempotency(
        self,
        db: Any,
        *,
        entry: ToolEntry,
        ctx: McpCallContext | None,
        idempotency_key: str,
        stage: str,
    ) -> None:
        """Enforce cross-worker, restart-safe write idempotency via agent.side_effect_records (R17-02)."""
        if db is None:
            raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_durable_effect_authority_required")
        cur_intent_id = ctx.intent_id if ctx is not None else ""
        effect_keys = [idempotency_key]
        if ctx is not None and ctx.effect_key and ctx.effect_key != idempotency_key:
            effect_keys.append(ctx.effect_key)
        with db.tx(tenant=entry.tenant_id) as c:
            rows = c.execute(
                "SELECT id, tool_intent_id, outcome_code, attempt_fence "
                "FROM agent.side_effect_records "
                "WHERE tenant_id = %s AND effect_key = ANY(%s::text[]) "
                "ORDER BY attempt_fence ASC FOR UPDATE",
                (entry.tenant_id, effect_keys),
            ).fetchall()
            if not rows:
                if stage == "before_effect_send":
                    raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_effect_record_missing")
                return
            for row in rows:
                outcome = str(row["outcome_code"] or "").upper()
                row_intent = str(row["tool_intent_id"] or "")
                fence = int(row["attempt_fence"] or 0)
                if outcome in ("UNKNOWN", "UNCERTAIN", "FAILED_UNCERTAIN"):
                    raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_unknown_effect_replay_denied")
                if outcome in ("CONFIRMED", "RECONCILED_SENT", "SUCCEEDED", "COMPLETED", "RECONCILED_EXECUTED"):
                    raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_idempotency_replay")
                if cur_intent_id and row_intent != cur_intent_id:
                    raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_idempotency_replay")
                if outcome == "SENDING" and fence > 1:
                    raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_idempotency_replay")

    def _evaluate_write_authority(
        self,
        entry: ToolEntry,
        *,
        ctx: McpCallContext | None = None,
        write_contract: Any | None = None,
        stage: str,
        check_replay: bool = False,
        record_idempotency: bool = False,
    ) -> Any | None:
        del record_idempotency  # Replay protection is persisted exclusively in agent.side_effect_records
        if entry.risk_class == "read":
            return None
        eff_db = self._effective_db()
        eff_profile = self._effective_profile()
        eff_contract = None
        if self.write_contract_resolver is not None and ctx is not None:
            eff_contract = self.write_contract_resolver(entry, ctx)
        elif eff_db is not None and ctx is not None:
            resolver = PostgresMcpWriteContractResolver(
                eff_db,
                write_effect_verifier=self.write_effect_verifier,
                env=self.env,
            )
            eff_contract = resolver(entry, ctx)
        elif eff_profile != "production":
            eff_contract = (
                write_contract if write_contract is not None else (ctx.write_contract if ctx is not None else None)
            )

        must_enforce = (
            eff_profile == "production"
            or eff_db is not None
            or eff_contract is not None
            or self.write_contract_resolver is not None
        )
        if not must_enforce:
            return None
        if eff_contract is None:
            raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_rollout_contract_missing")

        from .mcp_rollout import evaluate_mcp_write_rollout

        if (eff_contract.provider_id or "").strip().lower() != entry.provider_id.strip().lower():
            raise McpError(ErrorCode.BINDING_MISMATCH, "mcp_write_provider_mismatch")
        if (eff_contract.tool_name or "").strip() != entry.source_name.strip():
            raise McpError(ErrorCode.BINDING_MISMATCH, "mcp_write_tool_mismatch")

        decision = evaluate_mcp_write_rollout(
            eff_contract,
            profile=eff_profile,
            env=self.env,
        )
        if not decision.allowed:
            if check_replay and eff_db is not None and ctx is not None and ctx.effect_key:
                # If the effect was already committed/UNKNOWN in side_effect_records, surface canonical replay/UNKNOWN denial first.
                try:
                    self._check_persistent_write_idempotency(
                        eff_db,
                        entry=entry,
                        ctx=ctx,
                        idempotency_key=ctx.effect_key,
                        stage="prepare",
                    )
                except McpError:
                    raise
            raise McpError(
                ErrorCode.POLICY_DENIED,
                f"{decision.reason}:{','.join(decision.unmet_gates)}",
            )

        idem_key = str(eff_contract.idempotency_key or "").strip()
        if check_replay:
            if not idem_key:
                raise McpError(ErrorCode.POLICY_DENIED, "mcp_write_idempotency_key_missing")
            self._check_persistent_write_idempotency(
                eff_db,
                entry=entry,
                ctx=ctx,
                idempotency_key=idem_key,
                stage=stage,
            )
        return eff_contract

    def destination(self) -> Destination | None:
        return None

    def destination_for_tool(self, tool: str, args: dict[str, Any], **_: Any) -> Destination:
        raise ExecutorFailed("mcp_destination_requires_admitted_identity")

    def destination_for_entry(self, entry: ToolEntry) -> Destination:
        provider = self._provider(entry.provider_id, tenant_id=entry.tenant_id, owner_user_id=entry.owner_user_id)
        origin = provider.endpoint_origin
        return Destination(origin.scheme, origin.host, origin.port, "POST")

    async def prepare(
        self,
        *,
        effect_key: str,
        snapshot: RegistrySnapshot,
        entry: ToolEntry,
        run_id: str,
        intent_id: str,
        arguments_digest: str,
        admission: Any | None = None,
        deadline_epoch_s: float | None = None,
        write_contract: Any | None = None,
    ) -> McpCallContext:
        key = (snapshot.tenant_id, snapshot.owner_user_id, snapshot.provider_id)
        if (entry.tenant_id, entry.owner_user_id, entry.provider_id) != key:
            raise ExecutorFailed("mcp_scope_mismatch")
        try:
            pinned = snapshot.entry_by_tool_id(entry.tool_id)
        except McpError as exc:
            raise ExecutorFailed(f"{exc.code}:{exc.detail}") from exc
        if pinned != entry:
            raise ExecutorFailed("mcp_entry_not_in_snapshot")
        try:
            provider = self._provider(entry.provider_id, tenant_id=entry.tenant_id, owner_user_id=entry.owner_user_id)
        except McpError as exc:
            raise ExecutorFailed(f"{exc.code}:{exc.detail}") from exc
        if entry.source_name not in provider.allowed_tools:
            raise ExecutorFailed("mcp_tool_not_allowlisted")
        if entry.risk_class != "read" and not self.allow_write_tools:
            raise ExecutorFailed("mcp_write_tools_disabled")
        if provider.tenant_id != entry.tenant_id or provider.owner_user_id != entry.owner_user_id:
            raise ExecutorFailed("mcp_provider_scope_mismatch")
        if provider.policy_revision != entry.policy_revision:
            raise ExecutorFailed("mcp_policy_revision_changed")
        if provider.credential_version != entry.credential_version:
            raise ExecutorFailed("mcp_credential_version_changed")
        if snapshot.endpoint_fingerprint != provider.endpoint_fingerprint:
            raise ExecutorFailed("mcp_endpoint_fingerprint_changed")
        if self.authority is not None and admission is not None:
            await asyncio.to_thread(self.authority.pin_run, admission, snapshot)
        else:
            await self.store.pin_run(snapshot, run_id=run_id)
        ctx = McpCallContext(
            effect_key=effect_key,
            tool_ref=ref_from_entry(entry),
            run_id=run_id,
            intent_id=intent_id,
            arguments_digest=arguments_digest,
            entry=entry,
            admission=admission,
            deadline_epoch_s=deadline_epoch_s,
            write_contract=write_contract,
        )
        try:
            self._validate_tool_safety(entry)
            self._evaluate_write_authority(
                entry,
                ctx=ctx,
                write_contract=write_contract,
                stage="prepare",
                check_replay=True,
            )
        except McpError as exc:
            raise ExecutorFailed(f"{exc.code}:{exc.detail}") from exc
        self.context[effect_key] = ctx
        return ctx

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("mcp_binding_missing")
        if not permit:
            raise ExecutorFailed("mcp_permit_missing")
        try:
            now_s = time.time()
            local_deadline = now_s + self.limits.call_timeout_s
            deadline_epoch_s = (
                min(ctx.deadline_epoch_s, local_deadline) if ctx.deadline_epoch_s is not None else local_deadline
            )
            if now_s >= deadline_epoch_s:
                raise McpError(ErrorCode.BUDGET_EXCEEDED, "call_deadline_exceeded")
            entry = self._resolve_pinned(ctx)
            provider = self._provider(entry.provider_id, tenant_id=entry.tenant_id, owner_user_id=entry.owner_user_id)
            self._validate_current(provider, entry, ctx)
            self._validate_tool_safety(entry)
            self._evaluate_write_authority(
                entry,
                ctx=ctx,
                stage="execute",
                check_replay=True,
            )
            # Copy before any await: the caller's dict is untrusted mutable input, and the digest
            # must cover exactly the values that reach the wire.
            copied = clone_arguments(args, max_bytes=self.limits.max_request_bytes)
            if digest(copied) != ctx.arguments_digest:
                raise McpError(ErrorCode.BINDING_MISMATCH, "arguments_digest_mismatch")
            compiled = compile_schema(entry.input_schema, self.limits, where="input")
            if compiled.digest != entry.input_digest:
                raise McpError(ErrorCode.SCHEMA_INVALID, "pinned_input_digest_mismatch")
            validate_arguments(compiled, copied)
            binding = CallBinding(
                tool_ref=ctx.tool_ref,
                run_id=ctx.run_id,
                intent_id=ctx.intent_id,
                permit=permit,
                arguments_digest=digest(copied),
                risk_class=entry.risk_class,
                deadline_epoch_s=deadline_epoch_s,
            )
            request = CallRequest(binding=binding, arguments=copied)
            request.check_arguments_digest()
        except McpError as exc:
            raise ExecutorFailed(f"{exc.code}:{exc.detail}") from exc

        async def before_effect_send() -> None:
            # Re-validate the exact values at the send boundary, then fence revocation/TTL/revisions.
            # This is the last adapter-controlled check before the single effect POST.
            validate_arguments(compiled, copied)
            await self._before_effect_send(ctx, deadline_epoch_s)

        async def on_list_changed() -> None:
            # A notification invalidates every pin for this provider. The run must refresh its
            # snapshot; continuing on an old ref is strictly forbidden.
            key = SnapshotKey(provider.tenant_id, provider.owner_user_id, provider.provider_id)
            if self.authority is not None:
                await asyncio.to_thread(self.authority.invalidate_pins, key)
            await self.store.invalidate_pins(key)
            self.telemetry.emit("mcp.tools.list_changed", {"provider_id": provider.provider_id})

        origin_token = _ACTIVE_MCP_ORIGIN.set(provider.endpoint_origin.origin)
        owner_token = _ACTIVE_MCP_OWNER.set(entry.owner_user_id)
        try:
            async with self.sessions.call_slot(
                provider.provider_id,
                deadline_epoch_s=deadline_epoch_s,
            ):
                async with self.sessions.session(
                    provider,
                    on_list_changed=on_list_changed,
                    run_id=ctx.run_id,
                    permit=permit,
                    effect_tool=entry.source_name,
                    effect_arguments_digest=ctx.arguments_digest,
                    before_effect_send=before_effect_send,
                    before_open=lambda: self._before_effect_send(ctx, deadline_epoch_s, record_idempotency=False),
                    expected_credential_version=entry.credential_version,
                    deadline_epoch_s=deadline_epoch_s,
                ) as session:
                    remaining = max(0.001, deadline_epoch_s - time.time())
                    raw = await session.call_tool(entry.source_name, copied, timeout_s=remaining)
            result = normalize_result(
                raw,
                entry=entry,
                limits=self.limits,
                output_schema=entry.output_schema,
            )
            settlement = self._settlement_error(entry, result)
            if settlement is not None:
                raise settlement
        except ExecutorFailed:
            raise
        except McpError as exc:
            self.telemetry.emit(
                "mcp.call.failed",
                {
                    "provider_id": provider.provider_id,
                    "alias": entry.alias,
                    "error_code": str(exc.code),
                    "retryable": exc.retryable,
                    "effect_uncertain": exc.effect_uncertain,
                },
            )
            if entry.risk_class != "read" and (exc.effect_uncertain or exc.code in _CALL_UNCERTAIN_CODES):
                raise ExecutorUnknown(f"{exc.code}:{exc.detail}") from exc
            raise ExecutorFailed(f"{exc.code}:{exc.detail}") from exc
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.telemetry.emit(
                "mcp.call.failed",
                {"provider_id": provider.provider_id, "alias": entry.alias, "error_code": "unclassified"},
            )
            raise ExecutorUnknown("mcp_unclassified_failure") from exc
        finally:
            _ACTIVE_MCP_ORIGIN.reset(origin_token)
            _ACTIVE_MCP_OWNER.reset(owner_token)

        payload = self._payload(entry, result)
        self.telemetry.emit(
            "mcp.call.completed",
            {
                "provider_id": provider.provider_id,
                "alias": entry.alias,
                "status": result.status,
                "effect_uncertain": False,
            },
        )
        return payload

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        """Query durable side_effect_records for an operator- or verifier-recorded receipt (R16-06)."""
        del permit
        db = self._effective_db()
        if db is None or ":" not in effect_key:
            return None
        tenant_id, intent_id = effect_key.split(":", 1)
        if not tenant_id or not intent_id:
            return None

        def _fetch() -> dict[str, Any] | None:
            with db.tx(tenant=tenant_id) as c:
                row = c.execute(
                    "SELECT outcome_code, external_receipt_ref "
                    "FROM agent.side_effect_records "
                    "WHERE tenant_id = %s AND (tool_intent_id::text = %s OR effect_key = %s) "
                    "ORDER BY updated_at DESC, attempt_fence DESC LIMIT 1",
                    (tenant_id, intent_id, effect_key),
                ).fetchone()
                if row is None:
                    return None
                receipt = str(row["external_receipt_ref"] or "").strip()
                outcome = str(row["outcome_code"] or "").upper()
                if receipt and outcome in (
                    "CONFIRMED",
                    "RECONCILED_SENT",
                    "SUCCEEDED",
                    "COMPLETED",
                    "RECONCILED_EXECUTED",
                    "UNKNOWN",
                    "SENDING",
                ):
                    return {"sent": True, "receipt": receipt}
                return None

        return await asyncio.to_thread(_fetch)

    def _resolve_pinned(self, ctx: McpCallContext) -> ToolEntry:
        if self.authority is not None and ctx.admission is not None:
            return cast(ToolEntry, self.authority.resolve_pinned(ctx.admission, ctx.tool_ref))
        return self.store.resolve_pinned(ctx.run_id, ctx.tool_ref)

    def _pinned_endpoint(self, ctx: McpCallContext) -> str:
        if self.authority is not None and ctx.admission is not None:
            pinned = cast(ToolEntry, self.authority.resolve_pinned(ctx.admission, ctx.tool_ref))
            state = self.authority.provider_state(
                SnapshotKey(pinned.tenant_id, pinned.owner_user_id, pinned.provider_id)
            )
            return str(state["endpoint_fingerprint"])
        return self.store.pinned_endpoint_fingerprint(ctx.run_id, ctx.tool_ref)

    def _provider(
        self,
        provider_id: str,
        *,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> ProviderConfig:
        provider = self.providers.get(provider_id)
        if provider is None and self.provider_resolver is not None and tenant_id is not None:
            provider = self.provider_resolver(provider_id, tenant_id, owner_user_id)
        if provider is None:
            raise ExecutorFailed("mcp_provider_unknown")
        return provider

    async def _before_effect_send(
        self, ctx: McpCallContext, deadline_epoch_s: float, *, record_idempotency: bool = True
    ) -> None:
        """Fence the exact tools/call send against revocation, TTL, policy and endpoint changes."""
        if time.time() >= deadline_epoch_s:
            raise McpError(ErrorCode.BUDGET_EXCEEDED, "call_deadline_exceeded")
        entry = self._resolve_pinned(ctx)
        try:
            provider = self._provider(entry.provider_id, tenant_id=entry.tenant_id, owner_user_id=entry.owner_user_id)
        except ExecutorFailed as exc:
            raise McpError(ErrorCode.POLICY_DENIED, str(exc)) from exc
        if self.sessions.is_revoked(provider.provider_id):
            raise McpError(ErrorCode.POLICY_DENIED, "provider_revoked")
        self._validate_current(provider, entry, ctx)
        self._evaluate_write_authority(
            entry,
            ctx=ctx,
            stage="before_effect_send",
            check_replay=True,
            record_idempotency=record_idempotency,
        )

    def _validate_current(self, provider: ProviderConfig, entry: ToolEntry, ctx: McpCallContext) -> None:
        if provider.tenant_id != entry.tenant_id or provider.owner_user_id != entry.owner_user_id:
            raise McpError(ErrorCode.BINDING_MISMATCH, "provider_scope_mismatch")
        if not provider.enabled:
            raise McpError(ErrorCode.ADAPTER_DISABLED, "provider_disabled")
        if entry.risk_class != "read" and not self.allow_write_tools:
            raise McpError(ErrorCode.POLICY_DENIED, "write_tools_disabled")
        if entry.source_name not in provider.allowed_tools:
            raise McpError(ErrorCode.POLICY_DENIED, "tool_not_allowlisted")
        if provider.policy_revision != entry.policy_revision:
            raise McpError(ErrorCode.POLICY_DENIED, "policy_revision_changed")
        if provider.credential_version != entry.credential_version:
            raise McpError(ErrorCode.CREDENTIAL_STALE, "credential_version_changed")
        pinned_endpoint = self._pinned_endpoint(ctx)
        if pinned_endpoint != provider.endpoint_fingerprint:
            raise McpError(ErrorCode.BINDING_MISMATCH, "endpoint_fingerprint_changed")

    def _settlement_error(self, entry: ToolEntry, result: NormalizedResult) -> McpError | None:
        if result.status == "OK" and not result.truncated:
            if entry.risk_class == "read":
                return None
            # An unverified structuredContent payload (e.g. {"success": false} or arbitrary receipt)
            # proves protocol delivery only, never external effect completion.
            if self.write_effect_verifier is not None and self.write_effect_verifier(entry, result):
                return None
            return McpError(ErrorCode.EFFECT_UNCERTAIN, "unverified_write_effect", effect_uncertain=True)
        if entry.risk_class == "read":
            return McpError(
                ErrorCode.TOOL_ERROR if result.status == "TOOL_ERROR" else ErrorCode.RESULT_UNSUPPORTED,
                f"read_result_{result.status.lower()}",
            )
        return McpError(
            ErrorCode.EFFECT_UNCERTAIN,
            f"write_result_{result.status.lower()}",
            effect_uncertain=True,
        )

    def _payload(self, entry: ToolEntry, result: NormalizedResult) -> dict[str, Any]:
        return {
            "mcp": {
                "alias": entry.alias,
                "tool_id": entry.tool_id,
                "status": result.status,
                "text": result.text,
                "structured": result.structured,
                "blocks": [b.model_dump(mode="json", exclude_none=True) for b in result.blocks],
                "truncated": result.truncated,
                "notes": list(result.notes),
            },
            "result_digest": result_fingerprint(result),
        }


_ACTIVE_MCP_ORIGIN: contextvars.ContextVar[str | None] = contextvars.ContextVar("_active_mcp_origin", default=None)
_ACTIVE_MCP_OWNER: contextvars.ContextVar[str | None] = contextvars.ContextVar("_active_mcp_owner", default=None)


class PostgresMcpDynamicResolver:
    """Resolves enabled, owner-approved, pinned MCP providers from `agent.mcp_registered_providers`."""

    def __init__(self, db: Any, *, profile: str) -> None:
        self.db = db
        self.profile = profile

    def resolve(self, provider_id: str, tenant_id: str, owner_user_id: str | None = None) -> ProviderConfig | None:
        if self.db is None or not tenant_id or not provider_id:
            return None
        with self.db.tx(tenant=tenant_id) as c:
            if owner_user_id is not None:
                c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (owner_user_id,))
                rows = c.execute(
                    "SELECT * FROM agent.mcp_registered_providers"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s",
                    (tenant_id, owner_user_id, provider_id),
                ).fetchall()
            else:
                c.execute("SELECT set_config('aiagent.owner_user_id', '', true)")
                rows = c.execute(
                    "SELECT * FROM agent.mcp_registered_providers WHERE tenant_id=%s AND provider_id=%s",
                    (tenant_id, provider_id),
                ).fetchall()
        if len(rows) != 1:
            return None
        row = rows[0]
        if (
            str(row.get("effective_state") or "") != "enabled"
            or str(row.get("desired_state") or "") != "enabled"
            or str(row.get("approval_status") or "") != "approved"
            or int(row.get("generation") or 0) < 1
            or row.get("revoked_at") is not None
        ):
            return None
        auth_mode = str(row.get("auth_mode") or "none")
        if self.profile == "production" and auth_mode != "none":
            from .mcp_rollout import evaluate_mcp_vault_env_readiness

            if not evaluate_mcp_vault_env_readiness(profile=self.profile).allowed:
                return None
        if auth_mode not in ("none", "bearer", "api_key_header"):
            return None
        endpoint_url = str(row.get("endpoint_url") or "")
        allow_loopback = self.profile == "test"
        try:
            origin = parse_endpoint(endpoint_url, allow_loopback=allow_loopback)
        except McpError:
            return None
        is_loopback = origin.scheme == "http" or origin.host in ("127.0.0.1", "::1", "localhost")
        if is_loopback and self.profile != "test":
            return None
        manifest_json = row.get("manifest_json") if isinstance(row.get("manifest_json"), dict) else {}
        cred_header: str | None = None
        if auth_mode == "bearer":
            cred_header = "Authorization"
        elif auth_mode == "api_key_header":
            raw_hdr = manifest_json.get("credentialHeader")
            cred_header = str(raw_hdr).strip() if isinstance(raw_hdr, str) and raw_hdr.strip() else "X-Api-Key"
        try:
            return ProviderConfig(
                provider_id=str(row["provider_id"]),
                tenant_id=str(row["tenant_id"]),
                owner_user_id=str(row["owner_user_id"]),
                display_name=str(row["display_name"]),
                endpoint=endpoint_url,
                transport="streamable_http",
                enabled=True,
                auth_mode=auth_mode,  # type: ignore[arg-type]
                credential_binding_ref=(
                    str(row["credential_binding_ref"]) if row.get("credential_binding_ref") else None
                ),
                credential_header=cred_header,
                credential_version=int(row.get("credential_version") or 1),
                policy_revision=int(row.get("policy_revision") or 1),
                allowed_tools=tuple(row.get("allowed_tools") or ()),
                allow_loopback_for_tests=is_loopback and self.profile == "test",
            )
        except Exception:
            return None


class PostgresMcpWriteContractResolver:
    """Authoritative DB-backed MCP write contract resolver (R17-02).

    Reads Owner Approval (`agent.approval_records`), Tool Intent (`agent.tool_intents`),
    RunFence (`agent.runs`, `agent.tasks`, `agent.schema_control`), and Provider Allowlist
    (`agent.mcp_registered_providers`) strictly from PostgreSQL — never trusting client claims.
    """

    def __init__(
        self,
        db: Any,
        *,
        write_effect_verifier: WriteEffectVerifier | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.db = db
        self.write_effect_verifier = write_effect_verifier
        self.env = env

    def __call__(self, entry: ToolEntry, ctx: McpCallContext) -> Any:
        from .mcp_rollout import McpWriteRolloutContract, _parse_write_allowlist_from_env

        eff_env = os.environ if self.env is None else self.env
        env_allowlist = _parse_write_allowlist_from_env(eff_env)

        if self.db is None or not ctx.intent_id or not ctx.run_id:
            return McpWriteRolloutContract(
                provider_id=entry.provider_id,
                tool_name=entry.source_name,
                allowed_write_tools=env_allowlist,
                owner_approval_id="",
                owner_approved=False,
                write_effect_verifier=self.write_effect_verifier,
                idempotency_key="",
                approval_scope="",
                lease_epoch=None,
                goal_revision=None,
                run_fence_valid=False,
                unknown_state_reconciliation_configured=False,
            )

        with self.db.tx(tenant=entry.tenant_id) as c:
            intent = c.execute(
                "SELECT id, task_id, run_id, tool_key, request_sha256, goal_revision, status_code "
                "FROM agent.tool_intents WHERE tenant_id=%s AND id=%s",
                (entry.tenant_id, ctx.intent_id),
            ).fetchone()
            if intent is None or str(intent["run_id"]) != ctx.run_id or str(intent["tool_key"]) != entry.alias:
                return McpWriteRolloutContract(
                    provider_id=entry.provider_id,
                    tool_name=entry.source_name,
                    allowed_write_tools=env_allowlist,
                    owner_approval_id="",
                    owner_approved=False,
                    write_effect_verifier=self.write_effect_verifier,
                    idempotency_key="",
                    approval_scope="",
                    lease_epoch=None,
                    goal_revision=None,
                    run_fence_valid=False,
                    unknown_state_reconciliation_configured=(self.db is not None),
                )

            run_row = c.execute(
                "SELECT r.status_code, r.lease_epoch, r.cancel_requested, r.pause_requested, "
                "r.restore_incarnation, coalesce(r.lease_expires_at > clock_timestamp(), false) AS lease_valid, "
                "t.goal_revision, t.owner_user_id, t.workspace_id, "
                "s.restore_incarnation AS cur_inc, "
                "agent.scope_active(r.tenant_id, t.owner_user_id, t.workspace_id) AS scope_ok "
                "FROM agent.runs r JOIN agent.tasks t ON t.tenant_id=r.tenant_id AND t.id=r.task_id "
                "CROSS JOIN agent.schema_control s "
                "WHERE r.tenant_id=%s AND r.id=%s",
                (entry.tenant_id, ctx.run_id),
            ).fetchone()

            apr_row = c.execute(
                "SELECT id, decision_code, request_sha256, goal_revision, owner_user_id, "
                "(expires_at IS NOT NULL AND expires_at <= now()) AS expired "
                "FROM agent.approval_records WHERE tenant_id=%s AND tool_intent_id=%s",
                (entry.tenant_id, ctx.intent_id),
            ).fetchone()

            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (entry.owner_user_id,))
            reg_row = c.execute(
                "SELECT effective_state, desired_state, approval_status, revoked_at, allowed_tools "
                "FROM agent.mcp_registered_providers "
                "WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s",
                (entry.tenant_id, entry.owner_user_id, entry.provider_id),
            ).fetchone()

        lease_epoch: int | None = None
        goal_revision: int | None = None
        run_fence_valid = False
        workspace_id = ""
        if run_row is not None:
            lease_epoch = int(run_row["lease_epoch"])
            goal_revision = int(run_row["goal_revision"])
            workspace_id = str(run_row["workspace_id"] or "")
            terminal_states = {
                "COMPLETED",
                "SUCCEEDED",
                "FAILED",
                "CANCELLED",
                "CANCELLING",
                "EXPIRED",
                "BUDGET_EXHAUSTED",
                "PAUSED",
            }
            adm = ctx.admission
            adm_lease_ok = adm is None or int(getattr(adm, "lease_epoch", -1)) == lease_epoch
            adm_goal_ok = adm is None or int(getattr(adm, "goal_revision", -1)) == goal_revision
            intent_status_ok = str(intent["status_code"] or "") in (
                "PENDING_APPROVAL",
                "APPROVED",
                "SENDING",
            )
            run_fence_valid = (
                intent_status_ok
                and str(run_row["status_code"]) not in terminal_states
                and not bool(run_row["cancel_requested"])
                and not bool(run_row["pause_requested"])
                and bool(run_row["lease_valid"])
                and bool(run_row["scope_ok"])
                and int(run_row["restore_incarnation"]) == int(run_row["cur_inc"])
                and str(run_row["owner_user_id"]) == entry.owner_user_id
                and int(intent["goal_revision"]) == goal_revision
                and adm_lease_ok
                and adm_goal_ok
            )

        owner_approval_id = ""
        owner_approved = False
        if apr_row is not None and run_row is not None:
            owner_approval_id = str(apr_row["id"] or "")
            owner_approved = (
                str(intent["status_code"] or "") in ("PENDING_APPROVAL", "APPROVED", "SENDING")
                and str(apr_row["decision_code"] or "") == "APPROVED"
                and not bool(apr_row["expired"])
                and str(apr_row["owner_user_id"]) == entry.owner_user_id
                and str(apr_row["request_sha256"]) == str(intent["request_sha256"])
                and int(apr_row["goal_revision"]) == int(run_row["goal_revision"])
            )

        effective_allowlist = env_allowlist
        if reg_row is not None:
            reg_active = (
                str(reg_row["effective_state"] or "") == "enabled"
                and str(reg_row["desired_state"] or "") == "enabled"
                and str(reg_row["approval_status"] or "") == "approved"
                and reg_row["revoked_at"] is None
            )
            reg_tools = {str(t).strip() for t in (reg_row["allowed_tools"] or ()) if str(t).strip()}
            if not reg_active or entry.source_name not in reg_tools:
                effective_allowlist = frozenset()

        idem_key = ctx.effect_key or f"{entry.tenant_id}:{intent['id']}"
        approval_scope = (
            f"tenant:{entry.tenant_id}:owner:{entry.owner_user_id}:workspace:{workspace_id}:"
            f"provider:{entry.provider_id}:tool:{entry.source_name}:arg_digest:{ctx.arguments_digest}"
            if (owner_approved and workspace_id and ctx.arguments_digest)
            else ""
        )

        return McpWriteRolloutContract(
            provider_id=entry.provider_id,
            tool_name=entry.source_name,
            allowed_write_tools=effective_allowlist,
            owner_approval_id=owner_approval_id,
            owner_approved=owner_approved,
            write_effect_verifier=self.write_effect_verifier,
            idempotency_key=idem_key,
            approval_scope=approval_scope,
            lease_epoch=lease_epoch,
            goal_revision=goal_revision,
            run_fence_valid=run_fence_valid,
            unknown_state_reconciliation_configured=(self.db is not None),
        )


_CALL_UNCERTAIN_CODES = frozenset({ErrorCode.RESULT_TRUNCATED, ErrorCode.OUTPUT_SCHEMA_MISMATCH})


class SentinelControlPermitIssuer:
    """Issues short-lived Sentinel permits exclusively for non-effect MCP session control traffic."""

    def __init__(
        self,
        sentinel: Any,
        providers: dict[str, ProviderConfig],
        *,
        provider_resolver: Callable[[str, str, str | None], ProviderConfig | None] | None = None,
    ) -> None:
        self._sentinel = sentinel
        self._providers = providers
        self._provider_resolver = provider_resolver

    async def issue(self, *, provider_id: str, tenant_id: str, target: EgressTarget, purpose: str) -> str:
        from aiagent_domain.rpcwire import RpcError

        provider = self._providers.get(provider_id)
        if provider is None and self._provider_resolver is not None:
            provider = self._provider_resolver(provider_id, tenant_id, _ACTIVE_MCP_OWNER.get())
        if provider is None or provider.tenant_id != tenant_id:
            raise McpError(ErrorCode.BINDING_MISMATCH, "control_provider_mismatch")
        method = "GET" if purpose == "mcp_stream" else ("DELETE" if purpose == "mcp_close" else "POST")
        try:
            return str(
                await asyncio.to_thread(
                    self._sentinel.authorize_mcp_control,
                    tenant_id,
                    provider.owner_user_id,
                    provider_id,
                    target.scheme,
                    target.host,
                    target.port,
                    method,
                    purpose,
                )
            )
        except McpError:
            raise
        except RpcError as exc:
            raise McpError(ErrorCode.EGRESS_PRE_SEND_DENIED, f"sentinel_denied:{exc.code}") from exc
        except Exception as exc:
            raise McpError(ErrorCode.EGRESS_PRE_SEND_DENIED, f"sentinel_denied:{type(exc).__name__}") from exc


def mcp_vault_crypto_from_env() -> Any:
    """Load AEAD keyring for MCP credentials when explicitly configured (supports *_FILE in production)."""
    from aiagent_connectors.credentials import CredentialVaultCrypto
    from aiagent_core import config
    from aiagent_core.logging import register_secret

    for ring_var in ("AIAGENT_MCP_VAULT_KEYS", "AIAGENT_MCP_KEYS", "AIAGENT_CONNECTOR_KEYS"):
        ring_secret = config.secret(ring_var, required=False)
        if ring_secret is not None:
            return CredentialVaultCrypto._from_ring_json(ring_secret.reveal())
    for single_var, ver_var in (
        ("AIAGENT_MCP_VAULT_KEY", "AIAGENT_MCP_VAULT_KEY_VERSION"),
        ("AIAGENT_MCP_KEY", "AIAGENT_MCP_KEY_VERSION"),
        ("AIAGENT_CONNECTOR_KEY", "AIAGENT_CONNECTOR_KEY_VERSION"),
    ):
        single = config.secret(single_var, required=False)
        if single is not None:
            raw_hex = single.reveal().strip()
            kb = bytes.fromhex(raw_hex)
            register_secret(raw_hex)
            kv = os.environ.get(ver_var, "v1").strip() or "v1"
            return CredentialVaultCrypto({kv: kb}, kv)
    return None


class VaultMcpCredentialBroker:
    """AEAD DB/Vault-backed MCP Credential Broker reading/sealing `agent.mcp_credential_refs`."""

    def __init__(self, db: Any, crypto: Any) -> None:
        self.db = db
        self.crypto = crypto

    @staticmethod
    def _aad(
        *,
        tenant_id: str,
        owner_user_id: str,
        credential_binding_ref: str,
        provider_id: str,
        auth_mode: str,
        header_name: str,
        bound_origin: str,
        key_version: str,
        credential_version: int,
    ) -> bytes:
        return (
            f"mcp-cred-v1|{tenant_id}|{owner_user_id}|{credential_binding_ref}|"
            f"{provider_id}|{auth_mode}|{header_name}|{bound_origin}|{key_version}|{credential_version}"
        ).encode()

    @staticmethod
    def _expected_header(provider: ProviderConfig) -> str:
        return provider.credential_header or ("Authorization" if provider.auth_mode == "bearer" else "")

    def store_credential(
        self,
        provider: ProviderConfig,
        secret_value: str,
        *,
        expires_at: str | None = None,
    ) -> None:
        from aiagent_core.logging import register_secret

        if provider.auth_mode == "none" or not provider.credential_binding_ref or not secret_value:
            raise McpError(ErrorCode.CONFIG_INVALID, "invalid_mcp_credential_binding")
        register_secret(secret_value)
        header_name = self._expected_header(provider)
        bound_origin = provider.endpoint_origin.origin
        kv = self.crypto.active_key_id
        aad = self._aad(
            tenant_id=provider.tenant_id,
            owner_user_id=provider.owner_user_id,
            credential_binding_ref=provider.credential_binding_ref,
            provider_id=provider.provider_id,
            auth_mode=provider.auth_mode,
            header_name=header_name,
            bound_origin=bound_origin,
            key_version=kv,
            credential_version=provider.credential_version,
        )
        plaintext = json.dumps({"secret": secret_value}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        key_ver, nonce, ct = self.crypto.seal(plaintext, aad, key_version=kv)
        with self.db.tx(tenant=provider.tenant_id) as c:
            existing = c.execute(
                "SELECT state FROM agent.mcp_credential_refs"
                " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s FOR UPDATE",
                (provider.tenant_id, provider.owner_user_id, provider.credential_binding_ref),
            ).fetchone()
            if existing is not None and existing["state"] == "REVOKED":
                raise McpError(ErrorCode.POLICY_DENIED, "credential_revoked")
            c.execute(
                "INSERT INTO agent.mcp_credential_refs(tenant_id, owner_user_id, credential_binding_ref, provider_id,"
                " auth_mode, header_name, bound_origin, credential_version, key_version, sealed_nonce,"
                " sealed_ciphertext, state, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'ACTIVE',%s)"
                " ON CONFLICT (tenant_id, owner_user_id, credential_binding_ref) DO UPDATE SET"
                " provider_id=EXCLUDED.provider_id, auth_mode=EXCLUDED.auth_mode, header_name=EXCLUDED.header_name,"
                " bound_origin=EXCLUDED.bound_origin, credential_version=EXCLUDED.credential_version,"
                " key_version=EXCLUDED.key_version, sealed_nonce=EXCLUDED.sealed_nonce,"
                " sealed_ciphertext=EXCLUDED.sealed_ciphertext, state='ACTIVE', expires_at=EXCLUDED.expires_at,"
                " revoked_at=NULL, updated_at=clock_timestamp()",
                (
                    provider.tenant_id,
                    provider.owner_user_id,
                    provider.credential_binding_ref,
                    provider.provider_id,
                    provider.auth_mode,
                    header_name,
                    bound_origin,
                    provider.credential_version,
                    key_ver,
                    nonce,
                    ct,
                    expires_at,
                ),
            )

    def revoke_credential(self, *, tenant_id: str, owner_user_id: str, credential_binding_ref: str) -> bool:
        with self.db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "UPDATE agent.mcp_credential_refs SET state='REVOKED', credential_version=credential_version+1,"
                " sealed_nonce=NULL, sealed_ciphertext=NULL, revoked_at=clock_timestamp(), updated_at=clock_timestamp()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s RETURNING credential_binding_ref",
                (tenant_id, owner_user_id, credential_binding_ref),
            ).fetchone()
        return row is not None

    def _resolve_sync(self, provider: ProviderConfig) -> Credential | None:
        from datetime import UTC, datetime

        from aiagent_connectors.contracts import CredentialAccessError
        from aiagent_core.logging import register_secret

        if provider.auth_mode == "none":
            return None
        if not provider.credential_binding_ref:
            raise McpError(ErrorCode.CREDENTIAL_UNAVAILABLE, "credential_binding_ref_missing")
        with self.db.tx(tenant=provider.tenant_id) as c:
            row = c.execute(
                "SELECT provider_id, auth_mode, header_name, bound_origin, credential_version,"
                " key_version, sealed_nonce, sealed_ciphertext, state, expires_at"
                " FROM agent.mcp_credential_refs"
                " WHERE tenant_id=%s AND owner_user_id=%s AND credential_binding_ref=%s",
                (provider.tenant_id, provider.owner_user_id, provider.credential_binding_ref),
            ).fetchone()
        if row is None:
            raise McpError(ErrorCode.CREDENTIAL_UNAVAILABLE, "credential_not_found")
        if str(row["provider_id"]) != provider.provider_id:
            raise McpError(ErrorCode.BINDING_MISMATCH, "credential_provider_mismatch")
        if str(row["auth_mode"]) != provider.auth_mode:
            raise McpError(ErrorCode.BINDING_MISMATCH, "credential_auth_mode_mismatch")
        expected_header = self._expected_header(provider)
        if str(row["header_name"]) != expected_header:
            raise McpError(ErrorCode.BINDING_MISMATCH, "credential_header_mismatch")
        if str(row["bound_origin"]) != provider.endpoint_origin.origin:
            raise McpError(ErrorCode.BINDING_MISMATCH, "credential_origin_mismatch")
        if str(row["state"]) == "REVOKED":
            raise McpError(ErrorCode.POLICY_DENIED, "credential_revoked")
        if str(row["state"]) != "ACTIVE" or row["sealed_nonce"] is None or row["sealed_ciphertext"] is None:
            raise McpError(ErrorCode.CREDENTIAL_UNAVAILABLE, "credential_unavailable")
        exp = row.get("expires_at")
        if exp is not None:
            exp_dt = exp if isinstance(exp, datetime) else datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=UTC)
            if exp_dt.astimezone(UTC) <= datetime.now(UTC):
                raise McpError(ErrorCode.CREDENTIAL_STALE, "credential_expired")
        if int(row["credential_version"]) != provider.credential_version:
            raise McpError(ErrorCode.CREDENTIAL_STALE, "credential_version_mismatch")
        aad = self._aad(
            tenant_id=provider.tenant_id,
            owner_user_id=provider.owner_user_id,
            credential_binding_ref=provider.credential_binding_ref,
            provider_id=provider.provider_id,
            auth_mode=provider.auth_mode,
            header_name=expected_header,
            bound_origin=provider.endpoint_origin.origin,
            key_version=str(row["key_version"]),
            credential_version=int(row["credential_version"]),
        )
        try:
            plaintext = self.crypto.unseal(
                str(row["key_version"]), bytes(row["sealed_nonce"]), bytes(row["sealed_ciphertext"]), aad
            )
            doc = json.loads(plaintext.decode("utf-8"))
            secret_val = str(doc.get("secret") or "")
        except (CredentialAccessError, UnicodeDecodeError, ValueError) as exc:
            raise McpError(ErrorCode.CREDENTIAL_UNAVAILABLE, "credential_integrity_failure") from exc
        if not secret_val:
            raise McpError(ErrorCode.CREDENTIAL_UNAVAILABLE, "credential_empty")
        register_secret(secret_val)
        return Credential(header_name=expected_header, value=secret_val, version=int(row["credential_version"]))

    async def resolve(self, provider: ProviderConfig, *, run_id: str | None = None) -> Credential | None:
        del run_id
        if provider.auth_mode == "none":
            return None
        return await asyncio.to_thread(self._resolve_sync, provider)


def mcp_vault_availability_decision(
    *, profile: str | None = None, env: Mapping[str, str] | None = None
) -> tuple[bool, str]:
    """Fail-closed MCP Vault production ActivationContract decision (SPEC-GAP-0054)."""
    from aiagent_core import config

    from .mcp_rollout import evaluate_mcp_vault_env_readiness

    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    eff_env = os.environ if env is None else env
    if config.unlock_all_enabled(eff_env):
        return True, "OK_UNLOCK_ALL"
    if eff_profile == "production":
        dec = evaluate_mcp_vault_env_readiness(
            profile=eff_profile,
            env=eff_env,
            vault_keyring_configured=mcp_vault_crypto_from_env() is not None,
        )
        return dec.allowed, dec.reason
    crypto_ok = mcp_vault_crypto_from_env() is not None
    return crypto_ok, "OK" if crypto_ok else "MCP_VAULT_KEY_MISSING"


def mcp_from_env(
    db: Any,
    sentinel: Any = None,
    *,
    allow_write_tools: bool = False,
    write_effect_verifier: WriteEffectVerifier | None = None,
) -> McpToolExecutor | None:
    """Build the fail-closed read-only MCP executor when `AIAGENT_MCP_ENABLED=1`.

    Compatibility policy (CON-01):
    - Legacy pre-Wave-3 admin-vetted static `AIAGENT_MCP_PROVIDERS_JSON` read-only `auth_mode="none"`
      MCP remains gated by `AIAGENT_MCP_ENABLED=1` + `MCP_ADAPTER_ENABLED=1` + `0030` DB authority +
      `AIAGENT_EGRESS_PROXY` + `RefusingCredentialBroker`.
    - Wave 3 Vault MCP credential resolution (`VaultMcpCredentialBroker` / non-`none` `auth_mode`)
      and write tools (`allow_write_tools=True`) are HARD-OFF in `production`.
    """
    from aiagent_core import config

    from .mcp_authority import PostgresMcpAuthority

    _unlock_all = config.unlock_all_enabled()
    _explicit_mcp = os.environ.get("AIAGENT_MCP_ENABLED", "").strip() == "1"
    if not _unlock_all and not _explicit_mcp:
        return None
    if (
        _unlock_all
        and not _explicit_mcp
        and (db is None or sentinel is None or not os.environ.get("AIAGENT_EGRESS_PROXY", "").strip())
    ):
        return None
    if not _unlock_all and not adapter_enabled():
        raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires MCP_ADAPTER_ENABLED=1")
    eff_profile = config.profile()
    if (
        eff_profile == "production"
        and not config.unlock_all_enabled()
        and allow_write_tools
        and (os.environ.get("AIAGENT_MCP_WRITE_PRODUCTION_ENABLED", "").strip() != "1" or write_effect_verifier is None)
    ):
        raise config.ConfigError("mcp_write_tools_forbidden_in_production")
    if db is None:
        raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires Postgres database connection")
    if sentinel is None:
        raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires Sentinel authority")
    if allow_write_tools and write_effect_verifier is None:
        raise config.ConfigError("allow_write_tools requires an independent write_effect_verifier")
    proxy_url = os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
    if not proxy_url:
        raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires AIAGENT_EGRESS_PROXY")

    authority = PostgresMcpAuthority(db, require_core_run=True)
    if not authority.schema_ready():
        raise config.ConfigError("AIAGENT_MCP_ENABLED=1 requires applied 0001_initial (MCP authority) migration")

    raw_providers = os.environ.get("AIAGENT_MCP_PROVIDERS_JSON", "").strip()
    items: list[dict[str, Any]]
    if not raw_providers:
        items = []
    else:
        try:
            parsed = json.loads(raw_providers)
        except json.JSONDecodeError as exc:
            raise config.ConfigError(f"invalid AIAGENT_MCP_PROVIDERS_JSON: {exc}") from exc

        if isinstance(parsed, dict):
            items = []
            for k, v in parsed.items():
                if not isinstance(v, dict):
                    raise config.ConfigError("AIAGENT_MCP_PROVIDERS_JSON entries must be objects")
                if "provider_id" in v and str(v["provider_id"]) != str(k):
                    raise config.ConfigError(f"AIAGENT_MCP_PROVIDERS_JSON key {k!r} mismatches provider_id")
                items.append({"provider_id": str(k), **v})
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise config.ConfigError("AIAGENT_MCP_PROVIDERS_JSON must be a JSON list or object")

    providers: dict[str, ProviderConfig] = {}
    for item in items:
        if not isinstance(item, dict):
            raise config.ConfigError("AIAGENT_MCP_PROVIDERS_JSON entries must be objects")
        cfg = ProviderConfig(**item)
        if cfg.provider_id in providers:
            raise config.ConfigError(f"duplicate MCP provider_id: {cfg.provider_id}")
        if eff_profile == "production":
            if cfg.allow_loopback_for_tests:
                raise config.ConfigError("mcp_loopback_forbidden_in_production")
            if cfg.auth_mode != "none":
                vault_ok, vault_reason = mcp_vault_availability_decision(profile=eff_profile)
                if not vault_ok:
                    raise config.ConfigError(f"mcp_vault_credentials_forbidden_in_production:{vault_reason}")
        providers[cfg.provider_id] = cfg

    limits = AdapterLimits()
    dynamic_resolver = PostgresMcpDynamicResolver(db, profile=eff_profile)
    control_issuer = SentinelControlPermitIssuer(sentinel, providers, provider_resolver=dynamic_resolver.resolve)
    allowed_origins = frozenset(p.endpoint_origin.origin for p in providers.values())
    allow_loopback = eff_profile == "test" or (
        eff_profile != "production" and any(p.allow_loopback_for_tests for p in providers.values())
    )
    egress = ForwardProxyEgress(
        proxy_url,
        permit_issuer=control_issuer,
        allowed_origins=allowed_origins,
        allow_loopback=allow_loopback,
        connect_timeout_s=limits.connect_timeout_s,
        origin_checker=lambda origin: _ACTIVE_MCP_ORIGIN.get() == origin,
    )
    transport = SdkStreamableHttpTransport(egress, permit_issuer=control_issuer)
    vault_allowed, _ = mcp_vault_availability_decision(profile=eff_profile)
    vault_crypto = mcp_vault_crypto_from_env() if vault_allowed else None
    broker: CredentialBroker = (
        VaultMcpCredentialBroker(db, vault_crypto) if vault_crypto is not None else RefusingCredentialBroker()
    )
    sessions = SessionManager(transport, broker, limits)
    write_contract_resolver = PostgresMcpWriteContractResolver(
        db,
        write_effect_verifier=write_effect_verifier,
    )
    return McpToolExecutor(
        store=SnapshotStore(limits),
        sessions=sessions,
        providers=providers,
        limits=limits,
        telemetry=InMemoryTelemetry(),
        authority=authority,
        allow_write_tools=allow_write_tools,
        write_effect_verifier=write_effect_verifier,
        provider_resolver=dynamic_resolver.resolve,
        write_contract_resolver=write_contract_resolver,
        db=db,
        profile=eff_profile,
    )
