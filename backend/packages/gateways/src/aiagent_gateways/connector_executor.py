"""Gateway-mediated, owner-scoped read-only Connector Tool Executor (AI-05 + X-P05)."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from aiagent_connectors.adapters import BUILTIN_STATIC_MANIFESTS
from aiagent_connectors.contracts import (
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorManifest,
    ConnectorScope,
    CredentialAccessError,
    EvidenceRef,
    NormalizedObservation,
    PaginationCoverage,
    canonical_request_digest,
)
from aiagent_connectors.credentials import CredentialVaultCrypto
from aiagent_connectors.dispatcher import (
    EgressDestination,
    ForwardProxyConnectorTransport,
    build_operation_target,
)
from aiagent_connectors.service import ConnectorService, connector_availability_decision
from aiagent_connectors.store import ConnectorStore, InMemoryConnectorStore, PostgresConnectorStore
from aiagent_connectors.x_v2.agent_tools import X_AGENT_TOOL_SPECS, XAgentToolDispatcher
from aiagent_connectors.x_v2.composition import XConnectorRuntimeBundle, build_x_connector_bundle
from aiagent_connectors.x_v2.contracts import XExecutionContext, XProviderError
from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain.canonical import sha256_bytes

from .executors import Destination, ExecutorFailed, ExecutorUnknown

_EMPTY_BODY_SHA256 = sha256_bytes(b"")
_X_V2_PROVIDER_ID = "x_v2"


class ConnectorToolExecutor:
    """Executes published, read-only connectors through Tool Gateway + Sentinel Forward Proxy."""

    def __init__(
        self,
        db: Database | None,
        *,
        proxy_url: str | None = None,
        crypto: CredentialVaultCrypto | None = None,
        service: ConnectorService | None = None,
        store: ConnectorStore | None = None,
        static_manifests: tuple[ConnectorManifest, ...] = BUILTIN_STATIC_MANIFESTS,
        sentinel: Any = None,
        allow_insecure_for_tests: bool = False,
        x_tool_dispatcher: XAgentToolDispatcher | None = None,
        x_bundle: XConnectorRuntimeBundle | None = None,
    ) -> None:
        self.db = db
        self.sentinel = sentinel
        eff_store = store or (PostgresConnectorStore(db) if db is not None else InMemoryConnectorStore())
        eff_crypto = crypto or CredentialVaultCrypto.from_env(allow_ephemeral_test_key=(config.profile() == "test"))
        self.service = service or ConnectorService(
            store=eff_store,
            crypto=eff_crypto,
            transport=ForwardProxyConnectorTransport(proxy_url=proxy_url),
            static_manifests=static_manifests,
            allow_insecure_for_tests=allow_insecure_for_tests,
        )
        self.x_bundle: XConnectorRuntimeBundle | None = x_bundle
        if x_tool_dispatcher is not None:
            self.x_tool_dispatcher: XAgentToolDispatcher | None = x_tool_dispatcher
        elif x_bundle is not None:
            self.x_tool_dispatcher = x_bundle.tool_dispatcher
        elif db is not None or proxy_url is not None:
            try:
                self.x_bundle = build_x_connector_bundle(
                    profile=config.profile(),
                    crypto=eff_crypto,
                    egress_proxy_url=proxy_url,
                    connector_service=self.service,
                )
                self.x_tool_dispatcher = self.x_bundle.tool_dispatcher
            except XProviderError:
                self.x_bundle = None
                self.x_tool_dispatcher = None
        else:
            self.x_tool_dispatcher = None
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None

    def _scope_for_claim(self, claim: Claim) -> ConnectorScope:
        if self.db is None:
            raise ExecutorFailed("CONNECTOR_DB_UNAVAILABLE")
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as exc:
                raise ExecutorFailed(exc.code) from exc
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (claim.tenant_id, claim.task_id, claim.owner_user_id),
            ).fetchone()
            if task is None:
                raise ExecutorFailed("SCOPE_REVOKED")
            workspace_id = str(task["workspace_id"])
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")
        return ConnectorScope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            workspace_id=workspace_id,
        )

    def _has_enabled_x_v2_provider(self, tenant_id: str) -> bool:
        if self.x_tool_dispatcher is None:
            return False
        router = getattr(self.x_tool_dispatcher, "_router", None)
        registry = getattr(router, "_registry", None)
        if registry is None:
            return True
        return any(registry.is_enabled(tenant_id, pid) for pid in registry.list_providers())

    def _has_active_x_v2_connection(self, scope: ConnectorScope) -> bool:
        if self.x_tool_dispatcher is None:
            return False
        router = getattr(self.x_tool_dispatcher, "_router", None)
        registry = getattr(router, "_registry", None)
        if registry is not None and not any(
            registry.is_enabled(scope.tenant_id, pid) for pid in registry.list_providers()
        ):
            return False
        if bool(getattr(self.x_tool_dispatcher, "_official_api_configured", False)):
            return True
        from aiagent_connectors.x_v2.contracts import XConnectionState

        active_states = {XConnectionState.CONNECTED_READ_ONLY, XConnectionState.CONNECTED_READ_WRITE}
        lifecycle = getattr(self.x_bundle, "lifecycle", None) if self.x_bundle is not None else None
        if lifecycle is not None:
            for pid in ("twifork", "twscrape", "official_x_api"):
                snap = lifecycle.get_ui_status(
                    scope.tenant_id,
                    scope.owner_user_id,
                    pid,
                    workspace_id=scope.workspace_id,
                )
                if getattr(snap, "state", None) in active_states:
                    return True
        cred_broker = getattr(self.x_bundle, "credential_broker", None) if self.x_bundle is not None else None
        if cred_broker is not None:
            for pid in ("twifork", "twscrape", "official_x_api"):
                conn_rec = cred_broker.get_connection_record(
                    tenant_id=scope.tenant_id,
                    owner_id=scope.owner_user_id,
                    workspace_id=scope.workspace_id,
                    provider_id=pid,
                )
                if conn_rec is not None and getattr(conn_rec, "status", None) == "active":
                    return True
        return False

    def list_run_connectors(self, claim: Claim) -> list[dict[str, Any]]:
        if not connector_availability_decision(profile=config.profile())[0]:
            return []
        try:
            scope = self._scope_for_claim(claim)
        except ExecutorFailed:
            return []
        published = self.service.list_published_for_run(scope)
        if self.x_tool_dispatcher is not None and self._has_active_x_v2_connection(scope):
            x_ops = [
                {
                    "operationId": meta["operationId"],
                    "description": meta["description"],
                    "inputSchema": meta["inputSchema"],
                    "readOnly": True,
                    "capability": meta["capability"],
                }
                for meta in self.x_tool_dispatcher.gateway_tool_metadata()
            ]
            published.append(
                {
                    "providerId": _X_V2_PROVIDER_ID,
                    "displayName": "X Connector 2.0",
                    "version": "2.0.0",
                    "origin": "https://x.com",
                    "eligibility": "ready",
                    "operations": x_ops,
                }
            )
        return published

    def destination_for_tool(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        bound_form: Any = None,
        claim: Claim | None = None,
        intent: dict[str, Any] | None = None,
    ) -> Destination | None:
        del tool, bound_form, intent
        provider_id = str(args.get("providerId") or "")
        operation_id = str(args.get("operationId") or "")
        op_args = dict(args.get("arguments") or {})
        eff_pid = provider_id or None
        allowed, reason = connector_availability_decision(profile=config.profile(), provider_id=eff_pid)
        if not allowed:
            raise ExecutorFailed(reason)
        if claim is None:
            raise ExecutorFailed("CLAIM_REQUIRED")
        scope = self._scope_for_claim(claim)

        if provider_id == _X_V2_PROVIDER_ID:
            if self.x_tool_dispatcher is None:
                raise ExecutorFailed("X_V2_UNCONFIGURED")
            if operation_id not in X_AGENT_TOOL_SPECS:
                raise ExecutorFailed("UNSUPPORTED_OPERATION")
            if not self._has_enabled_x_v2_provider(scope.tenant_id):
                raise ExecutorFailed("CONNECTOR_DISABLED")
            # X v2 providers enforce SentinelEgressPolicy per outbound request.
            return None

        try:
            manifest, op, _ = self.service.registry.resolve_for_execution(scope, provider_id, operation_id)
            target_url, target_path, _, _, body_bytes = build_operation_target(
                manifest, op, op_args, cursor=None, page_number=1
            )
            conn = self.service.store.get_connection(scope, manifest.provider_id)
            if conn is not None and not conn.enabled:
                raise ExecutorFailed("CONNECTOR_DISABLED")
            if op.credential_type != "none":
                cred_ref = conn.credential_ref if conn is not None else None
                cred_status = self.service.broker.inspect_status(
                    scope,
                    cred_ref,
                    provider_id=manifest.provider_id,
                    bound_origin=manifest.origin,
                    required_scope=op.scope,
                    credential_type=op.credential_type,
                )
                if cred_status.reason_code in (
                    "CREDENTIAL_NOT_FOUND",
                    "PROVIDER_MISMATCH",
                    "ORIGIN_MISMATCH",
                    "AUTH_REVOKED",
                    "INSUFFICIENT_SCOPE",
                ):
                    raise ExecutorFailed(cred_status.reason_code)
                if not cred_status.available:
                    # Skip allocating a Sentinel permit when no credential exists; execute() fails closed cleanly.
                    return None
        except ConnectorError as exc:
            raise ExecutorFailed(exc.code) from exc

        parsed = urlsplit(target_url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        body_sha = sha256_bytes(body_bytes) if body_bytes is not None else _EMPTY_BODY_SHA256
        return Destination(
            scheme=scheme,
            host=host,
            port=port,
            method=op.method,
            target_path=target_path,
            body_sha256=body_sha,
        )

    async def _execute_x_v2(
        self,
        scope: ConnectorScope,
        claim: Claim,
        *,
        root_run_id: str | None = None,
        operation_id: str,
        op_args: dict[str, Any],
        max_pages_ovr: Any,
        max_items_ovr: Any,
    ) -> dict[str, Any]:
        if self.x_tool_dispatcher is None:
            raise ExecutorFailed("X_V2_UNCONFIGURED")
        call_args = dict(op_args)
        call_args.pop("written_permission_attested", None)
        written_perm = False  # X-P03: never trust caller boolean; enforced by XPermissionAuthority
        user_consent = bool(call_args.pop("user_consent_attested", True))
        cred_ref_raw = call_args.pop("credential_ref", None)
        cred_ref = str(cred_ref_raw) if isinstance(cred_ref_raw, str) and cred_ref_raw.strip() else None

        if isinstance(max_pages_ovr, int) and "max_pages" not in call_args:
            call_args["max_pages"] = max_pages_ovr
        if isinstance(max_items_ovr, int) and "max_posts" not in call_args:
            call_args["max_posts"] = max_items_ovr

        fence_checker = None
        rfa = getattr(self.x_bundle, "run_fence_authority", None) if self.x_bundle is not None else None
        if rfa is not None:
            fence_checker = rfa.as_checker()
        elif self.db is not None:
            from aiagent_connectors.x_v2.run_fence import PostgresRunFenceAuthority

            fence_checker = PostgresRunFenceAuthority(self.db).as_checker()

        x_ctx = XExecutionContext(
            tenant_id=scope.tenant_id,
            owner_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            principal_kind="user_run",
            task_id=claim.task_id,
            run_id=claim.run_id,
            root_run_id=root_run_id or claim.run_id,
            run_lease_epoch=claim.lease_epoch,
            expected_lease_epoch=claim.lease_epoch,
            goal_revision=claim.goal_revision,
            worker_ref=claim.worker_ref,
            written_permission_attested=written_perm,
            user_consent_attested=user_consent,
            read_scope_granted=True,
            write_scope_granted=False,
            credential_ref=cred_ref,
            run_fence_checker=fence_checker,
        )
        try:
            x_res = await self.x_tool_dispatcher.invoke(operation_id, call_args, x_ctx)
            # R17-03: Re-verify live RunFence before committing/returning tool output.
            x_ctx.check_run_fence()
        except XProviderError as exc:
            raise ExecutorFailed(exc.code.value) from exc
        except ValueError as exc:
            raise ExecutorFailed(f"INVALID_ARGUMENTS:{exc}") from exc

        fetched_at = datetime.now(UTC).isoformat()
        items: list[dict[str, Any]] = []
        items.extend(x_res.posts)
        items.extend(x_res.users)
        items.extend(x_res.trends)

        first_ev = x_res.evidence_refs[0] if x_res.evidence_refs else None
        ev_ref = EvidenceRef(
            source_id=str(first_ev["source_id"]) if first_ev else f"x:{x_res.provider_id}:{operation_id}",
            source_url=str(first_ev["source_url"]) if first_ev else f"https://x.com/i/x_v2/{operation_id}",
            fetched_at=str(first_ev["fetched_at"]) if first_ev else fetched_at,
            event_at=str(first_ev["event_at"]) if first_ev and first_ev.get("event_at") else None,
            raw_ref=str(first_ev["raw_ref"]) if first_ev else f"x_v2:{operation_id}",
            extractor_revision=(
                str(first_ev["extractor_revision"])
                if first_ev
                else f"{x_res.provider_id}@{x_res.coverage.provider_version}"
            ),
        )
        obs = NormalizedObservation(
            status="partial" if x_res.coverage.partial else "ok",
            provider_id=_X_V2_PROVIDER_ID,
            operation_id=operation_id,
            claim_kind="observed",
            source_id=f"x:{x_res.provider_id}",
            fetched_at=fetched_at,
            event_at=ev_ref.event_at,
            conditions={
                "xProviderId": x_res.provider_id,
                "purpose": x_res.purpose,
                "promptInjectionQuarantined": x_res.prompt_injection_quarantined,
                "detectedInjectionSignals": list(x_res.detected_injection_signals),
                "warnings": list(x_res.warnings),
                "evidenceRefs": list(x_res.evidence_refs),
            },
            items=items,
            evidence=ev_ref,
            pagination_coverage=PaginationCoverage(
                pages_fetched=x_res.coverage.pages_read,
                items_returned=x_res.coverage.returned_count,
                truncated=x_res.coverage.partial,
                truncated_reason=x_res.coverage.truncated_reason,
                complete=x_res.coverage.complete,
            ),
            untrusted_data=True,
        )
        wire = obs.to_wire()
        ev_ids: list[str] = []
        if obs.evidence.canonical_evidence_id:
            ev_ids.append(obs.evidence.canonical_evidence_id)
        for ref in x_res.evidence_refs:
            ref_s = str(ref)
            if ref_s and ref_s not in ev_ids:
                ev_ids.append(ref_s)
        wire["evidence_ids"] = ev_ids
        return wire

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        provider_id = str(args["providerId"])
        eff_pid = provider_id or None
        allowed, reason = connector_availability_decision(profile=config.profile(), provider_id=eff_pid)
        if not allowed:
            raise ExecutorFailed(reason)
        ctx = self.context.get(effect_key)
        if not ctx:
            raise ExecutorFailed("UNATTESTED_EXECUTION")
        claim = Claim(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            lease_epoch=int(ctx["lease_epoch"]),
            goal_revision=int(ctx["goal_revision"]),
            worker_ref=str(ctx["worker_ref"]),
            restore_incarnation=int(ctx["restore_incarnation"]),
        )
        scope = self._scope_for_claim(claim)
        operation_id = str(args["operationId"])
        op_args = dict(args.get("arguments") or {})
        max_pages_ovr = args.get("maxPages")
        max_items_ovr = args.get("maxItems")

        # W3-F-01 & W3-C-02: Resolve DB-authoritative root_run_id, unified root-run budget,
        # and Persistent Goal tool/provider restrictions (fail-closed when unresolved or unknown provider).
        from .goal_authority import (
            GoalAuthorityUnavailableError,
            RootRunUnresolvedError,
            enforce_goal_policy,
            resolve_persistent_goal_policy,
            resolve_root_run_and_budget,
        )

        if self.db is None:
            raise ExecutorFailed("ROOT_RUN_UNRESOLVED")
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                root_run_id, root_budget_cap, root_spent = resolve_root_run_and_budget(c, claim.tenant_id, claim.run_id)
            except RootRunUnresolvedError as exc:
                raise ExecutorFailed(exc.code) from exc
            if root_budget_cap is not None and root_spent >= root_budget_cap:
                raise ExecutorFailed("ROOT_RUN_BUDGET_EXHAUSTED")
            try:
                goal_policy = resolve_persistent_goal_policy(c, claim.tenant_id, claim.task_id, claim.goal_revision)
            except GoalAuthorityUnavailableError as exc:
                raise ExecutorFailed(exc.code) from exc
            ok_goal, goal_reason = enforce_goal_policy(
                goal_policy,
                tool_name="connector_invoke_readonly",
                provider_id=provider_id,
                check_provider=True,
            )
            if not ok_goal:
                raise ExecutorFailed(goal_reason)

        if provider_id == _X_V2_PROVIDER_ID:
            return await self._execute_x_v2(
                scope,
                claim,
                root_run_id=root_run_id,
                operation_id=operation_id,
                op_args=op_args,
                max_pages_ovr=max_pages_ovr,
                max_items_ovr=max_items_ovr,
            )

        exec_ctx = ConnectorExecutionContext(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            task_id=claim.task_id,
            run_id=claim.run_id,
            root_run_id=root_run_id,
            intent_id=str(ctx["intent_id"]),
            attempt_id=str(ctx["attempt_id"]),
            lease_epoch=claim.lease_epoch,
            goal_revision=claim.goal_revision,
            request_sha256=canonical_request_digest(provider_id, operation_id, op_args),
            gateway_attested=True,
            deadline_epoch_s=time.time() + 25.0,
            max_pages_override=int(max_pages_ovr) if isinstance(max_pages_ovr, int) else None,
            max_items_override=int(max_items_ovr) if isinstance(max_items_ovr, int) else None,
        )

        raw_issuer = ctx.get("permit_issuer")
        permit_issuer = None
        if callable(raw_issuer):

            async def _adapt_issuer(dest: EgressDestination) -> str:
                gw_dest = Destination(
                    scheme=dest.scheme,
                    host=dest.host,
                    port=dest.port,
                    method=dest.method,
                    target_path=dest.target_path,
                    body_sha256=dest.body_sha256,
                )
                return str(await raw_issuer(gw_dest))

            permit_issuer = _adapt_issuer

        refresh_issuer = None
        if self.sentinel is not None and hasattr(self.sentinel, "authorize_connector_control"):
            from .sentinel_port import SentinelConnectorPermitIssuer

            refresh_issuer = SentinelConnectorPermitIssuer(self.sentinel).bind(scope, provider_id, "oauth_refresh")
        elif permit_issuer is not None:
            refresh_issuer = permit_issuer

        try:
            obs = await self.service.invoke_readonly(
                scope,
                exec_ctx,
                provider_id=provider_id,
                operation_id=operation_id,
                arguments=op_args,
                initial_permit=permit,
                permit_issuer=permit_issuer,
                refresh_permit_issuer=refresh_issuer,
            )
            if obs.status == "uncertain":
                raise ExecutorUnknown(obs.error_code or "CONNECTOR_OUTCOME_UNKNOWN")
            wire = obs.to_wire()
            wire["evidence_ids"] = [obs.evidence.canonical_evidence_id] if obs.evidence.canonical_evidence_id else []
            return wire
        except CredentialAccessError as exc:
            raise ExecutorFailed(exc.code) from exc
        except ConnectorError as exc:
            if exc.post_send:
                raise ExecutorUnknown(exc.code) from exc
            raise ExecutorFailed(exc.code) from exc

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None
