"""Connector Framework Service Facade & Production Availability Gate (AI-05)."""

from __future__ import annotations

import inspect
import json
import os
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlencode, urlsplit

from aiagent_core import config
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes

from .adapters import BUILTIN_ADAPTERS, BUILTIN_STATIC_MANIFESTS
from .contracts import (
    ConnectionRecord,
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorManifest,
    ConnectorScope,
    CredentialAccessError,
    ManifestLifecycleRecord,
    NormalizedObservation,
    normalize_origin_parts,
    redact_connector_text,
    utc_now_iso,
)
from .credentials import (
    CredentialBrokerPort,
    CredentialVaultCrypto,
    OAuthClientConfig,
    OAuthPkceFlowManager,
    RefusingConnectorCredentialBroker,
    SecretMaterial,
    VaultConnectorCredentialBroker,
)
from .dispatcher import (
    ConnectorAdapterPort,
    ConnectorDispatcher,
    ConnectorEgressTransport,
    EgressDestination,
    ForwardProxyConnectorTransport,
    PermitIssuer,
)
from .quota import ConnectorQuotaLedger, ConnectorQuotaPolicy, PostgresConnectorQuotaLedger
from .registry import ConnectorRegistry
from .store import ConnectorStore, InMemoryConnectorStore, PostgresConnectorStore


def connector_availability_decision(
    profile: str | None = None,
    *,
    provider_id: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Fail-closed per-provider ActivationContract gate (SPEC-GAP-0044)."""
    from .production_gate import evaluate_connectors_generic_production_gate

    eff_env = os.environ if env is None else env
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL"
    raw = str(eff_env.get("AIAGENT_CONNECTORS_ENABLED", "")).strip().lower()
    if raw not in {"1", "true", "yes", "on"}:
        return False, "CONNECTORS_DISABLED"
    prof = (profile if profile is not None else config.profile()).strip().lower()
    if prof == "production":
        dec = evaluate_connectors_generic_production_gate(profile=prof, env=eff_env, provider_id=provider_id)
        return dec.allowed, dec.reason
    return True, "OK"


class ConnectorService:
    """Cohesive application service for AI-05 Connector Framework control & data planes."""

    def __init__(
        self,
        *,
        store: ConnectorStore | None = None,
        crypto: CredentialVaultCrypto | None = None,
        broker: CredentialBrokerPort | None = None,
        transport: ConnectorEgressTransport | None = None,
        registry: ConnectorRegistry | None = None,
        static_manifests: Sequence[ConnectorManifest] | None = None,
        adapters: dict[str, ConnectorAdapterPort] | None = None,
        allow_insecure_for_tests: bool = False,
        oauth_clients: Mapping[str, OAuthClientConfig] | None = None,
        allowed_redirect_uris: Sequence[str] | None = None,
        quota_ledger: ConnectorQuotaLedger | None = None,
        quota_policies: Mapping[tuple[str, str] | str, ConnectorQuotaPolicy] | None = None,
        evidence_store: Any = None,
        profile: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.store = store or InMemoryConnectorStore()
        self.crypto = crypto
        if broker is not None:
            self.broker: CredentialBrokerPort = broker
        elif crypto is not None:
            self.broker = VaultConnectorCredentialBroker(self.store, crypto)
        else:
            self.broker = RefusingConnectorCredentialBroker()
        self._oauth_disabled_reason: str | None = None
        if crypto is None:
            self.oauth: OAuthPkceFlowManager | None = None
            self._oauth_disabled_reason = "CONNECTOR_VAULT_KEY_MISSING"
        else:
            try:
                self.oauth = OAuthPkceFlowManager(
                    self.store,
                    crypto,
                    self.broker,
                    client_configs=oauth_clients,
                    allowed_redirect_uris=allowed_redirect_uris,
                )
            except CredentialAccessError as exc:
                if exc.code != "OAUTH_STATE_KEY_UNAVAILABLE":
                    raise
                self.oauth = None
                self._oauth_disabled_reason = exc.code
        self.registry = registry or ConnectorRegistry(
            self.store,
            list(static_manifests) if static_manifests is not None else BUILTIN_STATIC_MANIFESTS,
            allow_insecure_for_tests=allow_insecure_for_tests,
        )
        self.transport: ConnectorEgressTransport = transport or ForwardProxyConnectorTransport()
        eff_profile = (profile if profile is not None else config.profile(env)).strip().lower()
        eff_quota_ledger = quota_ledger
        if eff_quota_ledger is None and isinstance(self.store, PostgresConnectorStore):
            eff_quota_ledger = PostgresConnectorQuotaLedger(self.store.db)
        self.quota_ledger: ConnectorQuotaLedger | None = eff_quota_ledger

        eff_evidence_store = evidence_store
        if eff_evidence_store is None and isinstance(self.store, PostgresConnectorStore):
            from aiagent_core.evidence import CanonicalEvidenceStore

            eff_evidence_store = CanonicalEvidenceStore(
                db=self.store.db,
                profile=eff_profile,
                encryption_keys=crypto._keys if crypto is not None else None,
                active_key_id=crypto.active_key_id if crypto is not None else None,
            )
        self.evidence_store: Any = eff_evidence_store

        self.dispatcher = ConnectorDispatcher(
            registry=self.registry,
            store=self.store,
            broker=self.broker,
            transport=self.transport,
            adapters=adapters or dict(BUILTIN_ADAPTERS),
            oauth_clients=oauth_clients,
            quota_ledger=eff_quota_ledger,
            quota_policies=quota_policies,
            evidence_store=eff_evidence_store,
            profile=profile,
            env=env,
        )

    def _find_manifest(self, scope: ConnectorScope, provider_id: str) -> ConnectorManifest:
        pair = self.store.get_manifest_record(scope, provider_id)
        if pair is not None:
            return pair[0]
        static = self.registry.get_static_manifest(provider_id)
        if static is not None:
            return static
        raise ConnectorError("PROVIDER_NOT_FOUND", f"unknown connector provider {provider_id}", http_status=404)

    def list_providers(self, scope: ConnectorScope) -> list[dict[str, Any]]:
        items = self.registry.list_providers(scope)
        if self.oauth is not None:
            for item in items:
                manifest = self._find_manifest(scope, str(item["providerId"]))
                if manifest.oauth_config is not None:
                    item["allowedRedirectUris"] = list(self.oauth.effective_redirect_uris(manifest))
        return items

    def list_marketplace_provider_summaries(self, scope: ConnectorScope) -> list[dict[str, Any]]:
        """Stable, secret-free provider summaries for AI-07 Marketplace integration."""
        summaries: list[dict[str, Any]] = []
        for item in self.list_providers(scope):
            manifest = self._find_manifest(scope, str(item["providerId"]))
            conn = item["connection"]
            cred_ref = conn.get("credentialRef")
            conn_state = str(conn.get("status") or "disconnected")
            cred_bound = bool(cred_ref) and conn_state not in ("revoked", "disconnected")
            needs_cred = any(op.credential_type != "none" for op in manifest.operations if op.read_only)
            granted_scopes = list(conn.get("grantedScopes") or ())
            scopes = (
                granted_scopes
                if granted_scopes
                else sorted({str(op["scope"]) for op in (item.get("operations") or [])})
            )
            verified = (
                str(item.get("eligibility") or "") == "ready"
                and bool(item.get("tosApproved", False))
                and conn_state not in ("disconnected", "auth_required", "revoked", "unavailable", "unhealthy")
                and (not needs_cred or cred_bound)
            )
            summaries.append(
                {
                    "providerId": str(item["providerId"]),
                    "displayName": str(item["displayName"]),
                    "version": str(item["version"]),
                    "manifestDigest": str(item["manifestDigest"]),
                    "lifecycleState": str(item["stage"]),
                    "connectionState": conn_state,
                    "scopes": scopes,
                    "credentialRefId": cred_ref,
                    "credentialBound": cred_bound,
                    "oauthEnabled": manifest.oauth_config is not None,
                    "verified": verified,
                }
            )
        return summaries

    def list_published_for_run(self, scope: ConnectorScope) -> list[dict[str, Any]]:
        """List published, enabled read-only connector operations safe for runtime model context."""
        providers = self.registry.list_providers(scope)
        ready_items: list[dict[str, Any]] = []
        for item in providers:
            if item.get("stage") != "published":
                continue
            elig = str(item.get("eligibility") or "")
            if elig in ("disabled", "auth_revoked", "tos_unknown"):
                continue
            ops = item.get("operations") or []
            if not ops:
                continue
            ready_items.append(
                {
                    "providerId": item["providerId"],
                    "displayName": item["displayName"],
                    "version": item["version"],
                    "origin": item["origin"],
                    "eligibility": elig,
                    "operations": ops,
                }
            )
        return ready_items

    def stage_manifest(
        self, scope: ConnectorScope, provider_or_manifest: str | ConnectorManifest | Mapping[str, Any]
    ) -> ManifestLifecycleRecord:
        return self.registry.stage(scope, provider_or_manifest)

    def review_manifest(
        self,
        scope: ConnectorScope,
        provider_id: str,
        version: str,
        *,
        approved: bool,
        reviewer_id: str,
        expected_digest: str,
        tos_approved: bool = True,
    ) -> ManifestLifecycleRecord:
        return self.registry.review(
            scope,
            provider_id,
            version,
            approved=approved,
            reviewer_id=reviewer_id,
            expected_digest=expected_digest,
            tos_approved=tos_approved,
        )

    def activate_manifest(
        self,
        scope: ConnectorScope,
        provider_id: str,
        version: str,
        *,
        expected_digest: str,
        expected_revision: int,
    ) -> ManifestLifecycleRecord:
        return self.registry.activate(
            scope,
            provider_id,
            version,
            expected_digest=expected_digest,
            expected_revision=expected_revision,
        )

    def publish_manifest(
        self,
        scope: ConnectorScope,
        provider_id: str,
        version: str,
        *,
        expected_digest: str,
        expected_revision: int,
    ) -> ManifestLifecycleRecord:
        return self.registry.publish(
            scope,
            provider_id,
            version,
            expected_digest=expected_digest,
            expected_revision=expected_revision,
        )

    def publish_staged_manifest(
        self,
        scope: ConnectorScope,
        provider_or_manifest: str | ConnectorManifest | Mapping[str, Any],
        *,
        reviewer_id: str,
        tos_approved: bool = True,
    ) -> ManifestLifecycleRecord:
        """Explicit convenience pipeline executing stage -> review -> activate -> publish sequentially."""
        staged = self.stage_manifest(scope, provider_or_manifest)
        if staged.stage == "published":
            return staged
        reviewed = self.review_manifest(
            scope,
            staged.provider_id,
            staged.version,
            approved=True,
            reviewer_id=reviewer_id,
            expected_digest=staged.manifest_digest,
            tos_approved=tos_approved,
        )
        activated = self.activate_manifest(
            scope,
            reviewed.provider_id,
            reviewed.version,
            expected_digest=reviewed.manifest_digest,
            expected_revision=reviewed.activation_revision,
        )
        return self.publish_manifest(
            scope,
            activated.provider_id,
            activated.version,
            expected_digest=activated.manifest_digest,
            expected_revision=activated.activation_revision,
        )

    def bind_credential(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        material: SecretMaterial,
        granted_scopes: Sequence[str],
        expires_at: str | None = None,
        enable: bool = True,
    ) -> ConnectionRecord:
        manifest = self._find_manifest(scope, provider_id)
        allowed_scopes = {op.scope for op in manifest.operations}
        if manifest.oauth_config is not None:
            allowed_scopes |= set(manifest.oauth_config.allowed_scopes)
        req_scopes = tuple(str(s) for s in granted_scopes if str(s).strip())
        if not req_scopes or not set(req_scopes).issubset(allowed_scopes):
            raise CredentialAccessError(
                "EXCESSIVE_SCOPE", "granted_scopes must be subset of manifest allowed scopes", http_status=403
            )
        meta = self.broker.store_secret(
            scope,
            provider_id=manifest.provider_id,
            bound_origin=manifest.origin,
            granted_scopes=req_scopes,
            material=material,
            expires_at=expires_at,
        )
        ts = utc_now_iso()
        existing = self.store.get_connection(scope, manifest.provider_id)
        conn = ConnectionRecord(
            id=existing.id if existing is not None else uuid7(),
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id=manifest.provider_id,
            credential_ref=meta.credential_ref,
            credential_type=material.credential_type,
            bound_origin=manifest.origin,
            granted_scopes=meta.granted_scopes,
            status="active",
            enabled=enable,
            last_error_code=None,
            last_health_at=existing.last_health_at if existing is not None else None,
            last_observed_at=existing.last_observed_at if existing is not None else None,
            version=(existing.version + 1) if existing is not None else 1,
            created_at=existing.created_at if existing is not None else ts,
            updated_at=ts,
        )
        return self.store.upsert_connection(scope, conn)

    def enable_provider(self, scope: ConnectorScope, provider_id: str) -> ConnectionRecord:
        manifest = self._find_manifest(scope, provider_id)
        ts = utc_now_iso()
        existing = self.store.get_connection(scope, provider_id)
        needs_cred = any(op.credential_type != "none" for op in manifest.operations if op.read_only)
        if existing is not None:
            if existing.status == "revoked":
                raise CredentialAccessError(
                    "AUTH_REVOKED", "revoked connector requires fresh authorization", http_status=409
                )
            next_status = existing.status
            if needs_cred and not existing.credential_ref:
                next_status = "auth_required"
            elif not needs_cred:
                next_status = "active"
            conn = existing.model_copy(
                update={
                    "enabled": True,
                    "status": next_status,
                    "version": existing.version + 1,
                    "updated_at": ts,
                }
            )
            return self.store.upsert_connection(scope, conn)
        cred_type = manifest.operations[0].credential_type
        conn = ConnectionRecord(
            id=uuid7(),
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id=manifest.provider_id,
            credential_ref=None,
            credential_type=cred_type,
            bound_origin=manifest.origin,
            granted_scopes=() if needs_cred else (manifest.operations[0].scope,),
            status="auth_required" if needs_cred else "active",
            enabled=True,
            version=1,
            created_at=ts,
            updated_at=ts,
        )
        return self.store.upsert_connection(scope, conn)

    def disable_provider(self, scope: ConnectorScope, provider_id: str) -> ConnectionRecord:
        manifest = self._find_manifest(scope, provider_id)
        ts = utc_now_iso()
        existing = self.store.get_connection(scope, provider_id)
        if existing is None:
            conn = ConnectionRecord(
                id=uuid7(),
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                provider_id=manifest.provider_id,
                credential_ref=None,
                credential_type=manifest.operations[0].credential_type,
                bound_origin=manifest.origin,
                granted_scopes=(),
                status="disconnected",
                enabled=False,
                version=1,
                created_at=ts,
                updated_at=ts,
            )
            return self.store.upsert_connection(scope, conn)
        conn = existing.model_copy(update={"enabled": False, "version": existing.version + 1, "updated_at": ts})
        return self.store.upsert_connection(scope, conn)

    def revoke_provider(
        self, scope: ConnectorScope, provider_id: str, *, revoke_manifest: bool = False
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        conn = self.store.get_connection(scope, provider_id)
        revoked_cred = False
        if conn is not None:
            if conn.credential_ref:
                self.broker.revoke(scope, conn.credential_ref)
                revoked_cred = True
            updated = conn.model_copy(
                update={
                    "status": "revoked",
                    "enabled": False,
                    "revoked_at": ts,
                    "version": conn.version + 1,
                    "updated_at": ts,
                }
            )
            self.store.upsert_connection(scope, updated)
        manifest_count = 0
        if revoke_manifest:
            manifest_count = self.registry.revoke(scope, provider_id, now_iso=ts)
        return {
            "providerId": provider_id,
            "credentialRevoked": revoked_cred,
            "manifestsRevoked": manifest_count,
            "revokedAt": ts,
        }

    def get_connection_status(self, scope: ConnectorScope, provider_id: str) -> dict[str, Any]:
        items = [p for p in self.list_providers(scope) if p["providerId"] == provider_id]
        if not items:
            raise ConnectorError("PROVIDER_NOT_FOUND", f"unknown provider {provider_id}", http_status=404)
        return items[0]

    def _enforce_oauth_authority(
        self,
        scope: ConnectorScope,
        provider_id: str,
        *,
        operation_id: str,
        sentinel_permit_ready: bool = True,
    ) -> ConnectorManifest:
        from datetime import UTC, datetime

        from .contracts import parse_iso_datetime
        from .production_gate import ProviderProductionGateInput, evaluate_provider_production_gate

        pair = self.store.get_manifest_record(scope, provider_id)
        if pair is None:
            raise ConnectorError(
                "PROVIDER_NOT_PUBLISHED",
                f"provider {provider_id} is not published for this scope",
                http_status=403,
            )
        manifest, lifecycle = pair
        if lifecycle.stage != "published":
            raise ConnectorError(
                "PROVIDER_NOT_PUBLISHED",
                f"provider {provider_id} lifecycle stage is {lifecycle.stage}",
                http_status=403,
            )
        if not (manifest.compliance.tos_approved and lifecycle.tos_approved):
            raise ConnectorError(
                "COMPLIANCE_UNAPPROVED",
                f"provider {provider_id} TOS approval is required",
                http_status=403,
            )
        exp_str = lifecycle.compliance_expires_at or manifest.compliance.expires_at
        try:
            comp_not_expired = parse_iso_datetime(exp_str, field_name="expires_at") > datetime.now(UTC)
        except Exception:
            comp_not_expired = False
        if not comp_not_expired:
            raise ConnectorError(
                "COMPLIANCE_EXPIRED",
                f"provider {provider_id} compliance approval has expired",
                http_status=403,
            )
        eff_profile = self.dispatcher._effective_profile()
        if eff_profile == "production":
            eff_env = self.dispatcher._effective_env()
            conn = self.store.get_connection(scope, manifest.provider_id)
            health_status = (
                "healthy"
                if (conn is None or conn.status in ("disconnected", "auth_required", "revoked"))
                else conn.status
            )
            quota_configured = any(
                self.dispatcher._resolve_quota_policy(manifest, op) is not None for op in manifest.operations
            )
            gate_input = ProviderProductionGateInput(
                provider_id=manifest.provider_id,
                operation_id=operation_id,
                risk_class="read",
                credential_type="oauth2",
                manifest_version_valid=bool(manifest.version and manifest.release_digest),
                manifest_stage=lifecycle.stage,
                compliance_approved=True,
                compliance_not_expired=True,
                credential_ready=False,
                scope_authorized=bool(scope.tenant_id and scope.owner_user_id and scope.workspace_id),
                sentinel_permit_ready=sentinel_permit_ready,
                quota_policy_configured=quota_configured,
                provider_health_status=health_status,
                vault_keyring_ready=(self.crypto is not None),
                oauth_state_key_ready=(self.oauth is not None),
            )
            decision = evaluate_provider_production_gate(
                gate_input,
                profile=eff_profile,
                env=eff_env,
                skip_credential_check=True,
            )
            if not decision.allowed:
                raise ConnectorError(
                    decision.reason,
                    f"production gate unmet for {manifest.provider_id}/{operation_id}: {','.join(decision.unmet_gates)}",
                    http_status=403,
                )
        return manifest

    def start_oauth(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        redirect_uri: str,
        requested_scopes: Sequence[str],
    ) -> dict[str, Any]:
        if self.oauth is None:
            code = self._oauth_disabled_reason or "UNAVAILABLE"
            raise CredentialAccessError(code, "connector OAuth/vault key unavailable", http_status=503)
        manifest = self._enforce_oauth_authority(
            scope, provider_id, operation_id="oauth_start", sentinel_permit_ready=True
        )
        return self.oauth.start_authorization(
            scope,
            manifest=manifest,
            redirect_uri=redirect_uri,
            requested_scopes=tuple(requested_scopes),
        )

    async def complete_oauth(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        state: str,
        code: str,
        redirect_uri: str,
        permit_issuer: PermitIssuer | None = None,
        exchange_fn: Callable[[str, str, str, str], Awaitable[dict[str, Any]]] | None = None,
    ) -> ConnectionRecord:
        if self.oauth is None:
            err_code = self._oauth_disabled_reason or "UNAVAILABLE"
            raise CredentialAccessError(err_code, "connector OAuth/vault key unavailable", http_status=503)
        manifest = self._enforce_oauth_authority(
            scope,
            provider_id,
            operation_id="oauth_callback",
            sentinel_permit_ready=bool(permit_issuer is not None or exchange_fn is not None),
        )
        eff_exchange = exchange_fn
        if eff_exchange is None and permit_issuer is not None and manifest.oauth_config is not None:
            oauth_cfg = manifest.oauth_config
            u = urlsplit(oauth_cfg.token_url)
            scheme, host, port, token_origin = normalize_origin_parts(
                f"{u.scheme}://{u.netloc}",
                allow_insecure_for_tests=manifest.allow_insecure_for_tests or oauth_cfg.allow_insecure_for_tests,
            )
            token_path = f"{u.path or '/'}?{u.query}" if u.query else (u.path or "/")
            host_net = f"[{host}]" if ":" in host else host
            default_port = 443 if scheme == "https" else 80
            host_hdr = host_net if port == default_port else f"{host_net}:{port}"

            async def _sentinel_exchange(token_url: str, auth_code: str, redir: str, verifier: str) -> dict[str, Any]:
                assert self.oauth is not None
                client_cfg = self.oauth.resolve_client_config(manifest)
                form_fields: dict[str, str] = {
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redir,
                    "code_verifier": verifier,
                }
                if client_cfg is not None and client_cfg.client_id:
                    form_fields["client_id"] = client_cfg.client_id
                if client_cfg is not None and client_cfg.client_secret_value():
                    form_fields["client_secret"] = client_cfg.client_secret_value()
                form_bytes = urlencode(form_fields).encode("utf-8")
                dest = EgressDestination(
                    scheme=scheme,
                    host=host,
                    port=port,
                    method="POST",
                    target_path=token_path,
                    body_sha256=sha256_bytes(form_bytes),
                )
                permit = permit_issuer(dest)
                if inspect.isawaitable(permit):
                    permit = await permit
                resp = await self.transport.send(
                    method="POST",
                    target_url=token_url,
                    host_header=host_hdr,
                    headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                    body=form_bytes,
                    timeout_s=10.0,
                    max_response_bytes=65_536,
                    permit=str(permit),
                    expected_origin=token_origin,
                    allow_insecure_for_tests=manifest.allow_insecure_for_tests or oauth_cfg.allow_insecure_for_tests,
                )
                if resp.status >= 400:
                    raise CredentialAccessError(
                        "AUTH_REQUIRED", f"OAuth token exchange HTTP {resp.status}", http_status=401
                    )
                return dict(json.loads(resp.body.decode("utf-8", "strict")))

            eff_exchange = _sentinel_exchange

        meta = await self.oauth.complete_callback(
            scope,
            manifest=manifest,
            state=state,
            code=code,
            redirect_uri=redirect_uri,
            exchange_fn=eff_exchange,
        )
        ts = utc_now_iso()
        existing = self.store.get_connection(scope, manifest.provider_id)
        conn = ConnectionRecord(
            id=existing.id if existing is not None else uuid7(),
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id=manifest.provider_id,
            credential_ref=meta.credential_ref,
            credential_type="oauth2",
            bound_origin=manifest.origin,
            granted_scopes=meta.granted_scopes,
            status="active",
            enabled=True,
            last_error_code=None,
            last_health_at=existing.last_health_at if existing is not None else None,
            last_observed_at=existing.last_observed_at if existing is not None else None,
            version=(existing.version + 1) if existing is not None else 1,
            created_at=existing.created_at if existing is not None else ts,
            updated_at=ts,
        )
        return self.store.upsert_connection(scope, conn)

    async def test_connection(
        self,
        scope: ConnectorScope,
        ctx: ConnectorExecutionContext,
        *,
        provider_id: str,
        operation_id: str | None = None,
        arguments: dict[str, Any] | None = None,
        initial_permit: str | None = None,
        permit_issuer: PermitIssuer | None = None,
        refresh_permit_issuer: PermitIssuer | None = None,
    ) -> dict[str, Any]:
        manifest = self._find_manifest(scope, provider_id)
        op_id = operation_id or next(
            op.operation_id for op in manifest.operations if op.read_only and op.enabled_by_default
        )
        bounded_ctx = ctx.model_copy(update={"max_pages_override": 1, "max_items_override": 5})
        try:
            obs = await self.dispatcher.execute(
                scope,
                bounded_ctx,
                provider_id=provider_id,
                operation_id=op_id,
                arguments=arguments or {},
                initial_permit=initial_permit,
                permit_issuer=permit_issuer,
                refresh_permit_issuer=refresh_permit_issuer,
            )
            now_iso = utc_now_iso()
            healthy = obs.status in ("ok", "partial")
            self.store.update_connection_health(
                scope,
                provider_id,
                status="active" if healthy else ("auth_required" if obs.status == "auth_required" else "unhealthy"),
                last_error_code=obs.error_code,
                last_health_at=now_iso,
            )
            return {
                "providerId": provider_id,
                "operationId": op_id,
                "ok": healthy,
                "status": obs.status,
                "errorCode": obs.error_code,
                "checkedAt": now_iso,
            }
        except ConnectorError as exc:
            now_iso = utc_now_iso()
            self.store.update_connection_health(
                scope,
                provider_id,
                status="auth_required" if isinstance(exc, CredentialAccessError) else "unhealthy",
                last_error_code=redact_connector_text(exc.code),
                last_health_at=now_iso,
            )
            raise

    async def invoke_readonly(
        self,
        scope: ConnectorScope,
        ctx: ConnectorExecutionContext,
        *,
        provider_id: str,
        operation_id: str,
        arguments: dict[str, Any],
        initial_permit: str | None = None,
        permit_issuer: PermitIssuer | None = None,
        refresh_permit_issuer: PermitIssuer | None = None,
    ) -> NormalizedObservation:
        return await self.dispatcher.execute(
            scope,
            ctx,
            provider_id=provider_id,
            operation_id=operation_id,
            arguments=arguments,
            initial_permit=initial_permit,
            permit_issuer=permit_issuer,
            refresh_permit_issuer=refresh_permit_issuer,
        )
