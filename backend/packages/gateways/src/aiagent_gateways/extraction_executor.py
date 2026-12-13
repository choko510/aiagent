"""Gateway-mediated, owner-scoped offline Web Extraction executor (`web_extract_artifact`)."""

from __future__ import annotations

import asyncio
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from typing import Any

from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_web_extraction.adapters import (
    canonical_evidence_reference,
    from_browser_snapshot,
    from_http_fetch_response,
    project_to_camp_g_evidence,
    to_evidence_records,
    to_observation_records,
)
from aiagent_web_extraction.contracts import (
    BoundedExtractionPolicy,
    ExpectedFieldSpec,
    ResponseArtifact,
    SelectorQuery,
    WebExtractionError,
    build_web_extraction_artifact,
    sanitize_url,
)
from aiagent_web_extraction.service import (
    OwnerPrincipal,
    PostgresWebArtifactStore,
    StoredWebArtifact,
    WebExtractionService,
    bound_raw_bytes,
    load_web_artifact_key_ring,
    web_extraction_availability_decision,
)

from .executors import Destination, ExecutorFailed

PrincipalResolver = Callable[[dict[str, Any], bool], tuple[OwnerPrincipal, Claim | None]]


def _extract_redirect_chain(payload: Any) -> tuple[str, ...]:
    raw_chain: Any = None
    if isinstance(payload, Mapping):
        raw_chain = payload.get("redirectChain") or payload.get("redirect_chain") or payload.get("redirects")
    else:
        raw_chain = getattr(payload, "redirect_chain", None) or getattr(payload, "redirects", None)
    if not isinstance(raw_chain, list | tuple):
        return ()
    cleaned: list[str] = []
    for item in raw_chain:
        u = sanitize_url(str(item), allow_fixture=True)
        if u:
            cleaned.append(u)
    return tuple(cleaned)


class WebExtractionArtifactSink:
    """Automatic HTTP/Browser artifact sink routing fetched payloads into encrypted artifact persistence."""

    def __init__(
        self,
        service: WebExtractionService,
        *,
        principal_resolver: PrincipalResolver | None = None,
        bounds: BoundedExtractionPolicy | None = None,
        max_provenance_cache: int = 512,
    ) -> None:
        self.service = service
        self._principal_resolver = principal_resolver
        self.bounds = bounds or BoundedExtractionPolicy()
        self._lock = threading.Lock()
        self._max_provenance_cache = max(1, max_provenance_cache)
        self._provenance_by_artifact: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _resolve_owner(self, ctx: dict[str, Any]) -> OwnerPrincipal:
        if self._principal_resolver is not None:
            principal, _ = self._principal_resolver(ctx, False)
            return principal
        tenant_id = str(ctx["tenant_id"])
        owner_user_id = str(ctx["owner_user_id"])
        workspace_id = str(ctx.get("workspace_id") or f"ws:{tenant_id}")
        return OwnerPrincipal(tenant_id, owner_user_id, workspace_id)

    def _remember_provenance(
        self,
        artifact_id: str,
        *,
        fetcher: str,
        source_kind: str,
        redirect_chain: tuple[str, ...],
    ) -> None:
        with self._lock:
            self._provenance_by_artifact[artifact_id] = {
                "fetcher": fetcher,
                "source_kind": source_kind,
                "redirect_chain": redirect_chain,
            }
            self._provenance_by_artifact.move_to_end(artifact_id)
            while len(self._provenance_by_artifact) > self._max_provenance_cache:
                self._provenance_by_artifact.popitem(last=False)

    def get_provenance(self, artifact_id: str) -> dict[str, Any]:
        with self._lock:
            meta = self._provenance_by_artifact.get(artifact_id)
            return dict(meta) if meta is not None else {}

    def _bounded_artifact(self, artifact: ResponseArtifact) -> ResponseArtifact:
        if len(artifact.content_bytes) <= self.bounds.max_raw_bytes:
            return artifact
        bounded_bytes, was_truncated = bound_raw_bytes(
            artifact.content_bytes,
            max_raw_bytes=self.bounds.max_raw_bytes,
        )
        return ResponseArtifact.from_bytes(
            content_bytes=bounded_bytes,
            base_url=artifact.base_url,
            status_code=artifact.status_code,
            content_type=artifact.content_type,
            fetched_at=artifact.fetched_at,
            encoding=artifact.encoding,
            truncated=artifact.truncated or was_truncated,
            artifact_id=artifact.artifact_id,
            source_kind=artifact.source_kind,
            provenance_kind=artifact.provenance_kind,
        )

    def record_http_response(
        self,
        ctx: dict[str, Any],
        response: Any,
        *,
        redirect_chain: tuple[str, ...] = (),
    ) -> StoredWebArtifact | None:
        """Persist an immutable HTTP fetch response as an owner-scoped SERVER_FETCH artifact."""
        if not ctx or not {"tenant_id", "owner_user_id", "task_id"}.issubset(ctx):
            return None
        principal = self._resolve_owner(ctx)
        req = from_http_fetch_response(response, provenance_kind="SERVER_FETCH")
        bounded = self._bounded_artifact(req.artifact)
        stored = self.service.register_artifact(principal, bounded)
        chain = redirect_chain or _extract_redirect_chain(response)
        self._remember_provenance(
            stored.artifact_id,
            fetcher="http_fetch",
            source_kind="http_fetch",
            redirect_chain=chain,
        )
        return stored

    def record_browser_snapshot(
        self,
        ctx: dict[str, Any],
        snapshot: Any,
        *,
        base_url: str | None = None,
        html_bytes: bytes | None = None,
        redirect_chain: tuple[str, ...] = (),
    ) -> StoredWebArtifact | None:
        """Persist an immutable browser snapshot as an owner-scoped SERVER_BROWSER artifact."""
        if not ctx or not {"tenant_id", "owner_user_id", "task_id"}.issubset(ctx):
            return None
        principal = self._resolve_owner(ctx)
        eff_html = html_bytes
        was_truncated = False
        if eff_html is not None and len(eff_html) > self.bounds.max_raw_bytes:
            eff_html, was_truncated = bound_raw_bytes(eff_html, max_raw_bytes=self.bounds.max_raw_bytes)
        req = from_browser_snapshot(
            snapshot,
            base_url=base_url,
            html_bytes=eff_html,
            provenance_kind="SERVER_BROWSER",
        )
        art = self._bounded_artifact(req.artifact)
        if was_truncated and not art.truncated:
            art = ResponseArtifact.from_bytes(
                content_bytes=art.content_bytes,
                base_url=art.base_url,
                status_code=art.status_code,
                content_type=art.content_type,
                fetched_at=art.fetched_at,
                encoding=art.encoding,
                truncated=True,
                artifact_id=art.artifact_id,
                source_kind=art.source_kind,
                provenance_kind=art.provenance_kind,
            )
        stored = self.service.register_artifact(principal, art)
        chain = redirect_chain or _extract_redirect_chain(snapshot)
        self._remember_provenance(
            stored.artifact_id,
            fetcher="browser_snapshot",
            source_kind="browser_snapshot",
            redirect_chain=chain,
        )
        return stored

    def sink_http(self, ctx: dict[str, Any], response: Any) -> str | None:
        stored = self.record_http_response(ctx, response)
        return stored.artifact_id if stored is not None else None

    def sink_browser(
        self,
        ctx: dict[str, Any],
        snapshot: Any,
        *,
        base_url: str | None = None,
        html_bytes: bytes | None = None,
    ) -> str | None:
        stored = self.record_browser_snapshot(ctx, snapshot, base_url=base_url, html_bytes=html_bytes)
        return stored.artifact_id if stored is not None else None

    def attach_to_http_executor(self, http_executor: Any) -> None:
        http_executor.artifact_sink = self.sink_http

    def attach_to_browser_executor(self, browser_executor: Any) -> None:
        browser_executor.artifact_sink = self.sink_browser


class WebExtractionToolExecutor:
    """Extracts structured data & grounded Evidence from admitted web artifacts inside an offline worker."""

    def __init__(
        self,
        db: Database | None = None,
        *,
        service: WebExtractionService | None = None,
        bounds: BoundedExtractionPolicy | None = None,
    ) -> None:
        self.db = db
        if service is not None:
            self.service = service
        elif db is not None:
            self.service = WebExtractionService(
                store=PostgresWebArtifactStore(
                    db,
                    key_ring=load_web_artifact_key_ring(profile=config.profile()),
                )
            )
        else:
            self.service = WebExtractionService()
        self.bounds = bounds or BoundedExtractionPolicy()
        self.artifact_sink = WebExtractionArtifactSink(
            self.service,
            principal_resolver=lambda ctx, for_update: self._resolve_principal(ctx, for_update=for_update),
            bounds=self.bounds,
        )
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        # Strict separation of fetch vs extract: zero network egress.
        return None

    def _resolve_principal(
        self, ctx: dict[str, Any], *, for_update: bool = False
    ) -> tuple[OwnerPrincipal, Claim | None]:
        tenant_id = str(ctx["tenant_id"])
        owner_user_id = str(ctx["owner_user_id"])
        task_id = str(ctx["task_id"])
        if self.db is None:
            workspace_id = str(ctx.get("workspace_id") or f"ws:{tenant_id}")
            return OwnerPrincipal(tenant_id, owner_user_id, workspace_id), None

        claim: Claim | None = None
        if {"run_id", "lease_epoch", "goal_revision", "worker_ref", "restore_incarnation"}.issubset(ctx):
            claim = Claim(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                task_id=task_id,
                run_id=str(ctx["run_id"]),
                lease_epoch=int(ctx["lease_epoch"]),
                goal_revision=int(ctx["goal_revision"]),
                worker_ref=str(ctx["worker_ref"]),
                restore_incarnation=int(ctx["restore_incarnation"]),
            )
        with self.db.tx(tenant=tenant_id) as c:
            if claim is not None:
                try:
                    control.check_current(c, claim, for_update=for_update)
                except control.ControlError as exc:
                    raise ExecutorFailed(exc.code) from exc
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (tenant_id, task_id, owner_user_id),
            ).fetchone()
            if task is None:
                raise ExecutorFailed("SCOPE_REVOKED")
            workspace_id = str(task["workspace_id"])
            if not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")
        return OwnerPrincipal(tenant_id, owner_user_id, workspace_id), claim

    def record_fetch_response(self, ctx: dict[str, Any], response: Any) -> str | None:
        """Persist an immutable HTTP fetch response as an owner-scoped SERVER_FETCH artifact."""
        return self.artifact_sink.sink_http(ctx, response)

    def record_browser_snapshot(
        self,
        ctx: dict[str, Any],
        snapshot: Any,
        *,
        base_url: str | None = None,
        html_bytes: bytes | None = None,
    ) -> str | None:
        """Persist an immutable browser snapshot as an owner-scoped SERVER_BROWSER artifact."""
        return self.artifact_sink.sink_browser(ctx, snapshot, base_url=base_url, html_bytes=html_bytes)

    def _execute_sync(self, ctx: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        allowed, reason = web_extraction_availability_decision(profile=config.profile())
        if not allowed:
            raise ExecutorFailed(reason)

        principal, claim = self._resolve_principal(ctx, for_update=False)
        artifact_id = str(args["artifactId"])

        expected_fields = tuple(
            ExpectedFieldSpec.from_dict(item) for item in (args.get("expectedFields") or ()) if isinstance(item, dict)
        )
        selectors = tuple(
            SelectorQuery.from_dict(item) for item in (args.get("selectors") or ()) if isinstance(item, dict)
        )
        result = self.service.extract_artifact(
            principal,
            artifact_id,
            expected_fields=expected_fields,
            selectors=selectors,
            locale_hint=args.get("localeHint"),
            timezone_hint=args.get("timezoneHint"),
            char_budget=int(args.get("charBudget", 16_384)),
            max_claims=int(args.get("maxClaims", 100)),
            bounds=self.bounds,
        )

        # Re-verify live Run fence and active scope before returning grounded Evidence.
        if self.db is not None and claim is not None:
            self._resolve_principal(ctx, for_update=True)

        prov_meta = self.artifact_sink.get_provenance(artifact_id)
        ev_ref = canonical_evidence_reference(artifact_id, result.source_digest)
        projection = project_to_camp_g_evidence(result, artifact_id=artifact_id)
        wex_artifact = build_web_extraction_artifact(
            result,
            artifact_id=artifact_id,
            fetcher=prov_meta.get("fetcher"),
            source_kind=prov_meta.get("source_kind"),
            redirect_chain=tuple(prov_meta.get("redirect_chain") or ()),
            evidence_reference=ev_ref,
        )

        payload = result.to_context_payload()
        payload["artifactId"] = artifact_id
        payload["evidenceReference"] = ev_ref
        payload["evidenceProjection"] = projection.to_dict()
        payload["extractionArtifact"] = wex_artifact.to_dict()
        payload["evidence"] = to_evidence_records(result, artifact_id=artifact_id)
        payload["observations"] = to_observation_records(
            result,
            task_id=str(ctx.get("task_id") or "") or None,
            run_id=str(ctx.get("run_id") or "") or None,
            owner_user_id=principal.owner_user_id,
            artifact_id=artifact_id,
        )
        return payload

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del permit
        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("missing web extraction execution context")
        try:
            return await asyncio.to_thread(self._execute_sync, ctx, args)
        except ExecutorFailed:
            raise
        except WebExtractionError as exc:
            raise ExecutorFailed(exc.code) from exc

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None
