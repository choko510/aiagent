"""ToolGateway executor bridging admitted browser tool intents to BrowserSessionService + PostgresFencePort.

Supports both offline `fixture://` sessions and Sentinel/SSRF-vetted `https://` sessions with
AES-GCM encrypted `storageState` persistence and owner-driven Human Takeover resumption.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import contextvars
import inspect
import json
import os
import ssl
import threading
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal, TypeVar, cast
from urllib.parse import urlencode, urlsplit, urlunsplit

from aiagent_browser import (
    Authority,
    BrowserError,
    BrowserSessionService,
    BrowserTarget,
    FixtureResponse,
    FormInput,
    FrameProducerConfig,
    LiveObservationManager,
    LiveObserveWorkerPort,
    ObserveEvent,
    PlaywrightBrowserWorker,
    PrivacyGate,
    State,
    allowed_observe_origins_from_env,
    browser_live_observe_availability_decision,
    browser_live_observe_enabled,
)
from aiagent_browser.contracts import (
    ActionPolicy,
    ActionSideEffectClass,
    BrowserNetworkPolicy,
    WorkerPort,
    clamp_action_timeout,
    get_action_policy,
)
from aiagent_browser.learned_actions import (
    ActionPostcondition,
    ActionPreconditions,
    LearnedActionRecord,
    LearnedBrowserActionEngine,
    LearnedReplayResult,
    RecordedBrowserStep,
)
from aiagent_browser.pg_fence import PostgresFencePort
from aiagent_browser.service import compute_form_binding
from aiagent_core import config, control
from aiagent_core.db import Database
from aiagent_core.logging import redact as redact_secrets
from aiagent_domain import uuid7

from .context_keys import KeyRing
from .executors import Destination, ExecutorFailed, ExecutorUnknown
from .web_fetch import HARD_MAX_FETCH_BYTES, PermitIssuer, Resolver, parse_safe_http_url, safe_http_get
from .web_orchestrator import OrchestrationResult, SearchCallback, WebOrchestrator

T = TypeVar("T")


@dataclass(slots=True)
class _PermitBundle:
    session_key: str
    hop0_permit: str | None
    hop0_dest: Destination | None
    permit_issuer: PermitIssuer | None
    hop0_used: bool = False


_PERMIT_CTX: contextvars.ContextVar[_PermitBundle | None] = contextvars.ContextVar("browser_permit_ctx", default=None)


class _DbAuthorityPort:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def authorize(self, authority: Authority, operation: str, session_id: str | None) -> None:
        del operation, session_id
        try:
            config.require_untrusted_admission("browser_executor")
        except config.UntrustedAdmissionError as exc:
            raise BrowserError("ATTESTATION_REQUIRED") from exc
        with self._db.tx() as c:
            row = c.execute(
                "SELECT t.owner_user_id, t.workspace_id, t.goal_revision, t.active_run_id,"
                " r.lease_epoch, r.lease_owner_ref, (r.lease_expires_at > clock_timestamp()) AS lease_alive,"
                " r.restore_incarnation, r.cancel_requested, r.pause_requested, r.status_code,"
                " sc.restore_incarnation AS current_incarnation"
                " FROM agent.tasks t"
                " JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = %s"
                " JOIN agent.schema_control sc ON sc.singleton"
                " WHERE t.tenant_id = %s AND t.id = %s AND r.task_id = t.id",
                (authority.run_id, authority.tenant_id, authority.task_id),
            ).fetchone()
            if (
                row is None
                or str(row["owner_user_id"]) != authority.owner_user_id
                or int(row["goal_revision"]) != int(authority.goal_revision)
                or str(row["active_run_id"]) != authority.run_id
                or int(row["lease_epoch"]) != int(authority.lease_epoch)
                or not row["lease_owner_ref"]
                or not row["lease_alive"]
                or (authority.worker_ref is not None and str(row["lease_owner_ref"]) != authority.worker_ref)
                or int(row["restore_incarnation"]) != int(row["current_incarnation"])
                or row["cancel_requested"]
                or row["pause_requested"]
                or row["status_code"]
                in (
                    "CANCELLED",
                    "CANCELLING",
                    "PAUSED",
                    "FAILED",
                    "SUCCEEDED",
                    "PARTIAL",
                    "EXPIRED",
                    "BUDGET_EXHAUSTED",
                )
                or not control.scope_active(c, authority.tenant_id, authority.owner_user_id, str(row["workspace_id"]))
            ):
                raise BrowserError("AUTH_DENIED")


class _DbApprovalPort:
    """Verifies explicit owner approval committed in agent.approval_records."""

    def __init__(self, db: Database, intents_by_session_ctx: dict[str, dict[str, Any]]) -> None:
        self._db = db
        self._ctx = intents_by_session_ctx

    async def approve(self, authority: Authority, session_id: str, target: BrowserTarget) -> None:
        del target
        effect_key = self._ctx.get("__active_effect_key__", {}).get(session_id)
        if not effect_key or effect_key not in self._ctx:
            raise BrowserError("APPROVAL_REQUIRED")
        meta = self._ctx[effect_key]
        with self._db.tx() as c:
            row = c.execute(
                "SELECT a.decision_code, a.goal_revision, i.status_code"
                " FROM agent.tool_intents i"
                " JOIN agent.approval_records a ON a.tenant_id = i.tenant_id AND a.tool_intent_id = i.id"
                " WHERE i.tenant_id = %s AND i.id = %s AND i.run_id = %s",
                (authority.tenant_id, meta["intent_id"], authority.run_id),
            ).fetchone()
            if (
                row is None
                or row["decision_code"] != "APPROVED"
                or int(row["goal_revision"]) != int(authority.goal_revision)
                or row["status_code"] != "SENDING"
            ):
                raise BrowserError("APPROVAL_REQUIRED")


class _BrowserPolicyGate:
    def __init__(
        self,
        allowed_fixture_hosts: frozenset[str],
        allowed_web_hosts: frozenset[str] = frozenset(),
        *,
        allow_https: bool = False,
        allow_http_web: bool = False,
    ) -> None:
        self._fixture_hosts = allowed_fixture_hosts
        self._web_hosts = allowed_web_hosts
        self._allow_https = allow_https
        self._allow_http_web = allow_http_web

    async def permit(self, authority: Authority, url: str) -> None:
        del authority
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme == "fixture":
            if host not in self._fixture_hosts:
                raise BrowserError("EGRESS_DENIED")
            return
        if scheme == "https" and self._allow_https and ("*" in self._web_hosts or host in self._web_hosts):
            return
        if scheme == "http" and self._allow_http_web and ("*" in self._web_hosts or host in self._web_hosts):
            return
        raise BrowserError("EGRESS_DENIED")


class _HybridCatalogAndWebPort:
    """Serves `fixture://` from static catalog and `http(s)://` via Sentinel/EgressProxy + session Cookie jar."""

    def __init__(
        self,
        catalog: dict[str, FixtureResponse],
        worker: WorkerPort,
        *,
        proxy: str | None = None,
        resolver: Resolver | None = None,
        allow_private_addrs: frozenset[str] = frozenset(),
        verify: bool | ssl.SSLContext = True,
        require_proxy: bool = False,
    ) -> None:
        self._catalog = catalog
        self._worker = worker
        self._proxy = proxy
        self._resolver = resolver
        self._allow_private_addrs = allow_private_addrs
        self._verify = verify
        self._require_proxy = require_proxy
        self._last_fetched: dict[str, tuple[str, int, str, bool]] = {}

    @staticmethod
    def _bounded_put(mapping: dict[Any, Any], key: Any, value: Any, *, max_entries: int = 256) -> None:
        if key in mapping:
            mapping[key] = value
            return
        while len(mapping) >= max_entries:
            oldest = next(iter(mapping))
            mapping.pop(oldest, None)
        mapping[key] = value

    def pop_last_fetched(self, session_id: str) -> tuple[str, int, str, bool] | None:
        return self._last_fetched.pop(session_id, None)

    async def _permit_for(self, url: str, method: str) -> str | None:
        parsed = parse_safe_http_url(url)
        needed = Destination(parsed.scheme, parsed.host, parsed.port, method.upper())
        bundle = _PERMIT_CTX.get()
        if bundle is None:
            return None
        if not bundle.hop0_used and bundle.hop0_permit is not None and bundle.hop0_dest == needed:
            bundle.hop0_used = True
            return bundle.hop0_permit
        if bundle.permit_issuer is not None:
            return await bundle.permit_issuer(needed)
        if self._proxy is not None:
            raise BrowserError("EGRESS_DENIED")
        return None

    async def _do_web_request(
        self,
        session_id: str | None,
        url: str,
        *,
        method: str = "GET",
        request_body: bytes | None = None,
        content_type: str | None = None,
    ) -> FixtureResponse:
        permit = await self._permit_for(url, method)
        extra_headers: dict[str, str] = {}
        if content_type:
            extra_headers["Content-Type"] = content_type
        if session_id is not None:
            cookies_fn = getattr(self._worker, "cookies_for_url", None)
            if callable(cookies_fn):
                cookie_hdr = await cookies_fn(session_id, url)
                if cookie_hdr:
                    extra_headers["Cookie"] = cookie_hdr
        try:
            resp = await safe_http_get(
                url,
                method=method,
                request_body=request_body,
                resolver=self._resolver,
                allow_private_addrs=self._allow_private_addrs,
                proxy=self._proxy,
                proxy_permit=permit,
                extra_headers=extra_headers or None,
                max_bytes=min(524_288, HARD_MAX_FETCH_BYTES),
                verify=self._verify,
                max_redirects=0,
                follow_redirects=False,
                raise_on_http_error=False,
                require_proxy=self._require_proxy,
            )
            if session_id is not None and resp.set_cookies:
                apply_fn = getattr(self._worker, "apply_set_cookies", None)
                if callable(apply_fn):
                    await apply_fn(session_id, url, resp.set_cookies)
            return FixtureResponse(
                resp.status,
                resp.body.decode("utf-8", "replace"),
                redirect_to=resp.location,
                truncated=resp.truncated,
            )
        except ExecutorFailed as exc:
            if "egress_denied" in str(exc) or "sentinel:" in str(exc) or "egress_proxy_required" in str(exc):
                raise BrowserError("EGRESS_DENIED") from exc
            raise BrowserError("FIXTURE_RESPONSE_DENIED") from exc
        except ExecutorUnknown as exc:
            raise BrowserError("ACTION_OUTCOME_UNKNOWN") from exc

    async def fetch(self, url: str) -> FixtureResponse:
        if url.startswith("fixture://"):
            return self._catalog.get(url, FixtureResponse(404))
        return await self._do_web_request(None, url)

    async def fetch_session(self, session_id: str, url: str) -> FixtureResponse:
        if url.startswith("fixture://"):
            resp = self._catalog.get(url, FixtureResponse(404))
        else:
            resp = await self._do_web_request(session_id, url)
        self._bounded_put(self._last_fetched, session_id, (url, resp.status, resp.html, resp.truncated))
        return resp

    async def submit_form(
        self, session_id: str, url: str, method: str, fields: list[tuple[str, str]]
    ) -> FixtureResponse:
        m = method.upper()
        if m == "GET":
            encoded = urlencode(fields)
            parts = urlsplit(url)
            q = f"{parts.query}&{encoded}" if (parts.query and encoded) else (encoded or parts.query)
            target_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", q, ""))
            resp = await self._do_web_request(session_id, target_url, method="GET")
            self._bounded_put(self._last_fetched, session_id, (target_url, resp.status, resp.html, resp.truncated))
            return resp
        body = urlencode(fields).encode("utf-8")
        resp = await self._do_web_request(
            session_id,
            url,
            method="POST",
            request_body=body,
            content_type="application/x-www-form-urlencoded",
        )
        self._bounded_put(self._last_fetched, session_id, (url, resp.status, resp.html, resp.truncated))
        return resp


class _CoreRedactor:
    def redact(self, text: str) -> str:
        return redact_secrets(text)


def _storage_aad(authority: Authority, session_id: str) -> bytes:
    return (
        f"browser-storage-v1|{authority.tenant_id}|{authority.owner_user_id}|{authority.task_id}|{session_id}".encode()
    )


class BrowserSessionExecutor:
    """Browser executor enforcing PostgresFencePort + ApprovalPort + PlaywrightBrowserWorker + encrypted storageState."""

    _bounded_put = staticmethod(_HybridCatalogAndWebPort._bounded_put)

    def __init__(
        self,
        db: Database,
        *,
        fixtures: dict[str, FixtureResponse] | None = None,
        allowed_hosts: frozenset[str] = frozenset({"alpha.test", "beta.test"}),
        allowed_web_hosts: frozenset[str] = frozenset(),
        allow_https: bool = False,
        allow_http_web: bool = False,
        allow_private_addrs: frozenset[str] = frozenset(),
        proxy: str | None = None,
        resolver: Resolver | None = None,
        verify_ssl: bool | ssl.SSLContext = True,
        storage_key_ring: KeyRing | None = None,
        worker: WorkerPort | None = None,
        require_proxy: bool = False,
        live_observer: LiveObservationManager | None = None,
        artifact_sink: Callable[[dict[str, Any], dict[str, Any]], str | None] | None = None,
        network_policy: BrowserNetworkPolicy | None = None,
        search_fn: SearchCallback | None = None,
    ) -> None:
        self._db = db
        self.proxy = proxy
        self.artifact_sink = artifact_sink
        self.context: dict[str, dict[str, Any]] = {"__active_effect_key__": {}}
        self._storage_key_ring = storage_key_ring
        self._worker = worker if worker is not None else PlaywrightBrowserWorker(proxy=proxy)
        self._fence = PostgresFencePort(db)
        self._approval_port = _DbApprovalPort(db, self.context)
        self._redactor = _CoreRedactor()
        self._network_policy = (
            network_policy
            if network_policy is not None
            else BrowserNetworkPolicy(
                js_policy="deny",
                allowed_hosts=allowed_web_hosts,
                allow_https=allow_https,
                allow_http=allow_http_web,
                allow_private_addrs=allow_private_addrs,
            )
        )
        self._live_observer: LiveObservationManager | None = live_observer
        web_port = _HybridCatalogAndWebPort(
            dict(fixtures or {}),
            self._worker,
            proxy=proxy,
            resolver=resolver,
            allow_private_addrs=allow_private_addrs,
            verify=verify_ssl,
            require_proxy=require_proxy,
        )
        self._web_port = web_port
        self._service = BrowserSessionService(
            worker=self._worker,
            authority=_DbAuthorityPort(db),
            fence=self._fence,
            fixture_gate=_BrowserPolicyGate(
                allowed_hosts,
                allowed_web_hosts,
                allow_https=allow_https,
                allow_http_web=allow_http_web,
            ),
            fixture=web_port,
            redactor=_CoreRedactor(),
            new_id=uuid7,
            allowed_fixture_hosts=allowed_hosts,
            approval=self._approval_port,
            allowed_web_hosts=allowed_web_hosts,
            allow_https=allow_https,
            allow_http_web=allow_http_web,
            web_submitter=web_port,
            live_observer=live_observer,
        )
        # Task-scoped session tracking keyed by (tenant_id, owner_user_id, task_id).
        self._task_sessions: dict[tuple[str, str, str], tuple[str, Authority]] = {}
        self._last_activity_mono: float = time.monotonic()
        self._bg_lock = threading.Lock()
        self._bg_loop: asyncio.AbstractEventLoop | None = None
        self._bg_thread: threading.Thread | None = None
        self._orchestrator = WebOrchestrator(
            network_policy=self._network_policy,
            search_fn=search_fn,
            http_fetch_fn=self._orchestrator_http_fetch,
            js_render_fn=self._orchestrator_js_render,
        )
        if (
            live_observer is None
            and browser_live_observe_enabled(profile=config.profile())
            and hasattr(self._worker, "inspect_privacy")
            and hasattr(self._worker, "capture_frame")
        ):
            self.attach_live_observer(
                allowed_origins=allowed_observe_origins_from_env(),
                allow_insecure_http=(config.profile() != "production"),
                producer_config=FrameProducerConfig(),
            )

    @property
    def live_observer(self) -> LiveObservationManager | None:
        return self._live_observer

    @property
    def network_policy(self) -> BrowserNetworkPolicy:
        return self._network_policy

    @property
    def web_orchestrator(self) -> WebOrchestrator:
        return self._orchestrator

    @property
    def learned_actions(self) -> LearnedBrowserActionEngine:
        return self._service.learned_actions

    async def record_learned_action(
        self,
        session_id: str,
        authority: Authority,
        *,
        workspace_id: str,
        intent: str,
        steps: list[RecordedBrowserStep | dict[str, Any]],
        preconditions: ActionPreconditions | dict[str, Any] | None = None,
        postconditions: ActionPostcondition | dict[str, Any] | None = None,
        expires_at: str | None = None,
        allow_approval_gated: bool = False,
        persist_pg: bool = True,
    ) -> LearnedActionRecord:
        """Record a sanitized learned browser action sequence with live DOM fingerprint and PG persistence (R11)."""

        async def _op() -> LearnedActionRecord:
            scope_key = (authority.tenant_id, authority.owner_user_id, authority.task_id)
            await self._ensure_lease_current(session_id, scope_key, authority)
            await self._sync_takeover_resume_if_needed(session_id, authority)
            _, _, cur_url, _ = self._service.session_details(session_id, authority)
            live_fp = await self._service.compute_live_dom_fingerprint(session_id, authority, current_url=cur_url)
            pre = preconditions
            if pre is None:
                pre = ActionPreconditions(
                    origin=live_fp.origin,
                    url_path_pattern=live_fp.url_pattern,
                    required_landmarks=live_fp.landmarks,
                )
            elif isinstance(pre, dict):
                pre = ActionPreconditions.from_dict(pre, default_origin=live_fp.origin)
            post = postconditions
            if post is None:
                post = ActionPostcondition()
            elif isinstance(post, dict):
                post = ActionPostcondition.from_dict(post)

            if persist_pg:
                step_dicts = [s.to_dict() if isinstance(s, RecordedBrowserStep) else dict(s) for s in steps]
                with self._db.tx() as c:
                    aid = self._service.save_learned_action_pg(
                        c,
                        tenant_id=authority.tenant_id,
                        owner_user_id=authority.owner_user_id,
                        workspace_id=workspace_id,
                        origin=live_fp.origin,
                        action_name=intent,
                        dom_fingerprint=live_fp.dom_hash,
                        steps=step_dicts,
                        expires_at=expires_at,
                        preconditions=pre,
                        postconditions=post,
                        aria_fingerprint=live_fp.aria_hash,
                        landmarks=live_fp.landmarks,
                        allow_approval_gated=allow_approval_gated,
                    )
                rec = self._service.learned_actions.get_action(aid)
                assert rec is not None
                return rec

            return self._service.learned_actions.record_action(
                tenant_id=authority.tenant_id,
                owner_id=authority.owner_user_id,
                workspace_id=workspace_id,
                origin=live_fp.origin,
                intent=intent,
                fingerprint=live_fp,
                steps=steps,
                preconditions=pre,
                postconditions=post,
                expires_at=expires_at,
                allow_approval_gated=allow_approval_gated,
            )

        return await self._on_persistent_loop(_op())

    def load_learned_actions(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        origin: str | None = None,
        action_name: str | None = None,
        include_inactive: bool = False,
    ) -> list[LearnedActionRecord]:
        """Load persisted learned browser actions from PostgreSQL (survives service/executor restart)."""
        with self._db.tx() as c:
            return self._service.load_learned_actions_pg(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                origin=origin,
                action_name=action_name,
                include_inactive=include_inactive,
            )

    async def replay_learned_action(
        self,
        session_id: str,
        authority: Authority,
        *,
        workspace_id: str,
        intent: str,
        origin: str | None = None,
        effect_key: str | None = None,
        authorize_step: Any = None,
        timeout_ms: int = 5000,
        load_from_pg: bool = True,
    ) -> LearnedReplayResult:
        """Replay a learned browser action with live re-auth, approval re-verification, DOM drift detection, and safe fallback (R11)."""

        async def _op() -> LearnedReplayResult:
            scope_key = (authority.tenant_id, authority.owner_user_id, authority.task_id)
            try:
                await self._ensure_lease_current(session_id, scope_key, authority)
                await self._sync_takeover_resume_if_needed(session_id, authority)
                _, _, cur_url, _ = self._service.session_details(session_id, authority)
            except BrowserError as exc:
                return LearnedReplayResult(
                    status="denied",
                    reason="REPLAY_AUTHORIZATION_DENIED",
                    drift_details={"denialReason": exc.code},
                )

            resolved_origin = origin
            if not resolved_origin and cur_url:
                parts = urlsplit(cur_url)
                if parts.scheme and parts.netloc:
                    resolved_origin = f"{parts.scheme.lower()}://{parts.netloc.lower()}"

            record: LearnedActionRecord | None = None
            if load_from_pg and resolved_origin:
                loaded = self.load_learned_actions(
                    tenant_id=authority.tenant_id,
                    owner_user_id=authority.owner_user_id,
                    workspace_id=workspace_id,
                    origin=resolved_origin,
                    action_name=intent,
                )
                if loaded:
                    record = loaded[0]
            if record is None and resolved_origin:
                record = self._service.learned_actions.get_latest_action(
                    tenant_id=authority.tenant_id,
                    owner_id=authority.owner_user_id,
                    origin=resolved_origin,
                    intent=intent,
                )
            if record is None:
                return LearnedReplayResult(
                    status="fallback_required",
                    reason="recipe_not_found",
                    fallback_recommended=True,
                )

            if effect_key is not None:
                self.context["__active_effect_key__"][session_id] = effect_key
            try:
                result = await self._service.replay_learned_action(
                    session_id,
                    authority,
                    record=record,
                    authorize_step=authorize_step,
                    timeout_ms=timeout_ms,
                )
            finally:
                if effect_key is not None:
                    self.context["__active_effect_key__"].pop(session_id, None)

            if result.status == "replayed":
                obs = await self._service.observe(session_id, authority)
                await self._persist_session_state(session_id, authority, obs.text, obs.text_truncated)
            return result

        return await self._on_persistent_loop(_op())

    async def _orchestrator_http_fetch(self, url: str) -> tuple[int, bytes, str, bool]:
        resp = await safe_http_get(
            url,
            resolver=self._web_port._resolver,
            allow_private_addrs=self._web_port._allow_private_addrs,
            proxy=self._web_port._proxy,
            max_bytes=min(524_288, HARD_MAX_FETCH_BYTES),
            verify=self._web_port._verify,
            raise_on_http_error=False,
            require_proxy=self._web_port._require_proxy,
        )
        return resp.status, resp.body, resp.content_type, resp.truncated

    async def _orchestrator_js_render(self, url: str, policy: BrowserNetworkPolicy) -> tuple[str, str | None, bool]:
        if not policy.is_js_allowed_for_url(url):
            raise BrowserError("JS_POLICY_DENIED")
        render_sid = f"js-render-{uuid7()}"
        start_fn = getattr(self._worker, "start", None)
        nav_fn = getattr(self._worker, "navigate_live", None)
        content_fn = getattr(self._worker, "page_content", None)
        if not (callable(start_fn) and callable(nav_fn) and callable(content_fn)):
            raise BrowserError("JS_RENDERER_UNAVAILABLE")

        research_policy = replace(policy, block_heavy_resources=True)

        async def _run_render() -> tuple[str, str | None, bool]:
            await start_fn(render_sid, allow_js=True, network_policy=research_policy)
            try:
                await nav_fn(render_sid, url, wait_until="networkidle", timeout_ms=10_000)
                pc = await content_fn(render_sid, max_chars=16_384, include_html=True, max_html_chars=32_768)
                return self._redactor.redact(pc.text), pc.html, pc.text_truncated
            finally:
                with contextlib.suppress(Exception):
                    await self._worker.close(render_sid)

        return await self._on_persistent_loop(_run_render())

    async def orchestrate_web(
        self,
        *,
        query: str | None = None,
        url: str | None = None,
        interactive_action: str | None = None,
        require_js: bool = False,
        network_policy: BrowserNetworkPolicy | None = None,
    ) -> OrchestrationResult:
        """Execute the R5 Search / HTTP / Static / JS-Render / Interactive escalation ladder."""
        return await self._orchestrator.orchestrate(
            query=query,
            url=url,
            interactive_action=interactive_action,
            require_js=require_js,
            network_policy=network_policy or self._network_policy,
        )

    def attach_live_observer(
        self,
        *,
        allowed_origins: frozenset[str] = frozenset(),
        allow_insecure_http: bool = True,
        producer_config: FrameProducerConfig | None = None,
    ) -> LiveObservationManager:
        """Create and bind a LiveObservationManager running worker calls on this executor's persistent loop."""
        if not (hasattr(self._worker, "inspect_privacy") and hasattr(self._worker, "capture_frame")):
            raise BrowserError("LIVE_OBSERVATION_UNSUPPORTED")
        mgr = LiveObservationManager(
            worker=cast(LiveObserveWorkerPort, self._worker),
            privacy_gate=PrivacyGate(
                allowed_origins=allowed_origins,
                allow_insecure_http=allow_insecure_http,
            ),
            config=producer_config,
            run_worker_coro=self._on_persistent_loop,
        )
        self._live_observer = mgr
        self._service.attach_live_observer(mgr)
        return mgr

    def _verify_observe_scope(self, session_id: str, tenant_id: str | None, owner_user_id: str | None) -> None:
        if tenant_id is None or owner_user_id is None:
            return
        entry = self._service._entries.get(session_id)
        if entry is not None and entry.scope[:2] != (tenant_id, owner_user_id):
            raise BrowserError("SESSION_NOT_FOUND")

    async def observe_status(
        self,
        session_id: str,
        *,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        async def _op() -> dict[str, Any]:
            avail, gate_reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                return {"available": False, "hasSession": False, "reason": gate_reason, "tabs": []}
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            mgr = self._live_observer
            if mgr is None:
                return {"available": False, "hasSession": False, "reason": "LIVE_PRODUCER_UNAVAILABLE", "tabs": []}
            worker_pages = getattr(self._worker, "_pages", None)
            if isinstance(worker_pages, dict) and session_id not in worker_pages:
                if mgr.knows_session(session_id):
                    mgr.revoke_session(session_id, reason="BROWSER_WORKER_SESSION_MISSING")
                return {
                    "available": False,
                    "hasSession": False,
                    "reason": "BROWSER_WORKER_SESSION_MISSING",
                    "tabs": [],
                }
            info = mgr.session_info(session_id)
            if info is None or not info.get("hasSession"):
                return {
                    "available": False,
                    "hasSession": False,
                    "reason": "LIVE_PRODUCER_UNAVAILABLE",
                    "tabs": [],
                    "config": info["config"]
                    if info is not None
                    else {
                        "fps": mgr.config.fps,
                        "maxFps": mgr.config.max_fps,
                        "imageFormat": mgr.config.image_format,
                        "maxQueueSize": mgr.config.max_queue_size,
                        "maxViewersPerSession": mgr.config.max_viewers_per_session,
                    },
                }
            tabs_payload: list[dict[str, Any]] = []
            try:
                tabs = await mgr.list_tabs(session_id)
                tabs_payload = [
                    {
                        "tabId": t.tab_id,
                        "title": t.title,
                        "safeOrigin": t.safe_origin,
                        "active": t.active,
                        "pageGeneration": t.page_generation,
                    }
                    for t in tabs
                ]
            except BrowserError as exc:
                return {
                    "available": False,
                    "hasSession": False,
                    "reason": exc.code,
                    "tabs": [],
                    "config": info["config"],
                }
            return {
                "available": True,
                **info,
                "tabs": tabs_payload,
            }

        return await self._on_persistent_loop(_op())

    async def observe_list_tabs(
        self,
        session_id: str,
        *,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> list[dict[str, Any]]:
        async def _op() -> list[dict[str, Any]]:
            avail, gate_reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                raise BrowserError(gate_reason)
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            if self._live_observer is None:
                raise BrowserError("LIVE_PRODUCER_UNAVAILABLE")
            tabs = await self._live_observer.list_tabs(session_id)
            return [
                {
                    "tabId": t.tab_id,
                    "title": t.title,
                    "safeOrigin": t.safe_origin,
                    "active": t.active,
                    "pageGeneration": t.page_generation,
                }
                for t in tabs
            ]

        return await self._on_persistent_loop(_op())

    async def observe_select_tab(
        self,
        session_id: str,
        tab_id: str,
        *,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        async def _op() -> dict[str, Any]:
            avail, gate_reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                raise BrowserError(gate_reason)
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            if self._live_observer is None:
                raise BrowserError("LIVE_PRODUCER_UNAVAILABLE")
            t = await self._live_observer.select_tab(session_id, tab_id)
            return {
                "tabId": t.tab_id,
                "title": t.title,
                "safeOrigin": t.safe_origin,
                "active": t.active,
                "pageGeneration": t.page_generation,
            }

        return await self._on_persistent_loop(_op())

    async def observe_subscribe(
        self,
        session_id: str,
        subscription_id: str,
        *,
        tab_id: str | None = None,
        fps: float | None = None,
        image_format: Literal["jpeg", "webp"] | None = None,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        async def _op() -> dict[str, Any]:
            avail, gate_reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                raise BrowserError(gate_reason)
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            if self._live_observer is None:
                raise BrowserError("LIVE_PRODUCER_UNAVAILABLE")
            sub = self._live_observer.subscribe(
                session_id,
                subscription_id,
                tab_id=tab_id,
                fps=fps,
                image_format=image_format,
            )
            info = self._live_observer.session_info(session_id)
            return {
                "subscriptionId": sub.subscription_id,
                "sessionId": sub.session_id,
                "tabId": sub.tab_id,
                "fps": sub.fps,
                "imageFormat": sub.image_format,
                "revocationCounter": info["revocationCounter"] if info else None,
                "sessionGeneration": info["sessionGeneration"] if info else None,
                "pageGeneration": info["pageGeneration"] if info else None,
            }

        return await self._on_persistent_loop(_op())

    async def observe_pop_event(self, subscription_id: str, *, wait_seconds: float = 0.5) -> ObserveEvent | None:
        async def _op() -> ObserveEvent | None:
            if self._live_observer is None:
                return None
            return await self._live_observer.pop_event(subscription_id, wait_seconds=wait_seconds)

        return await self._on_persistent_loop(_op())

    async def observe_is_viewer_closed(self, subscription_id: str) -> bool:
        async def _op() -> bool:
            if self._live_observer is None:
                return True
            viewer = self._live_observer.get_viewer(subscription_id)
            return viewer is None or viewer.closed

        return await self._on_persistent_loop(_op())

    async def observe_unsubscribe(self, subscription_id: str) -> None:
        async def _op() -> None:
            if self._live_observer is not None:
                self._live_observer.unsubscribe(subscription_id)

        await self._on_persistent_loop(_op())

    async def observe_revoke(
        self,
        session_id: str,
        *,
        reason: str = "REVOKED",
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        async def _op() -> dict[str, Any]:
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            if self._live_observer is not None:
                self._live_observer.revoke_session(session_id, reason=reason)
                return {"revoked": True, "revocationCounter": self._live_observer.revocation_counter_for(session_id)}
            return {"revoked": False, "revocationCounter": None}

        return await self._on_persistent_loop(_op())

    async def observe_reattach(
        self,
        session_id: str,
        *,
        session_generation: int,
        state: str = "ACTIVE",
        mode: str = "AGENT",
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        async def _op() -> dict[str, Any]:
            avail, gate_reason = browser_live_observe_availability_decision(profile=config.profile())
            if not avail:
                return {"reattached": False, "reason": gate_reason}
            self._verify_observe_scope(session_id, tenant_id, owner_user_id)
            if self._live_observer is None:
                return {"reattached": False, "reason": "LIVE_PRODUCER_UNAVAILABLE"}
            worker_pages = getattr(self._worker, "_pages", None)
            if isinstance(worker_pages, dict) and session_id not in worker_pages:
                return {"reattached": False, "reason": "BROWSER_SESSION_MISSING"}
            if session_id not in self._service._entries and not self._live_observer.knows_session(session_id):
                return {"reattached": False, "reason": "SESSION_NOT_FOUND"}
            self._live_observer.attach_session(
                session_id,
                state=State(state),
                mode=mode,
                session_generation=session_generation,
            )
            return {
                "reattached": True,
                "revocationCounter": self._live_observer.revocation_counter_for(session_id),
            }

        return await self._on_persistent_loop(_op())

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._bg_lock:
            if self._bg_loop is not None and not self._bg_loop.is_closed():
                return self._bg_loop
            ready: concurrent.futures.Future[asyncio.AbstractEventLoop] = concurrent.futures.Future()

            def runner() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                ready.set_result(loop)
                try:
                    loop.run_forever()
                finally:
                    loop.close()

            t = threading.Thread(target=runner, name="browser-executor-loop", daemon=True)
            t.start()
            self._bg_thread = t
            self._bg_loop = ready.result(timeout=10.0)
            return self._bg_loop

    async def _on_persistent_loop(self, coro: Coroutine[Any, Any, T]) -> T:
        loop = self._ensure_loop()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            return await coro
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        return await asyncio.wrap_future(fut)

    def close(self) -> None:
        with self._bg_lock:
            loop = self._bg_loop
            thread = self._bg_thread
            self._bg_loop = None
            self._bg_thread = None
        if loop is not None and not loop.is_closed():
            if self._live_observer is not None:
                fut_obs = asyncio.run_coroutine_threadsafe(self._live_observer.shutdown(), loop)
                with contextlib.suppress(Exception):
                    fut_obs.result(timeout=5.0)
            if hasattr(self._worker, "shutdown"):
                fut = asyncio.run_coroutine_threadsafe(self._worker.shutdown(), loop)
                with contextlib.suppress(Exception):
                    fut.result(timeout=10.0)
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        self._web_port._last_fetched.clear()
        self._task_sessions.clear()
        active_map = self.context.get("__active_effect_key__")
        self.context.clear()
        if isinstance(active_map, dict):
            active_map.clear()
        self.context["__active_effect_key__"] = {}

    def touch_activity(self) -> None:
        self._last_activity_mono = time.monotonic()

    async def shutdown_if_idle(self, *, max_idle_s: float = 0.0) -> bool:
        """Shut down the browser process when no active sessions or live viewers exist."""
        # Prune closed entries so terminated sessions never pin the browser process alive.
        for sid in [k for k, entry in self._service._entries.items() if entry.state is State.CLOSED]:
            self._service._entries.pop(sid, None)
        if any(entry.state is not State.CLOSED for entry in self._service._entries.values()):
            return False
        if self._live_observer is not None:
            for sid in list(self._live_observer._sessions):
                info = self._live_observer.session_info(sid)
                if info is not None and int(info.get("activeViewers") or 0) > 0:
                    return False
        if max_idle_s > 0.0 and (time.monotonic() - self._last_activity_mono) < max_idle_s:
            return False
        fn = getattr(self._worker, "shutdown_if_idle", None)
        if not callable(fn):
            return False
        return bool(await self._on_persistent_loop(fn()))

    def destination(self) -> Destination | None:
        return None

    def destination_for(self, args: dict[str, Any]) -> Destination | None:
        return self.destination_for_tool("browser_navigate", args)

    @staticmethod
    def _authority_from_claim(claim: control.Claim) -> Authority:
        return Authority(
            tenant_id=str(claim.tenant_id),
            owner_user_id=str(claim.owner_user_id),
            task_id=str(claim.task_id),
            run_id=str(claim.run_id),
            goal_revision=str(claim.goal_revision),
            lease_epoch=str(claim.lease_epoch),
            worker_ref=str(claim.worker_ref) if claim.worker_ref is not None else None,
        )

    async def _preview_submit_binding(self, args: dict[str, Any], claim: control.Claim) -> dict[str, Any] | None:
        sid = args.get("sessionId")
        if not isinstance(sid, str):
            return None
        authority = self._authority_from_claim(claim)
        scope_key = (authority.tenant_id, authority.owner_user_id, authority.task_id)
        try:
            # Verify caller tenant/owner/task ownership BEFORE any lease lookup, DB touch, or DOM access.
            entry = self._service._entry(sid, authority)
            await self._ensure_lease_current(sid, scope_key, authority)
            await self._sync_takeover_resume_if_needed(sid, authority)
            entry = await self._service._operation(sid, authority, "submit")
            async with entry.lock:
                await self._service._operation(sid, authority, "submit")
                if entry.current_url is None or not entry.current_url.startswith(("http://", "https://")):
                    return None
                self._service._validate_url(entry.current_url)
                extract_fn = getattr(self._worker, "extract_form_submission", None)
                if not callable(extract_fn):
                    raise ExecutorFailed("CONTROLLED_EGRESS_REQUIRED")
                target = BrowserTarget(args["kind"], str(args["selector"]), args.get("roleName"))
                raw_inputs = args.get("inputs") or []
                form_inputs = tuple(
                    FormInput(
                        BrowserTarget(item["kind"], str(item["selector"]), item.get("roleName")), str(item["value"])
                    )
                    for item in raw_inputs
                )
                if "apply_inputs" not in inspect.signature(extract_fn).parameters:
                    raise ExecutorFailed("NON_MUTATING_PREVIEW_REQUIRED")
                extracted = await extract_fn(
                    sid, target, form_inputs, current_url=entry.current_url, apply_inputs=False
                )
            if not isinstance(extracted, dict) or not extracted.get("hasForm"):
                raise ExecutorFailed("CONTROLLED_EGRESS_REQUIRED")
            action_url = self._service._validate_url(str(extracted["action"]))
            form_method = str(extracted.get("method") or "GET").upper()
            fields = list(extracted.get("fields") or ())
            return compute_form_binding(action_url, form_method, fields)
        except BrowserError as exc:
            raise ExecutorFailed(exc.code) from exc

    def bind_request(
        self, tool_name: str, args: dict[str, Any], *, claim: control.Claim | None = None
    ) -> dict[str, Any] | None:
        if tool_name != "browser_submit":
            return None
        if claim is None:
            raise ExecutorFailed("AUTHORITY_REQUIRED")
        try:
            loop = self._ensure_loop()
            fut = asyncio.run_coroutine_threadsafe(self._preview_submit_binding(args, claim), loop)
        except RuntimeError as exc:
            raise ExecutorFailed("BROWSER_UNAVAILABLE") from exc
        try:
            return fut.result(timeout=15.0)
        except (TimeoutError, concurrent.futures.TimeoutError):
            fut.cancel()
            raise ExecutorFailed("PREVIEW_TIMEOUT") from None
        except concurrent.futures.CancelledError:
            raise ExecutorFailed("PREVIEW_CANCELLED") from None
        except ExecutorFailed:
            raise
        except BrowserError as exc:
            raise ExecutorFailed(exc.code) from exc
        except RuntimeError as exc:
            raise ExecutorFailed("BROWSER_UNAVAILABLE") from exc

    def destination_for_tool(
        self, tool_name: str, args: dict[str, Any], *, bound_form: dict[str, Any] | None = None
    ) -> Destination | None:
        if tool_name == "browser_submit" and bound_form is not None and isinstance(bound_form.get("action"), str):
            parsed = parse_safe_http_url(str(bound_form["action"]))
            return Destination(parsed.scheme, parsed.host, parsed.port, str(bound_form.get("method") or "POST").upper())
        url = args.get("url")
        method = "POST" if tool_name == "browser_submit" else "GET"
        if not isinstance(url, str):
            sid = args.get("sessionId")
            if isinstance(sid, str):
                entry = self._service._entries.get(sid)
                if entry is not None:
                    url = entry.current_url
        if not isinstance(url, str) or url.startswith("fixture://"):
            return None
        parsed = parse_safe_http_url(url)
        return Destination(parsed.scheme, parsed.host, parsed.port, method)

    @classmethod
    def from_fixture_file(
        cls,
        db: Database,
        path: str,
        *,
        worker: WorkerPort | None = None,
        storage_key_ring: KeyRing | None = None,
    ) -> BrowserSessionExecutor:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        hosts = frozenset(str(h).strip().lower() for h in raw.get("allowedHosts", ["alpha.test", "beta.test"]))
        catalog: dict[str, FixtureResponse] = {}
        for url, spec in raw.get("fixtures", {}).items():
            if isinstance(spec, str):
                catalog[url] = FixtureResponse(200, spec)
            else:
                catalog[url] = FixtureResponse(
                    int(spec.get("status", 200)),
                    str(spec.get("html", "")),
                    spec.get("redirectTo"),
                )
        web_hosts = frozenset(str(h).strip().lower() for h in raw.get("allowedWebHosts", []))
        return cls(
            db,
            fixtures=catalog,
            allowed_hosts=hosts,
            allowed_web_hosts=web_hosts,
            allow_https=bool(raw.get("allowHttps", bool(web_hosts))),
            allow_http_web=bool(raw.get("allowHttpWeb", False)) and config.profile() != "production",
            storage_key_ring=storage_key_ring,
            worker=worker,
        )

    @staticmethod
    def _authority_from_ctx(ctx: dict[str, Any]) -> Authority:
        worker_ref = ctx.get("worker_ref")
        return Authority(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            goal_revision=str(ctx["goal_revision"]),
            lease_epoch=str(ctx["lease_epoch"]),
            worker_ref=str(worker_ref) if worker_ref is not None else None,
        )

    async def _ensure_lease_current(
        self, session_id: str, scope_key: tuple[str, str, str], new_auth: Authority
    ) -> None:
        prev = self._task_sessions.get(scope_key)
        if prev is not None and prev[0] == session_id and prev[1] != new_auth:
            await self._fence.advance(session_id, prev[1], new_auth, "AGENT")
            self._task_sessions[scope_key] = (session_id, new_auth)

    async def _sync_takeover_resume_if_needed(self, session_id: str, authority: Authority) -> None:
        status_row = await self._fence.read_status(session_id, authority, mode="AGENT")
        svc_state, svc_gen, _, _ = self._service.session_details(session_id, authority)
        db_gen = int(status_row["generation"])
        if (
            status_row["state"] == "ACTIVE"
            and status_row.get("mode", "AGENT") == "AGENT"
            and db_gen > svc_gen
            and svc_state in (State.PAUSED, State.NEEDS_LOGIN, State.ACTIVE)
        ):
            await self._service.apply_owner_takeover_resume(session_id, authority, db_generation=db_gen)
            if self._storage_key_ring is not None and hasattr(self._worker, "restore_storage_state"):
                enc = await self._fence.fetch_storage_state(session_id, authority, mode="AGENT")
                if enc is not None:
                    raw_plain = self._decrypt_storage(enc, authority, session_id)
                    await self._worker.restore_storage_state(session_id, json.loads(raw_plain))  # type: ignore[attr-defined]
                    if self._live_observer is not None:
                        self._live_observer.attach_session(
                            session_id,
                            state=State.ACTIVE,
                            mode="AGENT",
                            session_generation=db_gen,
                        )

    def _encrypt_storage(
        self, state_dict: dict[str, Any], authority: Authority, session_id: str
    ) -> tuple[bytes, bytes, str, str]:
        assert self._storage_key_ring is not None
        plaintext = json.dumps(state_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        key_id = self._storage_key_ring.active
        nonce = os.urandom(12)
        ciphertext = self._storage_key_ring.cipher(key_id).encrypt(
            nonce, plaintext, _storage_aad(authority, session_id)
        )
        return nonce, ciphertext, key_id, sha256(plaintext).hexdigest()

    def _decrypt_storage(self, enc: dict[str, Any], authority: Authority, session_id: str) -> bytes:
        assert self._storage_key_ring is not None
        plain = self._storage_key_ring.cipher(enc["key_id"]).decrypt(
            enc["nonce"], enc["ciphertext"], _storage_aad(authority, session_id)
        )
        if sha256(plain).hexdigest() != enc["sha256"]:
            raise BrowserError("STORAGE_STATE_TAMPERED")
        return plain

    async def _persist_session_state(
        self,
        session_id: str,
        authority: Authority,
        obs_text: str,
        obs_truncated: bool,
    ) -> None:
        state, _, cur_url, challenge = self._service.session_details(session_id, authority)
        if state is State.RECOVERING or state is State.CLOSED:
            return
        update_storage = False
        s_nonce = s_cipher = s_key_id = s_sha = None
        if self._storage_key_ring is not None and hasattr(self._worker, "export_storage_state"):
            try:
                exported = await self._worker.export_storage_state(session_id)  # type: ignore[attr-defined]
                s_nonce, s_cipher, s_key_id, s_sha = self._encrypt_storage(exported, authority, session_id)
                update_storage = True
            except BrowserError:
                pass
        await self._fence.record_state(
            session_id,
            authority,
            mode="AGENT",
            state=state.value,
            current_url=cur_url,
            takeover_reason=challenge,
            obs_text=obs_text,
            obs_truncated=obs_truncated,
            update_storage=update_storage,
            storage_nonce=s_nonce,
            storage_ciphertext=s_cipher,
            storage_key_id=s_key_id,
            storage_sha256=s_sha,
        )

    def _record_browser_artifact(
        self,
        ctx: dict[str, Any],
        *,
        session_id: str,
        generation: int,
        cur_url: str | None,
        obs_text: str,
        obs_truncated: bool,
        fetched: tuple[str, int, str, bool] | None,
    ) -> str | None:
        if self.artifact_sink is None:
            return None
        snap: dict[str, Any] = {
            "sessionId": session_id,
            "generation": generation,
            "currentUrl": fetched[0] if fetched is not None else (cur_url or f"fixture://browser.session/{session_id}"),
            "statusCode": fetched[1] if fetched is not None else 200,
            "observation": obs_text,
            "truncated": obs_truncated or (fetched[3] if fetched is not None else False),
        }
        if fetched is not None and fetched[2]:
            snap["html"] = fetched[2]
        return self.artifact_sink(ctx, snap)

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        self.touch_activity()
        ctx = self.context.get(effect_key) or {}
        sid_raw = args.get("sessionId")
        if not isinstance(sid_raw, str) or not sid_raw.strip():
            tk = ctx.get("task_id")
            if isinstance(tk, str) and tk:
                sid_raw = self._task_sessions.get(
                    (str(ctx.get("tenant_id") or ""), str(ctx.get("owner_user_id") or ""), tk)
                )
        lk = self._session_control_lock(sid_raw) if isinstance(sid_raw, str) and sid_raw.strip() else None
        if lk is not None:
            acquired = await asyncio.to_thread(lk.acquire, True, 15.0)
            if not acquired:
                raise ExecutorFailed("BROWSER_SESSION_BUSY")
        try:
            return await self._on_persistent_loop(self._execute_on_loop(effect_key, args, permit))
        finally:
            if lk is not None:
                lk.release()
            self.touch_activity()

    async def _close_active_sessions_on_revocation(self) -> None:
        """Close/revoke all active browser sessions immediately when isolation attestation is revoked."""
        for sid in list(self._service._entries):
            with contextlib.suppress(Exception):
                await self._worker.close_session(sid)  # type: ignore[attr-defined]
            with contextlib.suppress(Exception):
                self._service._entries.pop(sid, None)
        if self._live_observer is not None:
            for sid in list(self._live_observer._sessions):
                with contextlib.suppress(Exception):
                    self._live_observer.revoke_session(sid, reason="ATTESTATION_REVOKED")
        self._task_sessions.clear()

    async def _execute_on_loop(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        if not config.check_untrusted_admission_allowed("browser_executor").allowed:
            await self._close_active_sessions_on_revocation()
            raise ExecutorFailed("ATTESTATION_REQUIRED")
        ctx = self.context.get(effect_key)
        if ctx is None or "tool" not in ctx:
            raise ExecutorFailed("no admission context")
        authority = self._authority_from_ctx(ctx)
        scope_key = (authority.tenant_id, authority.owner_user_id, authority.task_id)
        tool_name = str(ctx["tool"])
        bound_form = ctx.get("bound_form") if isinstance(ctx.get("bound_form"), dict) else None
        hop0_dest = self.destination_for_tool(tool_name, args, bound_form=bound_form)
        token_ctx = _PERMIT_CTX.set(
            _PermitBundle(
                session_key=effect_key,
                hop0_permit=permit,
                hop0_dest=hop0_dest,
                permit_issuer=ctx.get("permit_issuer"),
            )
        )

        try:
            if tool_name == "browser_navigate":
                nav_policy = get_action_policy("navigate")
                nav_timeout = clamp_action_timeout("navigate", args.get("timeoutMs"))
                sid = args.get("sessionId")
                if not isinstance(sid, str):
                    existing = self._task_sessions.get(scope_key)
                    if existing is None:
                        view = await self._service.create(authority)
                        sid = view.session_id
                        self._task_sessions[scope_key] = (sid, authority)
                    else:
                        sid = existing[0]
                        await self._ensure_lease_current(sid, scope_key, authority)
                        await self._sync_takeover_resume_if_needed(sid, authority)
                else:
                    await self._ensure_lease_current(sid, scope_key, authority)
                    await self._sync_takeover_resume_if_needed(sid, authority)
                nav_url = str(args["url"])
                if bool(args.get("renderJs", False)):
                    if not self._network_policy.is_js_allowed_for_url(nav_url):
                        raise BrowserError("JS_POLICY_DENIED")
                    entry = await self._service._operation(sid, authority, "navigate")
                    async with entry.lock:
                        await self._service._operation(sid, authority, "navigate")
                        nav_live = getattr(self._worker, "navigate_live", None)
                        if not callable(nav_live):
                            raise BrowserError("JS_RENDERER_UNAVAILABLE")
                        wait_until = str(args.get("waitUntil") or "domcontentloaded")
                        if wait_until not in ("domcontentloaded", "load", "networkidle"):
                            wait_until = "domcontentloaded"
                        status_flag = await nav_live(
                            sid,
                            nav_url,
                            wait_until=cast(Literal["domcontentloaded", "load", "networkidle"], wait_until),
                            timeout_ms=nav_timeout,
                        )
                        raw_obs = await self._worker.observe(sid)
                        redacted_obs = self._redactor.redact(raw_obs)
                        obs_trunc = len(redacted_obs) > 4096
                        bounded_obs = redacted_obs[:4096]
                        entry.current_url = nav_url
                        entry.generation += 1
                        if status_flag in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
                            entry.last_challenge = status_flag
                            entry.state = State.NEEDS_LOGIN
                        else:
                            entry.last_challenge = None
                            entry.state = State.ACTIVE
                    await self._persist_session_state(sid, authority, bounded_obs, obs_trunc)
                    state, generation, cur_url, challenge = self._service.session_details(sid, authority)
                    out_nav = {
                        "sessionId": sid,
                        "generation": generation,
                        "state": state.value,
                        "observation": bounded_obs,
                        "truncated": obs_trunc,
                        "action": "navigate",
                        "sideEffectClass": nav_policy.side_effect_class.value,
                        "timeoutMs": nav_timeout,
                        "jsRendered": True,
                    }
                    if challenge is not None:
                        out_nav["takeoverReason"] = challenge
                    aid = self._record_browser_artifact(
                        ctx,
                        session_id=sid,
                        generation=generation,
                        cur_url=cur_url,
                        obs_text=bounded_obs,
                        obs_truncated=obs_trunc,
                        fetched=None,
                    )
                    if aid:
                        out_nav["artifactId"] = aid
                    return out_nav

                obs = await self._service.navigate(sid, authority, nav_url)
                await self._persist_session_state(sid, authority, obs.text, obs.text_truncated)
                state, generation, cur_url, challenge = self._service.session_details(sid, authority)
                fetched_nav = self._web_port.pop_last_fetched(sid)
                out_nav = {
                    "sessionId": obs.session_id,
                    "generation": obs.generation,
                    "state": state.value,
                    "observation": obs.text,
                    "truncated": obs.text_truncated,
                    "action": "navigate",
                    "sideEffectClass": nav_policy.side_effect_class.value,
                    "timeoutMs": nav_timeout,
                }
                if challenge is not None:
                    out_nav["takeoverReason"] = challenge
                aid = self._record_browser_artifact(
                    ctx,
                    session_id=sid,
                    generation=generation,
                    cur_url=cur_url,
                    obs_text=obs.text,
                    obs_truncated=obs.text_truncated,
                    fetched=fetched_nav,
                )
                if aid:
                    out_nav["artifactId"] = aid
                return out_nav

            sid = str(args["sessionId"])
            await self._ensure_lease_current(sid, scope_key, authority)
            await self._sync_takeover_resume_if_needed(sid, authority)

            def _parse_target(raw: dict[str, Any]) -> BrowserTarget:
                return BrowserTarget(raw["kind"], str(raw["selector"]), raw.get("roleName"))

            if tool_name == "browser_click":
                target = _parse_target(args)
                click_policy = get_action_policy(
                    "click",
                    target=target,
                    intent_hint=str(args.get("intentHint") or ""),
                )
                click_timeout = clamp_action_timeout("click", args.get("timeoutMs"))
                if (
                    click_policy.requires_approval
                    or click_policy.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT
                ):
                    self.context["__active_effect_key__"][sid] = effect_key
                    try:
                        await self._approval_port.approve(authority, sid, target)
                    finally:
                        self.context["__active_effect_key__"].pop(sid, None)
                out = await self._service.click(sid, authority, target)
                await self._persist_session_state(
                    sid, authority, out.after_observation.text, out.after_observation.text_truncated
                )
                _, generation, cur_url, _ = self._service.session_details(sid, authority)
                fetched_click = self._web_port.pop_last_fetched(sid)
                click_res: dict[str, Any] = {
                    "sessionId": out.session_id,
                    "generation": out.generation,
                    "status": out.status,
                    "before": out.before_observation.text,
                    "after": out.after_observation.text,
                    "action": "click",
                    "sideEffectClass": click_policy.side_effect_class.value,
                    "timeoutMs": click_timeout,
                }
                if out.status in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
                    click_res["takeoverReason"] = out.status
                aid = self._record_browser_artifact(
                    ctx,
                    session_id=sid,
                    generation=generation,
                    cur_url=cur_url,
                    obs_text=out.after_observation.text,
                    obs_truncated=out.after_observation.text_truncated,
                    fetched=fetched_click,
                )
                if aid:
                    click_res["artifactId"] = aid
                return click_res

            if tool_name == "browser_submit":
                target = _parse_target(args)
                submit_policy = get_action_policy("submit", target=target)
                submit_timeout = clamp_action_timeout("submit", args.get("timeoutMs"))
                raw_inputs = args.get("inputs") or []
                form_inputs = tuple(
                    FormInput(
                        BrowserTarget(item["kind"], str(item["selector"]), item.get("roleName")), str(item["value"])
                    )
                    for item in raw_inputs
                )
                self.context["__active_effect_key__"][sid] = effect_key
                try:
                    out = await self._service.submit(
                        sid,
                        authority,
                        target,
                        form_inputs,
                        expected_bound_form=bound_form,
                    )
                except BrowserError as exc:
                    if exc.code == "ACTION_OUTCOME_UNKNOWN":
                        with contextlib.suppress(Exception):
                            await self._persist_session_state(sid, authority, "", False)
                    raise
                finally:
                    self.context["__active_effect_key__"].pop(sid, None)
                try:
                    await self._persist_session_state(
                        sid, authority, out.after_observation.text, out.after_observation.text_truncated
                    )
                except Exception as exc:
                    raise ExecutorUnknown("POST_SEND_PERSIST_UNKNOWN") from exc
                _, generation, cur_url, _ = self._service.session_details(sid, authority)
                fetched_sub = self._web_port.pop_last_fetched(sid)
                sub_res: dict[str, Any] = {
                    "sessionId": out.session_id,
                    "generation": out.generation,
                    "status": out.status,
                    "before": out.before_observation.text,
                    "after": out.after_observation.text,
                    "receipt": f"browser:{ctx['intent_id']}:{out.generation}"[:120],
                    "action": "submit",
                    "sideEffectClass": submit_policy.side_effect_class.value,
                    "timeoutMs": submit_timeout,
                }
                if out.status in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
                    sub_res["takeoverReason"] = out.status
                with contextlib.suppress(Exception):
                    aid = self._record_browser_artifact(
                        ctx,
                        session_id=sid,
                        generation=generation,
                        cur_url=cur_url,
                        obs_text=out.after_observation.text,
                        obs_truncated=out.after_observation.text_truncated,
                        fetched=fetched_sub,
                    )
                    if aid:
                        sub_res["artifactId"] = aid
                return sub_res

            # Extended R8 Browser Action Engine operations (fill, select, scroll, wait,
            # screenshot, dom_inspect, tab_manage, page_content, download, press)
            r8_action_map = {
                "browser_fill": "fill",
                "browser_select": "select",
                "browser_scroll": "scroll",
                "browser_wait": "wait",
                "browser_screenshot": "screenshot",
                "browser_dom_inspect": "dom_inspect",
                "browser_tab_manage": "tab_manage",
                "browser_page_content": "page_content",
                "browser_download": "download",
                "browser_press": "press",
            }
            if tool_name in r8_action_map:
                action_name = r8_action_map[tool_name]
                sub_op = str(args.get("operation") or "") if action_name == "tab_manage" else None
                opt_target = _parse_target(args) if ("kind" in args and "selector" in args) else None
                policy: ActionPolicy = get_action_policy(
                    action_name,
                    sub_operation=sub_op,
                    target=opt_target,
                    intent_hint=str(args.get("intentHint") or ""),
                    key=str(args.get("key") or "") if action_name == "press" else None,
                )
                timeout_ms = clamp_action_timeout(action_name, args.get("timeoutMs"), sub_operation=sub_op)
                if policy.requires_target and opt_target is None:
                    raise BrowserError("INVALID_TARGET")
                if policy.requires_approval or policy.side_effect_class is ActionSideEffectClass.EXTERNAL_COMMIT:
                    self.context["__active_effect_key__"][sid] = effect_key
                    try:
                        await self._approval_port.approve(
                            authority,
                            sid,
                            opt_target or BrowserTarget("css", "body"),
                        )
                    finally:
                        self.context["__active_effect_key__"].pop(sid, None)
                entry = await self._service._operation(sid, authority, action_name)
                tab_id = str(args["tabId"]) if isinstance(args.get("tabId"), str) else None
                async with entry.lock:
                    await self._service._operation(sid, authority, action_name)
                    result_payload = await self._dispatch_r8_worker_action(
                        sid,
                        action_name,
                        args,
                        target=opt_target,
                        timeout_ms=timeout_ms,
                        tab_id=tab_id,
                    )
                    if policy.side_effect_class is not ActionSideEffectClass.READ_ONLY:
                        entry.generation += 1
                    _, generation, cur_url, _ = self._service.session_details(sid, authority)
                if policy.side_effect_class is not ActionSideEffectClass.READ_ONLY:
                    obs_raw = await self._worker.observe(sid)
                    obs_red = self._redactor.redact(obs_raw)
                    await self._persist_session_state(sid, authority, obs_red[:4096], len(obs_red) > 4096)
                res_out: dict[str, Any] = {
                    "sessionId": sid,
                    "generation": generation,
                    "action": action_name,
                    "sideEffectClass": policy.side_effect_class.value,
                    "timeoutMs": timeout_ms,
                    **result_payload,
                }
                return res_out

            if tool_name == "browser_record_learned_action":
                rec = await self.record_learned_action(
                    sid,
                    authority,
                    workspace_id=str(args.get("workspaceId") or ctx.get("workspace_id") or ""),
                    intent=str(args["intent"]),
                    steps=list(args.get("steps") or ()),
                    preconditions=args.get("preconditions"),
                    postconditions=args.get("postconditions"),
                    expires_at=str(args["expiresAt"]) if args.get("expiresAt") else None,
                    allow_approval_gated=bool(args.get("allowApprovalGated", False)),
                    persist_pg=bool(args.get("persistPg", True)),
                )
                return {
                    "sessionId": sid,
                    "actionId": rec.action_id,
                    "version": rec.version,
                    "origin": rec.origin,
                    "intent": rec.intent,
                    "domFingerprint": rec.dom_fingerprint,
                    "sideEffectClass": rec.side_effect_class,
                    "requiresApproval": rec.requires_approval,
                    "stepCount": len(rec.steps),
                }

            if tool_name == "browser_replay_learned_action":
                rep = await self.replay_learned_action(
                    sid,
                    authority,
                    workspace_id=str(args.get("workspaceId") or ctx.get("workspace_id") or ""),
                    intent=str(args["intent"]),
                    origin=str(args["origin"]) if args.get("origin") else None,
                    effect_key=effect_key,
                    timeout_ms=int(args.get("timeoutMs") or 5000),
                    load_from_pg=bool(args.get("loadFromPg", True)),
                )
                return {
                    "sessionId": sid,
                    "status": rep.status,
                    "reason": rep.reason,
                    "actionId": rep.action_id,
                    "version": rep.version,
                    "stepsExecuted": rep.steps_executed,
                    "outputs": rep.outputs,
                    "elapsedMs": rep.elapsed_ms,
                    "driftDetails": rep.drift_details,
                    "postconditionVerified": rep.postcondition_verified,
                    "fallbackRecommended": rep.fallback_recommended,
                }
        except BrowserError as exc:
            if exc.code == "ACTION_OUTCOME_UNKNOWN":
                raise ExecutorUnknown(exc.code) from exc
            raise ExecutorFailed(exc.code) from exc
        finally:
            _PERMIT_CTX.reset(token_ctx)
        raise ExecutorFailed(f"unsupported browser tool: {tool_name}")

    async def _dispatch_r8_worker_action(
        self,
        session_id: str,
        action_name: str,
        args: dict[str, Any],
        *,
        target: BrowserTarget | None,
        timeout_ms: int,
        tab_id: str | None,
    ) -> dict[str, Any]:
        worker: Any = self._worker
        if action_name == "fill":
            assert target is not None
            status = await worker.fill(
                session_id,
                target,
                str(args.get("value", "")),
                timeout_ms=timeout_ms,
                tab_id=tab_id,
            )
            return {"status": status}
        if action_name == "select":
            assert target is not None
            selected = await worker.select(
                session_id,
                target,
                value=str(args["value"]) if args.get("value") is not None else None,
                label=str(args["label"]) if args.get("label") is not None else None,
                index=int(args["index"]) if args.get("index") is not None else None,
                timeout_ms=timeout_ms,
                tab_id=tab_id,
            )
            return {"status": "OK", "selected": selected}
        if action_name == "scroll":
            pos = await worker.scroll(
                session_id,
                delta_y=int(args.get("deltaY", 400)),
                delta_x=int(args.get("deltaX", 0)),
                target=target,
                timeout_ms=timeout_ms,
                tab_id=tab_id,
            )
            return {"status": "OK", **(pos if isinstance(pos, dict) else {})}
        if action_name == "wait":
            cond = str(args.get("condition") or "timeout")
            status = await worker.wait(
                session_id,
                condition=cond,
                target=target,
                timeout_ms=timeout_ms,
                tab_id=tab_id,
            )
            return {"status": status, "condition": cond}
        if action_name == "screenshot":
            shot = await worker.screenshot(
                session_id,
                tab_id=tab_id,
                image_format=str(args.get("imageFormat") or "png"),
                quality=int(args.get("quality", 75)),
                max_bytes=int(args.get("maxBytes", 1024 * 1024)),
                timeout_ms=timeout_ms,
                redact_sensitive=True,
            )
            return {
                "status": "OK",
                "mimeType": shot.mime_type,
                "width": shot.width,
                "height": shot.height,
                "sizeBytes": shot.size_bytes,
                "sha256": shot.sha256,
                "tabId": shot.tab_id,
                "pageGeneration": shot.page_generation,
                "redacted": shot.redacted,
            }
        if action_name == "dom_inspect":
            dom = await worker.dom_inspect(
                session_id,
                tab_id=tab_id,
                max_elements=int(args.get("maxElements", 100)),
                timeout_ms=timeout_ms,
            )
            return {
                "status": "OK",
                "tabId": dom.tab_id,
                "pageGeneration": dom.page_generation,
                "title": self._redactor.redact(dom.title),
                "safeOrigin": dom.safe_origin,
                "elementCount": dom.element_count,
                "truncated": dom.truncated,
                "observedAt": dom.observed_at,
                "elements": [
                    {
                        "refId": el.ref_id,
                        "tag": el.tag,
                        "role": el.role,
                        "name": self._redactor.redact(el.name),
                        "testId": el.test_id,
                        "inputType": el.input_type,
                        "visible": el.visible,
                        "enabled": el.enabled,
                        "hrefOrigin": el.href_origin,
                    }
                    for el in dom.elements
                ],
            }
        if action_name == "tab_manage":
            op = str(args.get("operation") or "list").strip().lower()
            res = await worker.tab_manage(
                session_id,
                op,
                tab_id=tab_id,
                url=str(args["url"]) if isinstance(args.get("url"), str) else None,
                html=str(args["html"]) if isinstance(args.get("html"), str) else None,
                max_tabs=int(args.get("maxTabs", 6)),
            )
            return {"status": "OK", **res}
        if action_name == "page_content":
            pc = await worker.page_content(
                session_id,
                tab_id=tab_id,
                max_chars=int(args.get("maxChars", 16_384)),
                include_html=bool(args.get("includeHtml", False)),
                max_html_chars=int(args.get("maxHtmlChars", 32_768)),
                timeout_ms=timeout_ms,
            )
            out_pc: dict[str, Any] = {
                "status": "OK",
                "tabId": pc.tab_id,
                "pageGeneration": pc.page_generation,
                "title": self._redactor.redact(pc.title),
                "safeOrigin": pc.safe_origin,
                "text": self._redactor.redact(pc.text),
                "textTruncated": pc.text_truncated,
                "observedAt": pc.observed_at,
            }
            if pc.html is not None:
                out_pc["html"] = self._redactor.redact(pc.html)
                out_pc["htmlTruncated"] = pc.html_truncated
            return out_pc
        if action_name == "download":
            assert target is not None
            dl = await worker.download(
                session_id,
                target,
                tab_id=tab_id,
                max_bytes=int(args["maxBytes"]) if args.get("maxBytes") is not None else None,
                timeout_ms=timeout_ms,
            )
            return {
                "status": "OK",
                "filename": dl.filename,
                "suggestedFilename": dl.suggested_filename,
                "mimeType": dl.mime_type,
                "sizeBytes": dl.size_bytes,
                "sha256": dl.sha256,
                "safeOrigin": dl.safe_origin,
            }
        if action_name == "press":
            status = await worker.press(
                session_id,
                str(args.get("key", "")),
                target=target,
                timeout_ms=timeout_ms,
                tab_id=tab_id,
            )
            return {"status": status}
        raise BrowserError("UNSUPPORTED_ACTION")

    def _session_control_lock(self, session_id: str) -> threading.Lock:
        locks = getattr(self, "_session_control_locks", None)
        if locks is None:
            locks = {}
            self._session_control_locks = locks
            self._session_control_locks_guard = threading.Lock()
        with self._session_control_locks_guard:
            lk = locks.get(session_id)
            if lk is None:
                if len(locks) >= 256:
                    for k in list(locks.keys())[:64]:
                        if not locks[k].locked():
                            locks.pop(k, None)
                lk = threading.Lock()
                locks[session_id] = lk
            return lk

    def forward_takeover_input(
        self,
        session_id: str,
        event: Any,
        *,
        tenant_id: str | None = None,
        expected_generation: int | None = None,
    ) -> dict[str, Any]:
        """Forward a human takeover input event to PlaywrightBrowserWorker under bounded per-session lock + generation fence (R16-05/R18-02)."""
        if not hasattr(self._worker, "apply_takeover_input"):
            raise BrowserError("TAKEOVER_INPUT_SINK_UNAVAILABLE")

        lk = self._session_control_lock(session_id)
        if not lk.acquire(timeout=15.0):
            raise BrowserError("TAKEOVER_SESSION_BUSY")
        try:
            if tenant_id is not None and expected_generation is not None and isinstance(self._db, Database):
                with self._db.tx(tenant=tenant_id) as c:
                    srow = c.execute(
                        "SELECT mode, state, generation, closed_at FROM agent.browser_sessions "
                        "WHERE tenant_id=%s AND id=%s",
                        (tenant_id, session_id),
                    ).fetchone()
                    if srow is None or srow["closed_at"] is not None or srow["state"] == "CLOSED":
                        raise BrowserError("SESSION_CLOSED")
                    if srow["mode"] != "HUMAN" or int(srow["generation"]) != int(expected_generation):
                        raise BrowserError("TAKEOVER_GENERATION_STALE")

            async def _op() -> dict[str, Any]:
                return await self._worker.apply_takeover_input(session_id, event)  # type: ignore[attr-defined,no-any-return]

            return dict(self._run_on_persistent_loop_sync(_op()))
        finally:
            lk.release()

    def _run_on_persistent_loop_sync(self, coro: Any) -> Any:
        loop = self._ensure_loop()
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        return fut.result(timeout=15.0)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None


BrowserFixtureExecutor = BrowserSessionExecutor


def browser_from_env(db: Database | None, *, search_executor: Any = None) -> BrowserSessionExecutor | None:
    if db is None:
        return None
    from .servers import load_browser_key_ring

    executor: BrowserSessionExecutor | None = None
    fixture_file = os.environ.get("AIAGENT_BROWSER_FIXTURE_FILE")
    if fixture_file:
        ring: KeyRing | None = None
        if os.environ.get("AIAGENT_BROWSER_STORAGE_KEYS_FILE") or os.environ.get("AIAGENT_BROWSER_STORAGE_KEYS"):
            ring = load_browser_key_ring()
        executor = BrowserSessionExecutor.from_fixture_file(db, fixture_file, storage_key_ring=ring)
    else:
        web_hosts_raw = os.environ.get("AIAGENT_BROWSER_ALLOWED_WEB_HOSTS")
        if web_hosts_raw:
            hosts = frozenset(x.strip().lower() for x in web_hosts_raw.split(",") if x.strip())
            if hosts:
                # Fail closed on missing or invalid storageState encryption keys for real web sessions.
                ring = load_browser_key_ring()
                allow_priv: frozenset[str] = frozenset()
                if config.profile() != "production" and os.environ.get("AIAGENT_WEB_FETCH_ALLOW_PRIVATE"):
                    allow_priv = frozenset(
                        x.strip() for x in os.environ["AIAGENT_WEB_FETCH_ALLOW_PRIVATE"].split(",") if x.strip()
                    )
                shared_search_exec = search_executor
                if shared_search_exec is None:
                    from .search_router import search_executor_from_env

                    shared_search_exec = search_executor_from_env(
                        proxy=os.environ.get("AIAGENT_EGRESS_PROXY"),
                        allow_private_addrs=allow_priv,
                        db=db,
                    )

                async def _env_search_fn(
                    query: str,
                    *,
                    permit: str | None = None,
                    effect_key: str | None = None,
                ) -> list[dict[str, Any]]:
                    eff_key = effect_key or f"browser-search:{uuid7()}"
                    if executor is not None and effect_key and effect_key in executor.context:
                        shared_search_exec.context[eff_key] = dict(executor.context[effect_key])
                    resp = await shared_search_exec.execute(
                        eff_key,
                        {"query": query},
                        permit,
                    )
                    raw_results = resp.get("results") if isinstance(resp, dict) else []
                    return (
                        [item for item in raw_results if isinstance(item, dict)]
                        if isinstance(raw_results, list)
                        else []
                    )

                executor = BrowserSessionExecutor(
                    db,
                    allowed_web_hosts=hosts,
                    allow_https=True,
                    allow_http_web=(
                        os.environ.get("AIAGENT_BROWSER_ALLOW_HTTP_WEB", "0") == "1"
                        and config.profile() != "production"
                    ),
                    allow_private_addrs=allow_priv,
                    proxy=os.environ.get("AIAGENT_EGRESS_PROXY"),
                    storage_key_ring=ring,
                    require_proxy=(config.profile() == "production"),
                    search_fn=_env_search_fn,
                )
    if (
        executor is not None
        and executor.live_observer is None
        and browser_live_observe_enabled(profile=config.profile())
        and hasattr(executor._worker, "inspect_privacy")
        and hasattr(executor._worker, "capture_frame")
    ):
        executor.attach_live_observer(
            allowed_origins=allowed_observe_origins_from_env(),
            allow_insecure_http=(config.profile() != "production"),
            producer_config=FrameProducerConfig(),
        )
    return executor
