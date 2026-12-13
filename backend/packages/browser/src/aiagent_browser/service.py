"""BrowserSessionService: scoped admission, local mutex, external fencing, zero real-site egress."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

from .contracts import (
    ActionOutcome,
    ApprovalPort,
    Authority,
    AuthorityPort,
    AuthTransitionPort,
    BrowserError,
    BrowserTarget,
    FencePort,
    FixtureGatePort,
    FixturePort,
    FixtureResponse,
    FormInput,
    IdFactory,
    Observation,
    RedactionPort,
    SessionView,
    State,
    TabSummary,
    WorkerPort,
    validate_browser_url,
)
from .jev_adapter import JevAdvisoryAdapter
from .learned_actions import (
    FORBIDDEN_REPLAY_ACTIONS,
    ActionPostcondition,
    ActionPreconditions,
    DomFingerprint,
    LearnedActionRecord,
    LearnedBrowserActionEngine,
    LearnedReplayResult,
    RecordedBrowserStep,
    RunSessionFence,
    classify_step_policy,
    compute_structural_dom_fingerprint,
    deserialize_pg_row_to_record,
    serialize_record_to_pg_steps,
    validate_and_sanitize_steps,
    verify_postconditions,
)
from .takeover_controller import BrowserSessionControl


def compute_form_binding(action_url: str, form_method: str, fields: list[tuple[str, str]]) -> dict[str, Any]:
    parts = urlsplit(action_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    origin = f"{scheme}://{host}:{port}"
    method = form_method.upper()
    canonical = json.dumps(
        {"action": action_url, "method": method, "origin": origin, "fields": [list(p) for p in fields]},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "action": action_url,
        "method": method,
        "origin": origin,
        "payloadDigest": hashlib.sha256(canonical).hexdigest(),
    }


def _resolve_redirect(current: str, redirect_to: str) -> str:
    if not isinstance(redirect_to, str) or len(redirect_to) > 2048 or "\\" in redirect_to:
        raise BrowserError("INVALID_FIXTURE_REDIRECT")
    try:
        redir_parts = urlsplit(redirect_to)
    except ValueError as exc:
        raise BrowserError("INVALID_FIXTURE_REDIRECT") from exc
    if redir_parts.scheme:
        return redirect_to
    base = urlsplit(current)
    target_scheme = base.scheme.lower()
    if target_scheme == "fixture":
        joined = urlsplit(urljoin(f"http://{base.netloc}{base.path or '/'}", redirect_to))
        if joined.scheme != "http":
            raise BrowserError("EGRESS_DENIED")
        return urlunsplit(("fixture", joined.netloc, joined.path, joined.query, joined.fragment))
    if target_scheme in ("http", "https"):
        return urljoin(current, redirect_to)
    raise BrowserError("EGRESS_DENIED")


@dataclass(slots=True)
class _Entry:
    scope: tuple[str, str, str]
    state: State = State.STARTING
    generation: int = 1
    current_url: str | None = None
    last_challenge: str | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class BrowserSessionService:
    """All ports mandatory. Never interpret model/page-provided fields as authorization."""

    def __init__(
        self,
        *,
        worker: WorkerPort,
        authority: AuthorityPort,
        fence: FencePort,
        fixture_gate: FixtureGatePort,
        fixture: FixturePort,
        redactor: RedactionPort,
        new_id: IdFactory,
        allowed_fixture_hosts: frozenset[str],
        approval: ApprovalPort | None = None,
        auth_transition: AuthTransitionPort | None = None,
        max_sessions_per_task: int = 2,
        max_observation_chars: int = 4096,
        allowed_web_hosts: frozenset[str] = frozenset(),
        allow_https: bool = False,
        allow_http_web: bool = False,
        web_submitter: object | None = None,
        live_observer: Any = None,
        learned_actions: LearnedBrowserActionEngine | None = None,
    ) -> None:
        if (
            not allowed_fixture_hosts
            or not all(isinstance(h, str) and bool(h.strip()) and h == h.strip().lower() for h in allowed_fixture_hosts)
            or max_sessions_per_task < 1
            or not 1 <= max_observation_chars <= 8192
        ):
            raise ValueError("invalid browser configuration")
        self._worker = worker
        self._authority = authority
        self._fence = fence
        self._gate = fixture_gate
        self._fixture = fixture
        self._redactor = redactor
        self._new_id = new_id
        self._hosts = allowed_fixture_hosts
        self._web_hosts = frozenset(h.strip().lower() for h in allowed_web_hosts if h.strip())
        self._allow_https = allow_https
        self._allow_http_web = allow_http_web
        self._learned_actions = learned_actions if learned_actions is not None else LearnedBrowserActionEngine()
        self._jev_adapter = JevAdvisoryAdapter()
        self._takeover_controls: dict[str, BrowserSessionControl] = {}
        self._web_submitter = web_submitter
        self._live_observer = live_observer
        self._approval = approval
        self._auth_transition = auth_transition
        self._max_sessions_per_task = max_sessions_per_task
        self._max_chars = max_observation_chars
        self._entries: dict[str, _Entry] = {}
        self._create_lock = asyncio.Lock()

    def attach_live_observer(self, live_observer: Any) -> None:
        """Bind a LiveObservationManager after service construction."""
        self._live_observer = live_observer

    async def _start_worker_session(self, session_id: str, authority: Authority) -> None:
        try:
            await self._worker.start(  # type: ignore[call-arg]
                session_id,
                tenant_id=authority.tenant_id,
                user_id=authority.owner_user_id,
                task_id=authority.task_id,
            )
        except TypeError:
            await self._worker.start(session_id)

    def _notify_worker_takeover(self, session_id: str, active: bool) -> None:
        fn = getattr(self._worker, "set_human_takeover", None)
        if callable(fn):
            fn(session_id, active)

    def _notify_worker_live_observe(self, session_id: str, active: bool) -> None:
        fn = getattr(self._worker, "set_live_observe", None)
        if callable(fn):
            fn(session_id, active)

    def lifecycle_status(self) -> dict[str, Any] | None:
        """Return on-demand browser lifecycle metrics if exposed by the underlying worker."""
        fn = getattr(self._worker, "lifecycle_status", None)
        if callable(fn):
            res = fn()
            return dict(res) if isinstance(res, dict) else None
        return None

    def _notify_observer_state(
        self,
        session_id: str,
        *,
        state: State | None = None,
        mode: str | None = None,
        session_generation: int | None = None,
        reason: str | None = None,
    ) -> None:
        if self._live_observer is None:
            return
        self._live_observer.update_session_state(
            session_id,
            state=state,
            mode=mode,
            session_generation=session_generation,
            reason=reason,
        )

    def _validate_url(self, url: str) -> str:
        return validate_browser_url(
            url,
            self._hosts,
            allowed_web_hosts=self._web_hosts,
            allow_https=self._allow_https,
            allow_http=self._allow_http_web,
        )

    def _entry(self, session_id: str, authority: Authority) -> _Entry:
        entry = self._entries.get(session_id)
        if entry is None or entry.scope != (authority.tenant_id, authority.owner_user_id, authority.task_id):
            raise BrowserError("SESSION_NOT_FOUND")
        return entry

    async def _check(self, session_id: str, authority: Authority, operation: str) -> _Entry:
        entry = self._entry(session_id, authority)
        await self._authority.authorize(authority, operation, session_id)
        await self._fence.check(session_id, authority)
        return entry

    async def create(self, authority: Authority) -> SessionView:
        await self._authority.authorize(authority, "create", None)
        async with self._create_lock:
            active = sum(
                x.scope == (authority.tenant_id, authority.owner_user_id, authority.task_id)
                and x.state is not State.CLOSED
                for x in self._entries.values()
            )
            if active >= self._max_sessions_per_task:
                raise BrowserError("SESSION_QUOTA")
            session_id = self._new_id()
            try:
                valid = uuid.UUID(session_id)
            except (ValueError, AttributeError, TypeError) as exc:
                raise BrowserError("INVALID_SESSION_ID") from exc
            if valid.version != 7 or str(valid) != session_id or session_id in self._entries:
                raise BrowserError("INVALID_SESSION_ID")
            entry = _Entry(scope=(authority.tenant_id, authority.owner_user_id, authority.task_id))
            await self._fence.register(session_id, authority)
            self._entries[session_id] = entry

        try:
            async with entry.lock:
                await self._fence.check(session_id, authority)
                await self._start_worker_session(session_id, authority)
                await self._fence.check(session_id, authority)
                entry.state = State.ACTIVE
                if self._live_observer is not None:
                    self._live_observer.attach_session(
                        session_id,
                        state=entry.state,
                        mode="AGENT",
                        session_generation=entry.generation,
                    )
                    self._notify_worker_live_observe(session_id, True)
                return SessionView(session_id, State.ACTIVE, 1, authority.goal_revision, authority.lease_epoch)
        except BaseException:
            entry.state = State.CLOSED
            self._entries.pop(session_id, None)
            try:
                await self._worker.close(session_id)
            except Exception:
                pass
            try:
                await self._fence.revoke(session_id, authority)
            except BrowserError:
                pass
            raise

    async def view(self, session_id: str, authority: Authority) -> SessionView:
        entry = await self._check(session_id, authority, "observe")
        return SessionView(session_id, entry.state, entry.generation, authority.goal_revision, authority.lease_epoch)

    async def _operation(self, session_id: str, authority: Authority, name: str) -> _Entry:
        if name != "observe":
            self.assert_session_agent_allowed(session_id)
        entry = await self._check(session_id, authority, name)
        if entry.state is not State.ACTIVE:
            raise BrowserError("SESSION_NOT_ACTIVE")
        return entry

    async def _fetch_and_render_locked(
        self,
        session_id: str,
        authority: Authority,
        entry: _Entry,
        url: str,
        operation: str,
    ) -> Observation:
        current = self._validate_url(url)
        visited: set[str] = set()
        try:
            for _ in range(4):
                if current in visited:
                    raise BrowserError("REDIRECT_LOOP")
                visited.add(current)
                await self._check(session_id, authority, operation)
                # Cannot infer a real-network permit from a mock fixture permission.
                await self._gate.permit(authority, current)
                fetch_session = getattr(self._fixture, "fetch_session", None)
                if fetch_session is not None:
                    response = await fetch_session(session_id, current)
                else:
                    response = await self._fixture.fetch(current)
                if response.status in (301, 302, 303, 307, 308):
                    if response.redirect_to is None or not response.redirect_to.strip():
                        raise BrowserError("INVALID_FIXTURE_REDIRECT")
                    current = self._validate_url(_resolve_redirect(current, response.redirect_to))
                    continue
                return await self._render_response_locked(session_id, authority, entry, current, response, operation)
            raise BrowserError("REDIRECT_LIMIT")
        except BrowserError as exc:
            if exc.code == "BROWSER_CRASHED":
                entry.state = State.RECOVERING
            raise

    async def _render_response_locked(
        self,
        session_id: str,
        authority: Authority,
        entry: _Entry,
        current: str,
        response: FixtureResponse,
        operation: str,
    ) -> Observation:
        is_web = current.startswith(("http://", "https://"))
        max_html_bytes = 524_288 if is_web else 65_536
        if (
            response.status not in ((200, 401, 403) if is_web else (200,))
            or (operation == "submit" and getattr(response, "truncated", False))
            or len(response.html.encode("utf-8")) > max_html_bytes
        ):
            raise BrowserError("FIXTURE_RESPONSE_DENIED")
        await self._check(session_id, authority, operation)
        if is_web and hasattr(self._worker, "render"):
            try:
                status_str = await self._worker.render(  # type: ignore[call-arg]
                    session_id, response.html, origin_url=current, status=response.status
                )
            except TypeError:
                status_str = await self._worker.render(session_id, response.html)
        else:
            status_str = await self._worker.render(session_id, response.html)
            set_tab_url = getattr(self._worker, "set_tab_url", None)
            if callable(set_tab_url):
                await set_tab_url(session_id, current)
        await self._fence.check(session_id, authority)
        entry.current_url = current
        if is_web and status_str in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
            entry.state = State.NEEDS_LOGIN
            entry.last_challenge = status_str
            self._notify_observer_state(session_id, state=entry.state, reason=status_str)
        else:
            entry.last_challenge = None
            self._notify_observer_state(session_id, state=entry.state, reason="NAVIGATED")
        return await self._observe_locked(session_id, authority, entry)

    async def navigate_fixture(self, session_id: str, authority: Authority, url: str) -> Observation:
        entry = await self._operation(session_id, authority, "navigate_fixture")
        async with entry.lock:
            await self._operation(session_id, authority, "navigate_fixture")
            return await self._fetch_and_render_locked(session_id, authority, entry, url, "navigate_fixture")

    async def navigate(self, session_id: str, authority: Authority, url: str) -> Observation:
        """Navigate either `fixture://` or explicitly allowed `https://`/`http://` URLs safely."""
        return await self.navigate_fixture(session_id, authority, url)

    async def _observe_locked(self, session_id: str, authority: Authority, entry: _Entry) -> Observation:
        await self._check(session_id, authority, "observe")
        try:
            raw_text = await self._worker.observe(session_id)
        except BrowserError as exc:
            if exc.code == "BROWSER_CRASHED":
                entry.state = State.RECOVERING
            raise
        await self._fence.check(session_id, authority)
        # Redaction comes from policy owner; never log or store raw rendered text.
        redacted = self._redactor.redact(raw_text)
        if not isinstance(redacted, str):
            raise BrowserError("REDACTION_DENIED")
        truncated = len(redacted) > self._max_chars
        return Observation(session_id, entry.generation, redacted[: self._max_chars], truncated)

    async def observe(self, session_id: str, authority: Authority) -> Observation:
        entry = await self._operation(session_id, authority, "observe")
        async with entry.lock:
            await self._operation(session_id, authority, "observe")
            return await self._observe_locked(session_id, authority, entry)

    async def takeover(self, session_id: str, current: Authority, human: Authority) -> SessionView:
        entry = self._entry(session_id, current)
        if entry.state not in (State.ACTIVE, State.PAUSED, State.NEEDS_LOGIN):
            raise BrowserError("INVALID_STATE")
        await self._authority.authorize(current, "takeover", session_id)
        if (current.tenant_id, current.owner_user_id, current.task_id) != (
            human.tenant_id,
            human.owner_user_id,
            human.task_id,
        ):
            raise BrowserError("AUTHORITY_MISMATCH")
        await self._authority.authorize(human, "human_takeover", session_id)
        # Fence FIRST to invalidate a pending operation, then wait for local Page mutex.
        self._notify_worker_takeover(session_id, True)
        self._notify_observer_state(session_id, state=State.PAUSED, mode="HUMAN", reason="HUMAN_TAKEOVER")
        await self._fence.advance(session_id, current, human, mode="HUMAN")
        async with entry.lock:
            if entry.state not in (State.ACTIVE, State.PAUSED, State.NEEDS_LOGIN):
                raise BrowserError("INVALID_STATE")
            entry.state = State.PAUSED
            return SessionView(session_id, entry.state, entry.generation, human.goal_revision, human.lease_epoch)

    async def mark_crashed(self, session_id: str, authority: Authority) -> None:
        entry = await self._check(session_id, authority, "recover")
        async with entry.lock:
            await self._check(session_id, authority, "recover")
            entry.state = State.RECOVERING
            self._notify_observer_state(session_id, state=State.RECOVERING, reason="BROWSER_CRASHED")
            await self._worker.close(session_id)

    async def recover(self, session_id: str, current: Authority, renewed: Authority) -> SessionView:
        entry = self._entry(session_id, current)
        await self._authority.authorize(current, "recover", session_id)
        async with entry.lock:
            if entry.state is not State.RECOVERING:
                raise BrowserError("RECOVERY_NOT_REQUIRED")
            await self._fence.check(session_id, current)
            if (current.tenant_id, current.owner_user_id, current.task_id) != (
                renewed.tenant_id,
                renewed.owner_user_id,
                renewed.task_id,
            ):
                raise BrowserError("AUTHORITY_MISMATCH")
            await self._authority.authorize(renewed, "recover_renewed", session_id)
            await self._fence.advance(session_id, current, renewed, mode="AGENT")
            await self._worker.close(session_id)
            try:
                await self._start_worker_session(session_id, renewed)
            except BrowserError:
                entry.state = State.RECOVERING
                raise
            await self._fence.check(session_id, renewed)
            entry.generation += 1
            entry.state = State.NEEDS_LOGIN  # Never assume persisted cookies or authenticated state.
            if self._live_observer is not None:
                self._live_observer.attach_session(
                    session_id,
                    state=entry.state,
                    mode="AGENT",
                    session_generation=entry.generation,
                )
            return SessionView(session_id, entry.state, entry.generation, renewed.goal_revision, renewed.lease_epoch)

    async def resume_offline_fixture(self, session_id: str, authority: Authority) -> None:
        entry = await self._check(session_id, authority, "resume_offline_fixture")
        async with entry.lock:
            await self._check(session_id, authority, "resume_offline_fixture")
            if entry.state is not State.NEEDS_LOGIN:
                raise BrowserError("SESSION_NOT_RECOVERED")
            entry.state = State.ACTIVE  # No real login; offline fixtures ONLY.
            self._notify_observer_state(session_id, state=entry.state, mode="AGENT", reason="RESUMED")

    async def cancel(self, session_id: str, authority: Authority) -> None:
        entry = await self._check(session_id, authority, "cancel")
        # Revoke first: in-flight observations will fail post-action fence.
        if self._live_observer is not None:
            self._live_observer.revoke_session(session_id, reason="SESSION_CANCELLED")
            self._notify_worker_live_observe(session_id, False)
        self._notify_worker_takeover(session_id, False)
        await self._fence.revoke(session_id, authority)
        async with entry.lock:
            entry.state = State.CLOSED
            await self._worker.close(session_id)

    async def close(self, session_id: str, authority: Authority) -> None:
        await self.cancel(session_id, authority)

    async def click(
        self,
        session_id: str,
        authority: Authority,
        target: BrowserTarget,
        *,
        timeout_ms: int = 5000,
    ) -> ActionOutcome:
        if not isinstance(target, BrowserTarget) or not 1 <= timeout_ms <= 30_000:
            raise BrowserError("INVALID_TARGET")
        entry = await self._operation(session_id, authority, "click")
        async with entry.lock:
            await self._operation(session_id, authority, "click")
            if entry.current_url is not None:
                self._validate_url(entry.current_url)
                await self._gate.permit(authority, entry.current_url)
            before = await self._observe_locked(session_id, authority, entry)
            is_web = entry.current_url is not None and entry.current_url.startswith(("http://", "https://"))
            if is_web:
                extract_nav_fn = getattr(self._worker, "extract_click_navigation", None)
                if callable(extract_nav_fn):
                    assert entry.current_url is not None
                    try:
                        nav_info = await extract_nav_fn(
                            session_id, target, current_url=entry.current_url, timeout_ms=timeout_ms
                        )
                    except BrowserError as exc:
                        if exc.code == "BROWSER_CRASHED":
                            entry.state = State.RECOVERING
                        raise
                    nav_url = nav_info.get("navUrl") if isinstance(nav_info, dict) else None
                    if isinstance(nav_url, str) and nav_url:
                        after = await self._fetch_and_render_locked(session_id, authority, entry, nav_url, "click")
                        if entry.state is State.NEEDS_LOGIN:
                            nav_status: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"] = (
                                "CAPTCHA_CHALLENGE" if entry.last_challenge == "CAPTCHA_CHALLENGE" else "NEEDS_LOGIN"
                            )
                            return ActionOutcome(session_id, entry.generation, "click", nav_status, before, after)
                        return ActionOutcome(session_id, entry.generation, "click", "EXECUTED", before, after)
            try:
                worker_status = await self._worker.click(session_id, target, timeout_ms=timeout_ms)
            except BrowserError as exc:
                if exc.code == "BROWSER_CRASHED":
                    entry.state = State.RECOVERING
                elif exc.code == "ACTION_TIMEOUT":
                    entry.state = State.PAUSED
                    raise BrowserError("ACTION_OUTCOME_UNKNOWN") from exc
                raise
            await self._fence.check(session_id, authority)
            after = await self._observe_locked(session_id, authority, entry)
            if worker_status in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
                entry.state = State.NEEDS_LOGIN
                entry.last_challenge = worker_status
                self._notify_observer_state(session_id, state=entry.state, reason=worker_status)
                outcome_status: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"] = (
                    "CAPTCHA_CHALLENGE" if worker_status == "CAPTCHA_CHALLENGE" else "NEEDS_LOGIN"
                )
                return ActionOutcome(session_id, entry.generation, "click", outcome_status, before, after)
            return ActionOutcome(session_id, entry.generation, "click", "EXECUTED", before, after)

    async def submit(
        self,
        session_id: str,
        authority: Authority,
        target: BrowserTarget,
        inputs: tuple[FormInput, ...] = (),
        *,
        timeout_ms: int = 5000,
        expected_bound_form: dict[str, Any] | None = None,
    ) -> ActionOutcome:
        if (
            not isinstance(target, BrowserTarget)
            or not isinstance(inputs, tuple)
            or any(not isinstance(item, FormInput) for item in inputs)
            or not 1 <= timeout_ms <= 30_000
        ):
            raise BrowserError("INVALID_TARGET")
        entry = await self._operation(session_id, authority, "submit")
        async with entry.lock:
            await self._operation(session_id, authority, "submit")
            if self._approval is None:
                raise BrowserError("APPROVAL_REQUIRED")
            await self._approval.approve(authority, session_id, target)
            await self._operation(session_id, authority, "submit")
            if entry.current_url is not None:
                self._validate_url(entry.current_url)
                await self._gate.permit(authority, entry.current_url)
            before = await self._observe_locked(session_id, authority, entry)
            is_web = entry.current_url is not None and entry.current_url.startswith(("http://", "https://"))
            if is_web:
                extract_fn = getattr(self._worker, "extract_form_submission", None)
                submit_fn = getattr(self._web_submitter, "submit_form", None)
                if extract_fn is None or submit_fn is None:
                    raise BrowserError("CONTROLLED_EGRESS_REQUIRED")
                assert entry.current_url is not None
                try:
                    extracted = await extract_fn(
                        session_id, target, inputs, current_url=entry.current_url, timeout_ms=timeout_ms
                    )
                except BrowserError as exc:
                    if exc.code == "BROWSER_CRASHED":
                        entry.state = State.RECOVERING
                    raise
                if not extracted.get("hasForm"):
                    raise BrowserError("CONTROLLED_EGRESS_REQUIRED")
                action_url = self._validate_url(str(extracted["action"]))
                form_method = str(extracted.get("method") or "GET").upper()
                fields = list(extracted.get("fields") or ())
                if expected_bound_form is not None:
                    live_binding = compute_form_binding(action_url, form_method, fields)
                    if (
                        live_binding["action"] != expected_bound_form.get("action")
                        or live_binding["method"] != expected_bound_form.get("method")
                        or live_binding["origin"] != expected_bound_form.get("origin")
                        or live_binding["payloadDigest"] != expected_bound_form.get("payloadDigest")
                    ):
                        raise BrowserError("APPROVAL_BINDING_MISMATCH")
                await self._gate.permit(authority, action_url)
                try:
                    sub_resp = await submit_fn(session_id, action_url, form_method, fields)
                except BrowserError as exc:
                    if exc.code == "ACTION_OUTCOME_UNKNOWN":
                        entry.state = State.PAUSED
                    raise
                try:
                    if (
                        form_method != "GET"
                        and sub_resp.status >= 400
                        and sub_resp.status not in (301, 302, 303, 307, 308)
                    ):
                        entry.state = State.PAUSED
                        raise BrowserError("ACTION_OUTCOME_UNKNOWN")
                    if sub_resp.status in (301, 302, 303, 307, 308):
                        if form_method == "POST" and sub_resp.status in (307, 308):
                            entry.state = State.PAUSED
                            raise BrowserError("ACTION_OUTCOME_UNKNOWN")
                        if sub_resp.redirect_to is None or not sub_resp.redirect_to.strip():
                            raise BrowserError("INVALID_FIXTURE_REDIRECT")
                        redir_url = self._validate_url(_resolve_redirect(action_url, sub_resp.redirect_to))
                        after = await self._fetch_and_render_locked(session_id, authority, entry, redir_url, "submit")
                    else:
                        after = await self._render_response_locked(
                            session_id, authority, entry, action_url, sub_resp, "submit"
                        )
                except BrowserError as exc:
                    if exc.code == "ACTION_OUTCOME_UNKNOWN":
                        entry.state = State.PAUSED
                        raise
                    entry.state = State.PAUSED
                    raise BrowserError("ACTION_OUTCOME_UNKNOWN") from exc
                except Exception as exc:
                    entry.state = State.PAUSED
                    raise BrowserError("ACTION_OUTCOME_UNKNOWN") from exc
                if entry.state is State.NEEDS_LOGIN:
                    out_status: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"] = (
                        "CAPTCHA_CHALLENGE" if entry.last_challenge == "CAPTCHA_CHALLENGE" else "NEEDS_LOGIN"
                    )
                    return ActionOutcome(session_id, entry.generation, "submit", out_status, before, after)
                return ActionOutcome(session_id, entry.generation, "submit", "EXECUTED", before, after)

            try:
                worker_status = await self._worker.submit(session_id, target, inputs, timeout_ms=timeout_ms)
            except BrowserError as exc:
                if exc.code == "BROWSER_CRASHED":
                    entry.state = State.RECOVERING
                elif exc.code == "ACTION_TIMEOUT":
                    entry.state = State.PAUSED
                    raise BrowserError("ACTION_OUTCOME_UNKNOWN") from exc
                raise
            await self._fence.check(session_id, authority)
            after = await self._observe_locked(session_id, authority, entry)
            if worker_status in ("NEEDS_LOGIN", "CAPTCHA_CHALLENGE"):
                entry.state = State.NEEDS_LOGIN
                entry.last_challenge = worker_status
                sub_status: Literal["NEEDS_LOGIN", "CAPTCHA_CHALLENGE"] = (
                    "CAPTCHA_CHALLENGE" if worker_status == "CAPTCHA_CHALLENGE" else "NEEDS_LOGIN"
                )
                return ActionOutcome(session_id, entry.generation, "submit", sub_status, before, after)
            return ActionOutcome(session_id, entry.generation, "submit", "EXECUTED", before, after)

    async def authenticated_navigate(self, session_id: str, authority: Authority, url: str) -> Observation:
        entry = await self._check(session_id, authority, "authenticated_navigate")
        if entry.state not in (State.ACTIVE, State.NEEDS_LOGIN):
            raise BrowserError("INVALID_STATE")
        if self._auth_transition is None:
            raise BrowserError("AUTH_BROKER_REQUIRED")
        async with entry.lock:
            entry = await self._check(session_id, authority, "authenticated_navigate")
            if entry.state not in (State.ACTIVE, State.NEEDS_LOGIN):
                raise BrowserError("INVALID_STATE")
            target_url = self._validate_url(url)
            await self._auth_transition.permit_transition(authority, session_id, target_url)
            await self._fence.check(session_id, authority)
            obs = await self._fetch_and_render_locked(
                session_id, authority, entry, target_url, "authenticated_navigate"
            )
            entry.state = State.ACTIVE
            entry.last_challenge = None
            return obs

    def session_details(self, session_id: str, authority: Authority) -> tuple[State, int, str | None, str | None]:
        entry = self._entry(session_id, authority)
        return entry.state, entry.generation, entry.current_url, entry.last_challenge

    async def apply_owner_takeover_resume(
        self,
        session_id: str,
        authority: Authority,
        *,
        db_generation: int,
    ) -> None:
        entry = await self._check(session_id, authority, "takeover_resume")
        async with entry.lock:
            if db_generation > entry.generation and entry.state in (State.PAUSED, State.NEEDS_LOGIN, State.ACTIVE):
                entry.generation = db_generation
                entry.state = State.ACTIVE
                entry.last_challenge = None
                self._notify_worker_takeover(session_id, False)
                if self._live_observer is not None:
                    self._live_observer.attach_session(
                        session_id,
                        state=entry.state,
                        mode="AGENT",
                        session_generation=entry.generation,
                    )

    async def list_tabs(self, session_id: str, authority: Authority) -> list[TabSummary]:
        entry = await self._check(session_id, authority, "observe")
        list_fn = getattr(self._worker, "list_tabs", None)
        if callable(list_fn):
            tabs: list[TabSummary] = await list_fn(session_id)
            return tabs
        return [TabSummary(tab_id="tab-1", title="", safe_origin=None, active=True, page_generation=entry.generation)]

    async def select_tab(self, session_id: str, authority: Authority, tab_id: str) -> TabSummary:
        entry = await self._operation(session_id, authority, "observe")
        async with entry.lock:
            await self._operation(session_id, authority, "observe")
            if self._live_observer is not None:
                selected: TabSummary = await self._live_observer.select_tab(session_id, tab_id)
                return selected
            select_fn = getattr(self._worker, "select_tab", None)
            if callable(select_fn):
                res: TabSummary = await select_fn(session_id, tab_id)
                return res
            if tab_id != "tab-1":
                raise BrowserError("TAB_NOT_FOUND")
            return TabSummary(tab_id="tab-1", title="", safe_origin=None, active=True, page_generation=entry.generation)

    def register_takeover_control(
        self, *, session_id: str, tenant_id: str, owner_id: str, allowed_origins: frozenset[str]
    ) -> BrowserSessionControl:
        ctrl = BrowserSessionControl(
            session_id=session_id, tenant_id=tenant_id, owner_id=owner_id, allowed_origins=allowed_origins
        )
        self._takeover_controls[session_id] = ctrl
        return ctrl

    def assert_session_agent_allowed(self, session_id: str) -> None:
        ctrl = self._takeover_controls.get(session_id)
        if ctrl is not None:
            ctrl.assert_agent_may_act()

    @property
    def learned_actions(self) -> LearnedBrowserActionEngine:
        eng = getattr(self, "_learned_actions", None)
        if eng is None:
            eng = LearnedBrowserActionEngine()
            self._learned_actions = eng
        return eng

    async def compute_live_dom_fingerprint(
        self,
        session_id: str,
        authority: Authority,
        *,
        current_url: str | None = None,
    ) -> DomFingerprint:
        """Compute live structural SHA-256 DOM/ARIA fingerprint on the active browser session."""
        entry = await self._check(session_id, authority, "observe")
        url_str = current_url or entry.current_url or ""
        elements: tuple[Any, ...] = ()
        title = ""
        dom_inspect_fn = getattr(self._worker, "dom_inspect", None)
        if callable(dom_inspect_fn):
            dom = await dom_inspect_fn(session_id)
            elements = tuple(getattr(dom, "elements", ()) or ())
            title = str(getattr(dom, "title", "") or "")
            if not url_str and getattr(dom, "safe_origin", None):
                url_str = str(dom.safe_origin)
        else:
            raw_obs = await self._worker.observe(session_id)
            title = str(raw_obs)[:120]
        parts = urlsplit(url_str)
        origin = f"{parts.scheme.lower()}://{parts.netloc.lower()}" if (parts.scheme and parts.netloc) else url_str
        url_path = parts.path or "/"
        return compute_structural_dom_fingerprint(
            origin=origin,
            url_path=url_path,
            elements=elements,
            title=title,
        )

    def save_learned_action_pg(
        self,
        conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        origin: str,
        action_name: str,
        dom_fingerprint: str,
        steps: list[dict[str, Any]],
        expires_at: str | None = None,
        preconditions: ActionPreconditions | dict[str, Any] | None = None,
        postconditions: ActionPostcondition | dict[str, Any] | None = None,
        aria_fingerprint: str = "",
        landmarks: tuple[str, ...] = (),
        allow_approval_gated: bool = False,
    ) -> str:
        """Validates, sanitizes, versions, and persists a learned browser action into agent.learned_browser_actions."""
        sanitized_steps, side_effect_class, requires_approval = validate_and_sanitize_steps(
            steps,
            allow_state_mutating=True,
            allow_approval_gated=allow_approval_gated,
        )
        version = 1
        try:
            cnt_row = conn.execute(
                """
                SELECT COALESCE(COUNT(*), 0) AS cnt
                  FROM agent.learned_browser_actions
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                   AND origin = %s AND action_name = %s
                """,
                (tenant_id, owner_user_id, workspace_id, origin, action_name),
            ).fetchone()
            if cnt_row is not None:
                raw_cnt = cnt_row["cnt"] if isinstance(cnt_row, dict) else cnt_row[0]
                version = int(raw_cnt) + 1
        except Exception:
            version = 1

        if isinstance(preconditions, ActionPreconditions):
            pre_obj = preconditions
        elif isinstance(preconditions, dict):
            pre_obj = ActionPreconditions.from_dict(preconditions, default_origin=origin)
        else:
            pre_obj = ActionPreconditions(
                origin=origin,
                url_path_pattern="*",
                required_selectors=(),
                required_landmarks=landmarks,
            )

        if isinstance(postconditions, ActionPostcondition):
            post_obj = postconditions
        elif isinstance(postconditions, dict):
            post_obj = ActionPostcondition.from_dict(postconditions)
        else:
            post_obj = ActionPostcondition()

        action_id = str(uuid.uuid4())
        from datetime import UTC, datetime

        now_iso = datetime.now(UTC).isoformat()
        record = LearnedActionRecord(
            action_id=action_id,
            tenant_id=tenant_id,
            owner_id=owner_user_id,
            workspace_id=workspace_id,
            origin=origin,
            intent=action_name,
            steps=sanitized_steps,
            preconditions=pre_obj,
            postconditions=post_obj,
            selector=sanitized_steps[0].selector,
            dom_fingerprint=dom_fingerprint,
            aria_fingerprint=aria_fingerprint,
            version=version,
            side_effect_class=side_effect_class,
            requires_approval=requires_approval,
            created_at=now_iso,
            updated_at=now_iso,
            expires_at=expires_at,
            active=True,
            landmarks=landmarks,
        )
        serialized_steps = serialize_record_to_pg_steps(record)

        conn.execute(
            """
            INSERT INTO agent.learned_browser_actions (
              tenant_id, id, owner_user_id, workspace_id, origin, action_name,
              dom_fingerprint, steps_json, active, expires_at
            ) VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s::jsonb, true, %s::timestamptz)
            """,
            (
                tenant_id,
                action_id,
                owner_user_id,
                workspace_id,
                origin,
                action_name,
                dom_fingerprint,
                json.dumps(serialized_steps),
                expires_at,
            ),
        )
        eng = getattr(self, "_learned_actions", None)
        if eng is not None:
            eng.register_record(record)
        return action_id

    def load_learned_actions_pg(
        self,
        conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        origin: str | None = None,
        action_name: str | None = None,
        include_inactive: bool = False,
    ) -> list[LearnedActionRecord]:
        """Load persisted learned browser actions from agent.learned_browser_actions (survives service restart)."""
        clauses = [
            "tenant_id = %s::uuid",
            "owner_user_id = %s::uuid",
            "workspace_id = %s::uuid",
        ]
        params: list[Any] = [tenant_id, owner_user_id, workspace_id]
        if not include_inactive:
            clauses.append("active = true")
            clauses.append("(expires_at IS NULL OR expires_at > now())")
        if origin is not None:
            clauses.append("origin = %s")
            params.append(origin)
        if action_name is not None:
            clauses.append("action_name = %s")
            params.append(action_name)
        sql = (
            "SELECT id::text AS id, tenant_id::text AS tenant_id, owner_user_id::text AS owner_user_id, "
            "workspace_id::text AS workspace_id, origin, action_name, dom_fingerprint, steps_json, "
            "active, expires_at, created_at, updated_at "
            "FROM agent.learned_browser_actions "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC"
        )
        rows = conn.execute(sql, tuple(params)).fetchall()
        records: list[LearnedActionRecord] = []
        eng = getattr(self, "_learned_actions", None)
        for row in rows:
            rec = deserialize_pg_row_to_record(row)
            records.append(rec)
            if eng is not None:
                eng.register_record(rec)
        return records

    def replay_learned_action_pg(
        self,
        conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        origin: str,
        action_name: str,
        current_dom_fingerprint: str,
        authorize_step: Any = None,
        authorize_approval: Any = None,
        approval_granted: bool = False,
        execute_step: Any = None,
        postcondition_observation: dict[str, Any] | None = None,
        postcondition_check: Any = None,
    ) -> dict[str, Any]:
        """Validates and optionally replays a persisted learned browser action with re-auth, drift, and postcondition checks."""
        row = conn.execute(
            """
            SELECT id::text AS id, tenant_id::text AS tenant_id, owner_user_id::text AS owner_user_id,
                   workspace_id::text AS workspace_id, origin, action_name,
                   dom_fingerprint, steps_json, active, expires_at, created_at, updated_at,
                   (expires_at IS NOT NULL AND expires_at <= now()) AS expired
              FROM agent.learned_browser_actions
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND origin = %s AND action_name = %s AND active = true
             ORDER BY created_at DESC LIMIT 1
            """,
            (tenant_id, owner_user_id, workspace_id, origin, action_name),
        ).fetchone()
        if row is None:
            return {"status": "NOT_FOUND", "steps": [], "fallbackRequired": True}
        if bool(row["expired"]):
            return {"status": "EXPIRED", "actionId": str(row["id"]), "steps": [], "fallbackRequired": True}
        if str(row["dom_fingerprint"]) != current_dom_fingerprint:
            return {
                "status": "DOM_DRIFT_FALLBACK",
                "actionId": str(row["id"]),
                "steps": [],
                "reason": "dom_drift_detected",
                "fallbackRequired": True,
            }

        record = deserialize_pg_row_to_record(row)
        clean_steps = [s.to_dict() for s in record.steps]

        # Enforce FORBIDDEN_REPLAY_ACTIONS, approval gating, and per-step Gateway re-authorization (LBA-004)
        for step in record.steps:
            act = step.action.strip().lower()
            sec, policy_req_app = classify_step_policy(
                act,
                selector=step.selector,
                kind=step.kind,
                role_name=step.role_name,
                intent_hint=str(step.params.get("intentHint") or ""),
            )
            needs_approval = (
                step.requires_approval
                or policy_req_app
                or record.requires_approval
                or act in FORBIDDEN_REPLAY_ACTIONS
                or sec == "external_commit"
            )
            if needs_approval:
                approved = bool(approval_granted)
                if callable(authorize_approval):
                    approved = bool(authorize_approval(step))
                if not approved:
                    return {
                        "status": "REPLAY_AUTHORIZATION_DENIED",
                        "actionId": record.action_id,
                        "version": record.version,
                        "steps": [],
                        "reason": "approval_required",
                    }
            if callable(authorize_step) and not bool(authorize_step(step)):
                return {
                    "status": "REPLAY_AUTHORIZATION_DENIED",
                    "actionId": record.action_id,
                    "version": record.version,
                    "steps": [],
                    "reason": "step_authorization_denied",
                }

        if callable(execute_step):
            outputs: list[dict[str, Any]] = []
            for step in record.steps:
                outputs.append(execute_step(step))
            if callable(postcondition_check):
                if not bool(postcondition_check(outputs)):
                    return {
                        "status": "POSTCONDITION_FAILED",
                        "actionId": record.action_id,
                        "version": record.version,
                        "steps": clean_steps,
                        "outputs": outputs,
                        "reason": "postcondition_failed",
                        "fallbackRequired": True,
                    }
            elif postcondition_observation is not None:
                ok, reason = verify_postconditions(
                    record.postconditions,
                    observation_text=str(postcondition_observation.get("observation_text") or ""),
                    current_url=str(postcondition_observation.get("current_url") or ""),
                    present_selectors=postcondition_observation.get("present_selectors"),
                    outputs=outputs,
                )
                if not ok:
                    return {
                        "status": "POSTCONDITION_FAILED",
                        "actionId": record.action_id,
                        "version": record.version,
                        "steps": clean_steps,
                        "outputs": outputs,
                        "reason": reason,
                        "fallbackRequired": True,
                    }
            return {
                "status": "REPLAYED",
                "actionId": record.action_id,
                "version": record.version,
                "steps": clean_steps,
                "outputs": outputs,
                "postconditionVerified": True,
                "fallbackRequired": False,
            }

        return {
            "status": "REPLAY_READY",
            "actionId": record.action_id,
            "version": record.version,
            "sideEffectClass": record.side_effect_class,
            "steps": clean_steps,
            "fallbackRequired": False,
        }

    async def _execute_learned_step_on_worker(
        self,
        session_id: str,
        authority: Authority,
        step: RecordedBrowserStep,
        *,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Execute a single re-authorized learned step on the underlying BrowserWorker."""
        act = step.action.strip().lower()
        target = BrowserTarget(step.kind, step.selector, step.role_name) if step.selector.strip() else None
        worker: Any = self._worker

        if act == "navigate":
            target_url = str(step.params.get("url") or step.selector)
            obs = await self.navigate(session_id, authority, target_url)
            return {"action": "navigate", "status": "OK", "observation": obs.text}

        if act in ("click", "click_filter"):
            if target is None:
                raise BrowserError("INVALID_TARGET")
            out = await self.click(session_id, authority, target, timeout_ms=timeout_ms)
            return {"action": act, "status": out.status, "after": out.after_observation.text}

        if act == "fill":
            if target is None:
                raise BrowserError("INVALID_TARGET")
            entry = await self._operation(session_id, authority, "fill")
            async with entry.lock:
                await self._operation(session_id, authority, "fill")
                st = await worker.fill(session_id, target, str(step.params.get("value") or ""), timeout_ms=timeout_ms)
                entry.generation += 1
            return {"action": "fill", "status": st}

        if act == "select":
            if target is None:
                raise BrowserError("INVALID_TARGET")
            entry = await self._operation(session_id, authority, "select")
            async with entry.lock:
                await self._operation(session_id, authority, "select")
                selected = await worker.select(
                    session_id,
                    target,
                    value=str(step.params["value"]) if step.params.get("value") is not None else None,
                    label=str(step.params["label"]) if step.params.get("label") is not None else None,
                    index=int(step.params["index"]) if step.params.get("index") is not None else None,
                    timeout_ms=timeout_ms,
                )
                entry.generation += 1
            return {"action": "select", "status": "OK", "selected": selected}

        if act == "press":
            entry = await self._operation(session_id, authority, "press")
            async with entry.lock:
                await self._operation(session_id, authority, "press")
                st = await worker.press(
                    session_id,
                    str(step.params.get("key") or "Enter"),
                    target=target,
                    timeout_ms=timeout_ms,
                )
                entry.generation += 1
            return {"action": "press", "status": st}

        if act == "scroll":
            entry = await self._operation(session_id, authority, "scroll")
            async with entry.lock:
                await self._operation(session_id, authority, "scroll")
                pos = await worker.scroll(
                    session_id,
                    delta_y=int(step.params.get("deltaY", 400)),
                    delta_x=int(step.params.get("deltaX", 0)),
                    target=target,
                    timeout_ms=timeout_ms,
                )
            return {"action": "scroll", "status": "OK", **(pos if isinstance(pos, dict) else {})}

        if act in ("wait", "wait_selector"):
            entry = await self._operation(session_id, authority, "wait")
            cond = (
                "selector"
                if (act == "wait_selector" or target is not None)
                else str(step.params.get("condition") or "timeout")
            )
            async with entry.lock:
                await self._operation(session_id, authority, "wait")
                st = await worker.wait(session_id, condition=cond, target=target, timeout_ms=timeout_ms)
            return {"action": act, "status": st}

        if act == "dom_inspect":
            entry = await self._operation(session_id, authority, "dom_inspect")
            async with entry.lock:
                await self._operation(session_id, authority, "dom_inspect")
                dom = await worker.dom_inspect(session_id, timeout_ms=timeout_ms)
            return {"action": "dom_inspect", "status": "OK", "elementCount": dom.element_count}

        if act in ("page_content", "extract", "snapshot", "observe"):
            obs = await self.observe(session_id, authority)
            return {"action": act, "status": "OK", "text": obs.text}

        if act == "submit":
            if target is None:
                raise BrowserError("INVALID_TARGET")
            out = await self.submit(session_id, authority, target, (), timeout_ms=timeout_ms)
            return {"action": "submit", "status": out.status, "after": out.after_observation.text}

        raise BrowserError("UNSUPPORTED_ACTION")

    async def replay_learned_action(
        self,
        session_id: str,
        authority: Authority,
        *,
        record: LearnedActionRecord,
        authorize_step: Any = None,
        timeout_ms: int = 5000,
    ) -> LearnedReplayResult:
        """Full live validated replay on an active browser session (LBA-004, LBA-005, LBA-006, LBA-007)."""
        # Pre-check scope/authority/fence and takeover before inspecting DOM
        try:
            self.assert_session_agent_allowed(session_id)
            entry = await self._operation(session_id, authority, "observe")
        except BrowserError as exc:
            return LearnedReplayResult(
                status="denied",
                reason="REPLAY_AUTHORIZATION_DENIED",
                action_id=record.action_id,
                version=record.version,
                drift_details={"denialReason": exc.code},
            )

        live_fp = await self.compute_live_dom_fingerprint(session_id, authority, current_url=entry.current_url)
        fence = RunSessionFence(
            run_id=authority.run_id,
            session_id=session_id,
            tenant_id=authority.tenant_id,
            owner_id=authority.owner_user_id,
            active=True,
            lease_epoch=authority.lease_epoch,
        )

        async def _auth_origin(_fence: RunSessionFence, origin_url: str) -> bool:
            try:
                probe_url = entry.current_url or origin_url
                self._validate_url(probe_url)
                await self._gate.permit(authority, probe_url)
                return True
            except BrowserError:
                return False

        async def _auth_approval(_fence: RunSessionFence, step: RecordedBrowserStep) -> bool:
            if self._approval is None:
                return False
            target = (
                BrowserTarget(step.kind, step.selector, step.role_name)
                if step.selector.strip()
                else BrowserTarget("css", "body")
            )
            try:
                await self._approval.approve(authority, session_id, target)
                return True
            except BrowserError:
                return False

        async def _auth_step(_fence: RunSessionFence, step: RecordedBrowserStep) -> bool:
            try:
                await self._operation(session_id, authority, step.action)
            except BrowserError:
                return False
            if authorize_step is not None:
                res = authorize_step(_fence, step)
                if asyncio.iscoroutine(res):
                    return bool(await res)
                return bool(res)
            return True

        async def _exec_step(_fence: RunSessionFence, step: RecordedBrowserStep) -> dict[str, Any]:
            return await self._execute_learned_step_on_worker(session_id, authority, step, timeout_ms=timeout_ms)

        async def _obs_post(_fence: RunSessionFence) -> dict[str, Any]:
            obs = await self.observe(session_id, authority)
            _, _, cur_url, _ = self.session_details(session_id, authority)
            return {"observation_text": obs.text, "current_url": cur_url or ""}

        return await self.learned_actions.replay_action(
            record=record,
            fence=fence,
            live_fingerprint=live_fp,
            authorize_step=_auth_step,
            execute_step=_exec_step,
            authorize_origin=_auth_origin,
            authorize_approval=_auth_approval,
            observe_postcondition=_obs_post,
        )
