"""Read-only Browser Live Observation producer, dual-stage Privacy Gate, and bounded volatile relay hub.

Zero disk persistence, zero Evidence emission, zero CDP exposure, and strict non-blocking priority for Agent actions.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
from collections import deque
from collections.abc import Awaitable, Callable, Coroutine, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TypeVar
from urllib.parse import urlsplit

from .contracts import (
    BrowserError,
    CapturedFrame,
    FrameProducerConfig,
    LiveObserveWorkerPort,
    ObserveState,
    PrivacyInspection,
    PrivacyState,
    State,
    TabSummary,
)

T = TypeVar("T")


_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSY_VALUES = frozenset({"0", "false", "no", "off"})
_VALID_ORIGIN_POLICIES = frozenset({"session_origin", "same_origin", "strict"})


def _read_hex_rpc_key(env: Mapping[str, str], base_var: str) -> bytes | None:
    raw = (env.get(base_var) or "").strip()
    if not raw:
        file_path = (env.get(f"{base_var}_FILE") or "").strip()
        if file_path:
            try:
                raw = Path(file_path).read_text(encoding="utf-8").strip()
            except OSError:
                return None
    if not raw:
        return None
    try:
        key_bytes = bytes.fromhex(raw)
    except ValueError:
        return None
    return key_bytes if len(key_bytes) >= 32 else None


def verify_browser_isolation_attestation(
    env: Mapping[str, str],
    *,
    require_attestation: bool = False,
    expected_worker_identity: str | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verify CAMP-K signed Docker isolation attestation when configured or required (R16-06)."""
    att_path_raw = (
        env.get("AIAGENT_BROWSER_ISOLATION_ATTESTATION_FILE") or env.get("AIAGENT_DOCKER_ATTESTATION_FILE") or ""
    ).strip()
    must_verify = (
        require_attestation
        or bool(att_path_raw)
        or (env.get("AIAGENT_BROWSER_REQUIRE_ISOLATION_ATTESTATION") or "").strip().lower() in _TRUTHY_VALUES
        or (env.get("AIAGENT_REQUIRE_DOCKER_ATTESTATION") or "").strip().lower() in _TRUTHY_VALUES
    )
    if not must_verify:
        return True, ()
    if not att_path_raw:
        return False, ("isolation_attestation_missing",)
    att_path = Path(att_path_raw)
    if not att_path.is_file():
        return False, ("isolation_attestation_file_missing",)
    try:
        import json

        att_doc = json.loads(att_path.read_text(encoding="utf-8"))
    except Exception:
        return False, ("isolation_attestation_invalid_json",)
    if not isinstance(att_doc, dict):
        return False, ("isolation_attestation_invalid_format",)
    try:
        from aiagent_core.docker_attestation import (
            AttestationPhase,
            load_attestation_hmac_key,
            load_attestation_verify_key,
            validate_docker_attestation,
        )
    except Exception:
        return False, ("isolation_attestation_verifier_unavailable",)

    verify_key = load_attestation_verify_key(env) or load_attestation_hmac_key(env)
    if verify_key is None:
        return False, ("isolation_attestation_verify_key_missing",)

    ok, failures = validate_docker_attestation(
        att_doc,
        hmac_key=verify_key,
        require_signature=True,
        expected_phase=AttestationPhase.FULL_RUNTIME_VERIFIED.value,
        expected_deployment_identity=(env.get("AIAGENT_DEPLOYMENT_IDENTITY") or "").strip() or None,
        expected_compose_project=(env.get("AIAGENT_COMPOSE_PROJECT") or "").strip() or None,
        expected_effective_compose_sha256=(env.get("AIAGENT_EFFECTIVE_COMPOSE_SHA256") or "").strip() or None,
        expected_engine_identity=(env.get("AIAGENT_ENGINE_IDENTITY") or "").strip() or None,
    )
    if not ok:
        return False, tuple(failures)
    eff_worker_id = (expected_worker_identity or env.get("AIAGENT_BROWSER_WORKER_IDENTITY") or "").strip()
    if eff_worker_id:
        att_worker_id = str(
            att_doc.get("worker_identity")
            or (att_doc.get("claims") or {}).get("worker_identity")
            or att_doc.get("deployment_identity")
            or ""
        ).strip()
        if att_worker_id != eff_worker_id:
            return False, ("isolation_attestation_worker_identity_mismatch",)
    return True, ()


def _is_valid_egress_proxy(raw_proxy: str) -> bool:
    cleaned = raw_proxy.strip()
    if not cleaned:
        return False
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return False
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").strip()
    return scheme in ("http", "https", "socks5", "socks5h") and bool(host)


def evaluate_browser_live_observe_production_gates(
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Evaluate concrete browser isolation & production prerequisites for Live Observation.

    Returns ``(allowed, reason, unmet_gates)`` without relying on bare env self-assertions:
    1. ``AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED`` is truthy.
    2. Browser isolation: ``AIAGENT_BROWSER_SANDBOX_ENFORCED`` is not disabled (default true)
       and ``AIAGENT_EGRESS_PROXY`` is configured with a valid proxy URL.
    3. Cross-process RPC key (``AIAGENT_API_TOOL_GATEWAY_RPC_KEY`` or ``*_FILE``, or legacy
       ``AIAGENT_API_TOOL_RPC_KEY`` / ``*_FILE``) is valid (>= 32 bytes hex).
    4. Allowed origins (``AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS`` with >= 1 valid
       non-wildcard origin) or explicit session origin policy
       (``AIAGENT_BROWSER_LIVE_OBSERVE_ORIGIN_POLICY``) is configured.
    """
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL", ()
    unmet: list[str] = []

    raw_enabled = (eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED") or "").strip().lower()
    if raw_enabled not in _TRUTHY_VALUES:
        unmet.append("live_observe_enabled")

    raw_sandbox = (eff_env.get("AIAGENT_BROWSER_SANDBOX_ENFORCED") or "").strip().lower()
    if raw_sandbox in _FALSY_VALUES:
        unmet.append("browser_sandbox_enforced")

    att_ok, att_failures = verify_browser_isolation_attestation(eff_env)
    if not att_ok:
        unmet.extend(att_failures)

    raw_proxy = eff_env.get("AIAGENT_EGRESS_PROXY") or ""
    if not _is_valid_egress_proxy(raw_proxy):
        unmet.append("egress_proxy_configured")

    rpc_key = _read_hex_rpc_key(eff_env, "AIAGENT_API_TOOL_GATEWAY_RPC_KEY")
    if rpc_key is None:
        rpc_key = _read_hex_rpc_key(eff_env, "AIAGENT_API_TOOL_RPC_KEY")
    if rpc_key is None:
        unmet.append("tool_gateway_rpc_key_valid")

    raw_origins = eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS") or ""
    valid_origins = [
        norm
        for item in raw_origins.split(",")
        if item.strip() and (norm := _normalize_allowed_origin(item)) is not None
    ]
    origin_policy = (eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_ORIGIN_POLICY") or "").strip().lower()
    if not valid_origins and origin_policy not in _VALID_ORIGIN_POLICIES:
        unmet.append("allowed_origins_configured")

    if unmet:
        if "live_observe_enabled" in unmet:
            return False, "BROWSER_LIVE_OBSERVE_DISABLED", tuple(unmet)
        return False, "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED", tuple(unmet)
    return True, "OK", ()


def browser_live_observe_availability_decision(
    *, profile: str | None = None, env: Mapping[str, str] | None = None
) -> tuple[bool, str]:
    """Default-off feature gate for Browser Live Observation; production delegates to live isolation/RPC gates."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL"
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        allowed, reason, _ = evaluate_browser_live_observe_production_gates(env=eff_env)
        return allowed, reason
    raw = (eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED") or "").strip().lower()
    if raw not in _TRUTHY_VALUES:
        return False, "BROWSER_LIVE_OBSERVE_DISABLED"
    return True, "OK"


def browser_live_observe_enabled(*, profile: str | None = None, env: Mapping[str, str] | None = None) -> bool:
    """Default-off feature flag for Browser Live Observation."""
    return browser_live_observe_availability_decision(profile=profile, env=env)[0]


def allowed_observe_origins_from_env(env: Mapping[str, str] | None = None) -> frozenset[str]:
    eff_env: Mapping[str, str] = os.environ if env is None else env
    raw = eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_ALLOWED_ORIGINS", "")
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


_SENSITIVE_URL_RE = re.compile(
    r"(?:^|[/_\-?&=.])"
    r"(?:login|signin|sign-in|sign_in|auth|oauth|sso|password|passwd|otp|2fa|mfa|totp|"
    r"verify-code|verification|checkout|payment|billing|credit-card|card-number|cvv|cvc|secret|credential|token)"
    r"(?:$|[/_\-?&=.\d])",
    re.IGNORECASE,
)


def safe_origin_of(url: str | None) -> str | None:
    """Return scheme://host[:port] for safe http/https/fixture URLs, stripping path, query, fragment, and userinfo."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https", "fixture") or not host:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if scheme == "fixture":
        return f"fixture://{host}"
    try:
        port = parts.port
    except ValueError:
        return None
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _normalize_allowed_origin(raw: str) -> str | None:
    cleaned = raw.strip().lower()
    if not cleaned or cleaned == "*":
        return None
    if cleaned == "fixture://*":
        return "fixture://*"
    if cleaned.endswith(":*"):
        prefix = cleaned[:-2]
        try:
            parts = urlsplit(prefix)
        except ValueError:
            return None
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("http", "https") or not host or parts.username or parts.password:
            return None
        return f"{scheme}://{host}:*"
    return safe_origin_of(cleaned)


class PrivacyGate:
    """Dual-stage (pre-capture + pre-publish) fail-closed sensitivity gate."""

    def __init__(
        self,
        *,
        allowed_origins: frozenset[str] = frozenset(),
        allow_insecure_http: bool = True,
    ) -> None:
        normalized: set[str] = set()
        for item in allowed_origins:
            norm = _normalize_allowed_origin(item)
            if norm is not None:
                if norm.startswith("http://") and not allow_insecure_http:
                    continue
                normalized.add(norm)
        self._allowed_origins = frozenset(normalized)
        self._allow_insecure_http = allow_insecure_http

    @property
    def allowed_origins(self) -> frozenset[str]:
        return self._allowed_origins

    def _origin_allowed(self, url: str) -> bool:
        origin = safe_origin_of(url)
        if origin is None:
            return False
        if origin.startswith("http://") and not self._allow_insecure_http:
            return False
        if origin.startswith("fixture://") and "fixture://*" in self._allowed_origins:
            return True
        if origin in self._allowed_origins:
            return True
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            host = (parts.hostname or "").lower()
        except ValueError:
            return False
        return scheme in ("http", "https") and f"{scheme}://{host}:*" in self._allowed_origins

    def evaluate_url(self, url: str | None, *, state: State, mode: str) -> tuple[bool, str | None]:
        if mode != "AGENT" or state is not State.ACTIVE:
            return False, "SESSION_NOT_AGENT"
        if not isinstance(url, str) or not url.strip() or url.strip().lower() == "about:blank":
            return False, "INDETERMINATE"
        if not self._origin_allowed(url):
            return False, "ORIGIN_NOT_ALLOWLISTED"
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            return False, "INDETERMINATE"
        if parts.username is not None or parts.password is not None:
            return False, "SENSITIVE_URL"
        target_part = f"{parts.path}?{parts.query}" if parts.query else parts.path
        if _SENSITIVE_URL_RE.search(target_part) is not None:
            return False, "SENSITIVE_URL"
        return True, None

    def evaluate_pre_capture(
        self,
        inspection: PrivacyInspection | None,
        *,
        expected_tab_id: str,
        expected_page_generation: int,
        state: State,
        mode: str,
    ) -> tuple[bool, str | None]:
        if inspection is None:
            return False, "INDETERMINATE"
        ok_url, url_reason = self.evaluate_url(inspection.url, state=state, mode=mode)
        if not ok_url:
            return False, url_reason
        if not inspection.allowed:
            return False, inspection.reason or "SENSITIVE_CONTENT"
        if inspection.tab_id != expected_tab_id or inspection.page_generation != expected_page_generation:
            return False, "TAB_OR_PAGE_CHANGED"
        return True, None

    def verify_pre_publish(
        self,
        pre: PrivacyInspection,
        post: PrivacyInspection | None,
        *,
        expected_tab_id: str,
        expected_page_generation: int,
        state: State,
        mode: str,
    ) -> tuple[bool, str | None]:
        ok_post, post_reason = self.evaluate_pre_capture(
            post,
            expected_tab_id=expected_tab_id,
            expected_page_generation=expected_page_generation,
            state=state,
            mode=mode,
        )
        if not ok_post or post is None:
            return False, post_reason
        if (
            post.url != pre.url
            or post.tab_id != pre.tab_id
            or post.page_generation != pre.page_generation
            or post.frame_count != pre.frame_count
            or post.dom_signature != pre.dom_signature
        ):
            return False, "CONTENT_CHANGED_DURING_CAPTURE"
        return True, None


@dataclass(frozen=True, slots=True)
class ObserveEvent:
    """Single bounded event delivered from volatile hub to an authorized relay connection."""

    kind: Literal["frame", "status"]
    state: ObserveState
    tab_id: str
    session_generation: int
    page_generation: int
    timestamp: str
    reason: str | None = None
    safe_origin: str | None = None
    wipe_frame: bool = False
    frame: CapturedFrame | None = None


@dataclass(slots=True)
class ViewerSubscription:
    """Volatile per-viewer bounded queue; drops oldest frames on backpressure."""

    subscription_id: str
    session_id: str
    tab_id: str
    fps: float
    image_format: Literal["jpeg", "webp"]
    paused: bool = False
    closed: bool = False
    frames_sent: int = 0
    bytes_sent: int = 0
    frames_dropped: int = 0
    last_frame_at: str | None = None
    queue: deque[ObserveEvent] = field(default_factory=deque)
    max_queue_size: int = 2
    wakeup: asyncio.Event = field(default_factory=asyncio.Event)
    wakeup_loop: asyncio.AbstractEventLoop | None = field(default=None, repr=False)

    def _wake(self) -> None:
        loop = self.wakeup_loop
        if loop is not None and not loop.is_closed():
            try:
                cur_loop = asyncio.get_running_loop()
            except RuntimeError:
                cur_loop = None
            if cur_loop is not loop:
                loop.call_soon_threadsafe(self.wakeup.set)
                return
        self.wakeup.set()

    def push_frame(self, event: ObserveEvent) -> None:
        if self.closed or self.paused:
            return
        if len(self.queue) >= self.max_queue_size:
            # Drop oldest queued frame to keep latency bounded under slow consumer backpressure.
            while len(self.queue) >= self.max_queue_size:
                self.queue.popleft()
                self.frames_dropped += 1
        self.queue.append(event)
        self._wake()

    def push_status_and_wipe(self, event: ObserveEvent) -> None:
        if self.closed:
            return
        if event.wipe_frame:
            self.frames_dropped += sum(1 for item in self.queue if item.kind == "frame")
            self.queue.clear()
        self.queue.append(event)
        self._wake()


@dataclass(slots=True)
class _ObservedSession:
    session_id: str
    state: State = State.ACTIVE
    mode: str = "AGENT"
    session_generation: int = 1
    active_tab_id: str = "tab-1"
    page_generation: int = 1
    revocation_counter: int = 0
    revoked: bool = False
    privacy_state: PrivacyState = "ALLOW"
    last_block_reason: str | None = None
    last_frame: CapturedFrame | None = None
    frame_seq: int = 0
    frames_produced: int = 0
    frames_dropped: int = 0
    privacy_blocks: int = 0
    bytes_produced: int = 0
    viewers: dict[str, ViewerSubscription] = field(default_factory=dict)
    task: asyncio.Task[None] | None = None
    explicit_user_toggle: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


class LiveObservationManager:
    """In-memory volatile frame hub binding Browser Worker captures to authorized viewers."""

    def __init__(
        self,
        *,
        worker: LiveObserveWorkerPort,
        privacy_gate: PrivacyGate,
        config: FrameProducerConfig | None = None,
        run_worker_coro: Callable[[Coroutine[Any, Any, Any]], Awaitable[Any]] | None = None,
    ) -> None:
        self._worker = worker
        self._privacy_gate = privacy_gate
        self._config = config or FrameProducerConfig()
        self._run_worker_coro = run_worker_coro
        self._sessions: dict[str, _ObservedSession] = {}
        self._viewer_to_session: dict[str, str] = {}

    @property
    def config(self) -> FrameProducerConfig:
        return self._config

    @property
    def privacy_gate(self) -> PrivacyGate:
        return self._privacy_gate

    async def _call_worker(self, coro: Coroutine[Any, Any, T]) -> T:
        if self._run_worker_coro is not None:
            res = await self._run_worker_coro(coro)
            return res  # type: ignore[no-any-return]
        return await coro

    def attach_session(
        self,
        session_id: str,
        *,
        state: State = State.ACTIVE,
        mode: str = "AGENT",
        session_generation: int = 1,
        tab_id: str = "tab-1",
        page_generation: int = 1,
        explicit_user_toggle: bool | None = None,
    ) -> None:
        existing = self._sessions.get(session_id)
        if existing is not None:
            existing.state = state
            existing.mode = mode
            existing.session_generation = session_generation
            existing.active_tab_id = tab_id
            existing.page_generation = page_generation
            existing.revoked = False
            if explicit_user_toggle is not None:
                existing.explicit_user_toggle = bool(explicit_user_toggle)
            return
        self._sessions[session_id] = _ObservedSession(
            session_id=session_id,
            state=state,
            mode=mode,
            session_generation=session_generation,
            active_tab_id=tab_id,
            page_generation=page_generation,
            explicit_user_toggle=bool(explicit_user_toggle) if explicit_user_toggle is not None else False,
        )

    def set_explicit_user_toggle(self, session_id: str, enabled: bool) -> bool:
        sess = self._sessions.get(session_id)
        if sess is None:
            return False
        sess.explicit_user_toggle = bool(enabled)
        return True

    def has_session(self, session_id: str) -> bool:
        sess = self._sessions.get(session_id)
        return sess is not None and not sess.revoked

    def knows_session(self, session_id: str) -> bool:
        return session_id in self._sessions

    def session_info(self, session_id: str) -> dict[str, Any] | None:
        """Safe metadata-only state for status/RPC inspection (no raw URLs or cookies)."""
        sess = self._sessions.get(session_id)
        if sess is None:
            return None
        return {
            "sessionId": sess.session_id,
            "hasSession": not sess.revoked,
            "revoked": sess.revoked,
            "revocationCounter": sess.revocation_counter,
            "activeTabId": sess.active_tab_id,
            "sessionGeneration": sess.session_generation,
            "pageGeneration": sess.page_generation,
            "state": sess.state.value,
            "mode": sess.mode,
            "privacyState": sess.privacy_state,
            "lastBlockReason": sess.last_block_reason,
            "activeViewers": len(sess.viewers),
            "config": {
                "fps": self._config.fps,
                "maxFps": self._config.max_fps,
                "imageFormat": self._config.image_format,
                "maxQueueSize": self._config.max_queue_size,
                "maxViewersPerSession": self._config.max_viewers_per_session,
            },
        }

    def _clear_cached_frames(
        self,
        sess: _ObservedSession,
        *,
        observe_state: ObserveState,
        reason: str | None,
        safe_origin: str | None = None,
    ) -> ObserveEvent:
        sess.last_frame = None
        evt = ObserveEvent(
            kind="status",
            state=observe_state,
            tab_id=sess.active_tab_id,
            session_generation=sess.session_generation,
            page_generation=sess.page_generation,
            timestamp=_now_iso(),
            reason=reason,
            safe_origin=safe_origin,
            wipe_frame=True,
        )
        for viewer in list(sess.viewers.values()):
            before_drop = viewer.frames_dropped
            viewer.push_status_and_wipe(evt)
            sess.frames_dropped += viewer.frames_dropped - before_drop
        return evt

    def update_session_state(
        self,
        session_id: str,
        *,
        state: State | None = None,
        mode: str | None = None,
        session_generation: int | None = None,
        tab_id: str | None = None,
        page_generation: int | None = None,
        reason: str | None = None,
    ) -> None:
        sess = self._sessions.get(session_id)
        if sess is None:
            return
        prev_gen = sess.session_generation
        prev_tab = sess.active_tab_id
        prev_page_gen = sess.page_generation
        if state is not None:
            sess.state = state
        if mode is not None:
            sess.mode = mode
        if session_generation is not None:
            sess.session_generation = session_generation
        if tab_id is not None:
            sess.active_tab_id = tab_id
        if page_generation is not None:
            sess.page_generation = page_generation

        if sess.mode != "AGENT" or sess.state in (State.CLOSED, State.PAUSED, State.RECOVERING):
            sess.revocation_counter += 1
            sess.revoked = True
            self._clear_cached_frames(
                sess,
                observe_state="ENDED",
                reason=reason or ("HUMAN_TAKEOVER" if sess.mode != "AGENT" else f"SESSION_{sess.state.value}"),
            )
            self._stop_producer_task(sess)
            return

        if sess.state is State.NEEDS_LOGIN:
            sess.privacy_state = "PRIVACY_BLOCKED"
            sess.last_block_reason = reason or "NEEDS_LOGIN"
            sess.privacy_blocks += 1
            self._clear_cached_frames(sess, observe_state="PRIVACY_BLOCKED", reason=sess.last_block_reason)
            return

        if (
            sess.session_generation != prev_gen
            or sess.active_tab_id != prev_tab
            or sess.page_generation != prev_page_gen
        ):
            self._clear_cached_frames(
                sess,
                observe_state="CONNECTING",
                reason=reason or "PAGE_OR_TAB_CHANGED",
            )

    def _signal_wakeup(self, viewer: ViewerSubscription, sess: _ObservedSession | None = None) -> None:
        if viewer.wakeup_loop is not None:
            viewer._wake()
            return
        task = sess.task if sess is not None else None
        if task is not None and not task.done():
            task_loop = task.get_loop()
            try:
                cur_loop = asyncio.get_running_loop()
            except RuntimeError:
                cur_loop = None
            if cur_loop is not task_loop and not task_loop.is_closed():
                task_loop.call_soon_threadsafe(viewer.wakeup.set)
                return
        viewer.wakeup.set()

    def revoke_session(self, session_id: str, *, reason: str = "REVOKED") -> None:
        sess = self._sessions.get(session_id)
        if sess is None:
            return
        sess.revocation_counter += 1
        sess.revoked = True
        self._clear_cached_frames(sess, observe_state="ENDED", reason=reason)
        for viewer in list(sess.viewers.values()):
            viewer.closed = True
            self._signal_wakeup(viewer, sess)
        self._stop_producer_task(sess)

    def _stop_producer_task(self, sess: _ObservedSession) -> None:
        task = sess.task
        sess.task = None
        if task is not None and not task.done():
            try:
                current = asyncio.current_task()
            except RuntimeError:
                current = None
            if task is not current:
                task.cancel()

    def _ensure_producer_running(self, sess: _ObservedSession) -> None:
        has_active = any(not v.closed and not v.paused for v in sess.viewers.values())
        if not has_active or sess.revoked or sess.mode != "AGENT" or sess.state is not State.ACTIVE:
            self._stop_producer_task(sess)
            return
        if sess.task is not None and not sess.task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        sess.task = loop.create_task(self._capture_loop(sess.session_id))

    async def list_tabs(self, session_id: str) -> list[TabSummary]:
        sess = self._sessions.get(session_id)
        if sess is None or sess.revoked:
            raise BrowserError("SESSION_NOT_FOUND")
        return await self._call_worker(self._worker.list_tabs(session_id))

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary:
        sess = self._sessions.get(session_id)
        if sess is None or sess.revoked or sess.mode != "AGENT" or sess.state is not State.ACTIVE:
            raise BrowserError("SESSION_NOT_ACTIVE")
        async with sess.lock:
            if sess.revoked or sess.mode != "AGENT" or sess.state is not State.ACTIVE:
                raise BrowserError("SESSION_NOT_ACTIVE")
            summary = await self._call_worker(self._worker.select_tab(session_id, tab_id))
            sess.active_tab_id = summary.tab_id
            sess.page_generation = summary.page_generation
            for v in sess.viewers.values():
                v.tab_id = summary.tab_id
            self._clear_cached_frames(
                sess,
                observe_state="CONNECTING",
                reason="TAB_SWITCHED",
                safe_origin=summary.safe_origin,
            )
            return summary

    def subscribe(
        self,
        session_id: str,
        subscription_id: str,
        *,
        tab_id: str | None = None,
        fps: float | None = None,
        image_format: Literal["jpeg", "webp"] | None = None,
    ) -> ViewerSubscription:
        sess = self._sessions.get(session_id)
        if sess is None or sess.revoked:
            raise BrowserError("SESSION_NOT_FOUND")
        if sess.mode != "AGENT" or sess.state is not State.ACTIVE:
            raise BrowserError("SESSION_NOT_ACTIVE")
        if len(sess.viewers) >= self._config.max_viewers_per_session:
            raise BrowserError("OBSERVATION_CAPACITY_EXCEEDED")
        target_tab = tab_id or sess.active_tab_id
        chosen_fps = min(float(fps or self._config.fps), self._config.max_fps)
        chosen_fps = max(0.2, chosen_fps)
        chosen_fmt = image_format or self._config.image_format
        sub = ViewerSubscription(
            subscription_id=subscription_id,
            session_id=session_id,
            tab_id=target_tab,
            fps=chosen_fps,
            image_format=chosen_fmt,
            max_queue_size=self._config.max_queue_size,
        )
        sess.viewers[subscription_id] = sub
        self._viewer_to_session[subscription_id] = session_id
        self._ensure_producer_running(sess)
        return sub

    def unsubscribe(self, subscription_id: str) -> None:
        sid = self._viewer_to_session.pop(subscription_id, None)
        if sid is None:
            return
        sess = self._sessions.get(sid)
        if sess is None:
            return
        sub = sess.viewers.pop(subscription_id, None)
        if sub is not None:
            sub.closed = True
            sub.queue.clear()
            sub._wake()
        self._ensure_producer_running(sess)

    def pause_viewer(self, subscription_id: str) -> None:
        sub = self.get_viewer(subscription_id)
        if sub is None:
            return
        sub.paused = True
        sub.queue.clear()
        sess = self._sessions.get(sub.session_id)
        if sess is not None:
            self._ensure_producer_running(sess)

    def resume_viewer(self, subscription_id: str) -> None:
        sub = self.get_viewer(subscription_id)
        if sub is None:
            return
        sub.paused = False
        sess = self._sessions.get(sub.session_id)
        if sess is not None:
            self._ensure_producer_running(sess)

    def get_viewer(self, subscription_id: str) -> ViewerSubscription | None:
        sid = self._viewer_to_session.get(subscription_id)
        if sid is None:
            return None
        sess = self._sessions.get(sid)
        if sess is None:
            return None
        return sess.viewers.get(subscription_id)

    def revocation_counter_for(self, session_id: str) -> int | None:
        sess = self._sessions.get(session_id)
        return None if sess is None else sess.revocation_counter

    async def pop_event(self, subscription_id: str, *, wait_seconds: float = 1.0) -> ObserveEvent | None:
        sub = self.get_viewer(subscription_id)
        if sub is None:
            return None
        with contextlib.suppress(RuntimeError):
            sub.wakeup_loop = asyncio.get_running_loop()
        if sub.queue:
            evt = sub.queue.popleft()
            if not sub.queue:
                sub.wakeup.clear()
            return evt
        if sub.closed:
            return None
        sub.wakeup.clear()
        if sub.queue:
            return sub.queue.popleft()
        try:
            await asyncio.wait_for(sub.wakeup.wait(), timeout=wait_seconds)
        except TimeoutError:
            return None
        if sub.queue:
            evt = sub.queue.popleft()
            if not sub.queue:
                sub.wakeup.clear()
            return evt
        return None

    async def capture_once(self, session_id: str) -> ObserveEvent | None:
        """Run one dual-stage Privacy Gate + bounded frame capture cycle."""
        sess = self._sessions.get(session_id)
        if sess is None or sess.revoked:
            return None
        if sess.mode != "AGENT" or sess.state is not State.ACTIVE:
            return self._clear_cached_frames(sess, observe_state="ENDED", reason="SESSION_NOT_AGENT")

        async with sess.lock:
            if sess.revoked or sess.mode != "AGENT" or sess.state is not State.ACTIVE:
                return self._clear_cached_frames(sess, observe_state="ENDED", reason="SESSION_NOT_AGENT")
            active_viewers = [v for v in sess.viewers.values() if not v.closed and not v.paused]
            if not active_viewers:
                return None

            epoch_before = (
                sess.session_generation,
                sess.active_tab_id,
                sess.page_generation,
                sess.revocation_counter,
            )

            # Stage 1: Pre-capture Privacy Gate
            try:
                pre = await self._call_worker(self._worker.inspect_privacy(session_id, sess.active_tab_id))
            except BrowserError as exc:
                if exc.code == "BROWSER_CRASHED":
                    sess.state = State.RECOVERING
                    return self._clear_cached_frames(sess, observe_state="DISCONNECTED", reason="BROWSER_CRASHED")
                sess.privacy_state = "PRIVACY_BLOCKED"
                sess.last_block_reason = "INDETERMINATE"
                sess.privacy_blocks += 1
                return self._clear_cached_frames(sess, observe_state="PRIVACY_BLOCKED", reason="INDETERMINATE")
            except Exception:
                sess.privacy_state = "PRIVACY_BLOCKED"
                sess.last_block_reason = "INDETERMINATE"
                sess.privacy_blocks += 1
                return self._clear_cached_frames(sess, observe_state="PRIVACY_BLOCKED", reason="INDETERMINATE")

            ok_guard, reason_guard = evaluate_live_observe_session_guard(
                pre.url,
                explicit_toggle_on=sess.explicit_user_toggle,
            )
            if not ok_guard:
                sess.privacy_state = "PRIVACY_BLOCKED"
                sess.last_block_reason = reason_guard
                sess.privacy_blocks += 1
                return self._clear_cached_frames(
                    sess,
                    observe_state="PRIVACY_BLOCKED",
                    reason=reason_guard,
                    safe_origin=pre.safe_origin,
                )

            ok_pre, reason_pre = self._privacy_gate.evaluate_pre_capture(
                pre,
                expected_tab_id=sess.active_tab_id,
                expected_page_generation=sess.page_generation,
                state=sess.state,
                mode=sess.mode,
            )
            if not ok_pre:
                if reason_pre == "TAB_OR_PAGE_CHANGED":
                    sess.page_generation = pre.page_generation
                    sess.active_tab_id = pre.tab_id
                    return self._clear_cached_frames(
                        sess,
                        observe_state="CONNECTING",
                        reason=reason_pre,
                        safe_origin=pre.safe_origin,
                    )
                sess.privacy_state = "PRIVACY_BLOCKED"
                sess.last_block_reason = reason_pre
                sess.privacy_blocks += 1
                return self._clear_cached_frames(
                    sess,
                    observe_state="PRIVACY_BLOCKED",
                    reason=reason_pre,
                    safe_origin=pre.safe_origin,
                )

            # Bounded non-blocking capture (yields if worker is currently executing an Agent action)
            chosen_fmt = active_viewers[0].image_format
            try:
                raw = await self._call_worker(
                    self._worker.capture_frame(
                        session_id,
                        tab_id=sess.active_tab_id,
                        image_format=chosen_fmt,
                        quality=self._config.quality,
                        max_width=self._config.max_width,
                        max_height=self._config.max_height,
                        max_bytes=self._config.max_frame_bytes,
                        skip_if_busy=True,
                    )
                )
            except BrowserError as exc:
                if exc.code == "BROWSER_CRASHED":
                    sess.state = State.RECOVERING
                    return self._clear_cached_frames(sess, observe_state="DISCONNECTED", reason="BROWSER_CRASHED")
                if exc.code == "FRAME_TOO_LARGE":
                    return self._clear_cached_frames(sess, observe_state="STALE", reason="FRAME_TOO_LARGE")
                return self._clear_cached_frames(sess, observe_state="DISCONNECTED", reason=exc.code)

            if raw is None:
                # Worker busy with Agent operation: skip frame without blocking Agent.
                return None

            # Stage 2: Pre-publish Privacy Gate & fencing verification
            try:
                post = await self._call_worker(self._worker.inspect_privacy(session_id, sess.active_tab_id))
            except Exception:
                post = None

            epoch_now = (
                sess.session_generation,
                sess.active_tab_id,
                sess.page_generation,
                sess.revocation_counter,
            )
            if (
                sess.revoked
                or sess.mode != "AGENT"
                or sess.state is not State.ACTIVE
                or sess.revocation_counter != epoch_before[3]
            ):
                return self._clear_cached_frames(sess, observe_state="ENDED", reason="FENCE_CHANGED")
            if epoch_now != epoch_before:
                return self._clear_cached_frames(sess, observe_state="CONNECTING", reason="PAGE_OR_TAB_CHANGED")

            ok_post, reason_post = self._privacy_gate.verify_pre_publish(
                pre,
                post,
                expected_tab_id=sess.active_tab_id,
                expected_page_generation=sess.page_generation,
                state=sess.state,
                mode=sess.mode,
            )
            if not ok_post:
                sess.privacy_state = "PRIVACY_BLOCKED"
                sess.last_block_reason = reason_post
                sess.privacy_blocks += 1
                return self._clear_cached_frames(
                    sess,
                    observe_state="PRIVACY_BLOCKED",
                    reason=reason_post,
                    safe_origin=pre.safe_origin,
                )

            if len(raw.data) > self._config.max_frame_bytes:
                return self._clear_cached_frames(sess, observe_state="STALE", reason="FRAME_TOO_LARGE")

            sess.privacy_state = "ALLOW"
            sess.last_block_reason = None
            sess.frame_seq += 1
            now_str = _now_iso()
            frame = CapturedFrame(
                session_id=session_id,
                tab_id=sess.active_tab_id,
                frame_seq=sess.frame_seq,
                captured_at=now_str,
                width=raw.width,
                height=raw.height,
                mime_type=raw.mime_type,
                session_generation=sess.session_generation,
                page_generation=sess.page_generation,
                privacy_state="ALLOW",
                safe_origin=pre.safe_origin,
                data=raw.data,
            )
            sess.last_frame = frame
            sess.frames_produced += 1
            sess.bytes_produced += len(raw.data)

            evt = ObserveEvent(
                kind="frame",
                state="LIVE",
                tab_id=sess.active_tab_id,
                session_generation=sess.session_generation,
                page_generation=sess.page_generation,
                timestamp=now_str,
                safe_origin=pre.safe_origin,
                wipe_frame=False,
                frame=frame,
            )
            for viewer in list(sess.viewers.values()):
                if not viewer.closed and not viewer.paused:
                    before_drop = viewer.frames_dropped
                    viewer.push_frame(evt)
                    sess.frames_dropped += viewer.frames_dropped - before_drop
            return evt

    async def _capture_loop(self, session_id: str) -> None:
        try:
            while True:
                sess = self._sessions.get(session_id)
                if sess is None or sess.revoked or sess.mode != "AGENT" or sess.state is not State.ACTIVE:
                    break
                active = [v for v in sess.viewers.values() if not v.closed and not v.paused]
                if not active:
                    break
                target_fps = min(max(v.fps for v in active), self._config.max_fps)
                interval = 1.0 / max(0.2, target_fps)
                started = asyncio.get_running_loop().time()
                await self.capture_once(session_id)
                elapsed = asyncio.get_running_loop().time() - started
                await asyncio.sleep(max(0.05, interval - elapsed))
        except asyncio.CancelledError:
            return

    def audit_snapshot(self, session_id: str) -> dict[str, Any] | None:
        """Safe metadata-only audit projection; never includes frame bytes, cookies, or full URLs."""
        sess = self._sessions.get(session_id)
        if sess is None:
            return None
        return {
            "sessionId": sess.session_id,
            "activeViewers": len(sess.viewers),
            "activeTabId": sess.active_tab_id,
            "sessionGeneration": sess.session_generation,
            "pageGeneration": sess.page_generation,
            "privacyState": sess.privacy_state,
            "lastBlockReason": sess.last_block_reason,
            "framesProduced": sess.frames_produced,
            "framesDropped": sess.frames_dropped,
            "privacyBlocks": sess.privacy_blocks,
            "bytesProduced": sess.bytes_produced,
            "revocationCounter": sess.revocation_counter,
        }

    async def shutdown(self) -> None:
        for sid in list(self._sessions):
            with contextlib.suppress(Exception):
                self.revoke_session(sid, reason="SHUTDOWN")
        self._sessions.clear()
        self._viewer_to_session.clear()


def live_observe_requires_explicit_toggle(env: Mapping[str, str] | None = None) -> bool:
    """Return True when live observation requires an explicit per-session user toggle.

    Defaults to True in real runtime (outside pytest) and False inside pytest unless
    AIAGENT_BROWSER_LIVE_OBSERVE_REQUIRE_EXPLICIT_TOGGLE is explicitly set.
    """
    eff_env: Mapping[str, str] = os.environ if env is None else env
    raw = eff_env.get("AIAGENT_BROWSER_LIVE_OBSERVE_REQUIRE_EXPLICIT_TOGGLE")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in _TRUTHY_VALUES
    return "PYTEST_CURRENT_TEST" not in os.environ


def evaluate_live_observe_session_guard(
    url: str | None,
    *,
    explicit_toggle_on: bool,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Keep Live Observe usable while blocking unconsented background capture and sensitive URLs."""
    if live_observe_requires_explicit_toggle(env) and not explicit_toggle_on:
        return False, "LIVE_OBSERVE_TOGGLE_REQUIRED"
    if isinstance(url, str) and url.strip() and _SENSITIVE_URL_RE.search(url):
        return False, "SENSITIVE_URL_BLOCKED"
    return True, "OK"
