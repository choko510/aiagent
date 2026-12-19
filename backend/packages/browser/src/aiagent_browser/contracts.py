"""Browser-only provisional interfaces. Authoritative Run/Gateway/DB contracts live elsewhere."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal, Protocol
from urllib.parse import urlsplit


class BrowserError(Exception):
    """Error code only: never embed URLs, HTML, tokens or Playwright errors."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class State(StrEnum):
    STARTING = "STARTING"
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    RECOVERING = "RECOVERING"
    NEEDS_LOGIN = "NEEDS_LOGIN"
    CLOSED = "CLOSED"


class ActionSideEffectClass(StrEnum):
    """Side-effect classification for every Browser Action Engine operation (BACT-006)."""

    READ_ONLY = "read_only"
    STATE_MUTATING = "state_mutating"
    EXTERNAL_COMMIT = "external_commit"


class WebTier(StrEnum):
    """Deterministic 5-tier escalation ladder for Search / HTTP / Browser orchestration (R5)."""

    SEARCH_API = "search_api"
    HTTP_FETCH = "http_fetch"
    STATIC_EXTRACTION = "static_extraction"
    JS_RENDERING = "js_rendering"
    INTERACTIVE_BROWSER = "interactive_browser"


BrowserActionName = Literal[
    "navigate",
    "click",
    "fill",
    "select",
    "scroll",
    "submit",
    "wait",
    "screenshot",
    "dom_inspect",
    "tab_manage",
    "page_content",
    "download",
    "press",
]
TabManageOperation = Literal["list", "open", "switch", "close"]
WaitCondition = Literal["selector", "networkidle", "timeout"]
JsPolicyMode = Literal["deny", "allowlist", "session"]

_DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_EXTERNAL_COMMIT_HINT_RE = re.compile(
    r"\b(?:buy|purchase|checkout|pay|payment|order|place\s+order|confirm\s+order|"
    r"delete|remove\s+account|close\s+account|deactivate|transfer|wire|send\s+money|"
    r"submit|publish|post\s+now|book\s+now|reserve|cancel\s+subscription|"
    r"change\s+password|change\s+email|grant\s+access|revoke\s+key)\b",
    re.IGNORECASE,
)
_EXTERNAL_COMMIT_CJK_RE = re.compile(r"(?:購入|削除|送信|決済|退会|確定|注文|送金|解約|支払い|パスワード変更|権限付与)")


@dataclass(frozen=True, slots=True)
class Authority:
    """Server-attested scope; never assemble from model, website or browser content."""

    tenant_id: str
    owner_user_id: str
    task_id: str
    run_id: str
    goal_revision: str
    lease_epoch: str
    worker_ref: str | None = None

    def __post_init__(self) -> None:
        for name in ("tenant_id", "owner_user_id", "task_id", "run_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 128:
                raise ValueError(f"invalid {name}")
        for name in ("goal_revision", "lease_epoch"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _DECIMAL.fullmatch(value) or int(value) >= 2**63:
                raise ValueError(f"invalid {name}")
        if self.worker_ref is not None and (
            not isinstance(self.worker_ref, str) or not self.worker_ref.strip() or len(self.worker_ref) > 128
        ):
            raise ValueError("invalid worker_ref")


@dataclass(frozen=True, slots=True)
class SessionView:
    session_id: str
    state: State
    generation: int
    goal_revision: str
    lease_epoch: str


@dataclass(frozen=True, slots=True)
class Observation:
    session_id: str
    generation: int
    text: str
    text_truncated: bool


@dataclass(frozen=True, slots=True)
class FixtureResponse:
    status: int
    html: str = ""
    redirect_to: str | None = None
    truncated: bool = False


LocatorKind = Literal["role", "label", "test_id", "css"]


@dataclass(frozen=True, slots=True)
class BrowserTarget:
    """Strictly typed DOM/AX locator; never a raw JS expression or CDP handle."""

    kind: LocatorKind
    selector: str
    role_name: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("role", "label", "test_id", "css"):
            raise BrowserError("INVALID_TARGET")
        if (
            not isinstance(self.selector, str)
            or not self.selector.strip()
            or len(self.selector) > 512
            or any(c in self.selector for c in ("\r", "\n", "\0"))
        ):
            raise BrowserError("INVALID_TARGET")
        if self.role_name is not None and (
            not isinstance(self.role_name, str)
            or len(self.role_name) > 256
            or any(c in self.role_name for c in ("\r", "\n", "\0"))
        ):
            raise BrowserError("INVALID_TARGET")


@dataclass(frozen=True, slots=True)
class FormInput:
    """Input field value bound to an explicit target; repr hides raw field values."""

    target: BrowserTarget
    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.target, BrowserTarget):
            raise BrowserError("INVALID_TARGET")
        if not isinstance(self.value, str) or len(self.value) > 4096:
            raise BrowserError("INVALID_TARGET")


@dataclass(frozen=True, slots=True)
class ActionPolicy:
    """Permission, side-effect classification, and strict timeout cap for a browser action."""

    action: BrowserActionName
    side_effect_class: ActionSideEffectClass
    default_timeout_ms: int
    max_timeout_ms: int
    requires_target: bool
    requires_approval: bool
    allow_auto_retry: bool = False

    def __post_init__(self) -> None:
        if not (100 <= self.default_timeout_ms <= self.max_timeout_ms <= 12_000):
            raise ValueError("invalid action timeout bounds")


DEFAULT_ACTION_POLICIES: dict[str, ActionPolicy] = {
    "navigate": ActionPolicy(
        action="navigate",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=10_000,
        max_timeout_ms=12_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "click": ActionPolicy(
        action="click",
        side_effect_class=ActionSideEffectClass.STATE_MUTATING,
        default_timeout_ms=5_000,
        max_timeout_ms=12_000,
        requires_target=True,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "fill": ActionPolicy(
        action="fill",
        side_effect_class=ActionSideEffectClass.STATE_MUTATING,
        default_timeout_ms=5_000,
        max_timeout_ms=10_000,
        requires_target=True,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "select": ActionPolicy(
        action="select",
        side_effect_class=ActionSideEffectClass.STATE_MUTATING,
        default_timeout_ms=5_000,
        max_timeout_ms=10_000,
        requires_target=True,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "scroll": ActionPolicy(
        action="scroll",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=3_000,
        max_timeout_ms=5_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=True,
    ),
    "submit": ActionPolicy(
        action="submit",
        side_effect_class=ActionSideEffectClass.EXTERNAL_COMMIT,
        default_timeout_ms=8_000,
        max_timeout_ms=12_000,
        requires_target=True,
        requires_approval=True,
        allow_auto_retry=False,
    ),
    "wait": ActionPolicy(
        action="wait",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=5_000,
        max_timeout_ms=10_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "screenshot": ActionPolicy(
        action="screenshot",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=4_000,
        max_timeout_ms=8_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=True,
    ),
    "dom_inspect": ActionPolicy(
        action="dom_inspect",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=4_000,
        max_timeout_ms=8_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=True,
    ),
    "tab_manage": ActionPolicy(
        action="tab_manage",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=3_000,
        max_timeout_ms=8_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "page_content": ActionPolicy(
        action="page_content",
        side_effect_class=ActionSideEffectClass.READ_ONLY,
        default_timeout_ms=4_000,
        max_timeout_ms=8_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=True,
    ),
    "download": ActionPolicy(
        action="download",
        side_effect_class=ActionSideEffectClass.STATE_MUTATING,
        default_timeout_ms=10_000,
        max_timeout_ms=12_000,
        requires_target=True,
        requires_approval=False,
        allow_auto_retry=False,
    ),
    "press": ActionPolicy(
        action="press",
        side_effect_class=ActionSideEffectClass.STATE_MUTATING,
        default_timeout_ms=3_000,
        max_timeout_ms=8_000,
        requires_target=False,
        requires_approval=False,
        allow_auto_retry=False,
    ),
}


def is_external_commit_hint(target: BrowserTarget | None = None, intent_hint: str | None = None) -> bool:
    """Detect purchase/delete/account-change/form-submission patterns requiring explicit approval."""
    candidates: list[str] = []
    if target is not None:
        candidates.append(target.selector)
        if target.role_name:
            candidates.append(target.role_name)
    if intent_hint:
        candidates.append(intent_hint)
    combined = " ".join(candidates)
    if not combined:
        return False
    if _EXTERNAL_COMMIT_CJK_RE.search(combined):
        return True
    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", combined)
    normalized = re.sub(r"""[\-_./:#\[\]()"'=]+""", " ", normalized)
    return bool(_EXTERNAL_COMMIT_HINT_RE.search(normalized))


def get_action_policy(
    action: str,
    *,
    sub_operation: str | None = None,
    target: BrowserTarget | None = None,
    intent_hint: str | None = None,
    key: str | None = None,
) -> ActionPolicy:
    """Resolve authoritative ActionPolicy including sub-operation and external-commit escalation."""
    base = DEFAULT_ACTION_POLICIES.get(action)
    if base is None:
        raise BrowserError("UNSUPPORTED_ACTION")
    if action == "tab_manage":
        op = (sub_operation or "list").strip().lower()
        if op not in ("list", "open", "switch", "close"):
            raise BrowserError("INVALID_TAB_OPERATION")
        if op in ("open", "close"):
            return ActionPolicy(
                action="tab_manage",
                side_effect_class=ActionSideEffectClass.STATE_MUTATING,
                default_timeout_ms=5_000,
                max_timeout_ms=8_000,
                requires_target=False,
                requires_approval=False,
                allow_auto_retry=False,
            )
        return base
    if action == "click" and is_external_commit_hint(target=target, intent_hint=intent_hint):
        return ActionPolicy(
            action="click",
            side_effect_class=ActionSideEffectClass.EXTERNAL_COMMIT,
            default_timeout_ms=base.default_timeout_ms,
            max_timeout_ms=base.max_timeout_ms,
            requires_target=True,
            requires_approval=True,
            allow_auto_retry=False,
        )
    if action == "press":
        norm_key = (key or "").strip().lower()
        if norm_key in ("enter", "return", "space", " ") or is_external_commit_hint(
            target=target, intent_hint=intent_hint
        ):
            return ActionPolicy(
                action="press",
                side_effect_class=ActionSideEffectClass.EXTERNAL_COMMIT,
                default_timeout_ms=base.default_timeout_ms,
                max_timeout_ms=base.max_timeout_ms,
                requires_target=False,
                requires_approval=True,
                allow_auto_retry=False,
            )
    return base


def clamp_action_timeout(
    action: str,
    requested_ms: int | None = None,
    *,
    sub_operation: str | None = None,
) -> int:
    """Enforce strictly bounded per-action timeout cap."""
    policy = get_action_policy(action, sub_operation=sub_operation)
    if requested_ms is None:
        return policy.default_timeout_ms
    try:
        val = int(requested_ms)
    except (TypeError, ValueError) as exc:
        raise BrowserError("INVALID_TIMEOUT") from exc
    if val < 100:
        return 100
    return min(val, policy.max_timeout_ms)


@dataclass(frozen=True, slots=True)
class BrowserActionSpec:
    """Typed action request specification for Browser Action Engine (R8)."""

    action: BrowserActionName
    target: BrowserTarget | None = None
    value: str | None = field(default=None, repr=False)
    label: str | None = None
    index: int | None = None
    key: str | None = None
    delta_x: int = 0
    delta_y: int = 400
    wait_condition: WaitCondition = "timeout"
    timeout_ms: int | None = None
    tab_operation: TabManageOperation | None = None
    tab_id: str | None = None
    url: str | None = None
    image_format: Literal["png", "jpeg"] = "png"
    quality: int = 75
    max_bytes: int = 1024 * 1024
    max_chars: int = 16_384
    include_html: bool = False
    inputs: tuple[FormInput, ...] = ()
    intent_hint: str | None = None

    def policy(self) -> ActionPolicy:
        return get_action_policy(
            self.action,
            sub_operation=self.tab_operation,
            target=self.target,
            intent_hint=self.intent_hint,
        )

    def bounded_timeout_ms(self) -> int:
        return clamp_action_timeout(self.action, self.timeout_ms, sub_operation=self.tab_operation)


@dataclass(frozen=True, slots=True)
class DomElementSummary:
    """Bounded DOM/AX element summary; never includes raw input values or CDP handles."""

    ref_id: str
    tag: str
    role: str | None
    name: str
    test_id: str | None
    input_type: str | None
    visible: bool
    enabled: bool
    href_origin: str | None = None


@dataclass(frozen=True, slots=True)
class DomInspectResult:
    """Bounded accessibility/DOM summary with element refs (BACT-003, BACT-005, BACT-011)."""

    tab_id: str
    page_generation: int
    title: str
    safe_origin: str | None
    element_count: int
    elements: tuple[DomElementSummary, ...]
    truncated: bool
    observed_at: str


@dataclass(frozen=True, slots=True)
class PageContentResult:
    """Bounded text and optional HTML extraction from the active browser tab."""

    tab_id: str
    page_generation: int
    title: str
    safe_origin: str | None
    text: str
    html: str | None
    text_truncated: bool
    html_truncated: bool
    observed_at: str


@dataclass(frozen=True, slots=True)
class ScreenshotResult:
    """Bounded PNG/JPEG viewport screenshot captured under privacy guard (BACT-011)."""

    data: bytes = field(repr=False)
    width: int
    height: int
    mime_type: Literal["image/png", "image/jpeg"]
    tab_id: str
    page_generation: int
    size_bytes: int
    sha256: str
    redacted: bool = True


@dataclass(frozen=True, slots=True)
class DownloadResult:
    """Bounded, safe-temp-path download result with SHA-256 integrity digest."""

    filename: str
    suggested_filename: str
    mime_type: str | None
    size_bytes: int
    sha256: str
    temp_path: str
    safe_origin: str | None


@dataclass(frozen=True, slots=True)
class BrowserNetworkPolicy:
    """Sentinel/Egress-aware network and JS rendering policy for Chromium contexts (R5).

    Defaults are strictly fail-closed: JS denied, no external hosts allowed, no private IPs.
    """

    js_policy: JsPolicyMode = "deny"
    js_allowed_origins: frozenset[str] = frozenset()
    allowed_hosts: frozenset[str] = frozenset()
    allow_https: bool = True
    allow_http: bool = False
    allow_private_addrs: frozenset[str] = frozenset()
    allow_subresources: bool = False
    block_heavy_resources: bool = False
    blocked_resource_types: frozenset[str] = frozenset()
    max_download_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.js_policy not in ("deny", "allowlist", "session"):
            raise ValueError("invalid js_policy")
        if not (1024 <= self.max_download_bytes <= 10 * 1024 * 1024):
            raise ValueError("invalid max_download_bytes")
        if self.blocked_resource_types:
            normalized = frozenset(
                t.strip().lower() for t in self.blocked_resource_types if isinstance(t, str) and t.strip()
            )
            object.__setattr__(self, "blocked_resource_types", normalized)

    @staticmethod
    def _is_private_or_special_ip(host: str) -> bool:
        try:
            addr = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    @staticmethod
    def _normalize_origin(url: str) -> str | None:
        try:
            parts = urlsplit(url)
        except ValueError:
            return None
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme not in ("http", "https") or not host:
            return None
        port = parts.port
        default_port = 443 if scheme == "https" else 80
        host_net = f"[{host}]" if ":" in host else host
        if port is not None and port != default_port:
            return f"{scheme}://{host_net}:{port}"
        return f"{scheme}://{host_net}"

    def is_url_allowed(self, url: str) -> tuple[bool, str]:
        """Validate URL against scheme, host allowlist, and private/loopback IP guards."""
        if (
            not isinstance(url, str)
            or not url
            or len(url) > 2048
            or "\\" in url
            or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url)
        ):
            return False, "invalid_url"
        try:
            parts = urlsplit(url)
        except ValueError:
            return False, "invalid_url"
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return False, f"disallowed_scheme:{scheme or 'empty'}"
        if scheme == "https" and not self.allow_https:
            return False, "https_disabled"
        if scheme == "http" and not self.allow_http:
            return False, "http_disabled"
        if parts.username is not None or parts.password is not None:
            return False, "embedded_credentials"
        host = (parts.hostname or "").lower()
        if not host or not host.isascii():
            return False, "invalid_host"

        # Block localhost / private / loopback / link-local / metadata targets unless explicitly allowed.
        if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
            if host not in self.allow_private_addrs and "127.0.0.1" not in self.allow_private_addrs:
                return False, "private_host_blocked"
        elif self._is_private_or_special_ip(host) and host not in self.allow_private_addrs:
            return False, "private_ip_blocked"

        if not self.allowed_hosts:
            return False, "no_allowed_hosts"
        if "*" not in self.allowed_hosts and host not in self.allowed_hosts:
            return False, "host_not_allowed"
        return True, "allowed"

    def is_js_allowed_for_url(self, url: str) -> bool:
        """Return True only if JS execution is explicitly permitted for this URL."""
        if self.js_policy == "deny":
            return False
        allowed, _ = self.is_url_allowed(url)
        if not allowed:
            return False
        if self.js_policy == "session":
            return True
        # allowlist mode: match exact normalized origin or hostname
        origin = self._normalize_origin(url)
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        normalized_allow = {item.strip().lower().rstrip("/") for item in self.js_allowed_origins if item.strip()}
        return bool((origin and origin in normalized_allow) or (host and host in normalized_allow))


@dataclass(frozen=True, slots=True)
class EscalationDecision:
    """Deterministic escalation decision across Search / HTTP / Static / JS / Interactive tiers."""

    selected_tier: WebTier
    attempted_tiers: tuple[WebTier, ...]
    escalated: bool
    reason: str
    js_required_signals: tuple[str, ...] = ()
    allow_js: bool = False


@dataclass(frozen=True, slots=True)
class ActionOutcome:
    session_id: str
    generation: int
    action: Literal["click", "submit"]
    status: Literal["EXECUTED", "NEEDS_LOGIN", "CAPTCHA_CHALLENGE"]
    before_observation: Observation
    after_observation: Observation


class ApprovalPort(Protocol):
    """Explicit owner approval gate for side-effectful browser actions (submit/post/purchase)."""

    async def approve(self, authority: Authority, session_id: str, target: BrowserTarget) -> None: ...


class AuthTransitionPort(Protocol):
    """Verified credential/login transition broker (never exposes secrets to observations)."""

    async def permit_transition(self, authority: Authority, session_id: str, url: str) -> None: ...


class AuthorityPort(Protocol):
    async def authorize(self, authority: Authority, operation: str, session_id: str | None) -> None: ...


class FencePort(Protocol):
    """Required authoritative CAS/lease owner. In-memory substitutes are tests ONLY."""

    async def register(self, session_id: str, authority: Authority) -> None: ...

    async def check(self, session_id: str, authority: Authority, mode: str = "AGENT") -> None: ...

    async def advance(self, session_id: str, old: Authority, new: Authority, mode: str) -> None: ...

    async def revoke(self, session_id: str, authority: Authority) -> None: ...


class FixtureGatePort(Protocol):
    """Both Gateway intent and Sentinel allow are required for EACH fixture hop."""

    async def permit(self, authority: Authority, url: str) -> None: ...


class FixturePort(Protocol):
    """No network access is granted to implementations by this interface."""

    async def fetch(self, url: str) -> FixtureResponse: ...


class RedactionPort(Protocol):
    """No observation may escape without a policy-owned redactor."""

    def redact(self, text: str) -> str: ...


class WorkerPort(Protocol):
    async def start(self, session_id: str) -> None: ...

    async def render(self, session_id: str, html: str) -> str | None: ...

    async def observe(self, session_id: str) -> str: ...

    async def click(self, session_id: str, target: BrowserTarget, *, timeout_ms: int = 5000) -> str: ...

    async def submit(
        self,
        session_id: str,
        target: BrowserTarget,
        inputs: tuple[FormInput, ...] = (),
        *,
        timeout_ms: int = 5000,
    ) -> str: ...

    async def close(self, session_id: str) -> None: ...


ObserveTransportMode = Literal["ws_frames"]
PrivacyState = Literal["ALLOW", "PRIVACY_BLOCKED"]
ObserveState = Literal[
    "REQUESTED",
    "CONNECTING",
    "LIVE",
    "STALE",
    "PRIVACY_BLOCKED",
    "DISCONNECTED",
    "REVOKE_PENDING",
    "ENDED",
    "BLOCKED_UNSAFE",
]


@dataclass(frozen=True, slots=True)
class TabSummary:
    """Safe viewer-facing metadata for one tab inside a single BrowserSession."""

    tab_id: str
    title: str
    safe_origin: str | None
    active: bool
    page_generation: int


@dataclass(frozen=True, slots=True)
class PrivacyInspection:
    """Result of evaluating page + frame-tree sensitivity inside Browser Worker."""

    allowed: bool
    reason: str | None
    tab_id: str
    page_generation: int
    frame_count: int
    dom_signature: str
    safe_origin: str | None = None
    url: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class RawCaptureResult:
    """Bounded screenshot bytes captured inside Browser Worker; never logged or persisted."""

    data: bytes = field(repr=False)
    width: int
    height: int
    mime_type: Literal["image/jpeg", "image/webp"]
    tab_id: str
    page_generation: int


@dataclass(frozen=True, slots=True)
class CapturedFrame:
    """Fenced, volatile frame ready for relay to an authorized read-only viewer."""

    session_id: str
    tab_id: str
    frame_seq: int
    captured_at: str
    width: int
    height: int
    mime_type: Literal["image/jpeg", "image/webp"]
    session_generation: int
    page_generation: int
    privacy_state: Literal["ALLOW"]
    safe_origin: str | None
    data: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class FrameProducerConfig:
    """Resource and safety caps for Browser Live Observation frame production."""

    fps: float = 2.0
    max_fps: float = 5.0
    image_format: Literal["jpeg", "webp"] = "jpeg"
    quality: int = 70
    max_width: int = 1280
    max_height: int = 720
    max_frame_bytes: int = 512 * 1024
    max_queue_size: int = 2
    stale_after_seconds: float = 5.0
    max_viewers_per_session: int = 2

    def __post_init__(self) -> None:
        if not (0.2 <= self.fps <= self.max_fps <= 10.0):
            raise ValueError("invalid fps configuration")
        if self.image_format not in ("jpeg", "webp"):
            raise ValueError("invalid image_format")
        if not (1 <= self.quality <= 100):
            raise ValueError("invalid quality")
        if not (64 <= self.max_width <= 1920) or not (64 <= self.max_height <= 1080):
            raise ValueError("invalid max dimensions")
        if not (1024 <= self.max_frame_bytes <= 2 * 1024 * 1024):
            raise ValueError("invalid max_frame_bytes")
        if not (1 <= self.max_queue_size <= 8):
            raise ValueError("invalid max_queue_size")
        if not (1.0 <= self.stale_after_seconds <= 60.0):
            raise ValueError("invalid stale_after_seconds")
        if not (1 <= self.max_viewers_per_session <= 10):
            raise ValueError("invalid max_viewers_per_session")


class LiveObserveWorkerPort(Protocol):
    """Optional read-only frame/tab observation methods owned exclusively by Browser Worker."""

    async def list_tabs(self, session_id: str) -> list[TabSummary]: ...

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary: ...

    async def inspect_privacy(self, session_id: str, tab_id: str | None = None) -> PrivacyInspection: ...

    async def capture_frame(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format: Literal["jpeg", "webp"] = "jpeg",
        quality: int = 70,
        max_width: int = 1280,
        max_height: int = 720,
        max_bytes: int = 512 * 1024,
        skip_if_busy: bool = True,
    ) -> RawCaptureResult | None: ...


def validate_fixture_url(url: str, allowed_hosts: frozenset[str]) -> str:
    """Offline `fixture://` URLs ONLY; never a route to real hosts/private IPs."""
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or "\\" in url
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url)
    ):
        raise BrowserError("INVALID_FIXTURE_URL")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise BrowserError("INVALID_FIXTURE_URL") from exc
    if (
        parts.scheme != "fixture"
        or host is None
        or host not in allowed_hosts
        or parts.username is not None
        or parts.password is not None
        or port is not None
        or parts.fragment
        or not parts.netloc == host
    ):
        raise BrowserError("EGRESS_DENIED")
    return url


def validate_browser_url(
    url: str,
    allowed_fixture_hosts: frozenset[str],
    *,
    allowed_web_hosts: frozenset[str] = frozenset(),
    allow_https: bool = False,
    allow_http: bool = False,
) -> str:
    """Validate either an offline `fixture://` URL or an explicitly permitted `https://`/`http://` URL."""
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or "\\" in url
        or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url)
    ):
        raise BrowserError("INVALID_FIXTURE_URL")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise BrowserError("INVALID_FIXTURE_URL") from exc
    scheme = parts.scheme.lower()
    if scheme == "fixture":
        return validate_fixture_url(url, allowed_fixture_hosts)
    if scheme == "https":
        if not allow_https:
            raise BrowserError("EGRESS_DENIED")
    elif scheme == "http":
        if not allow_http:
            raise BrowserError("EGRESS_DENIED")
    else:
        raise BrowserError("EGRESS_DENIED")
    host = (parts.hostname or "").lower()
    if not host or parts.username is not None or parts.password is not None or not host.isascii():
        raise BrowserError("EGRESS_DENIED")
    if allowed_web_hosts and "*" not in allowed_web_hosts and host not in allowed_web_hosts:
        raise BrowserError("EGRESS_DENIED")
    if not allowed_web_hosts:
        raise BrowserError("EGRESS_DENIED")
    return url


IdFactory = Callable[[], str]


_EXTERNAL_COMMIT_DOM_TOKENS: frozenset[str] = frozenset(
    {
        "purchase",
        "checkout",
        "pay",
        "payment",
        "buy",
        "order",
        "place order",
        "submit",
        "delete",
        "remove",
        "destroy",
        "publish",
        "send",
        "transfer",
        "wire",
        "authorize",
        "approve",
        "revoke",
        "confirm",
        "close account",
        "change password",
        "book",
        "reserve",
    }
)


def classify_dom_side_effect(
    action: str,
    *,
    selector: str | None = None,
    label: str | None = None,
    dom_attributes: dict[str, object] | None = None,
    form_method: str | None = None,
    form_action: str | None = None,
    current_url: str | None = None,
) -> ActionSideEffectClass:
    """Classify browser action side-effect using DOM/form/URL context, not just tool name (R16-07)."""
    base = get_action_policy(action).side_effect_class
    if base == ActionSideEffectClass.EXTERNAL_COMMIT:
        return ActionSideEffectClass.EXTERNAL_COMMIT

    meth = (form_method or "").strip().upper()
    if meth in ("POST", "PUT", "PATCH", "DELETE"):
        return ActionSideEffectClass.EXTERNAL_COMMIT

    attrs = dom_attributes or {}
    attr_type = str(attrs.get("type") or "").strip().lower()
    if attr_type == "submit":
        return ActionSideEffectClass.EXTERNAL_COMMIT

    haystack_parts = [
        selector or "",
        label or "",
        form_action or "",
        str(attrs.get("aria-label") or ""),
        str(attrs.get("name") or ""),
        str(attrs.get("id") or ""),
        str(attrs.get("data-action") or ""),
        str(attrs.get("data-testid") or ""),
        str(attrs.get("value") or ""),
    ]
    haystack = " ".join(haystack_parts).lower()
    if any(tok in haystack for tok in _EXTERNAL_COMMIT_DOM_TOKENS):
        return ActionSideEffectClass.EXTERNAL_COMMIT

    url_low = (current_url or "").lower()
    if action in ("click", "press", "submit") and any(
        seg in url_low for seg in ("/checkout", "/payment", "/billing", "/transfer", "/delete", "/admin/delete")
    ):
        return ActionSideEffectClass.EXTERNAL_COMMIT

    return base
