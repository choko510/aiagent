"""Learned Browser Actions with sanitization, DOM/ARIA fingerprinting, RunFence, Gateway re-auth, postconditions, and drift fallback (BE-09 / R11 / LBA-001..014)."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from .contracts import ActionSideEffectClass, BrowserTarget, get_action_policy

# Hard-blocked mutating / high-risk actions that MUST NEVER be auto-replayed
# without fresh explicit approval.
FORBIDDEN_REPLAY_ACTIONS: frozenset[str] = frozenset(
    {
        "purchase",
        "checkout",
        "book",
        "reserve",
        "post",
        "submit",
        "send",
        "login",
        "authenticate",
        "grant_permission",
        "delete",
        "payment",
        "transfer",
        "wire",
        "publish",
        "close_account",
        "change_password",
    }
)

READ_ONLY_ACTIONS: frozenset[str] = frozenset(
    {
        "navigate",
        "scroll",
        "extract",
        "wait_selector",
        "wait",
        "snapshot",
        "click_filter",
        "dom_inspect",
        "page_content",
        "screenshot",
        "observe",
    }
)

# Non-destructive interactive UI actions eligible for validated learned replay
# when they do not escalate to EXTERNAL_COMMIT (e.g., filter clicks, search fills, dropdown selects).
INTERACTIVE_REPLAY_ACTIONS: frozenset[str] = frozenset({"click", "fill", "select", "press"})

_SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "auth",
        "authorization",
        "cookie",
        "cookies",
        "set_cookie",
        "set-cookie",
        "api_key",
        "apikey",
        "x-api-key",
        "access_token",
        "refresh_token",
        "session_token",
        "csrf",
        "otp",
        "pin",
        "cvv",
        "cvc",
        "card_number",
        "credit_card",
        "ssn",
        "private_key",
        "bearer",
        "storage_state",
        "storagestate",
    }
)

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_SENSITIVE_SELECTOR_RE = re.compile(
    r"(?:type\s*=\s*['\"]?password['\"]?|"
    r"\b(?:password|passwd|pwd|passcode|otp|totp|pin|cvv|cvc|ssn|credit\s*card|card\s*number|"
    r"secret(?:\s*key)?|api\s*key|auth(?:\s*token)?|token|bearer|cookie|private\s*key)\b)",
    re.IGNORECASE,
)


_SENSITIVE_AUTOCOMPLETE_VALUES: frozenset[str] = frozenset(
    {
        "current-password",
        "new-password",
        "one-time-code",
        "cc-number",
        "cc-csc",
        "cc-exp",
        "cc-exp-month",
        "cc-exp-year",
        "cc-name",
    }
)


def is_sensitive_dom_attributes(dom_attributes: dict[str, Any] | None) -> bool:
    """Detect sensitive input fields via DOM attributes even when the CSS selector is opaque (R16-08)."""
    if not dom_attributes:
        return False
    input_type = str(dom_attributes.get("type") or "").strip().lower()
    if input_type == "password":
        return True
    autocomplete = str(dom_attributes.get("autocomplete") or "").strip().lower()
    if autocomplete in _SENSITIVE_AUTOCOMPLETE_VALUES:
        return True
    for key in ("name", "id", "aria-label", "placeholder", "data-testid", "data-field"):
        raw_val = dom_attributes.get(key)
        if isinstance(raw_val, str) and raw_val.strip() and is_sensitive_selector(raw_val):
            return True
    if input_type == "hidden":
        name_val = str(dom_attributes.get("name") or "")
        if is_sensitive_selector(name_val) or "csrf" in name_val.lower():
            return True
    return False


def is_sensitive_selector(selector: str) -> bool:
    """Detect sensitive input selectors including underscore and camelCase forms."""
    if not selector:
        return False
    if _SENSITIVE_SELECTOR_RE.search(selector):
        return True
    normalized = _CAMEL_SPLIT_RE.sub(r"\1 \2", selector)
    normalized = re.sub(r"""[\-_./:#\[\]()"'=]+""", " ", normalized)
    return bool(_SENSITIVE_SELECTOR_RE.search(normalized))


_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Bearer / JWT / API tokens
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-~+/]+=*", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"),
    re.compile(r"\b(?:sk|pk|rk|ghp|gho|ghu|glpat|xoxb|xoxp|AIza)[A-Za-z0-9_\-]{12,}\b"),
    # Cookie / session headers & query/kv auth tokens
    re.compile(r"\b(?:sessionid|jsessionid|connect\.sid|auth_token|csrftoken)\s*=\s*[^;\s]+", re.IGNORECASE),
    re.compile(
        r"\b(?:access_token|refresh_token|id_token|api_key|apikey|session_token|token|password|passwd|secret)\s*=\s*[^&\s;]+",
        re.IGNORECASE,
    ),
    # Email PII
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    # US SSN
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    # 13-19 digit payment card numbers
    re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
)

_REDACTED_MARKER = "[REDACTED]"


class ReplayStatus(StrEnum):
    REPLAYED = "replayed"
    FALLBACK_DOM_DRIFT = "fallback_dom_drift"
    FALLBACK_STALE = "fallback_stale"
    FALLBACK_POSTCONDITION_FAILED = "fallback_postcondition_failed"
    FALLBACK_EXPIRED = "fallback_expired"
    REJECTED_UNAUTHORIZED = "rejected_unauthorized"
    REJECTED_FENCE = "rejected_fence"
    REJECTED_FORBIDDEN_ACTION = "rejected_forbidden_action"


class RecipeError(ValueError):
    """Raised when attempting to record an unsafe or invalid browser recipe."""


def _is_sensitive_key(key: str) -> bool:
    norm = key.strip().lower().replace("-", "_")
    if norm in _SENSITIVE_KEY_TOKENS:
        return True
    return any(
        tok in norm for tok in ("password", "passwd", "secret", "token", "cookie", "auth", "ssn", "cvv", "credit_card")
    )


def sanitize_text_value(value: str) -> str:
    """Redact credentials, tokens, cookies, and PII from a recorded string value."""
    out = value
    for pat in _SENSITIVE_VALUE_PATTERNS:
        out = pat.sub(_REDACTED_MARKER, out)
    return out


def sanitize_step_params(params: dict[str, Any], *, redact_fill_value: bool = False) -> dict[str, Any]:
    """Recursively strip/redact passwords, cookies, auth tokens, and PII from step parameters."""
    clean: dict[str, Any] = {}
    allow_literal = bool(params.get("allowLiteralValue") is True)
    for k, v in params.items():
        key_str = str(k)
        if _is_sensitive_key(key_str):
            continue
        if isinstance(v, str):
            sanitized_v = sanitize_text_value(v)
            if redact_fill_value and key_str == "value" and not allow_literal:
                clean[key_str] = _REDACTED_MARKER
            else:
                clean[key_str] = sanitized_v
        elif isinstance(v, dict):
            clean[key_str] = sanitize_step_params(v)
        elif isinstance(v, (list, tuple)):
            items: list[Any] = []
            for item in v:
                if isinstance(item, str):
                    items.append(sanitize_text_value(item))
                elif isinstance(item, dict):
                    items.append(sanitize_step_params(item))
                elif isinstance(item, (int, float, bool)) or item is None:
                    items.append(item)
            clean[key_str] = items
        elif isinstance(v, (int, float, bool)) or v is None:
            clean[key_str] = v
    return clean


def _normalize_origin(url_or_origin: str) -> str:
    raw = url_or_origin.strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}"
    return raw.rstrip("/").lower()


def _normalize_url_path(url_or_path: str) -> str:
    raw = url_or_path.strip()
    if not raw:
        return "/"
    parts = urlsplit(raw)
    if parts.scheme:
        return parts.path or "/"
    return raw if raw.startswith("/") else f"/{raw}"


@dataclass(frozen=True, slots=True)
class DomFingerprint:
    origin: str
    url_pattern: str
    dom_hash: str
    aria_hash: str
    landmarks: tuple[str, ...] = ()

    def matches(self, other: DomFingerprint) -> bool:
        return (
            _normalize_origin(self.origin) == _normalize_origin(other.origin)
            and self.url_pattern == other.url_pattern
            and self.dom_hash == other.dom_hash
            and self.aria_hash == other.aria_hash
        )


@dataclass(frozen=True, slots=True)
class RecordedBrowserStep:
    step_id: str
    action: str
    selector: str
    required_capability: str
    params: dict[str, Any] = field(default_factory=dict)
    kind: Literal["role", "label", "test_id", "css"] = "css"
    role_name: str | None = None
    side_effect_class: str = ActionSideEffectClass.READ_ONLY.value
    requires_approval: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "step_id": self.step_id,
            "action": self.action,
            "op": self.action,
            "selector": self.selector,
            "kind": self.kind,
            "required_capability": self.required_capability,
            "params": sanitize_step_params(dict(self.params), redact_fill_value=(self.action == "fill")),
            "side_effect_class": self.side_effect_class,
            "requires_approval": self.requires_approval,
        }
        if self.role_name is not None:
            out["role_name"] = self.role_name
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, index: int = 0) -> RecordedBrowserStep:
        action = str(raw.get("action") or raw.get("op") or "").strip().lower()
        selector = str(raw.get("selector") or "").strip()
        raw_kind = str(raw.get("kind") or "css").strip().lower()
        kind: Literal["role", "label", "test_id", "css"] = (
            raw_kind if raw_kind in ("role", "label", "test_id", "css") else "css"  # type: ignore[assignment]
        )
        role_name = str(raw["role_name"]) if raw.get("role_name") is not None else None
        raw_params_val = raw.get("params")
        raw_params: dict[str, Any] = dict(raw_params_val) if isinstance(raw_params_val, dict) else {}
        # Also carry through safe top-level action params (e.g. value/label/key/deltaY/condition)
        merged_params = dict(raw_params)
        for pkey in ("value", "label", "index", "key", "deltaY", "deltaX", "condition", "url", "intentHint"):
            if pkey in raw and pkey not in merged_params:
                merged_params[pkey] = raw[pkey]
        sanitized_params = sanitize_step_params(merged_params, redact_fill_value=(action == "fill"))
        cap = str(raw.get("required_capability") or ("browser.read" if action in READ_ONLY_ACTIONS else "browser.act"))
        sec = str(raw.get("side_effect_class") or "")
        req_app = bool(raw.get("requires_approval", False))
        if not sec:
            sec, req_app = classify_step_policy(
                action,
                selector=selector,
                kind=kind,
                role_name=role_name,
                intent_hint=str(sanitized_params.get("intentHint") or ""),
            )
        return cls(
            step_id=str(raw.get("step_id") or f"step-{index + 1}"),
            action=action,
            selector=selector,
            required_capability=cap,
            params=sanitized_params,
            kind=kind,
            role_name=role_name,
            side_effect_class=sec,
            requires_approval=req_app,
        )


def classify_step_policy(
    action: str,
    *,
    selector: str = "",
    kind: Literal["role", "label", "test_id", "css"] = "css",
    role_name: str | None = None,
    intent_hint: str = "",
) -> tuple[str, bool]:
    """Classify a step's side_effect_class and requires_approval using canonical ActionPolicy."""
    act = action.strip().lower()
    if act in FORBIDDEN_REPLAY_ACTIONS:
        return ActionSideEffectClass.EXTERNAL_COMMIT.value, True
    if act in ("extract", "wait_selector", "snapshot", "click_filter", "observe"):
        return ActionSideEffectClass.READ_ONLY.value, False
    target: BrowserTarget | None = None
    if selector.strip():
        try:
            target = BrowserTarget(kind, selector, role_name)
        except Exception:
            target = None
    try:
        policy = get_action_policy(act, target=target, intent_hint=intent_hint)
        return policy.side_effect_class.value, policy.requires_approval
    except Exception:
        if act in READ_ONLY_ACTIONS:
            return ActionSideEffectClass.READ_ONLY.value, False
        return ActionSideEffectClass.EXTERNAL_COMMIT.value, True


def sanitize_and_validate_step(
    step: RecordedBrowserStep,
    *,
    allow_state_mutating: bool = True,
    allow_approval_gated: bool = False,
) -> RecordedBrowserStep:
    """Validate action allowlist/blocklist and sanitize sensitive params/selectors."""
    act = step.action.strip().lower()
    if not act:
        raise RecipeError("step action must be non-empty")
    if act != "navigate" and (
        is_sensitive_selector(step.selector or "") or (step.role_name and is_sensitive_selector(step.role_name))
    ):
        raise RecipeError(f"sensitive input selector {step.selector!r} cannot be recorded")

    if act in FORBIDDEN_REPLAY_ACTIONS:
        if not allow_approval_gated:
            raise RecipeError(f"action {step.action!r} is forbidden for learned browser replay")
        sec = ActionSideEffectClass.EXTERNAL_COMMIT.value
        req_approval = True
    elif act in READ_ONLY_ACTIONS:
        sec, req_approval = classify_step_policy(
            act,
            selector=step.selector,
            kind=step.kind,
            role_name=step.role_name,
            intent_hint=str(step.params.get("intentHint") or ""),
        )
    elif act in INTERACTIVE_REPLAY_ACTIONS:
        if not allow_state_mutating:
            raise RecipeError(f"action {step.action!r} is forbidden for read-only learned browser replay")
        sec, req_approval = classify_step_policy(
            act,
            selector=step.selector,
            kind=step.kind,
            role_name=step.role_name,
            intent_hint=str(step.params.get("intentHint") or ""),
        )
        if (sec == ActionSideEffectClass.EXTERNAL_COMMIT.value or req_approval) and not allow_approval_gated:
            raise RecipeError(
                f"action {step.action!r} targeting {step.selector!r} escalates to external_commit and is forbidden without approval gating"
            )
    else:
        raise RecipeError(f"action {step.action!r} is forbidden for learned browser replay")

    clean_params = sanitize_step_params(dict(step.params))
    clean_selector = sanitize_text_value(step.selector)
    clean_role_name = sanitize_text_value(step.role_name) if step.role_name is not None else None
    return RecordedBrowserStep(
        step_id=step.step_id,
        action=act,
        selector=clean_selector,
        required_capability=step.required_capability,
        params=clean_params,
        kind=step.kind,
        role_name=clean_role_name,
        side_effect_class=sec,
        requires_approval=req_approval or step.requires_approval,
    )


def validate_and_sanitize_steps(
    steps: Sequence[RecordedBrowserStep | dict[str, Any]],
    *,
    allow_state_mutating: bool = True,
    allow_approval_gated: bool = False,
) -> tuple[tuple[RecordedBrowserStep, ...], str, bool]:
    """Validate and sanitize a sequence of steps, returning (steps, aggregate_side_effect_class, requires_approval)."""
    if not steps:
        raise RecipeError("learned action must contain at least one step")
    sanitized: list[RecordedBrowserStep] = []
    agg_sec = ActionSideEffectClass.READ_ONLY.value
    agg_approval = False
    for idx, raw in enumerate(steps):
        step_obj = raw if isinstance(raw, RecordedBrowserStep) else RecordedBrowserStep.from_dict(raw, index=idx)
        clean = sanitize_and_validate_step(
            step_obj,
            allow_state_mutating=allow_state_mutating,
            allow_approval_gated=allow_approval_gated,
        )
        sanitized.append(clean)
        if clean.side_effect_class == ActionSideEffectClass.EXTERNAL_COMMIT.value:
            agg_sec = ActionSideEffectClass.EXTERNAL_COMMIT.value
        elif (
            clean.side_effect_class == ActionSideEffectClass.STATE_MUTATING.value
            and agg_sec != ActionSideEffectClass.EXTERNAL_COMMIT.value
        ):
            agg_sec = ActionSideEffectClass.STATE_MUTATING.value
        if clean.requires_approval:
            agg_approval = True
    return tuple(sanitized), agg_sec, agg_approval


@dataclass(frozen=True, slots=True)
class ActionPreconditions:
    origin: str
    url_path_pattern: str = "/"
    required_selectors: tuple[str, ...] = ()
    required_landmarks: tuple[str, ...] = ()
    min_landmark_overlap: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": _normalize_origin(self.origin),
            "url_path_pattern": self.url_path_pattern,
            "required_selectors": list(self.required_selectors),
            "required_landmarks": list(self.required_landmarks),
            "min_landmark_overlap": self.min_landmark_overlap,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, default_origin: str = "") -> ActionPreconditions:
        return cls(
            origin=_normalize_origin(str(raw.get("origin") or default_origin)),
            url_path_pattern=str(raw.get("url_path_pattern") or "/"),
            required_selectors=tuple(str(s) for s in (raw.get("required_selectors") or ())),
            required_landmarks=tuple(str(s) for s in (raw.get("required_landmarks") or ())),
            min_landmark_overlap=float(raw.get("min_landmark_overlap", 1.0)),
        )


@dataclass(frozen=True, slots=True)
class ActionPostcondition:
    expected_url_prefix: str | None = None
    required_text_substrings: tuple[str, ...] = ()
    forbidden_text_substrings: tuple[str, ...] = ()
    required_selectors: tuple[str, ...] = ()
    custom_check: Callable[[dict[str, Any]], bool] | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "expected_url_prefix": self.expected_url_prefix,
            "required_text_substrings": list(self.required_text_substrings),
            "forbidden_text_substrings": list(self.forbidden_text_substrings),
            "required_selectors": list(self.required_selectors),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ActionPostcondition:
        return cls(
            expected_url_prefix=str(raw["expected_url_prefix"]) if raw.get("expected_url_prefix") else None,
            required_text_substrings=tuple(str(s) for s in (raw.get("required_text_substrings") or ())),
            forbidden_text_substrings=tuple(str(s) for s in (raw.get("forbidden_text_substrings") or ())),
            required_selectors=tuple(str(s) for s in (raw.get("required_selectors") or ())),
        )


@dataclass(slots=True)
class LearnedActionRecord:
    """Canonical R11 Learned Browser Action record (LBA-001..014)."""

    action_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    origin: str
    intent: str
    steps: tuple[RecordedBrowserStep, ...]
    preconditions: ActionPreconditions
    postconditions: ActionPostcondition
    selector: str
    dom_fingerprint: str
    aria_fingerprint: str
    version: int
    side_effect_class: str
    requires_approval: bool
    created_at: str
    updated_at: str
    expires_at: str | None = None
    active: bool = True
    landmarks: tuple[str, ...] = ()
    requires_reauthorization: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "tenant_id": self.tenant_id,
            "owner_id": self.owner_id,
            "workspace_id": self.workspace_id,
            "origin": self.origin,
            "intent": self.intent,
            "steps": [s.to_dict() for s in self.steps],
            "preconditions": self.preconditions.to_dict(),
            "postconditions": self.postconditions.to_dict(),
            "selector": self.selector,
            "dom_fingerprint": self.dom_fingerprint,
            "aria_fingerprint": self.aria_fingerprint,
            "version": self.version,
            "side_effect_class": self.side_effect_class,
            "requires_approval": self.requires_approval,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
            "active": self.active,
            "landmarks": list(self.landmarks),
            "requires_reauthorization": self.requires_reauthorization,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LearnedActionRecord:
        origin = _normalize_origin(str(raw.get("origin") or ""))
        steps = tuple(RecordedBrowserStep.from_dict(s, index=i) for i, s in enumerate(raw.get("steps") or ()))
        return cls(
            action_id=str(raw["action_id"]),
            tenant_id=str(raw["tenant_id"]),
            owner_id=str(raw["owner_id"]),
            workspace_id=str(raw.get("workspace_id") or ""),
            origin=origin,
            intent=str(raw["intent"]),
            steps=steps,
            preconditions=ActionPreconditions.from_dict(raw.get("preconditions") or {}, default_origin=origin),
            postconditions=ActionPostcondition.from_dict(raw.get("postconditions") or {}),
            selector=str(raw.get("selector") or (steps[0].selector if steps else "")),
            dom_fingerprint=str(raw["dom_fingerprint"]),
            aria_fingerprint=str(raw.get("aria_fingerprint") or ""),
            version=int(raw.get("version") or 1),
            side_effect_class=str(raw.get("side_effect_class") or ActionSideEffectClass.READ_ONLY.value),
            requires_approval=bool(raw.get("requires_approval", False)),
            created_at=str(raw.get("created_at") or datetime.now(UTC).isoformat()),
            updated_at=str(raw.get("updated_at") or datetime.now(UTC).isoformat()),
            expires_at=str(raw["expires_at"]) if raw.get("expires_at") else None,
            active=bool(raw.get("active", True)),
            landmarks=tuple(str(x) for x in (raw.get("landmarks") or ())),
            requires_reauthorization=bool(raw.get("requires_reauthorization", True)),
        )


@dataclass(frozen=True, slots=True)
class LearnedReplayResult:
    """Structured outcome for R11 validated learned browser action replay (LBA-004..007)."""

    status: Literal["replayed", "fallback_required", "denied"]
    reason: str
    action_id: str | None = None
    version: int = 0
    steps_executed: int = 0
    outputs: list[dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    drift_details: dict[str, Any] = field(default_factory=dict)
    postcondition_verified: bool = False
    fallback_recommended: bool = False


def compute_structural_dom_fingerprint(
    *,
    origin: str,
    url_path: str = "/",
    elements: Sequence[Any] = (),
    title: str = "",
) -> DomFingerprint:
    """Compute a deterministic SHA-256 structural DOM & ARIA fingerprint from interactive landmarks."""
    norm_origin = _normalize_origin(origin)
    norm_path = _normalize_url_path(url_path)

    structural_items: list[dict[str, Any]] = []
    aria_items: list[tuple[str, str, str]] = []
    landmarks: list[str] = []

    for el in elements:
        if isinstance(el, dict):
            tag = str(el.get("tag") or "").lower()
            role = str(el.get("role") or "").lower()
            test_id = str(el.get("testId") or el.get("test_id") or "")
            input_type = str(el.get("inputType") or el.get("input_type") or "").lower()
            visible = bool(el.get("visible", True))
            enabled = bool(el.get("enabled", True))
            # Never include raw values or secrets in structural fingerprint
            raw_name = str(el.get("name") or "")
            safe_name = "" if input_type == "password" else sanitize_text_value(raw_name)[:80]
        else:
            tag = str(getattr(el, "tag", "") or "").lower()
            role = str(getattr(el, "role", "") or "").lower()
            test_id = str(getattr(el, "test_id", "") or "")
            input_type = str(getattr(el, "input_type", "") or "").lower()
            visible = bool(getattr(el, "visible", True))
            enabled = bool(getattr(el, "enabled", True))
            raw_name = str(getattr(el, "name", "") or "")
            safe_name = "" if input_type == "password" else sanitize_text_value(raw_name)[:80]

        structural_items.append(
            {
                "tag": tag,
                "role": role,
                "test_id": test_id,
                "input_type": input_type,
                "name": safe_name,
                "visible": visible,
                "enabled": enabled,
            }
        )
        aria_items.append((tag, role, test_id))
        if test_id:
            landmarks.append(f"test_id:{test_id}")
        elif role and safe_name:
            landmarks.append(f"role:{role}:{safe_name}")
        elif tag and input_type:
            landmarks.append(f"tag:{tag}[type={input_type}]")
        elif tag:
            landmarks.append(f"tag:{tag}")

    dom_payload = json.dumps(
        {
            "origin": norm_origin,
            "path": norm_path,
            "title": sanitize_text_value(title)[:120],
            "elements": structural_items,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    aria_payload = json.dumps(
        {"origin": norm_origin, "path": norm_path, "aria": aria_items},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return DomFingerprint(
        origin=norm_origin,
        url_pattern=norm_path,
        dom_hash=hashlib.sha256(dom_payload).hexdigest(),
        aria_hash=hashlib.sha256(aria_payload).hexdigest(),
        landmarks=tuple(dict.fromkeys(landmarks)),
    )


def _path_matches(pattern: str, live_path: str) -> bool:
    pat = pattern.strip() or "/"
    live = _normalize_url_path(live_path)
    if pat in ("*", live):
        return True
    if pat.endswith("*"):
        return live.startswith(pat[:-1])
    return live == pat


def evaluate_dom_drift(
    *,
    expected_fingerprint: str,
    live_fingerprint: DomFingerprint,
    preconditions: ActionPreconditions,
    expected_landmarks: tuple[str, ...] = (),
    live_present_selectors: frozenset[str] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Detect origin, path, DOM hash, or precondition selector/landmark drift before replay."""
    details: dict[str, Any] = {
        "expectedOrigin": _normalize_origin(preconditions.origin),
        "liveOrigin": _normalize_origin(live_fingerprint.origin),
        "expectedPathPattern": preconditions.url_path_pattern,
        "livePath": live_fingerprint.url_pattern,
        "expectedDomFingerprint": expected_fingerprint,
        "liveDomFingerprint": live_fingerprint.dom_hash,
    }
    if _normalize_origin(preconditions.origin) != _normalize_origin(live_fingerprint.origin):
        details["driftKind"] = "origin_mismatch"
        return True, details
    if not _path_matches(preconditions.url_path_pattern, live_fingerprint.url_pattern):
        details["driftKind"] = "url_path_mismatch"
        return True, details
    if live_present_selectors is not None and preconditions.required_selectors:
        missing_selectors = [s for s in preconditions.required_selectors if s not in live_present_selectors]
        if missing_selectors:
            details["driftKind"] = "missing_required_selectors"
            details["missingSelectors"] = missing_selectors
            return True, details
    if preconditions.required_landmarks:
        live_lm = set(live_fingerprint.landmarks)
        missing_lm = [lm for lm in preconditions.required_landmarks if lm not in live_lm]
        if missing_lm:
            details["driftKind"] = "missing_required_landmarks"
            details["missingLandmarks"] = missing_lm
            return True, details
    if expected_fingerprint != live_fingerprint.dom_hash:
        overlap = 0.0
        if expected_landmarks:
            exp_set = set(expected_landmarks)
            live_set = set(live_fingerprint.landmarks)
            overlap = len(exp_set & live_set) / max(len(exp_set), 1)
        details["landmarkOverlap"] = round(overlap, 4)
        details["driftKind"] = "dom_fingerprint_mismatch"
        return True, details
    return False, details


def verify_postconditions(
    postcondition: ActionPostcondition,
    *,
    observation_text: str = "",
    current_url: str = "",
    present_selectors: frozenset[str] | None = None,
    outputs: list[dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    """Verify postconditions after learned action replay (LBA-006)."""
    if postcondition.expected_url_prefix and not current_url.startswith(postcondition.expected_url_prefix):
        return False, f"expected URL prefix {postcondition.expected_url_prefix!r} not met"
    for req in postcondition.required_text_substrings:
        if req not in observation_text:
            return False, f"required postcondition text {req!r} missing"
    for forb in postcondition.forbidden_text_substrings:
        if forb in observation_text:
            return False, f"forbidden postcondition text {forb!r} present"
    if postcondition.required_selectors and present_selectors is not None:
        missing = [s for s in postcondition.required_selectors if s not in present_selectors]
        if missing:
            return False, f"required postcondition selectors missing: {missing!r}"
    if postcondition.custom_check is not None:
        ok = bool(
            postcondition.custom_check(
                {
                    "observation_text": observation_text,
                    "current_url": current_url,
                    "present_selectors": present_selectors,
                    "outputs": outputs or [],
                }
            )
        )
        if not ok:
            return False, "custom postcondition check failed"
    return True, "ok"


def serialize_record_to_pg_steps(record: LearnedActionRecord) -> list[dict[str, Any]]:
    """Serialize a LearnedActionRecord into a JSON-array `steps_json` compatible with agent.learned_browser_actions."""
    raw_steps = [s.to_dict() for s in record.steps]
    if raw_steps:
        raw_steps[0] = {
            **raw_steps[0],
            "_lba_meta": {
                "version": record.version,
                "selector": record.selector,
                "aria_fingerprint": record.aria_fingerprint,
                "side_effect_class": record.side_effect_class,
                "requires_approval": record.requires_approval,
                "preconditions": record.preconditions.to_dict(),
                "postconditions": record.postconditions.to_dict(),
                "landmarks": list(record.landmarks),
                "requires_reauthorization": record.requires_reauthorization,
            },
        }
    return raw_steps


def deserialize_pg_row_to_record(row: Any) -> LearnedActionRecord:
    """Reconstruct a LearnedActionRecord from an agent.learned_browser_actions row (dict or sequence)."""
    if isinstance(row, dict):
        action_id = str(row["id"])
        tenant_id = str(row.get("tenant_id") or "")
        owner_id = str(row.get("owner_user_id") or "")
        workspace_id = str(row.get("workspace_id") or "")
        origin = _normalize_origin(str(row.get("origin") or ""))
        intent = str(row.get("action_name") or "")
        dom_fp = str(row.get("dom_fingerprint") or "")
        steps_raw = row.get("steps_json") or []
        active = bool(row.get("active", True))
        expires_at = str(row["expires_at"]) if row.get("expires_at") is not None else None
        created_at = str(row["created_at"]) if row.get("created_at") is not None else datetime.now(UTC).isoformat()
        updated_at = str(row["updated_at"]) if row.get("updated_at") is not None else created_at
    else:
        raise RecipeError("PG row must be a dict-like mapping")

    if isinstance(steps_raw, str):
        steps_raw = json.loads(steps_raw)
    steps_list = list(steps_raw)
    meta: dict[str, Any] = {}
    cleaned_dicts: list[dict[str, Any]] = []
    for idx, item in enumerate(steps_list):
        if not isinstance(item, dict):
            continue
        copy_item = dict(item)
        if idx == 0 and isinstance(copy_item.get("_lba_meta"), dict):
            meta = dict(copy_item.pop("_lba_meta"))
        cleaned_dicts.append(copy_item)

    steps = tuple(RecordedBrowserStep.from_dict(d, index=i) for i, d in enumerate(cleaned_dicts))
    preconditions = ActionPreconditions.from_dict(meta.get("preconditions") or {}, default_origin=origin)
    postconditions = ActionPostcondition.from_dict(meta.get("postconditions") or {})
    sec = str(meta.get("side_effect_class") or "")
    req_app = bool(meta.get("requires_approval", False))
    if not sec:
        if any(s.side_effect_class == ActionSideEffectClass.EXTERNAL_COMMIT.value for s in steps):
            sec = ActionSideEffectClass.EXTERNAL_COMMIT.value
            req_app = True
        elif any(s.side_effect_class == ActionSideEffectClass.STATE_MUTATING.value for s in steps):
            sec = ActionSideEffectClass.STATE_MUTATING.value
        else:
            sec = ActionSideEffectClass.READ_ONLY.value

    return LearnedActionRecord(
        action_id=action_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        origin=origin,
        intent=intent,
        steps=steps,
        preconditions=preconditions,
        postconditions=postconditions,
        selector=str(meta.get("selector") or (steps[0].selector if steps else "")),
        dom_fingerprint=dom_fp,
        aria_fingerprint=str(meta.get("aria_fingerprint") or ""),
        version=int(meta.get("version") or 1),
        side_effect_class=sec,
        requires_approval=req_app or any(s.requires_approval for s in steps),
        created_at=created_at,
        updated_at=updated_at,
        expires_at=expires_at,
        active=active,
        landmarks=tuple(str(x) for x in (meta.get("landmarks") or ())),
        requires_reauthorization=bool(meta.get("requires_reauthorization", True)),
    )


@dataclass(slots=True)
class BrowserRecipe:
    recipe_id: str
    tenant_id: str
    owner_id: str
    purpose: str
    fingerprint: DomFingerprint
    steps: tuple[RecordedBrowserStep, ...]
    read_only: bool = True
    stale: bool = False
    replays_attempted: int = 0
    replays_succeeded: int = 0
    llm_calls_saved: int = 0


@dataclass(frozen=True, slots=True)
class RunSessionFence:
    run_id: str
    session_id: str
    tenant_id: str
    owner_id: str
    active: bool = True
    lease_epoch: str | None = None
    workspace_id: str | None = None


@dataclass(frozen=True, slots=True)
class ReplayOutcome:
    status: ReplayStatus
    outputs: list[dict[str, Any]] = field(default_factory=list)
    llm_calls_saved: int = 0
    elapsed_ms: float = 0.0
    reason: str = ""


StepAuthorizeFn = Callable[[RunSessionFence, RecordedBrowserStep], Awaitable[bool]]
StepExecuteFn = Callable[[RunSessionFence, RecordedBrowserStep], Awaitable[dict[str, Any]]]
OriginAuthorizeFn = Callable[[RunSessionFence, str], Awaitable[bool]]
ApprovalAuthorizeFn = Callable[[RunSessionFence, RecordedBrowserStep], Awaitable[bool]]
PostconditionObserveFn = Callable[[RunSessionFence], Awaitable[dict[str, Any]]]


_LOGIN_OR_AUTH_ACTIONS: frozenset[str] = frozenset({"login", "authenticate", "change_password"})


def _is_sensitive_run_step(raw: RecordedBrowserStep | dict[str, Any]) -> bool:
    """Returns True when a recorded run step is a login/auth input or targets a sensitive DOM field."""
    if isinstance(raw, RecordedBrowserStep):
        act = raw.action.strip().lower()
        if act in _LOGIN_OR_AUTH_ACTIONS:
            return True
        if act != "navigate" and (
            is_sensitive_selector(raw.selector or "") or (raw.role_name and is_sensitive_selector(raw.role_name))
        ):
            return True
        dom_attrs = raw.params.get("dom_attributes") or raw.params.get("domAttributes")
        return bool(isinstance(dom_attrs, dict) and is_sensitive_dom_attributes(dom_attrs))

    act = str(raw.get("action") or raw.get("op") or "").strip().lower()
    if act in _LOGIN_OR_AUTH_ACTIONS:
        return True
    selector = str(raw.get("selector") or "").strip()
    role_name = str(raw.get("role_name") or "").strip()
    if act != "navigate" and (is_sensitive_selector(selector) or (role_name and is_sensitive_selector(role_name))):
        return True
    for attr_key in ("dom_attributes", "domAttributes", "attributes"):
        dom_attrs = raw.get(attr_key)
        if isinstance(dom_attrs, dict) and is_sensitive_dom_attributes(dom_attrs):
            return True
    params = raw.get("params")
    if isinstance(params, dict):
        for attr_key in ("dom_attributes", "domAttributes", "attributes"):
            dom_attrs = params.get(attr_key)
            if isinstance(dom_attrs, dict) and is_sensitive_dom_attributes(dom_attrs):
                return True
        intent_hint = str(params.get("intentHint") or raw.get("intentHint") or "").strip().lower()
        if any(tok in intent_hint for tok in ("login", "sign_in", "signin", "password", "authenticate")):
            return True
    return False


def sanitize_run_to_learned_action_candidate(
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str = "",
    origin: str,
    intent: str,
    fingerprint: DomFingerprint,
    steps: Sequence[RecordedBrowserStep | dict[str, Any]],
    verified_run: bool = True,
    preconditions: ActionPreconditions | None = None,
    postconditions: ActionPostcondition | None = None,
    expires_at: str | None = None,
    allow_state_mutating: bool = False,
    allow_approval_gated: bool = False,
    action_id: str | None = None,
) -> LearnedActionRecord:
    """Convert a verified browser run into a sanitized LearnedActionRecord candidate (CAMP-B R11).

    Strips login inputs, passwords, cookies, auth tokens, bearer headers, and sensitive DOM fields,
    enforces the read-only allowlist by default, and always marks requires_reauthorization=True.
    """
    if not verified_run:
        raise RecipeError("only verified browser runs can be converted into learned action candidates")
    norm_origin = _normalize_origin(origin or fingerprint.origin)
    if not norm_origin:
        raise RecipeError("origin must be non-empty")

    filtered_steps: list[RecordedBrowserStep | dict[str, Any]] = []
    for raw in steps:
        if _is_sensitive_run_step(raw):
            continue
        if isinstance(raw, dict):
            cleaned_raw: dict[str, Any] = {}
            for k, v in raw.items():
                ks = str(k)
                if _is_sensitive_key(ks) or ks in ("headers", "cookies", "storage_state", "storageState"):
                    # Preserve non-sensitive headers only after stripping auth/cookie/token keys
                    if ks == "headers" and isinstance(v, dict):
                        safe_headers = sanitize_step_params(v)
                        if safe_headers:
                            cleaned_raw[ks] = safe_headers
                    continue
                if ks in ("dom_attributes", "domAttributes", "attributes"):
                    continue
                if isinstance(v, str):
                    cleaned_raw[ks] = sanitize_text_value(v)
                elif isinstance(v, dict):
                    cleaned_raw[ks] = sanitize_step_params(v)
                else:
                    cleaned_raw[ks] = v
            filtered_steps.append(cleaned_raw)
        else:
            filtered_steps.append(
                RecordedBrowserStep(
                    step_id=raw.step_id,
                    action=raw.action,
                    selector=sanitize_text_value(raw.selector),
                    required_capability=raw.required_capability,
                    params=sanitize_step_params(dict(raw.params), redact_fill_value=(raw.action == "fill")),
                    kind=raw.kind,
                    role_name=sanitize_text_value(raw.role_name) if raw.role_name is not None else None,
                    side_effect_class=raw.side_effect_class,
                    requires_approval=raw.requires_approval,
                )
            )

    if not filtered_steps:
        raise RecipeError("no safe non-sensitive steps remain after sanitizing browser run")

    sanitized_steps, side_effect_class, requires_approval = validate_and_sanitize_steps(
        filtered_steps,
        allow_state_mutating=allow_state_mutating,
        allow_approval_gated=allow_approval_gated,
    )
    now_iso = datetime.now(UTC).isoformat()
    pre = preconditions or ActionPreconditions(
        origin=norm_origin,
        url_path_pattern=fingerprint.url_pattern,
        required_selectors=tuple(s.selector for s in sanitized_steps if s.selector and s.action != "navigate"),
        required_landmarks=fingerprint.landmarks,
    )
    post = postconditions or ActionPostcondition()
    return LearnedActionRecord(
        action_id=action_id or str(uuid.uuid4()),
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        origin=norm_origin,
        intent=intent,
        steps=sanitized_steps,
        preconditions=pre,
        postconditions=post,
        selector=sanitized_steps[0].selector,
        dom_fingerprint=fingerprint.dom_hash,
        aria_fingerprint=fingerprint.aria_hash,
        version=1,
        side_effect_class=side_effect_class,
        requires_approval=requires_approval,
        created_at=now_iso,
        updated_at=now_iso,
        expires_at=expires_at,
        active=True,
        landmarks=fingerprint.landmarks,
        requires_reauthorization=True,
    )


async def verify_replay_authority(
    *,
    record: LearnedActionRecord,
    fence: RunSessionFence,
    current_origin: str,
    authorize_step: StepAuthorizeFn,
    current_workspace_id: str | None = None,
    authorize_origin: OriginAuthorizeFn | None = None,
    authorize_approval: ApprovalAuthorizeFn | None = None,
    revoked_action_ids: frozenset[str] | set[str] = frozenset(),
) -> tuple[bool, str, dict[str, Any]]:
    """Enforce RunSessionFence, owner/workspace/origin match, non-revoked status, and per-step ToolGateway re-auth (CAMP-B R11)."""
    if not record.active or record.action_id in revoked_action_ids:
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "action_revoked_or_inactive"}

    if record.expires_at:
        try:
            exp_dt = datetime.fromisoformat(record.expires_at.replace("Z", "+00:00"))
            if exp_dt <= datetime.now(UTC):
                return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "action_expired"}
        except ValueError:
            return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "action_expiry_invalid"}

    if not fence.active or fence.tenant_id != record.tenant_id or fence.owner_id != record.owner_id:
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "fence_inactive_or_scope_mismatch"}

    effective_ws = current_workspace_id if current_workspace_id is not None else fence.workspace_id
    if record.workspace_id and effective_ws != record.workspace_id:
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "workspace_mismatch"}

    if _normalize_origin(current_origin) != _normalize_origin(record.origin):
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "origin_mismatch"}

    if authorize_origin is not None and not await authorize_origin(fence, record.origin):
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "origin_policy_denied"}

    if not record.steps:
        return False, "REPLAY_AUTHORIZATION_DENIED", {"denialReason": "empty_steps"}

    authorized_steps: list[str] = []
    for step in record.steps:
        step_act = step.action.strip().lower()
        step_sec, policy_req_approval = classify_step_policy(
            step_act,
            selector=step.selector,
            kind=step.kind,
            role_name=step.role_name,
            intent_hint=str(step.params.get("intentHint") or ""),
        )
        needs_approval = (
            step.requires_approval
            or policy_req_approval
            or record.requires_approval
            or step_act in FORBIDDEN_REPLAY_ACTIONS
            or step_sec == ActionSideEffectClass.EXTERNAL_COMMIT.value
        )
        if needs_approval and (authorize_approval is None or not await authorize_approval(fence, step)):
            return (
                False,
                "REPLAY_AUTHORIZATION_DENIED",
                {"denialReason": "approval_required_or_revoked", "stepId": step.step_id, "action": step_act},
            )
        if not await authorize_step(fence, step):
            return (
                False,
                "REPLAY_AUTHORIZATION_DENIED",
                {"denialReason": "step_authorization_denied", "stepId": step.step_id},
            )
        authorized_steps.append(step.step_id)

    return True, "authorized", {"stepsAuthorized": len(authorized_steps), "stepIds": authorized_steps}


class LearnedBrowserActionEngine:
    """Records verified browser action recipes and replays them deterministically under strict security checks."""

    def __init__(self, *, persistence_path: Path | None = None) -> None:
        self._recipes: dict[str, BrowserRecipe] = {}
        self._records: dict[str, LearnedActionRecord] = {}
        self._version_counters: dict[tuple[str, str, str, str], int] = {}
        self._persistence_path = persistence_path
        if persistence_path is not None and persistence_path.is_file():
            self.load_from_file(persistence_path)

    def save_to_file(self, path: Path | None = None) -> None:
        target = path or self._persistence_path
        if target is None:
            return
        payload = {
            "records": [rec.to_dict() for rec in self._records.values()],
            "versions": {f"{k[0]}|{k[1]}|{k[2]}|{k[3]}": v for k, v in self._version_counters.items()},
        }
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def load_from_file(self, path: Path | None = None) -> int:
        target = path or self._persistence_path
        if target is None or not target.is_file():
            return 0
        raw = json.loads(target.read_text(encoding="utf-8"))
        loaded = 0
        for item in raw.get("records") or ():
            rec = LearnedActionRecord.from_dict(item)
            self._records[rec.action_id] = rec
            key = (rec.tenant_id, rec.owner_id, rec.origin, rec.intent)
            self._version_counters[key] = max(self._version_counters.get(key, 0), rec.version)
            loaded += 1
        return loaded

    def record_action(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str = "",
        origin: str,
        intent: str,
        fingerprint: DomFingerprint,
        steps: Sequence[RecordedBrowserStep | dict[str, Any]],
        preconditions: ActionPreconditions | None = None,
        postconditions: ActionPostcondition | None = None,
        expires_at: str | None = None,
        allow_state_mutating: bool = True,
        allow_approval_gated: bool = False,
        action_id: str | None = None,
    ) -> LearnedActionRecord:
        """Record a sanitized, versioned R11 Learned Browser Action."""
        sanitized_steps, side_effect_class, requires_approval = validate_and_sanitize_steps(
            steps,
            allow_state_mutating=allow_state_mutating,
            allow_approval_gated=allow_approval_gated,
        )
        norm_origin = _normalize_origin(origin or fingerprint.origin)
        if not norm_origin:
            raise RecipeError("origin must be non-empty")
        key = (tenant_id, owner_id, norm_origin, intent)
        next_version = self._version_counters.get(key, 0) + 1
        self._version_counters[key] = next_version

        now_iso = datetime.now(UTC).isoformat()
        pre = preconditions or ActionPreconditions(
            origin=norm_origin,
            url_path_pattern=fingerprint.url_pattern,
            required_selectors=tuple(s.selector for s in sanitized_steps if s.selector and s.action != "navigate"),
            required_landmarks=fingerprint.landmarks,
        )
        post = postconditions or ActionPostcondition()
        rec = LearnedActionRecord(
            action_id=action_id or str(uuid.uuid4()),
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            origin=norm_origin,
            intent=intent,
            steps=sanitized_steps,
            preconditions=pre,
            postconditions=post,
            selector=sanitized_steps[0].selector,
            dom_fingerprint=fingerprint.dom_hash,
            aria_fingerprint=fingerprint.aria_hash,
            version=next_version,
            side_effect_class=side_effect_class,
            requires_approval=requires_approval,
            created_at=now_iso,
            updated_at=now_iso,
            expires_at=expires_at,
            active=True,
            landmarks=fingerprint.landmarks,
        )
        self._records[rec.action_id] = rec
        if self._persistence_path is not None:
            self.save_to_file()
        return rec

    def register_record(self, record: LearnedActionRecord) -> None:
        """Register an already-loaded LearnedActionRecord (e.g. from PostgreSQL after restart)."""
        self._records[record.action_id] = record
        key = (record.tenant_id, record.owner_id, record.origin, record.intent)
        self._version_counters[key] = max(self._version_counters.get(key, 0), record.version)

    def get_action(self, action_id: str) -> LearnedActionRecord | None:
        return self._records.get(action_id)

    def get_latest_action(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        origin: str,
        intent: str,
    ) -> LearnedActionRecord | None:
        norm_origin = _normalize_origin(origin)
        candidates = [
            rec
            for rec in self._records.values()
            if rec.active
            and rec.tenant_id == tenant_id
            and rec.owner_id == owner_id
            and rec.origin == norm_origin
            and rec.intent == intent
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda r: (r.version, r.updated_at), reverse=True)
        return candidates[0]

    def list_actions(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        origin: str | None = None,
        include_inactive: bool = False,
    ) -> list[LearnedActionRecord]:
        norm_origin = _normalize_origin(origin) if origin else None
        out = [
            rec
            for rec in self._records.values()
            if rec.tenant_id == tenant_id
            and rec.owner_id == owner_id
            and (include_inactive or rec.active)
            and (norm_origin is None or rec.origin == norm_origin)
        ]
        out.sort(key=lambda r: (r.intent, r.version), reverse=True)
        return out

    def invalidate_action(self, action_id: str) -> bool:
        rec = self._records.get(action_id)
        if rec is None:
            return False
        rec.active = False
        rec.updated_at = datetime.now(UTC).isoformat()
        if self._persistence_path is not None:
            self.save_to_file()
        return True

    async def replay_action(
        self,
        *,
        action_id: str | None = None,
        record: LearnedActionRecord | None = None,
        fence: RunSessionFence,
        live_fingerprint: DomFingerprint,
        authorize_step: StepAuthorizeFn,
        execute_step: StepExecuteFn,
        authorize_origin: OriginAuthorizeFn | None = None,
        authorize_approval: ApprovalAuthorizeFn | None = None,
        observe_postcondition: PostconditionObserveFn | None = None,
        live_present_selectors: frozenset[str] | None = None,
    ) -> LearnedReplayResult:
        """Validated R11 replay with mandatory live re-authorization, DOM drift detection, and postcondition checks."""
        t0 = time.monotonic()
        rec = record if record is not None else (self._records.get(action_id) if action_id else None)
        if rec is None or not rec.active:
            return LearnedReplayResult(
                status="fallback_required",
                reason="recipe_not_found",
                action_id=action_id,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                fallback_recommended=True,
            )

        # 1. Re-verify active fence & tenant/owner/workspace scope (LBA-004, CAMP-B R11)
        ws_mismatch = bool(
            rec.workspace_id and fence.workspace_id is not None and fence.workspace_id != rec.workspace_id
        )
        if not fence.active or fence.tenant_id != rec.tenant_id or fence.owner_id != rec.owner_id or ws_mismatch:
            return LearnedReplayResult(
                status="denied",
                reason="REPLAY_AUTHORIZATION_DENIED",
                action_id=rec.action_id,
                version=rec.version,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                drift_details={"denialReason": "fence_inactive_or_scope_mismatch"},
            )

        # 2. Check expiry
        if rec.expires_at:
            try:
                exp_dt = datetime.fromisoformat(rec.expires_at.replace("Z", "+00:00"))
                if exp_dt <= datetime.now(UTC):
                    rec.active = False
                    return LearnedReplayResult(
                        status="fallback_required",
                        reason="recipe_expired",
                        action_id=rec.action_id,
                        version=rec.version,
                        elapsed_ms=(time.monotonic() - t0) * 1000.0,
                        fallback_recommended=True,
                    )
            except ValueError:
                rec.active = False
                return LearnedReplayResult(
                    status="fallback_required",
                    reason="recipe_expiry_invalid",
                    action_id=rec.action_id,
                    version=rec.version,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    fallback_recommended=True,
                )

        # 3. Re-verify current Sentinel / Egress origin policy (LBA-004)
        if authorize_origin is not None and not await authorize_origin(fence, rec.origin):
            return LearnedReplayResult(
                status="denied",
                reason="REPLAY_AUTHORIZATION_DENIED",
                action_id=rec.action_id,
                version=rec.version,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                drift_details={"denialReason": "origin_policy_denied"},
            )

        # 4. DOM fingerprint & precondition drift detection BEFORE executing any step (LBA-005 / LBA-007)
        drifted, drift_details = evaluate_dom_drift(
            expected_fingerprint=rec.dom_fingerprint,
            live_fingerprint=live_fingerprint,
            preconditions=rec.preconditions,
            expected_landmarks=rec.landmarks,
            live_present_selectors=live_present_selectors,
        )
        if drifted:
            return LearnedReplayResult(
                status="fallback_required",
                reason="dom_drift_detected",
                action_id=rec.action_id,
                version=rec.version,
                steps_executed=0,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                drift_details=drift_details,
                postcondition_verified=False,
                fallback_recommended=True,
            )

        # 5. Per-step live re-authorization, approval enforcement, and execution (LBA-004)
        outputs: list[dict[str, Any]] = []
        for step in rec.steps:
            step_act = step.action.strip().lower()
            step_sec, policy_req_approval = classify_step_policy(
                step_act,
                selector=step.selector,
                kind=step.kind,
                role_name=step.role_name,
                intent_hint=str(step.params.get("intentHint") or ""),
            )
            needs_approval = (
                step.requires_approval
                or policy_req_approval
                or rec.requires_approval
                or step_act in FORBIDDEN_REPLAY_ACTIONS
                or step_sec == ActionSideEffectClass.EXTERNAL_COMMIT.value
            )
            if needs_approval and (authorize_approval is None or not await authorize_approval(fence, step)):
                return LearnedReplayResult(
                    status="denied",
                    reason="REPLAY_AUTHORIZATION_DENIED",
                    action_id=rec.action_id,
                    version=rec.version,
                    steps_executed=len(outputs),
                    outputs=outputs,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    drift_details={
                        "denialReason": "approval_required_or_revoked",
                        "stepId": step.step_id,
                        "action": step_act,
                    },
                )
            if not await authorize_step(fence, step):
                return LearnedReplayResult(
                    status="denied",
                    reason="REPLAY_AUTHORIZATION_DENIED",
                    action_id=rec.action_id,
                    version=rec.version,
                    steps_executed=len(outputs),
                    outputs=outputs,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    drift_details={"denialReason": "step_authorization_denied", "stepId": step.step_id},
                )
            out = await execute_step(fence, step)
            outputs.append(out)

        # 6. Postcondition verification (LBA-006)
        post_ok = True
        post_reason = "ok"
        has_post = bool(
            rec.postconditions.expected_url_prefix
            or rec.postconditions.required_text_substrings
            or rec.postconditions.forbidden_text_substrings
            or rec.postconditions.required_selectors
            or rec.postconditions.custom_check is not None
        )
        if has_post or observe_postcondition is not None:
            obs_payload: dict[str, Any] = {}
            if observe_postcondition is not None:
                obs_payload = await observe_postcondition(fence)
            post_ok, post_reason = verify_postconditions(
                rec.postconditions,
                observation_text=str(obs_payload.get("observation_text") or ""),
                current_url=str(obs_payload.get("current_url") or ""),
                present_selectors=obs_payload.get("present_selectors"),
                outputs=outputs,
            )
            if not post_ok:
                return LearnedReplayResult(
                    status="fallback_required",
                    reason="postcondition_failed",
                    action_id=rec.action_id,
                    version=rec.version,
                    steps_executed=len(outputs),
                    outputs=outputs,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    drift_details={"postconditionFailure": post_reason},
                    postcondition_verified=False,
                    fallback_recommended=True,
                )

        return LearnedReplayResult(
            status="replayed",
            reason="replayed_ok",
            action_id=rec.action_id,
            version=rec.version,
            steps_executed=len(outputs),
            outputs=outputs,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            postcondition_verified=post_ok,
            fallback_recommended=False,
        )

    # --- Legacy BE-09 Read-Only Recipe API (preserved for full backwards compatibility) ---

    def record_recipe(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        purpose: str,
        fingerprint: DomFingerprint,
        steps: list[RecordedBrowserStep],
    ) -> BrowserRecipe:
        if not steps:
            raise RecipeError("recipe must contain at least one step")
        sanitized: list[RecordedBrowserStep] = []
        for step in steps:
            act = step.action.strip().lower()
            if act in FORBIDDEN_REPLAY_ACTIONS or act not in READ_ONLY_ACTIONS:
                raise RecipeError(f"action {step.action!r} is forbidden for learned browser replay")
            sanitized.append(sanitize_and_validate_step(step, allow_state_mutating=False, allow_approval_gated=False))
        rid = hashlib.sha256(
            f"{tenant_id}|{owner_id}|{fingerprint.origin}|{fingerprint.url_pattern}|{purpose}".encode()
        ).hexdigest()[:16]
        recipe = BrowserRecipe(
            recipe_id=f"brec-{rid}",
            tenant_id=tenant_id,
            owner_id=owner_id,
            purpose=purpose,
            fingerprint=fingerprint,
            steps=tuple(sanitized),
            read_only=True,
        )
        self._recipes[recipe.recipe_id] = recipe
        return recipe

    async def replay(
        self,
        *,
        recipe_id: str,
        fence: RunSessionFence,
        live_fingerprint: DomFingerprint,
        authorize_step: StepAuthorizeFn,
        execute_step: StepExecuteFn,
    ) -> ReplayOutcome:
        t0 = time.monotonic()
        recipe = self._recipes.get(recipe_id)
        if recipe is None or recipe.stale:
            return ReplayOutcome(status=ReplayStatus.FALLBACK_STALE, reason="recipe missing or marked stale")

        if not fence.active or fence.tenant_id != recipe.tenant_id or fence.owner_id != recipe.owner_id:
            return ReplayOutcome(
                status=ReplayStatus.REJECTED_FENCE,
                reason="RunSessionFence inactive or tenant/owner mismatch",
            )

        if not recipe.fingerprint.matches(live_fingerprint):
            recipe.stale = True
            return ReplayOutcome(
                status=ReplayStatus.FALLBACK_DOM_DRIFT,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                reason="DOM/ARIA/origin fingerprint drift detected; recipe invalidated",
            )

        recipe.replays_attempted += 1
        outputs: list[dict[str, Any]] = []
        for step in recipe.steps:
            if step.action.strip().lower() in FORBIDDEN_REPLAY_ACTIONS:
                return ReplayOutcome(
                    status=ReplayStatus.REJECTED_FORBIDDEN_ACTION,
                    reason=f"forbidden action {step.action!r}",
                )
            # Mandatory per-step Gateway re-authorization (never reuses past approvals)
            if not await authorize_step(fence, step):
                return ReplayOutcome(
                    status=ReplayStatus.REJECTED_UNAUTHORIZED,
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    reason=f"gateway denied replay step {step.step_id!r}",
                )
            out = await execute_step(fence, step)
            outputs.append(out)

        saved = len(recipe.steps)
        recipe.replays_succeeded += 1
        recipe.llm_calls_saved += saved
        return ReplayOutcome(
            status=ReplayStatus.REPLAYED,
            outputs=outputs,
            llm_calls_saved=saved,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            reason="deterministic read-only replay succeeded",
        )
