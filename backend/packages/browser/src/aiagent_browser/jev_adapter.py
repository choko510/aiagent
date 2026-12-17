"""Feature-flagged EXPERIMENTAL non-authoritative Jev advisory adapter (R7 / BE-23 / JEV-*).

Security & Architecture Invariants:
- Strictly EXPERIMENTAL behind `AIAGENT_EXPERIMENTAL_JEV_ENABLED=1` (disabled by default).
- Never owns BrowserSession, never launches a second browser process (`JEV-001`), and never
  holds or bypasses session leases (`JEV-002`).
- Strict transport manifest validation (`provider_id` + `allowed_versions`, `JEV-004`).
- Bounded HTTP/IPC JSON-RPC transport interface with zero mandatory Node.js runtime dependency.
- Strict schema validation of proposals against the current live page snapshot (`JEV-008`):
  rejects stale snapshot generations, missing selectors, disallowed actions, and password/secret
  targets (`JEV-006`).
- Strict authority boundary (`JEV-003`, `JEV-007`): proposals are strictly advisory (`untrusted=True`)
  and high confidence NEVER bypasses Gateway authorization.
- Deadline and cancellation propagation (`JEV-005`, `JEV-010`) with zero post-deadline retries.
- Token, step, and cost usage recording (`JEV-012`) with strict budget enforcement.
"""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import json
import math
import os
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol
from urllib.parse import urlparse

_ALLOWED_PROPOSAL_KINDS: Final[frozenset[str]] = frozenset({"candidate", "no_action", "blocked", "uncertain"})
_SENSITIVE_SELECTOR_RE: Final = re.compile(
    r"(?i)(?:password|passwd|pwd|otp|totp|cvv|cvc|ssn|credit[-_]?card|secret|token|api[-_]?key)"
)
_SECRET_VALUE_RE: Final = re.compile(
    r"(?i)(?:password\s*[:=]|bearer\s+[a-z0-9._-]{8,}|sk-[a-z0-9]{12,}|ghp_[a-z0-9]{12,})"
)


@dataclass(frozen=True, slots=True)
class ActionProposal:
    proposal_id: str
    action: str
    selector: str
    confidence: float
    rationale: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    untrusted: bool = True
    snapshot_generation: int | None = None
    frame_ref: str = "main"
    target_role: str | None = None
    target_name: str | None = None


@dataclass(frozen=True, slots=True)
class JevDecision:
    enabled: bool
    accepted_proposals: tuple[ActionProposal, ...]
    rejected_proposals: tuple[tuple[str, str], ...]
    budget_spent_micro_usd: int


@dataclass(frozen=True, slots=True)
class JevTransportManifest:
    """Pinned server-side transport manifest (`JEV-004`)."""

    provider_id: str
    version: str
    allowed_versions: frozenset[str]
    endpoint_url: str | None = None
    allow_non_loopback_https: bool = False
    max_chars_per_judgment: int = 1500
    max_steps: int = 8
    max_seconds: float = 30.0
    max_response_bytes: int = 65_536


@dataclass(frozen=True, slots=True)
class LiveSnapshotElement:
    """Single observed interactive element in the current live page snapshot."""

    selector: str
    role: str | None = None
    name: str | None = None
    frame_ref: str = "main"
    is_sensitive_input: bool = False


@dataclass(frozen=True, slots=True)
class LivePageSnapshot:
    """Bounded read-only live page snapshot owned by BrowserSession."""

    snapshot_ref: str
    snapshot_generation: int
    session_id: str
    tab_id: str
    lease_epoch: int
    url: str
    elements: tuple[LiveSnapshotElement, ...]
    has_unsupported_iframe_or_shadow: bool = False

    def redacted_payload(self, *, max_chars: int = 1500) -> dict[str, Any]:
        """Return a password/secret-redacted snapshot view safe to pass to Jev transport (`JEV-006`)."""
        safe_elements: list[dict[str, Any]] = []
        char_budget = max_chars
        for el in self.elements:
            if el.is_sensitive_input or _SENSITIVE_SELECTOR_RE.search(el.selector):
                continue
            entry = {
                "selector": el.selector,
                "role": el.role,
                "name": (el.name or "")[:120] if el.name else None,
                "frame_ref": el.frame_ref,
            }
            encoded_len = len(json.dumps(entry, ensure_ascii=False))
            if encoded_len > char_budget:
                break
            char_budget -= encoded_len
            safe_elements.append(entry)
        return {
            "snapshot_ref": self.snapshot_ref,
            "snapshot_generation": self.snapshot_generation,
            "url": self.url,
            "elements": safe_elements,
        }


@dataclass(frozen=True, slots=True)
class JevJudgmentRequest:
    """Bounded judgment request schema (`schema_version=1`)."""

    schema_version: int
    session_id: str
    tab_id: str
    expected_lease_epoch: int
    intent: str
    allowed_actions: tuple[str, ...]
    provider_id: str
    provider_version: str
    max_steps: int = 1
    deadline_monotonic: float | None = None
    timeout_s: float = 5.0


@dataclass(frozen=True, slots=True)
class JevUsageRecord:
    """Tool Ledger usage record for Jev transport invocations (`JEV-012`)."""

    provider_id: str
    provider_version: str
    input_tokens: int
    output_tokens: int
    estimated_cost_micro_usd: int
    steps_used: int
    latency_ms: float
    outcome: str
    observed_at: str
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class JevJudgmentOutcome:
    """Validated non-authoritative judgment result returned to Gateway."""

    enabled: bool
    kind: Literal["candidate", "no_action", "blocked", "uncertain", "cancelled", "fallback"]
    accepted_proposals: tuple[ActionProposal, ...]
    rejected_proposals: tuple[tuple[str, str], ...]
    usage: JevUsageRecord
    fallback_reason: str | None = None
    untrusted: bool = True


GatewayCheckFn = Callable[[ActionProposal], Awaitable[bool]]


class JevTransport(Protocol):
    """Injectable bounded IPC/HTTP transport protocol for Jev advisory judgment."""

    async def request_judgment(self, payload: dict[str, Any], *, timeout_s: float) -> dict[str, Any]: ...


def _validate_manifest_endpoint(manifest: JevTransportManifest) -> str | None:
    if not manifest.endpoint_url:
        return None
    parsed = urlparse(manifest.endpoint_url)
    if parsed.scheme not in ("http", "https"):
        return "INVALID_TRANSPORT_SCHEME"
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host:
        return "MISSING_TRANSPORT_HOST"
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if is_loopback:
        return None
    if parsed.scheme == "https" and manifest.allow_non_loopback_https:
        return None
    return "TRANSPORT_ENDPOINT_NOT_LOOPBACK"


def _post_json_rpc_sync(
    endpoint_url: str,
    payload: dict[str, Any],
    *,
    timeout_s: float,
    max_response_bytes: int,
) -> dict[str, Any]:
    parsed = urlparse(endpoint_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/rpc"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout_s)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": payload.get("request_id", "jev-1"),
            "method": "jev.propose",
            "params": payload,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(max_response_bytes + 1)
        if len(raw) > max_response_bytes:
            raise ValueError("JEV_RESPONSE_TOO_LARGE")
        if resp.status != 200:
            raise ConnectionError(f"JEV_HTTP_STATUS_{resp.status}")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JEV_RESPONSE_NOT_OBJECT")
        if "error" in data and data["error"] is not None:
            raise RuntimeError(f"JEV_RPC_ERROR:{data['error']}")
        result = data.get("result", data)
        if not isinstance(result, dict):
            raise ValueError("JEV_RESULT_NOT_OBJECT")
        return result
    finally:
        conn.close()


class HttpJsonRpcJevTransport:
    """Bounded HTTP JSON-RPC 2.0 transport for Jev sidecar/IPC (zero Node.js dependency in Python)."""

    def __init__(self, endpoint_url: str, *, max_response_bytes: int = 65_536) -> None:
        self._endpoint_url = endpoint_url
        self._max_response_bytes = max_response_bytes

    async def request_judgment(self, payload: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        return await asyncio.wait_for(
            asyncio.to_thread(
                _post_json_rpc_sync,
                self._endpoint_url,
                payload,
                timeout_s=timeout_s,
                max_response_bytes=self._max_response_bytes,
            ),
            timeout=timeout_s,
        )


class JevAdvisoryAdapter:
    """Bounded, feature-flagged EXPERIMENTAL Jev advisory adapter.

    Never owns BrowserSession, never executes browser actions directly, and never allows
    proposal confidence to bypass Gateway authorization.
    """

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        max_proposals: int = 3,
        max_budget_micro_usd: int = 50_000,
        pinned_manifests: dict[str, JevTransportManifest] | None = None,
        transport: JevTransport | None = None,
    ) -> None:
        if enabled is not None:
            self._enabled = enabled
        else:
            self._enabled = (
                os.environ.get("AIAGENT_EXPERIMENTAL_JEV_ENABLED", "0") == "1"
                or os.environ.get("AIAGENT_JEV_ADAPTER_ENABLED", "0") == "1"
            )
        self._max_proposals = max(1, max_proposals)
        self._max_budget = max(0, max_budget_micro_usd)
        self._manifests: dict[str, JevTransportManifest] = dict(pinned_manifests or {})
        self._transport = transport
        self._usage_ledger: list[JevUsageRecord] = []
        self._total_spent_micro_usd: int = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def usage_ledger(self) -> tuple[JevUsageRecord, ...]:
        return tuple(self._usage_ledger)

    @property
    def total_spent_micro_usd(self) -> int:
        return self._total_spent_micro_usd

    def _record_usage(self, rec: JevUsageRecord) -> JevUsageRecord:
        self._usage_ledger.append(rec)
        if rec.estimated_cost_micro_usd > 0:
            self._total_spent_micro_usd += rec.estimated_cost_micro_usd
        return rec

    async def filter_proposals(
        self,
        *,
        proposals: list[ActionProposal],
        estimated_cost_micro_usd: int,
        gateway_authorize: GatewayCheckFn,
    ) -> JevDecision:
        """Authorize a batch of advisory proposals strictly through Gateway (never confidence-based)."""
        if not self._enabled:
            return JevDecision(
                enabled=False,
                accepted_proposals=(),
                rejected_proposals=tuple((p.proposal_id, "jev_adapter_disabled") for p in proposals),
                budget_spent_micro_usd=0,
            )
        if estimated_cost_micro_usd > self._max_budget or (
            self._total_spent_micro_usd + max(0, estimated_cost_micro_usd) > self._max_budget
        ):
            return JevDecision(
                enabled=True,
                accepted_proposals=(),
                rejected_proposals=tuple((p.proposal_id, "jev_budget_exceeded") for p in proposals),
                budget_spent_micro_usd=0,
            )

        accepted: list[ActionProposal] = []
        rejected: list[tuple[str, str]] = []
        for prop in proposals[: self._max_proposals]:
            # JEV-006: reject proposals targeting password/secret fields or leaking secrets
            if _SENSITIVE_SELECTOR_RE.search(prop.selector) or _SECRET_VALUE_RE.search(
                json.dumps(prop.params, ensure_ascii=False)
            ):
                rejected.append((prop.proposal_id, "secret_target_forbidden"))
                continue
            # JEV-007: confidence NEVER bypasses gateway_authorize
            stamped = ActionProposal(
                proposal_id=prop.proposal_id,
                action=prop.action,
                selector=prop.selector,
                confidence=prop.confidence,
                rationale=prop.rationale,
                params=dict(prop.params),
                untrusted=True,
                snapshot_generation=prop.snapshot_generation,
                frame_ref=prop.frame_ref,
                target_role=prop.target_role,
                target_name=prop.target_name,
            )
            if await gateway_authorize(stamped):
                accepted.append(stamped)
            else:
                rejected.append((prop.proposal_id, "gateway_denied"))
        for extra in proposals[self._max_proposals :]:
            rejected.append((extra.proposal_id, "exceeded_max_proposals"))

        spent = max(0, estimated_cost_micro_usd)
        self._total_spent_micro_usd += spent
        return JevDecision(
            enabled=True,
            accepted_proposals=tuple(accepted),
            rejected_proposals=tuple(rejected),
            budget_spent_micro_usd=spent,
        )

    async def propose_actions(
        self,
        *,
        request: JevJudgmentRequest,
        snapshot: LivePageSnapshot,
        gateway_authorize: GatewayCheckFn,
        current_snapshot_provider: Callable[[], LivePageSnapshot] | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> JevJudgmentOutcome:
        """Request advisory action proposals over pinned bounded transport and validate against live snapshot."""
        started = time.monotonic()
        now_iso = datetime.now(UTC).isoformat()

        def _make_usage(
            *,
            outcome: str,
            error_code: str | None = None,
            input_tokens: int = 0,
            output_tokens: int = 0,
            cost_micro_usd: int = 0,
            steps_used: int = 0,
        ) -> JevUsageRecord:
            return self._record_usage(
                JevUsageRecord(
                    provider_id=request.provider_id,
                    provider_version=request.provider_version,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    estimated_cost_micro_usd=cost_micro_usd,
                    steps_used=steps_used,
                    latency_ms=round((time.monotonic() - started) * 1000.0, 2),
                    outcome=outcome,
                    observed_at=now_iso,
                    error_code=error_code,
                )
            )

        # 1. Feature flag guard (EXPERIMENTAL, disabled by default)
        if not self._enabled:
            usage = _make_usage(outcome="disabled", error_code="JEV_ADAPTER_DISABLED")
            return JevJudgmentOutcome(
                enabled=False,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="JEV_ADAPTER_DISABLED",
            )

        # 2. Schema version fail-closed check
        if request.schema_version != 1:
            usage = _make_usage(outcome="rejected", error_code="UNSUPPORTED_SCHEMA_VERSION")
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="UNSUPPORTED_SCHEMA_VERSION",
            )

        # 3. JEV-002: Session / tab / lease epoch fence verification
        if (
            request.session_id != snapshot.session_id
            or request.tab_id != snapshot.tab_id
            or request.expected_lease_epoch != snapshot.lease_epoch
        ):
            usage = _make_usage(outcome="discarded", error_code="STALE_LEASE_OR_SCOPE_MISMATCH")
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="STALE_LEASE_OR_SCOPE_MISMATCH",
            )

        # 4. JEV-004: Strict pinned transport manifest validation
        manifest = self._manifests.get(request.provider_id)
        if manifest is None:
            usage = _make_usage(outcome="rejected", error_code="UNKNOWN_PROVIDER")
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="UNKNOWN_PROVIDER",
            )
        if (
            request.provider_version not in manifest.allowed_versions
            or manifest.version not in manifest.allowed_versions
        ):
            usage = _make_usage(outcome="rejected", error_code="UNPINNED_PROVIDER_VERSION")
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="UNPINNED_PROVIDER_VERSION",
            )
        ep_err = _validate_manifest_endpoint(manifest)
        if ep_err is not None:
            usage = _make_usage(outcome="rejected", error_code=ep_err)
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason=ep_err,
            )

        # 5. JEV-010: Stop check before action (maxSteps, cancellation, deadline)
        if request.max_steps <= 0 or request.max_steps > manifest.max_steps:
            usage = _make_usage(outcome="cancelled", error_code="INVALID_OR_EXHAUSTED_MAX_STEPS")
            return JevJudgmentOutcome(
                enabled=True,
                kind="cancelled",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="INVALID_OR_EXHAUSTED_MAX_STEPS",
            )
        if cancel_event is not None and cancel_event.is_set():
            usage = _make_usage(outcome="cancelled", error_code="CANCELLED_BEFORE_JUDGMENT")
            return JevJudgmentOutcome(
                enabled=True,
                kind="cancelled",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="CANCELLED_BEFORE_JUDGMENT",
            )

        remaining_s = min(request.timeout_s, manifest.max_seconds)
        if request.deadline_monotonic is not None:
            rem_deadline = request.deadline_monotonic - time.monotonic()
            if rem_deadline <= 0:
                usage = _make_usage(outcome="cancelled", error_code="DEADLINE_EXCEEDED")
                return JevJudgmentOutcome(
                    enabled=True,
                    kind="cancelled",
                    accepted_proposals=(),
                    rejected_proposals=(),
                    usage=usage,
                    fallback_reason="DEADLINE_EXCEEDED",
                )
            remaining_s = min(remaining_s, rem_deadline)

        # 6. JEV-012: Check remaining budget before calling transport (no retry on exhaustion)
        if self._total_spent_micro_usd >= self._max_budget:
            usage = _make_usage(outcome="rejected", error_code="JEV_BUDGET_EXHAUSTED")
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="JEV_BUDGET_EXHAUSTED",
            )

        # Resolve transport (injected or HTTP JSON-RPC from pinned manifest)
        transport = self._transport
        if transport is None:
            if not manifest.endpoint_url:
                usage = _make_usage(outcome="rejected", error_code="NO_TRANSPORT_CONFIGURED")
                return JevJudgmentOutcome(
                    enabled=True,
                    kind="fallback",
                    accepted_proposals=(),
                    rejected_proposals=(),
                    usage=usage,
                    fallback_reason="NO_TRANSPORT_CONFIGURED",
                )
            transport = HttpJsonRpcJevTransport(
                manifest.endpoint_url,
                max_response_bytes=manifest.max_response_bytes,
            )

        # 7. Invoke bounded transport with redacted snapshot & deadline/cancel race (`JEV-005`, `JEV-006`)
        rpc_payload = {
            "schema_version": 1,
            "provider_id": request.provider_id,
            "provider_version": request.provider_version,
            "intent": request.intent[:500],
            "allowed_actions": list(request.allowed_actions),
            "max_steps": request.max_steps,
            "snapshot": snapshot.redacted_payload(max_chars=manifest.max_chars_per_judgment),
        }

        try:
            transport_task = asyncio.create_task(transport.request_judgment(rpc_payload, timeout_s=remaining_s))
            if cancel_event is not None:
                cancel_task = asyncio.create_task(cancel_event.wait())
                done, pending = await asyncio.wait(
                    {transport_task, cancel_task},
                    timeout=remaining_s,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass
                if cancel_event.is_set():
                    usage = _make_usage(outcome="cancelled", error_code="ABORTED_DURING_JUDGMENT", steps_used=1)
                    return JevJudgmentOutcome(
                        enabled=True,
                        kind="cancelled",
                        accepted_proposals=(),
                        rejected_proposals=(),
                        usage=usage,
                        fallback_reason="ABORTED_DURING_JUDGMENT",
                    )
                if not done:
                    usage = _make_usage(outcome="cancelled", error_code="DEADLINE_EXCEEDED", steps_used=1)
                    return JevJudgmentOutcome(
                        enabled=True,
                        kind="cancelled",
                        accepted_proposals=(),
                        rejected_proposals=(),
                        usage=usage,
                        fallback_reason="DEADLINE_EXCEEDED",
                    )
                raw_reply = transport_task.result()
            else:
                raw_reply = await asyncio.wait_for(transport_task, timeout=remaining_s)
        except TimeoutError:
            usage = _make_usage(outcome="cancelled", error_code="DEADLINE_EXCEEDED", steps_used=1)
            return JevJudgmentOutcome(
                enabled=True,
                kind="cancelled",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="DEADLINE_EXCEEDED",
            )
        except Exception as exc:
            usage = _make_usage(
                outcome="transport_error", error_code=f"TRANSPORT_FAILED:{type(exc).__name__}", steps_used=1
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason=f"TRANSPORT_FAILED:{type(exc).__name__}",
            )

        # Extract usage metrics from reply
        raw_usage = raw_reply.get("usage")
        usage_obj: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        in_tok = int(usage_obj.get("input_tokens", 0) or 0)
        out_tok = int(usage_obj.get("output_tokens", 0) or 0)
        cost_micro = max(0, int(usage_obj.get("estimated_cost_micro_usd", 0) or 0))

        # JEV-012: Budget check on reported cost
        if self._total_spent_micro_usd + cost_micro > self._max_budget:
            usage = _make_usage(
                outcome="budget_exceeded",
                error_code="JEV_BUDGET_EXCEEDED",
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_micro_usd=0,
                steps_used=1,
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="JEV_BUDGET_EXCEEDED",
            )

        # 8. Strict response schema validation
        kind_raw = raw_reply.get("kind")
        if not isinstance(kind_raw, str) or kind_raw not in _ALLOWED_PROPOSAL_KINDS:
            usage = _make_usage(
                outcome="invalid_output",
                error_code="INVALID_JEV_REPLY_KIND",
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_micro_usd=cost_micro,
                steps_used=1,
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="INVALID_JEV_REPLY_KIND",
            )

        if kind_raw in ("no_action", "blocked", "uncertain"):
            usage = _make_usage(
                outcome=kind_raw,
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_micro_usd=cost_micro,
                steps_used=1,
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind=kind_raw,  # type: ignore[arg-type]
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
            )

        # 9. Re-verify live snapshot freshness before validating targets (`JEV-008`, `JEV-002`)
        live_snapshot = current_snapshot_provider() if current_snapshot_provider is not None else snapshot
        if (
            live_snapshot.lease_epoch != request.expected_lease_epoch
            or live_snapshot.snapshot_generation != snapshot.snapshot_generation
        ):
            usage = _make_usage(
                outcome="stale_snapshot",
                error_code="STALE_SNAPSHOT_GENERATION",
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_micro_usd=cost_micro,
                steps_used=1,
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="STALE_SNAPSHOT_GENERATION",
            )

        raw_proposals = raw_reply.get("proposals")
        if not isinstance(raw_proposals, list) or not raw_proposals:
            usage = _make_usage(
                outcome="invalid_output",
                error_code="EMPTY_CANDIDATE_PROPOSALS",
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_micro_usd=cost_micro,
                steps_used=1,
            )
            return JevJudgmentOutcome(
                enabled=True,
                kind="fallback",
                accepted_proposals=(),
                rejected_proposals=(),
                usage=usage,
                fallback_reason="EMPTY_CANDIDATE_PROPOSALS",
            )

        live_by_selector = {el.selector: el for el in live_snapshot.elements}
        accepted: list[ActionProposal] = []
        rejected: list[tuple[str, str]] = []
        allowed_action_set = set(request.allowed_actions)

        for idx, item in enumerate(raw_proposals):
            if not isinstance(item, dict):
                rejected.append((f"item-{idx}", "invalid_proposal_schema"))
                continue
            prop_id = str(item.get("proposal_id") or f"jev-{idx}")
            if idx >= self._max_proposals:
                rejected.append((prop_id, "exceeded_max_proposals"))
                continue

            action = item.get("action")
            selector = item.get("selector")
            confidence = item.get("confidence")
            rationale = str(item.get("rationale") or "")[:300]
            raw_params = item.get("params")
            params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
            prop_gen = item.get("snapshot_generation")

            if not isinstance(action, str) or not isinstance(selector, str) or not selector.strip():
                rejected.append((prop_id, "invalid_proposal_schema"))
                continue
            if (
                not isinstance(confidence, (int, float))
                or not math.isfinite(float(confidence))
                or not (0.0 <= float(confidence) <= 1.0)
            ):
                rejected.append((prop_id, "invalid_confidence"))
                continue

            # JEV-008: Proposal snapshot generation must match live snapshot if present
            if prop_gen is not None and int(prop_gen) != live_snapshot.snapshot_generation:
                rejected.append((prop_id, "stale_proposal_generation"))
                continue

            # JEV-003: Action must be in allowed_actions
            if action not in allowed_action_set:
                rejected.append((prop_id, "action_not_allowed"))
                continue

            # JEV-006: Never target sensitive/password fields or leak secret patterns
            if _SENSITIVE_SELECTOR_RE.search(selector) or _SECRET_VALUE_RE.search(
                json.dumps(params, ensure_ascii=False)
            ):
                rejected.append((prop_id, "secret_target_forbidden"))
                continue

            # JEV-008 & JEV-009: Target selector must exist in current live snapshot
            live_el = live_by_selector.get(selector)
            if live_el is None:
                reason = (
                    "unsupported_iframe_or_shadow_target"
                    if live_snapshot.has_unsupported_iframe_or_shadow
                    else "target_not_in_live_snapshot"
                )
                rejected.append((prop_id, reason))
                continue
            if live_el.is_sensitive_input:
                rejected.append((prop_id, "secret_target_forbidden"))
                continue

            proposal = ActionProposal(
                proposal_id=prop_id,
                action=action,
                selector=selector,
                confidence=float(confidence),
                rationale=rationale,
                params=dict(params),
                untrusted=True,
                snapshot_generation=live_snapshot.snapshot_generation,
                frame_ref=live_el.frame_ref,
                target_role=live_el.role,
                target_name=live_el.name,
            )

            # JEV-007: Confidence NEVER bypasses Gateway approval
            if await gateway_authorize(proposal):
                accepted.append(proposal)
            else:
                rejected.append((prop_id, "gateway_denied"))

        usage = _make_usage(
            outcome="candidate_validated" if accepted else "all_rejected",
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_micro_usd=cost_micro,
            steps_used=1,
        )
        return JevJudgmentOutcome(
            enabled=True,
            kind="candidate" if accepted else "fallback",
            accepted_proposals=tuple(accepted),
            rejected_proposals=tuple(rejected),
            usage=usage,
            fallback_reason=None if accepted else "ALL_PROPOSALS_REJECTED",
            untrusted=True,
        )
