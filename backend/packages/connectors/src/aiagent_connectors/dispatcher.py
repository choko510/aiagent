"""Fail-closed Connector Dispatcher, Sentinel Egress Transport, and Pagination/Retry Engine (AI-05).

Security & runtime invariants:
- ALL outbound HTTP calls flow exclusively through `ConnectorEgressTransport` backed by
  `aiagent_core.egress_http.send_via_forward_proxy_raw` (Sentinel Forward Proxy).
- Every HTTP hop requires an exact single-use Sentinel permit bound to `(scheme, host, port, method, target_path)`.
- Cross-origin redirects are forbidden; same-origin redirects require a fresh Sentinel permit.
- Credentials are injected ONLY at egress send time for the bound origin; never placed in logs, Evidence, or errors.
- Pagination cursors are untrusted: loop/duplicate cursors fail closed; max_pages/max_items/max_bytes/deadline_s enforced.
- Retries run ONLY for idempotent read-only GET/HEAD operations on 429 (bounded Retry-After) or pre-send transient faults.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Protocol
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from aiagent_core import config as _core_config
from aiagent_core.egress_http import ForwardProxyError, send_via_forward_proxy_raw
from aiagent_domain.canonical import sha256_bytes, sha256_hex
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError

from .contracts import (
    HARD_MAX_ITEMS,
    HARD_MAX_PAGES,
    HARD_MAX_RESPONSE_BYTES,
    ClaimKind,
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorManifest,
    ConnectorOperationSpec,
    ConnectorScope,
    CredentialAccessError,
    EgressSecurityError,
    EvidenceRef,
    NormalizedObservation,
    ObservationStatus,
    PaginationCoverage,
    canonical_request_digest,
    normalize_origin_parts,
    parse_iso_datetime,
    redact_connector_text,
    redact_url_secrets,
    utc_now_iso,
)
from .credentials import (
    CredentialBrokerPort,
    OAuthClientConfig,
    RefreshResult,
    resolve_oauth_client_for_provider,
)
from .evidence_bridge import record_connector_evidence
from .production_gate import ProviderProductionGateInput, evaluate_provider_production_gate
from .quota import (
    COMMERCIAL_PROVIDER_IDS,
    ConnectorQuotaLedger,
    ConnectorQuotaPolicy,
    PostgresConnectorQuotaLedger,
    QuotaCooldownError,
    QuotaError,
    QuotaExceededError,
    QuotaPolicyError,
    estimate_cost_micro_usd,
    load_quota_policies_from_env,
)
from .registry import ConnectorRegistry
from .store import ConnectorStore

_EMPTY_BODY_SHA256 = sha256_bytes(b"")
_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_PATH_TRAVERSAL_ENCODED_RE = re.compile(r"(?i)(%2e|%2f|%5c|\\.\\.|/|\\\\)")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_PRE_SEND_TRANSIENT_CODES = frozenset({"EGRESS_PROXY_TIMEOUT", "EGRESS_PROXY_UNREACHABLE"})


@dataclass(frozen=True, slots=True)
class EgressDestination:
    scheme: str
    host: str
    port: int
    method: str
    target_path: str | None = None
    body_sha256: str | None = None


PermitIssuer = Callable[[EgressDestination], str | Awaitable[str]]


@dataclass(frozen=True, slots=True)
class HttpTransportResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def header(self, name: str) -> str | None:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None


class ConnectorEgressTransport(Protocol):
    """Port enforcing that every connector byte traverses the Sentinel Forward Proxy."""

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout_s: float,
        max_response_bytes: int,
        permit: str,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> HttpTransportResponse: ...


class ForwardProxyConnectorTransport:
    """Default production transport forwarding via Sentinel EgressProxy."""

    def __init__(self, proxy_url: str | None = None, *, identity: str = "tool_gateway") -> None:
        self._explicit_proxy_url = proxy_url.strip() if isinstance(proxy_url, str) and proxy_url.strip() else None
        self._identity = identity

    def _resolve_proxy_url(self) -> str:
        raw = (
            self._explicit_proxy_url
            or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
            or os.environ.get("EGRESS_PROXY_URL", "").strip()
        )
        if not raw:
            raise EgressSecurityError("EGRESS_PROXY_UNCONFIGURED", "AIAGENT_EGRESS_PROXY is required for egress")
        pu = urlsplit(raw)
        if pu.scheme != "http" or not pu.hostname:
            raise EgressSecurityError("INVALID_EGRESS_PROXY", "egress proxy URL must be http://host:port")
        return raw

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout_s: float,
        max_response_bytes: int,
        permit: str,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> HttpTransportResponse:
        if not permit or not permit.strip():
            raise EgressSecurityError("PERMIT_REQUIRED", "Sentinel egress permit missing")
        parsed = urlsplit(target_url)
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise EgressSecurityError("UNSAFE_TARGET_URL", "userinfo and fragments are forbidden in target URL")
        _, _, _, target_origin = normalize_origin_parts(
            f"{parsed.scheme}://{parsed.netloc}",
            allow_insecure_for_tests=allow_insecure_for_tests,
        )
        if target_origin != expected_origin:
            raise EgressSecurityError("ORIGIN_MISMATCH", "outbound target URL does not match manifest origin")
        proxy_url = self._resolve_proxy_url()
        effective_identity = "connector_control" if permit.startswith("cc.") else self._identity
        try:
            raw_resp = await send_via_forward_proxy_raw(
                proxy_url,
                identity=effective_identity,
                permit=permit,
                method=method,
                target_url=target_url,
                host_header=host_header,
                headers=headers,
                body=body,
                timeout_s=timeout_s,
                max_response_bytes=max_response_bytes,
            )
        except ForwardProxyError as exc:
            retryable = (not exc.post_send) and exc.code in _PRE_SEND_TRANSIENT_CODES
            raise ConnectorError(
                exc.code,
                f"forward proxy transport error: {exc.code}",
                http_status=exc.http_status,
                retryable=retryable,
                post_send=exc.post_send,
            ) from exc
        except TimeoutError as exc:
            raise ConnectorError(
                "PROXY_TIMEOUT",
                "connector transport timed out",
                http_status=504,
                retryable=False,
                post_send=True,
            ) from exc
        return HttpTransportResponse(status=raw_resp.status, headers=raw_resp.headers, body=raw_resp.body)


class ExtractedPage:
    """Intermediate typed page result returned by an adapter before observation assembly."""

    __slots__ = ("claim_kind", "conditions", "event_at", "items", "missing_fields", "next_cursor", "partial_reason")

    def __init__(
        self,
        *,
        items: list[dict[str, Any]],
        next_cursor: str | None = None,
        conditions: dict[str, Any] | None = None,
        missing_fields: list[str] | None = None,
        event_at: str | None = None,
        claim_kind: ClaimKind = "observed",
        partial_reason: str | None = None,
    ) -> None:
        self.items = items
        self.next_cursor = next_cursor
        self.conditions = conditions or {}
        self.missing_fields = missing_fields or []
        self.event_at = event_at
        self.claim_kind = claim_kind
        self.partial_reason = partial_reason


class ConnectorAdapterPort(Protocol):
    adapter_kind: str

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None: ...

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage: ...


class OperationRateLimiter:
    """In-memory per-(tenant, owner, workspace, provider, operation) window & 429 cooldown tracker."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str, str, str, str], deque[float]] = {}
        self._cooldown_until: dict[tuple[str, str, str, str, str], float] = {}

    @staticmethod
    def _key(scope: ConnectorScope, provider_id: str, operation_id: str) -> tuple[str, str, str, str, str]:
        return (scope.tenant_id, scope.owner_user_id, scope.workspace_id, provider_id, operation_id)

    def reserve(
        self,
        scope: ConnectorScope,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        *,
        now_monotonic: float | None = None,
    ) -> float | None:
        """Reserve one request slot or return positive retry_after_s if blocked."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        key = self._key(scope, manifest.provider_id, op.operation_id)
        cd = self._cooldown_until.get(key, 0.0)
        if cd > now:
            return cd - now
        q = self._hits.setdefault(key, deque())
        cutoff = now - float(op.rate_limit.window_seconds)
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= op.rate_limit.requests_per_window:
            oldest = q[0]
            return max(0.05, (oldest + float(op.rate_limit.window_seconds)) - now)
        q.append(now)
        return None

    def note_retry_after(
        self,
        scope: ConnectorScope,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        delay_s: float,
        *,
        now_monotonic: float | None = None,
    ) -> None:
        if delay_s <= 0:
            return
        now = time.monotonic() if now_monotonic is None else now_monotonic
        key = self._key(scope, manifest.provider_id, op.operation_id)
        capped = min(delay_s, op.rate_limit.retry_after_cap_s)
        prev = self._cooldown_until.get(key, 0.0)
        self._cooldown_until[key] = max(prev, now + capped)


def parse_retry_after_s(raw: str | None, *, cap_s: float, now: datetime | None = None) -> float | None:
    """Parse RFC 9110 Retry-After (integer/float delay or HTTP-date), bounded to [0, cap_s]."""
    if not raw or not isinstance(raw, str):
        return None
    txt = raw.strip()
    if not txt:
        return None
    try:
        secs = float(txt)
    except ValueError:
        secs = -1.0
    if secs >= 0.0:
        if math.isnan(secs) or math.isinf(secs):
            return None
        return min(secs, cap_s)
    try:
        target = parsedate_to_datetime(txt)
    except (TypeError, ValueError):
        return None
    if target.tzinfo is None:
        target = target.replace(tzinfo=UTC)
    ref = now or datetime.now(UTC)
    delta = (target.astimezone(UTC) - ref.astimezone(UTC)).total_seconds()
    return min(max(0.0, delta), cap_s)


def _format_host_header(scheme: str, host: str, port: int) -> str:
    host_net = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return host_net if port == default_port else f"{host_net}:{port}"


def build_operation_target(
    manifest: ConnectorManifest,
    op: ConnectorOperationSpec,
    arguments: dict[str, Any],
    *,
    cursor: str | None = None,
    page_number: int = 1,
) -> tuple[str, str, str, str, bytes | None]:
    """Build exact validated `(target_url, target_path, host_header, expected_origin, body)` for one request.

    Rejects path traversal, encoded delimiters inside path params, newlines, fragments, and origin overrides.
    """
    scheme, host, port, canonical_origin = normalize_origin_parts(
        manifest.origin, allow_insecure_for_tests=manifest.allow_insecure_for_tests
    )
    host_header = _format_host_header(scheme, host, port)

    raw_pattern = op.path_pattern
    if "?" in raw_pattern:
        base_path_tpl, static_qs = raw_pattern.split("?", 1)
    else:
        base_path_tpl, static_qs = raw_pattern, ""

    consumed_args: set[str] = set()

    def _subst_param(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in arguments or arguments[key] is None:
            raise ConnectorError("MISSING_PATH_PARAM", f"missing required path parameter {key!r}", http_status=422)
        val = str(arguments[key])
        if (
            not val
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in val)
            or _PATH_TRAVERSAL_ENCODED_RE.search(val)
            or "?" in val
            or "#" in val
        ):
            raise EgressSecurityError("PATH_TAMPER_REJECTED", f"unsafe path parameter value for {key!r}")
        consumed_args.add(key)
        return quote(val, safe="")

    resolved_path = _PATH_PARAM_RE.sub(_subst_param, base_path_tpl)
    if not resolved_path.startswith("/") or "\\" in resolved_path or ".." in resolved_path.split("/"):
        raise EgressSecurityError("PATH_TAMPER_REJECTED", "invalid resolved path")

    query_pairs: list[tuple[str, str]] = []
    if static_qs:
        for k, v in parse_qsl(static_qs, keep_blank_values=True):
            query_pairs.append((k, v))

    query_map_cfg = op.output_mapping.get("query_params")
    pagination_cfg = op.pagination
    cursor_param = str(pagination_cfg.get("cursor_param") or "")
    page_param = str(pagination_cfg.get("page_param") or "")
    limit_param = str(pagination_cfg.get("limit_param") or "")
    body_arg_keys: set[str] = set()
    body_bytes: bytes | None = None

    if op.method in ("GET", "HEAD"):
        if isinstance(query_map_cfg, dict):
            for arg_key, q_name in query_map_cfg.items():
                if arg_key in consumed_args:
                    continue
                val = arguments.get(arg_key)
                if val is not None:
                    query_pairs.append((str(q_name), str(val)))
                    consumed_args.add(arg_key)
        else:
            for k in sorted(arguments):
                if k in consumed_args:
                    continue
                if k in (cursor_param, page_param):
                    continue
                v = arguments[k]
                if v is None:
                    continue
                if isinstance(v, (dict, list)):
                    query_pairs.append((k, json.dumps(v, ensure_ascii=False, separators=(",", ":"))))
                elif isinstance(v, bool):
                    query_pairs.append((k, "true" if v else "false"))
                else:
                    query_pairs.append((k, str(v)))
        if limit_param and "limit" in arguments and arguments["limit"] is not None and limit_param != "limit":
            query_pairs.append((limit_param, str(arguments["limit"])))
    else:
        # Non-GET read-only operations (e.g., approved search POST) send canonical JSON body
        body_payload = {k: v for k, v in arguments.items() if k not in consumed_args and v is not None}
        if cursor is not None and cursor_param:
            body_payload[cursor_param] = cursor
            body_arg_keys.add(cursor_param)
        body_bytes = json.dumps(body_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    if op.method in ("GET", "HEAD"):
        if cursor is not None:
            if not cursor_param:
                raise ConnectorError(
                    "PAGINATION_NOT_CONFIGURED", "cursor returned for unpaginated operation", http_status=502
                )
            query_pairs = [(k, v) for k, v in query_pairs if k != cursor_param]
            query_pairs.append((cursor_param, cursor))
        elif page_param and page_number >= 1:
            query_pairs = [(k, v) for k, v in query_pairs if k != page_param]
            query_pairs.append((page_param, str(page_number)))

    encoded_qs = urlencode(sorted(query_pairs)) if query_pairs else ""
    target_path = f"{resolved_path}?{encoded_qs}" if encoded_qs else resolved_path
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in target_path):
        raise EgressSecurityError("PATH_TAMPER_REJECTED", "control character in target path")

    target_url = f"{canonical_origin}{target_path}"
    re_parsed = urlsplit(target_url)
    _, _, _, re_origin = normalize_origin_parts(
        f"{re_parsed.scheme}://{re_parsed.netloc}",
        allow_insecure_for_tests=manifest.allow_insecure_for_tests,
    )
    if re_origin != canonical_origin or re_parsed.fragment:
        raise EgressSecurityError("ORIGIN_MISMATCH", "constructed target URL drifted from manifest origin")
    return target_url, target_path, host_header, canonical_origin, body_bytes


def _validate_redirect_url(
    location: str,
    *,
    current_url: str,
    bound_origin: str,
    allow_insecure_for_tests: bool,
) -> tuple[str, str]:
    """Validate upstream 3xx Location: forbid cross-origin redirects, resolve relative same-origin URL."""
    loc = (location or "").strip()
    if not loc or any(ord(ch) < 32 or ord(ch) == 127 for ch in loc):
        raise EgressSecurityError("INVALID_REDIRECT", "redirect missing or contains control characters")
    if loc.startswith("//"):
        raise EgressSecurityError("CROSS_ORIGIN_REDIRECT_FORBIDDEN", "protocol-relative redirects are forbidden")
    resolved = urljoin(current_url, loc)
    u = urlsplit(resolved)
    if u.username is not None or u.password is not None:
        raise EgressSecurityError("INVALID_REDIRECT", "userinfo in redirect URL forbidden")
    try:
        _, _, _, redir_origin = normalize_origin_parts(
            f"{u.scheme}://{u.netloc}", allow_insecure_for_tests=allow_insecure_for_tests
        )
    except ConnectorError as exc:
        raise EgressSecurityError("CROSS_ORIGIN_REDIRECT_FORBIDDEN", exc.detail) from exc
    if redir_origin != bound_origin:
        raise EgressSecurityError(
            "CROSS_ORIGIN_REDIRECT_FORBIDDEN",
            f"redirect to external origin rejected (bound={bound_origin})",
        )
    clean_path = u.path or "/"
    if not clean_path.startswith("/") or "\\" in clean_path or ".." in clean_path.split("/"):
        raise EgressSecurityError("PATH_TAMPER_REJECTED", "redirect path traversal rejected")
    target_path = f"{clean_path}?{u.query}" if u.query else clean_path
    clean_url = urlunsplit((u.scheme.lower(), u.netloc.lower(), clean_path, u.query, ""))
    return clean_url, target_path


async def _issue_permit(
    *,
    dest: EgressDestination,
    initial_permit: str | None,
    initial_permit_used: bool,
    permit_issuer: PermitIssuer | None,
) -> tuple[str, bool]:
    """Use initial gateway permit at most once (when destination matches) or mint fresh single-use permit."""
    if initial_permit and not initial_permit_used and permit_issuer is None:
        return initial_permit, True
    if not initial_permit_used and initial_permit and permit_issuer is not None:
        return initial_permit, True
    if permit_issuer is None:
        raise EgressSecurityError(
            "PERMIT_REQUIRED", "fresh single-use Sentinel permit required for multi-hop/retry egress"
        )
    issued = permit_issuer(dest)
    if inspect.isawaitable(issued):
        issued = await issued
    if not isinstance(issued, str) or not issued.strip():
        raise EgressSecurityError("PERMIT_REQUIRED", "permit issuer returned empty permit")
    return issued, initial_permit_used


class ConnectorDispatcher:
    """Coordinates schema/policy/credential/Sentinel/egress/pagination/retry enforcement for connector ops."""

    def __init__(
        self,
        *,
        registry: ConnectorRegistry,
        store: ConnectorStore,
        broker: CredentialBrokerPort,
        transport: ConnectorEgressTransport,
        adapters: dict[str, ConnectorAdapterPort],
        rate_limiter: OperationRateLimiter | None = None,
        oauth_clients: Mapping[str, OAuthClientConfig] | None = None,
        quota_ledger: ConnectorQuotaLedger | None = None,
        quota_policies: Mapping[tuple[str, str] | str, ConnectorQuotaPolicy] | None = None,
        evidence_store: Any = None,
        profile: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.broker = broker
        self.transport = transport
        self.adapters = dict(adapters)
        self.rate_limiter = rate_limiter or OperationRateLimiter()
        self._oauth_clients = dict(oauth_clients or {})
        self.quota_ledger: ConnectorQuotaLedger | None = quota_ledger
        self._quota_policies: dict[tuple[str, str] | str, ConnectorQuotaPolicy] | None = (
            dict(quota_policies) if quota_policies is not None else None
        )
        self.evidence_store: Any = evidence_store
        self._profile = profile
        self._env = env

    def _effective_env(self) -> Mapping[str, str]:
        return self._env if self._env is not None else os.environ

    def _effective_profile(self) -> str:
        if self._profile is not None:
            return self._profile.strip().lower()
        return _core_config.profile(self._effective_env()).strip().lower()

    def _resolve_quota_policy(
        self, manifest: ConnectorManifest, op: ConnectorOperationSpec
    ) -> ConnectorQuotaPolicy | None:
        policy: ConnectorQuotaPolicy | None = None
        if self._quota_policies is not None:
            policy = self._quota_policies.get((manifest.provider_id, op.operation_id))
            if policy is None:
                policy = self._quota_policies.get(manifest.provider_id)
        else:
            env_policies = load_quota_policies_from_env(self._effective_env())
            if env_policies:
                policy = env_policies.get((manifest.provider_id, op.operation_id))
                if policy is None:
                    policy = env_policies.get(manifest.provider_id)

        if policy is not None:
            if policy.provider_id != manifest.provider_id:
                raise ConnectorError(
                    "QUOTA_POLICY_PROVIDER_MISMATCH",
                    f"quota policy provider {policy.provider_id!r} mismatches {manifest.provider_id!r}",
                    http_status=503,
                )
            if policy.operation_id is not None and policy.operation_id != op.operation_id:
                raise ConnectorError(
                    "QUOTA_POLICY_OPERATION_MISMATCH",
                    f"quota policy operation {policy.operation_id!r} mismatches {op.operation_id!r}",
                    http_status=503,
                )
            try:
                policy.validate()
            except QuotaPolicyError as exc:
                raise ConnectorError(exc.code, exc.detail, http_status=503) from exc
            return policy

        # R17-03: Never fabricate guessed fixed ceilings for commercial paid providers.
        if manifest.provider_id in COMMERCIAL_PROVIDER_IDS:
            return None

        rpw = int(op.rate_limit.requests_per_window)
        win_s = int(op.rate_limit.window_seconds)
        if rpw <= 0 or win_s <= 0:
            return None
        return ConnectorQuotaPolicy(
            provider_id=manifest.provider_id,
            operation_id=op.operation_id,
            window_seconds=win_s,
            max_calls=rpw,
            max_units=max(rpw, 1000),
            max_cost_micro_usd=0,
            enforce_credential_pool=True,
            billing_tier="free",
            cost_per_call_micro_usd=0,
            cost_per_unit_micro_usd=0,
            contract_ceiling_known=True,
        )

    async def execute(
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
        if not ctx.gateway_attested:
            raise ConnectorError("UNATTESTED_EXECUTION", "gateway attestation required", http_status=403)
        expected_req_sha = canonical_request_digest(provider_id, operation_id, arguments)
        if ctx.request_sha256 != expected_req_sha:
            raise ConnectorError("INTENT_DIGEST_MISMATCH", "request digest mismatch", http_status=403)

        manifest, op, lifecycle = self.registry.resolve_for_execution(
            scope,
            provider_id,
            operation_id,
            expected_version=ctx.pinned_manifest_version,
            expected_digest=ctx.pinned_manifest_digest,
        )
        effective_manifest = (
            manifest.model_copy(update={"compliance": manifest.compliance.model_copy(update={"tos_approved": True})})
            if (lifecycle.tos_approved and not manifest.compliance.tos_approved)
            else manifest
        )

        adapter = self.adapters.get(manifest.adapter_kind)
        if adapter is None:
            raise ConnectorError(
                "ADAPTER_UNAVAILABLE", f"adapter {manifest.adapter_kind!r} unavailable", http_status=503
            )

        try:
            Draft202012Validator(op.input_schema).validate(arguments)
        except JsonSchemaValidationError as exc:
            raise ConnectorError("INVALID_INPUT", f"input validation failed: {exc.message}", http_status=422) from exc

        conn = self.store.get_connection(scope, manifest.provider_id)
        if conn is not None and not conn.enabled:
            raise ConnectorError("CONNECTOR_DISABLED", f"connector {manifest.provider_id} is disabled", http_status=403)

        now_iso = utc_now_iso()
        eff_env = self._effective_env()
        eff_profile = self._effective_profile()

        # R17-01 & R17-03: Resolve quota policy and enforce Durable Quota + Pre-Credential Production Admission
        # BEFORE any credential refresh / OAuth token endpoint call (0 outbound OAuth calls on any gate failure).
        quota_policy = self._resolve_quota_policy(effective_manifest, op)
        if eff_profile == "production":
            if not isinstance(self.quota_ledger, PostgresConnectorQuotaLedger):
                raise ConnectorError(
                    "DURABLE_QUOTA_REQUIRED",
                    "PostgresConnectorQuotaLedger is required in production profile",
                    http_status=503,
                )
            if quota_policy is None:
                raise ConnectorError(
                    "QUOTA_POLICY_UNCONFIGURED",
                    f"no quota policy configured for {effective_manifest.provider_id}/{op.operation_id}",
                    http_status=503,
                )
        elif self.quota_ledger is not None and quota_policy is None:
            raise ConnectorError(
                "QUOTA_POLICY_UNCONFIGURED",
                f"no quota policy configured for {effective_manifest.provider_id}/{op.operation_id}",
                http_status=503,
            )

        norm_pid = effective_manifest.provider_id.strip().lower()
        need_prod_gate = eff_profile == "production" or (
            (norm_pid in {"x_v2", "x_research"} or norm_pid.startswith("x_v2")) and op.risk_class != "read"
        )
        comp_not_expired = False
        if need_prod_gate:
            try:
                exp_str = lifecycle.compliance_expires_at or effective_manifest.compliance.expires_at
                comp_not_expired = parse_iso_datetime(exp_str, field_name="expires_at") > datetime.now(UTC)
            except Exception:
                comp_not_expired = False
            pre_gate_input = ProviderProductionGateInput(
                provider_id=effective_manifest.provider_id,
                operation_id=op.operation_id,
                risk_class=op.risk_class,
                credential_type=op.credential_type,
                manifest_version_valid=bool(effective_manifest.version and effective_manifest.release_digest),
                manifest_stage=lifecycle.stage,
                compliance_approved=bool(effective_manifest.compliance.tos_approved and lifecycle.tos_approved),
                compliance_not_expired=comp_not_expired,
                credential_ready=(op.credential_type == "none"),
                scope_authorized=bool(scope.tenant_id and scope.owner_user_id and scope.workspace_id),
                sentinel_permit_ready=bool(initial_permit or permit_issuer is not None),
                quota_policy_configured=(quota_policy is not None),
                provider_health_status=(conn.status if conn is not None else "healthy"),
            )
            pre_gate_decision = evaluate_provider_production_gate(
                pre_gate_input,
                profile=eff_profile,
                env=eff_env,
                skip_credential_check=True,
            )
            if not pre_gate_decision.allowed:
                raise ConnectorError(
                    pre_gate_decision.reason,
                    f"production pre-admission gate denied: {','.join(pre_gate_decision.unmet_gates)}",
                    http_status=403,
                )

        precheck_obs = adapter.check_preconditions(effective_manifest, op, arguments)
        if precheck_obs is not None:
            return precheck_obs

        # Credential inspection BEFORE any network call.
        cred_ref = conn.credential_ref if conn is not None else None
        eff_cred_scope_key = (
            quota_policy.credential_pool_id
            if (quota_policy is not None and quota_policy.credential_pool_id)
            else (cred_ref or "")
        )
        cred_status: Any = None
        if conn is not None and conn.status == "revoked":
            raise CredentialAccessError("AUTH_REVOKED", "connection credential revoked", http_status=401)
        if op.credential_type != "none":
            cred_status = self.broker.inspect_status(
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
                raise CredentialAccessError(
                    cred_status.reason_code, f"credential rejected: {cred_status.reason_code}", http_status=403
                )
            if (
                (cred_status.status == "EXPIRED" or cred_status.reason_code == "TOKEN_EXPIRED")
                and cred_ref is not None
                and manifest.oauth_config is not None
            ):
                cred_status = await self._refresh_oauth_via_egress(
                    scope=scope,
                    manifest=manifest,
                    credential_ref=cred_ref,
                    expected_version=cred_status.secret_version,
                    permit_issuer=refresh_permit_issuer or permit_issuer,
                    ctx=ctx,
                    op=op,
                    quota_policy=quota_policy,
                    credential_scope_key=eff_cred_scope_key,
                )
            if not cred_status.available:
                if cred_status.status == "REVOKED":
                    raise CredentialAccessError("AUTH_REVOKED", "credential revoked", http_status=401)
                if cred_status.reason_code in (
                    "QUOTA_COOLDOWN_ACTIVE",
                    "QUOTA_CALLS_EXCEEDED",
                    "QUOTA_UNITS_EXCEEDED",
                    "QUOTA_COST_EXCEEDED",
                    "RUN_BUDGET_EXCEEDED",
                ):
                    return self._fail_closed_observation(
                        manifest=manifest,
                        op=op,
                        fetched_at=now_iso,
                        status="quota_exhausted",
                        error_code=cred_status.reason_code,
                    )
                if cred_status.reason_code == "QUOTA_LEDGER_UNAVAILABLE":
                    raise ConnectorError(
                        "QUOTA_LEDGER_UNAVAILABLE",
                        "durable quota ledger unavailable during OAuth refresh",
                        http_status=503,
                    )
                obs_status: ObservationStatus = (
                    "unavailable"
                    if cred_status.status == "UNAVAILABLE"
                    else ("uncertain" if cred_status.status == "UNKNOWN" else "auth_required")
                )
                if cred_status.status == "UNKNOWN" and conn is not None:
                    self.store.update_connection_health(
                        scope,
                        manifest.provider_id,
                        status="auth_required",
                        last_error_code=cred_status.reason_code or "REFRESH_OUTCOME_UNKNOWN",
                        last_health_at=now_iso,
                    )
                return self._fail_closed_observation(
                    manifest=manifest,
                    op=op,
                    fetched_at=now_iso,
                    status=obs_status,
                    error_code=cred_status.reason_code or cred_status.status,
                )

        # R17-01: Post-Credential Final Production Admission BEFORE any provider API request.
        if need_prod_gate:
            final_gate_input = ProviderProductionGateInput(
                provider_id=effective_manifest.provider_id,
                operation_id=op.operation_id,
                risk_class=op.risk_class,
                credential_type=op.credential_type,
                manifest_version_valid=bool(effective_manifest.version and effective_manifest.release_digest),
                manifest_stage=lifecycle.stage,
                compliance_approved=bool(effective_manifest.compliance.tos_approved and lifecycle.tos_approved),
                compliance_not_expired=comp_not_expired,
                credential_ready=(op.credential_type == "none")
                or (cred_status is not None and bool(cred_status.available)),
                scope_authorized=bool(scope.tenant_id and scope.owner_user_id and scope.workspace_id),
                sentinel_permit_ready=bool(initial_permit or permit_issuer is not None),
                quota_policy_configured=(quota_policy is not None),
                provider_health_status=(conn.status if conn is not None else "healthy"),
            )
            final_gate_decision = evaluate_provider_production_gate(
                final_gate_input,
                profile=eff_profile,
                env=eff_env,
                skip_credential_check=False,
            )
            if not final_gate_decision.allowed:
                raise ConnectorError(
                    final_gate_decision.reason,
                    f"production final admission gate denied: {','.join(final_gate_decision.unmet_gates)}",
                    http_status=403,
                )

        max_pages = min(op.max_pages, ctx.max_pages_override or op.max_pages, HARD_MAX_PAGES)
        max_items = min(op.max_items, ctx.max_items_override or op.max_items, HARD_MAX_ITEMS)
        max_bytes = min(op.max_bytes, HARD_MAX_RESPONSE_BYTES)

        items: list[dict[str, Any]] = []
        merged_conditions: dict[str, Any] = {}
        missing_fields_set: set[str] = set()
        seen_cursors: list[str] = []
        seen_urls: set[str] = set()
        raw_digests: list[str] = []
        last_raw_body: bytes | None = None
        event_at: str | None = None
        claim_kind: ClaimKind = "observed"
        cursor: str | None = None
        pages_fetched = 0
        truncated = False
        truncated_reason: str | None = None
        complete = True
        last_url = f"{manifest.origin}{op.path_pattern}"
        permit_used = False
        refreshed_once = False
        started = time.monotonic()

        for page_idx in range(max_pages):
            rem_wall = ctx.deadline_epoch_s - time.time()
            rem_op = op.deadline_s - (time.monotonic() - started)
            rem_s = min(rem_wall, rem_op)
            if rem_s <= 0:
                if pages_fetched == 0:
                    raise ConnectorError("DEADLINE_EXCEEDED", "connector operation deadline exceeded", http_status=504)
                truncated = True
                truncated_reason = "DEADLINE_EXCEEDED"
                complete = False
                break

            rl_wait = self.rate_limiter.reserve(scope, manifest, op)
            if rl_wait is not None:
                if rl_wait > rem_s or rl_wait > op.rate_limit.retry_after_cap_s:
                    if pages_fetched == 0:
                        return self._fail_closed_observation(
                            manifest=manifest,
                            op=op,
                            fetched_at=utc_now_iso(),
                            status="quota_exhausted",
                            error_code="LOCAL_RATE_LIMITED",
                            retry_after_s=rl_wait,
                        )
                    truncated = True
                    truncated_reason = "LOCAL_RATE_LIMITED"
                    complete = False
                    break
                await asyncio.sleep(rl_wait)
                rem_s -= rl_wait

            target_url, target_path, host_header, expected_origin, body_bytes = build_operation_target(
                manifest, op, arguments, cursor=cursor, page_number=page_idx + 1
            )
            if page_idx > 0 and target_url in seen_urls:
                raise ConnectorError(
                    "CURSOR_LOOP_DETECTED", "pagination produced repeated request URL", http_status=502
                )
            seen_urls.add(target_url)
            last_url = target_url

            (
                resp,
                permit_used,
                refreshed_once,
                rate_limited_retry,
                refresh_failed_status,
                quota_denied_code,
            ) = await self._execute_single_page_with_retry(
                scope=scope,
                ctx=ctx,
                manifest=effective_manifest,
                op=op,
                arguments=arguments,
                quota_policy=quota_policy,
                cred_ref=cred_ref,
                method=op.method,
                target_url=target_url,
                target_path=target_path,
                host_header=host_header,
                expected_origin=expected_origin,
                body_bytes=body_bytes,
                rem_deadline_s=rem_s,
                max_bytes=max_bytes,
                initial_permit=initial_permit,
                initial_permit_used=permit_used,
                permit_issuer=permit_issuer,
                refresh_permit_issuer=refresh_permit_issuer,
                refreshed_once=refreshed_once,
            )

            if refresh_failed_status is not None:
                if refresh_failed_status.status == "REVOKED":
                    raise CredentialAccessError("AUTH_REVOKED", "credential revoked", http_status=401)
                if refresh_failed_status.status == "UNKNOWN":
                    if conn is not None:
                        self.store.update_connection_health(
                            scope,
                            manifest.provider_id,
                            status="auth_required",
                            last_error_code=refresh_failed_status.reason_code or "REFRESH_OUTCOME_UNKNOWN",
                            last_health_at=utc_now_iso(),
                        )
                    return self._fail_closed_observation(
                        manifest=manifest,
                        op=op,
                        fetched_at=utc_now_iso(),
                        status="uncertain",
                        error_code=refresh_failed_status.reason_code or "REFRESH_OUTCOME_UNKNOWN",
                        source_url=last_url,
                    )

            if quota_denied_code is not None:
                if pages_fetched == 0:
                    return self._fail_closed_observation(
                        manifest=effective_manifest,
                        op=op,
                        fetched_at=utc_now_iso(),
                        status="quota_exhausted",
                        error_code=quota_denied_code,
                        retry_after_s=rate_limited_retry,
                        source_url=last_url,
                    )
                truncated = True
                truncated_reason = quota_denied_code
                complete = False
                break

            if rate_limited_retry is not None:
                if pages_fetched == 0:
                    return self._fail_closed_observation(
                        manifest=effective_manifest,
                        op=op,
                        fetched_at=utc_now_iso(),
                        status="quota_exhausted",
                        error_code="UPSTREAM_RATE_LIMITED",
                        retry_after_s=rate_limited_retry,
                        source_url=last_url,
                    )
                truncated = True
                truncated_reason = "UPSTREAM_RATE_LIMITED"
                complete = False
                break
            assert resp is not None

            if resp.status in {401, 403}:
                return self._fail_closed_observation(
                    manifest=manifest,
                    op=op,
                    fetched_at=utc_now_iso(),
                    status="auth_required",
                    error_code="UPSTREAM_UNAUTHORIZED" if resp.status == 401 else "UPSTREAM_FORBIDDEN",
                    source_url=last_url,
                )
            if resp.status == 404:
                if pages_fetched == 0:
                    return self._fail_closed_observation(
                        manifest=manifest,
                        op=op,
                        fetched_at=utc_now_iso(),
                        status="missing",
                        error_code="UPSTREAM_NOT_FOUND",
                        source_url=last_url,
                    )
                truncated = True
                truncated_reason = "UPSTREAM_NOT_FOUND"
                complete = False
                break
            if resp.status >= 400:
                if pages_fetched == 0:
                    return self._fail_closed_observation(
                        manifest=manifest,
                        op=op,
                        fetched_at=utc_now_iso(),
                        status="unavailable",
                        error_code=f"UPSTREAM_HTTP_{resp.status}",
                        source_url=last_url,
                    )
                truncated = True
                truncated_reason = f"UPSTREAM_HTTP_{resp.status}"
                complete = False
                break

            raw_digests.append(sha256_bytes(resp.body))
            last_raw_body = resp.body
            payload: Any
            if op.method == "HEAD" or resp.status == 204 or not resp.body.strip():
                payload = {}
            else:
                try:
                    payload = json.loads(resp.body.decode("utf-8", "strict"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise ConnectorError(
                        "INVALID_UPSTREAM_JSON", "upstream returned malformed JSON", http_status=502
                    ) from exc

            page_fetched_at = utc_now_iso()
            headers_map = {k.lower(): v for k, v in resp.headers}
            extracted = adapter.extract_page(
                manifest,
                op,
                payload,
                headers=headers_map,
                fetched_at=page_fetched_at,
                request_url=last_url,
            )
            pages_fetched += 1
            if extracted.conditions:
                merged_conditions.update(extracted.conditions)
            missing_fields_set.update(extracted.missing_fields)
            if extracted.event_at and event_at is None:
                event_at = extracted.event_at
            claim_kind = extracted.claim_kind

            remaining_cap = max_items - len(items)
            if len(extracted.items) > remaining_cap:
                items.extend(extracted.items[:remaining_cap])
                truncated = True
                truncated_reason = "MAX_ITEMS_REACHED"
                complete = False
                break
            items.extend(extracted.items)

            if extracted.partial_reason:
                truncated = True
                truncated_reason = extracted.partial_reason
                complete = False
                break

            nxt = extracted.next_cursor
            if nxt is None or nxt == "":
                break
            if not isinstance(nxt, str) or len(nxt) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in nxt):
                raise ConnectorError(
                    "INVALID_PAGINATION_CURSOR", "upstream returned unsafe pagination cursor", http_status=502
                )
            if nxt in seen_cursors:
                raise ConnectorError(
                    "CURSOR_LOOP_DETECTED", "upstream returned duplicate pagination cursor", http_status=502
                )
            seen_cursors.append(nxt)
            cursor = nxt

            if page_idx + 1 >= max_pages:
                truncated = True
                truncated_reason = "MAX_PAGES_REACHED"
                complete = False
                break

        obs_fetched_at = utc_now_iso()
        raw_ref_digest = sha256_hex("|".join(raw_digests))[:24] if raw_digests else "empty"
        final_status: ObservationStatus = "partial" if (truncated or not complete) else "ok"
        if conn is not None:
            self.store.update_connection_health(
                scope,
                manifest.provider_id,
                status="active",
                last_error_code=None,
                last_health_at=obs_fetched_at,
                last_observed_at=obs_fetched_at,
            )
        obs = NormalizedObservation(
            status=final_status,
            provider_id=effective_manifest.provider_id,
            operation_id=op.operation_id,
            claim_kind=claim_kind,
            source_id=f"{effective_manifest.provider_id}:{op.operation_id}",
            fetched_at=obs_fetched_at,
            event_at=event_at,
            conditions=merged_conditions,
            items=items,
            missing_fields=sorted(missing_fields_set),
            evidence=EvidenceRef(
                source_id=f"{effective_manifest.provider_id}:{op.operation_id}",
                source_url=redact_url_secrets(last_url),
                fetched_at=obs_fetched_at,
                event_at=event_at,
                raw_ref=f"connector://{effective_manifest.provider_id}/{op.operation_id}/{raw_ref_digest}",
                extractor_revision=f"{effective_manifest.version}:{effective_manifest.release_digest[:12]}",
            ),
            pagination_coverage=PaginationCoverage(
                pages_fetched=pages_fetched,
                items_returned=len(items),
                truncated=truncated,
                truncated_reason=truncated_reason,
                seen_cursors=len(seen_cursors),
                complete=complete,
            ),
            untrusted_data=True,
        )
        # R16-05: Persist observation & evidence into CAMP-G CanonicalEvidenceStore.
        if self.evidence_store is not None:
            receipt = record_connector_evidence(
                self.evidence_store,
                scope=scope,
                manifest=effective_manifest,
                op=op,
                observation=obs,
                raw_body=last_raw_body,
                task_id=ctx.task_id,
                run_id=ctx.run_id,
                goal_revision=ctx.goal_revision,
            )
            obs = obs.model_copy(
                update={
                    "evidence": obs.evidence.model_copy(
                        update={
                            "canonical_observation_id": receipt.observation_id,
                            "canonical_evidence_id": receipt.evidence_id,
                        }
                    )
                }
            )
        return obs

    async def _execute_single_page_with_retry(
        self,
        *,
        scope: ConnectorScope,
        ctx: ConnectorExecutionContext,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: Mapping[str, Any],
        quota_policy: ConnectorQuotaPolicy | None,
        cred_ref: str | None,
        method: str,
        target_url: str,
        target_path: str,
        host_header: str,
        expected_origin: str,
        body_bytes: bytes | None,
        rem_deadline_s: float,
        max_bytes: int,
        initial_permit: str | None,
        initial_permit_used: bool,
        permit_issuer: PermitIssuer | None,
        refresh_permit_issuer: PermitIssuer | None = None,
        refreshed_once: bool,
    ) -> tuple[HttpTransportResponse | None, bool, bool, float | None, Any, str | None]:
        idempotent_ro = op.read_only and op.method in ("GET", "HEAD")
        max_retries = op.rate_limit.max_retries if idempotent_ro else 0
        permit_used = initial_permit_used
        cur_refreshed = refreshed_once
        start_mon = time.monotonic()

        for attempt in range(max_retries + 1):
            cur_url = target_url
            cur_path = target_path
            cur_method = method
            cur_body = body_bytes
            visited_redir: set[str] = {cur_url}

            for _redir in range(4):
                elapsed = time.monotonic() - start_mon
                timeout_left = rem_deadline_s - elapsed
                if timeout_left <= 0:
                    raise ConnectorError("DEADLINE_EXCEEDED", "connector request timed out", http_status=504)

                # Egress-time credential injection for exact bound origin ONLY.
                if hasattr(self.broker, "build_auth_payload"):
                    auth_headers, auth_query, cred_version = await self.broker.build_auth_payload(
                        scope,
                        cred_ref,
                        provider_id=manifest.provider_id,
                        bound_origin=expected_origin,
                        required_scope=op.scope,
                        credential_type=op.credential_type,
                    )
                else:
                    auth_headers, cred_version = await self.broker.build_auth_headers(
                        scope,
                        cred_ref,
                        provider_id=manifest.provider_id,
                        bound_origin=expected_origin,
                        required_scope=op.scope,
                        credential_type=op.credential_type,
                    )
                    auth_query = {}
                req_headers = {"Accept": "application/json", "User-Agent": "aiagent-connector/1.0"}
                if cur_body is not None:
                    req_headers["Content-Type"] = "application/json"
                req_headers.update(auth_headers)

                send_url = cur_url
                send_path = cur_path
                if auth_query:
                    sep = "&" if "?" in cur_url else "?"
                    encoded_auth_q = urlencode(sorted(auth_query.items()))
                    send_url = f"{cur_url}{sep}{encoded_auth_q}"
                    psep = "&" if "?" in cur_path else "?"
                    send_path = f"{cur_path}{psep}{encoded_auth_q}"

                body_sha = sha256_bytes(cur_body) if cur_body is not None else _EMPTY_BODY_SHA256
                dest = EgressDestination(
                    scheme=urlsplit(cur_url).scheme.lower(),
                    host=urlsplit(cur_url).hostname or "",
                    port=urlsplit(cur_url).port or (443 if expected_origin.startswith("https://") else 80),
                    method=cur_method,
                    target_path=send_path,
                    body_sha256=body_sha,
                )
                # R16-05: When auth_query mutates target_path (send_path != cur_path), issue a fresh
                # Permit bound to send_path via permit_issuer rather than reusing an un-authed initial_permit.
                eff_initial_permit = None if (auth_query and permit_issuer is not None) else initial_permit
                permit, permit_used = await _issue_permit(
                    dest=dest,
                    initial_permit=eff_initial_permit,
                    initial_permit_used=permit_used,
                    permit_issuer=permit_issuer,
                )

                reservation = None
                req_units = 0
                if manifest.provider_id in {"amazon_keepa", "keepa"}:
                    from .keepa_provider import estimate_keepa_token_ceiling

                    req_units = estimate_keepa_token_ceiling(op.operation_id, arguments)
                cred_scope_key = (
                    quota_policy.credential_pool_id
                    if (quota_policy is not None and quota_policy.credential_pool_id)
                    else (cred_ref or "")
                )
                req_cost = (
                    estimate_cost_micro_usd(quota_policy, calls=1, units=req_units) if quota_policy is not None else 0
                )
                if self.quota_ledger is not None:
                    if quota_policy is None:
                        raise ConnectorError(
                            "QUOTA_POLICY_UNCONFIGURED",
                            f"quota policy missing for {manifest.provider_id}/{op.operation_id}",
                            http_status=503,
                        )
                    try:
                        reservation = self.quota_ledger.reserve(
                            policy=quota_policy,
                            tenant_id=scope.tenant_id,
                            owner_user_id=scope.owner_user_id,
                            workspace_id=scope.workspace_id,
                            provider_id=manifest.provider_id,
                            operation_id=op.operation_id,
                            credential_scope_key=cred_scope_key,
                            run_id=ctx.run_id,
                            root_run_id=ctx.root_run_id,
                            requested_calls=1,
                            requested_units=req_units,
                            requested_cost_micro_usd=req_cost,
                        )
                    except QuotaCooldownError as exc:
                        req_headers.clear()
                        auth_headers.clear()
                        retry_s = (
                            max(1.0, (exc.retry_after_at - datetime.now(UTC)).total_seconds())
                            if exc.retry_after_at is not None
                            else 60.0
                        )
                        return None, permit_used, cur_refreshed, retry_s, None, "QUOTA_COOLDOWN_ACTIVE"
                    except QuotaExceededError as exc:
                        req_headers.clear()
                        auth_headers.clear()
                        return None, permit_used, cur_refreshed, None, None, exc.code
                    except (QuotaError, Exception) as exc:
                        req_headers.clear()
                        auth_headers.clear()
                        raise ConnectorError(
                            "QUOTA_LEDGER_UNAVAILABLE",
                            f"durable quota reservation failed: {redact_connector_text(str(exc))}",
                            http_status=503,
                        ) from exc

                try:
                    resp = await self.transport.send(
                        method=cur_method,
                        target_url=send_url,
                        host_header=host_header,
                        headers=req_headers,
                        body=cur_body,
                        timeout_s=timeout_left,
                        max_response_bytes=max_bytes,
                        permit=permit,
                        expected_origin=expected_origin,
                        allow_insecure_for_tests=manifest.allow_insecure_for_tests,
                    )
                except EgressSecurityError as exc:
                    if reservation is not None and self.quota_ledger is not None:
                        self.quota_ledger.release(
                            reservation.reservation_id,
                            tenant_id=scope.tenant_id,
                            confirmed_pre_send_failure=True,
                            reason_code=exc.code,
                        )
                    raise
                except ConnectorError as exc:
                    if reservation is not None and self.quota_ledger is not None:
                        if exc.post_send:
                            self.quota_ledger.mark_unknown_consumed(
                                reservation.reservation_id, tenant_id=scope.tenant_id, reason_code=exc.code
                            )
                        else:
                            self.quota_ledger.release(
                                reservation.reservation_id,
                                tenant_id=scope.tenant_id,
                                confirmed_pre_send_failure=True,
                                reason_code=exc.code,
                            )
                    if idempotent_ro and not exc.post_send and exc.retryable and attempt < max_retries:
                        backoff = min(
                            0.25 * (2**attempt), max(0.0, rem_deadline_s - (time.monotonic() - start_mon) - 0.1)
                        )
                        if backoff > 0:
                            await asyncio.sleep(backoff)
                        break
                    raise
                except Exception as exc:
                    if reservation is not None and self.quota_ledger is not None:
                        self.quota_ledger.mark_unknown_consumed(
                            reservation.reservation_id, tenant_id=scope.tenant_id, reason_code=type(exc).__name__
                        )
                    raise
                finally:
                    req_headers.clear()
                    auth_headers.clear()

                if reservation is not None and self.quota_ledger is not None:
                    actual_units = req_units
                    if manifest.provider_id in {"amazon_keepa", "keepa"} and resp.status < 400 and resp.body:
                        try:
                            from .keepa_provider import extract_keepa_token_settlement

                            parsed_body = json.loads(resp.body.decode("utf-8", "strict"))
                            settlement = extract_keepa_token_settlement(parsed_body)
                            if settlement.tokens_consumed is not None:
                                actual_units = max(0, int(settlement.tokens_consumed))
                        except Exception:
                            pass
                    actual_cost = (
                        estimate_cost_micro_usd(quota_policy, calls=1, units=actual_units)
                        if quota_policy is not None
                        else 0
                    )
                    try:
                        self.quota_ledger.settle(
                            reservation.reservation_id,
                            tenant_id=scope.tenant_id,
                            actual_calls=1,
                            actual_units=actual_units,
                            actual_cost_micro_usd=actual_cost,
                            root_run_id=ctx.root_run_id,
                        )
                    except Exception as exc:
                        raise ConnectorError(
                            "QUOTA_LEDGER_UNAVAILABLE",
                            f"durable quota settlement failed: {redact_connector_text(str(exc))}",
                            http_status=503,
                        ) from exc

                if resp.status in _REDIRECT_STATUSES:
                    loc = resp.header("location") or ""
                    cur_url, cur_path = _validate_redirect_url(
                        loc,
                        current_url=cur_url,
                        bound_origin=expected_origin,
                        allow_insecure_for_tests=manifest.allow_insecure_for_tests,
                    )
                    if cur_url in visited_redir:
                        raise EgressSecurityError("REDIRECT_LOOP_DETECTED", "redirect loop detected")
                    visited_redir.add(cur_url)
                    if resp.status == 303 and cur_method != "HEAD":
                        cur_method = "GET"
                        cur_body = None
                    continue

                eff_refresh_issuer = refresh_permit_issuer or permit_issuer
                if (
                    resp.status == 401
                    and not cur_refreshed
                    and cred_ref is not None
                    and op.credential_type == "oauth2"
                    and manifest.oauth_config is not None
                    and eff_refresh_issuer is not None
                ):
                    cur_refreshed = True
                    refreshed = await self._refresh_oauth_via_egress(
                        scope=scope,
                        manifest=manifest,
                        credential_ref=cred_ref,
                        expected_version=cred_version,
                        permit_issuer=eff_refresh_issuer,
                        ctx=ctx,
                        op=op,
                        quota_policy=quota_policy,
                        credential_scope_key=cred_scope_key,
                    )
                    if refreshed.available:
                        continue
                    if refreshed.reason_code in (
                        "QUOTA_COOLDOWN_ACTIVE",
                        "QUOTA_CALLS_EXCEEDED",
                        "QUOTA_UNITS_EXCEEDED",
                        "QUOTA_COST_EXCEEDED",
                        "RUN_BUDGET_EXCEEDED",
                    ):
                        return None, permit_used, cur_refreshed, None, None, refreshed.reason_code
                    if refreshed.reason_code == "QUOTA_LEDGER_UNAVAILABLE":
                        raise ConnectorError(
                            "QUOTA_LEDGER_UNAVAILABLE",
                            "durable quota ledger unavailable during 401 OAuth refresh",
                            http_status=503,
                        )
                    return resp, permit_used, cur_refreshed, None, refreshed, None

                if resp.status == 429:
                    retry_after = parse_retry_after_s(resp.header("retry-after"), cap_s=op.rate_limit.retry_after_cap_s)
                    if retry_after is None and manifest.provider_id in {"amazon_keepa", "keepa"} and resp.body:
                        try:
                            from .keepa_provider import extract_keepa_retry_after_s

                            parsed_429 = json.loads(resp.body.decode("utf-8", "replace"))
                            if isinstance(parsed_429, dict):
                                retry_after = extract_keepa_retry_after_s(
                                    parsed_429,
                                    headers=dict(resp.headers),
                                    cap_s=op.rate_limit.retry_after_cap_s,
                                )
                        except Exception:
                            retry_after = None
                    delay = (
                        retry_after
                        if retry_after is not None
                        else min(0.5 * (2**attempt), op.rate_limit.retry_after_cap_s)
                    )
                    self.rate_limiter.note_retry_after(scope, manifest, op, delay)
                    if self.quota_ledger is not None:
                        try:
                            self.quota_ledger.record_cooldown(
                                tenant_id=scope.tenant_id,
                                provider_id=manifest.provider_id,
                                operation_id=op.operation_id,
                                credential_scope_key=cred_scope_key,
                                retry_after_seconds=delay,
                                reason_code="HTTP_429_RETRY_AFTER",
                            )
                        except Exception as exc:
                            raise ConnectorError(
                                "QUOTA_LEDGER_UNAVAILABLE",
                                f"durable cooldown persistence failed: {redact_connector_text(str(exc))}",
                                http_status=503,
                            ) from exc
                    time_left = rem_deadline_s - (time.monotonic() - start_mon)
                    if (
                        idempotent_ro
                        and attempt < max_retries
                        and delay <= op.rate_limit.retry_after_cap_s
                        and delay < time_left - 0.05
                    ):
                        await asyncio.sleep(delay)
                        break
                    return resp, permit_used, cur_refreshed, delay, None, None

                if resp.status >= 500 and idempotent_ro and attempt < max_retries:
                    backoff = min(0.2 * (2**attempt), op.rate_limit.retry_after_cap_s)
                    if backoff < (rem_deadline_s - (time.monotonic() - start_mon) - 0.05):
                        await asyncio.sleep(backoff)
                        break
                return resp, permit_used, cur_refreshed, None, None, None
            else:
                raise EgressSecurityError("TOO_MANY_REDIRECTS", "redirect limit exceeded")

        raise ConnectorError("RETRY_EXHAUSTED", "bounded retries exhausted", http_status=502)

    async def _refresh_oauth_via_egress(
        self,
        *,
        scope: ConnectorScope,
        manifest: ConnectorManifest,
        credential_ref: str,
        expected_version: int,
        permit_issuer: PermitIssuer | None,
        ctx: ConnectorExecutionContext | None = None,
        op: ConnectorOperationSpec | None = None,
        quota_policy: ConnectorQuotaPolicy | None = None,
        credential_scope_key: str | None = None,
    ) -> Any:
        oauth_cfg = manifest.oauth_config
        if oauth_cfg is None or permit_issuer is None:
            from .contracts import CredentialStatus

            return CredentialStatus(available=False, status="AUTH_REQUIRED", reason_code="REFRESH_UNAVAILABLE")

        u = urlsplit(oauth_cfg.token_url)
        scheme, host, port, token_origin = normalize_origin_parts(
            f"{u.scheme}://{u.netloc}",
            allow_insecure_for_tests=manifest.allow_insecure_for_tests or oauth_cfg.allow_insecure_for_tests,
        )
        token_path = f"{u.path or '/'}?{u.query}" if u.query else (u.path or "/")
        host_hdr = _format_host_header(scheme, host, port)

        client_cfg = resolve_oauth_client_for_provider(manifest.provider_id, configured=self._oauth_clients)
        if client_cfg is None and hasattr(self.broker, "oauth_client_for_credential"):
            client_cfg = self.broker.oauth_client_for_credential(scope, credential_ref)
        client_id = client_cfg.client_id if client_cfg is not None else (oauth_cfg.client_id or "")
        client_secret = client_cfg.client_secret_value() if client_cfg is not None else ""
        eff_op_id = op.operation_id if op is not None else "__oauth_token__"
        eff_cred_key = (
            credential_scope_key
            if credential_scope_key is not None
            else (
                quota_policy.credential_pool_id
                if (quota_policy is not None and quota_policy.credential_pool_id)
                else credential_ref
            )
        )
        eff_oauth_policy: ConnectorQuotaPolicy | None = None
        if self.quota_ledger is not None:
            resolved_pol = quota_policy
            if resolved_pol is None and op is not None:
                try:
                    resolved_pol = self._resolve_quota_policy(manifest, op)
                except ConnectorError:
                    resolved_pol = None
            if resolved_pol is None:
                source_map = (
                    self._quota_policies
                    if self._quota_policies is not None
                    else load_quota_policies_from_env(self._effective_env())
                )
                cand = source_map.get((manifest.provider_id, eff_op_id)) or source_map.get(manifest.provider_id)
                if cand is not None and cand.provider_id == manifest.provider_id:
                    try:
                        cand.validate()
                        resolved_pol = cand
                    except QuotaPolicyError:
                        resolved_pol = None
                elif manifest.provider_id not in COMMERCIAL_PROVIDER_IDS:
                    resolved_pol = ConnectorQuotaPolicy(
                        provider_id=manifest.provider_id,
                        operation_id=eff_op_id,
                        window_seconds=60,
                        max_calls=10,
                        max_units=100,
                        max_cost_micro_usd=0,
                        enforce_credential_pool=True,
                        billing_tier="free",
                        cost_per_call_micro_usd=0,
                        cost_per_unit_micro_usd=0,
                        contract_ceiling_known=True,
                    )
            if resolved_pol is not None:
                eff_oauth_policy = (
                    resolved_pol
                    if (resolved_pol.operation_id is None or resolved_pol.operation_id == eff_op_id)
                    else ConnectorQuotaPolicy(
                        provider_id=resolved_pol.provider_id,
                        operation_id=eff_op_id,
                        window_seconds=resolved_pol.window_seconds,
                        max_calls=resolved_pol.max_calls,
                        max_units=resolved_pol.max_units,
                        max_cost_micro_usd=resolved_pol.max_cost_micro_usd,
                        require_known_ceiling=resolved_pol.require_known_ceiling,
                        enforce_credential_pool=resolved_pol.enforce_credential_pool,
                        billing_tier=resolved_pol.billing_tier,
                        cost_per_call_micro_usd=resolved_pol.cost_per_call_micro_usd,
                        cost_per_unit_micro_usd=resolved_pol.cost_per_unit_micro_usd,
                        contract_ceiling_known=resolved_pol.contract_ceiling_known,
                        credential_pool_id=resolved_pol.credential_pool_id,
                    )
                )

        async def _do_refresh(refresh_token: str) -> RefreshResult:
            if oauth_cfg.grant_type == "client_credentials":
                form_fields: dict[str, str] = {"grant_type": "client_credentials"}
                if oauth_cfg.allowed_scopes:
                    form_fields["scope"] = " ".join(oauth_cfg.allowed_scopes)
            else:
                form_fields = {
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                }
            if client_id:
                form_fields["client_id"] = client_id
            if client_secret:
                form_fields["client_secret"] = client_secret
            form_bytes = urlencode(form_fields).encode("utf-8")
            dest = EgressDestination(
                scheme=scheme,
                host=host,
                port=port,
                method="POST",
                target_path=token_path,
                body_sha256=sha256_bytes(form_bytes),
            )
            oauth_reservation = None
            oauth_cost = (
                estimate_cost_micro_usd(eff_oauth_policy, calls=1, units=0) if eff_oauth_policy is not None else 0
            )
            if self.quota_ledger is not None:
                if eff_oauth_policy is None:
                    return RefreshResult(ok=False, pre_send=True, error_code="QUOTA_POLICY_UNCONFIGURED")
                try:
                    oauth_reservation = self.quota_ledger.reserve(
                        policy=eff_oauth_policy,
                        tenant_id=scope.tenant_id,
                        owner_user_id=scope.owner_user_id,
                        workspace_id=scope.workspace_id,
                        provider_id=manifest.provider_id,
                        operation_id=eff_op_id,
                        credential_scope_key=eff_cred_key,
                        run_id=ctx.run_id if ctx is not None else None,
                        root_run_id=ctx.root_run_id if ctx is not None else None,
                        requested_calls=1,
                        requested_units=0,
                        requested_cost_micro_usd=oauth_cost,
                    )
                except QuotaCooldownError:
                    return RefreshResult(ok=False, pre_send=True, error_code="QUOTA_COOLDOWN_ACTIVE")
                except QuotaExceededError as exc:
                    return RefreshResult(ok=False, pre_send=True, error_code=exc.code)
                except (QuotaError, Exception):
                    return RefreshResult(ok=False, pre_send=True, error_code="QUOTA_LEDGER_UNAVAILABLE")

            try:
                issued = permit_issuer(dest)
                if inspect.isawaitable(issued):
                    issued = await issued
                resp = await self.transport.send(
                    method="POST",
                    target_url=oauth_cfg.token_url,
                    host_header=host_hdr,
                    headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                    body=form_bytes,
                    timeout_s=10.0,
                    max_response_bytes=65_536,
                    permit=str(issued),
                    expected_origin=token_origin,
                    allow_insecure_for_tests=manifest.allow_insecure_for_tests or oauth_cfg.allow_insecure_for_tests,
                )
            except EgressSecurityError as exc:
                if oauth_reservation is not None and self.quota_ledger is not None:
                    self.quota_ledger.release(
                        oauth_reservation.reservation_id,
                        tenant_id=scope.tenant_id,
                        confirmed_pre_send_failure=True,
                        reason_code=exc.code,
                        root_run_id=ctx.root_run_id if ctx is not None else None,
                    )
                return RefreshResult(ok=False, pre_send=True, error_code=exc.code)
            except ConnectorError as exc:
                if oauth_reservation is not None and self.quota_ledger is not None:
                    if exc.post_send:
                        self.quota_ledger.mark_unknown_consumed(
                            oauth_reservation.reservation_id,
                            tenant_id=scope.tenant_id,
                            reason_code=exc.code,
                            root_run_id=ctx.root_run_id if ctx is not None else None,
                        )
                    else:
                        self.quota_ledger.release(
                            oauth_reservation.reservation_id,
                            tenant_id=scope.tenant_id,
                            confirmed_pre_send_failure=True,
                            reason_code=exc.code,
                            root_run_id=ctx.root_run_id if ctx is not None else None,
                        )
                return RefreshResult(
                    ok=False,
                    uncertain=exc.post_send,
                    pre_send=not exc.post_send,
                    error_code=exc.code,
                )
            except Exception as exc:
                if oauth_reservation is not None and self.quota_ledger is not None:
                    self.quota_ledger.mark_unknown_consumed(
                        oauth_reservation.reservation_id,
                        tenant_id=scope.tenant_id,
                        reason_code=type(exc).__name__,
                        root_run_id=ctx.root_run_id if ctx is not None else None,
                    )
                return RefreshResult(ok=False, uncertain=True, error_code=type(exc).__name__)

            if oauth_reservation is not None and self.quota_ledger is not None:
                try:
                    self.quota_ledger.settle(
                        oauth_reservation.reservation_id,
                        tenant_id=scope.tenant_id,
                        actual_calls=1,
                        actual_units=0,
                        actual_cost_micro_usd=oauth_cost,
                        reason_code=f"OAUTH_HTTP_{resp.status}",
                        root_run_id=ctx.root_run_id if ctx is not None else None,
                    )
                except Exception:
                    return RefreshResult(ok=False, uncertain=True, error_code="QUOTA_LEDGER_UNAVAILABLE")

            if resp.status == 429:
                retry_cap = op.rate_limit.retry_after_cap_s if op is not None else 60.0
                retry_after = parse_retry_after_s(resp.header("retry-after"), cap_s=retry_cap)
                delay = retry_after if retry_after is not None else min(10.0, retry_cap)
                if self.quota_ledger is not None:
                    try:
                        self.quota_ledger.record_cooldown(
                            tenant_id=scope.tenant_id,
                            provider_id=manifest.provider_id,
                            operation_id=eff_op_id,
                            credential_scope_key=eff_cred_key,
                            retry_after_seconds=delay,
                            reason_code="OAUTH_HTTP_429_RETRY_AFTER",
                        )
                    except Exception:
                        return RefreshResult(ok=False, uncertain=True, error_code="QUOTA_LEDGER_UNAVAILABLE")
                return RefreshResult(ok=False, pre_send=True, error_code="QUOTA_COOLDOWN_ACTIVE")
            if resp.status in (400, 401):
                err_code = "REFRESH_FAILED"
                permanent = False
                try:
                    err_doc = json.loads(resp.body.decode("utf-8", "replace"))
                    if isinstance(err_doc, dict) and err_doc.get("error") == "invalid_grant":
                        permanent = True
                        err_code = "INVALID_GRANT"
                except ValueError:
                    pass
                return RefreshResult(ok=False, permanent_revocation=permanent, error_code=err_code)
            if resp.status >= 500:
                return RefreshResult(ok=False, uncertain=True, error_code=f"TOKEN_HTTP_{resp.status}")
            if resp.status >= 400:
                return RefreshResult(ok=False, error_code=f"TOKEN_HTTP_{resp.status}")
            try:
                doc = json.loads(resp.body.decode("utf-8", "strict"))
            except (UnicodeDecodeError, ValueError):
                return RefreshResult(ok=False, uncertain=True, error_code="INVALID_TOKEN_RESPONSE")
            if not isinstance(doc, dict) or not doc.get("access_token"):
                return RefreshResult(ok=False, uncertain=True, error_code="INVALID_TOKEN_RESPONSE")
            expires_at: str | None = None
            if isinstance(doc.get("expires_in"), (int, float)) and float(doc["expires_in"]) > 0:
                from datetime import timedelta

                expires_at = (
                    (datetime.now(UTC) + timedelta(seconds=float(doc["expires_in"]))).isoformat().replace("+00:00", "Z")
                )
            raw_scope = doc.get("scope")
            granted: tuple[str, ...] | None = None
            if isinstance(raw_scope, str) and raw_scope.strip():
                granted = tuple(s for s in raw_scope.split() if s)
            return RefreshResult(
                ok=True,
                access_token=str(doc["access_token"]),
                refresh_token=str(doc.get("refresh_token") or ""),
                expires_at=expires_at,
                granted_scopes=granted,
            )

        return await self.broker.single_flight_refresh(
            scope,
            credential_ref,
            expected_version=expected_version,
            refresh_fn=_do_refresh,
            allow_without_refresh_token=(oauth_cfg.grant_type == "client_credentials"),
        )

    @staticmethod
    def _fail_closed_observation(
        *,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        fetched_at: str,
        status: ObservationStatus,
        error_code: str,
        retry_after_s: float | None = None,
        source_url: str | None = None,
    ) -> NormalizedObservation:
        target = source_url or f"{manifest.origin}{op.path_pattern}"
        return NormalizedObservation(
            status=status,
            provider_id=manifest.provider_id,
            operation_id=op.operation_id,
            claim_kind="unverified",
            source_id=f"{manifest.provider_id}:{op.operation_id}",
            fetched_at=fetched_at,
            event_at=None,
            conditions={"fail_closed": True},
            items=[],
            missing_fields=[],
            evidence=EvidenceRef(
                source_id=f"{manifest.provider_id}:{op.operation_id}",
                source_url=redact_url_secrets(target),
                fetched_at=fetched_at,
                event_at=None,
                raw_ref=f"connector://{manifest.provider_id}/{op.operation_id}/none",
                extractor_revision=f"{manifest.version}:{manifest.release_digest[:12]}",
            ),
            pagination_coverage=PaginationCoverage(
                pages_fetched=0,
                items_returned=0,
                truncated=False,
                truncated_reason=error_code,
                seen_cursors=0,
                complete=False,
            ),
            error_code=redact_connector_text(error_code),
            retry_after_s=retry_after_s,
            untrusted_data=True,
        )
