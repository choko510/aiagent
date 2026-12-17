"""Lightweight OpenTelemetry-compatible tracing & W3C Trace Context propagation (SPEC-GAP-0007).

Design goals:
- Works with zero external collector (OTLP export is disabled by default unless
  `AIAGENT_OTEL_ENABLED=1` AND `OTEL_EXPORTER_OTLP_ENDPOINT` is configured).
- Non-blocking, bounded-queue OTLP/HTTP JSON (`v1/traces`) exporter with short timeout and
  fail-open semantics: collector outages never block or crash API/worker execution.
- Strict attribute redaction: secrets, API keys, tokens, cookies, Authorization headers,
  prompt/request bodies, and PII fields are stripped before storage or export.
- End-to-end W3C `traceparent` / `tracestate` propagation across HTTP (ASGI/FastAPI),
  transactional outbox payloads, background workers, and outbound gateway calls.
"""

from __future__ import annotations

import contextvars
import http.client
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import threading
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, Self

from . import logging as core_logging
from . import metrics as core_metrics

_TRUTHY = frozenset({"1", "true", "yes", "on"})

TRACE_PAYLOAD_KEY = "_trace"
MAX_ATTRIBUTE_STRING_LENGTH = 512

# W3C Trace Context Level 1: version-trace_id-parent_id-trace_flags
_TRACEPARENT_RE = re.compile(r"^\s*([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(?:-.*)?\s*$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

# OTLP SpanKind numeric enum values (opentelemetry.proto.trace.v1.Span.SpanKind).
_SPAN_KIND_MAP: dict[str, int] = {
    "UNSPECIFIED": 0,
    "INTERNAL": 1,
    "SERVER": 2,
    "CLIENT": 3,
    "PRODUCER": 4,
    "CONSUMER": 5,
}

# Sensitive attribute keys to strip completely (case-insensitive exact or substring match).
_FORBIDDEN_ATTR_KEYS: frozenset[str] = frozenset(
    {
        "secret",
        "secrets",
        "api_key",
        "apikey",
        "x_api_key",
        "x-api-key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer",
        "jwt",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "private_key",
        "client_secret",
        "authorization",
        "proxy_authorization",
        "proxy-authorization",
        "cookie",
        "cookies",
        "set_cookie",
        "set-cookie",
        "session_id",
        "session",
        "prompt",
        "prompts",
        "system_prompt",
        "user_prompt",
        "completion",
        "messages",
        "message_body",
        "request_body",
        "response_body",
        "http.request.body",
        "http.response.body",
        "body",
        "payload",
        "input_text",
        "output_text",
        "email",
        "user_email",
        "phone",
        "phone_number",
        "ssn",
        "address",
        "street_address",
        "pii",
        "credit_card",
        "card_number",
        "dob",
        "date_of_birth",
    }
)

_FORBIDDEN_ATTR_SUBSTRINGS: tuple[str, ...] = (
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "prompt",
    "email",
    "phone",
    "ssn",
    "credit_card",
    "card_number",
    "pii",
    ".body",
    "_body",
)

_EXTRA_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)


def _is_forbidden_attr_key(key: str) -> bool:
    norm = key.strip().lower()
    if not norm:
        return True
    if norm in _FORBIDDEN_ATTR_KEYS:
        return True
    return any(sub in norm for sub in _FORBIDDEN_ATTR_SUBSTRINGS)


def _scrub_string(value: str) -> str:
    redacted = core_logging.redact(value)
    for pattern in _EXTRA_SECRET_VALUE_PATTERNS:
        redacted = pattern.sub("***", redacted)
    if len(redacted) > MAX_ATTRIBUTE_STRING_LENGTH:
        redacted = redacted[:MAX_ATTRIBUTE_STRING_LENGTH]
    return redacted


def _sanitize_attr_value(value: Any) -> str | int | float | bool | list[str | int | float | bool] | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, (list, tuple)):
        items: list[str | int | float | bool] = []
        for item in value[:32]:
            if isinstance(item, (bool, int, float)):
                items.append(item)
            elif item is not None:
                items.append(_scrub_string(str(item)))
        return items
    return _scrub_string(str(value))


def redact_span_attributes(attrs: Mapping[str, Any] | None) -> dict[str, Any]:
    """Strip forbidden secret/prompt/PII keys and scrub embedded secret patterns from values."""
    if not attrs:
        return {}
    cleaned: dict[str, Any] = {}
    for raw_key, raw_val in attrs.items():
        key = str(raw_key)
        if _is_forbidden_attr_key(key):
            continue
        sanitized = _sanitize_attr_value(raw_val)
        if sanitized is not None:
            cleaned[key] = sanitized
    return cleaned


@dataclass(frozen=True, slots=True)
class SpanContext:
    """W3C Trace Context identifier pair."""

    trace_id: str
    span_id: str
    trace_flags: int = 1
    trace_state: str = ""
    is_remote: bool = False

    def is_valid(self) -> bool:
        return (
            len(self.trace_id) == 32
            and self.trace_id != _ZERO_TRACE_ID
            and len(self.span_id) == 16
            and self.span_id != _ZERO_SPAN_ID
        )

    def to_traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{self.trace_flags & 0xFF:02x}"


def _new_trace_id() -> str:
    return secrets.token_hex(16)


def _new_span_id() -> str:
    return secrets.token_hex(8)


def parse_traceparent(header_value: str | None, *, trace_state: str = "") -> SpanContext | None:
    """Parse a W3C `traceparent` header value into a remote `SpanContext`, or `None` if invalid."""
    if not header_value:
        return None
    match = _TRACEPARENT_RE.match(header_value.lower())
    if not match:
        return None
    version, trace_id, span_id, flags_hex = match.groups()
    if version == "ff":
        return None
    if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
        return None
    return SpanContext(
        trace_id=trace_id,
        span_id=span_id,
        trace_flags=int(flags_hex, 16),
        trace_state=trace_state.strip(),
        is_remote=True,
    )


def extract_trace_context(
    headers: Mapping[str, str] | Iterable[tuple[bytes, bytes]] | None,
) -> SpanContext | None:
    """Extract W3C `traceparent` / `tracestate` from HTTP dict headers or raw ASGI header pairs."""
    if headers is None:
        return None
    tp: str | None = None
    ts: str = ""
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            kl = k.lower()
            if kl == "traceparent":
                tp = str(v)
            elif kl == "tracestate":
                ts = str(v)
    else:
        for bk, bv in headers:
            kl = bk.decode("latin-1").lower()
            if kl == "traceparent":
                tp = bv.decode("latin-1")
            elif kl == "tracestate":
                ts = bv.decode("latin-1")
    return parse_traceparent(tp, trace_state=ts)


def inject_trace_context(
    headers: MutableMapping[str, str],
    context: SpanContext | None = None,
) -> MutableMapping[str, str]:
    """Inject W3C `traceparent` (and optional `tracestate`) into outbound `headers`."""
    ctx = context if context is not None else get_current_span_context()
    if ctx is None or not ctx.is_valid():
        return headers
    headers["traceparent"] = ctx.to_traceparent()
    if ctx.trace_state:
        headers["tracestate"] = ctx.trace_state
    return headers


@dataclass(slots=True)
class SpanEvent:
    name: str
    timestamp_ns: int
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class CompletedSpan:
    """Immutable snapshot of a finished span ready for OTLP export or inspection."""

    name: str
    context: SpanContext
    parent_span_id: str | None
    kind: str
    start_time_ns: int
    end_time_ns: int
    attributes: dict[str, Any]
    events: tuple[SpanEvent, ...]
    status_code: str
    status_message: str
    scope_name: str


class SpanExporter(Protocol):
    def export(self, spans: list[CompletedSpan], service_name: str) -> bool: ...


def _to_otlp_any_value(val: Any) -> dict[str, Any]:
    if isinstance(val, bool):
        return {"boolValue": val}
    if isinstance(val, int):
        return {"intValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, list):
        return {"arrayValue": {"values": [_to_otlp_any_value(v) for v in val]}}
    return {"stringValue": str(val)}


def _to_otlp_attributes(attrs: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [{"key": k, "value": _to_otlp_any_value(v)} for k, v in attrs.items()]


def build_otlp_json_payload(spans: list[CompletedSpan], service_name: str) -> dict[str, Any]:
    """Encode a batch of `CompletedSpan` instances into an OTLP/HTTP JSON `v1/traces` payload."""
    by_scope: dict[str, list[dict[str, Any]]] = {}
    for sp in spans:
        status_code_num = 1 if sp.status_code == "OK" else 2 if sp.status_code == "ERROR" else 0
        span_obj: dict[str, Any] = {
            "traceId": sp.context.trace_id,
            "spanId": sp.context.span_id,
            "name": sp.name,
            "kind": _SPAN_KIND_MAP.get(sp.kind.upper(), 1),
            "startTimeUnixNano": str(sp.start_time_ns),
            "endTimeUnixNano": str(sp.end_time_ns),
            "attributes": _to_otlp_attributes(sp.attributes),
            "status": {"code": status_code_num, **({"message": sp.status_message} if sp.status_message else {})},
        }
        if sp.parent_span_id:
            span_obj["parentSpanId"] = sp.parent_span_id
        if sp.events:
            span_obj["events"] = [
                {
                    "timeUnixNano": str(ev.timestamp_ns),
                    "name": ev.name,
                    "attributes": _to_otlp_attributes(ev.attributes),
                }
                for ev in sp.events
            ]
        by_scope.setdefault(sp.scope_name, []).append(span_obj)

    scope_spans = [
        {"scope": {"name": scope_name, "version": "0.3.0"}, "spans": scope_list}
        for scope_name, scope_list in by_scope.items()
    ]
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                    ]
                },
                "scopeSpans": scope_spans,
            }
        ]
    }


_LOGGER = logging.getLogger("aiagent.telemetry")


class OTLPEgressDeniedError(ValueError):
    """Raised when an OTLP endpoint violates Egress Policy (fail-closed)."""

    def __init__(self, message: str, *, host: str = "", reason: str = "host_not_allowlisted") -> None:
        super().__init__(message)
        self.host = host
        self.reason = reason


def _normalize_otlp_traces_url(endpoint: str) -> str:
    clean = endpoint.strip().rstrip("/")
    if not clean.endswith("/v1/traces"):
        clean = f"{clean}/v1/traces"
    return clean


def _normalize_egress_host(raw_host: str) -> str:
    h = raw_host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h or not h.isascii() or any(ch in h for ch in "@/\\?#% \t\r\n") or h.endswith("."):
        raise ValueError("invalid OTLP hostname")
    h = h.lower()
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return h


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_allowed_host_entry(entry: str) -> tuple[str | None, tuple[str, int] | None]:
    raw = entry.strip()
    if not raw or raw == "*":
        return None, None
    # Strip optional scheme if operator supplied e.g. https://collector.internal:4318
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.hostname:
            return None, None
        try:
            norm = _normalize_egress_host(parsed.hostname)
        except ValueError:
            return None, None
        if parsed.port is not None:
            return None, (norm, int(parsed.port))
        return norm, None
    if raw.startswith("[") and "]:" in raw:
        host_part, _, port_part = raw.rpartition(":")
        if port_part.isdigit():
            try:
                return None, (_normalize_egress_host(host_part), int(port_part))
            except ValueError:
                return None, None
    elif raw.count(":") == 1:
        host_part, _, port_part = raw.partition(":")
        if port_part.isdigit():
            try:
                return None, (_normalize_egress_host(host_part), int(port_part))
            except ValueError:
                return None, None
    try:
        return _normalize_egress_host(raw), None
    except ValueError:
        return None, None


def _load_allowed_otlp_hosts(
    allowed_hosts: Iterable[str] | None = None,
) -> tuple[frozenset[str], frozenset[tuple[str, int]]]:
    hosts: set[str] = set()
    host_ports: set[tuple[str, int]] = set()

    env_allowed = os.environ.get("AIAGENT_OTLP_ALLOWED_HOSTS", "")
    raw_entries: list[str] = [part for part in env_allowed.split(",") if part.strip()]
    if allowed_hosts is not None:
        raw_entries.extend(str(item) for item in allowed_hosts)

    for entry in raw_entries:
        h, hp = _parse_allowed_host_entry(entry)
        if h is not None:
            hosts.add(h)
        if hp is not None:
            host_ports.add(hp)

    # Also honor explicit non-wildcard destinations from AIAGENT_EGRESS_CONFIG_FILE / AIAGENT_EGRESS_CONFIG.
    cfg_text = ""
    cfg_file = os.environ.get("AIAGENT_EGRESS_CONFIG_FILE", "").strip()
    if cfg_file:
        try:
            cfg_text = Path(cfg_file).read_text(encoding="utf-8")
        except OSError:
            cfg_text = ""
    else:
        cfg_text = os.environ.get("AIAGENT_EGRESS_CONFIG", "").strip()
    if cfg_text:
        try:
            cfg_obj = json.loads(cfg_text)
        except Exception:
            cfg_obj = None
        if isinstance(cfg_obj, dict) and isinstance(cfg_obj.get("destinations"), dict):
            for dest in cfg_obj["destinations"].values():
                if not isinstance(dest, dict):
                    continue
                raw_dest_host = str(dest.get("host", "")).strip()
                if not raw_dest_host or raw_dest_host == "*":
                    continue
                try:
                    norm_dest_host = _normalize_egress_host(raw_dest_host)
                except ValueError:
                    continue
                raw_port = dest.get("port")
                if isinstance(raw_port, int) and 1 <= raw_port <= 65535:
                    host_ports.add((norm_dest_host, raw_port))
                else:
                    hosts.add(norm_dest_host)

    return frozenset(hosts), frozenset(host_ports)


def validate_otlp_endpoint(
    endpoint: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
) -> tuple[str, str, str, int, str]:
    """Validate an OTLP/HTTP endpoint against Egress Policy (fail-closed).

    Allows loopback (`127.0.0.1`, `::1`, `localhost`) or explicitly allowlisted hosts
    via `allowed_hosts`, `AIAGENT_OTLP_ALLOWED_HOSTS`, or `AIAGENT_EGRESS_CONFIG[_FILE]`.
    Rejects embedded credentials and unallowlisted external hosts.
    """
    url = _normalize_otlp_traces_url(endpoint)
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("invalid OTLP HTTP endpoint")
    try:
        host = _normalize_egress_host(parsed.hostname)
    except ValueError as exc:
        raise OTLPEgressDeniedError("invalid OTLP endpoint host", host="", reason="invalid_host") from exc
    if parsed.username is not None or parsed.password is not None:
        raise OTLPEgressDeniedError(
            f"OTLP endpoint for host {host!r} must not embed credentials in URL",
            host=host,
            reason="credentials_in_url",
        )
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("invalid OTLP endpoint port") from exc
    if not _is_loopback_host(host):
        allow_hosts, allow_host_ports = _load_allowed_otlp_hosts(allowed_hosts)
        if host not in allow_hosts and (host, port) not in allow_host_ports:
            raise OTLPEgressDeniedError(
                f"OTLP endpoint host {host!r} is not allowlisted by egress policy",
                host=host,
                reason="host_not_allowlisted",
            )
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return url, parsed.scheme, host, port, path


class OTLPHttpJsonExporter:
    """Fail-open OTLP/HTTP JSON (`v1/traces`) exporter using stdlib `http.client`."""

    def __init__(
        self,
        endpoint: str,
        *,
        timeout_s: float = 1.5,
        headers: Mapping[str, str] | None = None,
        allowed_hosts: Iterable[str] | None = None,
    ) -> None:
        url, scheme, host, port, path = validate_otlp_endpoint(endpoint, allowed_hosts=allowed_hosts)
        self.url = url
        self._scheme = scheme
        self._host = host
        self._port = port
        self._path = path
        self.timeout_s = max(0.1, float(timeout_s))
        self._headers = dict(headers) if headers else {}
        self.export_successes = 0
        self.export_failures = 0

    def export(self, spans: list[CompletedSpan], service_name: str) -> bool:
        if not spans:
            return True
        conn: http.client.HTTPConnection | None = None
        try:
            body = json.dumps(build_otlp_json_payload(spans, service_name), separators=(",", ":")).encode("utf-8")
            req_headers = {
                "Content-Type": "application/json",
                "User-Agent": "aiagent-telemetry/0.3.0",
                **self._headers,
            }
            if self._scheme == "https":
                conn = http.client.HTTPSConnection(self._host, self._port, timeout=self.timeout_s)
            else:
                conn = http.client.HTTPConnection(self._host, self._port, timeout=self.timeout_s)
            conn.request("POST", self._path, body=body, headers=req_headers)
            resp = conn.getresponse()
            resp.read()
            if 200 <= resp.status < 300:
                self.export_successes += 1
                return True
            self.export_failures += 1
            return False
        except Exception:
            self.export_failures += 1
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


class BoundedBatchSpanProcessor:
    """Non-blocking, bounded-queue background span batcher.

    `enqueue()` never blocks callers: when the queue is full, excess spans are dropped
    and counted in `dropped_spans`.
    """

    def __init__(
        self,
        exporter: SpanExporter,
        service_name: str,
        *,
        max_queue_size: int = 1024,
        batch_size: int = 64,
        flush_interval_s: float = 0.5,
    ) -> None:
        self._exporter = exporter
        self._service_name = service_name
        self._queue: queue.Queue[CompletedSpan] = queue.Queue(maxsize=max(1, max_queue_size))
        self._batch_size = max(1, batch_size)
        self._flush_interval_s = max(0.05, float(flush_interval_s))
        self._stop_event = threading.Event()
        self._flush_event = threading.Event()
        self._flush_done = threading.Event()
        self._lock = threading.Lock()
        self.dropped_spans = 0
        self.exported_spans = 0
        self._thread = threading.Thread(
            target=self._run,
            name="aiagent-otel-exporter",
            daemon=True,
        )
        self._thread.start()

    def enqueue(self, span: CompletedSpan) -> bool:
        if self._stop_event.is_set():
            with self._lock:
                self.dropped_spans += 1
            return False
        try:
            self._queue.put_nowait(span)
            if self._queue.qsize() >= self._batch_size:
                self._flush_event.set()
            return True
        except queue.Full:
            with self._lock:
                self.dropped_spans += 1
            return False

    def _drain_once(self) -> None:
        batch: list[CompletedSpan] = []
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return
        try:
            ok = self._exporter.export(batch, self._service_name)
            if ok:
                with self._lock:
                    self.exported_spans += len(batch)
        except Exception:
            pass

    def _drain_all(self) -> None:
        while not self._queue.empty():
            self._drain_once()

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self._flush_event.wait(timeout=self._flush_interval_s)
            if self._flush_event.is_set():
                self._flush_event.clear()
                self._drain_all()
                self._flush_done.set()
            else:
                self._drain_once()
        self._drain_all()
        self._flush_done.set()

    def flush(self, timeout_s: float = 2.0) -> bool:
        if not self._thread.is_alive():
            return True
        self._flush_done.clear()
        self._flush_event.set()
        return self._flush_done.wait(timeout=max(0.05, timeout_s))

    def shutdown(self, timeout_s: float = 2.0) -> None:
        self._stop_event.set()
        self._flush_event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=max(0.05, timeout_s))


_CURRENT_SPAN: contextvars.ContextVar[Span | None] = contextvars.ContextVar(
    "aiagent_current_span",
    default=None,
)


def get_current_span() -> Span | None:
    return _CURRENT_SPAN.get()


def get_current_span_context() -> SpanContext | None:
    span = _CURRENT_SPAN.get()
    return span.context if span is not None else None


class Span:
    """OpenTelemetry-compatible lightweight span with automatic contextvar scoping."""

    def __init__(
        self,
        name: str,
        *,
        context: SpanContext,
        parent_span_id: str | None,
        kind: str = "INTERNAL",
        scope_name: str = "aiagent",
        attributes: Mapping[str, Any] | None = None,
        on_end: Callable[[CompletedSpan], None] | None = None,
    ) -> None:
        self.name = name
        self.context = context
        self.parent_span_id = parent_span_id
        self.kind = kind.upper()
        self.scope_name = scope_name
        self.start_time_ns = time.time_ns()
        self.end_time_ns: int | None = None
        self._attributes: dict[str, Any] = redact_span_attributes(attributes)
        self._events: list[SpanEvent] = []
        self._status_code: str = "UNSET"
        self._status_message: str = ""
        self._ended = False
        self._on_end = on_end
        self._token: contextvars.Token[Span | None] | None = None

    @property
    def attributes(self) -> dict[str, Any]:
        return dict(self._attributes)

    def get_span_context(self) -> SpanContext:
        return self.context

    def set_attribute(self, key: str, value: Any) -> None:
        if self._ended:
            return
        cleaned = redact_span_attributes({key: value})
        if cleaned:
            self._attributes.update(cleaned)

    def set_attributes(self, attributes: Mapping[str, Any]) -> None:
        if self._ended:
            return
        cleaned = redact_span_attributes(attributes)
        if cleaned:
            self._attributes.update(cleaned)

    def add_event(self, name: str, attributes: Mapping[str, Any] | None = None) -> None:
        if self._ended:
            return
        self._events.append(
            SpanEvent(
                name=name,
                timestamp_ns=time.time_ns(),
                attributes=redact_span_attributes(attributes),
            )
        )

    def set_status(self, code: str, message: str = "") -> None:
        if self._ended:
            return
        self._status_code = code.upper()
        self._status_message = _scrub_string(message) if message else ""

    def record_exception(self, exc: BaseException) -> None:
        if self._ended:
            return
        self.add_event(
            "exception",
            {
                "exception.type": type(exc).__name__,
                "exception.message": _scrub_string(str(exc)),
            },
        )
        self.set_status("ERROR", type(exc).__name__)

    def end(self) -> CompletedSpan | None:
        if self._ended:
            return None
        self._ended = True
        self.end_time_ns = time.time_ns()
        if self._status_code == "UNSET":
            self._status_code = "OK"
        completed = CompletedSpan(
            name=self.name,
            context=self.context,
            parent_span_id=self.parent_span_id,
            kind=self.kind,
            start_time_ns=self.start_time_ns,
            end_time_ns=self.end_time_ns,
            attributes=dict(self._attributes),
            events=tuple(self._events),
            status_code=self._status_code,
            status_message=self._status_message,
            scope_name=self.scope_name,
        )
        if self._on_end is not None:
            try:
                self._on_end(completed)
            except Exception:
                pass
        return completed

    def __enter__(self) -> Self:
        self._token = _CURRENT_SPAN.set(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: Any,
    ) -> None:
        try:
            if exc_val is not None:
                self.record_exception(exc_val)
            self.end()
        finally:
            if self._token is not None:
                _CURRENT_SPAN.reset(self._token)
                self._token = None


class TelemetryRuntime:
    """Active telemetry runtime holding exporter/processor configuration."""

    def __init__(
        self,
        *,
        service_name: str = "aiagent",
        export_enabled: bool = False,
        processor: BoundedBatchSpanProcessor | None = None,
    ) -> None:
        self.service_name = service_name
        self.export_enabled = export_enabled
        self.processor = processor

    def on_span_end(self, span: CompletedSpan) -> None:
        if self.export_enabled and self.processor is not None:
            self.processor.enqueue(span)

    def flush(self, timeout_s: float = 2.0) -> bool:
        if self.processor is not None:
            return self.processor.flush(timeout_s=timeout_s)
        return True

    def shutdown(self, timeout_s: float = 2.0) -> None:
        if self.processor is not None:
            self.processor.shutdown(timeout_s=timeout_s)


_RUNTIME_LOCK = threading.Lock()
_RUNTIME: TelemetryRuntime = TelemetryRuntime()


def configure_telemetry(
    *,
    service_name: str | None = None,
    enabled: bool | None = None,
    endpoint: str | None = None,
    timeout_s: float = 1.5,
    max_queue_size: int = 1024,
    batch_size: int = 64,
    flush_interval_s: float = 0.5,
    exporter: SpanExporter | None = None,
    allowed_hosts: Iterable[str] | None = None,
) -> TelemetryRuntime:
    """Configure process-wide telemetry.

    By default, OTLP export is **disabled** unless `AIAGENT_OTEL_ENABLED=1` (or `enabled=True`)
    AND `OTEL_EXPORTER_OTLP_ENDPOINT` (or `endpoint` / custom `exporter`) is provided and
    permitted by Egress Policy (loopback or explicitly allowlisted).
    """
    global _RUNTIME
    eff_service = (
        service_name
        or os.environ.get("OTEL_SERVICE_NAME", "").strip()
        or os.environ.get("AIAGENT_SERVICE_NAME", "").strip()
        or "aiagent"
    )
    if enabled is None:
        eff_enabled = os.environ.get("AIAGENT_OTEL_ENABLED", "0").strip().lower() in _TRUTHY
    else:
        eff_enabled = bool(enabled)

    eff_endpoint = endpoint if endpoint is not None else os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()

    processor: BoundedBatchSpanProcessor | None = None
    active_export = False
    if eff_enabled:
        active_exporter: SpanExporter | None = exporter
        if active_exporter is None and eff_endpoint:
            try:
                active_exporter = OTLPHttpJsonExporter(
                    eff_endpoint,
                    timeout_s=timeout_s,
                    allowed_hosts=allowed_hosts,
                )
            except OTLPEgressDeniedError as exc:
                core_logging.log(
                    _LOGGER,
                    logging.WARNING,
                    "otlp endpoint rejected by egress policy",
                    host=exc.host,
                    reason=exc.reason,
                )
                core_metrics.record_gateway_call("otlp_exporter", "egress_denied")
                active_exporter = None
            except ValueError:
                core_logging.log(
                    _LOGGER,
                    logging.WARNING,
                    "invalid otlp endpoint configured",
                    reason="invalid_url",
                )
                core_metrics.record_gateway_call("otlp_exporter", "invalid_endpoint")
                active_exporter = None
        if active_exporter is not None:
            processor = BoundedBatchSpanProcessor(
                active_exporter,
                eff_service,
                max_queue_size=max_queue_size,
                batch_size=batch_size,
                flush_interval_s=flush_interval_s,
            )
            active_export = True

    new_runtime = TelemetryRuntime(
        service_name=eff_service,
        export_enabled=active_export,
        processor=processor,
    )
    with _RUNTIME_LOCK:
        old = _RUNTIME
        _RUNTIME = new_runtime
    if old.processor is not None:
        old.shutdown(timeout_s=1.0)
    return new_runtime


def get_telemetry_runtime() -> TelemetryRuntime:
    return _RUNTIME


def flush_telemetry(timeout_s: float = 2.0) -> bool:
    return _RUNTIME.flush(timeout_s=timeout_s)


def shutdown_telemetry(timeout_s: float = 2.0) -> None:
    global _RUNTIME
    with _RUNTIME_LOCK:
        old = _RUNTIME
        _RUNTIME = TelemetryRuntime(service_name=old.service_name, export_enabled=False, processor=None)
    old.shutdown(timeout_s=timeout_s)


class Tracer:
    """OpenTelemetry-style tracer bound to an instrumentation scope name."""

    def __init__(self, name: str) -> None:
        self.name = name

    def start_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        parent: SpanContext | None = None,
        kind: str = "INTERNAL",
    ) -> Span:
        parent_ctx = parent if parent is not None else get_current_span_context()
        if parent_ctx is not None and parent_ctx.is_valid():
            trace_id = parent_ctx.trace_id
            parent_span_id: str | None = parent_ctx.span_id
            trace_flags = parent_ctx.trace_flags
            trace_state = parent_ctx.trace_state
        else:
            trace_id = _new_trace_id()
            parent_span_id = None
            trace_flags = 1
            trace_state = ""

        ctx = SpanContext(
            trace_id=trace_id,
            span_id=_new_span_id(),
            trace_flags=trace_flags,
            trace_state=trace_state,
            is_remote=False,
        )
        runtime = get_telemetry_runtime()
        return Span(
            name,
            context=ctx,
            parent_span_id=parent_span_id,
            kind=kind,
            scope_name=self.name,
            attributes=attributes,
            on_end=runtime.on_span_end,
        )

    def start_as_current_span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        parent: SpanContext | None = None,
        kind: str = "INTERNAL",
    ) -> Span:
        return self.start_span(name, attributes=attributes, parent=parent, kind=kind)


def get_tracer(name: str) -> Tracer:
    """Return a lightweight OpenTelemetry-compatible `Tracer` for scope `name`."""
    return Tracer(name)


def start_span(
    name: str,
    *,
    attributes: Mapping[str, Any] | None = None,
    parent: SpanContext | None = None,
    kind: str = "INTERNAL",
    tracer_name: str = "aiagent",
) -> Span:
    """Start a span (usable as a context manager) with automatic attribute redaction."""
    return get_tracer(tracer_name).start_span(
        name,
        attributes=attributes,
        parent=parent,
        kind=kind,
    )


# ---------------------------------------------------------------------------
# Outbox / Worker trace context helpers
# ---------------------------------------------------------------------------


def trace_context_for_payload(context: SpanContext | None = None) -> dict[str, str]:
    """Serialize active (or explicit) trace context for embedding into outbox/worker payloads."""
    ctx = context if context is not None else get_current_span_context()
    if ctx is None or not ctx.is_valid():
        return {}
    out: dict[str, str] = {"traceparent": ctx.to_traceparent()}
    if ctx.trace_state:
        out["tracestate"] = ctx.trace_state
    return out


def attach_trace_context(
    payload: Mapping[str, Any],
    context: SpanContext | None = None,
) -> dict[str, Any]:
    """Return a shallow copy of `payload` with `_trace` populated when a trace context is active."""
    out = dict(payload)
    tc = trace_context_for_payload(context=context)
    if tc:
        out[TRACE_PAYLOAD_KEY] = tc
    return out


def restore_trace_context(payload: Mapping[str, Any] | None) -> SpanContext | None:
    """Restore a remote `SpanContext` from an outbox/worker payload (nested `_trace` or top-level)."""
    if not isinstance(payload, Mapping):
        return None
    nested = payload.get(TRACE_PAYLOAD_KEY)
    if isinstance(nested, Mapping):
        ctx = extract_trace_context(nested)
        if ctx is not None:
            return ctx
    if "traceparent" in payload:
        return extract_trace_context(payload)
    return None


def with_restored_trace_context(
    payload: Mapping[str, Any] | None,
    span_name: str,
    *,
    attributes: Mapping[str, Any] | None = None,
    kind: str = "CONSUMER",
    tracer_name: str = "aiagent.worker",
) -> Span:
    """Start a child span linked to the trace context embedded in `payload`."""
    parent = restore_trace_context(payload)
    return start_span(
        span_name,
        attributes=attributes,
        parent=parent,
        kind=kind,
        tracer_name=tracer_name,
    )


# ---------------------------------------------------------------------------
# ASGI / FastAPI Observability Middleware & Installer
# ---------------------------------------------------------------------------

ASGIApp = Callable[
    [
        MutableMapping[str, Any],
        Callable[[], Awaitable[MutableMapping[str, Any]]],
        Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


def _resolve_route_template(scope: Mapping[str, Any]) -> str:
    route = scope.get("route")
    route_path = getattr(route, "path", None)
    if isinstance(route_path, str) and route_path:
        return core_metrics.normalize_route(route_path)
    raw_path = str(scope.get("path", "/"))
    return core_metrics.normalize_route(raw_path)


class ObservabilityMiddleware:
    """Pure ASGI middleware providing W3C trace propagation, HTTP server spans, and bounded metrics."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        service_name: str = "aiagent-api",
        registry: core_metrics.MetricsRegistry | None = None,
        exclude_metrics_paths: frozenset[str] = frozenset({"/metrics"}),
    ) -> None:
        self.app = app
        self.service_name = service_name
        self.registry = registry
        self.exclude_metrics_paths = exclude_metrics_paths
        self._tracer = get_tracer(service_name)

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[[], Awaitable[MutableMapping[str, Any]]],
        send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        parent_ctx = extract_trace_context(scope.get("headers"))
        start_perf = time.perf_counter()
        status_code = 500

        with self._tracer.start_span(
            f"{method} {core_metrics.normalize_route(raw_path)}",
            parent=parent_ctx,
            kind="SERVER",
            attributes={"http.request.method": method},
        ) as span:
            traceparent_bytes = span.context.to_traceparent().encode("ascii")
            safe_ts = (
                "".join(ch for ch in span.context.trace_state if 0x20 <= ord(ch) <= 0x7E)[:512]
                if span.context.trace_state
                else ""
            )
            tracestate_bytes = safe_ts.encode("ascii") if safe_ts else b""

            async def send_wrapper(message: MutableMapping[str, Any]) -> None:
                nonlocal status_code
                if message.get("type") == "http.response.start":
                    status_code = int(message.get("status", 500))
                    raw_headers = list(message.get("headers") or [])
                    filtered = [(k, v) for (k, v) in raw_headers if k.lower() not in (b"traceparent", b"tracestate")]
                    filtered.append((b"traceparent", traceparent_bytes))
                    if tracestate_bytes:
                        filtered.append((b"tracestate", tracestate_bytes))
                    message["headers"] = filtered
                await send(message)

            try:
                await self.app(scope, receive, send_wrapper)
            except BaseException:
                status_code = 500
                raise
            finally:
                duration_s = time.perf_counter() - start_perf
                route_template = _resolve_route_template(scope)
                span.name = f"{method} {route_template}"
                span.set_attributes(
                    {
                        "http.route": route_template,
                        "http.response.status_code": status_code,
                    }
                )
                if status_code >= 500:
                    span.set_status("ERROR", f"http_{status_code}")
                if raw_path not in self.exclude_metrics_paths:
                    core_metrics.record_http_request(
                        method=method,
                        route=route_template,
                        status_code=status_code,
                        duration_seconds=duration_s,
                        registry=self.registry,
                    )


def install_observability(
    app: Any,
    *,
    service_name: str = "aiagent-api",
    registry: core_metrics.MetricsRegistry | None = None,
    mount_metrics: bool = True,
    metrics_path: str = "/metrics",
    metrics_auth_dependency: Callable[..., Any] | None = None,
    configure: bool = True,
) -> None:
    """Install `ObservabilityMiddleware` and (optionally) `/metrics` on a FastAPI app."""
    if configure:
        configure_telemetry(service_name=service_name)
    app.add_middleware(
        ObservabilityMiddleware,
        service_name=service_name,
        registry=registry,
        exclude_metrics_paths=frozenset({metrics_path}),
    )
    if mount_metrics:
        handler = core_metrics.create_metrics_handler(
            auth_dependency=metrics_auth_dependency,
            registry=registry,
        )
        app.add_api_route(
            metrics_path,
            handler,
            methods=["GET"],
            include_in_schema=False,
        )
