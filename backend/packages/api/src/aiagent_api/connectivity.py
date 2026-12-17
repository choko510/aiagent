"""Universal Edge & Connectivity Contract (R1/R10): Trusted Proxy, Host validation, Body Cap, Rate Limit, Discovery.

Implements:
- Anti-spoofing trusted-proxy resolution (`X-Forwarded-*` and RFC 7239 `Forwarded`) gated strictly by
  `AIAGENT_TRUSTED_PROXY_CIDRS` with rightmost trusted-hop resolution and fail-closed conflict detection (R10-01).
- `Host` header validation against `AIAGENT_PUBLIC_ORIGIN` and `AIAGENT_ALLOWED_HOSTS` (421 Misdirected Request),
  evaluating `AIAGENT_ALLOWED_HOSTS` even when `AIAGENT_PUBLIC_ORIGIN` is unset, with loopback/internal
  healthcheck allowances for `/healthz` and `/readyz`.
- Same-origin validation for cookie mutations and WebSocket upgrades using trusted effective scheme/host/port.
- Pure ASGI middleware (`ConnectivityASGIMiddleware`) enforcing Host validation (421), streaming incremental
  request body byte cap (`AIAGENT_MAX_REQUEST_BYTES` -> 413 for chunked, HTTP/2, and missing `Content-Length`
  without buffering huge bodies or interfering with SSE), and per-client-IP rate limiting (429) (R10-04).
- Eviction-bypass-resistant `SlidingWindowRateLimiter` (in-memory single-worker) and
  `SQLiteSlidingWindowRateLimiter` (shared multi-worker SQLite via `AIAGENT_RATE_LIMIT_STORE_PATH`, no Redis).
- Unauthenticated `GET /.well-known/aiagent-md` discovery contract (`Cache-Control: no-store`).

Production Worker Rate-Limit Boundary (R10-04):
- By default (`AIAGENT_RATE_LIMIT_STORE_PATH` unset), `SlidingWindowRateLimiter` tracks per-IP windows in
  process-local memory (safe and atomic for single-worker `uvicorn` deployments such as `core-2g`).
- For multi-worker deployments (`uvicorn --workers N` where `N > 1`), set `AIAGENT_RATE_LIMIT_STORE_PATH`
  to a shared writable SQLite file path (e.g. `/run/aiagent/rate-limit.sqlite3`) so all workers enforce a
  single atomic sliding window via SQLite WAL + `BEGIN IMMEDIATE` without requiring Redis.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from aiagent_core import config
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

_HEALTHCHECK_PATHS = frozenset({"/healthz", "/readyz"})
_INTERNAL_HEALTH_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "api", "edge", "testserver"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_SSE_HEARTBEAT_SECONDS = 25
_FORWARDED_PAIR_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^;\s,]+))')

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ForwardedHeaderError(ValueError):
    """Raised when a trusted proxy supplies malformed or conflicting forwarded/host headers (fail closed)."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


class _PayloadTooLargeError(Exception):
    """Internal control-flow signal raised by the streaming ASGI receive wrapper on body cap breach."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(f"Payload exceeds {max_bytes} bytes")


class RateLimiterProtocol(Protocol):
    def allow(self, key: str, *, limit: int, now: float | None = None) -> tuple[bool, int]: ...
    def reset(self) -> None: ...


@dataclass(frozen=True, slots=True)
class EffectiveRequestOrigin:
    """Resolved effective origin and client IP after trusted-proxy evaluation."""

    scheme: str
    host: str
    port: int
    client_ip: str
    trusted_proxy: bool

    @property
    def origin(self) -> str:
        formatted_host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        if self.port == default_port:
            return f"{self.scheme}://{formatted_host}"
        return f"{self.scheme}://{formatted_host}:{self.port}"

    @property
    def host_port(self) -> str:
        formatted_host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        if self.port == default_port:
            return formatted_host
        return f"{formatted_host}:{self.port}"


@lru_cache(maxsize=32)
def _parse_trusted_networks_cached(raw: str | None) -> tuple[IPNetwork, ...]:
    env_arg: dict[str, str] = {} if raw is None else {"AIAGENT_TRUSTED_PROXY_CIDRS": raw}
    cidrs = config.trusted_proxy_cidrs(env_arg)
    return tuple(ipaddress.ip_network(c, strict=False) for c in cidrs)


def _parse_trusted_networks(env: Mapping[str, str] | None = None) -> tuple[IPNetwork, ...]:
    e = env if env is not None else os.environ
    raw = e["AIAGENT_TRUSTED_PROXY_CIDRS"].strip() if "AIAGENT_TRUSTED_PROXY_CIDRS" in e else None
    return _parse_trusted_networks_cached(raw)


def _ip_in_networks(raw_ip: str, networks: tuple[IPNetwork, ...]) -> bool:
    cleaned = raw_ip.strip().strip('"')
    if not cleaned:
        return False
    # Strip RFC 7239 IPv6 brackets and optional port if present
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end != -1:
            cleaned = cleaned[1:end]
    elif cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _get_header_values(headers: Any, name: str) -> list[str]:
    if hasattr(headers, "getlist"):
        return [str(v) for v in headers.getlist(name)]
    val = headers.get(name)
    return [str(val)] if val is not None else []


def _parse_host_header(raw_host: str, default_scheme: str) -> tuple[str, int] | None:
    cleaned = raw_host.strip().lower()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None
    if "/" in cleaned or "@" in cleaned or "\\" in cleaned or "?" in cleaned or "#" in cleaned:
        return None
    try:
        parsed = urlsplit(f"{default_scheme}://{cleaned}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return None
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    default_port = 443 if default_scheme == "https" else 80
    return host, (port if port is not None else default_port)


def _parse_rfc7239_forwarded_values(header_values: list[str]) -> tuple[list[dict[str, str]], bool]:
    """Parse RFC 7239 `Forwarded` header(s) into a list of lowercased parameter dicts.

    Returns `(entries, had_nonempty_input)`. Raises `ForwardedHeaderError` if non-empty input is malformed.
    """
    entries: list[dict[str, str]] = []
    had_nonempty = False
    for raw_header in header_values:
        if not raw_header.strip():
            continue
        had_nonempty = True
        for raw_element in raw_header.split(","):
            element = raw_element.strip()
            if not element:
                raise ForwardedHeaderError("INVALID_FORWARDED_HEADER", "Empty element in Forwarded header")
            params: dict[str, str] = {}
            for match in _FORWARDED_PAIR_RE.finditer(element):
                key = match.group(1).lower()
                val = match.group(2) if match.group(2) is not None else (match.group(3) or "")
                params[key] = val.strip()
            if not params:
                raise ForwardedHeaderError("INVALID_FORWARDED_HEADER", "Malformed Forwarded header element")
            entries.append(params)
    return entries, had_nonempty


def _clean_ip_token(raw: str) -> str | None:
    token = raw.strip().strip('"')
    if not token or token.lower() == "unknown" or token.startswith("_"):
        return None
    if token.startswith("["):
        end = token.find("]")
        if end == -1:
            return None
        token = token[1:end]
    elif token.count(":") == 1 and "." in token:
        token = token.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return None


def _extract_client_ip_from_chain(candidates: list[str], trusted_nets: tuple[IPNetwork, ...], fallback: str) -> str:
    """Walk forwarded chain right-to-left, returning the first IP outside trusted proxy CIDRs."""
    valid = [ip for raw in candidates if (ip := _clean_ip_token(raw)) is not None]
    if not valid:
        return fallback
    for ip in reversed(valid):
        if not _ip_in_networks(ip, trusted_nets):
            return ip
    return valid[0]


def _select_trusted_forwarded_entries(
    entries: list[dict[str, str]],
    trusted_nets: tuple[IPNetwork, ...],
) -> list[dict[str, str]]:
    """Select the rightmost trusted-hop suffix of RFC 7239 `Forwarded` entries.

    When the rightmost entry carries a valid `for=` IP, walk right-to-left while `for=` belongs
    to a trusted proxy CIDR so untrusted client-prepended entries to the left are discarded.
    When `for=` is absent on the rightmost entry, inspect all entries so conflicts fail closed.
    """
    if not entries:
        return []
    rightmost_for = _clean_ip_token(entries[-1].get("for", ""))
    if rightmost_for is None:
        return entries
    idx = len(entries) - 1
    while idx > 0 and _ip_in_networks(entries[idx].get("for", ""), trusted_nets):
        idx -= 1
    return entries[idx:]


def _resolve_single_consistent_proto(header_values: list[str]) -> str:
    """Parse X-Forwarded-Proto values using rightmost resolution; fail closed on invalid or conflicting values."""
    tokens: list[str] = []
    for raw in header_values:
        if not raw.strip():
            continue
        for part in raw.split(","):
            val = part.strip().lower()
            if val not in ("http", "https"):
                raise ForwardedHeaderError("INVALID_FORWARDED_PROTO", f"Invalid X-Forwarded-Proto value: {part!r}")
            tokens.append(val)
    if not tokens:
        return ""
    if len(set(tokens)) > 1:
        raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "Conflicting X-Forwarded-Proto values")
    return tokens[-1]


def _resolve_single_consistent_host(header_values: list[str], default_scheme: str) -> tuple[str, int] | None:
    """Parse X-Forwarded-Host values using rightmost resolution; fail closed on invalid or conflicting values."""
    parsed_items: list[tuple[str, int]] = []
    for raw in header_values:
        if not raw.strip():
            continue
        for part in raw.split(","):
            cleaned = part.strip()
            parsed = _parse_host_header(cleaned, default_scheme)
            if parsed is None:
                raise ForwardedHeaderError("INVALID_FORWARDED_HOST", f"Invalid X-Forwarded-Host value: {part!r}")
            parsed_items.append(parsed)
    if not parsed_items:
        return None
    if len(set(parsed_items)) > 1:
        raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "Conflicting X-Forwarded-Host values")
    return parsed_items[-1]


def resolve_trusted_forwarded_context(
    request: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> EffectiveRequestOrigin:
    """Resolve effective scheme, host, port, and client IP, trusting forwarded headers ONLY from trusted proxies.

    - Untrusted peers: all `X-Forwarded-*` and `Forwarded` headers are discarded/ignored.
    - Trusted peers: resolves rightmost trusted-hop values and fails closed (`ForwardedHeaderError`) on
      conflicting/multiple inconsistent values or invalid origins.
    """
    trusted_nets = _parse_trusted_networks(env)
    peer_host = (request.client.host if getattr(request, "client", None) is not None else "") or ""
    trusted_proxy = _ip_in_networks(peer_host, trusted_nets)

    raw_scheme = (getattr(request.url, "scheme", "http") or "http").lower()
    scheme = "https" if raw_scheme in ("https", "wss") else "http"

    headers = request.headers
    host_values = [v.strip() for v in _get_header_values(headers, "host") if v.strip()]
    if len({v.lower() for v in host_values}) > 1:
        raise ForwardedHeaderError("INVALID_HOST_HEADER", "Conflicting Host headers")
    host_hdr = host_values[-1] if host_values else ""
    if host_hdr:
        parsed_host = _parse_host_header(host_hdr, scheme)
        if parsed_host is None:
            raise ForwardedHeaderError("INVALID_HOST_HEADER", f"Malformed Host header: {host_hdr!r}")
        host, port = parsed_host
    else:
        url_host = (getattr(request.url, "hostname", None) or "localhost").lower()
        url_port = getattr(request.url, "port", None)
        host = url_host
        port = int(url_port) if url_port is not None else (443 if scheme == "https" else 80)

    client_ip = _clean_ip_token(peer_host) or (peer_host or "unknown")

    if trusted_proxy:
        fwd_values = _get_header_values(headers, "forwarded")
        fwd_entries, _ = _parse_rfc7239_forwarded_values(fwd_values)
        trusted_fwd_entries = _select_trusted_forwarded_entries(fwd_entries, trusted_nets)

        # 1. Effective scheme (rightmost trusted-hop; fail closed on invalid or conflicting values)
        xfp = _resolve_single_consistent_proto(_get_header_values(headers, "x-forwarded-proto"))
        fwd_protos: list[str] = []
        for entry in trusted_fwd_entries:
            if "proto" in entry:
                p_val = entry["proto"].strip().lower()
                if p_val not in ("http", "https"):
                    raise ForwardedHeaderError("INVALID_FORWARDED_PROTO", f"Invalid Forwarded proto: {p_val!r}")
                fwd_protos.append(p_val)
        if len(set(fwd_protos)) > 1:
            raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "Conflicting Forwarded proto values")
        fwd_proto = fwd_protos[-1] if fwd_protos else ""
        if xfp and fwd_proto and xfp != fwd_proto:
            raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "X-Forwarded-Proto conflicts with Forwarded")

        eff_proto = xfp or fwd_proto
        if eff_proto and eff_proto != scheme:
            had_explicit_port = _host_has_explicit_port(host_hdr)
            scheme = eff_proto
            if not had_explicit_port:
                port = 443 if scheme == "https" else 80

        # 2. Effective host/port (rightmost trusted-hop; fail closed on invalid or conflicting values)
        xfh_parsed = _resolve_single_consistent_host(_get_header_values(headers, "x-forwarded-host"), scheme)
        fwd_hosts: list[tuple[str, int]] = []
        for entry in trusted_fwd_entries:
            if "host" in entry:
                parsed_fh = _parse_host_header(entry["host"], scheme)
                if parsed_fh is None:
                    raise ForwardedHeaderError("INVALID_FORWARDED_HOST", f"Invalid Forwarded host: {entry['host']!r}")
                fwd_hosts.append(parsed_fh)
        if len(set(fwd_hosts)) > 1:
            raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "Conflicting Forwarded host values")
        fwd_host_parsed = fwd_hosts[-1] if fwd_hosts else None
        if xfh_parsed is not None and fwd_host_parsed is not None and xfh_parsed != fwd_host_parsed:
            raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "X-Forwarded-Host conflicts with Forwarded")

        eff_host_tuple = xfh_parsed or fwd_host_parsed
        if eff_host_tuple is not None:
            host, port = eff_host_tuple

        # 3. Effective client IP (right-to-left untrusted IP extraction across all header lines)
        xff_tokens: list[str] = []
        for raw_xff in _get_header_values(headers, "x-forwarded-for"):
            if raw_xff.strip():
                xff_tokens.extend(raw_xff.split(","))
        xff_ip = _extract_client_ip_from_chain(xff_tokens, trusted_nets, "") if xff_tokens else ""

        fwd_fors = [entry["for"] for entry in fwd_entries if "for" in entry]
        fwd_ip = _extract_client_ip_from_chain(fwd_fors, trusted_nets, "") if fwd_fors else ""

        if xff_ip and fwd_ip and xff_ip != fwd_ip:
            raise ForwardedHeaderError("CONFLICTING_FORWARDED_HEADERS", "X-Forwarded-For conflicts with Forwarded for")
        if xff_ip:
            client_ip = xff_ip
        elif fwd_ip:
            client_ip = fwd_ip

    return EffectiveRequestOrigin(
        scheme=scheme,
        host=host,
        port=port,
        client_ip=client_ip,
        trusted_proxy=trusted_proxy,
    )


def _host_has_explicit_port(host_hdr: str) -> bool:
    cleaned = host_hdr.strip()
    if not cleaned:
        return False
    if cleaned.startswith("["):
        return "]:" in cleaned
    return ":" in cleaned


def _matches_allowed_host(eff: EffectiveRequestOrigin, entry: str) -> bool:
    if _host_has_explicit_port(entry):
        parsed = _parse_host_header(entry, eff.scheme)
        if parsed is None:
            return False
        return eff.host == parsed[0] and eff.port == parsed[1]
    cleaned = entry.strip().lower().strip("[]").rstrip(".")
    return eff.host == cleaned


def validate_host_header(
    request: Request,
    public_origin: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str | None]:
    """Validate request Host/effective host against `AIAGENT_PUBLIC_ORIGIN` and `AIAGENT_ALLOWED_HOSTS`.

    - Evaluates `AIAGENT_ALLOWED_HOSTS` even when `AIAGENT_PUBLIC_ORIGIN` is unset.
    - Allows `/healthz` and `/readyz` on loopback and internal Docker service hostnames.
    - Fails closed on malformed or conflicting forwarded/host headers.
    """
    try:
        eff = resolve_trusted_forwarded_context(request, env=env)
    except ForwardedHeaderError as exc:
        return False, exc.code

    path = request.url.path
    if path in _HEALTHCHECK_PATHS and eff.host in _INTERNAL_HEALTH_HOSTS:
        return True, None

    pub = public_origin if public_origin is not None else config.public_origin(env)
    allowed = config.allowed_hosts(env)
    if not pub and not allowed:
        e = os.environ if env is None else env
        explicit_mode = (e.get("AIAGENT_INGRESS_MODE") or "").strip().lower()
        if explicit_mode == "local_only":
            local_allowed = _INTERNAL_HEALTH_HOSTS | {"testserver", "testclient"}
            if eff.host not in local_allowed:
                return False, "LOCAL_ONLY_EXTERNAL_HOST_BLOCKED"
        return True, None

    if pub:
        parsed_pub = urlsplit(pub)
        pub_scheme = parsed_pub.scheme.lower()
        pub_host = (parsed_pub.hostname or "").lower().rstrip(".")
        pub_port = parsed_pub.port or (443 if pub_scheme == "https" else 80)
        if eff.host == pub_host and eff.port == pub_port:
            return True, None

    for entry in allowed:
        if _matches_allowed_host(eff, entry):
            return True, None

    return False, "HOST_HEADER_MISMATCH"


def validate_same_origin(
    request: Any,
    *,
    require_origin: bool = False,
    allow_referer: bool = True,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Verify Origin (or Referer for HTTP) matches the trusted effective origin (scheme, host, port)."""
    headers = request.headers
    origin_raw = (headers.get("origin") or "").strip()
    referer_raw = (headers.get("referer") or "").strip() if allow_referer else ""
    candidate = origin_raw or referer_raw
    if not candidate:
        return not require_origin

    try:
        cu = urlsplit(candidate)
        c_scheme = cu.scheme.lower()
        c_host = (cu.hostname or "").strip().lower().rstrip(".")
        if c_scheme not in ("http", "https") or not c_host:
            return False
        c_port = cu.port or (443 if c_scheme == "https" else 80)
    except ValueError:
        return False

    try:
        eff = resolve_trusted_forwarded_context(request, env=env)
    except ForwardedHeaderError:
        return False
    return c_scheme == eff.scheme and c_host == eff.host and c_port == eff.port


class SlidingWindowRateLimiter:
    """Thread-safe, eviction-bypass-resistant per-client-IP sliding-window rate limiter.

    Hardening properties (R10-04):
    - Atomic check-and-record protected by `threading.Lock`.
    - Bounded cardinality via LRU (`OrderedDict`) with expired-first pruning.
    - Never evicts an active offending key (`len(bucket) >= limit`) to prevent eviction-bypass attacks.
    - Fails closed if the tracking table is completely saturated by active offending keys under a
      high-cardinality IP flood.
    """

    def __init__(self, *, window_seconds: float = 60.0, max_tracked_keys: int = 10_000) -> None:
        self._window_s = window_seconds
        self._max_keys = max(1, max_tracked_keys)
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, *, limit: int, now: float | None = None) -> tuple[bool, int]:
        """Return `(allowed, retry_after_seconds)` for `key` under `limit` requests per window."""
        if limit <= 0:
            return True, 0
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window_s
        with self._lock:
            existing = self._buckets.get(key)
            if existing is not None:
                while existing and existing[0] <= cutoff:
                    existing.popleft()
                self._buckets.move_to_end(key)
                if len(existing) >= limit:
                    retry_after = max(1, int(self._window_s - (ts - existing[0])) + 1)
                    return False, retry_after
                existing.append(ts)
                return True, 0

            if len(self._buckets) >= self._max_keys:
                # 1. Prune all expired buckets first
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)

            if len(self._buckets) >= self._max_keys:
                # 2. Evict least-recently-used NON-offending key; never evict active offending keys
                evict_key: str | None = None
                for k, q in self._buckets.items():
                    while q and q[0] <= cutoff:
                        q.popleft()
                    if len(q) < limit:
                        evict_key = k
                        break
                if evict_key is not None:
                    self._buckets.pop(evict_key, None)
                else:
                    # Table saturated exclusively by active offending keys (high-cardinality IP flood): fail closed.
                    return False, max(1, int(self._window_s))

            new_bucket: deque[float] = deque([ts])
            self._buckets[key] = new_bucket
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class SQLiteSlidingWindowRateLimiter:
    """Multi-worker, process-safe sliding-window rate limiter backed by a shared SQLite WAL file (no Redis).

    Suitable for multi-worker `uvicorn --workers N` production deployments via `AIAGENT_RATE_LIMIT_STORE_PATH`.
    Uses wall-clock timestamps (`time.time()`), `threading.Lock`, and `BEGIN IMMEDIATE` transactions so
    concurrent threads and OS processes share a single atomic sliding window with eviction-bypass protection.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        window_seconds: float = 60.0,
        max_tracked_keys: int = 10_000,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._window_s = window_seconds
        self._max_keys = max(1, max_tracked_keys)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("CREATE TABLE IF NOT EXISTS rate_limit_hits (key TEXT NOT NULL, ts REAL NOT NULL)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_limit_key_ts ON rate_limit_hits (key, ts)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_rate_limit_ts ON rate_limit_hits (ts)")

    def allow(self, key: str, *, limit: int, now: float | None = None) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        ts = time.time() if now is None else now
        cutoff = ts - self._window_s
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM rate_limit_hits WHERE key = ? AND ts <= ?", (key, cutoff))
                row = self._conn.execute(
                    "SELECT COUNT(*), MIN(ts) FROM rate_limit_hits WHERE key = ? AND ts > ?",
                    (key, cutoff),
                ).fetchone()
                count = int(row[0]) if row else 0
                min_ts = float(row[1]) if (row and row[1] is not None) else ts

                if count >= limit:
                    self._conn.execute("COMMIT")
                    retry_after = max(1, int(self._window_s - (ts - min_ts)) + 1)
                    return False, retry_after

                if count == 0:
                    active_keys_row = self._conn.execute(
                        "SELECT COUNT(DISTINCT key) FROM rate_limit_hits WHERE ts > ?",
                        (cutoff,),
                    ).fetchone()
                    active_keys = int(active_keys_row[0]) if active_keys_row else 0
                    if active_keys >= self._max_keys:
                        # Prune expired rows globally first
                        self._conn.execute("DELETE FROM rate_limit_hits WHERE ts <= ?", (cutoff,))
                        evict_row = self._conn.execute(
                            """
                            SELECT key FROM rate_limit_hits
                            WHERE ts > ?
                            GROUP BY key
                            HAVING COUNT(*) < ?
                            ORDER BY MAX(ts) ASC
                            LIMIT 1
                            """,
                            (cutoff, limit),
                        ).fetchone()
                        if evict_row is not None:
                            self._conn.execute("DELETE FROM rate_limit_hits WHERE key = ?", (evict_row[0],))
                        else:
                            # All tracked keys are active offending keys: fail closed
                            self._conn.execute("COMMIT")
                            return False, max(1, int(self._window_s))

                self._conn.execute("INSERT INTO rate_limit_hits (key, ts) VALUES (?, ?)", (key, ts))
                self._conn.execute("COMMIT")
                return True, 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def reset(self) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM rate_limit_hits")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def create_rate_limiter(
    *,
    env: Mapping[str, str] | None = None,
    window_seconds: float = 60.0,
    max_tracked_keys: int = 10_000,
) -> RateLimiterProtocol:
    """Create the configured rate limiter (shared SQLite if `AIAGENT_RATE_LIMIT_STORE_PATH` is set, else in-memory)."""
    store_path = config.rate_limit_store_path(env)
    if store_path:
        return SQLiteSlidingWindowRateLimiter(
            store_path,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
        )
    return SlidingWindowRateLimiter(window_seconds=window_seconds, max_tracked_keys=max_tracked_keys)


def _check_content_length(headers: Any, max_bytes: int) -> JSONResponse | None:
    raw_values = [v.strip() for v in _get_header_values(headers, "content-length") if v.strip()]
    if not raw_values:
        return None
    parsed_lengths: set[int] = set()
    for val in raw_values:
        if not val.isascii() or not val.isdigit():
            return JSONResponse({"error": "INVALID_CONTENT_LENGTH"}, status_code=400)
        parsed_lengths.add(int(val))
    if len(parsed_lengths) > 1:
        return JSONResponse({"error": "INVALID_CONTENT_LENGTH"}, status_code=400)
    if next(iter(parsed_lengths)) > max_bytes:
        return JSONResponse({"error": "PAYLOAD_TOO_LARGE", "maxBytes": max_bytes}, status_code=413)
    return None


class ConnectivityASGIMiddleware:
    """Pure ASGI middleware enforcing Host/Forwarded checks, streaming body cap (413), and per-IP rate limit (429).

    Unlike Starlette's `BaseHTTPMiddleware`, this wraps the raw ASGI `receive` callable directly so:
    - Chunked transfers, HTTP/2 streams, and requests without `Content-Length` are byte-counted incrementally
      and rejected with `413 Payload Too Large` without buffering huge payloads in memory.
    - Server-Sent Events (SSE) responses stream directly through `send` without middleware buffering.
    """

    def __init__(
        self,
        app: Any,
        *,
        rate_limiter: RateLimiterProtocol | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.app = app
        self._env = env
        self._rate_limiter = rate_limiter or create_rate_limiter(env=env)

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[[], Awaitable[MutableMapping[str, Any]]],
        send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)

        # 1. Forwarded/Host header validation (400 for malformed/conflicting forwarded headers, 421 for host mismatch)
        try:
            eff = resolve_trusted_forwarded_context(request, env=self._env)
        except ForwardedHeaderError as exc:
            resp = JSONResponse({"error": exc.code}, status_code=400)
            await resp(scope, receive, send)
            return

        host_ok, host_err = validate_host_header(request, env=self._env)
        if not host_ok:
            resp = JSONResponse({"error": host_err or "HOST_HEADER_MISMATCH"}, status_code=421)
            await resp(scope, receive, send)
            return

        # 2. Content-Length fast-path check (400 invalid / 413 too large)
        max_bytes = config.max_request_body_bytes(self._env)
        cl_err = _check_content_length(request.headers, max_bytes)
        if cl_err is not None:
            await cl_err(scope, receive, send)
            return

        # 3. Per-client-IP sliding-window rate limiter (429; exempts healthchecks)
        if request.url.path not in _HEALTHCHECK_PATHS:
            rpm = config.rate_limit_rpm(self._env)
            if rpm > 0:
                allowed, retry_after = self._rate_limiter.allow(eff.client_ip, limit=rpm)
                if not allowed:
                    resp = JSONResponse(
                        {"error": "RATE_LIMIT_EXCEEDED"},
                        status_code=429,
                        headers={"Retry-After": str(retry_after)},
                    )
                    await resp(scope, receive, send)
                    return

        # 4. Incremental streaming body byte cap (Transfer-Encoding: chunked, HTTP/2, missing Content-Length)
        received_bytes = 0
        response_started = False
        payload_too_large = False

        async def bounded_receive() -> MutableMapping[str, Any]:
            nonlocal received_bytes, payload_too_large
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                received_bytes += len(chunk)
                if received_bytes > max_bytes:
                    payload_too_large = True
                    raise _PayloadTooLargeError(max_bytes)
            return message

        async def tracking_send(message: MutableMapping[str, Any]) -> None:
            nonlocal response_started
            if payload_too_large and not response_started:
                # Suppress inner framework fallback responses (e.g., FastAPI body-parser 400)
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, tracking_send)
        except _PayloadTooLargeError:
            payload_too_large = True

        if payload_too_large and not response_started:
            resp = JSONResponse(
                {"error": "PAYLOAD_TOO_LARGE", "maxBytes": max_bytes},
                status_code=413,
            )
            await resp(scope, receive, send)


def create_connectivity_middleware(
    *,
    rate_limiter: RateLimiterProtocol | None = None,
    env: Mapping[str, str] | None = None,
) -> Callable[[Request, Callable[[Request], Awaitable[Response]]], Awaitable[Response]]:
    """Build the HTTP middleware function (for `app.middleware('http')` callers); prefer `ConnectivityASGIMiddleware`."""
    limiter = rate_limiter or create_rate_limiter(env=env)

    async def connectivity_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        try:
            eff = resolve_trusted_forwarded_context(request, env=env)
        except ForwardedHeaderError as exc:
            return JSONResponse({"error": exc.code}, status_code=400)

        host_ok, host_err = validate_host_header(request, env=env)
        if not host_ok:
            return JSONResponse({"error": host_err or "HOST_HEADER_MISMATCH"}, status_code=421)

        max_bytes = config.max_request_body_bytes(env)
        cl_err = _check_content_length(request.headers, max_bytes)
        if cl_err is not None:
            return cl_err

        if request.url.path not in _HEALTHCHECK_PATHS:
            rpm = config.rate_limit_rpm(env)
            if rpm > 0:
                allowed, retry_after = limiter.allow(eff.client_ip, limit=rpm)
                if not allowed:
                    return JSONResponse(
                        {"error": "RATE_LIMIT_EXCEEDED"},
                        status_code=429,
                        headers={"Retry-After": str(retry_after)},
                    )

        return await call_next(request)

    return connectivity_middleware


def _device_gateway_enabled(env: Mapping[str, str] | None = None) -> bool:
    e = env if env is not None else os.environ
    for key in ("AIAGENT_DEVICE_ENABLED", "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED"):
        if e.get(key, "0").strip().lower() in _TRUTHY:
            return True
    return False


def build_connectivity_router(*, env: Mapping[str, str] | None = None) -> APIRouter:
    """Build the unauthenticated `/.well-known/aiagent-md` discovery router."""
    router = APIRouter(tags=["connectivity"])

    @router.get("/.well-known/aiagent-md")
    async def well_known_discovery(request: Request) -> JSONResponse:
        eff = resolve_trusted_forwarded_context(request, env=env)
        canonical_origin = config.public_origin(env) or eff.origin
        payload: dict[str, Any] = {
            "schemaVersion": "1.0",
            "protocolVersion": "1.0",
            "serverIdentity": config.server_identity_id(env),
            "canonicalOrigin": canonical_origin,
            "apiBase": "/v1",
            "authCapabilities": {
                "bearerToken": True,
                "webSessionCookie": True,
                "csrfRequiredForCookieMutations": True,
            },
            "sseCapabilities": {
                "supported": True,
                "heartbeatSeconds": _SSE_HEARTBEAT_SECONDS,
                "lastEventIdSupported": True,
                "cursorRecovery": True,
            },
            "deviceGatewayCapabilities": {
                "enabled": _device_gateway_enabled(env),
                "wssConnectPath": "/v1/device/connect",
                "wssPairPath": "/v1/device/pair",
                "subprotocol": "aiagent-device.v1",
            },
            "clientCompatibility": {
                "minClientVersion": "0.1.0",
                "supportedPlatforms": ["web", "windows", "android", "ios"],
            },
        }
        return JSONResponse(payload, headers={"Cache-Control": "no-store"})

    return router
