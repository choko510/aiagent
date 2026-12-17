"""SSRF guard, URL normalizer, local allowlist, and DNS rebinding verifier (Spec Section 6.4)."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

type IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address

BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "100.100.100.200",
    }
)

BLOCKED_METADATA_IPS: frozenset[IPAddr] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)

# Internal management, database, RPC, and container daemon ports blocked even in local mode.
BLOCKED_INTERNAL_PORTS: frozenset[int] = frozenset(
    {
        22,  # SSH
        23,  # Telnet
        25,  # SMTP
        111,  # RPCbind
        135,  # MSRPC
        139,  # NetBIOS
        445,  # SMB
        2375,  # Docker daemon (plaintext)
        2376,  # Docker daemon (TLS)
        2379,  # etcd client
        2380,  # etcd peer
        3306,  # MySQL
        5432,  # PostgreSQL
        6379,  # Redis
        6443,  # Kubernetes API
        9090,  # Prometheus / management RPC
        9200,  # Elasticsearch
        10250,  # Kubelet
        10255,  # Kubelet read-only
        11211,  # Memcached
        27017,  # MongoDB
    }
)


class SSRFGuardError(ValueError):
    """Raised when an endpoint or connected IP violates SSRF or transport security rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class LocalAllowlistRule:
    scheme: str
    host: str
    port: int
    path_prefix: str = "/"
    allow_unauthenticated_http: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "scheme", self.scheme.strip().lower())
        object.__setattr__(self, "host", self.host.strip().lower().strip("[]").rstrip("."))
        prefix = self.path_prefix.strip() or "/"
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        object.__setattr__(self, "path_prefix", prefix)


@dataclass(frozen=True, slots=True)
class NormalizedEndpoint:
    base_url: str
    chat_completions_url: str
    models_url: str
    scheme: str
    host: str
    port: int
    path: str
    resolved_ips: tuple[str, ...]
    is_local: bool


def _unwrap_ip(ip_str: str) -> IPAddr:
    raw = ip_str.strip().strip("[]")
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(raw)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_metadata_ip(ip_obj: IPAddr) -> bool:
    return ip_obj in BLOCKED_METADATA_IPS or ip_obj.is_link_local


_IPV6_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV6_6TO4_NET = ipaddress.IPv6Network("2002::/16")
_IPV6_TEREDO_NET = ipaddress.IPv6Network("2001::/32")


def _is_public_global_ip(ip_obj: IPAddr) -> bool:
    if _is_metadata_ip(ip_obj):
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and (
        ip_obj in _IPV6_NAT64_NET
        or ip_obj in _IPV6_NAT64_LOCAL_NET
        or ip_obj in _IPV6_6TO4_NET
        or ip_obj in _IPV6_TEREDO_NET
        or ip_obj.sixtofour is not None
        or ip_obj.teredo is not None
    ):
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return bool(ip_obj.is_global)


def _normalize_path(raw_path: str) -> str:
    path = raw_path.strip()
    low_path = path.lower()
    if ".." in path or "%2e" in low_path or "\\" in path or "%5c" in low_path:
        raise SSRFGuardError("INVALID_PATH", "endpoint path must not contain traversal segments or backslashes")
    while "//" in path:
        path = path.replace("//", "/")
    path = path.rstrip("/")
    if path.endswith("/chat/completions"):
        path = path[: -len("/chat/completions")].rstrip("/")
    while "/v1/v1" in path:
        path = path.replace("/v1/v1", "/v1")
    if not path:
        path = "/v1"
    elif not path.startswith("/"):
        path = "/" + path
    return path


def normalize_openai_compat_base_url(url: str) -> str:
    """Normalize an OpenAI-compatible base URL and prevent /v1/v1/chat/completions duplication."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFGuardError("INVALID_URL", "endpoint URL is required")
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SSRFGuardError("INVALID_URL", "endpoint URL contains whitespace or control characters")
    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFGuardError("FORBIDDEN_SCHEME", f"unsupported scheme {scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise SSRFGuardError("USERINFO_FORBIDDEN", "endpoint URL must not contain userinfo")
    if parts.query or parts.fragment:
        raise SSRFGuardError("QUERY_OR_FRAGMENT_FORBIDDEN", "endpoint URL must not contain query or fragment")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFGuardError("INVALID_URL", "endpoint URL must include a hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise SSRFGuardError("INVALID_URL", "invalid port in endpoint URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SSRFGuardError("INVALID_URL", "port out of range")

    norm_path = _normalize_path(parts.path)
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    return urlunsplit((scheme, netloc, norm_path, "", ""))


def _default_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFGuardError("DNS_RESOLUTION_FAILED", f"DNS resolution failed for {host!r}") from exc
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip_s = sockaddr[0]
            if ip_s not in ips:
                ips.append(ip_s)
    return ips


def _resolve_host_ips(
    host: str,
    port: int,
    resolver: Callable[[str, int], list[str]] | None,
) -> list[IPAddr]:
    try:
        return [_unwrap_ip(host)]
    except ValueError:
        pass
    fn = resolver if resolver is not None else _default_resolve
    raw_ips = fn(host, port)
    if not raw_ips:
        raise SSRFGuardError("DNS_RESOLUTION_FAILED", f"no IP addresses resolved for {host!r}")
    out: list[IPAddr] = []
    for raw in raw_ips:
        try:
            out.append(_unwrap_ip(raw))
        except ValueError as exc:
            raise SSRFGuardError("DNS_RESOLUTION_FAILED", f"invalid resolved IP {raw!r}") from exc
    return out


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    norm_prefix = prefix.rstrip("/")
    return path == norm_prefix or path.startswith(norm_prefix + "/")


def validate_openai_compat_endpoint(
    url: str,
    *,
    is_local: bool,
    auth_mode: str,
    allowlist: Sequence[LocalAllowlistRule] = (),
    resolver: Callable[[str, int], list[str]] | None = None,
) -> NormalizedEndpoint:
    """Validate an OpenAI-compatible endpoint URL for external or local AI mode."""
    base_url = normalize_openai_compat_base_url(url)
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").strip().lower().rstrip(".")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path

    # Always block cloud metadata hosts/IPs even in local mode.
    if host in BLOCKED_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        raise SSRFGuardError("METADATA_BLOCKED", f"cloud metadata host {host!r} is forbidden")

    # Always block internal management / RPC ports even in local mode.
    if port in BLOCKED_INTERNAL_PORTS:
        raise SSRFGuardError("FORBIDDEN_PORT", f"internal management/RPC port {port} is forbidden")

    resolved = _resolve_host_ips(host, port, resolver)

    # Always block cloud metadata / link-local IPs even in local mode.
    for ip_obj in resolved:
        if _is_metadata_ip(ip_obj):
            raise SSRFGuardError("METADATA_BLOCKED", f"cloud metadata or link-local IP {ip_obj} is forbidden")

    if not is_local:
        if scheme != "https":
            raise SSRFGuardError("HTTPS_REQUIRED", "external OpenAI-compatible endpoints require HTTPS")
        for ip_obj in resolved:
            if not _is_public_global_ip(ip_obj):
                raise SSRFGuardError(
                    "PRIVATE_IP_BLOCKED",
                    f"external endpoint resolved to non-public IP {ip_obj}",
                )
    else:
        matched_rule: LocalAllowlistRule | None = None
        for rule in allowlist:
            if (
                rule.scheme == scheme
                and rule.host == host
                and rule.port == port
                and _path_matches_prefix(path, rule.path_prefix)
            ):
                matched_rule = rule
                break
        if matched_rule is None:
            raise SSRFGuardError(
                "LOCAL_ALLOWLIST_DENIED",
                f"local endpoint {scheme}://{host}:{port}{path} does not match any allowlist rule",
            )
        if scheme == "http" and (auth_mode != "none" or not matched_rule.allow_unauthenticated_http):
            raise SSRFGuardError(
                "UNAUTHENTICATED_HTTP_REQUIRED",
                "plaintext HTTP for local endpoints is permitted only when auth_mode=='none' and allow_unauthenticated_http is True",
            )

    resolved_strs = tuple(str(ip) for ip in resolved)
    return NormalizedEndpoint(
        base_url=base_url,
        chat_completions_url=f"{base_url}/chat/completions",
        models_url=f"{base_url}/models",
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        resolved_ips=resolved_strs,
        is_local=is_local,
    )


def verify_connected_ip(
    ip_str: str,
    *,
    is_local: bool,
    allowed_ips: set[str] | None = None,
) -> None:
    """Verify the actual peer IP after TCP connect to defend against DNS rebinding."""
    try:
        ip_obj = _unwrap_ip(ip_str)
    except ValueError as exc:
        raise SSRFGuardError("DNS_REBINDING_BLOCKED", f"invalid connected IP {ip_str!r}") from exc

    if _is_metadata_ip(ip_obj):
        raise SSRFGuardError("METADATA_BLOCKED", f"connected IP {ip_obj} is a forbidden metadata/link-local address")

    if allowed_ips is not None:
        canonical_allowed = {str(_unwrap_ip(a)) for a in allowed_ips}
        if str(ip_obj) not in canonical_allowed:
            raise SSRFGuardError(
                "DNS_REBINDING_BLOCKED",
                f"connected IP {ip_obj} does not match pre-validated DNS resolution",
            )

    if not is_local and not _is_public_global_ip(ip_obj):
        raise SSRFGuardError(
            "DNS_REBINDING_BLOCKED",
            f"connected IP {ip_obj} is not a public global IP address",
        )
