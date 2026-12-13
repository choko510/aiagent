"""Typed immutable contracts for AI-06 Web Extraction Engine.

Strict separation of fetch vs extract:
- `base_url` is provenance metadata ONLY; the extraction worker never performs network I/O.
- `ResponseArtifact` binds `content_bytes` to its SHA-256 `source_digest`.
- Monetary fields store canonical decimal strings (never binary float) and separate
  `item_price`, `shipping_fee`, `tax`, `unit_price`, and `total_price` roles.
- Missing values remain `value_state="unknown"` with `normalized_value=None` (never 0).
- All extracted content is marked `untrustedData=True` and never grants tool/policy authority.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any, Final, Literal, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import PARSER_NAME, PARSER_VERSION

VALUE_STATES: Final[frozenset[str]] = frozenset({"observed", "estimated", "unknown"})
SOURCE_LAYERS: Final[frozenset[str]] = frozenset({"dom", "json_ld", "meta", "selector", "missing"})
LOCATOR_KINDS: Final[frozenset[str]] = frozenset({"css", "xpath", "json_ld", "meta", "dom_text", "table_cell"})
ALLOWED_ROLES: Final[frozenset[str]] = frozenset(
    {
        "item_price",
        "shipping_fee",
        "tax",
        "unit_price",
        "total_price",
        "stock",
        "sku",
        "model",
        "condition",
        "title",
        "description",
        "published_at",
        "updated_at",
        "valid_until",
        "currency",
        "canonical_url",
        "author",
        "general",
    }
)
FIELD_KINDS: Final[frozenset[str]] = frozenset(
    {"money", "date", "text", "number", "boolean", "stock", "sku", "model", "condition"}
)
RESULT_STATUSES: Final[frozenset[str]] = frozenset({"complete", "partial", "unavailable", "failed"})
QualityState = Literal["complete", "partial", "truncated_bounded", "degraded", "failed"]
QUALITY_STATES: Final[frozenset[str]] = frozenset({"complete", "partial", "truncated_bounded", "degraded", "failed"})
TRUST_LEVEL_UNTRUSTED_WEB: Final[Literal["UNTRUSTED_WEB_CONTENT"]] = "UNTRUSTED_WEB_CONTENT"
ProvenanceKind = Literal["SERVER_FETCH", "SERVER_BROWSER", "USER_PROVIDED"]
PROVENANCE_KINDS: Final[frozenset[str]] = frozenset({"SERVER_FETCH", "SERVER_BROWSER", "USER_PROVIDED"})

_SENSITIVE_QUERY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "authorization",
        "ticket",
        "session",
        "session_id",
        "sid",
        "sig",
        "signature",
        "code",
        "cookie",
        "jwt",
    }
)
_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_SECRET_TOKEN_RE: Final = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,})"
)


class WebExtractionError(Exception):
    """Structured error whose string form is always a safe code without secrets or raw HTML."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        http_status: int = 400,
        retryable: bool = False,
    ) -> None:
        self.code = code
        self.detail = _redact_text(detail)[:256]
        self.http_status = http_status
        self.retryable = retryable
        super().__init__(code)


def _redact_text(text: str) -> str:
    return _SECRET_TOKEN_RE.sub("[REDACTED]", text)


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_iso_instant(value: str, name: str = "timestamp") -> str:
    if not isinstance(value, str) or not value.strip():
        raise WebExtractionError("INVALID_REQUEST", f"{name} must be a non-empty ISO-8601 instant")
    norm = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise WebExtractionError("INVALID_REQUEST", f"{name} is not valid ISO-8601") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise WebExtractionError("INVALID_REQUEST", f"{name} must include timezone offset")
    return value


def validate_sha256(digest: str, name: str = "sourceDigest") -> str:
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise WebExtractionError("INVALID_REQUEST", f"{name} must be 64 lowercase hex characters")
    return digest


def sanitize_url(url: str, *, allow_fixture: bool = True, max_len: int = 2048) -> str:
    """Strip credentials/userinfo and sensitive query parameters from provenance URLs."""
    if not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if not cleaned or len(cleaned) > max_len or any(c in cleaned for c in ("\r", "\n", "\0")):
        return ""
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    allowed_schemes = ("http", "https", "fixture") if allow_fixture else ("http", "https")
    if scheme not in allowed_schemes or not parts.hostname:
        return ""
    host = parts.hostname.lower()
    host_net = f"[{host}]" if ":" in host else host
    try:
        port = parts.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    default_port = 443 if scheme == "https" else (80 if scheme == "http" else None)
    netloc = host_net if (port is None or port == default_port) else f"{host_net}:{port}"
    query_str = ""
    if parts.query:
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k.lower() in _SENSITIVE_QUERY_KEYS or _SECRET_TOKEN_RE.search(v):
                redacted_pairs.append((k, "REDACTED"))
            else:
                redacted_pairs.append((k, v))
        query_str = urlencode(redacted_pairs)
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, query_str, ""))


@dataclass(frozen=True, slots=True)
class ExtractionLimits:
    """Finite resource and parser bounds for offline extraction."""

    max_input_bytes: int = 4 * 1024 * 1024
    max_output_bytes: int = 2 * 1024 * 1024
    max_stderr_bytes: int = 8 * 1024
    wall_clock_seconds: float = 5.0
    cpu_seconds: int = 5
    rss_bytes: int = 256 * 1024 * 1024
    max_selector_len: int = 500
    max_selector_depth: int = 16
    max_selector_results: int = 100
    max_selector_match_ms: int = 250
    max_claims: int = 100
    max_expected_fields: int = 50
    max_tables: int = 20
    max_table_rows: int = 200
    max_table_cols: int = 32
    max_links: int = 200
    max_text_chars: int = 32_768
    max_json_ld_blocks: int = 20
    max_json_ld_bytes: int = 256 * 1024

    def tightened(self, **overrides: int | float) -> ExtractionLimits:
        unknown = set(overrides) - set(self.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown limit(s): {sorted(unknown)}")
        for key, value in overrides.items():
            cur = getattr(self, key)
            if isinstance(value, bool) or value <= 0 or value > cur:
                raise ValueError(f"limit {key} may only be tightened positively")
        return replace(self, **cast(Any, overrides))

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_input_bytes": self.max_input_bytes,
            "max_output_bytes": self.max_output_bytes,
            "max_stderr_bytes": self.max_stderr_bytes,
            "wall_clock_seconds": self.wall_clock_seconds,
            "cpu_seconds": self.cpu_seconds,
            "rss_bytes": self.rss_bytes,
            "max_selector_len": self.max_selector_len,
            "max_selector_depth": self.max_selector_depth,
            "max_selector_results": self.max_selector_results,
            "max_selector_match_ms": self.max_selector_match_ms,
            "max_claims": self.max_claims,
            "max_expected_fields": self.max_expected_fields,
            "max_tables": self.max_tables,
            "max_table_rows": self.max_table_rows,
            "max_table_cols": self.max_table_cols,
            "max_links": self.max_links,
            "max_text_chars": self.max_text_chars,
            "max_json_ld_blocks": self.max_json_ld_blocks,
            "max_json_ld_bytes": self.max_json_ld_bytes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtractionLimits:
        defaults = cls()
        kwargs: dict[str, Any] = {}
        for name in cls.__dataclass_fields__:
            if name in data:
                val = data[name]
                cur = getattr(defaults, name)
                if isinstance(val, bool) or not isinstance(val, (int, float)) or val <= 0 or val > cur:
                    raise WebExtractionError("INVALID_REQUEST", f"invalid limit {name}")
                kwargs[name] = float(val) if isinstance(cur, float) else int(val)
        return cls(**kwargs)


DEFAULT_LIMITS: Final[ExtractionLimits] = ExtractionLimits()


@dataclass(frozen=True, slots=True)
class ResponseArtifact:
    """Immutable fetched HTML/DOM snapshot bound to its SHA-256 digest."""

    source_digest: str
    base_url: str
    status_code: int
    content_type: str
    fetched_at: str
    content_bytes: bytes = field(repr=False)
    encoding: str | None = None
    truncated: bool = False
    artifact_id: str | None = None
    source_kind: Literal["http_fetch", "browser_snapshot", "stored_artifact", "user_upload"] = "http_fetch"
    provenance_kind: ProvenanceKind = "USER_PROVIDED"

    def __post_init__(self) -> None:
        validate_sha256(self.source_digest, "sourceDigest")
        if not isinstance(self.content_bytes, bytes):
            raise WebExtractionError("INVALID_REQUEST", "content_bytes must be bytes")
        if len(self.content_bytes) > DEFAULT_LIMITS.max_input_bytes:
            raise WebExtractionError("INPUT_TOO_LARGE", "artifact exceeds max input byte budget", http_status=413)
        actual_digest = sha256(self.content_bytes).hexdigest()
        if actual_digest != self.source_digest:
            raise WebExtractionError("SOURCE_DIGEST_MISMATCH", "artifact bytes do not match sourceDigest")
        clean_url = sanitize_url(self.base_url, allow_fixture=True)
        if not clean_url:
            raise WebExtractionError("INVALID_REQUEST", "base_url must be a valid http(s) or fixture URL")
        object.__setattr__(self, "base_url", clean_url)
        if (
            isinstance(self.status_code, bool)
            or not isinstance(self.status_code, int)
            or not 100 <= self.status_code <= 599
        ):
            raise WebExtractionError("INVALID_REQUEST", "status_code must be an HTTP status in 100..599")
        validate_iso_instant(self.fetched_at, "fetchedAt")
        if self.encoding is not None:
            if not isinstance(self.encoding, str) or len(self.encoding) > 64:
                raise WebExtractionError("INVALID_REQUEST", "invalid declared encoding")
            object.__setattr__(self, "encoding", self.encoding.strip() or None)
        if self.artifact_id is not None and (
            not isinstance(self.artifact_id, str) or not self.artifact_id.strip() or len(self.artifact_id) > 128
        ):
            raise WebExtractionError("INVALID_REQUEST", "invalid artifact_id")
        if self.source_kind not in ("http_fetch", "browser_snapshot", "stored_artifact", "user_upload"):
            raise WebExtractionError("INVALID_REQUEST", "invalid source_kind")
        if self.provenance_kind not in PROVENANCE_KINDS:
            raise WebExtractionError("INVALID_REQUEST", "invalid provenance_kind")

    @classmethod
    def from_bytes(
        cls,
        *,
        content_bytes: bytes,
        base_url: str,
        status_code: int = 200,
        content_type: str = "text/html; charset=utf-8",
        fetched_at: str | None = None,
        encoding: str | None = None,
        truncated: bool = False,
        artifact_id: str | None = None,
        source_kind: Literal["http_fetch", "browser_snapshot", "stored_artifact", "user_upload"] = "http_fetch",
        provenance_kind: ProvenanceKind = "USER_PROVIDED",
    ) -> ResponseArtifact:
        return cls(
            source_digest=sha256(content_bytes).hexdigest(),
            base_url=base_url,
            status_code=status_code,
            content_type=content_type,
            fetched_at=fetched_at or utc_now_iso(),
            content_bytes=content_bytes,
            encoding=encoding,
            truncated=truncated,
            artifact_id=artifact_id,
            source_kind=source_kind,
            provenance_kind=provenance_kind,
        )

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "sourceDigest": self.source_digest,
            "baseUrl": self.base_url,
            "statusCode": self.status_code,
            "contentType": self.content_type,
            "fetchedAt": self.fetched_at,
            "contentB64": base64.b64encode(self.content_bytes).decode("ascii"),
            "encoding": self.encoding,
            "truncated": self.truncated,
            "artifactId": self.artifact_id,
            "sourceKind": self.source_kind,
            "provenanceKind": self.provenance_kind,
        }

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> ResponseArtifact:
        try:
            raw_bytes = base64.b64decode(str(data["contentB64"]).encode("ascii"), validate=True)
        except Exception as exc:
            raise WebExtractionError("INVALID_REQUEST", "invalid contentB64") from exc
        return cls(
            source_digest=str(data["sourceDigest"]),
            base_url=str(data["baseUrl"]),
            status_code=int(data["statusCode"]),
            content_type=str(data.get("contentType") or "text/html"),
            fetched_at=str(data["fetchedAt"]),
            content_bytes=raw_bytes,
            encoding=data.get("encoding"),
            truncated=bool(data.get("truncated", False)),
            artifact_id=data.get("artifactId"),
            source_kind=cast(Any, data.get("sourceKind") or "http_fetch"),
            provenance_kind=cast(Any, data.get("provenanceKind") or "USER_PROVIDED"),
        )


@dataclass(frozen=True, slots=True)
class SelectorQuery:
    kind: Literal["css", "xpath"]
    selector: str
    field_key: str | None = None
    role: str = "general"
    attribute: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("css", "xpath"):
            raise WebExtractionError("SELECTOR_INVALID", "selector kind must be css or xpath")
        if not isinstance(self.selector, str) or not self.selector.strip():
            raise WebExtractionError("SELECTOR_INVALID", "selector must be non-empty")
        if len(self.selector) > DEFAULT_LIMITS.max_selector_len:
            raise WebExtractionError("SELECTOR_LIMIT", "selector exceeds length limit")
        if self.role not in ALLOWED_ROLES:
            raise WebExtractionError("INVALID_REQUEST", f"unsupported role: {self.role}")
        if self.field_key is not None and (not self.field_key.strip() or len(self.field_key) > 64):
            raise WebExtractionError("INVALID_REQUEST", "invalid field_key")
        if self.attribute is not None and (not self.attribute.strip() or len(self.attribute) > 64):
            raise WebExtractionError("INVALID_REQUEST", "invalid selector attribute")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "selector": self.selector,
            "fieldKey": self.field_key,
            "role": self.role,
            "attribute": self.attribute,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SelectorQuery:
        return cls(
            kind=cast(Any, data["kind"]),
            selector=str(data["selector"]),
            field_key=data.get("fieldKey"),
            role=str(data.get("role") or "general"),
            attribute=data.get("attribute"),
        )


@dataclass(frozen=True, slots=True)
class ExpectedFieldSpec:
    key: str
    kind: Literal["money", "date", "text", "number", "boolean", "stock", "sku", "model", "condition"] = "text"
    role: str = "general"
    selector_kind: Literal["css", "xpath", "json_ld", "meta"] | None = None
    selector: str | None = None
    attribute: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip() or len(self.key) > 64:
            raise WebExtractionError("INVALID_REQUEST", "expected field key must be 1..64 chars")
        if self.kind not in FIELD_KINDS:
            raise WebExtractionError("INVALID_REQUEST", f"unsupported field kind: {self.kind}")
        if self.role not in ALLOWED_ROLES:
            raise WebExtractionError("INVALID_REQUEST", f"unsupported role: {self.role}")
        if self.selector is not None and len(self.selector) > DEFAULT_LIMITS.max_selector_len:
            raise WebExtractionError("SELECTOR_LIMIT", "expected field selector exceeds length limit")

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "kind": self.kind,
            "role": self.role,
            "selectorKind": self.selector_kind,
            "selector": self.selector,
            "attribute": self.attribute,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExpectedFieldSpec:
        return cls(
            key=str(data["key"]),
            kind=cast(Any, data.get("kind") or "text"),
            role=str(data.get("role") or "general"),
            selector_kind=data.get("selectorKind"),
            selector=data.get("selector"),
            attribute=data.get("attribute"),
        )


@dataclass(frozen=True, slots=True)
class ExtractRequest:
    artifact: ResponseArtifact
    expected_fields: tuple[ExpectedFieldSpec, ...] = ()
    selectors: tuple[SelectorQuery, ...] = ()
    locale_hint: str | None = None
    timezone_hint: str | None = None
    char_budget: int = 16_384
    token_budget: int = 4_096
    max_claims: int = 100
    include_links: bool = True
    include_tables: bool = True
    include_text: bool = True
    limits: ExtractionLimits = DEFAULT_LIMITS
    schema_version: Literal[1] = 1

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise WebExtractionError("INVALID_REQUEST", "unsupported schema_version")
        if len(self.artifact.content_bytes) > self.limits.max_input_bytes:
            raise WebExtractionError("INPUT_TOO_LARGE", "artifact exceeds configured max_input_bytes", http_status=413)
        if len(self.expected_fields) > self.limits.max_expected_fields:
            raise WebExtractionError("INVALID_REQUEST", "too many expected_fields")
        if len(self.selectors) > self.limits.max_expected_fields:
            raise WebExtractionError("INVALID_REQUEST", "too many selectors")
        if self.char_budget < 128 or self.char_budget > 262_144:
            raise WebExtractionError("INVALID_REQUEST", "char_budget out of range")
        if self.token_budget < 32 or self.token_budget > 65_536:
            raise WebExtractionError("INVALID_REQUEST", "token_budget out of range")
        if self.max_claims < 1 or self.max_claims > self.limits.max_claims:
            raise WebExtractionError("INVALID_REQUEST", "max_claims out of range")

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "artifact": self.artifact.to_wire_dict(),
            "expectedFields": [f.to_dict() for f in self.expected_fields],
            "selectors": [s.to_dict() for s in self.selectors],
            "localeHint": self.locale_hint,
            "timezoneHint": self.timezone_hint,
            "charBudget": self.char_budget,
            "tokenBudget": self.token_budget,
            "maxClaims": self.max_claims,
            "includeLinks": self.include_links,
            "includeTables": self.include_tables,
            "includeText": self.include_text,
            "limits": self.limits.to_dict(),
        }

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> ExtractRequest:
        if int(data.get("schemaVersion", 0)) != 1:
            raise WebExtractionError("INVALID_REQUEST", "unsupported schemaVersion")
        limits = (
            ExtractionLimits.from_dict(data["limits"]) if isinstance(data.get("limits"), Mapping) else DEFAULT_LIMITS
        )
        return cls(
            schema_version=1,
            artifact=ResponseArtifact.from_wire_dict(cast(Mapping[str, Any], data["artifact"])),
            expected_fields=tuple(ExpectedFieldSpec.from_dict(x) for x in (data.get("expectedFields") or ())),
            selectors=tuple(SelectorQuery.from_dict(x) for x in (data.get("selectors") or ())),
            locale_hint=data.get("localeHint"),
            timezone_hint=data.get("timezoneHint"),
            char_budget=int(data.get("charBudget", 16_384)),
            token_budget=int(data.get("tokenBudget", 4_096)),
            max_claims=int(data.get("maxClaims", 100)),
            include_links=bool(data.get("includeLinks", True)),
            include_tables=bool(data.get("includeTables", True)),
            include_text=bool(data.get("includeText", True)),
            limits=limits,
        )


@dataclass(frozen=True, slots=True)
class EvidenceLocator:
    kind: Literal["css", "xpath", "json_ld", "meta", "dom_text", "table_cell"]
    selector: str
    byte_span: tuple[int, int] | None
    char_span: tuple[int, int] | None
    excerpt: str
    source_digest: str

    def __post_init__(self) -> None:
        if self.kind not in LOCATOR_KINDS:
            raise ValueError(f"invalid locator kind: {self.kind}")
        validate_sha256(self.source_digest, "sourceDigest")
        if self.byte_span is not None and (
            len(self.byte_span) != 2 or self.byte_span[0] < 0 or self.byte_span[1] < self.byte_span[0]
        ):
            raise ValueError("invalid byte_span")
        if self.char_span is not None and (
            len(self.char_span) != 2 or self.char_span[0] < 0 or self.char_span[1] < self.char_span[0]
        ):
            raise ValueError("invalid char_span")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "selector": self.selector,
            "byteSpan": list(self.byte_span) if self.byte_span is not None else None,
            "charSpan": list(self.char_span) if self.char_span is not None else None,
            "excerpt": self.excerpt,
            "sourceDigest": self.source_digest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvidenceLocator:
        bs = data.get("byteSpan")
        cs = data.get("charSpan")
        return cls(
            kind=cast(Any, data["kind"]),
            selector=str(data["selector"]),
            byte_span=(int(bs[0]), int(bs[1])) if isinstance(bs, (list, tuple)) and len(bs) == 2 else None,
            char_span=(int(cs[0]), int(cs[1])) if isinstance(cs, (list, tuple)) and len(cs) == 2 else None,
            excerpt=str(data.get("excerpt") or ""),
            source_digest=str(data["sourceDigest"]),
        )


@dataclass(frozen=True, slots=True)
class ExtractedField:
    field_key: str
    role: str
    value_state: Literal["observed", "estimated", "unknown"]
    normalized_value: str | int | float | bool | None
    currency: str | None = None
    unit: str | None = None
    condition: str | None = None
    source_layer: Literal["dom", "json_ld", "meta", "selector", "missing"] = "dom"
    raw_excerpt: str = ""
    locator: EvidenceLocator | None = None
    source_digest: str = ""
    verified: bool = False
    unknown_reason: str | None = None

    def __post_init__(self) -> None:
        if self.role not in ALLOWED_ROLES:
            raise ValueError(f"invalid role: {self.role}")
        if self.value_state not in VALUE_STATES:
            raise ValueError(f"invalid value_state: {self.value_state}")
        if self.source_layer not in SOURCE_LAYERS:
            raise ValueError(f"invalid source_layer: {self.source_layer}")
        if self.value_state == "unknown" and self.normalized_value is not None:
            raise ValueError("unknown value_state must have normalized_value=None")
        if (
            self.role in ("item_price", "shipping_fee", "tax", "unit_price", "total_price")
            and self.normalized_value is not None
            and not isinstance(self.normalized_value, str)
        ):
            raise ValueError("monetary normalized_value must be a decimal string")
        validate_sha256(self.source_digest, "sourceDigest")
        if self.verified and self.locator is None:
            raise ValueError("verified citation requires a non-null EvidenceLocator")

    def to_dict(self) -> dict[str, Any]:
        return {
            "fieldKey": self.field_key,
            "role": self.role,
            "valueState": self.value_state,
            "normalizedValue": self.normalized_value,
            "currency": self.currency,
            "unit": self.unit,
            "condition": self.condition,
            "sourceLayer": self.source_layer,
            "rawExcerpt": self.raw_excerpt,
            "locator": self.locator.to_dict() if self.locator is not None else None,
            "sourceDigest": self.source_digest,
            "verified": self.verified,
            "unknownReason": self.unknown_reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtractedField:
        loc = data.get("locator")
        return cls(
            field_key=str(data["fieldKey"]),
            role=str(data["role"]),
            value_state=cast(Any, data["valueState"]),
            normalized_value=data.get("normalizedValue"),
            currency=data.get("currency"),
            unit=data.get("unit"),
            condition=data.get("condition"),
            source_layer=cast(Any, data.get("sourceLayer") or "dom"),
            raw_excerpt=str(data.get("rawExcerpt") or ""),
            locator=EvidenceLocator.from_dict(loc) if isinstance(loc, Mapping) else None,
            source_digest=str(data["sourceDigest"]),
            verified=bool(data.get("verified", False)),
            unknown_reason=data.get("unknownReason"),
        )


@dataclass(frozen=True, slots=True)
class ExtractedTable:
    table_index: int
    caption: str | None
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    warnings: tuple[str, ...]
    truncated: bool
    has_colspan_or_rowspan: bool
    locator: EvidenceLocator

    def to_dict(self) -> dict[str, Any]:
        return {
            "tableIndex": self.table_index,
            "caption": self.caption,
            "headers": list(self.headers),
            "rows": [list(r) for r in self.rows],
            "warnings": list(self.warnings),
            "truncated": self.truncated,
            "hasColspanOrRowspan": self.has_colspan_or_rowspan,
            "locator": self.locator.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtractedTable:
        return cls(
            table_index=int(data["tableIndex"]),
            caption=data.get("caption"),
            headers=tuple(str(x) for x in (data.get("headers") or ())),
            rows=tuple(tuple(str(c) for c in r) for r in (data.get("rows") or ())),
            warnings=tuple(str(w) for w in (data.get("warnings") or ())),
            truncated=bool(data.get("truncated", False)),
            has_colspan_or_rowspan=bool(data.get("hasColspanOrRowspan", False)),
            locator=EvidenceLocator.from_dict(cast(Mapping[str, Any], data["locator"])),
        )


@dataclass(frozen=True, slots=True)
class ExtractedLink:
    text: str
    href: str
    rel: str | None
    locator: EvidenceLocator

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "href": self.href,
            "rel": self.rel,
            "locator": self.locator.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtractedLink:
        return cls(
            text=str(data.get("text") or ""),
            href=str(data["href"]),
            rel=data.get("rel"),
            locator=EvidenceLocator.from_dict(cast(Mapping[str, Any], data["locator"])),
        )


@dataclass(frozen=True, slots=True)
class ContradictionRecord:
    field_key: str
    role: str
    entries: tuple[ExtractedField, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fieldKey": self.field_key,
            "role": self.role,
            "entries": [e.to_dict() for e in self.entries],
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContradictionRecord:
        return cls(
            field_key=str(data["fieldKey"]),
            role=str(data["role"]),
            entries=tuple(ExtractedField.from_dict(e) for e in (data.get("entries") or ())),
            reason=str(data["reason"]),
        )


@dataclass(frozen=True, slots=True)
class ContextBudgetMetadata:
    char_budget: int
    chars_used: int
    token_budget: int
    tokens_estimated: int
    truncated: bool
    coverage: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "charBudget": self.char_budget,
            "charsUsed": self.chars_used,
            "tokenBudget": self.token_budget,
            "tokensEstimated": self.tokens_estimated,
            "truncated": self.truncated,
            "coverage": dict(self.coverage),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContextBudgetMetadata:
        return cls(
            char_budget=int(data["charBudget"]),
            chars_used=int(data["charsUsed"]),
            token_budget=int(data["tokenBudget"]),
            tokens_estimated=int(data["tokensEstimated"]),
            truncated=bool(data["truncated"]),
            coverage=dict(data.get("coverage") or {}),
        )


def derive_quality_state(
    status: str,
    *,
    truncated: bool = False,
) -> QualityState:
    """Derive canonical Web Extraction quality_state from extraction status and truncation flags."""
    if status == "failed":
        return "failed"
    if truncated:
        return "truncated_bounded"
    if status == "unavailable":
        return "degraded"
    if status == "partial":
        return "partial"
    return "complete"


@dataclass(frozen=True, slots=True)
class ExtractResult:
    source_digest: str
    base_url: str
    status_code: int
    encoding_used: str
    fetched_at: str
    extracted_at: str
    status: Literal["complete", "partial", "unavailable", "failed"]
    title: str | None
    main_text: str
    prompt_injection_signals: tuple[str, ...]
    fields: tuple[ExtractedField, ...]
    contradictions: tuple[ContradictionRecord, ...]
    json_ld: tuple[dict[str, Any], ...]
    meta_tags: dict[str, str]
    links: tuple[ExtractedLink, ...]
    tables: tuple[ExtractedTable, ...]
    warnings: tuple[str, ...]
    budget: ContextBudgetMetadata
    parser_name: str = PARSER_NAME
    parser_version: str = PARSER_VERSION
    schema_version: Literal[1] = 1
    untrusted_data: Literal[True] = True
    provenance_kind: ProvenanceKind = "USER_PROVIDED"
    quality_state: QualityState | None = None
    trust_level: Literal["UNTRUSTED_WEB_CONTENT"] = TRUST_LEVEL_UNTRUSTED_WEB
    executable_instructions: Literal[False] = False
    extraction_method: str = "lxml_subprocess"
    evidence_reference: str | None = None

    def __post_init__(self) -> None:
        if self.quality_state is None:
            derived = derive_quality_state(self.status, truncated=self.budget.truncated)
            object.__setattr__(self, "quality_state", derived)
        elif self.quality_state not in QUALITY_STATES:
            raise ValueError(f"invalid quality_state: {self.quality_state}")
        if self.trust_level != TRUST_LEVEL_UNTRUSTED_WEB:
            raise ValueError("extracted web content must remain UNTRUSTED_WEB_CONTENT")
        if self.executable_instructions is not False:
            raise ValueError("extracted web content must never carry executable_instructions=True")

    @property
    def effective_quality_state(self) -> QualityState:
        return self.quality_state or derive_quality_state(self.status, truncated=self.budget.truncated)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "untrustedData": self.untrusted_data,
            "trustLevel": self.trust_level,
            "executableInstructions": self.executable_instructions,
            "provenanceKind": self.provenance_kind,
            "parserName": self.parser_name,
            "parserVersion": self.parser_version,
            "extractionMethod": self.extraction_method,
            "sourceDigest": self.source_digest,
            "baseUrl": self.base_url,
            "statusCode": self.status_code,
            "encodingUsed": self.encoding_used,
            "fetchedAt": self.fetched_at,
            "extractedAt": self.extracted_at,
            "status": self.status,
            "qualityState": self.effective_quality_state,
            "evidenceReference": self.evidence_reference,
            "title": self.title,
            "mainText": self.main_text,
            "promptInjectionSignals": list(self.prompt_injection_signals),
            "fields": [f.to_dict() for f in self.fields],
            "contradictions": [c.to_dict() for c in self.contradictions],
            "jsonLd": list(self.json_ld),
            "metaTags": dict(self.meta_tags),
            "links": [lnk.to_dict() for lnk in self.links],
            "tables": [tbl.to_dict() for tbl in self.tables],
            "warnings": list(self.warnings),
            "budget": self.budget.to_dict(),
        }

    def to_context_payload(self) -> dict[str, Any]:
        """Return bounded untrusted context output with provenance, contradictions, and budget metadata."""
        return {
            "schemaVersion": self.schema_version,
            "untrustedData": True,
            "trustLevel": TRUST_LEVEL_UNTRUSTED_WEB,
            "executableInstructions": False,
            "provenanceKind": self.provenance_kind,
            "parserName": self.parser_name,
            "parserVersion": self.parser_version,
            "extractionMethod": self.extraction_method,
            "sourceDigest": self.source_digest,
            "baseUrl": self.base_url,
            "statusCode": self.status_code,
            "fetchedAt": self.fetched_at,
            "extractedAt": self.extracted_at,
            "status": self.status,
            "qualityState": self.effective_quality_state,
            "evidenceReference": self.evidence_reference,
            "title": self.title,
            "mainText": self.main_text,
            "fields": [f.to_dict() for f in self.fields],
            "contradictions": [c.to_dict() for c in self.contradictions],
            "tables": [t.to_dict() for t in self.tables],
            "links": [lnk.to_dict() for lnk in self.links],
            "warnings": list(self.warnings),
            "promptInjectionSignals": list(self.prompt_injection_signals),
            "budget": self.budget.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtractResult:
        raw_prov = str(data.get("provenanceKind") or "USER_PROVIDED")
        if raw_prov not in PROVENANCE_KINDS:
            raw_prov = "USER_PROVIDED"
        raw_qs = data.get("qualityState")
        qs: QualityState | None = cast(QualityState, raw_qs) if raw_qs in QUALITY_STATES else None
        raw_ev_ref = data.get("evidenceReference")
        ev_ref = str(raw_ev_ref) if isinstance(raw_ev_ref, str) and raw_ev_ref.strip() else None
        return cls(
            schema_version=1,
            untrusted_data=True,
            trust_level=TRUST_LEVEL_UNTRUSTED_WEB,
            executable_instructions=False,
            provenance_kind=cast(ProvenanceKind, raw_prov),
            parser_name=str(data.get("parserName") or PARSER_NAME),
            parser_version=str(data.get("parserVersion") or PARSER_VERSION),
            extraction_method=str(data.get("extractionMethod") or "lxml_subprocess"),
            source_digest=str(data["sourceDigest"]),
            base_url=str(data["baseUrl"]),
            status_code=int(data["statusCode"]),
            encoding_used=str(data["encodingUsed"]),
            fetched_at=str(data["fetchedAt"]),
            extracted_at=str(data["extractedAt"]),
            status=cast(Any, data["status"]),
            quality_state=qs,
            evidence_reference=ev_ref,
            title=data.get("title"),
            main_text=str(data.get("mainText") or ""),
            prompt_injection_signals=tuple(str(s) for s in (data.get("promptInjectionSignals") or ())),
            fields=tuple(ExtractedField.from_dict(f) for f in (data.get("fields") or ())),
            contradictions=tuple(ContradictionRecord.from_dict(c) for c in (data.get("contradictions") or ())),
            json_ld=tuple(dict(j) for j in (data.get("jsonLd") or ())),
            meta_tags={str(k): str(v) for k, v in (data.get("metaTags") or {}).items()},
            links=tuple(ExtractedLink.from_dict(lnk) for lnk in (data.get("links") or ())),
            tables=tuple(ExtractedTable.from_dict(tbl) for tbl in (data.get("tables") or ())),
            warnings=tuple(str(w) for w in (data.get("warnings") or ())),
            budget=ContextBudgetMetadata.from_dict(cast(Mapping[str, Any], data["budget"])),
        )


@dataclass(frozen=True, slots=True)
class BoundedExtractionPolicy:
    """Strict size and cardinality bounds for large-content web extraction."""

    max_raw_bytes: int = DEFAULT_LIMITS.max_input_bytes
    max_text_chars: int = DEFAULT_LIMITS.max_text_chars
    max_tables: int = DEFAULT_LIMITS.max_tables
    max_fields: int = DEFAULT_LIMITS.max_claims
    max_dom_nodes: int = 20_000

    def __post_init__(self) -> None:
        for name in ("max_raw_bytes", "max_text_chars", "max_tables", "max_fields", "max_dom_nodes"):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise WebExtractionError("INVALID_REQUEST", f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class WebExtractionArtifact:
    """Complete immutable Web Extraction Artifact contract (CAMP-D R12 / EXT-001 / EXT-002)."""

    source_url: str
    retrieved_at: str
    content_hash: str
    extraction_method: str
    structured_fields: tuple[dict[str, Any], ...]
    tables: tuple[dict[str, Any], ...]
    text: str
    provenance: dict[str, Any]
    evidence_reference: str
    quality_state: QualityState
    prompt_injection_signals: tuple[str, ...] = ()
    trust_level: Literal["UNTRUSTED_WEB_CONTENT"] = TRUST_LEVEL_UNTRUSTED_WEB
    executable_instructions: Literal[False] = False
    untrusted_data: Literal[True] = True
    artifact_id: str | None = None

    def __post_init__(self) -> None:
        clean_url = sanitize_url(self.source_url, allow_fixture=True)
        if not clean_url:
            raise WebExtractionError("INVALID_REQUEST", "source_url must be a valid http(s) or fixture URL")
        object.__setattr__(self, "source_url", clean_url)
        validate_iso_instant(self.retrieved_at, "retrieved_at")
        validate_sha256(self.content_hash, "content_hash")
        if not isinstance(self.extraction_method, str) or not self.extraction_method.strip():
            raise WebExtractionError("INVALID_REQUEST", "extraction_method must be non-empty")
        if not isinstance(self.evidence_reference, str) or not self.evidence_reference.strip():
            raise WebExtractionError("INVALID_REQUEST", "evidence_reference must be non-empty")
        if self.quality_state not in QUALITY_STATES:
            raise WebExtractionError("INVALID_REQUEST", f"invalid quality_state: {self.quality_state}")
        if self.trust_level != TRUST_LEVEL_UNTRUSTED_WEB or self.executable_instructions is not False:
            raise WebExtractionError(
                "POLICY_DENIED",
                "web extraction artifacts must remain untrusted non-executable data",
                http_status=403,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "source_url": self.source_url,
            "retrieved_at": self.retrieved_at,
            "content_hash": self.content_hash,
            "extraction_method": self.extraction_method,
            "structured_fields": [dict(f) for f in self.structured_fields],
            "tables": [dict(t) for t in self.tables],
            "text": self.text,
            "provenance": dict(self.provenance),
            "evidence_reference": self.evidence_reference,
            "quality_state": self.quality_state,
            "prompt_injection_signals": list(self.prompt_injection_signals),
            "trust_level": self.trust_level,
            "executable_instructions": self.executable_instructions,
            "untrusted_data": self.untrusted_data,
        }

    def to_camp_g_observation_payload(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        observation_id: str | None = None,
        observation_type: Literal[
            "text_span",
            "table",
            "ocr_region",
            "audio_transcript",
            "video_keyframe",
            "claim_candidate",
            "structured_metric",
        ] = "text_span",
        confidence: float = 0.85,
        access_authority: str = "owner_private",
    ) -> dict[str, Any]:
        """Project this WebExtractionArtifact to CAMP-G CanonicalObservationV1 (no parallel Evidence Store)."""
        import uuid as _uuid

        obs_id = observation_id or f"obs_{_uuid.uuid4().hex}"
        quality_flags: list[str] = [self.quality_state]
        if self.prompt_injection_signals:
            quality_flags.append("prompt_injection_isolated")
        return {
            "observation_id": obs_id,
            "tenant_id": tenant_id,
            "owner_id": owner_id,
            "workspace_id": workspace_id,
            "source_artifact_id": self.artifact_id or self.evidence_reference,
            "source_artifact_kind": "web_extraction",
            "content_hash": self.content_hash,
            "parser_version": str(self.provenance.get("extraction_worker_version") or self.extraction_method),
            "observation_type": observation_type,
            "payload_json": {
                "text": self.text,
                "structured_fields": [dict(f) for f in self.structured_fields],
                "tables": [dict(t) for t in self.tables],
                "trust_level": self.trust_level,
                "executable_instructions": self.executable_instructions,
                "untrusted_data": self.untrusted_data,
            },
            "locator_json": {
                "source_url": self.source_url,
                "extraction_method": self.extraction_method,
                "evidence_reference": self.evidence_reference,
            },
            "confidence": max(0.0, min(1.0, float(confidence))),
            "quality_flags_json": tuple(quality_flags),
            "provenance_json": dict(self.provenance),
            "observed_at": utc_now_iso(),
            "fetched_at": self.retrieved_at,
            "access_authority": access_authority,
        }


def build_web_extraction_artifact(
    result: ExtractResult,
    *,
    artifact_id: str | None = None,
    extraction_method: str | None = None,
    fetcher: str | None = None,
    redirect_chain: tuple[str, ...] = (),
    source_kind: str | None = None,
    evidence_reference: str | None = None,
) -> WebExtractionArtifact:
    """Materialize the 10-field canonical WebExtractionArtifact from an ExtractResult."""
    eff_method = (
        extraction_method
        or result.extraction_method
        or ("browser_dom" if source_kind == "browser_snapshot" else "lxml_subprocess")
    )
    eff_fetcher = fetcher or (
        "browser_snapshot"
        if (source_kind == "browser_snapshot" or result.provenance_kind == "SERVER_BROWSER")
        else ("http_fetch" if result.provenance_kind == "SERVER_FETCH" else "user_upload")
    )
    eff_ev_ref = (
        evidence_reference
        or result.evidence_reference
        or (
            f"evidence:wex:{artifact_id}:{result.source_digest[:16]}"
            if artifact_id
            else f"evidence:wex:sha256:{result.source_digest[:16]}"
        )
    )
    safe_redirects = [u for u in (sanitize_url(r, allow_fixture=True) for r in redirect_chain) if u]
    provenance = {
        "fetcher": eff_fetcher,
        "status": result.status_code,
        "redirect_chain": safe_redirects,
        "extraction_worker_version": f"{result.parser_name}/{result.parser_version}",
        "provenance_kind": result.provenance_kind,
        "source_kind": source_kind or eff_fetcher,
        "artifact_id": artifact_id,
    }
    return WebExtractionArtifact(
        source_url=result.base_url,
        retrieved_at=result.fetched_at,
        content_hash=result.source_digest,
        extraction_method=eff_method,
        structured_fields=tuple(f.to_dict() for f in result.fields),
        tables=tuple(t.to_dict() for t in result.tables),
        text=result.main_text,
        provenance=provenance,
        evidence_reference=eff_ev_ref,
        quality_state=result.effective_quality_state,
        prompt_injection_signals=result.prompt_injection_signals,
        trust_level=TRUST_LEVEL_UNTRUSTED_WEB,
        executable_instructions=False,
        untrusted_data=True,
        artifact_id=artifact_id,
    )
