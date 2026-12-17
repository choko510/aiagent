"""Typed contracts, strict validators, and redaction helpers for the Connector Framework (AI-05)."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from aiagent_core import config
from aiagent_core.logging import redact as redact_core_secrets
from aiagent_domain.canonical import canonical_json, sha256_hex
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$")
OPERATION_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$")
HOST_LABEL_RE = re.compile(
    r"\A(?=.{1,253}\Z)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
NUMERIC_LABEL_RE = re.compile(r"\A(0x[0-9a-f]*|0[0-7]+|[0-9]+)\Z")
SECRET_QUERY_KEY_RE = re.compile(
    r"(?i)^(key|apikey|api_key|applicationid|application_id|token|access_token|refresh_token|secret|password|auth|sig|signature|code|session)$"
)

ALLOWED_SCHEMA_URIS = frozenset(
    {
        "https://json-schema.org/draft/2020-12/schema",
        "https://json-schema.org/draft/2020-12/schema#",
        "http://json-schema.org/draft-07/schema#",
    }
)
HARD_MAX_MANIFEST_BYTES = 262_144  # 256 KiB
HARD_MAX_SCHEMA_BYTES = 65_536
HARD_MAX_SCHEMA_DEPTH = 16
HARD_MAX_RESPONSE_BYTES = 2_097_152  # 2 MiB
HARD_MAX_PAGES = 20
HARD_MAX_ITEMS = 500
HARD_MAX_DEADLINE_S = 60.0

RiskClass = Literal["read", "sensitive", "write_reversible", "external_irreversible"]
CredentialType = Literal["none", "api_key", "oauth2", "session_ref"]
LifecycleStage = Literal["staged", "reviewed", "activated", "published", "disabled", "revoked", "quarantined"]
ConnectionState = Literal["disconnected", "active", "auth_required", "revoked", "unavailable", "unhealthy"]
EligibilityStatus = Literal[
    "ready",
    "disabled",
    "unconfigured",
    "auth_required",
    "auth_revoked",
    "tos_unknown",
    "quota_blocked",
    "unhealthy",
]
ObservationStatus = Literal[
    "ok",
    "missing",
    "auth_required",
    "quota_exhausted",
    "stale",
    "partial",
    "unavailable",
    "uncertain",
]
ClaimKind = Literal["observed", "derived", "estimated", "unverified"]


class ConnectorError(RuntimeError):
    """Structured fail-closed Connector error without secret disclosure."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        http_status: int = 400,
        retryable: bool = False,
        post_send: bool = False,
    ) -> None:
        redacted_detail = redact_connector_text(detail) if detail else ""
        super().__init__(f"{code}: {redacted_detail}" if redacted_detail else code)
        self.code = code
        self.detail = redacted_detail
        self.http_status = http_status
        self.retryable = retryable
        self.post_send = post_send


class ManifestValidationError(ConnectorError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code, detail, http_status=422)


class ScopeViolationError(ConnectorError):
    def __init__(self, code: str = "CONNECTOR_NOT_FOUND", detail: str = "") -> None:
        super().__init__(code, detail, http_status=404)


class CredentialAccessError(ConnectorError):
    def __init__(self, code: str, detail: str = "", *, http_status: int = 401) -> None:
        super().__init__(code, detail, http_status=http_status)


class EgressSecurityError(ConnectorError):
    def __init__(self, code: str, detail: str = "", *, post_send: bool = False) -> None:
        super().__init__(code, detail, http_status=403, post_send=post_send)


def redact_connector_text(text: str) -> str:
    """Scrub known secret tokens, cookies, auth headers, and query credentials."""
    cleaned = redact_core_secrets(text)
    cleaned = re.sub(
        r"(?i)([?&](?:key|apikey|api_key|applicationid|application_id|token|access_token|refresh_token|secret|password|auth|code|session)=)[^&\s]+",
        r"\1***",
        cleaned,
    )
    cleaned = re.sub(r"(?i)(set-cookie|cookie|authorization)\s*[:=]\s*[^\r\n;]+", r"\1: ***", cleaned)
    return cleaned


def redact_url_secrets(url: str) -> str:
    """Remove secret-bearing query parameters and userinfo before placing URLs into Evidence or logs."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[invalid-url]"
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return "[invalid-url]"
    port = parts.port
    host_net = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_net if (port is None or port == default_port) else f"{host_net}:{port}"
    redacted_q: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        redacted_q.append((k, "***" if SECRET_QUERY_KEY_RE.match(k) else v))
    query_str = urlencode(redacted_q)
    return redact_connector_text(urlunsplit((scheme, netloc, parts.path or "/", query_str, "")))


def normalize_origin_parts(
    raw_origin: str,
    *,
    allow_insecure_for_tests: bool = False,
) -> tuple[str, str, int, str]:
    """Validate and canonicalize an explicit origin (no wildcards, no userinfo, no path/query/fragment)."""
    if not isinstance(raw_origin, str) or not raw_origin.strip():
        raise ManifestValidationError("INVALID_ORIGIN", "origin must be non-empty")
    val = raw_origin.strip()
    if any(ch in val for ch in ("*", "\r", "\n", "\0", " ")):
        raise ManifestValidationError("WILDCARD_OR_UNSAFE_ORIGIN", "wildcards and control characters are forbidden")
    try:
        u = urlsplit(val)
    except ValueError as exc:
        raise ManifestValidationError("INVALID_ORIGIN", "unparseable origin URL") from exc
    if u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ("", "/"):
        raise ManifestValidationError("INVALID_ORIGIN", "origin must not contain userinfo, path, query, or fragment")
    scheme = u.scheme.lower()
    raw_host = (u.hostname or "").strip()
    if raw_host.startswith("[") and raw_host.endswith("]"):
        raw_host = raw_host[1:-1]
    if not raw_host or not raw_host.isascii() or raw_host.endswith(".") or any(ch in raw_host for ch in "@/\\?#% \t*"):
        raise ManifestValidationError("INVALID_ORIGIN", "invalid host in origin")
    host = raw_host.lower()
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        labels = host.split(".")
        if not HOST_LABEL_RE.match(host) or labels[-1].isdigit() or any(NUMERIC_LABEL_RE.match(x) for x in labels):
            raise ManifestValidationError("INVALID_ORIGIN", "malformed or numeric host") from None

    is_loopback = host in ("127.0.0.1", "::1", "localhost")
    if scheme == "https" or (
        scheme == "http" and allow_insecure_for_tests and is_loopback and config.profile() != "production"
    ):
        pass
    else:
        raise ManifestValidationError("HTTPS_REQUIRED", "connector origins must use https")

    if is_ip and not (allow_insecure_for_tests and is_loopback and config.profile() != "production"):
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise ManifestValidationError("PRIVATE_ORIGIN_FORBIDDEN", "private/loopback IP origins forbidden")

    try:
        port = u.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ManifestValidationError("INVALID_ORIGIN", "invalid port") from exc
    if not (1 <= port <= 65535):
        raise ManifestValidationError("INVALID_ORIGIN", "port out of range")
    host_net = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    canonical = f"{scheme}://{host_net}" if port == default_port else f"{scheme}://{host_net}:{port}"
    return scheme, host, port, canonical


def _schema_depth(obj: Any, current: int = 0) -> int:
    if current > HARD_MAX_SCHEMA_DEPTH:
        return current
    if isinstance(obj, dict):
        if not obj:
            return current + 1
        return max(_schema_depth(v, current + 1) for v in obj.values())
    if isinstance(obj, list):
        if not obj:
            return current + 1
        return max(_schema_depth(v, current + 1) for v in obj)
    return current


def _check_no_remote_refs(obj: Any, where: str) -> None:
    if isinstance(obj, dict):
        ref = obj.get("$ref")
        if ref is not None and (not isinstance(ref, str) or not ref.startswith("#/")):
            raise ManifestValidationError("REMOTE_SCHEMA_REF_FORBIDDEN", f"{where}: remote or non-local $ref forbidden")
        for v in obj.values():
            _check_no_remote_refs(v, where)
    elif isinstance(obj, list):
        for item in obj:
            _check_no_remote_refs(item, where)


def validate_static_json_schema(schema: dict[str, Any], *, where: str) -> None:
    if not isinstance(schema, dict) or not schema:
        raise ManifestValidationError("INVALID_SCHEMA", f"{where}: schema must be a non-empty object")
    raw_bytes = len(json.dumps(schema, ensure_ascii=False).encode("utf-8"))
    if raw_bytes > HARD_MAX_SCHEMA_BYTES:
        raise ManifestValidationError("SCHEMA_TOO_LARGE", f"{where}: schema exceeds {HARD_MAX_SCHEMA_BYTES} bytes")
    if _schema_depth(schema) > HARD_MAX_SCHEMA_DEPTH:
        raise ManifestValidationError("SCHEMA_TOO_DEEP", f"{where}: schema depth exceeds {HARD_MAX_SCHEMA_DEPTH}")
    schema_uri = schema.get("$schema")
    if schema_uri is not None and schema_uri not in ALLOWED_SCHEMA_URIS:
        raise ManifestValidationError("UNKNOWN_SCHEMA", f"{where}: unsupported $schema {schema_uri!r}")
    _check_no_remote_refs(schema, where)
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ManifestValidationError("INVALID_SCHEMA", f"{where}: invalid JSON Schema: {exc.message}") from exc


def parse_iso_datetime(value: str, *, field_name: str = "timestamp") -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ManifestValidationError("INVALID_TIMESTAMP", f"{field_name} must be an ISO-8601 datetime")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ManifestValidationError("INVALID_TIMESTAMP", f"{field_name} invalid ISO-8601 format") from exc
    if dt.tzinfo is None:
        raise ManifestValidationError("INVALID_TIMESTAMP", f"{field_name} requires timezone offset")
    return dt.astimezone(UTC)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


@dataclass(frozen=True, slots=True)
class ConnectorScope:
    tenant_id: str
    owner_user_id: str
    workspace_id: str


class RateLimitSpec(_StrictModel):
    requests_per_window: int = Field(default=30, ge=1, le=1000)
    window_seconds: int = Field(default=60, ge=1, le=86400)
    max_concurrency: int = Field(default=2, ge=1, le=10)
    max_retries: int = Field(default=2, ge=0, le=3)
    retry_after_cap_s: float = Field(default=30.0, ge=0.0, le=120.0)


class OAuthProviderConfig(_StrictModel):
    authorization_url: str | None = None
    token_url: str
    allowed_redirect_uris: tuple[str, ...] = ()
    allowed_scopes: tuple[str, ...]
    grant_type: Literal["authorization_code_pkce", "client_credentials"] = "authorization_code_pkce"
    pkce_required: bool = True
    allow_insecure_for_tests: bool = False
    client_id: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def _validate_oauth(self) -> OAuthProviderConfig:
        if self.allow_insecure_for_tests and config.profile() == "production":
            raise ValueError("allow_insecure_for_tests forbidden in production")
        urls_to_check = [self.token_url]
        if self.grant_type == "authorization_code_pkce":
            if not self.authorization_url:
                raise ValueError("authorization_url is required for authorization_code_pkce")
            if not self.pkce_required:
                raise ValueError("pkce_required must be True for authorization_code_pkce")
            urls_to_check.append(self.authorization_url)
            if not self.allowed_redirect_uris:
                raise ValueError("allowed_redirect_uris must not be empty for authorization_code_pkce")
        elif self.authorization_url:
            urls_to_check.append(self.authorization_url)
        for url_val in urls_to_check:
            u = urlsplit(url_val)
            normalize_origin_parts(
                f"{u.scheme}://{u.netloc}",
                allow_insecure_for_tests=self.allow_insecure_for_tests,
            )
            if not u.path.startswith("/"):
                raise ValueError("OAuth URL must contain a path")
        for redir in self.allowed_redirect_uris:
            ru = urlsplit(redir)
            if ru.fragment or ru.username or ru.password:
                raise ValueError("redirect URI must not have fragment or userinfo")
            normalize_origin_parts(
                f"{ru.scheme}://{ru.netloc}",
                allow_insecure_for_tests=self.allow_insecure_for_tests,
            )
        if not self.allowed_scopes:
            raise ValueError("allowed_scopes must not be empty")
        return self


class ComplianceSpec(_StrictModel):
    basis: Literal["official_api", "licensed_feed", "permitted_public_web"]
    evidence_ref: str = Field(min_length=1, max_length=256)
    tos_approved: bool = True
    reviewed_at: str
    expires_at: str
    raw_response_retention: Literal["bounded_encrypted", "digest_only"] = "bounded_encrypted"

    @model_validator(mode="after")
    def _validate_dates(self) -> ComplianceSpec:
        rev = parse_iso_datetime(self.reviewed_at, field_name="reviewed_at")
        exp = parse_iso_datetime(self.expires_at, field_name="expires_at")
        if exp <= rev:
            raise ValueError("compliance expires_at must be after reviewed_at")
        return self


class ConnectorOperationSpec(_StrictModel):
    operation_id: str = Field(min_length=1, max_length=80)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    path_pattern: str = Field(min_length=1, max_length=512)
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    scope: str = Field(min_length=1, max_length=256)
    risk_class: RiskClass = "read"
    read_only: bool = True
    enabled_by_default: bool = True
    credential_type: CredentialType = "none"
    rate_limit: RateLimitSpec = Field(default_factory=RateLimitSpec)
    max_bytes: int = Field(default=524_288, ge=1024, le=HARD_MAX_RESPONSE_BYTES)
    max_pages: int = Field(default=5, ge=1, le=HARD_MAX_PAGES)
    max_items: int = Field(default=100, ge=1, le=HARD_MAX_ITEMS)
    deadline_s: float = Field(default=20.0, ge=0.5, le=HARD_MAX_DEADLINE_S)
    output_mapping: dict[str, Any] = Field(default_factory=dict)
    pagination: dict[str, Any] = Field(default_factory=dict)

    @field_validator("operation_id")
    @classmethod
    def _valid_op_id(cls, v: str) -> str:
        if not OPERATION_ID_RE.fullmatch(v):
            raise ValueError(f"invalid operation_id: {v!r}")
        return v

    @field_validator("path_pattern")
    @classmethod
    def _valid_path_pattern(cls, v: str) -> str:
        if (
            not v.startswith("/")
            or "\\" in v
            or ".." in v.split("/")
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in v)
        ):
            raise ValueError(f"invalid path_pattern: {v!r}")
        return v

    @model_validator(mode="after")
    def _validate_operation(self) -> ConnectorOperationSpec:
        validate_static_json_schema(self.input_schema, where=f"{self.operation_id}.input_schema")
        validate_static_json_schema(self.output_schema, where=f"{self.operation_id}.output_schema")
        if (not self.read_only or self.risk_class != "read" or self.method not in ("GET", "HEAD")) and (
            self.enabled_by_default
        ):
            # External write or non-GET/HEAD operations MUST stay disabled by default.
            if self.method == "POST" and self.read_only and self.risk_class == "read":
                pass
            else:
                raise ValueError(
                    f"operation {self.operation_id}: write/mutation operations must be disabled by default"
                )
        return self


class ConnectorManifest(_StrictModel):
    manifest_schema_version: Literal["1.0"] = "1.0"
    provider_id: str = Field(min_length=2, max_length=64)
    version: str = Field(min_length=5, max_length=32)
    display_name: str = Field(min_length=1, max_length=128)
    adapter_kind: str = Field(min_length=1, max_length=64)
    origin: str = Field(min_length=8, max_length=512)
    allowed_origins: tuple[str, ...] = ()
    operations: tuple[ConnectorOperationSpec, ...] = Field(min_length=1, max_length=64)
    compliance: ComplianceSpec
    auth_profile_id: str | None = Field(default=None, max_length=128)
    oauth_config: OAuthProviderConfig | None = None
    allow_insecure_for_tests: bool = False
    release_digest: str = ""

    @field_validator("provider_id")
    @classmethod
    def _valid_provider_id(cls, v: str) -> str:
        if not PROVIDER_ID_RE.fullmatch(v):
            raise ValueError(f"invalid provider_id: {v!r}")
        return v

    @field_validator("version")
    @classmethod
    def _valid_semver(cls, v: str) -> str:
        if not SEMVER_RE.fullmatch(v):
            raise ValueError(f"invalid semver version: {v!r}")
        return v

    @model_validator(mode="after")
    def _validate_manifest(self) -> ConnectorManifest:
        if self.allow_insecure_for_tests and config.profile() == "production":
            raise ValueError("allow_insecure_for_tests forbidden in production")
        _, _, _, canonical_origin = normalize_origin_parts(
            self.origin, allow_insecure_for_tests=self.allow_insecure_for_tests
        )
        origins_raw = self.allowed_origins if self.allowed_origins else (canonical_origin,)
        normalized_origins: list[str] = []
        for org in origins_raw:
            _, _, _, norm = normalize_origin_parts(org, allow_insecure_for_tests=self.allow_insecure_for_tests)
            normalized_origins.append(norm)
        if canonical_origin not in normalized_origins:
            raise ValueError("primary origin must be included in allowed_origins")

        seen_ops: set[str] = set()
        for op in self.operations:
            cf = op.operation_id.casefold()
            if cf in seen_ops:
                raise ValueError(f"duplicate operation_id (case-insensitive): {op.operation_id!r}")
            seen_ops.add(cf)

        object.__setattr__(self, "origin", canonical_origin)
        object.__setattr__(self, "allowed_origins", tuple(normalized_origins))
        computed = self.compute_digest()
        if self.release_digest:
            if self.release_digest != computed:
                raise ValueError("release_digest does not match canonical manifest content")
        else:
            object.__setattr__(self, "release_digest", computed)
        return self

    def compute_digest(self) -> str:
        payload = self.model_dump(mode="json", exclude={"release_digest"})
        return sha256_hex(payload)

    def operation(self, operation_id: str) -> ConnectorOperationSpec | None:
        for op in self.operations:
            if op.operation_id == operation_id:
                return op
        return None


class ManifestLifecycleRecord(_StrictModel):
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    provider_id: str
    version: str
    manifest_digest: str
    stage: LifecycleStage
    activation_revision: int = 0
    revocation_epoch: int = 0
    tos_approved: bool = True
    compliance_expires_at: str
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    created_at: str
    updated_at: str


class CredentialRefMetadata(_StrictModel):
    credential_ref: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    provider_id: str
    credential_type: CredentialType
    bound_origin: str
    granted_scopes: tuple[str, ...]
    secret_version: int
    key_version: str
    state: Literal["ACTIVE", "ROTATING", "AUTH_REQUIRED", "REVOKED"]
    expires_at: str | None = None
    created_at: str
    updated_at: str
    revoked_at: str | None = None


class CredentialStatus(_StrictModel):
    available: bool
    status: Literal["ACTIVE", "AUTH_REQUIRED", "UNAVAILABLE", "REVOKED", "EXPIRED", "UNKNOWN"]
    credential_ref: str | None = None
    bound_origin: str | None = None
    granted_scopes: tuple[str, ...] = ()
    secret_version: int = 0
    expires_at: str | None = None
    reason_code: str | None = None


class ConnectionRecord(_StrictModel):
    id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    provider_id: str
    credential_ref: str | None = None
    credential_type: CredentialType
    bound_origin: str
    granted_scopes: tuple[str, ...] = ()
    status: ConnectionState
    enabled: bool
    last_error_code: str | None = None
    last_health_at: str | None = None
    last_observed_at: str | None = None
    version: int = 1
    created_at: str
    updated_at: str
    revoked_at: str | None = None


class ConnectorExecutionContext(_StrictModel):
    """Gateway-attested invocation context; never forged from untrusted input."""

    tenant_id: str
    owner_user_id: str
    workspace_id: str
    task_id: str
    run_id: str
    root_run_id: str | None = None
    intent_id: str
    attempt_id: str
    lease_epoch: int = Field(ge=1)
    goal_revision: int = Field(ge=1)
    request_sha256: str = Field(min_length=64, max_length=64)
    gateway_attested: bool = True
    deadline_epoch_s: float
    pinned_manifest_version: str | None = None
    pinned_manifest_digest: str | None = None
    max_pages_override: int | None = Field(default=None, ge=1, le=HARD_MAX_PAGES)
    max_items_override: int | None = Field(default=None, ge=1, le=HARD_MAX_ITEMS)


class EvidenceRef(_StrictModel):
    source_id: str
    source_url: str
    fetched_at: str
    event_at: str | None = None
    raw_ref: str
    extractor_revision: str
    canonical_observation_id: str | None = None
    canonical_evidence_id: str | None = None


class PaginationCoverage(_StrictModel):
    pages_fetched: int = Field(ge=0)
    items_returned: int = Field(ge=0)
    truncated: bool = False
    truncated_reason: str | None = None
    seen_cursors: int = Field(default=0, ge=0)
    complete: bool = True


class NormalizedObservation(_StrictModel):
    status: ObservationStatus
    provider_id: str
    operation_id: str
    claim_kind: ClaimKind = "observed"
    source_id: str
    fetched_at: str
    event_at: str | None = None
    conditions: dict[str, Any] = Field(default_factory=dict)
    items: list[dict[str, Any]] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    evidence: EvidenceRef
    pagination_coverage: PaginationCoverage
    error_code: str | None = None
    retry_after_s: float | None = None
    untrusted_data: Literal[True] = True

    def to_wire(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def canonical_request_digest(provider_id: str, operation_id: str, arguments: dict[str, Any]) -> str:
    return sha256_hex(canonical_json({"providerId": provider_id, "operationId": operation_id, "arguments": arguments}))
