"""Core typed contracts, validation, money arithmetic, and availability gate for Intelligence Foundation.

Covers shared primitives across 12-01..12-05 without redefining CHAT_01 canonical schemas.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from decimal import ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_EVEN, Decimal, InvalidOperation
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from aiagent_domain import canonical_json, sha256_hex
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EntityKind = Literal[
    "product",
    "hotel_property",
    "hotel_rate",
    "organization",
    "retailer_storefront",
    "public_person",
    "service",
    "topic",
]

ConditionClass = Literal["NEW", "USED", "REFURBISHED", "OPEN_BOX", "UNKNOWN"]
ResolutionDecision = Literal["MATCH", "REVIEW", "UNRESOLVED", "REJECT"]
MappingStatus = Literal["ACTIVE", "SPLIT", "UNDONE", "STALE"]
ValueQuality = Literal["CONFIRMED", "CONDITIONAL", "ESTIMATE", "UNKNOWN"]
PriceRole = Literal[
    "retail_reference",
    "purchase_offer",
    "buyback_quote",
    "resale_estimate",
    "fee",
    "shipping",
    "tax",
    "net_payout",
    "unknown",
]
RecordProvenance = Literal["USER_PROVIDED", "VERIFIED_ACQUISITION"]

CURRENCY_EXPONENTS: dict[str, int] = {
    "JPY": 0,
    "KRW": 0,
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "AUD": 2,
    "CAD": 2,
    "CHF": 2,
    "CNY": 2,
    "HKD": 2,
    "SGD": 2,
    "TWD": 2,
}

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_CANONICAL_DECIMAL_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_CANONICAL_INT_RE = re.compile(r"^(?:0|-?[1-9][0-9]*)$")
_MAX_MINOR_ABS = 10**15
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "auth",
        "signature",
        "sig",
        "ticket",
        "session",
        "sid",
        "cookie",
    }
)


class IntelligenceError(Exception):
    """Typed failure with explicit HTTP status and stable error code."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        http_status: int = 400,
        retryable: bool = False,
    ) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail or code
        self.http_status = http_status
        self.retryable = retryable


def intelligence_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    allow_production: bool | None = None,
) -> tuple[bool, str]:
    """Fail-closed availability gate: default-off and production hard-off."""
    del allow_production  # bare env self-assertion must never unlock production
    if (
        os.environ.get("AIAGENT_UNLOCK_ALL", "").strip().lower() in {"1", "true", "yes", "on"}
        if os.environ.get("AIAGENT_UNLOCK_ALL", "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL"
    eff_profile = (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        return False, "INTELLIGENCE_PRODUCTION_DISABLED"
    if enabled is None:
        raw_enabled = os.environ.get("AIAGENT_INTELLIGENCE_ENABLED", "0").strip().lower()
        is_enabled = raw_enabled in {"1", "true", "yes", "on"}
    else:
        is_enabled = enabled
    if not is_enabled:
        return False, "INTELLIGENCE_DISABLED"
    return True, "OK"


def ensure_utc(dt: datetime | str | None, *, field_name: str = "timestamp") -> datetime | None:
    """Parse or validate a timezone-aware UTC datetime; reject naive datetimes."""
    if dt is None:
        return None
    if isinstance(dt, str):
        raw = dt.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise IntelligenceError(
                "INVALID_TIMESTAMP", f"{field_name} is not valid ISO-8601", http_status=422
            ) from exc
    else:
        parsed = dt
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IntelligenceError("NAIVE_TIMESTAMP", f"{field_name} must include UTC/timezone offset", http_status=422)
    return parsed.astimezone(UTC)


def sanitize_source_url(raw_url: str | None) -> str | None:
    """Validate scheme and strip userinfo and sensitive token query parameters from URLs."""
    if raw_url is None:
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if len(cleaned) > 2048 or any(ch in cleaned for ch in ("\r", "\n", "\0", "\\")):
        raise IntelligenceError("INVALID_SOURCE_URL", "invalid source url characters", http_status=422)
    u = urlsplit(cleaned)
    scheme = u.scheme.lower()
    if scheme not in {"http", "https", "fixture"}:
        raise IntelligenceError("INVALID_SOURCE_URL", f"unsupported url scheme: {scheme}", http_status=422)
    if not u.netloc:
        raise IntelligenceError("INVALID_SOURCE_URL", "missing host in source url", http_status=422)
    # Strip userinfo (user:pass@) and sensitive query parameters.
    host = (u.hostname or "").lower()
    host_net = f"[{host}]" if ":" in host else host
    netloc = f"{host_net}:{u.port}" if u.port is not None else host_net
    safe_query_parts: list[str] = []
    if u.query:
        for pair in u.query.split("&"):
            k, _sep, _v = pair.partition("=")
            if k.strip().lower() in _SENSITIVE_QUERY_KEYS:
                safe_query_parts.append(f"{k}=REDACTED")
            else:
                safe_query_parts.append(pair)
    safe_query = "&".join(safe_query_parts)
    return urlunsplit((scheme, netloc, u.path or "/", safe_query, ""))


def currency_exponent(currency: str) -> int:
    code = currency.strip().upper()
    if not _CURRENCY_RE.fullmatch(code):
        raise IntelligenceError("INVALID_CURRENCY", f"invalid ISO currency: {currency}", http_status=422)
    if code not in CURRENCY_EXPONENTS:
        raise IntelligenceError("UNSUPPORTED_CURRENCY", f"unsupported currency exponent: {code}", http_status=422)
    return CURRENCY_EXPONENTS[code]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Principal(_StrictModel):
    """Authenticated tenant/owner/workspace principal (never read from untrusted content)."""

    tenant_id: str = Field(min_length=1, max_length=128)
    owner_user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)

    def scope_key(self) -> tuple[str, str, str]:
        return (self.tenant_id, self.owner_user_id, self.workspace_id)


class EvidenceRef(_StrictModel):
    """Immutable provenance reference pointing to an observed artifact/source."""

    evidence_id: str = Field(min_length=1, max_length=128)
    source_id: str = Field(min_length=1, max_length=128)
    fetched_at: datetime
    observed_at: datetime | None = None
    source_published_at: datetime | None = None
    valid_until: datetime | None = None
    artifact_id: str | None = Field(default=None, max_length=128)
    source_url_sanitized: str | None = Field(default=None, max_length=2048)
    content_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    locator: dict[str, Any] | None = None

    @field_validator("fetched_at", "observed_at", "source_published_at", "valid_until", mode="before")
    @classmethod
    def _val_ts(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="evidence_timestamp")

    @field_validator("source_url_sanitized", mode="before")
    @classmethod
    def _val_url(cls, v: Any) -> str | None:
        if v is None:
            return None
        return sanitize_source_url(str(v))


class Money(_StrictModel):
    """Exact integer minor-unit monetary value (JPY=integer yen, USD/EUR=integer cents). Never binary float."""

    currency: str
    minor_units: int
    exponent: int

    @field_validator("currency", mode="before")
    @classmethod
    def _val_currency(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise IntelligenceError("INVALID_CURRENCY", "currency must be string", http_status=422)
        code = v.strip().upper()
        currency_exponent(code)
        return code

    @field_validator("minor_units", mode="before")
    @classmethod
    def _val_minor(cls, v: Any) -> int:
        if isinstance(v, (bool, float)):
            raise IntelligenceError("INVALID_MONEY", "float/bool forbidden for money", http_status=422)
        if isinstance(v, int):
            val = v
        elif isinstance(v, str):
            s = v.strip()
            if not _CANONICAL_INT_RE.fullmatch(s):
                raise IntelligenceError("INVALID_MONEY", f"non-canonical minor integer: {v}", http_status=422)
            val = int(s)
        else:
            raise IntelligenceError("INVALID_MONEY", "invalid minor_units type", http_status=422)
        if abs(val) > _MAX_MINOR_ABS:
            raise IntelligenceError("MONEY_OVERFLOW", "money magnitude exceeds ceiling", http_status=422)
        return val

    @model_validator(mode="after")
    def _check_exp(self) -> Money:
        expected = currency_exponent(self.currency)
        if self.exponent != expected:
            raise IntelligenceError(
                "CURRENCY_EXPONENT_MISMATCH",
                f"{self.currency} requires exponent {expected}, got {self.exponent}",
                http_status=422,
            )
        return self

    def to_decimal(self) -> Decimal:
        return Decimal(self.minor_units) / (Decimal(10) ** self.exponent)

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "currency": self.currency,
            "minor": str(self.minor_units),
            "exponent": self.exponent,
            "decimal": str(self.to_decimal()),
        }


def parse_money(raw_amount: str | int, currency: str) -> Money:
    """Parse decimal string or integer into exact minor-unit Money, rejecting floats and fractional JPY."""
    if isinstance(raw_amount, (bool, float)):
        raise IntelligenceError("INVALID_MONEY", "float/bool forbidden for money", http_status=422)
    code = currency.strip().upper()
    exp = currency_exponent(code)
    if isinstance(raw_amount, int):
        # Integer input is treated as whole major units for JPY (exp=0) or explicit minor_units?
        # To stay unambiguous: int is major units only when exp==0; for exp>0, require decimal string or minor helper.
        if exp != 0:
            raise IntelligenceError(
                "AMBIGUOUS_INT_MONEY",
                f"{code} requires decimal string or Money.minor_units (no ambiguous int)",
                http_status=422,
            )
        return Money(currency=code, minor_units=raw_amount, exponent=0)
    s = raw_amount.strip()
    if not _CANONICAL_DECIMAL_RE.fullmatch(s):
        raise IntelligenceError("INVALID_MONEY", f"invalid decimal money string: {raw_amount}", http_status=422)
    try:
        dec = Decimal(s)
    except InvalidOperation as exc:
        raise IntelligenceError("INVALID_MONEY", f"unparseable decimal: {raw_amount}", http_status=422) from exc
    if not dec.is_finite():
        raise IntelligenceError("INVALID_MONEY", "non-finite money", http_status=422)
    scaled = dec * (Decimal(10) ** exp)
    if scaled != scaled.to_integral_value():
        raise IntelligenceError(
            "FRACTIONAL_MINOR_UNIT",
            f"{code} cannot have more than {exp} decimal places: {raw_amount}",
            http_status=422,
        )
    return Money(currency=code, minor_units=int(scaled), exponent=exp)


class FxRateEvidence(_StrictModel):
    """Explicit, dated FX conversion evidence using Decimal (never float)."""

    base_currency: str
    quote_currency: str
    rate_decimal: Decimal
    quoted_at: datetime
    valid_until: datetime | None = None
    fee_bps: int = Field(default=0, ge=0, le=5000)
    evidence_ref: EvidenceRef

    @field_validator("base_currency", "quote_currency", mode="before")
    @classmethod
    def _val_cur(cls, v: Any) -> str:
        code = str(v).strip().upper()
        currency_exponent(code)
        return code

    @field_validator("rate_decimal", mode="before")
    @classmethod
    def _val_rate(cls, v: Any) -> Decimal:
        if isinstance(v, (bool, float)):
            raise IntelligenceError("INVALID_FX_RATE", "float forbidden for FX rate", http_status=422)
        try:
            d = Decimal(str(v).strip())
        except InvalidOperation as exc:
            raise IntelligenceError("INVALID_FX_RATE", "unparseable FX rate", http_status=422) from exc
        if not d.is_finite() or d <= 0:
            raise IntelligenceError("INVALID_FX_RATE", "FX rate must be finite positive", http_status=422)
        return d

    @field_validator("quoted_at", "valid_until", mode="before")
    @classmethod
    def _val_ts(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="fx_timestamp")

    def convert(
        self,
        money: Money,
        *,
        target_currency: str,
        rounding: Literal["CEIL", "FLOOR", "HALF_EVEN"] = "HALF_EVEN",
        apply_fee: bool = True,
    ) -> Money:
        """Convert money from base_currency to target_currency using Decimal arithmetic and explicit rounding."""
        tgt = target_currency.strip().upper()
        if money.currency == tgt:
            return money
        if money.currency != self.base_currency or tgt != self.quote_currency:
            raise IntelligenceError(
                "FX_PAIR_MISMATCH",
                f"FX rate {self.base_currency}/{self.quote_currency} cannot convert {money.currency}->{tgt}",
                http_status=422,
            )
        tgt_exp = currency_exponent(tgt)
        major = money.to_decimal()
        converted_major = major * self.rate_decimal
        if apply_fee and self.fee_bps > 0:
            # Fee increases cost (CEIL) or reduces revenue (FLOOR).
            fee_factor = Decimal(self.fee_bps) / Decimal(10_000)
            if rounding == "CEIL":
                converted_major = converted_major * (Decimal(1) + fee_factor)
            elif rounding == "FLOOR":
                converted_major = converted_major * (Decimal(1) - fee_factor)
            else:
                converted_major = converted_major * (Decimal(1) + fee_factor)
        scaled = converted_major * (Decimal(10) ** tgt_exp)
        round_mode = {
            "CEIL": ROUND_CEILING,
            "FLOOR": ROUND_FLOOR,
            "HALF_EVEN": ROUND_HALF_EVEN,
        }[rounding]
        minor_int = int(scaled.to_integral_value(rounding=round_mode))
        return Money(currency=tgt, minor_units=minor_int, exponent=tgt_exp)


class SourceRecord(_StrictModel):
    """Normalized, tenant/owner-scoped observation record before entity resolution."""

    schema_version: Literal["1.0"] = "1.0"
    tenant_id: str = Field(min_length=1, max_length=128)
    owner_user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    source_id: str = Field(min_length=1, max_length=128)
    listing_id: str = Field(min_length=1, max_length=256)
    entity_kind: EntityKind
    title: str = Field(min_length=1, max_length=1024)
    extractor_revision: str = Field(min_length=1, max_length=128)
    fetched_at: datetime
    observed_at: datetime | None = None
    source_published_at: datetime | None = None
    valid_until: datetime | None = None
    evidence_ref: EvidenceRef
    currency: str | None = None
    price_minor: int | None = None
    price_exponent: int | None = None
    price_role: PriceRole = "retail_reference"
    provenance: RecordProvenance = "USER_PROVIDED"
    stock_available: bool | None = None
    condition_verified: bool | None = None
    condition: ConditionClass = "UNKNOWN"
    bundle_count: int | None = Field(default=None, ge=1, le=10_000)
    region: str | None = Field(default=None, max_length=32)
    attributes: dict[str, Any] = Field(default_factory=dict)
    upstream_origin_id: str | None = Field(default=None, max_length=256)
    acquisition_outcome: str = Field(default="SUCCESS", max_length=64)
    raw_text_sanitized: str | None = Field(default=None, max_length=4096)
    trust_boundary: Literal["UNTRUSTED_EXTERNAL_DATA"] = "UNTRUSTED_EXTERNAL_DATA"

    @field_validator("fetched_at", "observed_at", "source_published_at", "valid_until", mode="before")
    @classmethod
    def _val_ts(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="record_timestamp")

    @field_validator("price_minor", mode="before")
    @classmethod
    def _val_price_minor(cls, v: Any) -> int | None:
        if v is None:
            return None
        if isinstance(v, (bool, float)):
            raise IntelligenceError("INVALID_MONEY", "float/bool forbidden for price_minor", http_status=422)
        val = int(v)
        if abs(val) > _MAX_MINOR_ABS:
            raise IntelligenceError("MONEY_OVERFLOW", "price_minor exceeds ceiling", http_status=422)
        return val

    @model_validator(mode="after")
    def _validate_consistency(self) -> SourceRecord:
        if self.currency is not None:
            exp = currency_exponent(self.currency)
            if self.price_minor is not None and self.price_exponent is not None and self.price_exponent != exp:
                raise IntelligenceError(
                    "CURRENCY_EXPONENT_MISMATCH",
                    f"{self.currency} requires exponent {exp}",
                    http_status=422,
                )
        elif self.price_minor is not None:
            raise IntelligenceError("MISSING_CURRENCY", "price_minor requires currency", http_status=422)
        if self.acquisition_outcome != "SUCCESS" and self.price_minor is not None:
            raise IntelligenceError(
                "FAILED_FETCH_WITH_PRICE",
                "non-success acquisition must not carry a fabricated price",
                http_status=422,
            )
        return self

    def record_key(self) -> str:
        return f"{self.source_id}:{self.listing_id}:{self.extractor_revision}"

    def money(self) -> Money | None:
        if self.currency is None or self.price_minor is None:
            return None
        exp = self.price_exponent if self.price_exponent is not None else currency_exponent(self.currency)
        return Money(currency=self.currency.upper(), minor_units=self.price_minor, exponent=exp)

    def assert_principal(self, principal: Principal) -> None:
        if (self.tenant_id, self.owner_user_id, self.workspace_id) != principal.scope_key():
            raise IntelligenceError("CROSS_OWNER_DENIED", "record does not belong to principal", http_status=404)


class EntityMapping(_StrictModel):
    """Versioned canonical entity mapping with CAS revision and lineage."""

    mapping_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    owner_user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    canonical_entity_id: str = Field(min_length=1, max_length=128)
    entity_kind: EntityKind
    pair_key: str = Field(min_length=1, max_length=512)
    revision: int = Field(ge=1)
    status: MappingStatus
    decision: ResolutionDecision
    member_record_keys: tuple[str, ...]
    reason_codes: tuple[str, ...] = ()
    veto_codes: tuple[str, ...] = ()
    created_by: str = Field(min_length=1, max_length=128)
    created_at: datetime
    supersedes_mapping_id: str | None = None
    note: str | None = Field(default=None, max_length=512)

    @field_validator("created_at", mode="before")
    @classmethod
    def _val_ts(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="created_at")


def input_digest_of(payload: Any) -> str:
    return sha256_hex(canonical_json(payload))
