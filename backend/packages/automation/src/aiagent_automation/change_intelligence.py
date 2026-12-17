"""Deterministic Change Intelligence engine (AI-07 / 13-02).

Evaluates immutable typed observations against a strictly scoped baseline series:
- Series isolation on (tenant, owner, target, entity_mapping_ref, locale, region,
  session_profile, condition, currency, extractor_revision).
- Snapshot states: ok, not_modified, unavailable, unauthorized, stale, extraction_failed.
- Never coerces failed/missing/304 observations into 0 price or overwrites the last
  valid baseline on failed, incomparable, or out-of-order samples.
- First baseline seed emits zero notifications.
- Supports price (exact integer minor units + Decimal parsing + zero-denominator guard),
  stock (unknown / available / unavailable), validity periods, structured attributes,
  article/text (normalized, noise-stripped; never raw HTML diff), and identifiers.
- Supports absolute/relative thresholds, direction (down/up/any), hysteresis,
  debounce, and cooldown.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

SnapshotStatus = Literal[
    "ok",
    "not_modified",
    "unavailable",
    "unauthorized",
    "stale",
    "extraction_failed",
]

FieldKind = Literal[
    "price",
    "stock",
    "validity_period",
    "article",
    "identifier",
    "attributes",
]

FieldStatus = Literal["valid", "missing", "ambiguous", "stale"]
FieldConfidence = Literal["verified_extraction", "estimated", "unknown"]
TaxMode = Literal["included", "excluded", "unknown"]
StockAvailability = Literal["unknown", "available", "unavailable"]
DirectionMode = Literal["down", "up", "any"]

DecisionOutcome = Literal[
    "seed",
    "changed",
    "unchanged",
    "suppressed",
    "unknown",
    "stale",
    "unavailable",
    "unauthorized",
    "extraction_failed",
    "scope_mismatch",
    "out_of_order",
    "blocked",
    "duplicate",
]

FreshnessStatus = Literal["fresh", "stale", "unverified", "not_modified", "failed"]
ObservationProvenance = Literal["SERVER_OBSERVATION", "USER_PROVIDED"]

_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_CURRENCY_EXPONENTS: dict[str, int] = {
    "JPY": 0,
    "KRW": 0,
    "VND": 0,
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "AUD": 2,
    "CAD": 2,
    "CHF": 2,
    "CNY": 2,
    "SGD": 2,
    "HKD": 2,
    "TWD": 2,
}
_NOISE_STRIP_RE = re.compile(
    r"(?:\bcsrf[_-]?token\s*[:=]\s*[A-Za-z0-9._-]+|"
    r"\bnonce\s*[:=]\s*[A-Za-z0-9._-]+|"
    r"\bsession[_-]?id\s*[:=]\s*[A-Za-z0-9._-]+|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")
_STOCK_ALIASES: dict[str, StockAvailability] = {
    "available": "available",
    "in_stock": "available",
    "preorder": "available",
    "unavailable": "unavailable",
    "out_of_stock": "unavailable",
    "sold_out": "unavailable",
    "unknown": "unknown",
}

MAX_NORMALIZED_TEXT_LEN = 1024
MAX_TITLE_LEN = 512
MAX_FIELDS_PER_SNAPSHOT = 200


class ChangeError(Exception):
    """Base error for Change Intelligence."""

    def __init__(self, code: str, *, http_status: int = 422) -> None:
        super().__init__(code)
        self.code = code
        self.http_status = http_status


class ChangeValidationError(ChangeError):
    """Raised on malformed input, unsupported schema, or invalid field values."""


class ChangeVersionConflict(ChangeError):
    """Raised when optimistic CAS on baseline version fails."""

    def __init__(self, code: str = "BASELINE_VERSION_CONFLICT") -> None:
        super().__init__(code, http_status=412)


class ChangeAccessError(ChangeError):
    """Raised when watch ownership or scope check fails."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def ensure_utc(dt: datetime, *, field_name: str = "timestamp") -> datetime:
    if dt.tzinfo is None:
        raise ChangeValidationError(f"NAIVE_DATETIME:{field_name}")
    return dt.astimezone(UTC)


def parse_utc_iso(raw: str, *, field_name: str = "timestamp") -> datetime:
    text = raw.strip()
    if not text:
        raise ChangeValidationError(f"EMPTY_DATETIME:{field_name}")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ChangeValidationError(f"INVALID_DATETIME:{field_name}") from exc
    return ensure_utc(dt, field_name=field_name)


def normalize_article_text(text: str, *, max_len: int = MAX_NORMALIZED_TEXT_LEN) -> str:
    """Collapse whitespace and strip rotating token/timestamp noise without altering semantic values."""
    cleaned = _NOISE_STRIP_RE.sub(" ", text)
    collapsed = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return collapsed[:max_len]


def normalize_stock_availability(raw: str) -> StockAvailability:
    key = raw.strip().lower()
    mapped = _STOCK_ALIASES.get(key)
    if mapped is None:
        raise ChangeValidationError(f"INVALID_STOCK_AVAILABILITY:{raw}")
    return mapped


def currency_exponent(currency: str) -> int:
    code = currency.strip().upper()
    if not _ISO_CURRENCY_RE.fullmatch(code):
        raise ChangeValidationError(f"INVALID_CURRENCY:{currency}")
    return _CURRENCY_EXPONENTS.get(code, 2)


def parse_money_value(
    raw_amount: int | str | Decimal,
    currency: str,
    *,
    tax_mode: TaxMode = "included",
    price_role: str | None = None,
    quantity: int | None = None,
) -> MoneyValue:
    """Strictly parse integer minor units or decimal string without float rounding."""
    if tax_mode not in ("included", "excluded", "unknown"):
        raise ChangeValidationError(f"INVALID_TAX_MODE:{tax_mode}")
    code = currency.strip().upper()
    exp = currency_exponent(code)
    if isinstance(raw_amount, (bool, float)):
        raise ChangeValidationError("UNSAFE_MONEY_TYPE")
    if isinstance(raw_amount, int):
        if raw_amount < 0:
            raise ChangeValidationError("NEGATIVE_MONEY_AMOUNT")
        return MoneyValue(
            minor_units=raw_amount,
            currency=code,
            tax_mode=tax_mode,
            price_role=price_role,
            quantity=quantity,
        )
    if isinstance(raw_amount, Decimal):
        dec = raw_amount
    elif isinstance(raw_amount, str):
        cleaned = raw_amount.strip()
        for sym in ("¥", "￥", "$", "€", "£", ",", " "):
            cleaned = cleaned.replace(sym, "")
        if not cleaned:
            raise ChangeValidationError("EMPTY_MONEY_AMOUNT")
        try:
            dec = Decimal(cleaned)
        except InvalidOperation as exc:
            raise ChangeValidationError("INVALID_MONEY_AMOUNT") from exc
    else:
        raise ChangeValidationError("UNSUPPORTED_MONEY_TYPE")
    if not dec.is_finite():
        raise ChangeValidationError("NON_FINITE_MONEY_AMOUNT")
    if dec < 0:
        raise ChangeValidationError("NEGATIVE_MONEY_AMOUNT")
    if exp == 0 and dec != dec.to_integral_value():
        raise ChangeValidationError("DECIMAL_NOT_ALLOWED_FOR_ZERO_EXP_CURRENCY")
    scaled = dec * (Decimal(10) ** exp)
    if scaled != scaled.to_integral_value():
        raise ChangeValidationError("SUB_MINOR_UNIT_PRECISION")
    return MoneyValue(
        minor_units=int(scaled),
        currency=code,
        tax_mode=tax_mode,
        price_role=price_role,
        quantity=quantity,
    )


@dataclass(frozen=True, slots=True)
class ChangeSeriesKey:
    """Exact 10-dimension series scope; comparisons across differing scopes are forbidden."""

    tenant_id: str
    owner_user_id: str
    target_id: str
    entity_mapping_ref: str
    locale: str
    region: str
    session_profile: str
    condition: str
    currency: str
    extractor_revision: str

    def __post_init__(self) -> None:
        for attr in (
            "tenant_id",
            "owner_user_id",
            "target_id",
            "entity_mapping_ref",
            "locale",
            "region",
            "session_profile",
            "condition",
            "currency",
            "extractor_revision",
        ):
            val = getattr(self, attr)
            if not isinstance(val, str) or not val.strip():
                raise ChangeValidationError(f"MISSING_SERIES_DIMENSION:{attr}")
        if self.currency != "NONE":
            currency_exponent(self.currency)

    def canonical_dict(self) -> dict[str, str]:
        return {
            "tenantId": self.tenant_id.strip(),
            "ownerUserId": self.owner_user_id.strip(),
            "targetId": self.target_id.strip(),
            "entityMappingRef": self.entity_mapping_ref.strip(),
            "locale": self.locale.strip(),
            "region": self.region.strip(),
            "sessionProfile": self.session_profile.strip(),
            "condition": self.condition.strip(),
            "currency": self.currency.strip().upper() if self.currency != "NONE" else "NONE",
            "extractorRevision": self.extractor_revision.strip(),
        }

    def digest(self) -> str:
        return _sha256_json(self.canonical_dict())

    def scope_mismatch_dimensions(self, other: ChangeSeriesKey) -> list[str]:
        a = self.canonical_dict()
        b = other.canonical_dict()
        return [k for k in a if a[k] != b[k]]

    def to_wire(self) -> dict[str, str]:
        return self.canonical_dict()

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> ChangeSeriesKey:
        return cls(
            tenant_id=str(data["tenantId"]),
            owner_user_id=str(data["ownerUserId"]),
            target_id=str(data["targetId"]),
            entity_mapping_ref=str(data["entityMappingRef"]),
            locale=str(data["locale"]),
            region=str(data["region"]),
            session_profile=str(data["sessionProfile"]),
            condition=str(data["condition"]),
            currency=str(data["currency"]),
            extractor_revision=str(data["extractorRevision"]),
        )


@dataclass(frozen=True, slots=True)
class MoneyValue:
    minor_units: int
    currency: str
    tax_mode: TaxMode = "included"
    price_role: str | None = None
    quantity: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.minor_units, bool) or not isinstance(self.minor_units, int) or self.minor_units < 0:
            raise ChangeValidationError("INVALID_MINOR_UNITS")
        currency_exponent(self.currency)
        if self.tax_mode not in ("included", "excluded", "unknown"):
            raise ChangeValidationError("INVALID_TAX_MODE")
        if self.price_role is not None and not str(self.price_role).strip():
            raise ChangeValidationError("INVALID_PRICE_ROLE")
        if self.quantity is not None and (
            isinstance(self.quantity, bool) or not isinstance(self.quantity, int) or self.quantity < 1
        ):
            raise ChangeValidationError("INVALID_PRICE_QUANTITY")

    def to_wire(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": "money",
            "minorUnits": str(self.minor_units),
            "currency": self.currency,
            "taxMode": self.tax_mode,
        }
        if self.price_role is not None:
            out["priceRole"] = self.price_role
        if self.quantity is not None:
            out["quantity"] = self.quantity
        return out

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> MoneyValue:
        raw_units = data["minorUnits"]
        if isinstance(raw_units, (bool, float)):
            raise ChangeValidationError("INVALID_MINOR_UNITS")
        raw_qty = data.get("quantity")
        return cls(
            minor_units=int(str(raw_units)),
            currency=str(data["currency"]).upper(),
            tax_mode=data.get("taxMode", "included"),
            price_role=str(data["priceRole"]).strip() if data.get("priceRole") is not None else None,
            quantity=int(raw_qty) if raw_qty is not None else None,
        )


@dataclass(frozen=True, slots=True)
class StockValue:
    availability: StockAvailability
    quantity: int | None = None

    def __post_init__(self) -> None:
        if self.availability not in ("unknown", "available", "unavailable"):
            raise ChangeValidationError("INVALID_STOCK_AVAILABILITY")
        if self.quantity is not None and (isinstance(self.quantity, bool) or self.quantity < 0):
            raise ChangeValidationError("INVALID_STOCK_QUANTITY")

    def to_wire(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": "stock", "availability": self.availability}
        if self.quantity is not None:
            out["quantity"] = self.quantity
        return out

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> StockValue:
        qty = data.get("quantity")
        return cls(
            availability=normalize_stock_availability(str(data["availability"])),
            quantity=int(qty) if qty is not None else None,
        )


@dataclass(frozen=True, slots=True)
class ValidityPeriodValue:
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        if self.valid_from is not None:
            ensure_utc(self.valid_from, field_name="valid_from")
        if self.valid_until is not None:
            ensure_utc(self.valid_until, field_name="valid_until")
        if self.valid_from is not None and self.valid_until is not None and self.valid_until < self.valid_from:
            raise ChangeValidationError("INVALID_VALIDITY_RANGE")

    def to_wire(self) -> dict[str, Any]:
        return {
            "kind": "validity_period",
            "validFrom": self.valid_from.astimezone(UTC).isoformat() if self.valid_from else None,
            "validUntil": self.valid_until.astimezone(UTC).isoformat() if self.valid_until else None,
            "label": self.label,
        }

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> ValidityPeriodValue:
        vf = parse_utc_iso(str(data["validFrom"]), field_name="validFrom") if data.get("validFrom") else None
        vu = parse_utc_iso(str(data["validUntil"]), field_name="validUntil") if data.get("validUntil") else None
        lbl = str(data["label"]) if data.get("label") is not None else None
        return cls(valid_from=vf, valid_until=vu, label=lbl)


@dataclass(frozen=True, slots=True)
class ArticleValue:
    title: str
    normalized_text: str
    content_digest: str = ""
    identifier: str | None = None
    published_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.published_at is not None:
            ensure_utc(self.published_at, field_name="published_at")
        norm_title = normalize_article_text(self.title, max_len=MAX_TITLE_LEN)
        norm_body = normalize_article_text(self.normalized_text, max_len=MAX_NORMALIZED_TEXT_LEN)
        object.__setattr__(self, "title", norm_title)
        object.__setattr__(self, "normalized_text", norm_body)
        if not self.content_digest:
            digest = _sha256_json(
                {
                    "title": norm_title,
                    "normalizedText": norm_body,
                    "identifier": self.identifier,
                }
            )
            object.__setattr__(self, "content_digest", digest)

    def to_wire(self) -> dict[str, Any]:
        return {
            "kind": "article",
            "title": self.title,
            "normalizedText": self.normalized_text,
            "contentDigest": self.content_digest,
            "identifier": self.identifier,
            "publishedAt": self.published_at.astimezone(UTC).isoformat() if self.published_at else None,
        }

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> ArticleValue:
        pub = parse_utc_iso(str(data["publishedAt"]), field_name="publishedAt") if data.get("publishedAt") else None
        return cls(
            title=str(data.get("title", "")),
            normalized_text=str(data.get("normalizedText", "")),
            content_digest=str(data.get("contentDigest", "")),
            identifier=str(data["identifier"]) if data.get("identifier") is not None else None,
            published_at=pub,
        )


@dataclass(frozen=True, slots=True)
class StructuredAttributesValue:
    attributes: dict[str, str | int | bool]

    def __post_init__(self) -> None:
        clean: dict[str, str | int | bool] = {}
        for k, v in sorted(self.attributes.items()):
            if not isinstance(k, str) or not k.strip():
                raise ChangeValidationError("INVALID_ATTRIBUTE_KEY")
            if isinstance(v, float):
                raise ChangeValidationError("UNSAFE_FLOAT_ATTRIBUTE")
            if not isinstance(v, (str, int, bool)):
                raise ChangeValidationError("INVALID_ATTRIBUTE_VALUE")
            clean[k.strip()] = v
        object.__setattr__(self, "attributes", clean)

    def to_wire(self) -> dict[str, Any]:
        return {"kind": "attributes", "attributes": dict(self.attributes)}

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> StructuredAttributesValue:
        raw_attrs = data.get("attributes")
        if not isinstance(raw_attrs, dict):
            raise ChangeValidationError("INVALID_ATTRIBUTES_DICT")
        return cls(attributes=raw_attrs)


FieldTypedValue = MoneyValue | StockValue | ValidityPeriodValue | ArticleValue | StructuredAttributesValue | str


def field_value_to_wire(val: FieldTypedValue | None) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return {"kind": "identifier", "value": val}
    return val.to_wire()


def field_value_from_wire(kind: FieldKind, data: Any) -> FieldTypedValue | None:
    if data is None:
        return None
    if not isinstance(data, dict):
        raise ChangeValidationError("INVALID_FIELD_VALUE_WIRE")
    if kind == "price":
        return MoneyValue.from_wire(data)
    if kind == "stock":
        return StockValue.from_wire(data)
    if kind == "validity_period":
        return ValidityPeriodValue.from_wire(data)
    if kind == "article":
        return ArticleValue.from_wire(data)
    if kind == "attributes":
        return StructuredAttributesValue.from_wire(data)
    if kind == "identifier":
        return str(data["value"])
    raise ChangeValidationError(f"UNKNOWN_FIELD_KIND:{kind}")


@dataclass(frozen=True, slots=True)
class FieldObservation:
    field_path: str
    kind: FieldKind
    value: FieldTypedValue | None
    status: FieldStatus = "valid"
    source_locator: str = "unknown"
    confidence: FieldConfidence = "verified_extraction"
    noise_suppressed: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.field_path.strip():
            raise ChangeValidationError("EMPTY_FIELD_PATH")
        if self.status == "valid" and self.value is None:
            raise ChangeValidationError(f"VALID_FIELD_MISSING_VALUE:{self.field_path}")
        if self.value is not None:
            expected_types: dict[FieldKind, type[Any]] = {
                "price": MoneyValue,
                "stock": StockValue,
                "validity_period": ValidityPeriodValue,
                "article": ArticleValue,
                "attributes": StructuredAttributesValue,
                "identifier": str,
            }
            if not isinstance(self.value, expected_types[self.kind]):
                raise ChangeValidationError(f"FIELD_KIND_VALUE_MISMATCH:{self.field_path}")

    def to_wire(self) -> dict[str, Any]:
        return {
            "fieldPath": self.field_path,
            "kind": self.kind,
            "value": field_value_to_wire(self.value),
            "status": self.status,
            "sourceLocator": self.source_locator,
            "confidence": self.confidence,
            "noiseSuppressed": list(self.noise_suppressed),
        }

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> FieldObservation:
        kind: FieldKind = data["kind"]
        return cls(
            field_path=str(data["fieldPath"]),
            kind=kind,
            value=field_value_from_wire(kind, data.get("value")),
            status=data.get("status", "valid"),
            source_locator=str(data.get("sourceLocator", "unknown")),
            confidence=data.get("confidence", "verified_extraction"),
            noise_suppressed=tuple(str(x) for x in data.get("noiseSuppressed", ())),
        )


@dataclass(frozen=True)
class ChangeSnapshot:
    snapshot_id: str
    observation_id: str
    watch_id: str
    watch_definition_revision: int
    series_key: ChangeSeriesKey
    status: SnapshotStatus
    retrieved_at: datetime
    observed_at: datetime | None = None
    source_at: datetime | None = None
    evidence_ref: str | None = None
    source_url_redacted: str | None = None
    etag_hash: str | None = None
    raw_html_sha256: str | None = None
    fields: tuple[FieldObservation, ...] = ()
    noise_fields: tuple[str, ...] = ()
    error_code: str | None = None
    max_freshness_seconds: int = 3600
    clock_skew_tolerance_seconds: int = 60
    restore_incarnation: int = 1
    schema_version: str = "1.0"
    provenance: ObservationProvenance = "USER_PROVIDED"

    def __post_init__(self) -> None:
        ensure_utc(self.retrieved_at, field_name="retrieved_at")
        if self.observed_at is not None:
            ensure_utc(self.observed_at, field_name="observed_at")
        if self.source_at is not None:
            ensure_utc(self.source_at, field_name="source_at")
        if self.watch_definition_revision < 1:
            raise ChangeValidationError("INVALID_WATCH_DEFINITION_REVISION")
        if self.max_freshness_seconds < 1:
            raise ChangeValidationError("INVALID_MAX_FRESHNESS")
        if len(self.fields) > MAX_FIELDS_PER_SNAPSHOT:
            raise ChangeValidationError("TOO_MANY_FIELDS")
        if self.provenance not in ("SERVER_OBSERVATION", "USER_PROVIDED"):
            raise ChangeValidationError("INVALID_OBSERVATION_PROVENANCE")

    def snapshot_digest(self) -> str:
        """Deterministic SHA-256 of canonical snapshot content for idempotency conflict detection."""
        return _sha256_json(
            {
                "schemaVersion": self.schema_version,
                "watchId": self.watch_id,
                "watchDefinitionRevision": self.watch_definition_revision,
                "seriesKey": self.series_key.canonical_dict(),
                "status": self.status,
                "retrievedAt": self.retrieved_at.astimezone(UTC).isoformat(),
                "observedAt": self.observed_at.astimezone(UTC).isoformat() if self.observed_at else None,
                "sourceAt": self.source_at.astimezone(UTC).isoformat() if self.source_at else None,
                "evidenceRef": self.evidence_ref,
                "etagHash": self.etag_hash,
                "rawHtmlSha256": self.raw_html_sha256,
                "fields": [f.to_wire() for f in self.fields],
                "noiseFields": list(self.noise_fields),
                "errorCode": self.error_code,
                "provenance": self.provenance,
            }
        )


@dataclass(frozen=True, slots=True)
class ChangePolicy:
    min_abs_delta_minor_units: int = 1
    min_rel_bps: int = 0
    direction: DirectionMode = "any"
    hysteresis_minor_units: int = 0
    debounce_count: int = 1
    cooldown_seconds: int = 0
    enabled_kinds: tuple[FieldKind, ...] = (
        "price",
        "stock",
        "validity_period",
        "article",
        "identifier",
        "attributes",
    )
    max_freshness_seconds: int = 3600

    def __post_init__(self) -> None:
        if self.min_abs_delta_minor_units < 0:
            raise ChangeValidationError("NEGATIVE_MIN_ABS_DELTA")
        if self.min_rel_bps < 0:
            raise ChangeValidationError("NEGATIVE_MIN_REL_BPS")
        if self.direction not in ("down", "up", "any"):
            raise ChangeValidationError("INVALID_DIRECTION")
        if self.hysteresis_minor_units < 0:
            raise ChangeValidationError("NEGATIVE_HYSTERESIS")
        if self.debounce_count < 1:
            raise ChangeValidationError("INVALID_DEBOUNCE_COUNT")
        if self.cooldown_seconds < 0:
            raise ChangeValidationError("NEGATIVE_COOLDOWN")
        if self.max_freshness_seconds < 1:
            raise ChangeValidationError("INVALID_MAX_FRESHNESS")

    def to_wire(self) -> dict[str, Any]:
        return {
            "minAbsDeltaMinorUnits": self.min_abs_delta_minor_units,
            "minRelBps": self.min_rel_bps,
            "direction": self.direction,
            "hysteresisMinorUnits": self.hysteresis_minor_units,
            "debounceCount": self.debounce_count,
            "cooldownSeconds": self.cooldown_seconds,
            "enabledKinds": list(self.enabled_kinds),
            "maxFreshnessSeconds": self.max_freshness_seconds,
        }

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> ChangePolicy:
        return cls(
            min_abs_delta_minor_units=int(data.get("minAbsDeltaMinorUnits", 1)),
            min_rel_bps=int(data.get("minRelBps", 0)),
            direction=data.get("direction", "any"),
            hysteresis_minor_units=int(data.get("hysteresisMinorUnits", 0)),
            debounce_count=int(data.get("debounceCount", 1)),
            cooldown_seconds=int(data.get("cooldownSeconds", 0)),
            enabled_kinds=tuple(
                data.get("enabledKinds", ("price", "stock", "validity_period", "article", "identifier", "attributes"))
            ),
            max_freshness_seconds=int(data.get("maxFreshnessSeconds", 3600)),
        )


@dataclass(frozen=True, slots=True)
class ChangeBaseline:
    tenant_id: str
    owner_user_id: str
    watch_id: str
    series_digest: str
    series_key: ChangeSeriesKey
    watch_definition_revision: int
    version: int
    snapshot_id: str
    observation_id: str
    source_at: datetime | None
    observed_at: datetime
    retrieved_at: datetime
    etag_hash: str | None
    evidence_ref: str | None
    fields: dict[str, FieldObservation]
    last_notified_at: datetime | None = None
    last_notified_fields: dict[str, FieldObservation] = field(default_factory=dict)
    pending_debounce_count: int = 0
    pending_debounce_digest: str | None = None
    rebaselined_from_version: int | None = None
    restore_incarnation: int = 1


@dataclass(frozen=True, slots=True)
class FieldDiff:
    field_path: str
    kind: FieldKind
    classification: str
    before: Any
    after: Any
    delta_minor_units: str | None = None
    relative_bps: int | None = None
    evidence_refs: tuple[str, ...] = ()

    def to_wire(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "fieldPath": self.field_path,
            "kind": self.kind,
            "classification": self.classification,
            "before": field_value_to_wire(self.before),
            "after": field_value_to_wire(self.after),
            "evidenceRefs": list(self.evidence_refs),
        }
        if self.delta_minor_units is not None:
            out["deltaMinorUnits"] = self.delta_minor_units
        if self.relative_bps is not None:
            out["relativeBps"] = self.relative_bps
        return out


@dataclass(frozen=True)
class ChangeDecision:
    decision_id: str
    tenant_id: str
    owner_user_id: str
    watch_id: str
    watch_definition_revision: int
    series_digest: str
    observation_id: str
    previous_snapshot_id: str | None
    current_snapshot_id: str
    outcome: DecisionOutcome
    should_notify: bool
    changed_fields: tuple[FieldDiff, ...]
    noise_fields: tuple[str, ...]
    reason_codes: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    baseline_updated: bool
    new_baseline_version: int | None
    semantic_event_key: str | None
    evaluated_at: datetime
    source_at: datetime | None
    retrieved_at: datetime
    observed_at: datetime | None
    freshness_status: FreshnessStatus
    next_baseline: ChangeBaseline | None = None
    error_code: str | None = None
    deduplicated: bool = False
    schema_version: str = "1.0"

    def to_wire(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "decisionId": self.decision_id,
            "tenantId": self.tenant_id,
            "ownerUserId": self.owner_user_id,
            "watchId": self.watch_id,
            "watchDefinitionRevision": self.watch_definition_revision,
            "seriesDigest": self.series_digest,
            "observationId": self.observation_id,
            "previousSnapshotId": self.previous_snapshot_id,
            "currentSnapshotId": self.current_snapshot_id,
            "outcome": self.outcome,
            "shouldNotify": self.should_notify,
            "changedFields": [d.to_wire() for d in self.changed_fields],
            "noiseFields": list(self.noise_fields),
            "reasonCodes": list(self.reason_codes),
            "evidenceRefs": list(self.evidence_refs),
            "baselineUpdated": self.baseline_updated,
            "newBaselineVersion": self.new_baseline_version,
            "semanticEventKey": self.semantic_event_key,
            "evaluatedAt": self.evaluated_at.astimezone(UTC).isoformat(),
            "sourceAt": self.source_at.astimezone(UTC).isoformat() if self.source_at else None,
            "retrievedAt": self.retrieved_at.astimezone(UTC).isoformat(),
            "observedAt": self.observed_at.astimezone(UTC).isoformat() if self.observed_at else None,
            "freshnessStatus": self.freshness_status,
            "errorCode": self.error_code,
            "deduplicated": self.deduplicated,
        }


def _make_decision(
    *,
    decision_id: str,
    snapshot: ChangeSnapshot,
    baseline: ChangeBaseline | None,
    outcome: DecisionOutcome,
    should_notify: bool,
    reason_codes: tuple[str, ...],
    freshness_status: FreshnessStatus,
    evaluated_at: datetime,
    changed_fields: tuple[FieldDiff, ...] = (),
    baseline_updated: bool = False,
    new_baseline_version: int | None = None,
    semantic_event_key: str | None = None,
    next_baseline: ChangeBaseline | None = None,
    error_code: str | None = None,
) -> ChangeDecision:
    refs: list[str] = []
    if baseline and baseline.evidence_ref:
        refs.append(baseline.evidence_ref)
    if snapshot.evidence_ref and snapshot.evidence_ref not in refs:
        refs.append(snapshot.evidence_ref)
    return ChangeDecision(
        decision_id=decision_id,
        tenant_id=snapshot.series_key.tenant_id,
        owner_user_id=snapshot.series_key.owner_user_id,
        watch_id=snapshot.watch_id,
        watch_definition_revision=snapshot.watch_definition_revision,
        series_digest=snapshot.series_key.digest(),
        observation_id=snapshot.observation_id,
        previous_snapshot_id=baseline.snapshot_id if baseline else None,
        current_snapshot_id=snapshot.snapshot_id,
        outcome=outcome,
        should_notify=should_notify,
        changed_fields=changed_fields,
        noise_fields=snapshot.noise_fields,
        reason_codes=reason_codes,
        evidence_refs=tuple(refs),
        baseline_updated=baseline_updated,
        new_baseline_version=new_baseline_version,
        semantic_event_key=semantic_event_key,
        evaluated_at=evaluated_at,
        source_at=snapshot.source_at,
        retrieved_at=snapshot.retrieved_at,
        observed_at=snapshot.observed_at,
        freshness_status=freshness_status,
        next_baseline=next_baseline,
        error_code=error_code or snapshot.error_code,
    )


def _compare_price(
    field_path: str,
    before: MoneyValue,
    after: MoneyValue,
    policy: ChangePolicy,
    baseline: ChangeBaseline,
    evidence_refs: tuple[str, ...],
) -> tuple[FieldDiff | None, list[str]]:
    reasons: list[str] = []
    if before.currency != after.currency:
        reasons.append(f"CURRENCY_MISMATCH:{field_path}")
        return None, reasons
    if before.tax_mode != after.tax_mode or before.tax_mode == "unknown" or after.tax_mode == "unknown":
        reasons.append(f"TAX_CONDITION_MISMATCH:{field_path}")
        return None, reasons
    if before.price_role != after.price_role:
        reasons.append(f"PRICE_ROLE_MISMATCH:{field_path}")
        return None, reasons
    if before.quantity != after.quantity:
        reasons.append(f"QUANTITY_MISMATCH:{field_path}")
        return None, reasons
    delta = after.minor_units - before.minor_units
    if delta == 0:
        return None, reasons
    if policy.direction == "down" and delta > 0:
        reasons.append(f"DIRECTION_FILTERED_UP:{field_path}")
        return None, reasons
    if policy.direction == "up" and delta < 0:
        reasons.append(f"DIRECTION_FILTERED_DOWN:{field_path}")
        return None, reasons
    if abs(delta) < policy.min_abs_delta_minor_units:
        reasons.append(f"BELOW_ABS_THRESHOLD:{field_path}")
        return None, reasons

    rel_bps: int | None
    if before.minor_units == 0:
        rel_bps = None
        if policy.min_rel_bps > 0:
            reasons.append(f"ZERO_DENOMINATOR_GUARD:{field_path}")
            return None, reasons
    else:
        rel_bps = (abs(delta) * 10_000) // before.minor_units
        if rel_bps < policy.min_rel_bps:
            reasons.append(f"BELOW_REL_THRESHOLD:{field_path}")
            return None, reasons

    if policy.hysteresis_minor_units > 0:
        prior_notified = baseline.last_notified_fields.get(field_path)
        if (
            prior_notified is not None
            and isinstance(prior_notified.value, MoneyValue)
            and abs(after.minor_units - prior_notified.value.minor_units) < policy.hysteresis_minor_units
        ):
            reasons.append(f"HYSTERESIS_SUPPRESSED:{field_path}")
            return None, reasons

    classification = "price_decrease" if delta < 0 else "price_increase"
    return (
        FieldDiff(
            field_path=field_path,
            kind="price",
            classification=classification,
            before=before,
            after=after,
            delta_minor_units=str(delta),
            relative_bps=rel_bps,
            evidence_refs=evidence_refs,
        ),
        reasons,
    )


def _compare_stock(
    field_path: str,
    before: StockValue,
    after: StockValue,
    evidence_refs: tuple[str, ...],
) -> tuple[FieldDiff | None, list[str]]:
    if before.availability == after.availability:
        return None, []
    if before.availability == "unknown" or after.availability == "unknown":
        return None, [f"STOCK_UNKNOWN_NO_TRIGGER:{field_path}"]
    classification = "stock_restocked" if after.availability == "available" else "stock_out"
    return (
        FieldDiff(
            field_path=field_path,
            kind="stock",
            classification=classification,
            before=before,
            after=after,
            evidence_refs=evidence_refs,
        ),
        [],
    )


def _compare_validity(
    field_path: str,
    before: ValidityPeriodValue,
    after: ValidityPeriodValue,
    evidence_refs: tuple[str, ...],
) -> tuple[FieldDiff | None, list[str]]:
    if (
        before.valid_from == after.valid_from
        and before.valid_until == after.valid_until
        and before.label == after.label
    ):
        return None, []
    if before.valid_until is not None and after.valid_until is None:
        return None, [f"VALIDITY_END_AMBIGUOUS:{field_path}"]
    return (
        FieldDiff(
            field_path=field_path,
            kind="validity_period",
            classification="period_change",
            before=before,
            after=after,
            evidence_refs=evidence_refs,
        ),
        [],
    )


def _compare_article(
    field_path: str,
    before: ArticleValue,
    after: ArticleValue,
    evidence_refs: tuple[str, ...],
) -> tuple[FieldDiff | None, list[str]]:
    if before.content_digest == after.content_digest and before.identifier == after.identifier:
        return None, []
    classification = "identifier_change" if before.identifier != after.identifier else "article_change"
    return (
        FieldDiff(
            field_path=field_path,
            kind="article",
            classification=classification,
            before=before,
            after=after,
            evidence_refs=evidence_refs,
        ),
        [],
    )


def _compare_attributes(
    field_path: str,
    before: StructuredAttributesValue,
    after: StructuredAttributesValue,
    evidence_refs: tuple[str, ...],
) -> tuple[FieldDiff | None, list[str]]:
    if before.attributes == after.attributes:
        return None, []
    return (
        FieldDiff(
            field_path=field_path,
            kind="attributes",
            classification="attributes_change",
            before=before,
            after=after,
            evidence_refs=evidence_refs,
        ),
        [],
    )


def evaluate_change(
    snapshot: ChangeSnapshot,
    baseline: ChangeBaseline | None,
    policy: ChangePolicy,
    *,
    now: datetime,
    decision_id: str,
    watch_active: bool = True,
    watch_definition_revision: int | None = None,
    owner_active: bool = True,
    current_restore_incarnation: int | None = None,
    rebaseline: bool = False,
) -> ChangeDecision:
    """Pure deterministic semantic diff evaluation."""
    now_utc = ensure_utc(now, field_name="now")

    # 1. Schema major check (fail closed)
    major = snapshot.schema_version.split(".", 1)[0]
    if major != "1":
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="extraction_failed",
            should_notify=False,
            reason_codes=(f"UNSUPPORTED_SCHEMA_MAJOR:{major}",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )

    # 2. Authority / Watch / Revision / Restore incarnation fencing
    if not owner_active:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="blocked",
            should_notify=False,
            reason_codes=("OWNER_REVOKED",),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )
    if not watch_active:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="blocked",
            should_notify=False,
            reason_codes=("WATCH_INACTIVE",),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )
    if watch_definition_revision is not None and snapshot.watch_definition_revision != watch_definition_revision:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="blocked",
            should_notify=False,
            reason_codes=("STALE_DEFINITION_REVISION",),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )
    if current_restore_incarnation is not None and snapshot.restore_incarnation != current_restore_incarnation:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="blocked",
            should_notify=False,
            reason_codes=("RESTORE_INCARNATION_MISMATCH",),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )

    # 3. Series scope check (never compare across mismatched series)
    if baseline is not None and not rebaseline and baseline.series_digest != snapshot.series_key.digest():
        dims = baseline.series_key.scope_mismatch_dimensions(snapshot.series_key)
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="scope_mismatch",
            should_notify=False,
            reason_codes=("SERIES_SCOPE_MISMATCH", *(f"MISMATCH:{d}" for d in dims)),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )

    # 4. Snapshot outcome status gating (never convert failure/304 into 0)
    if snapshot.status == "unavailable":
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="unavailable",
            should_notify=False,
            reason_codes=("FETCH_UNAVAILABLE",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )
    if snapshot.status == "unauthorized":
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="unauthorized",
            should_notify=False,
            reason_codes=("FETCH_UNAUTHORIZED",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )
    if snapshot.status == "extraction_failed":
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="extraction_failed",
            should_notify=False,
            reason_codes=("EXTRACTION_FAILED",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )
    if snapshot.status == "stale":
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="stale",
            should_notify=False,
            reason_codes=("SNAPSHOT_STALE",),
            freshness_status="stale",
            evaluated_at=now_utc,
        )
    if snapshot.status == "not_modified":
        if (
            baseline is not None
            and not rebaseline
            and snapshot.etag_hash
            and baseline.etag_hash
            and snapshot.etag_hash == baseline.etag_hash
        ):
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="unchanged",
                should_notify=False,
                reason_codes=("HTTP_304_NOT_MODIFIED",),
                freshness_status="not_modified",
                evaluated_at=now_utc,
                baseline_updated=False,
                new_baseline_version=baseline.version,
            )
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="unknown",
            should_notify=False,
            reason_codes=("UNVERIFIED_304",),
            freshness_status="unverified",
            evaluated_at=now_utc,
        )

    # 5. Freshness & future clock skew gating for status == "ok"
    if (
        snapshot.source_at is not None
        and (snapshot.source_at - now_utc).total_seconds() > snapshot.clock_skew_tolerance_seconds
    ):
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="stale",
            should_notify=False,
            reason_codes=("FUTURE_SOURCE_AT",),
            freshness_status="stale",
            evaluated_at=now_utc,
        )
    for f in snapshot.fields:
        if (
            isinstance(f.value, ArticleValue)
            and f.value.published_at is not None
            and (f.value.published_at - now_utc).total_seconds() > snapshot.clock_skew_tolerance_seconds
        ):
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="stale",
                should_notify=False,
                reason_codes=("FUTURE_SOURCE_AT",),
                freshness_status="stale",
                evaluated_at=now_utc,
            )
    max_age = min(snapshot.max_freshness_seconds, policy.max_freshness_seconds)
    if (now_utc - snapshot.retrieved_at).total_seconds() > max_age:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="stale",
            should_notify=False,
            reason_codes=("STALE_RETRIEVED_AT",),
            freshness_status="stale",
            evaluated_at=now_utc,
        )
    if snapshot.observed_at is None:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="extraction_failed",
            should_notify=False,
            reason_codes=("MISSING_OBSERVED_AT",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )
    if (now_utc - snapshot.observed_at).total_seconds() > max_age:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="stale",
            should_notify=False,
            reason_codes=("STALE_OBSERVED_AT",),
            freshness_status="stale",
            evaluated_at=now_utc,
        )

    # 6. Field validation, duplicate path guard, currency series agreement
    valid_fields: dict[str, FieldObservation] = {}
    seen_paths: set[str] = set()
    for f in snapshot.fields:
        if f.field_path in seen_paths:
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="extraction_failed",
                should_notify=False,
                reason_codes=(f"DUPLICATE_FIELD_PATH:{f.field_path}",),
                freshness_status="failed",
                evaluated_at=now_utc,
            )
        seen_paths.add(f.field_path)
        if f.status != "valid" or f.confidence == "unknown":
            continue
        if isinstance(f.value, MoneyValue):
            if snapshot.series_key.currency not in ("NONE", f.value.currency):
                return _make_decision(
                    decision_id=decision_id,
                    snapshot=snapshot,
                    baseline=baseline,
                    outcome="extraction_failed",
                    should_notify=False,
                    reason_codes=(f"CURRENCY_SERIES_MISMATCH:{f.field_path}",),
                    freshness_status="failed",
                    evaluated_at=now_utc,
                )
            if f.value.tax_mode == "unknown":
                continue
        valid_fields[f.field_path] = f

    if not valid_fields:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="extraction_failed",
            should_notify=False,
            reason_codes=("NO_VALID_FIELDS",),
            freshness_status="failed",
            evaluated_at=now_utc,
        )

    # 7. Seed first baseline or explicit rebaseline (NEVER emits notification!)
    if baseline is None or rebaseline:
        next_ver = 1 if baseline is None else baseline.version + 1
        seeded = ChangeBaseline(
            tenant_id=snapshot.series_key.tenant_id,
            owner_user_id=snapshot.series_key.owner_user_id,
            watch_id=snapshot.watch_id,
            series_digest=snapshot.series_key.digest(),
            series_key=snapshot.series_key,
            watch_definition_revision=snapshot.watch_definition_revision,
            version=next_ver,
            snapshot_id=snapshot.snapshot_id,
            observation_id=snapshot.observation_id,
            source_at=snapshot.source_at,
            observed_at=snapshot.observed_at,
            retrieved_at=snapshot.retrieved_at,
            etag_hash=snapshot.etag_hash,
            evidence_ref=snapshot.evidence_ref,
            fields=valid_fields,
            last_notified_at=baseline.last_notified_at if baseline else None,
            last_notified_fields={},
            pending_debounce_count=0,
            pending_debounce_digest=None,
            rebaselined_from_version=baseline.version if (baseline and rebaseline) else None,
            restore_incarnation=snapshot.restore_incarnation,
        )
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="seed",
            should_notify=False,
            reason_codes=("EXPLICIT_REBASELINE" if rebaseline else "BASELINE_SEEDED",),
            freshness_status="fresh",
            evaluated_at=now_utc,
            baseline_updated=True,
            new_baseline_version=next_ver,
            next_baseline=seeded,
        )

    # 8. Out-of-order check (ignore older source_at or older observed_at)
    if snapshot.source_at is not None and baseline.source_at is not None and snapshot.source_at < baseline.source_at:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="out_of_order",
            should_notify=False,
            reason_codes=("OUT_OF_ORDER_SOURCE_AT",),
            freshness_status="fresh",
            evaluated_at=now_utc,
        )
    if snapshot.observed_at < baseline.observed_at:
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="out_of_order",
            should_notify=False,
            reason_codes=("OUT_OF_ORDER_OBSERVED_AT",),
            freshness_status="fresh",
            evaluated_at=now_utc,
        )

    # 9. Deterministic typed field-by-field diff
    diffs: list[FieldDiff] = []
    reasons: list[str] = []
    ev_refs = tuple(r for r in (baseline.evidence_ref, snapshot.evidence_ref) if r)
    for path in sorted(valid_fields):
        after_obs = valid_fields[path]
        if after_obs.kind not in policy.enabled_kinds:
            continue
        before_obs = baseline.fields.get(path)
        if before_obs is None or before_obs.kind != after_obs.kind:
            continue
        diff: FieldDiff | None = None
        field_reasons: list[str] = []
        if isinstance(before_obs.value, MoneyValue) and isinstance(after_obs.value, MoneyValue):
            diff, field_reasons = _compare_price(path, before_obs.value, after_obs.value, policy, baseline, ev_refs)
        elif isinstance(before_obs.value, StockValue) and isinstance(after_obs.value, StockValue):
            diff, field_reasons = _compare_stock(path, before_obs.value, after_obs.value, ev_refs)
        elif isinstance(before_obs.value, ValidityPeriodValue) and isinstance(after_obs.value, ValidityPeriodValue):
            diff, field_reasons = _compare_validity(path, before_obs.value, after_obs.value, ev_refs)
        elif isinstance(before_obs.value, ArticleValue) and isinstance(after_obs.value, ArticleValue):
            diff, field_reasons = _compare_article(path, before_obs.value, after_obs.value, ev_refs)
        elif isinstance(before_obs.value, StructuredAttributesValue) and isinstance(
            after_obs.value, StructuredAttributesValue
        ):
            diff, field_reasons = _compare_attributes(path, before_obs.value, after_obs.value, ev_refs)
        elif (
            isinstance(before_obs.value, str)
            and isinstance(after_obs.value, str)
            and before_obs.value != after_obs.value
        ):
            diff = FieldDiff(
                field_path=path,
                kind="identifier",
                classification="identifier_change",
                before=before_obs.value,
                after=after_obs.value,
                evidence_refs=ev_refs,
            )
        reasons.extend(field_reasons)
        if diff is not None:
            diffs.append(diff)

    if snapshot.noise_fields:
        reasons.append("NOISE_SUPPRESSED")

    # 10. No semantic change -> advance accepted sample (reset debounce)
    if not diffs:
        baseline_has_enabled = any(obs.kind in policy.enabled_kinds for obs in baseline.fields.values())
        snapshot_has_enabled = any(obs.kind in policy.enabled_kinds for obs in valid_fields.values())
        if baseline_has_enabled and not snapshot_has_enabled:
            if "MISSING_ENABLED_FIELDS" not in reasons:
                reasons.append("MISSING_ENABLED_FIELDS")
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="unchanged",
                should_notify=False,
                reason_codes=tuple(reasons),
                freshness_status="fresh",
                evaluated_at=now_utc,
                baseline_updated=False,
            )
        if not reasons:
            reasons.append("NO_SEMANTIC_CHANGE")
        merged_fields = {
            **{k: v for k, v in baseline.fields.items() if v.kind in policy.enabled_kinds},
            **valid_fields,
        }
        next_ver = baseline.version + 1
        updated = ChangeBaseline(
            tenant_id=baseline.tenant_id,
            owner_user_id=baseline.owner_user_id,
            watch_id=baseline.watch_id,
            series_digest=baseline.series_digest,
            series_key=baseline.series_key,
            watch_definition_revision=snapshot.watch_definition_revision,
            version=next_ver,
            snapshot_id=snapshot.snapshot_id,
            observation_id=snapshot.observation_id,
            source_at=snapshot.source_at or baseline.source_at,
            observed_at=snapshot.observed_at,
            retrieved_at=snapshot.retrieved_at,
            etag_hash=snapshot.etag_hash or baseline.etag_hash,
            evidence_ref=snapshot.evidence_ref or baseline.evidence_ref,
            fields=merged_fields,
            last_notified_at=baseline.last_notified_at,
            last_notified_fields=baseline.last_notified_fields,
            pending_debounce_count=0,
            pending_debounce_digest=None,
            rebaselined_from_version=baseline.rebaselined_from_version,
            restore_incarnation=snapshot.restore_incarnation,
        )
        return _make_decision(
            decision_id=decision_id,
            snapshot=snapshot,
            baseline=baseline,
            outcome="unchanged",
            should_notify=False,
            reason_codes=tuple(reasons),
            freshness_status="fresh",
            evaluated_at=now_utc,
            baseline_updated=True,
            new_baseline_version=next_ver,
            next_baseline=updated,
        )

    # 11. Debounce gating (keep baseline.fields at pre-change values until debounce confirms)
    diff_digest = _sha256_json([d.to_wire() for d in diffs])
    if policy.debounce_count > 1:
        count = baseline.pending_debounce_count + 1 if baseline.pending_debounce_digest == diff_digest else 1
        if count < policy.debounce_count:
            next_ver = baseline.version + 1
            debouncing = ChangeBaseline(
                tenant_id=baseline.tenant_id,
                owner_user_id=baseline.owner_user_id,
                watch_id=baseline.watch_id,
                series_digest=baseline.series_digest,
                series_key=baseline.series_key,
                watch_definition_revision=snapshot.watch_definition_revision,
                version=next_ver,
                snapshot_id=baseline.snapshot_id,
                observation_id=baseline.observation_id,
                source_at=baseline.source_at,
                observed_at=snapshot.observed_at,
                retrieved_at=snapshot.retrieved_at,
                etag_hash=baseline.etag_hash,
                evidence_ref=baseline.evidence_ref,
                fields=baseline.fields,
                last_notified_at=baseline.last_notified_at,
                last_notified_fields=baseline.last_notified_fields,
                pending_debounce_count=count,
                pending_debounce_digest=diff_digest,
                rebaselined_from_version=baseline.rebaselined_from_version,
                restore_incarnation=snapshot.restore_incarnation,
            )
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="suppressed",
                should_notify=False,
                changed_fields=tuple(diffs),
                reason_codes=(*reasons, f"DEBOUNCE_PENDING:{count}/{policy.debounce_count}"),
                freshness_status="fresh",
                evaluated_at=now_utc,
                baseline_updated=True,
                new_baseline_version=next_ver,
                next_baseline=debouncing,
            )

    # 12. Cooldown gating
    if policy.cooldown_seconds > 0 and baseline.last_notified_at is not None:
        elapsed = (now_utc - baseline.last_notified_at).total_seconds()
        if elapsed < policy.cooldown_seconds:
            next_ver = baseline.version + 1
            cooled = ChangeBaseline(
                tenant_id=baseline.tenant_id,
                owner_user_id=baseline.owner_user_id,
                watch_id=baseline.watch_id,
                series_digest=baseline.series_digest,
                series_key=baseline.series_key,
                watch_definition_revision=snapshot.watch_definition_revision,
                version=next_ver,
                snapshot_id=snapshot.snapshot_id,
                observation_id=snapshot.observation_id,
                source_at=snapshot.source_at or baseline.source_at,
                observed_at=snapshot.observed_at,
                retrieved_at=snapshot.retrieved_at,
                etag_hash=snapshot.etag_hash,
                evidence_ref=snapshot.evidence_ref,
                fields=valid_fields,
                last_notified_at=baseline.last_notified_at,
                last_notified_fields=baseline.last_notified_fields,
                pending_debounce_count=0,
                pending_debounce_digest=None,
                rebaselined_from_version=baseline.rebaselined_from_version,
                restore_incarnation=snapshot.restore_incarnation,
            )
            return _make_decision(
                decision_id=decision_id,
                snapshot=snapshot,
                baseline=baseline,
                outcome="suppressed",
                should_notify=False,
                changed_fields=tuple(diffs),
                reason_codes=(*reasons, "COOLDOWN_ACTIVE"),
                freshness_status="fresh",
                evaluated_at=now_utc,
                baseline_updated=True,
                new_baseline_version=next_ver,
                next_baseline=cooled,
            )

    # 13. Meaningful change confirmed!
    next_ver = baseline.version + 1
    notified_fields = {d.field_path: valid_fields[d.field_path] for d in diffs if d.field_path in valid_fields}
    updated = ChangeBaseline(
        tenant_id=baseline.tenant_id,
        owner_user_id=baseline.owner_user_id,
        watch_id=baseline.watch_id,
        series_digest=baseline.series_digest,
        series_key=baseline.series_key,
        watch_definition_revision=snapshot.watch_definition_revision,
        version=next_ver,
        snapshot_id=snapshot.snapshot_id,
        observation_id=snapshot.observation_id,
        source_at=snapshot.source_at or baseline.source_at,
        observed_at=snapshot.observed_at,
        retrieved_at=snapshot.retrieved_at,
        etag_hash=snapshot.etag_hash,
        evidence_ref=snapshot.evidence_ref,
        fields=valid_fields,
        last_notified_at=now_utc,
        last_notified_fields=notified_fields,
        pending_debounce_count=0,
        pending_debounce_digest=None,
        rebaselined_from_version=baseline.rebaselined_from_version,
        restore_incarnation=snapshot.restore_incarnation,
    )
    sem_key = f"chg:{snapshot.watch_id}:r{snapshot.watch_definition_revision}:{snapshot.series_key.digest()[:16]}:{snapshot.observation_id}"
    return _make_decision(
        decision_id=decision_id,
        snapshot=snapshot,
        baseline=baseline,
        outcome="changed",
        should_notify=True,
        changed_fields=tuple(diffs),
        reason_codes=tuple([*reasons, *(d.classification.upper() for d in diffs)]),
        freshness_status="fresh",
        evaluated_at=now_utc,
        baseline_updated=True,
        new_baseline_version=next_ver,
        semantic_event_key=sem_key,
        next_baseline=updated,
    )
