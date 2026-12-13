"""Keepa API v2 Connector Provider, Validators, Token Accounting & Normalizer (CAMP-F).

Grounded in official Keepa API documentation (https://keepa.com/api-docs/, verified 2026-12-13):
- Base origin: ``https://api.keepa.com``
- Auth: ``?key=<api_key>`` query parameter injected strictly inside Credential Broker / Transport
  at egress send time (NEVER placed in logs, persisted URLs, exceptions, or raw evidence).
- Zero-fabrication invariants:
  - Keepa sentinel values ``-1`` (out of stock / unavailable) and ``-2`` (unknown / no data)
    ALWAYS map to ``None`` (missing), NEVER ``0`` JPY / ``0`` minor units.
  - Distinct ``obtainedAt`` (fetch time) vs ``effectiveAt`` / ``lastUpdateAt`` (Keepa data time).
  - Historical tracker stats are NEVER presented as guaranteed live buyable prices.
  - Tax-included, shipping, coupon, and loyalty points are populated ONLY when explicitly present
    in the Keepa payload; otherwise explicitly ``"unknown"`` (never assumed ``0`` or free).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .contracts import (
    ComplianceSpec,
    ConnectorError,
    ConnectorManifest,
    ConnectorOperationSpec,
    NormalizedObservation,
    RateLimitSpec,
    redact_connector_text,
    redact_url_secrets,
)
from .dispatcher import ConnectorEgressTransport, ExtractedPage, HttpTransportResponse

KEEPA_PROVIDER_ID = "amazon_keepa"
KEEPA_ADAPTER_KIND = "amazon_keepa"
KEEPA_MANIFEST_VERSION = "2.0.0"
KEEPA_ORIGIN = "https://api.keepa.com"

# Keepa time minutes are offset from 2011-01-01T00:00:00Z (Unix 1293840000s = 21564000 minutes).
KEEPA_EPOCH_OFFSET_MINUTES = 21_564_000
_MIN_VALID_KEEPA_MINUTES = 0
# Upper bound ~ year 2100 in Keepa minutes to detect severe timestamp skew / corruption.
_MAX_VALID_KEEPA_MINUTES = 47_000_000

KEEPA_MAX_BATCH_SIZE = 100
KEEPA_MIN_OFFERS = 20
KEEPA_MAX_OFFERS = 100

_ASIN_RE = re.compile(r"^[A-Z0-9]{10}$")
_DIGITS_RE = re.compile(r"^\d+$")
_VALID_GTIN_LENGTHS = frozenset({8, 12, 13, 14})
_KEEPA_KEY_PARAM_RE = re.compile(r"(?i)([?&](?:key|apikey|api_key)=)[^&\s#]+")


@dataclass(frozen=True, slots=True)
class KeepaDomainSpec:
    """Official Keepa marketplace domain specification."""

    domain_id: int
    host: str
    currency: str
    minor_unit_scale: int
    locale: str


KEEPA_DOMAIN_SPECS: dict[int, KeepaDomainSpec] = {
    1: KeepaDomainSpec(1, "amazon.com", "USD", 100, "en-US"),
    2: KeepaDomainSpec(2, "amazon.co.uk", "GBP", 100, "en-GB"),
    3: KeepaDomainSpec(3, "amazon.de", "EUR", 100, "de-DE"),
    4: KeepaDomainSpec(4, "amazon.fr", "EUR", 100, "fr-FR"),
    5: KeepaDomainSpec(5, "amazon.co.jp", "JPY", 1, "ja-JP"),
    6: KeepaDomainSpec(6, "amazon.ca", "CAD", 100, "en-CA"),
    8: KeepaDomainSpec(8, "amazon.it", "EUR", 100, "it-IT"),
    9: KeepaDomainSpec(9, "amazon.es", "EUR", 100, "es-ES"),
    10: KeepaDomainSpec(10, "amazon.in", "INR", 100, "en-IN"),
    11: KeepaDomainSpec(11, "amazon.com.mx", "MXN", 100, "es-MX"),
}

KEEPA_DOMAINS: dict[int, str] = {did: spec.host for did, spec in KEEPA_DOMAIN_SPECS.items()}

# Keepa CSV series index -> (logical_name, tuple_stride, value_kind)
# Stride 2: [keepa_minutes, value]
# Stride 3: [keepa_minutes, price, shipping]
KEEPA_CSV_SERIES_SPEC: dict[int, tuple[str, int, str]] = {
    0: ("amazon", 2, "price"),
    1: ("new", 2, "price"),
    2: ("used", 2, "price"),
    3: ("sales_rank", 2, "rank"),
    7: ("new_fbm", 3, "price_shipping"),
    9: ("warehouse", 2, "price"),
    10: ("new_fba", 2, "price"),
    16: ("rating", 2, "rating_x10"),
    17: ("review_count", 2, "count"),
    18: ("buybox", 3, "price_shipping"),
}


@dataclass(frozen=True, slots=True)
class KeepaTokenSettlement:
    """Actual token consumption and refill telemetry returned by Keepa responses."""

    tokens_consumed: int | None
    tokens_left: int | None
    refill_in_ms: int | None
    refill_in_s: float | None
    refill_rate: int | None
    timestamp_ms: int | None
    timestamp_iso: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tokensConsumed": self.tokens_consumed,
            "tokensLeft": self.tokens_left,
            "refillIn": self.refill_in_ms,
            "refillInSeconds": self.refill_in_s,
            "refillRate": self.refill_rate,
            "timestamp": self.timestamp_ms,
            "timestampIso": self.timestamp_iso,
        }


def redact_keepa_url(url: str) -> str:
    """Redact Keepa ``?key=`` and any other secret query parameters from a URL.

    Safe to call on full URLs, relative paths with query strings, or malformed strings.
    """
    if not isinstance(url, str) or not url:
        return ""
    scrubbed = _KEEPA_KEY_PARAM_RE.sub(r"\1***", url)
    parts = urlsplit(scrubbed)
    if parts.scheme and parts.hostname:
        return redact_url_secrets(scrubbed)
    if parts.query:
        redacted_q = [
            (k, "***" if k.lower() in {"key", "apikey", "api_key", "token", "secret"} else v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
        ]
        return redact_connector_text(urlunsplit(("", "", parts.path, urlencode(redacted_q), "")))
    return redact_connector_text(scrubbed)


def inject_keepa_query_key(target_url: str, api_key: str) -> str:
    """Inject Keepa ``?key=<api_key>`` strictly at transport egress time.

    The returned URL MUST NEVER be logged, stored in EvidenceRef, or embedded in exceptions.
    """
    if not isinstance(api_key, str) or not api_key.strip():
        raise ConnectorError("KEEPA_API_KEY_MISSING", "Keepa API key is required for egress", http_status=401)
    parts = urlsplit(target_url)
    if not parts.scheme or not parts.hostname:
        raise ConnectorError("INVALID_TARGET_URL", "invalid Keepa target URL", http_status=400)
    existing = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k.lower() != "key"]
    existing.append(("key", api_key.strip()))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(existing), ""))


class KeepaQueryAuthTransport:
    """Transport wrapper that injects Keepa ``?key=<api_key>`` strictly at egress send time.

    The caller / dispatcher keeps ``target_url`` free of secrets so logs, EvidenceRef, and
    error messages never receive the raw Keepa API key.
    """

    def __init__(
        self,
        inner: ConnectorEgressTransport,
        *,
        api_key_header_name: str = "x-api-key",
    ) -> None:
        self._inner = inner
        self._api_key_header_name = api_key_header_name.lower()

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
        clean_headers: dict[str, str] = {}
        api_key: str | None = None
        for k, v in headers.items():
            kl = k.lower()
            if kl == self._api_key_header_name or (kl == "authorization" and v.lower().startswith("bearer ")):
                if kl == self._api_key_header_name:
                    api_key = v.strip()
                elif api_key is None:
                    api_key = v.split(" ", 1)[1].strip()
                continue
            clean_headers[k] = v

        outbound_url = inject_keepa_query_key(target_url, api_key) if api_key else target_url
        try:
            return await self._inner.send(
                method=method,
                target_url=outbound_url,
                host_header=host_header,
                headers=clean_headers,
                body=body,
                timeout_s=timeout_s,
                max_response_bytes=max_response_bytes,
                permit=permit,
                expected_origin=expected_origin,
                allow_insecure_for_tests=allow_insecure_for_tests,
            )
        except ConnectorError as exc:
            # Defense-in-depth: scrub any URL/key from propagated errors.
            raise ConnectorError(
                exc.code,
                redact_keepa_url(exc.detail),
                http_status=exc.http_status,
                retryable=exc.retryable,
                post_send=exc.post_send,
            ) from None


def validate_keepa_domain(domain: Any) -> KeepaDomainSpec:
    """Validate Keepa marketplace domain integer and return its domain specification."""
    if isinstance(domain, bool) or not isinstance(domain, int):
        raise ConnectorError(
            "KEEPA_UNSUPPORTED_DOMAIN", "domain must be a supported integer domain ID", http_status=422
        )
    spec = KEEPA_DOMAIN_SPECS.get(domain)
    if spec is None:
        raise ConnectorError(
            "KEEPA_UNSUPPORTED_DOMAIN",
            f"unsupported Keepa domain {domain}; allowed domains: {sorted(KEEPA_DOMAINS)}",
            http_status=422,
        )
    return spec


def _gs1_check_digit_valid(code: str) -> bool:
    """Verify standard GS1 / EAN-8 / UPC-12 / JAN-13 / GTIN-14 check digit."""
    if not _DIGITS_RE.fullmatch(code) or len(code) not in _VALID_GTIN_LENGTHS:
        return False
    digits = [int(ch) for ch in code]
    check = digits[-1]
    body = digits[:-1]
    total = 0
    # Weight 3, 1, 3, 1... from rightmost digit of body
    for idx, digit in enumerate(reversed(body)):
        total += digit * (3 if idx % 2 == 0 else 1)
    expected = (10 - (total % 10)) % 10
    return check == expected


def validate_asin(value: Any) -> str:
    """Strictly validate a single 10-character Amazon ASIN.

    Rejects JAN/EAN/UPC/GTIN codes (8/12/13/14 digits), lowercase garbage, whitespace,
    and malformed strings so identifiers are never silently coerced.
    """
    if not isinstance(value, str):
        raise ConnectorError("KEEPA_INVALID_ASIN", "ASIN must be a 10-character uppercase string", http_status=422)
    raw = value.strip()
    if raw != value:
        raise ConnectorError("KEEPA_INVALID_ASIN", "ASIN must not contain leading/trailing whitespace", http_status=422)
    if _DIGITS_RE.fullmatch(raw) and len(raw) in _VALID_GTIN_LENGTHS:
        raise ConnectorError(
            "KEEPA_IDENTIFIER_MISMATCH",
            "GTIN/JAN/EAN/UPC code passed as ASIN; use the 'code' parameter instead",
            http_status=422,
        )
    if not _ASIN_RE.fullmatch(raw):
        raise ConnectorError(
            "KEEPA_INVALID_ASIN",
            "ASIN must match ^[A-Z0-9]{10}$ (10 uppercase alphanumeric characters)",
            http_status=422,
        )
    return raw


def validate_jan_gtin(value: Any) -> str:
    """Strictly validate a JAN/EAN/UPC/GTIN numeric barcode with GS1 check-digit verification.

    Rejects ASINs and malformed barcodes.
    """
    if not isinstance(value, str):
        raise ConnectorError("KEEPA_INVALID_GTIN", "GTIN/JAN/EAN/UPC must be a numeric string", http_status=422)
    raw = value.strip()
    if raw != value:
        raise ConnectorError("KEEPA_INVALID_GTIN", "GTIN must not contain leading/trailing whitespace", http_status=422)
    if _ASIN_RE.fullmatch(raw) and not _DIGITS_RE.fullmatch(raw):
        raise ConnectorError(
            "KEEPA_IDENTIFIER_MISMATCH",
            "ASIN passed as GTIN/JAN/EAN/UPC code; use the 'asin' parameter instead",
            http_status=422,
        )
    if not _DIGITS_RE.fullmatch(raw) or len(raw) not in _VALID_GTIN_LENGTHS:
        raise ConnectorError(
            "KEEPA_INVALID_GTIN",
            "GTIN/JAN/EAN/UPC must be 8, 12, 13, or 14 digits",
            http_status=422,
        )
    if not _gs1_check_digit_valid(raw):
        raise ConnectorError(
            "KEEPA_INVALID_GTIN_CHECKSUM",
            "GTIN/JAN/EAN/UPC failed GS1 check-digit validation",
            http_status=422,
        )
    return raw


def _split_identifier_batch(raw: Any, *, field_name: str) -> list[str]:
    if isinstance(raw, str):
        parts = raw.split(",")
    elif isinstance(raw, list):
        if not all(isinstance(x, str) for x in raw):
            raise ConnectorError("KEEPA_INVALID_INPUT", f"{field_name} list items must be strings", http_status=422)
        parts = list(raw)
    else:
        raise ConnectorError(
            "KEEPA_INVALID_INPUT", f"{field_name} must be a string or list of strings", http_status=422
        )
    if not parts or any(not p for p in parts):
        raise ConnectorError("KEEPA_INVALID_INPUT", f"{field_name} contains empty identifier", http_status=422)
    if len(parts) > KEEPA_MAX_BATCH_SIZE:
        raise ConnectorError(
            "KEEPA_BATCH_LIMIT_EXCEEDED",
            f"{field_name} exceeds Keepa max batch size of {KEEPA_MAX_BATCH_SIZE}",
            http_status=422,
        )
    return parts


def estimate_keepa_token_ceiling(operation_id: str, arguments: Mapping[str, Any]) -> int:
    """Compute pre-reservation upper-bound token cost for a Keepa operation.

    Fail-closed on unknown operations or malformed cost-bearing parameters:
    - ``get_token_status``: 0 tokens.
    - ``get_product``: ``count * (1 + offers_cost + buybox_cost + rating_cost)`` where
      ``offers_cost = 6 * ceil(offers / 10)`` if ``offers`` is requested,
      ``buybox_cost = 2`` if ``buybox`` is truthy,
      ``rating_cost = 1`` if ``rating`` is truthy.
    - ``search_products``: 10 tokens per product search page.
    - ``find_products``: ``10 + ceil(perPage / 100)`` tokens.
    """
    if operation_id == "get_token_status":
        return 0

    if operation_id == "get_product":
        has_asin = arguments.get("asin") is not None
        has_code = arguments.get("code") is not None
        if has_asin == has_code:
            raise ConnectorError(
                "KEEPA_INVALID_INPUT",
                "get_product requires exactly one of 'asin' or 'code'",
                http_status=422,
            )
        items = _split_identifier_batch(
            arguments["asin"] if has_asin else arguments["code"], field_name="asin" if has_asin else "code"
        )
        count = len(items)
        base_per_item = 1

        offers_raw = arguments.get("offers")
        offers_cost = 0
        if offers_raw is not None:
            if (
                isinstance(offers_raw, bool)
                or not isinstance(offers_raw, int)
                or not (KEEPA_MIN_OFFERS <= offers_raw <= KEEPA_MAX_OFFERS)
            ):
                raise ConnectorError(
                    "KEEPA_INVALID_INPUT",
                    f"offers must be an integer between {KEEPA_MIN_OFFERS} and {KEEPA_MAX_OFFERS}",
                    http_status=422,
                )
            offers_cost = 6 * math.ceil(offers_raw / 10)

        buybox_cost = 2 if bool(arguments.get("buybox")) else 0
        rating_cost = 1 if bool(arguments.get("rating")) else 0
        return count * (base_per_item + offers_cost + buybox_cost + rating_cost)

    if operation_id == "search_products":
        term = arguments.get("term")
        if not isinstance(term, str) or not term.strip():
            raise ConnectorError("KEEPA_INVALID_INPUT", "search_products requires non-empty term", http_status=422)
        return 10

    if operation_id == "find_products":
        selection = arguments.get("selection")
        if not isinstance(selection, Mapping) or not selection:
            raise ConnectorError(
                "KEEPA_INVALID_INPUT", "find_products requires non-empty selection object", http_status=422
            )
        per_page_raw = selection.get("perPage", 50)
        if isinstance(per_page_raw, bool) or not isinstance(per_page_raw, int) or not (1 <= per_page_raw <= 10_000):
            raise ConnectorError(
                "KEEPA_INVALID_INPUT", "selection.perPage must be an integer in [1, 10000]", http_status=422
            )
        return 10 + math.ceil(per_page_raw / 100)

    raise ConnectorError("KEEPA_UNKNOWN_OPERATION", f"unknown Keepa operation: {operation_id!r}", http_status=422)


def _ms_epoch_to_iso(ms_val: Any) -> str | None:
    if isinstance(ms_val, bool) or not isinstance(ms_val, (int, float)):
        return None
    if ms_val <= 0 or ms_val > 4_102_444_800_000:  # > 2100-01-01
        return None
    return datetime.fromtimestamp(float(ms_val) / 1000.0, tz=UTC).isoformat().replace("+00:00", "Z")


def extract_keepa_token_settlement(payload: Any) -> KeepaTokenSettlement:
    """Extract Keepa token settlement telemetry from any Keepa JSON response payload."""
    if not isinstance(payload, Mapping):
        return KeepaTokenSettlement(None, None, None, None, None, None, None)

    def _opt_int(key: str) -> int | None:
        v = payload.get(key)
        if isinstance(v, bool) or not isinstance(v, int):
            return None
        return v

    tokens_consumed = _opt_int("tokensConsumed")
    tokens_left = _opt_int("tokensLeft")
    refill_in_ms = _opt_int("refillIn")
    refill_in_s = round(max(0, refill_in_ms) / 1000.0, 3) if refill_in_ms is not None else None
    refill_rate = _opt_int("refillRate")
    timestamp_ms = _opt_int("timestamp")
    timestamp_iso = _ms_epoch_to_iso(timestamp_ms)
    return KeepaTokenSettlement(
        tokens_consumed=tokens_consumed,
        tokens_left=tokens_left,
        refill_in_ms=refill_in_ms,
        refill_in_s=refill_in_s,
        refill_rate=refill_rate,
        timestamp_ms=timestamp_ms,
        timestamp_iso=timestamp_iso,
    )


def extract_keepa_retry_after_s(
    payload: Any,
    headers: Mapping[str, str] | None = None,
    *,
    cap_s: float = 120.0,
) -> float | None:
    """Extract bounded retry delay in seconds from Keepa 429 body ``refillIn`` (ms) or ``Retry-After``."""
    settlement = extract_keepa_token_settlement(payload)
    if settlement.refill_in_s is not None:
        return min(max(0.0, settlement.refill_in_s), cap_s)
    if headers:
        for k, v in headers.items():
            if k.lower() == "retry-after":
                try:
                    val = float(v.strip())
                    if val >= 0 and not math.isnan(val) and not math.isinf(val):
                        return min(val, cap_s)
                except ValueError:
                    return None
    return None


def keepa_minutes_to_iso(keepa_minutes: Any) -> str | None:
    """Convert Keepa time minutes (since 2011-01-01T00:00:00Z) to UTC ISO-8601 string.

    Returns ``None`` for negative sentinels (-1, -2), non-integers, or skewed timestamps.
    """
    if isinstance(keepa_minutes, bool) or not isinstance(keepa_minutes, int):
        return None
    if keepa_minutes < _MIN_VALID_KEEPA_MINUTES or keepa_minutes > _MAX_VALID_KEEPA_MINUTES:
        return None
    unix_seconds = (keepa_minutes + KEEPA_EPOCH_OFFSET_MINUTES) * 60
    return datetime.fromtimestamp(unix_seconds, tz=UTC).isoformat().replace("+00:00", "Z")


def _normalize_price_value(raw: Any, spec: KeepaDomainSpec) -> tuple[int | None, int | float | None]:
    """Convert Keepa integer price (or sentinel -1/-2) into ``(minor, major)``.

    Negative sentinels ALWAYS return ``(None, None)`` — NEVER ``0``.
    """
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None, None
    if raw < 0:
        return None, None
    if spec.minor_unit_scale == 1:
        return raw, raw
    return raw, round(raw / spec.minor_unit_scale, 2)


def _normalize_nonneg_int(raw: Any) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    if raw < 0:
        return None
    return raw


def _normalize_csv_series(
    raw_series: Any,
    *,
    name: str,
    stride: int,
    value_kind: str,
    spec: KeepaDomainSpec,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[str]]:
    """Parse a single Keepa CSV series array safely.

    Returns ``(points, latest_point, quality_issues)``.
    Malformed arrays never produce fake 0 prices; they emit typed quality issues.
    """
    issues: list[str] = []
    if raw_series is None:
        return [], None, issues
    if not isinstance(raw_series, list):
        return [], None, [f"malformed_csv_not_list:{name}"]
    if len(raw_series) == 0:
        return [], None, issues
    if len(raw_series) % stride != 0:
        return [], None, [f"malformed_csv_length:{name}:len={len(raw_series)}:stride={stride}"]

    points: list[dict[str, Any]] = []
    prev_ts: int | None = None
    for idx in range(0, len(raw_series), stride):
        chunk = raw_series[idx : idx + stride]
        if any(isinstance(x, bool) or not isinstance(x, int) for x in chunk):
            issues.append(f"malformed_csv_non_int:{name}:idx={idx}")
            continue
        kmin = chunk[0]
        iso_ts = keepa_minutes_to_iso(kmin)
        if iso_ts is None:
            issues.append(f"timestamp_skew:{name}:idx={idx}")
            continue
        if prev_ts is not None and kmin < prev_ts:
            issues.append(f"timestamp_non_monotonic:{name}:idx={idx}")
        prev_ts = kmin

        if value_kind == "price":
            minor, major = _normalize_price_value(chunk[1], spec)
            points.append(
                {
                    "effectiveAt": iso_ts,
                    "priceMinor": minor,
                    "price": major,
                    "currency": spec.currency,
                    "available": minor is not None,
                }
            )
        elif value_kind == "price_shipping":
            minor, major = _normalize_price_value(chunk[1], spec)
            ship_minor, ship_major = _normalize_price_value(chunk[2], spec)
            total_minor = (minor + ship_minor) if (minor is not None and ship_minor is not None) else None
            total_major = (
                total_minor
                if (total_minor is not None and spec.minor_unit_scale == 1)
                else (round(total_minor / spec.minor_unit_scale, 2) if total_minor is not None else None)
            )
            points.append(
                {
                    "effectiveAt": iso_ts,
                    "priceMinor": minor,
                    "price": major,
                    "shippingMinor": ship_minor,
                    "shipping": ship_major if ship_major is not None else "unknown",
                    "totalMinor": total_minor,
                    "total": total_major,
                    "currency": spec.currency,
                    "available": minor is not None,
                }
            )
        elif value_kind == "rating_x10":
            raw_val = _normalize_nonneg_int(chunk[1])
            points.append(
                {
                    "effectiveAt": iso_ts,
                    "rating": round(raw_val / 10.0, 1) if raw_val is not None else None,
                }
            )
        elif value_kind in ("rank", "count"):
            raw_val = _normalize_nonneg_int(chunk[1])
            points.append({"effectiveAt": iso_ts, "value": raw_val})

    latest = points[-1] if points else None
    return points, latest, issues


def _normalize_keepa_offers(raw_offers: Any, spec: KeepaDomainSpec) -> list[dict[str, Any]]:
    if not isinstance(raw_offers, list):
        return []
    out: list[dict[str, Any]] = []
    for offer in raw_offers:
        if not isinstance(offer, Mapping):
            continue
        offer_csv = offer.get("offerCSV")
        latest_price_minor: int | None = None
        latest_price: int | float | None = None
        latest_ship_minor: int | None = None
        latest_ship: int | float | str = "unknown"
        offer_effective_at: str | None = None
        if isinstance(offer_csv, list) and len(offer_csv) >= 3 and len(offer_csv) % 3 == 0:
            kmin, raw_p, raw_s = offer_csv[-3], offer_csv[-2], offer_csv[-1]
            offer_effective_at = keepa_minutes_to_iso(kmin)
            latest_price_minor, latest_price = _normalize_price_value(raw_p, spec)
            s_min, s_maj = _normalize_price_value(raw_s, spec)
            latest_ship_minor = s_min
            if s_maj is not None:
                latest_ship = s_maj
        last_seen_at = keepa_minutes_to_iso(offer.get("lastSeen"))
        out.append(
            {
                "offerId": offer.get("offerId"),
                "sellerId": offer.get("sellerId"),
                "condition": offer.get("condition"),
                "conditionComment": offer.get("conditionComment"),
                "isAmazon": offer.get("isAmazon") if isinstance(offer.get("isAmazon"), bool) else "unknown",
                "isFBA": offer.get("isFBA") if isinstance(offer.get("isFBA"), bool) else "unknown",
                "isPrime": offer.get("isPrime") if isinstance(offer.get("isPrime"), bool) else "unknown",
                "priceMinor": latest_price_minor,
                "price": latest_price,
                "shippingMinor": latest_ship_minor,
                "shipping": latest_ship,
                "currency": spec.currency,
                "effectiveAt": offer_effective_at or last_seen_at,
                "lastSeenAt": last_seen_at,
            }
        )
    return out


def _extract_pricing_details(
    prod: Mapping[str, Any], stats: Mapping[str, Any], spec: KeepaDomainSpec
) -> dict[str, Any]:
    """Extract tax-included, shipping, coupon, and points ONLY when explicitly present; else 'unknown'."""
    # Shipping: check explicit buyBoxShipping
    shipping_val: Any = "unknown"
    bb_ship_raw = stats.get("buyBoxShipping")
    if isinstance(bb_ship_raw, int) and not isinstance(bb_ship_raw, bool) and bb_ship_raw >= 0:
        _, ship_major = _normalize_price_value(bb_ship_raw, spec)
        shipping_val = {"amount": ship_major, "amountMinor": bb_ship_raw, "currency": spec.currency}

    # Coupon: Keepa `coupon` is [oneTimeAbsoluteOrNegPercent, subscribeAndSave] when present
    coupon_val: Any = "unknown"
    raw_coupon = prod.get("coupon")
    if (
        isinstance(raw_coupon, list)
        and len(raw_coupon) >= 1
        and isinstance(raw_coupon[0], int)
        and not isinstance(raw_coupon[0], bool)
    ):
        c0 = raw_coupon[0]
        if c0 < 0:
            coupon_val = {"type": "percent", "value": abs(c0)}
        elif c0 > 0:
            _, cmaj = _normalize_price_value(c0, spec)
            coupon_val = {"type": "amount", "value": cmaj, "amountMinor": c0, "currency": spec.currency}

    # Points: Keepa does not guarantee loyalty points unless explicitly provided in payload
    points_val: Any = "unknown"
    raw_points = prod.get("loyaltyPoints") if "loyaltyPoints" in prod else prod.get("points")
    if isinstance(raw_points, int) and not isinstance(raw_points, bool) and raw_points >= 0:
        points_val = raw_points

    # Tax included: Keepa does not emit an explicit tax-included boolean unless present
    tax_included_val: Any = "unknown"
    if isinstance(prod.get("taxIncluded"), bool):
        tax_included_val = prod["taxIncluded"]

    return {
        "taxIncluded": tax_included_val,
        "shipping": shipping_val,
        "coupon": coupon_val,
        "points": points_val,
    }


def _normalize_single_product(
    prod: Mapping[str, Any],
    *,
    obtained_at: str,
    fallback_domain_id: int | None = None,
) -> tuple[dict[str, Any], list[str], list[str], str | None]:
    """Normalize one Keepa product object into a strict, zero-fabrication record."""
    missing: list[str] = []
    quality_issues: list[str] = []

    raw_domain = prod.get("domainId", fallback_domain_id)
    spec = (
        KEEPA_DOMAIN_SPECS.get(raw_domain) if isinstance(raw_domain, int) and not isinstance(raw_domain, bool) else None
    )
    if spec is None:
        quality_issues.append(f"unknown_domain:{raw_domain!r}")
        spec = KeepaDomainSpec(0, "unknown", "UNKNOWN", 1, "und")

    asin = prod.get("asin") if isinstance(prod.get("asin"), str) and prod.get("asin") else None
    title = prod.get("title") if isinstance(prod.get("title"), str) and prod.get("title") else None
    if asin is None:
        missing.append("asin")
    if title is None:
        missing.append("title")

    raw_csv = prod.get("csv")
    csv_list: list[Any] = raw_csv if isinstance(raw_csv, list) else []
    if raw_csv is not None and not isinstance(raw_csv, list):
        quality_issues.append("malformed_csv_container")

    series: dict[str, list[dict[str, Any]]] = {}
    latest_series: dict[str, dict[str, Any] | None] = {}
    latest_csv_ts: str | None = None

    for csv_idx, (sname, stride, vkind) in KEEPA_CSV_SERIES_SPEC.items():
        raw_s = csv_list[csv_idx] if csv_idx < len(csv_list) else None
        pts, latest_pt, s_issues = _normalize_csv_series(
            raw_s,
            name=sname,
            stride=stride,
            value_kind=vkind,
            spec=spec,
        )
        series[sname] = pts
        latest_series[sname] = latest_pt
        quality_issues.extend(s_issues)
        if latest_pt and isinstance(latest_pt.get("effectiveAt"), str):
            ts_str = latest_pt["effectiveAt"]
            if latest_csv_ts is None or ts_str > latest_csv_ts:
                latest_csv_ts = ts_str

    stats_val = prod.get("stats")
    stats: Mapping[str, Any] = stats_val if isinstance(stats_val, Mapping) else {}
    current_val = stats.get("current")
    current: list[Any] = current_val if isinstance(current_val, list) else []

    def _stat_price(idx: int) -> dict[str, Any]:
        raw_v = current[idx] if idx < len(current) else -1
        minor, major = _normalize_price_value(raw_v, spec)
        return {"priceMinor": minor, "price": major, "currency": spec.currency, "available": minor is not None}

    current_prices = {
        "amazon": _stat_price(0),
        "new": _stat_price(1),
        "used": _stat_price(2),
        "new_fbm": _stat_price(7),
        "warehouse": _stat_price(9),
        "new_fba": _stat_price(10),
        "buybox": _stat_price(18),
    }

    if current_prices["amazon"]["priceMinor"] is None:
        missing.extend(["amazon_price", "amazon_price_minor"])
    if current_prices["new"]["priceMinor"] is None:
        missing.extend(["new_price", "new_price_minor"])
    if current_prices["buybox"]["priceMinor"] is None:
        missing.append("buybox_price")

    last_update_at = keepa_minutes_to_iso(prod.get("lastUpdate"))
    last_price_change_at = keepa_minutes_to_iso(prod.get("lastPriceChange"))
    effective_at = last_price_change_at or latest_csv_ts or last_update_at

    # Detect unknown / empty Keepa product record (e.g. ASIN not found in Keepa DB)
    is_unknown_product = title is None and not any(series.values()) and not stats
    if is_unknown_product:
        missing.append("product_data")
        quality_issues.append("unknown_product_record")

    ean_list = (
        [str(x) for x in prod.get("eanList", []) if isinstance(x, str)] if isinstance(prod.get("eanList"), list) else []
    )
    upc_list = (
        [str(x) for x in prod.get("upcList", []) if isinstance(x, str)] if isinstance(prod.get("upcList"), list) else []
    )

    offers = _normalize_keepa_offers(prod.get("offers"), spec)
    pricing_details = _extract_pricing_details(prod, stats, spec)

    record: dict[str, Any] = {
        "sourceProvider": KEEPA_PROVIDER_ID,
        "dataKind": "historical_tracker",
        "isLiveGuaranteed": False,
        "recordStatus": "unknown" if is_unknown_product else ("degraded" if quality_issues else "ok"),
        "obtainedAt": obtained_at,
        "effectiveAt": effective_at,
        "lastUpdateAt": last_update_at,
        "lastPriceChangeAt": last_price_change_at,
        "domainId": spec.domain_id,
        "marketplace": spec.host,
        "currency": spec.currency,
        "minorUnitScale": spec.minor_unit_scale,
        "amazon_price_minor": current_prices["amazon"]["priceMinor"],
        "new_price_minor": current_prices["new"]["priceMinor"],
        "variant": {
            "asin": asin,
            "parentAsin": prod.get("parentAsin") if isinstance(prod.get("parentAsin"), str) else None,
            "janEanList": ean_list,
            "upcList": upc_list,
            "title": title,
            "brand": prod.get("brand") if isinstance(prod.get("brand"), str) else None,
            "model": prod.get("model") if isinstance(prod.get("model"), str) else None,
            "color": prod.get("color") if isinstance(prod.get("color"), str) else None,
            "size": prod.get("size") if isinstance(prod.get("size"), str) else None,
            "edition": prod.get("edition") if isinstance(prod.get("edition"), str) else None,
            "binding": prod.get("binding") if isinstance(prod.get("binding"), str) else None,
            "condition": prod.get("condition") if isinstance(prod.get("condition"), str) else "unknown",
        },
        "currentPrices": current_prices,
        "buyboxSellerId": stats.get("buyBoxSellerId") if isinstance(stats.get("buyBoxSellerId"), str) else "unknown",
        "buyboxIsAmazon": stats.get("buyBoxIsAmazon") if isinstance(stats.get("buyBoxIsAmazon"), bool) else "unknown",
        "buyboxIsFBA": stats.get("buyBoxIsFBA") if isinstance(stats.get("buyBoxIsFBA"), bool) else "unknown",
        "outOfStockPercentage90d": _normalize_nonneg_int(stats.get("outOfStockPercentage90")),
        "pricingDetails": pricing_details,
        "series": series,
        "latestSeries": latest_series,
        "offers": offers,
        "dataQualityIssues": sorted(set(quality_issues)),
    }
    return record, sorted(set(missing)), sorted(set(quality_issues)), effective_at


class KeepaConnectorAdapter:
    """Keepa API v2 read-only adapter conforming to ``ConnectorAdapterPort``."""

    adapter_kind = KEEPA_ADAPTER_KIND

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None:
        del manifest
        if "key" in arguments:
            raise ConnectorError(
                "KEEPA_SECRET_IN_ARGUMENTS_FORBIDDEN",
                "Keepa API key must not be supplied in operation arguments",
                http_status=422,
            )

        if op.operation_id == "get_token_status":
            return None

        validate_keepa_domain(arguments.get("domain"))

        if op.operation_id == "get_product":
            has_asin = arguments.get("asin") is not None
            has_code = arguments.get("code") is not None
            if has_asin == has_code:
                raise ConnectorError(
                    "KEEPA_INVALID_INPUT",
                    "get_product requires exactly one of 'asin' or 'code'",
                    http_status=422,
                )
            if has_asin:
                for token in _split_identifier_batch(arguments["asin"], field_name="asin"):
                    validate_asin(token)
            else:
                for token in _split_identifier_batch(arguments["code"], field_name="code"):
                    validate_jan_gtin(token)
            # Also validate cost-bearing params via ceiling estimator
            estimate_keepa_token_ceiling(op.operation_id, arguments)
            return None

        if op.operation_id == "search_products":
            term = arguments.get("term")
            if not isinstance(term, str) or not term.strip():
                raise ConnectorError(
                    "KEEPA_INVALID_INPUT", "search_products requires a non-empty term", http_status=422
                )
            estimate_keepa_token_ceiling(op.operation_id, arguments)
            return None

        if op.operation_id == "find_products":
            selection = arguments.get("selection")
            if not isinstance(selection, Mapping) or not selection:
                raise ConnectorError(
                    "KEEPA_INVALID_INPUT",
                    "find_products requires a non-empty selection object",
                    http_status=422,
                )
            estimate_keepa_token_ceiling(op.operation_id, arguments)
            return None

        raise ConnectorError(
            "KEEPA_UNKNOWN_OPERATION", f"unsupported Keepa operation: {op.operation_id!r}", http_status=422
        )

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del manifest, headers, request_url
        if not isinstance(payload, Mapping):
            return ExtractedPage(
                items=[],
                conditions={"source_provider": KEEPA_PROVIDER_ID, "malformed_payload": True},
                missing_fields=["payload"],
                claim_kind="unverified",
                partial_reason="KEEPA_MALFORMED_PAYLOAD",
            )

        settlement = extract_keepa_token_settlement(payload)
        conditions: dict[str, Any] = {
            "source_provider": KEEPA_PROVIDER_ID,
            "data_kind": "historical_tracker",
            "is_live_guaranteed": False,
            "token_settlement": settlement.to_dict(),
            "tokens_left": settlement.tokens_left,
            "tokens_consumed": settlement.tokens_consumed,
            "refill_in_ms": settlement.refill_in_ms,
        }
        partial_reason: str | None = None
        if settlement.tokens_left is not None and settlement.tokens_left < 0:
            partial_reason = "KEEPA_TOKENS_EXHAUSTED"

        if op.operation_id == "get_token_status":
            return ExtractedPage(
                items=[
                    {
                        "sourceProvider": KEEPA_PROVIDER_ID,
                        "obtainedAt": fetched_at,
                        **settlement.to_dict(),
                    }
                ],
                conditions=conditions,
                missing_fields=["tokensLeft"] if settlement.tokens_left is None else [],
                event_at=settlement.timestamp_iso,
                claim_kind="observed",
                partial_reason=partial_reason,
            )

        if op.operation_id == "find_products":
            raw_asins = payload.get("asinList")
            if not isinstance(raw_asins, list):
                return ExtractedPage(
                    items=[],
                    conditions=conditions,
                    missing_fields=["asinList"],
                    event_at=settlement.timestamp_iso,
                    claim_kind="unverified",
                    partial_reason="KEEPA_EMPTY_OR_MALFORMED_FINDER_RESULT",
                )
            items = [
                {
                    "sourceProvider": KEEPA_PROVIDER_ID,
                    "dataKind": "historical_tracker",
                    "obtainedAt": fetched_at,
                    "asin": str(a),
                }
                for a in raw_asins
                if isinstance(a, str) and a
            ]
            conditions["total_results"] = _normalize_nonneg_int(payload.get("totalResults"))
            return ExtractedPage(
                items=items,
                conditions=conditions,
                missing_fields=[],
                event_at=settlement.timestamp_iso,
                claim_kind="observed",
                partial_reason=partial_reason,
            )

        if op.operation_id == "search_products":
            raw_products = payload.get("products")
            raw_asins = payload.get("asinList")
            if isinstance(raw_products, list):
                return self._extract_products_list(
                    raw_products,
                    obtained_at=fetched_at,
                    conditions=conditions,
                    partial_reason=partial_reason,
                    fallback_event_at=settlement.timestamp_iso,
                )
            if isinstance(raw_asins, list):
                items = [
                    {
                        "sourceProvider": KEEPA_PROVIDER_ID,
                        "dataKind": "historical_tracker",
                        "obtainedAt": fetched_at,
                        "asin": str(a),
                    }
                    for a in raw_asins
                    if isinstance(a, str) and a
                ]
                return ExtractedPage(
                    items=items,
                    conditions=conditions,
                    missing_fields=[],
                    event_at=settlement.timestamp_iso,
                    claim_kind="observed",
                    partial_reason=partial_reason,
                )
            return ExtractedPage(
                items=[],
                conditions=conditions,
                missing_fields=["products"],
                event_at=settlement.timestamp_iso,
                claim_kind="unverified",
                partial_reason=partial_reason or "KEEPA_EMPTY_SEARCH_RESULT",
            )

        if op.operation_id == "get_product":
            raw_products = payload.get("products")
            if not isinstance(raw_products, list) or len(raw_products) == 0:
                return ExtractedPage(
                    items=[],
                    conditions={**conditions, "record_status": "unknown"},
                    missing_fields=["products"],
                    event_at=settlement.timestamp_iso,
                    claim_kind="observed",
                    partial_reason=partial_reason or "KEEPA_PRODUCT_NOT_FOUND",
                )
            return self._extract_products_list(
                raw_products,
                obtained_at=fetched_at,
                conditions=conditions,
                partial_reason=partial_reason,
                fallback_event_at=settlement.timestamp_iso,
            )

        return ExtractedPage(
            items=[],
            conditions=conditions,
            missing_fields=["operation"],
            claim_kind="unverified",
            partial_reason="KEEPA_UNKNOWN_OPERATION",
        )

    def _extract_products_list(
        self,
        raw_products: list[Any],
        *,
        obtained_at: str,
        conditions: dict[str, Any],
        partial_reason: str | None,
        fallback_event_at: str | None,
    ) -> ExtractedPage:
        items: list[dict[str, Any]] = []
        missing_all: set[str] = set()
        issues_all: set[str] = set()
        latest_effective_at: str | None = None

        for raw_prod in raw_products:
            if not isinstance(raw_prod, Mapping):
                issues_all.add("malformed_product_entry")
                continue
            rec, miss, issues, eff_at = _normalize_single_product(raw_prod, obtained_at=obtained_at)
            items.append(rec)
            missing_all.update(miss)
            issues_all.update(issues)
            if eff_at and (latest_effective_at is None or eff_at > latest_effective_at):
                latest_effective_at = eff_at

        if issues_all:
            conditions["data_quality_issues"] = sorted(issues_all)
        if not items:
            missing_all.add("products")
            partial_reason = partial_reason or "KEEPA_PRODUCT_NOT_FOUND"

        return ExtractedPage(
            items=items,
            conditions=conditions,
            missing_fields=sorted(missing_all),
            event_at=latest_effective_at or fallback_event_at,
            claim_kind="observed",
            partial_reason=partial_reason,
        )


def build_keepa_manifest(
    *,
    origin: str = KEEPA_ORIGIN,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Build the static Keepa API v2 ``ConnectorManifest`` (zero network I/O)."""
    domain_enum = sorted(KEEPA_DOMAINS)
    return ConnectorManifest(
        provider_id=KEEPA_PROVIDER_ID,
        version=KEEPA_MANIFEST_VERSION,
        display_name="Amazon Historical Price & Product Data via Keepa API v2",
        adapter_kind=KEEPA_ADAPTER_KIND,
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id="get_product",
                method="GET",
                path_pattern="/product",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "domain": {"type": "integer", "enum": domain_enum},
                        "asin": {"type": "string", "minLength": 10, "maxLength": 1200},
                        "code": {"type": "string", "minLength": 8, "maxLength": 1500},
                        "stats": {"type": "integer", "minimum": 1, "maximum": 3650},
                        "history": {"type": "integer", "enum": [0, 1]},
                        "offers": {"type": "integer", "minimum": KEEPA_MIN_OFFERS, "maximum": KEEPA_MAX_OFFERS},
                        "buybox": {"type": "integer", "enum": [0, 1]},
                        "rating": {"type": "integer", "enum": [0, 1]},
                        "days": {"type": "integer", "minimum": 1, "maximum": 3650},
                        "update": {"type": "integer", "minimum": -1, "maximum": 100000},
                    },
                    "required": ["domain"],
                },
                output_schema={"type": "object"},
                scope="keepa:product:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="api_key",
                rate_limit=RateLimitSpec(
                    requests_per_window=20, window_seconds=60, max_concurrency=2, max_retries=1, retry_after_cap_s=60.0
                ),
                max_bytes=2_097_152,
                max_pages=1,
                max_items=100,
                deadline_s=25.0,
            ),
            ConnectorOperationSpec(
                operation_id="search_products",
                method="GET",
                path_pattern="/search?type=product",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "domain": {"type": "integer", "enum": domain_enum},
                        "type": {"type": "string", "enum": ["product"]},
                        "term": {"type": "string", "minLength": 1, "maxLength": 256},
                        "page": {"type": "integer", "minimum": 0, "maximum": 9},
                        "asins-only": {"type": "integer", "enum": [0, 1]},
                        "stats": {"type": "integer", "minimum": 1, "maximum": 3650},
                        "history": {"type": "integer", "enum": [0, 1]},
                    },
                    "required": ["domain", "term"],
                },
                output_schema={"type": "object"},
                scope="keepa:search:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="api_key",
                rate_limit=RateLimitSpec(
                    requests_per_window=15, window_seconds=60, max_concurrency=2, max_retries=1, retry_after_cap_s=60.0
                ),
                max_bytes=2_097_152,
                max_pages=1,
                max_items=100,
                deadline_s=25.0,
                output_mapping={
                    "query_params": {
                        "domain": "domain",
                        "term": "term",
                        "page": "page",
                        "asins-only": "asins-only",
                        "stats": "stats",
                        "history": "history",
                    }
                },
            ),
            ConnectorOperationSpec(
                operation_id="find_products",
                method="POST",
                path_pattern="/query",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "domain": {"type": "integer", "enum": domain_enum},
                        "selection": {"type": "object", "minProperties": 1},
                    },
                    "required": ["domain", "selection"],
                },
                output_schema={"type": "object"},
                scope="keepa:query:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="api_key",
                rate_limit=RateLimitSpec(
                    requests_per_window=10, window_seconds=60, max_concurrency=1, max_retries=0, retry_after_cap_s=60.0
                ),
                max_bytes=1_048_576,
                max_pages=1,
                max_items=500,
                deadline_s=30.0,
            ),
            ConnectorOperationSpec(
                operation_id="get_token_status",
                method="GET",
                path_pattern="/token",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {},
                },
                output_schema={"type": "object"},
                scope="keepa:token:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="api_key",
                rate_limit=RateLimitSpec(
                    requests_per_window=30, window_seconds=60, max_concurrency=2, max_retries=1, retry_after_cap_s=30.0
                ),
                max_bytes=65_536,
                max_pages=1,
                max_items=1,
                deadline_s=10.0,
            ),
        ),
        compliance=ComplianceSpec(
            basis="licensed_feed",
            evidence_ref="keepa-official-api-docs-verified-2026-12-13",
            tos_approved=True,
            reviewed_at="2026-12-13T00:00:00Z",
            expires_at="2027-12-13T00:00:00Z",
        ),
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


KEEPA_MANIFEST: ConnectorManifest = build_keepa_manifest()
