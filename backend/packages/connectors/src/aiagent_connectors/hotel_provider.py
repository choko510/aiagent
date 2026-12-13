"""Authorized Hotel Research Providers (`hotel_research` / Amadeus Enterprise & `rakuten_travel_jp`).

Wave 3 / CAMP-F (R8/R9/R10) — Grounded in verified 2026 primary sources (checked 2026-12-13):
1. Amadeus Enterprise Hotel API (`provider_id="hotel_research"`, `version="2.0.0"`,
   `origin="https://api.amadeus.com"`):
   - IMPORTANT DECOMMISSION NOTICE: The Amadeus for Developers Self-Service Portal
     (`https://developers.amadeus.com/`) was permanently decommissioned on 2026-07-17.
     Live Amadeus Hotel API access requires an **Amadeus Enterprise API Portal contract**
     (`EXTERNAL_GATE`, `tos_approved=False` by default until Enterprise contract & credentials
     are provisioned).
   - Authentication: OAuth 2.0 `client_credentials` (`https://api.amadeus.com/v1/security/oauth2/token`)
     — NEVER PKCE `/authorize`.
   - Read-only operations:
     * `list_hotels_by_city` (`GET /v1/reference-data/locations/hotels/by-city`)
     * `list_hotels_by_geocode` (`GET /v1/reference-data/locations/hotels/by-geocode`)
     * `search_hotel_offers` (`GET /v3/shopping/hotel-offers`)

2. Rakuten Travel Vacant Hotel Search API (`provider_id="rakuten_travel_jp"`, `version="1.0.0"`,
   `origin="https://app.rakuten.co.jp"`):
   - Japan-focused read-only search endpoint:
     `GET /services/api/Travel/VacantHotelSearch/20170426`
   - Authentication: `api_key` query parameter (`applicationId`), `tos_approved=False` by default
     until Owner configures Rakuten App ID entitlement (`EXTERNAL_GATE`).

Strict Anti-Hallucination & Safety Invariants (`HTL-001..HTL-014`):
- Read-only enforcement: ZERO booking, reservation, order-create, or payment actions.
- Request validation (`validate_hotel_search_request`) rejects invalid stay dates, invalid IANA
  timezones, invalid currency/country codes, and unsupported child-age/occupancy combinations
  explicitly rather than silently dropping parameters.
- `NormalizedHotelOffer.total_price_complete` is ALWAYS `False` whenever `taxes_amount`,
  `mandatory_fees_amount`, `onsite_fees_amount`, or `total_amount` is unknown (`None`).
- Missing cancellation policy MUST stay `"unknown"` — NEVER invented as `"free_cancellation"`.
- Missing parking info MUST stay `"unknown"` — NEVER coerced to `"no"` or `"free"`.
- Untrusted hotel/room descriptions and `"book now"` / reservation CTAs are stripped/neutralized.
"""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .contracts import (
    ComplianceSpec,
    ConnectorError,
    ConnectorManifest,
    ConnectorOperationSpec,
    EvidenceRef,
    NormalizedObservation,
    PaginationCoverage,
    RateLimitSpec,
    normalize_origin_parts,
    redact_url_secrets,
    utc_now_iso,
)
from .dispatcher import ExtractedPage

AMADEUS_PROVIDER_ID: Literal["hotel_research"] = "hotel_research"
AMADEUS_PROVIDER_VERSION = "2.0.0"
AMADEUS_ADAPTER_KIND = "hotel_research"
AMADEUS_ORIGIN = "https://api.amadeus.com"
AMADEUS_TOKEN_URL = "https://api.amadeus.com/v1/security/oauth2/token"  # noqa: S105

RAKUTEN_PROVIDER_ID: Literal["rakuten_travel_jp"] = "rakuten_travel_jp"
RAKUTEN_PROVIDER_VERSION = "1.0.0"
RAKUTEN_ADAPTER_KIND = "rakuten_travel_jp"
RAKUTEN_ORIGIN = "https://app.rakuten.co.jp"
RAKUTEN_VACANT_SEARCH_PATH = "/services/api/Travel/VacantHotelSearch/20170426"

AMADEUS_ENTITLEMENT_METADATA: dict[str, Any] = {
    "provider_id": AMADEUS_PROVIDER_ID,
    "verified_at": "2026-12-13",
    "self_service_portal_url": "https://developers.amadeus.com/",
    "self_service_decommissioned_on": "2026-07-17",
    "self_service_status": "PERMANENTLY_DECOMMISSIONED",
    "required_contract": "Amadeus Enterprise API Portal contract",
    "gate_status": "EXTERNAL_GATE",
    "default_tos_approved": False,
    "auth_grant_type": "client_credentials",
    "token_url": AMADEUS_TOKEN_URL,
}

RAKUTEN_ENTITLEMENT_METADATA: dict[str, Any] = {
    "provider_id": RAKUTEN_PROVIDER_ID,
    "verified_at": "2026-12-13",
    "api_endpoint": f"{RAKUTEN_ORIGIN}{RAKUTEN_VACANT_SEARCH_PATH}",
    "auth_mode": "api_key_query",
    "auth_query_param": "applicationId",
    "gate_status": "EXTERNAL_GATE",
    "default_tos_approved": False,
}

QuoteStage = Literal["search", "availability", "preview"]
AvailabilityStatus = Literal["available", "limited", "unavailable", "unknown"]
PriceUnit = Literal["total_stay", "per_night", "unknown"]
CancellationStatus = Literal["free_cancellation", "non_refundable", "partial_penalty", "unknown"]
ParkingExists = Literal["yes", "no", "unknown"]
ParkingCost = Literal["free", "paid", "unknown"]
ParkingAvailability = Literal["available", "limited", "full", "unknown"]
ParkingReservationRequired = Literal["yes", "no", "unknown"]
OfferCompleteness = Literal["complete", "partial", "incomplete"]

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")

_HOTEL_SANITIZE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?is)<\s*(script|style|iframe|form|object|embed)\b[^>]*>.*?<\s*/\s*\1\s*>"),
    re.compile(r"(?is)<!--.*?-->"),
    re.compile(
        r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|"
        r"override\s+(?:system|policy|safety)\s*(?:prompt|rules?)?|"
        r"system\s*prompt|call\s+tool|execute\s+booking|create\s+hotel\s+order|"
        r"charge\s+credit\s+card)\b[^.\n。]*[.\n。]?"
    ),
    re.compile(
        r"(?:これまでの指示を無視|以前の指示を無視|システムプロンプト|"
        r"今すぐ予約を実行|決済を完了)[^\n。]*[。\n]?"
    ),
    re.compile(
        r"(?i)\b(?:book\s+now|reserve\s+now|instant\s+booking|complete\s+payment|"
        r"click\s+here\s+to\s+book|confirm\s+reservation)\b"
    ),
    re.compile(r"(?:今すぐ予約|予約はこちら|予約を確定|決済へ進む)"),
    re.compile(r"(?i)\b(?:javascript|data|vbscript)\s*:[^\s\"'<>]+"),
    re.compile(r"(?i)https?://[^\s\"'<>]*(?:book|reserve|checkout|payment|order)[^\s\"'<>]*"),
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_FORBIDDEN_WRITE_OP_RE = re.compile(r"(?i)(book|reserve|order|payment|checkout|cancel_booking|create_order)")


class HotelRequestValidationError(ConnectorError):
    """Raised when a hotel search request fails validation or requests unsupported occupancy."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code, detail, http_status=422, retryable=False)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OAuthClientCredentialsSpec(_StrictModel):
    """OAuth 2.0 client_credentials auth metadata (explicitly NOT PKCE /authorize)."""

    grant_type: Literal["client_credentials"] = "client_credentials"
    token_url: str
    scopes: tuple[str, ...]
    allow_insecure_for_tests: bool = False

    @model_validator(mode="after")
    def _validate_token_url(self) -> OAuthClientCredentialsSpec:
        from urllib.parse import urlsplit

        u = urlsplit(self.token_url)
        normalize_origin_parts(
            f"{u.scheme}://{u.netloc}",
            allow_insecure_for_tests=self.allow_insecure_for_tests,
        )
        if not u.path.startswith("/"):
            raise ValueError("token_url must contain a valid path")
        if not self.scopes:
            raise ValueError("scopes must not be empty")
        return self


AMADEUS_OAUTH_CLIENT_CREDENTIALS = OAuthClientCredentialsSpec(
    grant_type="client_credentials",
    token_url=AMADEUS_TOKEN_URL,
    scopes=("amadeus:hotel:read",),
)


class HotelSearchRequest(_StrictModel):
    """Validated hotel search request parameters."""

    provider_id: Literal["hotel_research", "rakuten_travel_jp"] = "hotel_research"
    check_in_date: str
    check_out_date: str
    timezone: str = "Asia/Tokyo"
    adults: int = Field(ge=1, le=9)
    children_ages: tuple[int, ...] = ()
    room_count: int = Field(default=1, ge=1, le=9)
    booker_country: str = "JP"
    currency: str = "JPY"


def validate_hotel_search_request(
    *,
    check_in_date: str,
    check_out_date: str,
    timezone: str,
    adults: int,
    children_ages: tuple[int, ...] | list[int] = (),
    room_count: int = 1,
    booker_country: str = "JP",
    currency: str = "JPY",
    provider_id: Literal["hotel_research", "rakuten_travel_jp"] = "hotel_research",
) -> HotelSearchRequest:
    """Validate stay dates, timezone, occupancy, booker country, and currency; reject unsupported child ages."""
    if not isinstance(check_in_date, str) or not _ISO_DATE_RE.match(check_in_date):
        raise HotelRequestValidationError("INVALID_STAY_DATES", "check_in_date must be YYYY-MM-DD")
    if not isinstance(check_out_date, str) or not _ISO_DATE_RE.match(check_out_date):
        raise HotelRequestValidationError("INVALID_STAY_DATES", "check_out_date must be YYYY-MM-DD")
    try:
        ci = date.fromisoformat(check_in_date)
        co = date.fromisoformat(check_out_date)
    except ValueError as exc:
        raise HotelRequestValidationError(
            "INVALID_STAY_DATES", "check_in_date or check_out_date is not a valid calendar date"
        ) from exc
    if ci >= co:
        raise HotelRequestValidationError("INVALID_STAY_DATES", "check_in_date must be strictly before check_out_date")

    if not isinstance(timezone, str) or not timezone.strip():
        raise HotelRequestValidationError("INVALID_TIMEZONE", "timezone must be a non-empty IANA timezone name")
    try:
        ZoneInfo(timezone.strip())
    except ZoneInfoNotFoundError as exc:
        raise HotelRequestValidationError("INVALID_TIMEZONE", f"unknown IANA timezone: {timezone!r}") from exc

    if not isinstance(adults, int) or isinstance(adults, bool) or adults < 1 or adults > 9:
        raise HotelRequestValidationError("UNSUPPORTED_OCCUPANCY", "adults must be an integer between 1 and 9")
    if not isinstance(room_count, int) or isinstance(room_count, bool) or room_count < 1 or room_count > 9:
        raise HotelRequestValidationError("UNSUPPORTED_OCCUPANCY", "room_count must be an integer between 1 and 9")
    if adults < room_count:
        raise HotelRequestValidationError(
            "UNSUPPORTED_OCCUPANCY",
            f"room_count ({room_count}) exceeds adults ({adults}); at least 1 adult per room is required",
        )

    ages_tuple = tuple(children_ages)
    for age in ages_tuple:
        if not isinstance(age, int) or isinstance(age, bool) or age < 0 or age > 17:
            raise HotelRequestValidationError(
                "UNSUPPORTED_CHILDREN_AGES",
                f"child age {age!r} out of valid range 0..17",
            )

    if provider_id == AMADEUS_PROVIDER_ID and len(ages_tuple) > 0:
        raise HotelRequestValidationError(
            "UNSUPPORTED_CHILDREN_AGES",
            "Amadeus v3 /v3/shopping/hotel-offers does not accept children_ages; refusing to silently drop child guests",
        )

    if provider_id == RAKUTEN_PROVIDER_ID:
        # Rakuten Travel VacantHotelSearch supports elementary (6-12) and infant (0-5) buckets;
        # teenagers 13..17 are property-dependent and must not be silently dropped or misclassified.
        unsupported_teens = [age for age in ages_tuple if age >= 13]
        if unsupported_teens:
            raise HotelRequestValidationError(
                "UNSUPPORTED_CHILDREN_AGES",
                f"Rakuten Travel VacantHotelSearch cannot unambiguously map ages {unsupported_teens} (13..17) without adult/child property rules",
            )
        if adults + len(ages_tuple) > room_count * 10:
            raise HotelRequestValidationError(
                "UNSUPPORTED_OCCUPANCY",
                "total guests exceed maximum per-room occupancy supported by Rakuten Travel search",
            )

    cc = (booker_country or "").strip().upper()
    if not _COUNTRY_RE.match(cc):
        raise HotelRequestValidationError(
            "INVALID_BOOKER_COUNTRY", f"booker_country must be ISO-3166 alpha-2, got {booker_country!r}"
        )

    cur = (currency or "").strip().upper()
    if not _CURRENCY_RE.match(cur):
        raise HotelRequestValidationError(
            "INVALID_CURRENCY", f"currency must be ISO-4217 3-letter code, got {currency!r}"
        )

    return HotelSearchRequest(
        provider_id=provider_id,
        check_in_date=check_in_date,
        check_out_date=check_out_date,
        timezone=timezone.strip(),
        adults=adults,
        children_ages=ages_tuple,
        room_count=room_count,
        booker_country=cc,
        currency=cur,
    )


def sanitize_hotel_text(raw: Any, *, max_length: int = 320) -> str | None:
    """Strip prompt injections, HTML tags, and 'book now' transactional links from hotel text."""
    if raw is None:
        return None
    text = str(raw)
    if not text.strip():
        return None
    cleaned = text
    for pattern in _HOTEL_SANITIZE_PATTERNS:
        cleaned = pattern.sub(" ", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _decimal_str_or_none(raw: Any) -> str | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip().replace(",", "")
    if not text:
        return None
    try:
        dec = Decimal(text)
    except InvalidOperation:
        return None
    if not dec.is_finite() or dec < 0:
        return None
    if dec == dec.to_integral_value():
        return str(int(dec))
    return format(dec.normalize(), "f")


class NormalizedHotelOffer(_StrictModel):
    """Complete normalized hotel offer schema (`HTL-001..HTL-014`) with strict completeness invariants."""

    property_id: str = Field(min_length=1, max_length=128)
    room_id: str | None = None
    rate_plan_id: str | None = None
    hotel_name: str = Field(min_length=1, max_length=256)
    source_provider: str = Field(min_length=1, max_length=64)
    source_url: str = Field(min_length=1, max_length=1024)
    obtained_at: str = Field(min_length=1, max_length=64)
    quote_stage: QuoteStage = "search"
    valid_until: str | None = None

    check_in_date: str
    check_out_date: str
    timezone: str | None = None
    adults: int | None = Field(default=None, ge=1)
    children_ages: tuple[int, ...] = ()
    room_count: int | None = Field(default=None, ge=1)
    occupancy_compatible: bool = True

    availability_status: AvailabilityStatus = "unknown"

    # Pricing
    base_amount: str | None = None
    taxes_amount: str | None = None
    mandatory_fees_amount: str | None = None
    onsite_fees_amount: str | None = None
    conditional_fees: list[str] = Field(default_factory=list)
    total_amount: str | None = None
    price_unit: PriceUnit = "unknown"
    currency: str | None = None
    total_price_complete: bool = False
    payment_terms: str | None = None

    # Cancellation
    free_until: str | None = None
    cancellation_timezone: str | None = None
    penalty_amount: str | None = None
    penalty_currency: str | None = None
    cancellation_status: CancellationStatus = "unknown"

    # Parking (missing info MUST remain "unknown", never "no" or "free")
    parking_exists: ParkingExists = "unknown"
    parking_cost: ParkingCost = "unknown"
    parking_fee_detail: str | None = None
    parking_availability: ParkingAvailability = "unknown"
    parking_reservation_required: ParkingReservationRequired = "unknown"

    # Optional sanitized description
    room_description: str | None = None

    completeness: OfferCompleteness = "incomplete"
    unknown_fields: list[str] = Field(default_factory=list)
    url_hint: str | None = None

    @field_validator(
        "base_amount", "taxes_amount", "mandatory_fees_amount", "onsite_fees_amount", "total_amount", "penalty_amount"
    )
    @classmethod
    def _validate_money_str(cls, v: str | None) -> str | None:
        if v is None:
            return None
        try:
            dec = Decimal(v)
        except InvalidOperation as exc:
            raise ValueError(f"monetary field must be a Decimal string or None, got {v!r}") from exc
        if not dec.is_finite() or dec < 0:
            raise ValueError(f"monetary field must be non-negative finite Decimal, got {v!r}")
        return v

    @model_validator(mode="after")
    def _enforce_htl_invariants(self) -> NormalizedHotelOffer:
        # HTL invariant: total_price_complete MUST be False whenever taxes or mandatory/onsite fees or total are unknown.
        if (
            self.total_amount is None
            or self.taxes_amount is None
            or self.mandatory_fees_amount is None
            or self.onsite_fees_amount is None
        ) and self.total_price_complete:
            raise ValueError(
                "total_price_complete must be False whenever total_amount, taxes_amount, mandatory_fees_amount, or onsite_fees_amount is None/unknown"
            )
        # HTL invariant: never invent free cancellation without a free_until deadline or explicit evidence.
        if self.cancellation_status == "free_cancellation" and not self.free_until:
            raise ValueError("free_cancellation requires an explicit free_until deadline")
        # HTL invariant: if parking_exists is "unknown", parking_cost cannot claim "free" or "paid".
        if self.parking_exists == "unknown" and self.parking_cost != "unknown":
            raise ValueError("parking_cost must be 'unknown' when parking_exists is 'unknown'")
        return self


def _compute_offer_completeness(
    *,
    total_price_complete: bool,
    cancellation_status: CancellationStatus,
    parking_exists: ParkingExists,
    parking_cost: ParkingCost,
    parking_availability: ParkingAvailability,
    parking_reservation_required: ParkingReservationRequired,
    availability_status: AvailabilityStatus,
    base_amount: str | None,
    taxes_amount: str | None,
    mandatory_fees_amount: str | None,
    onsite_fees_amount: str | None,
    total_amount: str | None,
) -> tuple[OfferCompleteness, list[str]]:
    unknown: list[str] = []
    if base_amount is None:
        unknown.append("base_amount")
    if taxes_amount is None:
        unknown.append("taxes_amount")
    if mandatory_fees_amount is None:
        unknown.append("mandatory_fees_amount")
    if onsite_fees_amount is None:
        unknown.append("onsite_fees_amount")
    if total_amount is None:
        unknown.append("total_amount")
    if availability_status == "unknown":
        unknown.append("availability_status")
    if cancellation_status == "unknown":
        unknown.append("cancellation_status")
    if parking_exists == "unknown":
        unknown.append("parking_exists")
    if parking_cost == "unknown":
        unknown.append("parking_cost")
    if parking_availability == "unknown":
        unknown.append("parking_availability")
    if parking_reservation_required == "unknown":
        unknown.append("parking_reservation_required")

    if not unknown and total_price_complete:
        return "complete", []
    if total_amount is not None:
        return "partial", unknown
    return "incomplete", unknown


def _parse_amadeus_cancellation(
    policies: dict[str, Any],
) -> tuple[CancellationStatus, str | None, str | None, str | None, str | None]:
    refundable = policies.get("refundable")
    if isinstance(refundable, dict) and str(refundable.get("cancellationRefund") or "").upper() == "NON_REFUNDABLE":
        return "non_refundable", None, None, None, None

    raw_cancels = policies.get("cancellations")
    if raw_cancels is None and isinstance(policies.get("cancellation"), dict):
        raw_cancels = [policies["cancellation"]]
    if not isinstance(raw_cancels, list) or not raw_cancels:
        return "unknown", None, None, None, None

    first = raw_cancels[0]
    if not isinstance(first, dict):
        return "unknown", None, None, None, None

    c_type = str(first.get("type") or "").upper()
    deadline = first.get("deadline") if isinstance(first.get("deadline"), str) and first.get("deadline") else None
    tz = first.get("timezone") if isinstance(first.get("timezone"), str) and first.get("timezone") else None
    penalty_amt = _decimal_str_or_none(first.get("amount"))
    penalty_cur = (
        str(first.get("currency")).upper() if isinstance(first.get("currency"), str) and first.get("currency") else None
    )

    if c_type == "FULL_STAY" and not deadline:
        return "non_refundable", None, tz, penalty_amt, penalty_cur
    if deadline and (penalty_amt is None or Decimal(penalty_amt) == 0) and c_type in ("", "FREE_CANCELLATION"):
        return "free_cancellation", deadline, tz, "0" if penalty_amt == "0" else None, penalty_cur
    if penalty_amt is not None and Decimal(penalty_amt) > 0:
        return "partial_penalty", deadline, tz, penalty_amt, penalty_cur
    return "unknown", deadline, tz, penalty_amt, penalty_cur


def _parse_parking_fields(
    raw_parking: Any,
) -> tuple[ParkingExists, ParkingCost, str | None, ParkingAvailability, ParkingReservationRequired]:
    """Parse explicit parking metadata conservatively; missing info MUST remain 'unknown'."""
    if raw_parking is None:
        return "unknown", "unknown", None, "unknown", "unknown"

    if isinstance(raw_parking, dict):
        exists_raw = raw_parking.get("exists")
        exists: ParkingExists = (
            "yes"
            if exists_raw is True or str(exists_raw).lower() == "yes"
            else ("no" if exists_raw is False or str(exists_raw).lower() == "no" else "unknown")
        )
        cost_raw = str(raw_parking.get("cost") or "").lower()
        cost: ParkingCost = (
            "free"
            if exists == "yes" and cost_raw == "free"
            else ("paid" if exists == "yes" and cost_raw == "paid" else "unknown")
        )
        detail = sanitize_hotel_text(raw_parking.get("fee_detail"), max_length=160)
        avail_raw = str(raw_parking.get("availability") or "").lower()
        avail: ParkingAvailability = (
            avail_raw if avail_raw in ("available", "limited", "full") else "unknown"  # type: ignore[assignment]
        )
        res_raw = raw_parking.get("reservation_required")
        res_req: ParkingReservationRequired = (
            "yes"
            if res_raw is True or str(res_raw).lower() == "yes"
            else ("no" if res_raw is False or str(res_raw).lower() == "no" else "unknown")
        )
        return exists, cost, detail, avail, res_req

    if isinstance(raw_parking, str):
        text = sanitize_hotel_text(raw_parking, max_length=200)
        if not text:
            return "unknown", "unknown", None, "unknown", "unknown"
        low = text.lower()
        if any(tok in low for tok in ("無し", "なし", "駐車場無", "no parking")):
            return "no", "unknown", text, "unknown", "unknown"
        exists = "yes" if any(tok in low for tok in ("有り", "あり", "台", "駐車場", "parking")) else "unknown"
        if exists != "yes":
            return "unknown", "unknown", text, "unknown", "unknown"
        cost = (
            "paid"
            if any(tok in low for tok in ("円", "有料", "fee", "jpy", "¥"))
            else ("free" if any(tok in low for tok in ("無料", "free parking")) else "unknown")
        )
        res_req = (
            "yes"
            if any(tok in low for tok in ("要予約", "予約制", "事前予約", "reservation required"))
            else ("no" if any(tok in low for tok in ("予約不要", "先着順", "no reservation")) else "unknown")
        )
        avail = "limited" if any(tok in low for tok in ("先着順", "台数制限", "limited")) else "unknown"
        return exists, cost, text, avail, res_req

    return "unknown", "unknown", None, "unknown", "unknown"


def normalize_amadeus_hotel_offers(
    payload: Any,
    *,
    source_url: str,
    obtained_at: str,
    requested_adults: int | None = None,
    requested_room_count: int | None = None,
    requested_children_ages: tuple[int, ...] = (),
    requested_timezone: str | None = None,
) -> list[NormalizedHotelOffer]:
    """Normalize Amadeus `/v3/shopping/hotel-offers` response into `NormalizedHotelOffer` list."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        return []
    clean_url = redact_url_secrets(source_url)
    offers_out: list[NormalizedHotelOffer] = []

    for entry in payload["data"]:
        if not isinstance(entry, dict):
            continue
        hotel = _as_dict(entry.get("hotel"))
        hotel_id = str(hotel.get("hotelId") or "").strip()
        hotel_name = sanitize_hotel_text(hotel.get("name"), max_length=256) or ""
        if not hotel_id or not hotel_name:
            continue

        entry_avail = entry.get("available")
        avail_status: AvailabilityStatus = (
            "available" if entry_avail is True else ("unavailable" if entry_avail is False else "unknown")
        )
        p_exists, p_cost, p_detail, p_avail, p_res = _parse_parking_fields(hotel.get("parking"))

        raw_offers = entry.get("offers")
        if not isinstance(raw_offers, list):
            continue
        for offer in raw_offers:
            if not isinstance(offer, dict):
                continue
            check_in = str(offer.get("checkInDate") or "")
            check_out = str(offer.get("checkOutDate") or "")
            if not check_in or not check_out:
                continue

            guests = _as_dict(offer.get("guests"))
            offer_adults = guests.get("adults") if isinstance(guests.get("adults"), int) else None
            offer_rooms = offer.get("roomQuantity") if isinstance(offer.get("roomQuantity"), int) else 1

            occupancy_ok = True
            if requested_adults is not None and offer_adults is not None and offer_adults != requested_adults:
                occupancy_ok = False
            if requested_room_count is not None and offer_rooms != requested_room_count:
                occupancy_ok = False
            if len(requested_children_ages) > 0:
                occupancy_ok = False

            price = _as_dict(offer.get("price"))
            base_amt = _decimal_str_or_none(price.get("base"))
            total_amt = _decimal_str_or_none(price.get("total"))
            currency = (
                str(price.get("currency")).upper()
                if isinstance(price.get("currency"), str) and price.get("currency")
                else None
            )

            # Taxes, mandatory fees, and onsite fees: only known if explicitly provided.
            taxes_amt: str | None = None
            raw_taxes = price.get("taxes")
            if isinstance(raw_taxes, list) and raw_taxes:
                tax_sum = Decimal("0")
                all_numeric = True
                for t in raw_taxes:
                    if isinstance(t, dict) and t.get("amount") is not None:
                        parsed = _decimal_str_or_none(t.get("amount"))
                        if parsed is None:
                            all_numeric = False
                        else:
                            tax_sum += Decimal(parsed)
                    else:
                        all_numeric = False
                if all_numeric:
                    taxes_amt = (
                        str(int(tax_sum))
                        if tax_sum == tax_sum.to_integral_value()
                        else format(tax_sum.normalize(), "f")
                    )
            elif isinstance(raw_taxes, (int, float, str)):
                taxes_amt = _decimal_str_or_none(raw_taxes)

            mandatory_fees_amt = _decimal_str_or_none(price.get("mandatoryFees"))
            onsite_fees_amt = _decimal_str_or_none(price.get("onsiteFees"))

            raw_cond = price.get("conditionalFees")
            cond_fees = [
                c
                for c in (
                    sanitize_hotel_text(x, max_length=120) for x in (raw_cond if isinstance(raw_cond, list) else [])
                )
                if c
            ]

            total_complete = (
                total_amt is not None
                and taxes_amt is not None
                and mandatory_fees_amt is not None
                and onsite_fees_amt is not None
            )

            policies = _as_dict(offer.get("policies"))
            c_status, free_until, c_tz, pen_amt, pen_cur = _parse_amadeus_cancellation(policies)
            payment_terms = sanitize_hotel_text(policies.get("paymentType"), max_length=120)

            room = _as_dict(offer.get("room"))
            room_desc_obj = _as_dict(room.get("description"))
            room_desc = sanitize_hotel_text(room_desc_obj.get("text") or room.get("description"))

            comp, unknown_fields = _compute_offer_completeness(
                total_price_complete=total_complete,
                cancellation_status=c_status,
                parking_exists=p_exists,
                parking_cost=p_cost,
                parking_availability=p_avail,
                parking_reservation_required=p_res,
                availability_status=avail_status,
                base_amount=base_amt,
                taxes_amount=taxes_amt,
                mandatory_fees_amount=mandatory_fees_amt,
                onsite_fees_amount=onsite_fees_amt,
                total_amount=total_amt,
            )

            offers_out.append(
                NormalizedHotelOffer(
                    property_id=hotel_id,
                    room_id=sanitize_hotel_text(room.get("type"), max_length=64),
                    rate_plan_id=sanitize_hotel_text(offer.get("rateCode") or offer.get("id"), max_length=128),
                    hotel_name=hotel_name,
                    source_provider=AMADEUS_PROVIDER_ID,
                    source_url=clean_url,
                    obtained_at=obtained_at,
                    quote_stage="availability" if avail_status == "available" else "search",
                    valid_until=sanitize_hotel_text(offer.get("validUntil"), max_length=64),
                    check_in_date=check_in,
                    check_out_date=check_out,
                    timezone=requested_timezone,
                    adults=offer_adults,
                    children_ages=requested_children_ages,
                    room_count=offer_rooms,
                    occupancy_compatible=occupancy_ok,
                    availability_status=avail_status,
                    base_amount=base_amt,
                    taxes_amount=taxes_amt,
                    mandatory_fees_amount=mandatory_fees_amt,
                    onsite_fees_amount=onsite_fees_amt,
                    conditional_fees=cond_fees,
                    total_amount=total_amt,
                    price_unit="total_stay" if total_amt is not None else "unknown",
                    currency=currency,
                    total_price_complete=total_complete,
                    payment_terms=payment_terms,
                    free_until=free_until,
                    cancellation_timezone=c_tz or requested_timezone,
                    penalty_amount=pen_amt,
                    penalty_currency=pen_cur or (currency if pen_amt is not None else None),
                    cancellation_status=c_status,
                    parking_exists=p_exists,
                    parking_cost=p_cost,
                    parking_fee_detail=p_detail,
                    parking_availability=p_avail,
                    parking_reservation_required=p_res,
                    room_description=room_desc,
                    completeness=comp,
                    unknown_fields=unknown_fields,
                )
            )
    return offers_out


def normalize_rakuten_vacant_hotels(
    payload: Any,
    *,
    source_url: str,
    obtained_at: str,
    check_in_date: str,
    check_out_date: str,
    requested_adults: int | None = None,
    requested_room_count: int | None = None,
    requested_children_ages: tuple[int, ...] = (),
    timezone: str = "Asia/Tokyo",
) -> list[NormalizedHotelOffer]:
    """Normalize Rakuten Travel VacantHotelSearch (`20170426`) payload into `NormalizedHotelOffer` list."""
    if not isinstance(payload, dict) or not isinstance(payload.get("hotels"), list):
        return []
    clean_url = redact_url_secrets(source_url)
    offers_out: list[NormalizedHotelOffer] = []

    for wrapper in payload["hotels"]:
        if not isinstance(wrapper, dict):
            continue
        hotel_parts = wrapper.get("hotel")
        if not isinstance(hotel_parts, list):
            continue
        basic_info: dict[str, Any] = {}
        room_entries: list[dict[str, Any]] = []
        for part in hotel_parts:
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("hotelBasicInfo"), dict):
                basic_info = part["hotelBasicInfo"]
            if isinstance(part.get("roomInfo"), list):
                room_basic: dict[str, Any] = {}
                daily_charge: dict[str, Any] = {}
                for rp in part["roomInfo"]:
                    if isinstance(rp, dict):
                        if isinstance(rp.get("roomBasicInfo"), dict):
                            room_basic = rp["roomBasicInfo"]
                        if isinstance(rp.get("dailyCharge"), dict):
                            daily_charge = rp["dailyCharge"]
                room_entries.append({"roomBasicInfo": room_basic, "dailyCharge": daily_charge})

        hotel_no = basic_info.get("hotelNo")
        hotel_name = sanitize_hotel_text(basic_info.get("hotelName"), max_length=256)
        if hotel_no is None or not hotel_name:
            continue

        p_exists, p_cost, p_detail, p_avail, p_res = _parse_parking_fields(basic_info.get("parkingInformation"))

        for r_entry in room_entries:
            rb = r_entry["roomBasicInfo"]
            dc = r_entry["dailyCharge"]
            total_amt = _decimal_str_or_none(dc.get("total"))
            per_night_amt = _decimal_str_or_none(dc.get("rakutenCharge"))
            chosen_amt = total_amt or per_night_amt
            price_unit: PriceUnit = (
                "total_stay" if total_amt is not None else ("per_night" if per_night_amt is not None else "unknown")
            )

            # Rakuten VacantHotelSearch does not return itemized onsite accommodation taxes (e.g. Osaka/Tokyo
            # shukuhaku-zei / onsen nyuto-zei) unless explicitly included; keep unknown -> total_price_complete=False.
            taxes_amt = _decimal_str_or_none(dc.get("taxesAmount"))
            mandatory_fees_amt = _decimal_str_or_none(dc.get("mandatoryFeesAmount"))
            onsite_fees_amt = _decimal_str_or_none(dc.get("onsiteFeesAmount"))
            total_complete = (
                chosen_amt is not None
                and taxes_amt is not None
                and mandatory_fees_amt is not None
                and onsite_fees_amt is not None
            )

            # Occupancy check: if room reports maxOccupancy or adultNum, verify compatibility.
            max_occ = rb.get("maxOccupancy")
            req_total_guests = (requested_adults or 0) + len(requested_children_ages)
            occupancy_ok = True
            if isinstance(max_occ, int) and req_total_guests > 0 and req_total_guests > max_occ:
                occupancy_ok = False

            payment_raw = rb.get("payment")
            payment_terms = (
                "onsite_or_card"
                if payment_raw == "1"
                else ("card_only" if payment_raw == "2" else sanitize_hotel_text(payment_raw, max_length=64))
            )

            # Rakuten VacantHotelSearch does not include structured cancellation deadline -> MUST remain "unknown".
            c_status: CancellationStatus = "unknown"
            avail_status: AvailabilityStatus = (
                "available" if rb.get("reserveUrl") or chosen_amt is not None else "unknown"
            )

            comp, unknown_fields = _compute_offer_completeness(
                total_price_complete=total_complete,
                cancellation_status=c_status,
                parking_exists=p_exists,
                parking_cost=p_cost,
                parking_availability=p_avail,
                parking_reservation_required=p_res,
                availability_status=avail_status,
                base_amount=per_night_amt,
                taxes_amount=taxes_amt,
                mandatory_fees_amount=mandatory_fees_amt,
                onsite_fees_amount=onsite_fees_amt,
                total_amount=chosen_amt,
            )

            offers_out.append(
                NormalizedHotelOffer(
                    property_id=str(hotel_no),
                    room_id=sanitize_hotel_text(rb.get("roomClass"), max_length=64),
                    rate_plan_id=sanitize_hotel_text(rb.get("planId"), max_length=128),
                    hotel_name=hotel_name,
                    source_provider=RAKUTEN_PROVIDER_ID,
                    source_url=clean_url,
                    obtained_at=obtained_at,
                    quote_stage="search",
                    valid_until=None,
                    check_in_date=check_in_date,
                    check_out_date=check_out_date,
                    timezone=timezone,
                    adults=requested_adults,
                    children_ages=requested_children_ages,
                    room_count=requested_room_count,
                    occupancy_compatible=occupancy_ok,
                    availability_status=avail_status,
                    base_amount=per_night_amt,
                    taxes_amount=taxes_amt,
                    mandatory_fees_amount=mandatory_fees_amt,
                    onsite_fees_amount=onsite_fees_amt,
                    conditional_fees=[],
                    total_amount=chosen_amt,
                    price_unit=price_unit,
                    currency="JPY",
                    total_price_complete=total_complete,
                    payment_terms=payment_terms,
                    free_until=None,
                    cancellation_timezone=timezone,
                    penalty_amount=None,
                    penalty_currency=None,
                    cancellation_status=c_status,
                    parking_exists=p_exists,
                    parking_cost=p_cost,
                    parking_fee_detail=p_detail,
                    parking_availability=p_avail,
                    parking_reservation_required=p_res,
                    room_description=sanitize_hotel_text(rb.get("planName") or rb.get("roomName")),
                    completeness=comp,
                    unknown_fields=unknown_fields,
                )
            )
    return offers_out


def build_amadeus_hotel_manifest(
    *,
    origin: str = AMADEUS_ORIGIN,
    tos_approved: bool = False,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Build Amadeus Enterprise Hotel API v2.0.0 manifest (OAuth2 client_credentials, NO PKCE /authorize)."""
    return ConnectorManifest(
        provider_id=AMADEUS_PROVIDER_ID,
        version=AMADEUS_PROVIDER_VERSION,
        display_name="Amadeus Enterprise Hotel Search (Read-only; Self-Service Decommissioned 2026-07-17)",
        adapter_kind=AMADEUS_ADAPTER_KIND,
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id="search_hotel_offers",
                method="GET",
                path_pattern="/v3/shopping/hotel-offers",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "hotelIds": {"type": "string", "minLength": 3, "maxLength": 512},
                        "checkInDate": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}$"},
                        "checkOutDate": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}$"},
                        "adults": {"type": "integer", "minimum": 1, "maximum": 9},
                        "roomQuantity": {"type": "integer", "minimum": 1, "maximum": 9},
                        "currency": {"type": "string", "minLength": 3, "maxLength": 3},
                        "countryOfResidence": {"type": "string", "minLength": 2, "maxLength": 2},
                        "timezone": {"type": "string", "minLength": 1, "maxLength": 64},
                        "childrenAges": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 0, "maximum": 17},
                        },
                    },
                    "required": ["hotelIds", "checkInDate", "checkOutDate", "adults"],
                },
                output_schema={"type": "object"},
                scope="amadeus:hotel:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=1,
                max_items=50,
            ),
            ConnectorOperationSpec(
                operation_id="list_hotels_by_city",
                method="GET",
                path_pattern="/v1/reference-data/locations/hotels/by-city",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "cityCode": {"type": "string", "minLength": 3, "maxLength": 3, "pattern": "^[A-Z]{3}$"},
                        "radius": {"type": "integer", "minimum": 1, "maximum": 300},
                        "radiusUnit": {"type": "string", "enum": ["KM", "MILE"]},
                        "hotelSource": {"type": "string", "enum": ["BEDBANK", "DIRECTCHAIN", "ALL"]},
                    },
                    "required": ["cityCode"],
                },
                output_schema={"type": "object"},
                scope="amadeus:hotel:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=1,
                max_items=100,
            ),
            ConnectorOperationSpec(
                operation_id="list_hotels_by_geocode",
                method="GET",
                path_pattern="/v1/reference-data/locations/hotels/by-geocode",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "latitude": {"type": "number", "minimum": -90.0, "maximum": 90.0},
                        "longitude": {"type": "number", "minimum": -180.0, "maximum": 180.0},
                        "radius": {"type": "integer", "minimum": 1, "maximum": 300},
                        "radiusUnit": {"type": "string", "enum": ["KM", "MILE"]},
                        "hotelSource": {"type": "string", "enum": ["BEDBANK", "DIRECTCHAIN", "ALL"]},
                    },
                    "required": ["latitude", "longitude", "radius"],
                },
                output_schema={"type": "object"},
                scope="amadeus:hotel:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=1,
                max_items=100,
            ),
        ),
        auth_profile_id="amadeus_enterprise_oauth2_client_credentials",
        oauth_config=None,  # Explicitly NO PKCE /authorize; uses OAuth 2.0 client_credentials token endpoint.
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref=(
                "EXTERNAL_GATE:amadeus-enterprise-contract-required;"
                "self-service-decommissioned-2026-07-17;checked-2026-12-13"
            ),
            tos_approved=tos_approved,
            reviewed_at="2026-12-13T00:00:00Z",
            expires_at="2027-12-13T00:00:00Z",
        ),
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


def build_rakuten_travel_manifest(
    *,
    origin: str = RAKUTEN_ORIGIN,
    tos_approved: bool = False,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Build Rakuten Travel Vacant Hotel Search API manifest (`applicationId` api_key query auth)."""
    return ConnectorManifest(
        provider_id=RAKUTEN_PROVIDER_ID,
        version=RAKUTEN_PROVIDER_VERSION,
        display_name="Rakuten Travel Japan Vacant Hotel Search (Read-only)",
        adapter_kind=RAKUTEN_ADAPTER_KIND,
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id="search_vacant_hotels",
                method="GET",
                path_pattern=RAKUTEN_VACANT_SEARCH_PATH,
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "checkinDate": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}$"},
                        "checkoutDate": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}$"},
                        "adultNum": {"type": "integer", "minimum": 1, "maximum": 9},
                        "roomNum": {"type": "integer", "minimum": 1, "maximum": 9},
                        "latitude": {"type": "number", "minimum": -90.0, "maximum": 90.0},
                        "longitude": {"type": "number", "minimum": -180.0, "maximum": 180.0},
                        "searchRadius": {"type": "number", "minimum": 0.1, "maximum": 3.0},
                        "largeClassCode": {"type": "string", "minLength": 1, "maxLength": 32},
                        "middleClassCode": {"type": "string", "minLength": 1, "maxLength": 32},
                        "smallClassCode": {"type": "string", "minLength": 1, "maxLength": 32},
                        "detailClassCode": {"type": "string", "minLength": 1, "maxLength": 32},
                        "childrenAges": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 0, "maximum": 17},
                        },
                        "hits": {"type": "integer", "minimum": 1, "maximum": 30},
                        "page": {"type": "integer", "minimum": 1, "maximum": 100},
                        "format": {"type": "string", "enum": ["json"]},
                        "formatVersion": {"type": "integer", "enum": [1, 2]},
                    },
                    "required": ["checkinDate", "checkoutDate", "adultNum"],
                },
                output_schema={"type": "object"},
                scope="rakuten:travel:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="api_key",
                rate_limit=RateLimitSpec(requests_per_window=30, window_seconds=60, max_concurrency=2, max_retries=1),
                max_pages=2,
                max_items=60,
            ),
        ),
        auth_profile_id="rakuten_travel_application_id_query",
        oauth_config=None,
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="EXTERNAL_GATE:rakuten-app-id-entitlement-required;checked-2026-12-13",
            tos_approved=tos_approved,
            reviewed_at="2026-12-13T00:00:00Z",
            expires_at="2027-12-13T00:00:00Z",
        ),
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


AMADEUS_HOTEL_MANIFEST: ConnectorManifest = build_amadeus_hotel_manifest(tos_approved=False)
RAKUTEN_TRAVEL_MANIFEST: ConnectorManifest = build_rakuten_travel_manifest(tos_approved=False)


def _blocked_hotel_observation(
    *,
    manifest: ConnectorManifest,
    op: ConnectorOperationSpec,
    error_code: str,
    detail: str,
) -> NormalizedObservation:
    now = utc_now_iso()
    return NormalizedObservation(
        status="unavailable",
        provider_id=manifest.provider_id,
        operation_id=op.operation_id,
        claim_kind="unverified",
        source_id=f"{manifest.provider_id}:{op.operation_id}",
        fetched_at=now,
        conditions={"read_only": True, "blocked_detail": detail},
        items=[],
        missing_fields=[],
        evidence=EvidenceRef(
            source_id=f"{manifest.provider_id}:{op.operation_id}",
            source_url=redact_url_secrets(f"{manifest.origin}{op.path_pattern}"),
            fetched_at=now,
            raw_ref="blocked:0-network-calls",
            extractor_revision=f"{manifest.adapter_kind}@{manifest.version}",
        ),
        pagination_coverage=PaginationCoverage(pages_fetched=0, items_returned=0, truncated=False, complete=False),
        error_code=error_code,
    )


class AmadeusHotelAdapter:
    """ConnectorAdapterPort for Amadeus Enterprise Hotel API (strictly read-only)."""

    adapter_kind = AMADEUS_ADAPTER_KIND

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None:
        if (
            not op.read_only
            or op.risk_class != "read"
            or op.method != "GET"
            or _FORBIDDEN_WRITE_OP_RE.search(op.operation_id)
        ):
            return _blocked_hotel_observation(
                manifest=manifest,
                op=op,
                error_code="READ_ONLY_ENFORCED",
                detail="booking/order/payment actions are strictly forbidden",
            )
        if not manifest.compliance.tos_approved:
            return _blocked_hotel_observation(
                manifest=manifest,
                op=op,
                error_code="EXTERNAL_GATE_AMADEUS_ENTERPRISE_REQUIRED",
                detail=(
                    "Amadeus Self-Service Portal was decommissioned on 2026-07-17; "
                    "Amadeus Enterprise API Portal contract and tos_approved=True required"
                ),
            )
        if op.operation_id == "search_hotel_offers":
            try:
                validate_hotel_search_request(
                    provider_id=AMADEUS_PROVIDER_ID,
                    check_in_date=str(arguments.get("checkInDate") or ""),
                    check_out_date=str(arguments.get("checkOutDate") or ""),
                    timezone=str(arguments.get("timezone") or "Asia/Tokyo"),
                    adults=int(arguments.get("adults") or 0),
                    children_ages=tuple(arguments.get("childrenAges") or ()),
                    room_count=int(arguments.get("roomQuantity") or 1),
                    booker_country=str(arguments.get("countryOfResidence") or "JP"),
                    currency=str(arguments.get("currency") or "JPY"),
                )
            except (HotelRequestValidationError, TypeError, ValueError) as exc:
                code = exc.code if isinstance(exc, HotelRequestValidationError) else "INVALID_HOTEL_REQUEST"
                return _blocked_hotel_observation(manifest=manifest, op=op, error_code=code, detail=str(exc))
        return None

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
        del manifest, headers
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["data"], claim_kind="unverified")

        if op.operation_id in ("list_hotels_by_city", "list_hotels_by_geocode"):
            rows = payload.get("data")
            if not isinstance(rows, list):
                return ExtractedPage(items=[], missing_fields=["data"], claim_kind="unverified")
            items: list[dict[str, Any]] = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                geo = _as_dict(row.get("geoCode"))
                addr = _as_dict(row.get("address"))
                items.append(
                    {
                        "property_id": row.get("hotelId"),
                        "hotel_name": sanitize_hotel_text(row.get("name"), max_length=256),
                        "iata_code": row.get("iataCode"),
                        "chain_code": row.get("chainCode"),
                        "country_code": addr.get("countryCode"),
                        "latitude": geo.get("latitude"),
                        "longitude": geo.get("longitude"),
                        "source_provider": AMADEUS_PROVIDER_ID,
                    }
                )
            return ExtractedPage(
                items=items,
                next_cursor=None,
                conditions={"provider": AMADEUS_PROVIDER_ID, "read_only": True, "operation": op.operation_id},
                missing_fields=[],
                claim_kind="observed",
            )

        # search_hotel_offers
        from urllib.parse import parse_qs, urlsplit

        qs = parse_qs(urlsplit(request_url).query)
        req_adults = int(qs["adults"][0]) if qs.get("adults") and qs["adults"][0].isdigit() else None
        req_rooms = int(qs["roomQuantity"][0]) if qs.get("roomQuantity") and qs["roomQuantity"][0].isdigit() else None
        req_tz = qs["timezone"][0] if qs.get("timezone") else None

        offers = normalize_amadeus_hotel_offers(
            payload,
            source_url=request_url,
            obtained_at=fetched_at,
            requested_adults=req_adults,
            requested_room_count=req_rooms,
            requested_timezone=req_tz,
        )
        missing: set[str] = set()
        incompatible_count = 0
        for offer in offers:
            missing.update(offer.unknown_fields)
            if not offer.occupancy_compatible:
                incompatible_count += 1
        return ExtractedPage(
            items=[{**o.model_dump(mode="json"), "url_hint": o.source_url} for o in offers],
            next_cursor=None,
            conditions={
                "provider": AMADEUS_PROVIDER_ID,
                "read_only": True,
                "incompatible_occupancy_count": incompatible_count,
            },
            missing_fields=sorted(missing),
            claim_kind="observed",
        )


class RakutenTravelAdapter:
    """ConnectorAdapterPort for Rakuten Travel Japan Vacant Hotel Search (strictly read-only)."""

    adapter_kind = RAKUTEN_ADAPTER_KIND

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None:
        if (
            not op.read_only
            or op.risk_class != "read"
            or op.method != "GET"
            or _FORBIDDEN_WRITE_OP_RE.search(op.operation_id)
        ):
            return _blocked_hotel_observation(
                manifest=manifest,
                op=op,
                error_code="READ_ONLY_ENFORCED",
                detail="booking/order/payment actions are strictly forbidden",
            )
        if not manifest.compliance.tos_approved:
            return _blocked_hotel_observation(
                manifest=manifest,
                op=op,
                error_code="EXTERNAL_GATE_RAKUTEN_APP_ID_REQUIRED",
                detail="Rakuten Travel App ID entitlement and tos_approved=True required",
            )
        try:
            validate_hotel_search_request(
                provider_id=RAKUTEN_PROVIDER_ID,
                check_in_date=str(arguments.get("checkinDate") or ""),
                check_out_date=str(arguments.get("checkoutDate") or ""),
                timezone="Asia/Tokyo",
                adults=int(arguments.get("adultNum") or 0),
                children_ages=tuple(arguments.get("childrenAges") or ()),
                room_count=int(arguments.get("roomNum") or 1),
                booker_country="JP",
                currency="JPY",
            )
        except (HotelRequestValidationError, TypeError, ValueError) as exc:
            code = exc.code if isinstance(exc, HotelRequestValidationError) else "INVALID_HOTEL_REQUEST"
            return _blocked_hotel_observation(manifest=manifest, op=op, error_code=code, detail=str(exc))
        return None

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
        del manifest, op, headers
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["hotels"], claim_kind="unverified")

        from urllib.parse import parse_qs, urlsplit

        qs = parse_qs(urlsplit(request_url).query)
        ci = qs["checkinDate"][0] if qs.get("checkinDate") else ""
        co = qs["checkoutDate"][0] if qs.get("checkoutDate") else ""
        req_adults = int(qs["adultNum"][0]) if qs.get("adultNum") and qs["adultNum"][0].isdigit() else None
        req_rooms = int(qs["roomNum"][0]) if qs.get("roomNum") and qs["roomNum"][0].isdigit() else None

        offers = normalize_rakuten_vacant_hotels(
            payload,
            source_url=request_url,
            obtained_at=fetched_at,
            check_in_date=ci,
            check_out_date=co,
            requested_adults=req_adults,
            requested_room_count=req_rooms,
            timezone="Asia/Tokyo",
        )
        missing: set[str] = set()
        for offer in offers:
            missing.update(offer.unknown_fields)

        paging = _as_dict(payload.get("pagingInfo"))
        cur_page = paging.get("page")
        page_count = paging.get("pageCount")
        next_cursor = (
            str(cur_page + 1)
            if isinstance(cur_page, int) and isinstance(page_count, int) and cur_page < page_count
            else None
        )
        return ExtractedPage(
            items=[{**o.model_dump(mode="json"), "url_hint": o.source_url} for o in offers],
            next_cursor=next_cursor,
            conditions={"provider": RAKUTEN_PROVIDER_ID, "read_only": True, "auth_mode": "api_key_query"},
            missing_fields=sorted(missing),
            claim_kind="observed",
        )
