"""Amazon Creators API v1 Connector Provider, Compliance Guardrails & OffersV2 Normalizer (CAMP-F).

Grounded in official 2026 Amazon Creators API documentation
(https://affiliate.amazon.co.jp/creatorsapi/docs/en-us/concepts, verified 2026-12-13):
- PA-API 5.0 was deprecated on 2026-04-30 and retired on 2026-05-15. Any HTTP 403
  ``AccessDeniedException`` / PA-API 5 deprecation response fails closed with
  ``PA_API_DEPRECATED_USE_CREATORS_API`` (no legacy retry, no scrape fallback).
- Separate ``provider_id``: ``"amazon_creators"`` (NEVER conflated with ``"amazon_keepa"``).
- Single global endpoint origin: ``https://creatorsapi.amazon`` with paths under ``/catalog/v1/``.
- Auth: OAuth 2.0 ``client_credentials`` (1-hour Bearer token) + ``x-marketplace`` header
  (e.g. ``www.amazon.co.jp``) + ``partnerTag`` in lowerCamelCase JSON request body.
- Compliance & Terms guardrails:
  - ``tos_approved=False`` by default in static manifest (requires explicit Owner/Associates
    entitlement and 10 qualifying sales / 30d approval before production activation).
  - ``RAW_RESPONSE_RETENTION_PROHIBITED = True``: raw response body MUST NOT be persisted;
    only permitted normalized metadata and SHA-256 digest may be recorded.
  - ``IMAGE_REHOSTING_PROHIBITED = True``: product images must never be rehosted or cached
    outside official Associates/Creators API terms.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from aiagent_domain.canonical import sha256_bytes

from .contracts import (
    ComplianceSpec,
    ConnectorError,
    ConnectorManifest,
    ConnectorOperationSpec,
    NormalizedObservation,
    OAuthProviderConfig,
    RateLimitSpec,
    redact_url_secrets,
)
from .dispatcher import ConnectorEgressTransport, ExtractedPage, HttpTransportResponse

AMAZON_CREATORS_PROVIDER_ID = "amazon_creators"
AMAZON_CREATORS_ADAPTER_KIND = "amazon_creators"
AMAZON_CREATORS_MANIFEST_VERSION = "1.0.0"
AMAZON_CREATORS_ORIGIN = "https://creatorsapi.amazon"

CREATORS_OAUTH_GRANT_TYPE = "client_credentials"
CREATORS_OAUTH_TOKEN_TTL_S = 3600  # 1-hour Bearer token
CREATORS_OAUTH_SCOPE = "creatorsapi/default"
CREATORS_MAX_ITEMS_PER_REQUEST = 10
CREATORS_MAX_BROWSE_NODES_PER_REQUEST = 10

# Compliance & Terms policy constants
RAW_RESPONSE_RETENTION_PROHIBITED = True
IMAGE_REHOSTING_PROHIBITED = True
UNLICENSED_CACHING_PROHIBITED = True
PA_API_5_DEPRECATED_DATE = "2026-04-30"
PA_API_5_RETIRED_DATE = "2026-05-15"

_ASIN_RE = re.compile(r"^[A-Z0-9]{10}$")
_BROWSE_NODE_ID_RE = re.compile(r"^\d{1,20}$")
_PAAPI5_HOST_RE = re.compile(r"(?i)webservices\.amazon\.[a-z.]+")


@dataclass(frozen=True, slots=True)
class CreatorsMarketplaceSpec:
    """Supported Amazon Creators API marketplace & regional OAuth token endpoint."""

    marketplace: str
    region: str
    currency: str
    locale: str
    token_url: str


AMAZON_CREATORS_MARKETPLACES: dict[str, CreatorsMarketplaceSpec] = {
    "www.amazon.co.jp": CreatorsMarketplaceSpec(
        marketplace="www.amazon.co.jp",
        region="FE",
        currency="JPY",
        locale="ja-JP",
        token_url="https://creatorsapi.auth.us-west-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.com": CreatorsMarketplaceSpec(
        marketplace="www.amazon.com",
        region="NA",
        currency="USD",
        locale="en-US",
        token_url="https://creatorsapi.auth.us-east-1.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.ca": CreatorsMarketplaceSpec(
        marketplace="www.amazon.ca",
        region="NA",
        currency="CAD",
        locale="en-CA",
        token_url="https://creatorsapi.auth.us-east-1.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.com.mx": CreatorsMarketplaceSpec(
        marketplace="www.amazon.com.mx",
        region="NA",
        currency="MXN",
        locale="es-MX",
        token_url="https://creatorsapi.auth.us-east-1.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.co.uk": CreatorsMarketplaceSpec(
        marketplace="www.amazon.co.uk",
        region="EU",
        currency="GBP",
        locale="en-GB",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.de": CreatorsMarketplaceSpec(
        marketplace="www.amazon.de",
        region="EU",
        currency="EUR",
        locale="de-DE",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.fr": CreatorsMarketplaceSpec(
        marketplace="www.amazon.fr",
        region="EU",
        currency="EUR",
        locale="fr-FR",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.it": CreatorsMarketplaceSpec(
        marketplace="www.amazon.it",
        region="EU",
        currency="EUR",
        locale="it-IT",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.es": CreatorsMarketplaceSpec(
        marketplace="www.amazon.es",
        region="EU",
        currency="EUR",
        locale="es-ES",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.in": CreatorsMarketplaceSpec(
        marketplace="www.amazon.in",
        region="EU",
        currency="INR",
        locale="en-IN",
        token_url="https://creatorsapi.auth.eu-south-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
    "www.amazon.com.au": CreatorsMarketplaceSpec(
        marketplace="www.amazon.com.au",
        region="FE",
        currency="AUD",
        locale="en-AU",
        token_url="https://creatorsapi.auth.us-west-2.amazoncognito.com/oauth2/token",  # noqa: S106
    ),
}


def validate_creators_marketplace(marketplace: Any) -> CreatorsMarketplaceSpec:
    """Validate ``x-marketplace`` against supported Creators API marketplaces (fail-closed)."""
    if not isinstance(marketplace, str) or not marketplace.strip():
        raise ConnectorError(
            "CREATORS_UNSUPPORTED_MARKETPLACE",
            "x-marketplace must be a supported Amazon marketplace (e.g. www.amazon.co.jp)",
            http_status=422,
        )
    normalized = marketplace.strip().lower()
    spec = AMAZON_CREATORS_MARKETPLACES.get(normalized)
    if spec is None:
        raise ConnectorError(
            "CREATORS_UNSUPPORTED_MARKETPLACE",
            f"unsupported Amazon Creators marketplace/region: {marketplace!r}",
            http_status=422,
        )
    return spec


def build_creators_request_headers(
    *,
    access_token: str,
    marketplace: str,
) -> dict[str, str]:
    """Build outbound Amazon Creators API headers (Bearer token + ``x-marketplace``)."""
    if not isinstance(access_token, str) or not access_token.strip():
        raise ConnectorError("CREATORS_AUTH_REQUIRED", "Creators API Bearer access token required", http_status=401)
    spec = validate_creators_marketplace(marketplace)
    return {
        "Authorization": f"Bearer {access_token.strip()}",
        "x-marketplace": spec.marketplace,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def compute_creators_response_digest(raw_body: bytes) -> str:
    """Compute SHA-256 digest of a Creators API response without retaining raw bytes."""
    return sha256_bytes(raw_body)


def sanitize_creators_evidence_record(
    *,
    raw_body: bytes,
    source_url: str,
    fetched_at: str,
    operation_id: str,
    marketplace: str,
) -> dict[str, Any]:
    """Return a Terms-compliant metadata-only evidence record (NEVER retains raw response body)."""
    return {
        "sourceProvider": AMAZON_CREATORS_PROVIDER_ID,
        "operationId": operation_id,
        "marketplace": marketplace,
        "sourceUrl": redact_url_secrets(source_url),
        "fetchedAt": fetched_at,
        "rawBodySha256": compute_creators_response_digest(raw_body),
        "rawBodyBytes": len(raw_body),
        "rawResponseRetained": False,
        "rawResponseRetentionProhibited": RAW_RESPONSE_RETENTION_PROHIBITED,
        "imageRehostingProhibited": IMAGE_REHOSTING_PROHIBITED,
        "unlicensedCachingProhibited": UNLICENSED_CACHING_PROHIBITED,
    }


def assert_raw_response_not_retained(record: Mapping[str, Any]) -> None:
    """Guardrail asserting that no raw response body is present in persisted evidence/records."""
    forbidden_keys = {"raw_body", "rawBody", "raw_response", "rawResponse", "raw_json", "rawJson", "response_body"}
    present = forbidden_keys.intersection(record.keys())
    if present:
        raise ConnectorError(
            "CREATORS_RAW_RESPONSE_RETENTION_PROHIBITED",
            f"raw Creators API response retention is prohibited (found keys: {sorted(present)})",
            http_status=403,
        )


def detect_paapi5_deprecation_error(
    *,
    status_code: int,
    payload: Any = None,
    headers: Mapping[str, str] | None = None,
    request_url: str = "",
) -> ConnectorError | None:
    """Detect HTTP 403 PA-API 5.0 ``AccessDeniedException`` / retirement responses.

    Returns a non-retryable fail-closed ``ConnectorError("PA_API_DEPRECATED_USE_CREATORS_API", ...)``
    when PA-API 5 deprecation/retirement is detected (no legacy retry, no scrape fallback).
    """
    if status_code != 403:
        return None

    text_blobs: list[str] = []
    if request_url:
        text_blobs.append(request_url)
    if headers:
        for k, v in headers.items():
            kl = k.lower()
            if kl in {"x-amzn-errortype", "x-amz-apigw-id", "www-authenticate", "server"}:
                text_blobs.append(f"{kl}:{v}")

    if isinstance(payload, Mapping):
        for key in ("__type", "type", "code", "Code", "message", "Message", "reason"):
            val = payload.get(key)
            if isinstance(val, str):
                text_blobs.append(val)
        errors = payload.get("Errors") or payload.get("errors")
        if isinstance(errors, list):
            for err in errors:
                if isinstance(err, Mapping):
                    for key in ("Code", "code", "Message", "message"):
                        val = err.get(key)
                        if isinstance(val, str):
                            text_blobs.append(val)
    elif isinstance(payload, (bytes, bytearray)):
        text_blobs.append(payload.decode("utf-8", errors="replace")[:2048])
    elif isinstance(payload, str):
        text_blobs.append(payload[:2048])

    combined = " ".join(text_blobs)
    lowered = combined.lower()

    is_access_denied = "accessdeniedexception" in lowered or "accessdenied" in lowered
    mentions_paapi = (
        "pa-api" in lowered
        or "paapi" in lowered
        or "productadvertisingapi" in lowered
        or "product advertising api" in lowered
        or "creators api" in lowered
        or "creatorsapi" in lowered
        or "deprecated" in lowered
        or "retired" in lowered
        or bool(_PAAPI5_HOST_RE.search(combined))
    )
    if is_access_denied and mentions_paapi:
        return ConnectorError(
            "PA_API_DEPRECATED_USE_CREATORS_API",
            (
                "PA-API 5.0 is deprecated (2026-04-30) and retired (2026-05-15); "
                "migrate to Amazon Creators API (https://creatorsapi.amazon/catalog/v1/). "
                "Legacy retry and scraping fallback are prohibited."
            ),
            http_status=403,
            retryable=False,
        )
    return None


class AmazonCreatorsTransport:
    """Transport wrapper injecting ``x-marketplace`` header and enforcing PA-API 5 403 fail-closed."""

    def __init__(
        self,
        inner: ConnectorEgressTransport,
        *,
        default_marketplace: str = "www.amazon.co.jp",
    ) -> None:
        self._inner = inner
        self._default_marketplace = validate_creators_marketplace(default_marketplace).marketplace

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
        req_headers = dict(headers)
        outbound_body = body
        marketplace = self._default_marketplace

        # Extract marketplace from JSON body if provided and move it to x-marketplace header.
        if body:
            try:
                parsed_body = json.loads(body.decode("utf-8"))
                if isinstance(parsed_body, dict) and "marketplace" in parsed_body:
                    mp_val = parsed_body.pop("marketplace")
                    marketplace = validate_creators_marketplace(mp_val).marketplace
                    outbound_body = json.dumps(
                        parsed_body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
            except (UnicodeDecodeError, ValueError):
                pass

        if not any(k.lower() == "x-marketplace" for k in req_headers):
            req_headers["x-marketplace"] = marketplace
        else:
            for k, v in list(req_headers.items()):
                if k.lower() == "x-marketplace":
                    req_headers[k] = validate_creators_marketplace(v).marketplace

        resp = await self._inner.send(
            method=method,
            target_url=target_url,
            host_header=host_header,
            headers=req_headers,
            body=outbound_body,
            timeout_s=timeout_s,
            max_response_bytes=max_response_bytes,
            permit=permit,
            expected_origin=expected_origin,
            allow_insecure_for_tests=allow_insecure_for_tests,
        )

        if resp.status == 403:
            parsed_err: Any = resp.body
            try:
                parsed_err = json.loads(resp.body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                pass
            hdr_map = {k.lower(): v for k, v in resp.headers}
            paapi_err = detect_paapi5_deprecation_error(
                status_code=resp.status,
                payload=parsed_err,
                headers=hdr_map,
                request_url=target_url,
            )
            if paapi_err is not None:
                raise paapi_err
        return resp


def _get_ci(mapping: Mapping[str, Any], *keys: str) -> Any:
    """Lookup keys in order (lowerCamelCase first per Creators API v1, fallback PascalCase)."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) and val.strip() else None


def _opt_bool_or_unknown(val: Any) -> bool | str:
    return val if isinstance(val, bool) else "unknown"


def _normalize_money(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, Mapping):
        return None
    amount = _get_ci(obj, "amount", "Amount")
    currency = _opt_str(_get_ci(obj, "currency", "Currency"))
    display_amount = _opt_str(_get_ci(obj, "displayAmount", "DisplayAmount"))
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0:
        return None
    return {
        "amount": amount,
        "currency": currency,
        "displayAmount": display_amount,
    }


def _normalize_offers_v2(item: Mapping[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[str]]:
    """Normalize Creators API ``offersV2`` listings without fabricating missing values."""
    missing: list[str] = []
    offers_v2 = _get_ci(item, "offersV2", "OffersV2")
    if not isinstance(offers_v2, Mapping):
        return [], None, ["offersV2"]

    raw_listings = _get_ci(offers_v2, "listings", "Listings")
    if not isinstance(raw_listings, list) or len(raw_listings) == 0:
        return [], None, ["offersV2.listings"]

    normalized: list[dict[str, Any]] = []
    buybox_offer: dict[str, Any] | None = None

    for listing in raw_listings:
        if not isinstance(listing, Mapping):
            continue
        price_obj = _get_ci(listing, "price", "Price")
        money_obj = _get_ci(price_obj, "money", "Money") if isinstance(price_obj, Mapping) else None
        money = _normalize_money(money_obj) if money_obj is not None else _normalize_money(price_obj)
        saving_basis = (
            _normalize_money(_get_ci(price_obj, "savingBasis", "SavingBasis"))
            if isinstance(price_obj, Mapping)
            else None
        )
        price_per_unit = (
            _normalize_money(_get_ci(price_obj, "pricePerUnit", "PricePerUnit"))
            if isinstance(price_obj, Mapping)
            else None
        )

        avail = _get_ci(listing, "availability", "Availability")
        avail_map = avail if isinstance(avail, Mapping) else {}
        availability = {
            "type": _opt_str(_get_ci(avail_map, "type", "Type")) or "unknown",
            "message": _opt_str(_get_ci(avail_map, "message", "Message")) or "unknown",
            "minOrderQuantity": _get_ci(avail_map, "minOrderQuantity", "MinOrderQuantity"),
            "maxOrderQuantity": _get_ci(avail_map, "maxOrderQuantity", "MaxOrderQuantity"),
        }

        merch = _get_ci(listing, "merchantInfo", "MerchantInfo")
        merch_map = merch if isinstance(merch, Mapping) else {}
        merchant = {
            "id": _opt_str(_get_ci(merch_map, "id", "Id")) or "unknown",
            "name": _opt_str(_get_ci(merch_map, "name", "Name")) or "unknown",
        }

        cond = _get_ci(listing, "condition", "Condition")
        cond_map = cond if isinstance(cond, Mapping) else {}
        condition = {
            "value": _opt_str(_get_ci(cond_map, "value", "Value")) or "unknown",
            "subCondition": _opt_str(_get_ci(cond_map, "subCondition", "SubCondition")) or "unknown",
        }

        deliv = _get_ci(listing, "deliveryInfo", "DeliveryInfo")
        deliv_map = deliv if isinstance(deliv, Mapping) else {}
        shipping = {
            "isPrimeEligible": _opt_bool_or_unknown(_get_ci(deliv_map, "isPrimeEligible", "IsPrimeEligible")),
            "isFreeShippingEligible": _opt_bool_or_unknown(
                _get_ci(deliv_map, "isFreeShippingEligible", "IsFreeShippingEligible")
            ),
            "isAmazonFulfilled": _opt_bool_or_unknown(_get_ci(deliv_map, "isAmazonFulfilled", "IsAmazonFulfilled")),
            "shippingCharges": _normalize_money(_get_ci(deliv_map, "shippingCharges", "ShippingCharges")) or "unknown",
        }

        loyalty = _get_ci(listing, "loyaltyPoints", "LoyaltyPoints")
        points_val: Any = "unknown"
        if isinstance(loyalty, Mapping):
            pts = _get_ci(loyalty, "points", "Points")
            if isinstance(pts, int) and not isinstance(pts, bool) and pts >= 0:
                points_val = pts

        is_bb = _get_ci(listing, "isBuyBoxWinner", "IsBuyBoxWinner")
        is_buybox = is_bb if isinstance(is_bb, bool) else False

        entry = {
            "price": money,
            "savingBasis": saving_basis,
            "pricePerUnit": price_per_unit,
            "availability": availability,
            "merchant": merchant,
            "condition": condition,
            "shipping": shipping,
            "loyaltyPoints": points_val,
            "isBuyBoxWinner": is_buybox,
        }
        normalized.append(entry)
        if is_buybox and buybox_offer is None:
            buybox_offer = entry

    primary = buybox_offer or (normalized[0] if normalized else None)
    if primary is None or primary.get("price") is None:
        missing.append("current_offer_price")
    return normalized, primary, missing


def _normalize_creators_item(raw: Mapping[str, Any], *, obtained_at: str) -> tuple[dict[str, Any], list[str]]:
    missing: list[str] = []
    asin = _opt_str(_get_ci(raw, "asin", "ASIN"))
    if asin is None:
        missing.append("asin")

    detail_url = _opt_str(_get_ci(raw, "detailPageURL", "DetailPageURL"))
    item_info = _get_ci(raw, "itemInfo", "ItemInfo")
    info_map = item_info if isinstance(item_info, Mapping) else {}

    def _display_val(section_keys: tuple[str, ...]) -> str | None:
        sec = _get_ci(info_map, *section_keys)
        if isinstance(sec, Mapping):
            return _opt_str(_get_ci(sec, "displayValue", "DisplayValue"))
        return None

    title = _display_val(("title", "Title"))
    if title is None:
        missing.append("title")

    byline = _get_ci(info_map, "byLineInfo", "ByLineInfo")
    brand = None
    if isinstance(byline, Mapping):
        brand_obj = _get_ci(byline, "brand", "Brand")
        if isinstance(brand_obj, Mapping):
            brand = _opt_str(_get_ci(brand_obj, "displayValue", "DisplayValue"))

    product_info = _get_ci(info_map, "productInfo", "ProductInfo")
    pinfo_map = product_info if isinstance(product_info, Mapping) else {}

    def _pinfo_val(keys: tuple[str, ...]) -> str | None:
        sub = _get_ci(pinfo_map, *keys)
        if isinstance(sub, Mapping):
            return _opt_str(_get_ci(sub, "displayValue", "DisplayValue"))
        return None

    offers_list, current_offer, offer_missing = _normalize_offers_v2(raw)
    missing.extend(offer_missing)

    record = {
        "sourceProvider": AMAZON_CREATORS_PROVIDER_ID,
        "dataKind": "live_creators_offer",
        "obtainedAt": obtained_at,
        "asin": asin,
        "parentAsin": _opt_str(_get_ci(raw, "parentASIN", "parentAsin", "ParentASIN")),
        "detailPageURL": redact_url_secrets(detail_url) if detail_url else None,
        "variant": {
            "asin": asin,
            "title": title,
            "brand": brand,
            "color": _pinfo_val(("color", "Color")),
            "size": _pinfo_val(("size", "Size")),
            "edition": _pinfo_val(("edition", "Edition")),
        },
        "currentOffer": current_offer,
        "offersV2": offers_list,
        "rawResponseRetained": False,
        "imageRehostingProhibited": IMAGE_REHOSTING_PROHIBITED,
    }
    return record, sorted(set(missing))


class AmazonCreatorsAdapter:
    """Amazon Creators API v1 read-only adapter conforming to ``ConnectorAdapterPort``."""

    adapter_kind = AMAZON_CREATORS_ADAPTER_KIND

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None:
        del manifest
        if "marketplace" in arguments and arguments["marketplace"] is not None:
            validate_creators_marketplace(arguments["marketplace"])

        partner_tag = arguments.get("partnerTag")
        if not isinstance(partner_tag, str) or not partner_tag.strip():
            raise ConnectorError(
                "CREATORS_PARTNER_TAG_REQUIRED",
                "partnerTag is required in lowerCamelCase JSON body",
                http_status=422,
            )

        if op.operation_id == "get_items":
            item_ids = arguments.get("itemIds")
            if not isinstance(item_ids, list) or len(item_ids) == 0:
                raise ConnectorError(
                    "CREATORS_INVALID_INPUT", "get_items requires non-empty itemIds list", http_status=422
                )
            if len(item_ids) > CREATORS_MAX_ITEMS_PER_REQUEST:
                raise ConnectorError(
                    "CREATORS_MAX_ITEMS_EXCEEDED",
                    f"get_items accepts at most {CREATORS_MAX_ITEMS_PER_REQUEST} itemIds",
                    http_status=422,
                )
            for asin in item_ids:
                if not isinstance(asin, str) or not _ASIN_RE.fullmatch(asin):
                    raise ConnectorError("CREATORS_INVALID_ASIN", f"invalid ASIN in itemIds: {asin!r}", http_status=422)
            return None

        if op.operation_id == "search_items":
            item_count = arguments.get("itemCount")
            if item_count is not None and (
                isinstance(item_count, bool)
                or not isinstance(item_count, int)
                or not (1 <= item_count <= CREATORS_MAX_ITEMS_PER_REQUEST)
            ):
                raise ConnectorError(
                    "CREATORS_MAX_ITEMS_EXCEEDED",
                    f"search_items itemCount must be an integer between 1 and {CREATORS_MAX_ITEMS_PER_REQUEST}",
                    http_status=422,
                )
            search_keys = ("keywords", "actor", "artist", "author", "brand", "browseNodeId", "title")
            if not any(isinstance(arguments.get(k), str) and arguments[k].strip() for k in search_keys):
                raise ConnectorError(
                    "CREATORS_INVALID_INPUT",
                    "search_items requires at least one search filter (e.g. keywords, brand, browseNodeId)",
                    http_status=422,
                )
            return None

        if op.operation_id == "get_variations":
            asin = arguments.get("asin")
            if not isinstance(asin, str) or not _ASIN_RE.fullmatch(asin):
                raise ConnectorError(
                    "CREATORS_INVALID_ASIN", "get_variations requires a valid 10-char ASIN", http_status=422
                )
            return None

        if op.operation_id == "get_browse_nodes":
            node_ids = arguments.get("browseNodeIds")
            if not isinstance(node_ids, list) or len(node_ids) == 0:
                raise ConnectorError(
                    "CREATORS_INVALID_INPUT",
                    "get_browse_nodes requires non-empty browseNodeIds list",
                    http_status=422,
                )
            if len(node_ids) > CREATORS_MAX_BROWSE_NODES_PER_REQUEST:
                raise ConnectorError(
                    "CREATORS_MAX_BROWSE_NODES_EXCEEDED",
                    f"get_browse_nodes accepts at most {CREATORS_MAX_BROWSE_NODES_PER_REQUEST} browseNodeIds",
                    http_status=422,
                )
            for nid in node_ids:
                if not isinstance(nid, str) or not _BROWSE_NODE_ID_RE.fullmatch(nid):
                    raise ConnectorError(
                        "CREATORS_INVALID_BROWSE_NODE_ID", f"invalid browseNodeId: {nid!r}", http_status=422
                    )
            return None

        raise ConnectorError(
            "CREATORS_UNKNOWN_OPERATION", f"unsupported Creators operation: {op.operation_id!r}", http_status=422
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
        del manifest
        base_conditions: dict[str, Any] = {
            "source_provider": AMAZON_CREATORS_PROVIDER_ID,
            "data_kind": "live_creators_offer",
            "raw_response_retention_prohibited": RAW_RESPONSE_RETENTION_PROHIBITED,
            "raw_response_retained": False,
            "image_rehosting_prohibited": IMAGE_REHOSTING_PROHIBITED,
            "unlicensed_caching_prohibited": UNLICENSED_CACHING_PROHIBITED,
            "tos_approved_default": False,
        }
        if not isinstance(payload, Mapping):
            return ExtractedPage(
                items=[],
                conditions=base_conditions,
                missing_fields=["payload"],
                claim_kind="unverified",
                partial_reason="CREATORS_MALFORMED_PAYLOAD",
            )

        # Defense-in-depth: detect PA-API 5 deprecation even if an error payload reaches extract_page.
        paapi_err = detect_paapi5_deprecation_error(
            status_code=403, payload=payload, headers=headers, request_url=request_url
        )
        if paapi_err is not None:
            raise paapi_err

        raw_items: list[Any] = []
        if op.operation_id == "search_items":
            sr = _get_ci(payload, "searchResult", "SearchResult")
            if isinstance(sr, Mapping):
                base_conditions["total_result_count"] = _get_ci(sr, "totalResultCount", "TotalResultCount")
                arr = _get_ci(sr, "items", "Items")
                if isinstance(arr, list):
                    raw_items = arr
        elif op.operation_id == "get_items":
            ir = _get_ci(payload, "itemsResult", "ItemsResult")
            if isinstance(ir, Mapping):
                arr = _get_ci(ir, "items", "Items")
                if isinstance(arr, list):
                    raw_items = arr
        elif op.operation_id == "get_variations":
            vr = _get_ci(payload, "variationsResult", "VariationsResult")
            if isinstance(vr, Mapping):
                vs = _get_ci(vr, "variationSummary", "VariationSummary")
                if isinstance(vs, Mapping):
                    base_conditions["variation_count"] = _get_ci(vs, "variationCount", "VariationCount")
                arr = _get_ci(vr, "items", "Items")
                if isinstance(arr, list):
                    raw_items = arr
        elif op.operation_id == "get_browse_nodes":
            bnr = _get_ci(payload, "browseNodesResult", "BrowseNodesResult")
            nodes = _get_ci(bnr, "browseNodes", "BrowseNodes") if isinstance(bnr, Mapping) else None
            items: list[dict[str, Any]] = []
            if isinstance(nodes, list):
                for node in nodes:
                    if not isinstance(node, Mapping):
                        continue
                    items.append(
                        {
                            "sourceProvider": AMAZON_CREATORS_PROVIDER_ID,
                            "dataKind": "browse_node",
                            "obtainedAt": fetched_at,
                            "id": _opt_str(_get_ci(node, "id", "Id")),
                            "displayName": _opt_str(_get_ci(node, "displayName", "DisplayName")),
                            "contextFreeName": _opt_str(_get_ci(node, "contextFreeName", "ContextFreeName")),
                            "isRoot": _get_ci(node, "isRoot", "IsRoot"),
                            "rawResponseRetained": False,
                        }
                    )
            return ExtractedPage(
                items=items,
                conditions=base_conditions,
                missing_fields=["browseNodes"] if not items else [],
                event_at=fetched_at,
                claim_kind="observed",
            )

        items_out: list[dict[str, Any]] = []
        missing_all: set[str] = set()
        for raw_item in raw_items:
            if not isinstance(raw_item, Mapping):
                continue
            rec, miss = _normalize_creators_item(raw_item, obtained_at=fetched_at)
            items_out.append(rec)
            missing_all.update(miss)

        api_errors = _get_ci(payload, "errors", "Errors")
        partial_reason: str | None = None
        if isinstance(api_errors, list) and api_errors:
            base_conditions["upstream_error_count"] = len(api_errors)
            partial_reason = "CREATORS_PARTIAL_ERRORS"

        return ExtractedPage(
            items=items_out,
            conditions=base_conditions,
            missing_fields=sorted(missing_all),
            event_at=fetched_at,
            claim_kind="observed",
            partial_reason=partial_reason,
        )


def build_amazon_creators_manifest(
    *,
    origin: str = AMAZON_CREATORS_ORIGIN,
    tos_approved: bool = False,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Build the static Amazon Creators API v1 ``ConnectorManifest``.

    ``tos_approved`` defaults to ``False`` and MUST remain disabled until explicit
    Owner / Amazon Associates entitlement and 10 qualifying sales / 30d approval are attested.
    """
    marketplaces_enum = sorted(AMAZON_CREATORS_MARKETPLACES)
    return ConnectorManifest(
        provider_id=AMAZON_CREATORS_PROVIDER_ID,
        version=AMAZON_CREATORS_MANIFEST_VERSION,
        display_name="Amazon Creators API v1 (Compliance-Gated Official Offers & Catalog)",
        adapter_kind=AMAZON_CREATORS_ADAPTER_KIND,
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id="search_items",
                method="POST",
                path_pattern="/catalog/v1/searchItems",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "partnerTag": {"type": "string", "minLength": 1, "maxLength": 128},
                        "marketplace": {"type": "string", "enum": marketplaces_enum},
                        "keywords": {"type": "string", "minLength": 1, "maxLength": 256},
                        "brand": {"type": "string", "minLength": 1, "maxLength": 128},
                        "title": {"type": "string", "minLength": 1, "maxLength": 256},
                        "browseNodeId": {"type": "string", "pattern": "^\\d{1,20}$"},
                        "searchIndex": {"type": "string", "minLength": 1, "maxLength": 64},
                        "itemCount": {"type": "integer", "minimum": 1, "maximum": CREATORS_MAX_ITEMS_PER_REQUEST},
                        "itemPage": {"type": "integer", "minimum": 1, "maximum": 10},
                        "sortBy": {"type": "string", "minLength": 1, "maxLength": 64},
                        "condition": {"type": "string", "enum": ["Any", "New", "Used", "Collectible", "Refurbished"]},
                        "resources": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 40},
                    },
                    "required": ["partnerTag"],
                },
                output_schema={"type": "object"},
                scope=CREATORS_OAUTH_SCOPE,
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                rate_limit=RateLimitSpec(
                    requests_per_window=10, window_seconds=10, max_concurrency=1, max_retries=0, retry_after_cap_s=30.0
                ),
                max_bytes=1_048_576,
                max_pages=1,
                max_items=CREATORS_MAX_ITEMS_PER_REQUEST,
                deadline_s=15.0,
            ),
            ConnectorOperationSpec(
                operation_id="get_items",
                method="POST",
                path_pattern="/catalog/v1/getItems",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "partnerTag": {"type": "string", "minLength": 1, "maxLength": 128},
                        "marketplace": {"type": "string", "enum": marketplaces_enum},
                        "itemIds": {
                            "type": "array",
                            "items": {"type": "string", "pattern": "^[A-Z0-9]{10}$"},
                            "minItems": 1,
                            "maxItems": CREATORS_MAX_ITEMS_PER_REQUEST,
                        },
                        "itemIdType": {"type": "string", "enum": ["ASIN"]},
                        "condition": {"type": "string", "enum": ["Any", "New", "Used", "Collectible", "Refurbished"]},
                        "resources": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 40},
                    },
                    "required": ["partnerTag", "itemIds"],
                },
                output_schema={"type": "object"},
                scope=CREATORS_OAUTH_SCOPE,
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                rate_limit=RateLimitSpec(
                    requests_per_window=10, window_seconds=10, max_concurrency=1, max_retries=0, retry_after_cap_s=30.0
                ),
                max_bytes=1_048_576,
                max_pages=1,
                max_items=CREATORS_MAX_ITEMS_PER_REQUEST,
                deadline_s=15.0,
            ),
            ConnectorOperationSpec(
                operation_id="get_variations",
                method="POST",
                path_pattern="/catalog/v1/getVariations",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "partnerTag": {"type": "string", "minLength": 1, "maxLength": 128},
                        "marketplace": {"type": "string", "enum": marketplaces_enum},
                        "asin": {"type": "string", "pattern": "^[A-Z0-9]{10}$"},
                        "variationCount": {"type": "integer", "minimum": 1, "maximum": 10},
                        "variationPage": {"type": "integer", "minimum": 1, "maximum": 10},
                        "resources": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 40},
                    },
                    "required": ["partnerTag", "asin"],
                },
                output_schema={"type": "object"},
                scope=CREATORS_OAUTH_SCOPE,
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                rate_limit=RateLimitSpec(
                    requests_per_window=10, window_seconds=10, max_concurrency=1, max_retries=0, retry_after_cap_s=30.0
                ),
                max_bytes=1_048_576,
                max_pages=1,
                max_items=10,
                deadline_s=15.0,
            ),
            ConnectorOperationSpec(
                operation_id="get_browse_nodes",
                method="POST",
                path_pattern="/catalog/v1/getBrowseNodes",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "partnerTag": {"type": "string", "minLength": 1, "maxLength": 128},
                        "marketplace": {"type": "string", "enum": marketplaces_enum},
                        "browseNodeIds": {
                            "type": "array",
                            "items": {"type": "string", "pattern": "^\\d{1,20}$"},
                            "minItems": 1,
                            "maxItems": CREATORS_MAX_BROWSE_NODES_PER_REQUEST,
                        },
                        "languagesOfPreference": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
                        "resources": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 20},
                    },
                    "required": ["partnerTag", "browseNodeIds"],
                },
                output_schema={"type": "object"},
                scope=CREATORS_OAUTH_SCOPE,
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                rate_limit=RateLimitSpec(
                    requests_per_window=10, window_seconds=10, max_concurrency=1, max_retries=0, retry_after_cap_s=30.0
                ),
                max_bytes=524_288,
                max_pages=1,
                max_items=CREATORS_MAX_BROWSE_NODES_PER_REQUEST,
                deadline_s=15.0,
            ),
        ),
        oauth_config=OAuthProviderConfig(
            authorization_url="https://creatorsapi.auth.us-west-2.amazoncognito.com/oauth2/authorize",
            token_url="https://creatorsapi.auth.us-west-2.amazoncognito.com/oauth2/token",  # noqa: S106
            allowed_redirect_uris=("https://localhost/v1/connectors/oauth/callback",),
            allowed_scopes=(CREATORS_OAUTH_SCOPE,),
            allow_insecure_for_tests=allow_insecure_for_tests,
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            raw_response_retention="digest_only",
            evidence_ref=(
                "amazon-creators-api-v1-requires-owner-associates-entitlement-"
                "and-10-qualifying-sales-30d-raw-response-prohibited-2026-12-13"
            ),
            tos_approved=tos_approved,
            reviewed_at="2026-12-13T00:00:00Z",
            expires_at="2027-12-13T00:00:00Z",
        ),
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


AMAZON_CREATORS_MANIFEST: ConnectorManifest = build_amazon_creators_manifest(tos_approved=False)
