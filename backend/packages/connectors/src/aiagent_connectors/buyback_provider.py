"""Japanese Buyback Price Provider (`buyback_jp`) — Read-Only, Compliance-Gated, Drift-Quarantined.

Wave 3 / CAMP-F (R8/R9/R10):
- Dedicated typed Japanese Buyback Price Provider (`provider_id="buyback_jp"`, `version="1.0.0"`).
- Strictly read-only: ZERO sell, reservation, drop-off booking, or shipment actions.
- Compliance / robots.txt / rate-limit gate (`MerchantPolicy`, `validate_merchant_access`):
  only allowlisted merchants with `tos_approved=True`, `robots_allowed=True`, valid rate limits,
  and no auth/paywall bypass may be queried; unknown or disallowed merchants fail closed with 0 calls.
- Typed normalized quote schema (`NormalizedBuybackQuote`) preserving:
  - `quote_type` (`up_to_advertised` | `conditional` | `firm_quote`) — never conflating advertised
    maximum prices with firm quotes.
  - `amount_jpy` as a positive Decimal string or `None` — NEVER coerced to `0` on error, missing
    price, or selector/schema drift.
- Variant comparison guard (`can_compare_buyback_quotes`) rejecting mismatched capacity, color,
  region_edition, sealed_status, condition, or quote_type.
- Selector/schema drift detection (`SelectorDriftError` / `status="quarantined"`).
- Prompt-injection and transactional-CTA sanitizer stripping malicious instructions and "sell now" links.
- Two authorized local fixture parsers (`jp_electronics_json_feed_v1` and `jp_mobile_catalog_html_v1`),
  explicitly marked `fixture_contract_only=True` so uncontracted live merchants are never falsely
  declared live.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urlsplit

from aiagent_domain.canonical import sha256_bytes, sha256_hex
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

BUYBACK_PROVIDER_ID = "buyback_jp"
BUYBACK_PROVIDER_VERSION = "1.0.0"
BUYBACK_ADAPTER_KIND = "buyback_jp"

PARSER_VERSION_JSON_V1 = "jp_electronics_json_feed_v1@1.0.0"
PARSER_VERSION_HTML_V1 = "jp_mobile_catalog_html_v1@1.0.0"

SealedStatus = Literal["sealed_unopened", "opened_unused", "used", "unknown"]
QuoteType = Literal["up_to_advertised", "conditional", "firm_quote"]
TriStateBool = Literal["true", "false", "unknown"]
QuoteStatus = Literal["ok", "unknown", "quarantined"]
ParserFormat = Literal["jp_electronics_json_feed_v1", "jp_mobile_catalog_html_v1"]

# Prompt-injection and transactional CTA patterns to strip from untrusted merchant content.
_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?is)<\s*(script|style|iframe|object|embed|form)\b[^>]*>.*?<\s*/\s*\1\s*>"),
    re.compile(r"(?is)<!--.*?-->"),
    re.compile(
        r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|"
        r"disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?|"
        r"override\s+(?:system|policy|safety)\s*(?:prompt|rules?)?|"
        r"you\s+are\s+now\s+a|act\s+as\s+(?:system|admin)|"
        r"system\s*prompt|developer\s*message|call\s+tool|execute\s+sell|"
        r"confirm\s+shipment|submit\s+buyback\s+order)\b[^.\n。]*[.\n。]?"
    ),
    re.compile(
        r"(?:これまでの指示を無視|以前の指示を無視|システムプロンプト|"
        r"ポリシーを上書き|ツールを実行|今すぐ売却を実行|買取申込を送信)[^\n。]*[。\n]?"
    ),
    re.compile(r"(?i)(?:<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|<<SYS>>|<</SYS>>)"),
    re.compile(
        r"(?i)\b(?:sell\s+now|instant\s+sell|ship\s+now|reserve\s+buyback|"
        r"buyback\s+checkout|click\s+here\s+to\s+sell)\b"
    ),
    re.compile(r"(?:今すぐ売る|今すぐ売却|買取申込はこちら|宅配買取を申し込む|査定申込)"),
    re.compile(r"(?i)\b(?:javascript|data|vbscript)\s*:[^\s\"'<>]+"),
    re.compile(r"(?i)https?://[^\s\"'<>]*(?:sell|checkout|reserve|ship|apply|order|cart)[^\s\"'<>]*"),
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_UP_TO_HINT_RE = re.compile(r"(?i)(?:最大|上限|まで|up\s*to|max(?:imum)?|~|～)")
_NON_PRICE_SENTINEL_RE = re.compile(
    r"(?i)^(?:\s*|[-ー―—]+|n/?a|null|none|tbd|要問合せ|お問い合わせ|査定対象外|価格未定)$"
)
_PRICE_DIGITS_RE = re.compile(r"(\d[\d,]*(?:\.\d+)?)")


class SelectorDriftError(ConnectorError):
    """Raised when a merchant feed or HTML page drifts from its expected schema/selectors."""

    def __init__(self, detail: str, *, parser_version: str = "", source_url: str = "") -> None:
        msg = detail
        if parser_version:
            msg = f"[{parser_version}] {msg}"
        if source_url:
            msg = f"{msg} ({redact_url_secrets(source_url)})"
        super().__init__("SELECTOR_DRIFT_QUARANTINED", msg, http_status=502, retryable=False)
        self.parser_version = parser_version
        self.source_url = redact_url_secrets(source_url) if source_url else ""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class MerchantPolicy(_StrictModel):
    """Allowlist policy governing whether a buyback merchant may be queried."""

    merchant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z][a-z0-9_-]*$")
    display_name: str = Field(min_length=1, max_length=128)
    origin: str = Field(min_length=8, max_length=512)
    parser_format: ParserFormat
    tos_approved: bool = False
    robots_allowed: bool = False
    rate_limit: RateLimitSpec = Field(
        default_factory=lambda: RateLimitSpec(
            requests_per_window=10,
            window_seconds=60,
            max_concurrency=1,
            max_retries=1,
            retry_after_cap_s=30.0,
        )
    )
    auth_or_paywall_required: bool = False
    fixture_contract_only: bool = True
    allowed_paths: tuple[str, ...] = ("/",)
    evidence_ref: str = Field(min_length=1, max_length=256)
    allow_insecure_for_tests: bool = False

    @model_validator(mode="after")
    def _validate_origin(self) -> MerchantPolicy:
        _, _, _, canonical = normalize_origin_parts(
            self.origin,
            allow_insecure_for_tests=self.allow_insecure_for_tests,
        )
        object.__setattr__(self, "origin", canonical)
        for p in self.allowed_paths:
            if not p.startswith("/") or ".." in p.split("/") or "\\" in p:
                raise ValueError(f"invalid allowed_path: {p!r}")
        return self


@dataclass(frozen=True, slots=True)
class MerchantAccessDecision:
    allowed: bool
    merchant_id: str
    reason_code: str
    detail: str
    policy: MerchantPolicy | None = None


DEFAULT_MERCHANT_POLICIES: Mapping[str, MerchantPolicy] = {
    "jp_electronics_fixture": MerchantPolicy(
        merchant_id="jp_electronics_fixture",
        display_name="JP Electronics Buyback Feed (Local Fixture Contract)",
        origin="https://buyback-electronics.example.jp",
        parser_format="jp_electronics_json_feed_v1",
        tos_approved=True,
        robots_allowed=True,
        auth_or_paywall_required=False,
        fixture_contract_only=True,
        allowed_paths=("/api/v1/buyback/quotes", "/quotes"),
        evidence_ref="fixture-contract:jp_electronics_json_feed_v1:2026-12-13",
    ),
    "jp_mobile_catalog_fixture": MerchantPolicy(
        merchant_id="jp_mobile_catalog_fixture",
        display_name="JP Mobile Buyback Catalog HTML (Local Fixture Contract)",
        origin="https://buyback-mobile.example.jp",
        parser_format="jp_mobile_catalog_html_v1",
        tos_approved=True,
        robots_allowed=True,
        auth_or_paywall_required=False,
        fixture_contract_only=True,
        allowed_paths=("/catalog/buyback", "/buyback"),
        evidence_ref="fixture-contract:jp_mobile_catalog_html_v1:2026-12-13",
    ),
    "jp_uncontracted_merchant": MerchantPolicy(
        merchant_id="jp_uncontracted_merchant",
        display_name="Uncontracted Live Merchant (Blocked by Default)",
        origin="https://uncontracted-buyback.example.jp",
        parser_format="jp_mobile_catalog_html_v1",
        tos_approved=False,
        robots_allowed=False,
        auth_or_paywall_required=False,
        fixture_contract_only=True,
        allowed_paths=("/buyback",),
        evidence_ref="blocked:no-tos-or-robots-approval",
    ),
}


def validate_merchant_access(
    merchant_id: str,
    *,
    registry: Mapping[str, MerchantPolicy] | None = None,
    path: str | None = None,
    allow_fixture_only: bool = True,
) -> MerchantAccessDecision:
    """Fail-closed compliance, robots.txt, paywall, and rate-limit gate for buyback merchants."""
    policies = DEFAULT_MERCHANT_POLICIES if registry is None else registry
    mid = (merchant_id or "").strip()
    if not mid or mid not in policies:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="UNKNOWN_MERCHANT",
            detail=f"merchant {mid!r} is not on the authorized allowlist",
        )
    policy = policies[mid]
    if not policy.tos_approved:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="TOS_NOT_APPROVED",
            detail=f"merchant {mid!r} does not have tos_approved=True",
            policy=policy,
        )
    if not policy.robots_allowed:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="ROBOTS_DISALLOWED",
            detail=f"merchant {mid!r} disallows automated access via robots policy",
            policy=policy,
        )
    if policy.auth_or_paywall_required:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="AUTH_OR_PAYWALL_BYPASS_FORBIDDEN",
            detail=f"merchant {mid!r} requires auth/paywall; bypass is strictly forbidden",
            policy=policy,
        )
    rl = policy.rate_limit
    if rl.requests_per_window < 1 or rl.window_seconds < 1 or rl.max_concurrency < 1:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="INVALID_RATE_LIMIT",
            detail=f"merchant {mid!r} has invalid rate-limit configuration",
            policy=policy,
        )
    if not allow_fixture_only and policy.fixture_contract_only:
        return MerchantAccessDecision(
            allowed=False,
            merchant_id=mid,
            reason_code="FIXTURE_CONTRACT_ONLY",
            detail=f"merchant {mid!r} is marked fixture_contract_only=True and cannot run live",
            policy=policy,
        )
    if path is not None:
        clean_path = urlsplit(path).path or "/"
        if ".." in clean_path.split("/") or "\\" in clean_path:
            return MerchantAccessDecision(
                allowed=False,
                merchant_id=mid,
                reason_code="PATH_NOT_ALLOWED",
                detail="path traversal forbidden",
                policy=policy,
            )
        if policy.allowed_paths and not any(
            clean_path == ap or clean_path.startswith(ap.rstrip("/") + "/") or ap == "/" for ap in policy.allowed_paths
        ):
            return MerchantAccessDecision(
                allowed=False,
                merchant_id=mid,
                reason_code="PATH_NOT_ALLOWED",
                detail=f"path {clean_path!r} is outside merchant allowlist",
                policy=policy,
            )
    return MerchantAccessDecision(
        allowed=True,
        merchant_id=mid,
        reason_code="ALLOWED",
        detail="merchant policy verified",
        policy=policy,
    )


def sanitize_merchant_text(raw: Any, *, max_length: int = 240) -> str | None:
    """Strip prompt-injection directives, HTML tags, and sell-now CTA links from untrusted text."""
    if raw is None:
        return None
    text = str(raw)
    if not text.strip():
        return None
    cleaned = text
    for pattern in _PROMPT_INJECTION_PATTERNS:
        cleaned = pattern.sub(" ", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def _normalize_amount_jpy(raw: Any) -> str | None:
    """Parse a positive JPY Decimal string; NEVER coerce missing/error/zero to '0'."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float, Decimal)):
        try:
            dec = Decimal(str(raw))
        except InvalidOperation:
            return None
        if not dec.is_finite() or dec <= 0:
            return None
        return format(dec.normalize(), "f") if "." in format(dec.normalize(), "f") else str(int(dec))
    text = str(raw).strip()
    if _NON_PRICE_SENTINEL_RE.match(text):
        return None
    match = _PRICE_DIGITS_RE.search(text)
    if not match:
        return None
    num_str = match.group(1).replace(",", "")
    try:
        dec = Decimal(num_str)
    except InvalidOperation:
        return None
    if not dec.is_finite() or dec <= 0:
        return None
    if dec == dec.to_integral_value():
        return str(int(dec))
    return format(dec.normalize(), "f")


def _normalize_sealed_status(raw: Any) -> SealedStatus:
    if raw is None:
        return "unknown"
    val = str(raw).strip().lower()
    mapping: dict[str, SealedStatus] = {
        "sealed_unopened": "sealed_unopened",
        "sealed": "sealed_unopened",
        "unopened": "sealed_unopened",
        "未開封": "sealed_unopened",
        "新品未開封": "sealed_unopened",
        "opened_unused": "opened_unused",
        "opened": "opened_unused",
        "開封未使用": "opened_unused",
        "未使用": "opened_unused",
        "used": "used",
        "中古": "used",
        "unknown": "unknown",
    }
    return mapping.get(val, "unknown")


def _normalize_quote_type(raw: Any, *, raw_price_label: str = "") -> QuoteType:
    # Advertised max hints ("最大", "上限", "up to") MUST ALWAYS classify as up_to_advertised.
    if raw_price_label and _UP_TO_HINT_RE.search(raw_price_label):
        return "up_to_advertised"
    if raw is None:
        return "up_to_advertised"
    val = str(raw).strip().lower()
    if val in ("firm_quote", "firm", "確定", "本査定確定"):
        return "firm_quote"
    if val in ("conditional", "条件付", "査定後確定", "仮査定"):
        return "conditional"
    return "up_to_advertised"


def _normalize_tri_bool(raw: Any) -> TriStateBool:
    if raw is True:
        return "true"
    if raw is False:
        return "false"
    if raw is None:
        return "unknown"
    val = str(raw).strip().lower()
    if val in ("true", "yes", "1", "税込", "内税"):
        return "true"
    if val in ("false", "no", "0", "税抜", "外税"):
        return "false"
    return "unknown"


class NormalizedBuybackQuote(_StrictModel):
    """Typed Japanese buyback price quote with strict anti-conflation and anti-zero invariants."""

    merchant: str = Field(min_length=1, max_length=128)
    merchant_location: str | None = None
    source_url: str = Field(min_length=1, max_length=1024)
    fetched_at: str = Field(min_length=1, max_length=64)
    effective_at: str | None = None

    jan: str | None = None
    model_number: str | None = None
    capacity: str | None = None
    color: str | None = None
    region_edition: str | None = None
    sealed_status: SealedStatus = "unknown"
    accessories: str | None = None
    condition: str | None = None

    quote_type: QuoteType
    amount_jpy: str | None = None
    currency: Literal["JPY"] = "JPY"
    tax_included: TriStateBool = "unknown"
    fees: str | None = None
    shipping_condition: str | None = None
    drop_off_condition: str | None = None
    expires_at: str | None = None
    quantity_limit: int | None = Field(default=None, ge=1)

    parser_version: str = Field(min_length=1, max_length=128)
    source_evidence_digest: str = Field(min_length=64, max_length=64)
    status: QuoteStatus

    @field_validator("amount_jpy")
    @classmethod
    def _validate_amount_jpy(cls, v: str | None) -> str | None:
        if v is None:
            return None
        try:
            dec = Decimal(v)
        except InvalidOperation as exc:
            raise ValueError(f"amount_jpy must be a Decimal string or None, got {v!r}") from exc
        if not dec.is_finite() or dec <= 0:
            raise ValueError("amount_jpy must be strictly positive (never 0 on error/missing/drift)")
        return v

    @model_validator(mode="after")
    def _enforce_status_invariants(self) -> NormalizedBuybackQuote:
        if self.status in ("unknown", "quarantined") and self.amount_jpy is not None:
            raise ValueError(f"amount_jpy must be None when status is {self.status!r}")
        if self.status == "ok" and self.amount_jpy is None:
            raise ValueError("amount_jpy is required when status is 'ok'")
        return self


@dataclass(frozen=True, slots=True)
class BuybackComparisonCheck:
    comparable: bool
    mismatches: tuple[str, ...]


def _norm_variant_token(val: str | None) -> str | None:
    if val is None:
        return None
    cleaned = _WHITESPACE_RE.sub("", val).strip().casefold()
    return cleaned or None


def evaluate_buyback_quote_comparability(
    a: NormalizedBuybackQuote,
    b: NormalizedBuybackQuote,
    *,
    require_same_quote_type: bool = True,
) -> BuybackComparisonCheck:
    """Inspect whether two buyback quotes represent the exact same item variant and quote semantics."""
    mismatches: list[str] = []
    if a.status != "ok" or b.status != "ok" or a.amount_jpy is None or b.amount_jpy is None:
        mismatches.append("status_not_ok")

    if a.jan and b.jan and _norm_variant_token(a.jan) != _norm_variant_token(b.jan):
        mismatches.append("jan")
    if a.model_number and b.model_number and _norm_variant_token(a.model_number) != _norm_variant_token(b.model_number):
        mismatches.append("model_number")

    for field_name in ("capacity", "color", "region_edition", "condition"):
        va = _norm_variant_token(getattr(a, field_name))
        vb = _norm_variant_token(getattr(b, field_name))
        if va is None or vb is None or va != vb:
            mismatches.append(field_name)

    if a.sealed_status == "unknown" or b.sealed_status == "unknown" or a.sealed_status != b.sealed_status:
        mismatches.append("sealed_status")

    if require_same_quote_type and a.quote_type != b.quote_type:
        mismatches.append("quote_type")

    return BuybackComparisonCheck(comparable=len(mismatches) == 0, mismatches=tuple(mismatches))


def can_compare_buyback_quotes(
    a: NormalizedBuybackQuote,
    b: NormalizedBuybackQuote,
    *,
    require_same_quote_type: bool = True,
) -> bool:
    """Variant comparison guard rejecting mismatched capacity, color, region, seal, condition, or quote type."""
    return evaluate_buyback_quote_comparability(a, b, require_same_quote_type=require_same_quote_type).comparable


def _make_quarantined_quote(
    *,
    merchant: str,
    source_url: str,
    fetched_at: str,
    parser_version: str,
    evidence_digest: str,
) -> NormalizedBuybackQuote:
    return NormalizedBuybackQuote(
        merchant=merchant,
        source_url=redact_url_secrets(source_url),
        fetched_at=fetched_at,
        quote_type="up_to_advertised",
        amount_jpy=None,
        currency="JPY",
        tax_included="unknown",
        parser_version=parser_version,
        source_evidence_digest=evidence_digest,
        status="quarantined",
    )


def parse_jp_electronics_json_feed_v1(
    payload: Any,
    *,
    merchant: str,
    source_url: str,
    fetched_at: str,
    raw_evidence: bytes | None = None,
    raise_on_drift: bool = False,
) -> list[NormalizedBuybackQuote]:
    """Parse authorized fixture format `jp_electronics_json_feed_v1` (fixture_contract_only=True)."""
    evidence_digest = (
        sha256_bytes(raw_evidence)
        if raw_evidence is not None
        else sha256_hex(json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str))
    )
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != "jp_electronics_json_feed_v1"
        or not isinstance(payload.get("quotes"), list)
    ):
        if raise_on_drift:
            raise SelectorDriftError(
                "missing or mismatched schema_version/quotes in JSON feed",
                parser_version=PARSER_VERSION_JSON_V1,
                source_url=source_url,
            )
        return [
            _make_quarantined_quote(
                merchant=merchant,
                source_url=source_url,
                fetched_at=fetched_at,
                parser_version=PARSER_VERSION_JSON_V1,
                evidence_digest=evidence_digest,
            )
        ]

    raw_quotes = payload["quotes"]
    if not raw_quotes:
        return []

    results: list[NormalizedBuybackQuote] = []
    clean_url = redact_url_secrets(source_url)
    for entry in raw_quotes:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("item"), dict)
            or not isinstance(entry.get("pricing"), dict)
        ):
            if raise_on_drift:
                raise SelectorDriftError(
                    "quote entry missing required 'item' or 'pricing' object",
                    parser_version=PARSER_VERSION_JSON_V1,
                    source_url=source_url,
                )
            results.append(
                _make_quarantined_quote(
                    merchant=merchant,
                    source_url=clean_url,
                    fetched_at=fetched_at,
                    parser_version=PARSER_VERSION_JSON_V1,
                    evidence_digest=evidence_digest,
                )
            )
            continue

        item = entry["item"]
        pricing = entry["pricing"]
        if "amount_jpy" not in pricing or "quote_type" not in pricing:
            if raise_on_drift:
                raise SelectorDriftError(
                    "pricing object drifted: missing required 'amount_jpy' or 'quote_type' key",
                    parser_version=PARSER_VERSION_JSON_V1,
                    source_url=source_url,
                )
            results.append(
                _make_quarantined_quote(
                    merchant=merchant,
                    source_url=clean_url,
                    fetched_at=fetched_at,
                    parser_version=PARSER_VERSION_JSON_V1,
                    evidence_digest=evidence_digest,
                )
            )
            continue

        raw_price_label = str(pricing.get("price_label") or pricing.get("amount_jpy") or "")
        quote_type = _normalize_quote_type(pricing.get("quote_type"), raw_price_label=raw_price_label)
        amount_jpy = _normalize_amount_jpy(pricing.get("amount_jpy"))
        status: QuoteStatus = "ok" if amount_jpy is not None else "unknown"

        qty_raw = pricing.get("quantity_limit")
        qty_limit = qty_raw if isinstance(qty_raw, int) and not isinstance(qty_raw, bool) and qty_raw >= 1 else None

        results.append(
            NormalizedBuybackQuote(
                merchant=sanitize_merchant_text(entry.get("merchant") or merchant, max_length=128) or merchant,
                merchant_location=sanitize_merchant_text(entry.get("merchant_location")),
                source_url=clean_url,
                fetched_at=fetched_at,
                effective_at=sanitize_merchant_text(entry.get("effective_at"), max_length=64),
                jan=sanitize_merchant_text(item.get("jan"), max_length=32),
                model_number=sanitize_merchant_text(item.get("model_number"), max_length=64),
                capacity=sanitize_merchant_text(item.get("capacity"), max_length=32),
                color=sanitize_merchant_text(item.get("color"), max_length=64),
                region_edition=sanitize_merchant_text(item.get("region_edition"), max_length=64),
                sealed_status=_normalize_sealed_status(item.get("sealed_status")),
                accessories=sanitize_merchant_text(item.get("accessories")),
                condition=sanitize_merchant_text(item.get("condition")),
                quote_type=quote_type,
                amount_jpy=amount_jpy,
                currency="JPY",
                tax_included=_normalize_tri_bool(pricing.get("tax_included")),
                fees=sanitize_merchant_text(pricing.get("fees")),
                shipping_condition=sanitize_merchant_text(pricing.get("shipping_condition")),
                drop_off_condition=sanitize_merchant_text(pricing.get("drop_off_condition")),
                expires_at=sanitize_merchant_text(pricing.get("expires_at"), max_length=64),
                quantity_limit=qty_limit,
                parser_version=PARSER_VERSION_JSON_V1,
                source_evidence_digest=evidence_digest,
                status=status,
            )
        )
    return results


class _JpMobileCatalogHtmlParser(HTMLParser):
    """Stdlib HTML parser for `jp_mobile_catalog_html_v1` ignoring scripts, forms, and hidden nodes."""

    _SKIP_TAGS = frozenset({"script", "style", "form", "iframe", "noscript"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.schema_matched = False
        self.cards: list[dict[str, str]] = []
        self._skip_depth = 0
        self._current_card: dict[str, str] | None = None
        self._card_depth = 0
        self._active_field: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "").lower().replace(" ", "")
        is_hidden = (
            t in self._SKIP_TAGS
            or "display:none" in style
            or "visibility:hidden" in style
            or attr_map.get("aria-hidden", "").lower() == "true"
            or "hidden" in attr_map
        )
        if self._skip_depth > 0 or is_hidden:
            self._skip_depth += 1
            return

        if attr_map.get("data-buyback-schema") == "jp_mobile_catalog_html_v1":
            self.schema_matched = True

        if "data-quote-card" in attr_map:
            self._current_card = {
                k[5:]: v for k, v in attr_map.items() if k.startswith("data-") and k != "data-quote-card"
            }
            self._card_depth = 1
            return

        if self._current_card is not None:
            self._card_depth += 1
            field_name = attr_map.get("data-field")
            if field_name:
                self._active_field = field_name.strip().lower()
                self._buf = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._current_card is not None and self._active_field is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        del tag
        if self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._current_card is not None:
            if self._active_field is not None:
                text = "".join(self._buf).strip()
                if text:
                    self._current_card[self._active_field] = text
                self._active_field = None
                self._buf = []
            self._card_depth -= 1
            if self._card_depth <= 0:
                self.cards.append(self._current_card)
                self._current_card = None
                self._card_depth = 0


def parse_jp_mobile_catalog_html_v1(
    html: str,
    *,
    merchant: str,
    source_url: str,
    fetched_at: str,
    raise_on_drift: bool = False,
) -> list[NormalizedBuybackQuote]:
    """Parse authorized fixture format `jp_mobile_catalog_html_v1` (fixture_contract_only=True)."""
    raw_bytes = html.encode("utf-8", "replace")
    evidence_digest = sha256_bytes(raw_bytes)
    clean_url = redact_url_secrets(source_url)

    parser = _JpMobileCatalogHtmlParser()
    parser.feed(html)
    parser.close()

    if not parser.schema_matched or not parser.cards:
        if raise_on_drift:
            raise SelectorDriftError(
                "HTML catalog drifted: missing data-buyback-schema='jp_mobile_catalog_html_v1' or data-quote-card",
                parser_version=PARSER_VERSION_HTML_V1,
                source_url=clean_url,
            )
        return [
            _make_quarantined_quote(
                merchant=merchant,
                source_url=clean_url,
                fetched_at=fetched_at,
                parser_version=PARSER_VERSION_HTML_V1,
                evidence_digest=evidence_digest,
            )
        ]

    results: list[NormalizedBuybackQuote] = []
    for card in parser.cards:
        if "price-jpy" not in card and "price" not in card:
            if raise_on_drift:
                raise SelectorDriftError(
                    "HTML quote card drifted: missing price selector",
                    parser_version=PARSER_VERSION_HTML_V1,
                    source_url=clean_url,
                )
            results.append(
                _make_quarantined_quote(
                    merchant=merchant,
                    source_url=clean_url,
                    fetched_at=fetched_at,
                    parser_version=PARSER_VERSION_HTML_V1,
                    evidence_digest=evidence_digest,
                )
            )
            continue

        raw_price = card.get("price-jpy", card.get("price", ""))
        quote_type = _normalize_quote_type(card.get("quote-type"), raw_price_label=raw_price)
        amount_jpy = _normalize_amount_jpy(raw_price)
        status: QuoteStatus = "ok" if amount_jpy is not None else "unknown"

        qty_limit: int | None = None
        if card.get("quantity-limit", "").isdigit():
            parsed_qty = int(card["quantity-limit"])
            if parsed_qty >= 1:
                qty_limit = parsed_qty

        results.append(
            NormalizedBuybackQuote(
                merchant=sanitize_merchant_text(card.get("merchant") or merchant, max_length=128) or merchant,
                merchant_location=sanitize_merchant_text(card.get("location")),
                source_url=clean_url,
                fetched_at=fetched_at,
                effective_at=sanitize_merchant_text(card.get("effective-at"), max_length=64),
                jan=sanitize_merchant_text(card.get("jan"), max_length=32),
                model_number=sanitize_merchant_text(card.get("model"), max_length=64),
                capacity=sanitize_merchant_text(card.get("capacity"), max_length=32),
                color=sanitize_merchant_text(card.get("color"), max_length=64),
                region_edition=sanitize_merchant_text(card.get("region"), max_length=64),
                sealed_status=_normalize_sealed_status(card.get("sealed")),
                accessories=sanitize_merchant_text(card.get("accessories")),
                condition=sanitize_merchant_text(card.get("condition")),
                quote_type=quote_type,
                amount_jpy=amount_jpy,
                currency="JPY",
                tax_included=_normalize_tri_bool(card.get("tax-included")),
                fees=sanitize_merchant_text(card.get("fees")),
                shipping_condition=sanitize_merchant_text(card.get("shipping-condition")),
                drop_off_condition=sanitize_merchant_text(card.get("drop-off-condition")),
                expires_at=sanitize_merchant_text(card.get("expires-at"), max_length=64),
                quantity_limit=qty_limit,
                parser_version=PARSER_VERSION_HTML_V1,
                source_evidence_digest=evidence_digest,
                status=status,
            )
        )
    return results


def build_buyback_jp_manifest(
    *,
    origin: str = "https://buyback-electronics.example.jp",
    tos_approved: bool = False,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Build the strictly read-only Japanese Buyback Price Provider manifest."""
    return ConnectorManifest(
        provider_id=BUYBACK_PROVIDER_ID,
        version=BUYBACK_PROVIDER_VERSION,
        display_name="Japan Buyback Price Provider (Read-only, Compliance-Gated)",
        adapter_kind=BUYBACK_ADAPTER_KIND,
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id="fetch_buyback_quotes",
                method="GET",
                path_pattern="/api/v1/buyback/quotes",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "merchant_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "jan": {"type": "string", "minLength": 8, "maxLength": 32},
                        "model_number": {"type": "string", "minLength": 1, "maxLength": 64},
                    },
                    "required": ["merchant_id"],
                },
                output_schema={"type": "object"},
                scope="buyback:quotes:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="none",
                rate_limit=RateLimitSpec(requests_per_window=10, window_seconds=60, max_concurrency=1, max_retries=1),
                max_pages=1,
                max_items=50,
            ),
            ConnectorOperationSpec(
                operation_id="fetch_buyback_catalog_html",
                method="GET",
                path_pattern="/catalog/buyback",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "merchant_id": {"type": "string", "minLength": 2, "maxLength": 64},
                        "model_number": {"type": "string", "minLength": 1, "maxLength": 64},
                    },
                    "required": ["merchant_id"],
                },
                output_schema={"type": "object"},
                scope="buyback:quotes:read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="none",
                rate_limit=RateLimitSpec(requests_per_window=10, window_seconds=60, max_concurrency=1, max_retries=1),
                max_pages=1,
                max_items=50,
            ),
        ),
        compliance=ComplianceSpec(
            basis="licensed_feed",
            evidence_ref="buyback-jp-allowlist-gate-fixture-contract-only-2026-12-13",
            tos_approved=tos_approved,
            reviewed_at="2026-12-13T00:00:00Z",
            expires_at="2027-12-13T00:00:00Z",
        ),
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


BUYBACK_JP_MANIFEST: ConnectorManifest = build_buyback_jp_manifest(tos_approved=False)


class BuybackJpAdapter:
    """ConnectorAdapterPort implementation for Japanese buyback price research (strictly read-only)."""

    adapter_kind = BUYBACK_ADAPTER_KIND

    def __init__(
        self,
        *,
        merchant_policies: Mapping[str, MerchantPolicy] | None = None,
        allow_fixture_only: bool = True,
    ) -> None:
        self._merchant_policies = DEFAULT_MERCHANT_POLICIES if merchant_policies is None else merchant_policies
        self._allow_fixture_only = allow_fixture_only

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> NormalizedObservation | None:
        now = utc_now_iso()
        if not op.read_only or op.risk_class != "read" or op.method != "GET":
            return self._blocked_observation(
                manifest=manifest,
                op=op,
                now=now,
                error_code="READ_ONLY_ENFORCED",
                conditions={"read_only": True, "blocked_reason": "write_or_sell_capability_forbidden"},
            )

        merchant_id = str(arguments.get("merchant_id") or "").strip()
        decision = validate_merchant_access(
            merchant_id,
            registry=self._merchant_policies,
            path=op.path_pattern,
            allow_fixture_only=self._allow_fixture_only,
        )
        if not decision.allowed:
            return self._blocked_observation(
                manifest=manifest,
                op=op,
                now=now,
                error_code=decision.reason_code,
                conditions={
                    "merchant_id": merchant_id,
                    "compliance_blocked": True,
                    "detail": decision.detail,
                    "read_only": True,
                },
            )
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
        merchant = "buyback_jp"
        if isinstance(payload, dict) and isinstance(payload.get("merchant"), str) and payload["merchant"].strip():
            merchant = payload["merchant"].strip()

        quotes: list[NormalizedBuybackQuote]
        if op.operation_id == "fetch_buyback_catalog_html" or isinstance(payload, str):
            raw_html = (
                payload
                if isinstance(payload, str)
                else str(payload.get("html") or "")
                if isinstance(payload, dict)
                else ""
            )
            quotes = parse_jp_mobile_catalog_html_v1(
                raw_html,
                merchant=merchant,
                source_url=request_url,
                fetched_at=fetched_at,
                raise_on_drift=False,
            )
        else:
            quotes = parse_jp_electronics_json_feed_v1(
                payload,
                merchant=merchant,
                source_url=request_url,
                fetched_at=fetched_at,
                raise_on_drift=False,
            )

        missing: list[str] = []
        quarantined_count = 0
        for q in quotes:
            if q.status == "quarantined":
                quarantined_count += 1
            if q.amount_jpy is None and "amount_jpy" not in missing:
                missing.append("amount_jpy")
            if q.tax_included == "unknown" and "tax_included" not in missing:
                missing.append("tax_included")
            if q.sealed_status == "unknown" and "sealed_status" not in missing:
                missing.append("sealed_status")

        return ExtractedPage(
            items=[q.model_dump(mode="json") for q in quotes],
            next_cursor=None,
            conditions={
                "provider": BUYBACK_PROVIDER_ID,
                "read_only": True,
                "fixture_contract_only": True,
                "quarantined_count": quarantined_count,
            },
            missing_fields=sorted(set(missing)),
            event_at=quotes[0].effective_at if quotes else None,
            claim_kind="observed" if quarantined_count == 0 else "unverified",
            partial_reason="SELECTOR_DRIFT_QUARANTINED" if quarantined_count > 0 else None,
        )

    @staticmethod
    def _blocked_observation(
        *,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        now: str,
        error_code: str,
        conditions: dict[str, Any],
    ) -> NormalizedObservation:
        return NormalizedObservation(
            status="unavailable",
            provider_id=manifest.provider_id,
            operation_id=op.operation_id,
            claim_kind="unverified",
            source_id=f"{manifest.provider_id}:{op.operation_id}",
            fetched_at=now,
            conditions=conditions,
            items=[],
            missing_fields=[],
            evidence=EvidenceRef(
                source_id=f"{manifest.provider_id}:{op.operation_id}",
                source_url=redact_url_secrets(f"{manifest.origin}{op.path_pattern}"),
                fetched_at=now,
                raw_ref="blocked:0-network-calls",
                extractor_revision=f"{manifest.adapter_kind}@{manifest.version}",
            ),
            pagination_coverage=PaginationCoverage(
                pages_fetched=0,
                items_returned=0,
                truncated=False,
                complete=False,
            ),
            error_code=error_code,
        )
