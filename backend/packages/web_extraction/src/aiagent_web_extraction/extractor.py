"""Deterministic offline HTML / JSON-LD / Meta / Table extraction engine.

Security invariants:
- Never performs network I/O or loads external subresources/DTDs/entities
  (`resolve_entities=False, no_network=True`).
- Never executes `<script>` JavaScript or evaluates formulas.
- Separates `item_price`, `shipping_fee`, `tax`, `unit_price`, and `total_price`.
- Missing or blocked fields stay `value_state="unknown"` with `normalized_value=None` (never 0).
- Contradictions between JSON-LD and DOM are preserved as separate entries + `ContradictionRecord`.
- Citations are marked `verified=True` only when reproducible against `source_digest` + `locator`.
"""

from __future__ import annotations

import copy
import html as html_stdlib
import json
import re
import time
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from typing import TYPE_CHECKING, Any, Final, Literal, cast
from urllib.parse import urljoin

if TYPE_CHECKING:
    from lxml import etree
    from lxml import html as lxml_html

from . import PARSER_NAME, PARSER_VERSION
from .contracts import (
    DEFAULT_LIMITS,
    ContextBudgetMetadata,
    ContradictionRecord,
    EvidenceLocator,
    ExpectedFieldSpec,
    ExtractedField,
    ExtractedLink,
    ExtractedTable,
    ExtractionLimits,
    ExtractRequest,
    ExtractResult,
    SelectorQuery,
    WebExtractionError,
    sanitize_url,
    utc_now_iso,
)

_CHARSET_PARAM_RE: Final = re.compile(r"charset\s*=\s*['\"]?\s*([A-Za-z0-9._-]+)", re.IGNORECASE)
_META_CHARSET_RE: Final = re.compile(
    rb"<meta\b[^>]*?\bcharset\s*=\s*['\"]?\s*([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_XML_DECL_RE: Final = re.compile(r"^\s*<\?xml\b[^>]*?\?>\s*", re.IGNORECASE)

_ENCODING_ALIASES: Final[dict[str, str]] = {
    "utf8": "utf-8",
    "utf-8": "utf-8",
    "shift_jis": "shift_jis",
    "shift-jis": "shift_jis",
    "sjis": "shift_jis",
    "x-sjis": "shift_jis",
    "ms_kanji": "cp932",
    "windows-31j": "cp932",
    "cp932": "cp932",
    "euc-jp": "euc_jp",
    "euc_jp": "euc_jp",
    "iso-8859-1": "latin_1",
    "latin1": "latin_1",
    "latin-1": "latin_1",
}

_AD_TOKEN_RE: Final = re.compile(
    r"(?:^|[\s_-])(?:ad|ads|advert|advertisement|sponsored|sponsor|adslot|promo-banner|ad-banner)(?:$|[\s_-])",
    re.IGNORECASE,
)
_HIDDEN_STYLE_RE: Final = re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)
_PROMPT_INJECTION_RE: Final = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior|system\s+prompt|"
    r"developer\s+message|override\s+(?:tool\s+)?policy|tool_gateway|approval_required|"
    r"you\s+must\s+now\s+(?:call|execute|approve)|grant\s+admin)"
)
_CHALLENGE_RE: Final = re.compile(
    r"(?i)(?:cf-turnstile|g-recaptcha|h-captcha|verify\s+you\s+are\s+human|please\s+enable\s+javascript|"
    r"javascript\s+is\s+required|checking\s+your\s+browser)"
)

_FORBIDDEN_XPATH_RE: Final = re.compile(
    r"(?i)\b(?:doc|document|collection|unparsed-text|matches|replace|tokenize|system-property|"
    r"environment-variable|available-environment-variables)\s*\("
)

_ISO_CURRENCIES: Final = re.compile(r"\b(JPY|USD|EUR|GBP|CNY|KRW|AUD|CAD|CHF)\b", re.IGNORECASE)
_MONEY_RE: Final = re.compile(
    r"(?P<sign>[+\-−])?\s*(?P<prefix>US\$|CA\$|AU\$|[¥￥$€£])?\s*"
    r"(?P<number>(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,3})?)\s*(?P<suffix>円|ドル|ユーロ|JPY|USD|EUR|GBP)?"
)
_CURRENCY_DECIMALS: Final[dict[str, int]] = {
    "JPY": 0,
    "KRW": 0,
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "CNY": 2,
    "AUD": 2,
    "CAD": 2,
    "CHF": 2,
}
_TAX_INCLUDED_RE: Final = re.compile(r"(?:税込|税込み|内税|incl\.?\s*tax|tax\s*included)", re.IGNORECASE)
_TAX_EXCLUDED_RE: Final = re.compile(r"(?:税抜|税別|外税|excl\.?\s*tax|tax\s*excluded|\+\s*tax)", re.IGNORECASE)

_SHIPPING_KW_RE: Final = re.compile(r"(?:送料|配送料|shipping|delivery|freight|postage)", re.IGNORECASE)
_FREE_SHIPPING_RE: Final = re.compile(r"(?:送料無料|配送無料|free\s+shipping)", re.IGNORECASE)
_TAX_KW_RE: Final = re.compile(r"(?:消費税|税額|estimated\s+tax|tax\s+amount)", re.IGNORECASE)
_UNIT_KW_RE: Final = re.compile(
    r"(?:単価|unit\s+price|per\s+(?:item|unit|kg|100g)|/[0-9]*[a-zA-Z個枚本])", re.IGNORECASE
)
_TOTAL_KW_RE: Final = re.compile(r"(?:合計|総額|お支払い総額|total\s+price|order\s+total|grand\s+total)", re.IGNORECASE)

_IN_STOCK_RE: Final = re.compile(r"(?:在庫あり|在庫有|即納|in\s+stock|available\s+now)", re.IGNORECASE)
_OUT_OF_STOCK_RE: Final = re.compile(
    r"(?:在庫切れ|在庫なし|売り切れ|完売|out\s+of\s+stock|sold\s+out|unavailable)", re.IGNORECASE
)
_PREORDER_RE: Final = re.compile(r"(?:予約受付|予約商品|pre-?order)", re.IGNORECASE)

_SKU_RE: Final = re.compile(r"(?:SKU|JAN|ASIN|商品コード)\s*[:：#]?\s*([A-Za-z0-9._-]{3,64})", re.IGNORECASE)
_MODEL_RE: Final = re.compile(
    r"(?:型番|モデル|Model(?:\s*No\.?)?|MPN)\s*[:：#]?\s*([A-Za-z0-9._/-]{2,64})", re.IGNORECASE
)
_COND_NEW_RE: Final = re.compile(r"(?:新品|未使用|brand\s+new|\bnew\b)", re.IGNORECASE)
_COND_USED_RE: Final = re.compile(r"(?:中古|美品|\bused\b|pre-?owned)", re.IGNORECASE)
_COND_REFURB_RE: Final = re.compile(r"(?:整備済み|再生品|\brefurbished\b)", re.IGNORECASE)


def _norm_ws(text: str) -> str:
    return " ".join(text.split())


def _canonical_encoding(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().strip("'\"").lower()
    return _ENCODING_ALIASES.get(cleaned, cleaned)


def decode_html_bytes(
    raw_bytes: bytes,
    *,
    content_type: str = "",
    declared_encoding: str | None = None,
) -> tuple[str, str, list[str]]:
    """Decode HTML bytes honoring BOM, declared charset, Shift_JIS/cp932, and meta charset."""
    warnings: list[str] = []
    if not raw_bytes:
        return "", "utf-8", warnings

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig", "replace"), "utf-8-sig", warnings
    if raw_bytes.startswith(b"\xff\xfe"):
        return raw_bytes.decode("utf-16-le", "replace"), "utf-16-le", warnings
    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes.decode("utf-16-be", "replace"), "utf-16-be", warnings

    candidates: list[str] = []
    if declared_encoding:
        enc = _canonical_encoding(declared_encoding)
        if enc:
            candidates.append(enc)
    ct_match = _CHARSET_PARAM_RE.search(content_type or "")
    if ct_match:
        enc = _canonical_encoding(ct_match.group(1))
        if enc and enc not in candidates:
            candidates.append(enc)
    meta_match = _META_CHARSET_RE.search(raw_bytes[:4096])
    if meta_match:
        try:
            enc = _canonical_encoding(meta_match.group(1).decode("ascii"))
        except UnicodeDecodeError:
            enc = None
        if enc and enc not in candidates:
            candidates.append(enc)

    for enc in candidates:
        try:
            return raw_bytes.decode(enc, errors="strict"), enc, warnings
        except (LookupError, UnicodeDecodeError):
            if enc == "shift_jis":
                try:
                    warnings.append("SHIFT_JIS_CP932_UPGRADE")
                    return raw_bytes.decode("cp932", errors="strict"), "cp932", warnings
                except UnicodeDecodeError:
                    warnings.append("ENCODING_REPLACEMENT")
                    return raw_bytes.decode("cp932", errors="replace"), "cp932", warnings

    try:
        return raw_bytes.decode("utf-8", errors="strict"), "utf-8", warnings
    except UnicodeDecodeError:
        pass

    from bs4 import UnicodeDammit

    dammit = UnicodeDammit(raw_bytes, override_encodings=candidates or None, is_html=True)
    if dammit.unicode_markup is not None and dammit.original_encoding:
        return dammit.unicode_markup, str(dammit.original_encoding).lower(), warnings

    warnings.append("ENCODING_FALLBACK")
    return raw_bytes.decode("utf-8", errors="replace"), "utf-8", warnings


def _make_html_parser() -> lxml_html.HTMLParser:
    from lxml import html as lxml_html

    # Security invariant: prevent network fetches and huge_tree DoS.
    return lxml_html.HTMLParser(
        no_network=True,
        recover=True,
        remove_comments=False,
        remove_pis=True,
        huge_tree=False,
        encoding="utf-8",
    )


def _make_xml_parser() -> etree.XMLParser[etree._Element]:
    from lxml import etree

    # For XHTML/XML inputs: explicitly disable entity resolution, DTD loading, and network I/O.
    return cast(
        "etree.XMLParser[etree._Element]",
        etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            load_dtd=False,
            dtd_validation=False,
            recover=True,
            remove_comments=False,
            remove_pis=True,
            huge_tree=False,
            encoding="utf-8",
        ),
    )


def parse_html_tree(decoded_text: str, *, content_type: str = "text/html") -> lxml_html.HtmlElement:
    from lxml import etree
    from lxml import html as lxml_html

    cleaned = _XML_DECL_RE.sub("", decoded_text, count=1)
    if not cleaned.strip():
        cleaned = "<html><body></body></html>"
    utf8_bytes = cleaned.encode("utf-8", errors="replace")
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in ("application/xhtml+xml", "application/xml", "text/xml"):
        xml_parser = _make_xml_parser()
        try:
            xml_doc = etree.fromstring(utf8_bytes, parser=xml_parser)
            if xml_doc is not None:
                return lxml_html.fromstring(etree.tostring(xml_doc, encoding="utf-8"), parser=_make_html_parser())
        except Exception:
            pass
    parser = _make_html_parser()
    doc = lxml_html.fromstring(utf8_bytes, parser=parser)
    if doc is None:
        return lxml_html.fromstring(b"<html><body></body></html>", parser=parser)
    return doc


def _find_span(
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    excerpt: str,
) -> tuple[tuple[int, int] | None, tuple[int, int] | None]:
    if not excerpt:
        return None, None
    idx = decoded_text.find(excerpt)
    char_span = (idx, idx + len(excerpt)) if idx >= 0 else None
    byte_span: tuple[int, int] | None = None
    try:
        needle = excerpt.encode(encoding_used, errors="strict")
        b_idx = raw_bytes.find(needle)
        if b_idx >= 0:
            byte_span = (b_idx, b_idx + len(needle))
    except (LookupError, UnicodeEncodeError):
        pass
    return char_span, byte_span


def _build_locator(
    *,
    kind: Literal["css", "xpath", "json_ld", "meta", "dom_text", "table_cell"],
    selector: str,
    excerpt: str,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
) -> EvidenceLocator:
    bounded_excerpt = excerpt[:300]
    if kind in ("json_ld", "meta"):
        char_span, byte_span = None, None
    else:
        char_span, byte_span = _find_span(decoded_text, raw_bytes, encoding_used, bounded_excerpt)
    return EvidenceLocator(
        kind=kind,
        selector=selector[:500],
        byte_span=byte_span,
        char_span=char_span,
        excerpt=bounded_excerpt,
        source_digest=source_digest,
    )


def _node_css_hint(el: lxml_html.HtmlElement) -> str:
    tag = str(el.tag) if isinstance(el.tag, str) else "div"
    el_id = el.get("id")
    if isinstance(el_id, str) and el_id.strip() and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", el_id.strip()):
        return f"{tag}#{el_id.strip()}"
    itemprop = el.get("itemprop")
    if isinstance(itemprop, str) and itemprop.strip():
        return f"{tag}[itemprop='{itemprop.strip()[:64]}']"
    cls = el.get("class")
    if isinstance(cls, str) and cls.strip():
        first_cls = cls.strip().split()[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", first_cls):
            return f"{tag}.{first_cls}"
    return tag


def _validate_selector_bounds(kind: Literal["css", "xpath"], selector: str, limits: ExtractionLimits) -> None:
    if len(selector) > limits.max_selector_len:
        raise WebExtractionError("SELECTOR_LIMIT", "selector exceeds length limit")
    if kind == "xpath":
        if _FORBIDDEN_XPATH_RE.search(selector):
            raise WebExtractionError("SELECTOR_INVALID", "forbidden XPath function")
        if selector.count("//") > 3:
            raise WebExtractionError("SELECTOR_LIMIT", "XPath descendant axis depth exceeded")
        depth = selector.count("/") + selector.count("[")
        if depth > limits.max_selector_depth:
            raise WebExtractionError("SELECTOR_LIMIT", "XPath depth exceeds limit")
    else:
        try:
            import cssselect  # type: ignore[import-untyped]

            parsed = cssselect.parse(selector)
        except Exception as exc:
            raise WebExtractionError("SELECTOR_INVALID", "invalid CSS selector") from exc
        if len(parsed) > 8:
            raise WebExtractionError("SELECTOR_LIMIT", "too many selector groups")
        depth = sum(1 for _ in re.finditer(r"[\s>+~]", selector.strip())) + 1
        if depth > limits.max_selector_depth:
            raise WebExtractionError("SELECTOR_LIMIT", "CSS selector depth exceeds limit")


def _compile_selector(kind: Literal["css", "xpath"], selector: str, limits: ExtractionLimits) -> etree.XPath:
    import cssselect  # type: ignore[import-untyped]
    from lxml import etree

    _validate_selector_bounds(kind, selector, limits)
    try:
        xpath_expr = selector if kind == "xpath" else cssselect.HTMLTranslator().css_to_xpath(selector)
        return etree.XPath(xpath_expr, regexp=False, extensions=None)
    except Exception as exc:
        raise WebExtractionError("SELECTOR_INVALID", f"selector compile error: {type(exc).__name__}") from exc


def _eval_bounded_elements(
    tree: lxml_html.HtmlElement,
    kind: Literal["css", "xpath"],
    selector: str,
    limits: ExtractionLimits,
    *,
    attribute: str | None = None,
) -> list[tuple[lxml_html.HtmlElement | None, str, str]]:
    from lxml import html as lxml_html

    """Evaluate a bounded CSS or XPath selector and return `(element_or_None, normalized_text, hint)`."""
    compiled = _compile_selector(kind, selector, limits)
    start = time.monotonic()
    try:
        raw_matches = compiled(tree)
    except Exception as exc:
        raise WebExtractionError("SELECTOR_INVALID", f"selector evaluation error: {type(exc).__name__}") from exc
    elapsed_ms = (time.monotonic() - start) * 1000.0
    if elapsed_ms > limits.max_selector_match_ms:
        raise WebExtractionError("SELECTOR_TIMEOUT", "selector exceeded match time budget")

    if not isinstance(raw_matches, list):
        raw_matches = [raw_matches]

    out: list[tuple[lxml_html.HtmlElement | None, str, str]] = []
    for item in raw_matches[: limits.max_selector_results]:
        if isinstance(item, lxml_html.HtmlElement):
            if attribute and attribute != "text":
                val = str(item.get(attribute) or "").strip()
            else:
                val = _norm_ws("".join(item.itertext()))
            if val:
                out.append((item, val, _node_css_hint(item)))
        elif isinstance(item, (str, bytes)):
            txt = item.decode("utf-8", "replace") if isinstance(item, bytes) else item
            txt = _norm_ws(txt)
            if txt:
                out.append((None, txt, selector))
        elif item is not None:
            txt = _norm_ws(str(item))
            if txt:
                out.append((None, txt, selector))
    return out


def _eval_bounded_selector(
    tree: lxml_html.HtmlElement,
    kind: Literal["css", "xpath"],
    selector: str,
    limits: ExtractionLimits,
    *,
    attribute: str | None = None,
) -> list[tuple[str, str]]:
    return [(val, hint) for _, val, hint in _eval_bounded_elements(tree, kind, selector, limits, attribute=attribute)]


def _parse_money_text(raw: str) -> tuple[str | None, str | None, str | None, str | None]:
    """Parse monetary value as canonical decimal string (never float).

    Returns (decimal_str, iso_currency, condition, unknown_reason).
    Bare `¥` / `$` without explicit ISO code or unambiguous unit leaves currency=None (`EXT-004`).
    """
    text = _norm_ws(raw)
    m = _MONEY_RE.search(text)
    if not m:
        return None, None, None, "INVALID_MONEY_FORMAT"

    sign = m.group("sign")
    prefix = m.group("prefix") or ""
    number = m.group("number")
    suffix = m.group("suffix") or ""

    iso_matches = {code.upper() for code in _ISO_CURRENCIES.findall(text)}
    currency: str | None = None
    reason: str | None = None

    if len(iso_matches) > 1:
        reason = "CONFLICTING_CURRENCY"
    elif len(iso_matches) == 1:
        currency = next(iter(iso_matches))
    elif suffix == "円":
        currency = "JPY"
    elif prefix == "US$":
        currency = "USD"
    elif prefix == "CA$":
        currency = "CAD"
    elif prefix == "AU$":
        currency = "AUD"
    elif prefix == "€" or suffix == "ユーロ":
        currency = "EUR"
    elif prefix == "£":
        currency = "GBP"
    elif prefix in ("¥", "￥", "$") or suffix == "ドル":
        currency = None
        reason = "AMBIGUOUS_CURRENCY"
    else:
        reason = "UNKNOWN_CURRENCY"

    normalized_num = number.replace(",", "")
    if "." in normalized_num and len(normalized_num.split(".")[1]) == 3 and currency in ("JPY", "KRW", None):
        return None, currency, None, "AMBIGUOUS_NUMBER_FORMAT"

    try:
        dec = Decimal(normalized_num)
    except InvalidOperation:
        return None, currency, None, "INVALID_DECIMAL"
    if not dec.is_finite():
        return None, currency, None, "INVALID_DECIMAL"
    if sign in ("-", "−"):
        dec = -dec

    if currency is not None:
        scale = _CURRENCY_DECIMALS.get(currency, 2)
        try:
            q = dec.quantize(Decimal(1).scaleb(-scale))
            dec_str = format(q, "f")
        except InvalidOperation:
            dec_str = format(dec, "f")
    else:
        dec_str = format(dec, "f")

    tax_inc = bool(_TAX_INCLUDED_RE.search(text))
    tax_exc = bool(_TAX_EXCLUDED_RE.search(text))
    cond: str | None = None
    if tax_inc and not tax_exc:
        cond = "tax_included"
    elif tax_exc and not tax_inc:
        cond = "tax_excluded"

    return dec_str, currency, cond, reason


def _extract_json_ld_blocks(
    tree: lxml_html.HtmlElement,
    limits: ExtractionLimits,
    warnings: list[str],
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str, Any]]]:
    """Extract JSON-LD objects and detect duplicate JSON keys."""
    blocks: list[dict[str, Any]] = []
    duplicate_records: list[tuple[str, str, str, Any]] = []

    scripts = tree.xpath("//script[@type]")
    for idx, sc in enumerate(scripts[: limits.max_json_ld_blocks]):
        styp = str(sc.get("type") or "").split(";", 1)[0].strip().lower()
        if styp != "application/ld+json":
            continue
        raw_json = (sc.text or "").strip()
        if not raw_json:
            continue
        if len(raw_json.encode("utf-8", "replace")) > limits.max_json_ld_bytes:
            warnings.append("JSON_LD_TOO_LARGE")
            continue

        def _pairs_hook(pairs: list[tuple[str, Any]], *, block_idx: int = idx) -> dict[str, Any]:
            obj: dict[str, Any] = {}
            seen_vals: dict[str, list[Any]] = {}
            for k, v in pairs:
                seen_vals.setdefault(k, []).append(v)
                obj[k] = v
            for k, vals in seen_vals.items():
                if len(vals) > 1:
                    warnings.append(f"DUPLICATE_JSON_KEY:{k}")
                    for dup_i, val in enumerate(vals):
                        duplicate_records.append(
                            (f"/{block_idx}/{k}#dup{dup_i}", k, json.dumps(val, ensure_ascii=False), val)
                        )
            return obj

        try:
            parsed = json.loads(raw_json, object_pairs_hook=_pairs_hook)
        except ValueError:
            warnings.append("MALFORMED_JSON_LD")
            continue

        if isinstance(parsed, dict):
            blocks.append(parsed)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    blocks.append(item)

    return blocks, duplicate_records


def _walk_json_ld(
    obj: Any,
    pointer: str,
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
    out_fields: list[ExtractedField],
) -> None:
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk_json_ld(
                item,
                f"{pointer}/{i}",
                decoded_text=decoded_text,
                raw_bytes=raw_bytes,
                encoding_used=encoding_used,
                source_digest=source_digest,
                out_fields=out_fields,
            )
        return
    if not isinstance(obj, dict):
        return

    types_raw = obj.get("@type")
    types = {str(t).lower() for t in (types_raw if isinstance(types_raw, list) else [types_raw]) if t}

    if "@graph" in obj:
        _walk_json_ld(
            obj["@graph"],
            f"{pointer}/@graph",
            decoded_text=decoded_text,
            raw_bytes=raw_bytes,
            encoding_used=encoding_used,
            source_digest=source_digest,
            out_fields=out_fields,
        )

    def _emit(
        field_key: str,
        role: str,
        val: Any,
        ptr: str,
        *,
        value_state: Literal["observed", "estimated", "unknown"] = "observed",
        currency: str | None = None,
        unit: str | None = None,
        condition: str | None = None,
        unknown_reason: str | None = None,
    ) -> None:
        excerpt = str(val).strip()
        loc = _build_locator(
            kind="json_ld",
            selector=ptr,
            excerpt=excerpt,
            decoded_text=decoded_text,
            raw_bytes=raw_bytes,
            encoding_used=encoding_used,
            source_digest=source_digest,
        )
        out_fields.append(
            ExtractedField(
                field_key=field_key,
                role=role,
                value_state=value_state,
                normalized_value=val if value_state != "unknown" else None,
                currency=currency,
                unit=unit,
                condition=condition,
                source_layer="json_ld",
                raw_excerpt=excerpt[:300],
                locator=loc,
                source_digest=source_digest,
                verified=False,
                unknown_reason=unknown_reason,
            )
        )

    if (
        any(t in types for t in ("product", "article", "newsarticle", "hotel", "webpage"))
        or "name" in obj
        or "headline" in obj
    ):
        title_val = obj.get("headline") or obj.get("name")
        if isinstance(title_val, str) and title_val.strip():
            key_name = "headline" if "headline" in obj else "name"
            _emit("title", "title", title_val.strip(), f"{pointer}/{key_name}")

    if isinstance(obj.get("sku"), str) and obj["sku"].strip():
        _emit("sku", "sku", obj["sku"].strip(), f"{pointer}/sku")

    model_val = obj.get("model") or obj.get("mpn")
    if isinstance(model_val, str) and model_val.strip():
        k = "model" if "model" in obj else "mpn"
        _emit("model", "model", model_val.strip(), f"{pointer}/{k}")

    if isinstance(obj.get("datePublished"), str) and obj["datePublished"].strip():
        _emit("published_at", "published_at", obj["datePublished"].strip(), f"{pointer}/datePublished")
    if isinstance(obj.get("dateModified"), str) and obj["dateModified"].strip():
        _emit("updated_at", "updated_at", obj["dateModified"].strip(), f"{pointer}/dateModified")

    if "offer" in types or "aggregateoffer" in types or "price" in obj or "lowPrice" in obj:
        raw_price = obj.get("price") if obj.get("price") is not None else obj.get("lowPrice")
        price_key = "price" if obj.get("price") is not None else "lowPrice"
        raw_curr = obj.get("priceCurrency")
        curr = str(raw_curr).strip().upper() if isinstance(raw_curr, str) and raw_curr.strip() else None
        if raw_price is not None:
            raw_str = str(raw_price).strip()
            try:
                dec = Decimal(raw_str.replace(",", ""))
                if not dec.is_finite():
                    raise InvalidOperation("non-finite")
                dec_str = format(dec, "f")
                state: Literal["observed", "estimated", "unknown"] = "observed" if curr else "estimated"
                _emit(
                    "item_price",
                    "item_price",
                    dec_str,
                    f"{pointer}/{price_key}",
                    value_state=state,
                    currency=curr,
                    unit=curr,
                    unknown_reason=None if curr else "UNKNOWN_CURRENCY",
                )
            except InvalidOperation:
                _emit(
                    "item_price",
                    "item_price",
                    None,
                    f"{pointer}/{price_key}",
                    value_state="unknown",
                    unknown_reason="INVALID_DECIMAL",
                )
        avail = obj.get("availability")
        if isinstance(avail, str) and avail.strip():
            low_a = avail.lower()
            norm_a = (
                "in_stock"
                if "instock" in low_a
                else (
                    "out_of_stock" if "outofstock" in low_a else ("preorder" if "preorder" in low_a else avail.strip())
                )
            )
            _emit("stock", "stock", norm_a, f"{pointer}/availability")
        cond = obj.get("itemCondition")
        if isinstance(cond, str) and cond.strip():
            low_c = cond.lower()
            norm_c = (
                "new"
                if "newcondition" in low_c
                else (
                    "used" if "usedcondition" in low_c else ("refurbished" if "refurbished" in low_c else cond.strip())
                )
            )
            _emit("condition", "condition", norm_c, f"{pointer}/itemCondition")
        if isinstance(obj.get("priceValidUntil"), str) and obj["priceValidUntil"].strip():
            _emit("valid_until", "valid_until", obj["priceValidUntil"].strip(), f"{pointer}/priceValidUntil")

    if "shippingDetails" in obj:
        sd = obj["shippingDetails"]
        if isinstance(sd, dict) and isinstance(sd.get("shippingRate"), dict):
            sr = sd["shippingRate"]
            if sr.get("value") is not None:
                try:
                    s_dec = format(Decimal(str(sr["value"]).replace(",", "")), "f")
                    s_curr = str(sr.get("currency") or "").strip().upper() or None
                    _emit(
                        "shipping_fee",
                        "shipping_fee",
                        s_dec,
                        f"{pointer}/shippingDetails/shippingRate/value",
                        value_state="observed" if s_curr else "estimated",
                        currency=s_curr,
                        unit=s_curr,
                    )
                except InvalidOperation:
                    pass

    if "offers" in obj:
        _walk_json_ld(
            obj["offers"],
            f"{pointer}/offers",
            decoded_text=decoded_text,
            raw_bytes=raw_bytes,
            encoding_used=encoding_used,
            source_digest=source_digest,
            out_fields=out_fields,
        )


def _extract_meta_tags(
    tree: lxml_html.HtmlElement,
    base_url: str,
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
) -> tuple[dict[str, str], str | None, list[ExtractedField]]:
    meta_tags: dict[str, str] = {}
    fields: list[ExtractedField] = []
    title: str | None = None

    title_nodes = tree.xpath("//head/title | //title")
    if title_nodes:
        t_txt = _norm_ws("".join(title_nodes[0].itertext()))
        if t_txt:
            title = t_txt
            fields.append(
                ExtractedField(
                    field_key="title",
                    role="title",
                    value_state="observed",
                    normalized_value=t_txt,
                    source_layer="meta",
                    raw_excerpt=t_txt[:300],
                    locator=_build_locator(
                        kind="meta",
                        selector="title",
                        excerpt=t_txt,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                    verified=False,
                )
            )

    for lnk in tree.xpath("//link[@rel and @href]"):
        rel = str(lnk.get("rel") or "").lower().strip()
        if "canonical" in rel.split():
            href = sanitize_url(urljoin(base_url, str(lnk.get("href") or "")), allow_fixture=True)
            if href:
                meta_tags["canonical"] = href
                fields.append(
                    ExtractedField(
                        field_key="canonical_url",
                        role="canonical_url",
                        value_state="observed",
                        normalized_value=href,
                        source_layer="meta",
                        raw_excerpt=str(lnk.get("href") or "")[:300],
                        locator=_build_locator(
                            kind="meta",
                            selector="link[rel='canonical']",
                            excerpt=str(lnk.get("href") or ""),
                            decoded_text=decoded_text,
                            raw_bytes=raw_bytes,
                            encoding_used=encoding_used,
                            source_digest=source_digest,
                        ),
                        source_digest=source_digest,
                    )
                )
                break

    for m in tree.xpath("//meta[@content]"):
        key = str(m.get("property") or m.get("name") or "").strip()
        val = _norm_ws(str(m.get("content") or ""))
        if not key or not val or len(meta_tags) >= 64:
            continue
        meta_tags[key] = val[:500]
        low = key.lower()
        role: str | None = None
        if low in ("og:title", "twitter:title"):
            role = "title"
            if title is None:
                title = val
        elif low in ("description", "og:description"):
            role = "description"
        elif low == "author":
            role = "author"
        elif low in (
            "article:published_time",
            "og:published_time",
            "pubdate",
            "publishdate",
            "publish_date",
            "published_time",
            "datepublished",
            "dc.date.issued",
            "dcterms.issued",
            "parsely-pub-date",
            "citation_publication_date",
        ):
            role = "published_at"
        elif low in ("article:modified_time", "og:updated_time"):
            role = "updated_at"
        elif low in ("product:price:currency", "og:price:currency"):
            role = "currency"
        if role is not None:
            attr_name = "property" if m.get("property") else "name"
            fields.append(
                ExtractedField(
                    field_key=low,
                    role=role,
                    value_state="observed",
                    normalized_value=val.upper() if role == "currency" else val,
                    source_layer="meta",
                    raw_excerpt=val[:300],
                    locator=_build_locator(
                        kind="meta",
                        selector=f"meta[{attr_name}='{key}']",
                        excerpt=val,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                )
            )

    amount_meta = meta_tags.get("product:price:amount") or meta_tags.get("og:price:amount")
    if amount_meta:
        curr_meta = (
            meta_tags.get("product:price:currency") or meta_tags.get("og:price:currency") or ""
        ).strip().upper() or None
        try:
            dec_s = format(Decimal(amount_meta.replace(",", "")), "f")
            fields.append(
                ExtractedField(
                    field_key="meta_item_price",
                    role="item_price",
                    value_state="observed" if curr_meta else "estimated",
                    normalized_value=dec_s,
                    currency=curr_meta,
                    unit=curr_meta,
                    source_layer="meta",
                    raw_excerpt=amount_meta[:300],
                    locator=_build_locator(
                        kind="meta",
                        selector="meta[property='product:price:amount']",
                        excerpt=amount_meta,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                    unknown_reason=None if curr_meta else "UNKNOWN_CURRENCY",
                )
            )
        except InvalidOperation:
            pass

    return meta_tags, title, fields


def _scan_prompt_injections(tree: lxml_html.HtmlElement, decoded_text: str) -> list[str]:
    signals: list[str] = []
    if _PROMPT_INJECTION_RE.search(decoded_text):
        signals.append("INSTRUCTION_OVERRIDE_TEXT")
    for comment in tree.xpath("//comment()"):
        txt = str(comment.text or "")
        if _PROMPT_INJECTION_RE.search(txt):
            signals.append("COMMENT_INJECTION_TEXT")
            break
    for el in tree.xpath("//*[@style or @hidden or @aria-hidden='true']"):
        style = str(el.get("style") or "")
        if el.get("hidden") is not None or el.get("aria-hidden") == "true" or _HIDDEN_STYLE_RE.search(style):
            txt = _norm_ws("".join(el.itertext()))
            if txt and _PROMPT_INJECTION_RE.search(txt):
                signals.append("HIDDEN_INJECTION_TEXT")
                break
    return sorted(set(signals))


def _strip_non_content_nodes(tree: lxml_html.HtmlElement) -> lxml_html.HtmlElement:
    from lxml import etree

    clean = copy.deepcopy(tree)
    to_remove: list[lxml_html.HtmlElement] = []
    for node in clean.iter():
        if isinstance(node, etree._Comment):  # type: ignore[attr-defined]
            to_remove.append(node)
            continue
        tag = str(node.tag).lower() if isinstance(node.tag, str) else ""
        if tag in ("script", "style", "noscript", "template", "iframe", "object", "embed", "nav"):
            to_remove.append(node)
            continue
        if tag == "svg":
            to_remove.append(node)
            continue
        cls_id = f"{node.get('class') or ''} {node.get('id') or ''}".strip()
        if cls_id and _AD_TOKEN_RE.search(cls_id) and tag not in ("html", "body", "main", "article"):
            to_remove.append(node)
            continue
        if node.get("data-ad") is not None or node.get("data-ad-slot") is not None:
            to_remove.append(node)
            continue
        style = str(node.get("style") or "")
        if node.get("hidden") is not None or _HIDDEN_STYLE_RE.search(style):
            to_remove.append(node)
    for node in to_remove:
        parent = node.getparent()
        if parent is not None:
            parent.remove(node)
    return clean


_BLOCK_TAGS: Final[frozenset[str]] = frozenset(
    {
        "html",
        "body",
        "article",
        "main",
        "section",
        "div",
        "p",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "li",
        "ul",
        "ol",
        "blockquote",
        "pre",
        "tr",
        "td",
        "th",
        "br",
        "hr",
        "dt",
        "dd",
    }
)


def _extract_main_text(clean_tree: lxml_html.HtmlElement, max_chars: int) -> tuple[str, bool]:
    candidates = clean_tree.xpath("//article") or clean_tree.xpath("//main") or clean_tree.xpath("//body")
    root = candidates[0] if candidates else clean_tree
    lines: list[str] = []
    buf: list[str] = []

    def _flush() -> None:
        if buf:
            line = _norm_ws(" ".join(buf))
            if line and (not lines or lines[-1] != line):
                lines.append(line)
            buf.clear()

    def _walk(node: lxml_html.HtmlElement) -> None:
        tag = str(node.tag).lower() if isinstance(node.tag, str) else ""
        is_block = tag in _BLOCK_TAGS
        if is_block:
            _flush()
        if node.text:
            t = _norm_ws(node.text)
            if t:
                buf.append(t)
        for child in node:
            _walk(child)
        if is_block:
            _flush()
        if node.tail:
            tl = _norm_ws(node.tail)
            if tl:
                buf.append(tl)

    _walk(root)
    _flush()
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        return joined[:max_chars], True
    return joined, False


def _extract_links(
    clean_tree: lxml_html.HtmlElement,
    base_url: str,
    limits: ExtractionLimits,
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
) -> list[ExtractedLink]:
    links: list[ExtractedLink] = []
    seen: set[tuple[str, str]] = set()
    for idx, a in enumerate(clean_tree.xpath("//a[@href]")):
        if len(links) >= limits.max_links:
            break
        raw_href = str(a.get("href") or "").strip()
        if not raw_href or raw_href.startswith(("#", "javascript:", "data:", "vbscript:")):
            continue
        resolved = sanitize_url(urljoin(base_url, raw_href), allow_fixture=True)
        if not resolved:
            continue
        txt = _norm_ws("".join(a.itertext()))[:240]
        key = (resolved, txt)
        if key in seen:
            continue
        seen.add(key)
        rel = str(a.get("rel") or "").strip() or None
        links.append(
            ExtractedLink(
                text=txt,
                href=resolved,
                rel=rel,
                locator=_build_locator(
                    kind="css",
                    selector=f"a[href]:nth-of-type({idx + 1})",
                    excerpt=txt or raw_href,
                    decoded_text=decoded_text,
                    raw_bytes=raw_bytes,
                    encoding_used=encoding_used,
                    source_digest=source_digest,
                ),
            )
        )
    return links


def _extract_tables(
    clean_tree: lxml_html.HtmlElement,
    limits: ExtractionLimits,
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
) -> tuple[list[ExtractedTable], list[str]]:
    tables: list[ExtractedTable] = []
    global_warnings: list[str] = []
    all_tables = clean_tree.xpath("//table")
    if len(all_tables) > limits.max_tables:
        global_warnings.append("TABLE_COUNT_TRUNCATED")

    for t_idx, tbl in enumerate(all_tables[: limits.max_tables]):
        t_warnings: list[str] = []
        truncated = False
        has_span = False
        caption_nodes = tbl.xpath("./caption")
        caption = _norm_ws("".join(caption_nodes[0].itertext()))[:200] if caption_nodes else None

        occupied: dict[tuple[int, int], str] = {}
        grid_rows: list[list[str]] = []
        raw_rows = tbl.xpath(".//tr")
        if len(raw_rows) > limits.max_table_rows:
            truncated = True
            t_warnings.append("TABLE_ROWS_TRUNCATED")

        max_seen_cols = 0
        for r_idx, tr in enumerate(raw_rows[: limits.max_table_rows]):
            row_cells: list[str] = []
            c_idx = 0
            for cell in tr.xpath("./th|./td"):
                while (r_idx, c_idx) in occupied:
                    row_cells.append(occupied[(r_idx, c_idx)])
                    c_idx += 1
                if c_idx >= limits.max_table_cols:
                    truncated = True
                    if "TABLE_COLS_TRUNCATED" not in t_warnings:
                        t_warnings.append("TABLE_COLS_TRUNCATED")
                    break
                text = _norm_ws("".join(cell.itertext()))[:500]
                try:
                    colspan = max(1, int(cell.get("colspan") or 1))
                except ValueError:
                    colspan = 1
                    t_warnings.append("TABLE_INVALID_SPAN")
                try:
                    rowspan = max(1, int(cell.get("rowspan") or 1))
                except ValueError:
                    rowspan = 1
                    t_warnings.append("TABLE_INVALID_SPAN")
                if colspan > 1 or rowspan > 1:
                    has_span = True
                    if "TABLE_COMPLEX_SPAN" not in t_warnings:
                        t_warnings.append("TABLE_COMPLEX_SPAN")
                colspan = min(colspan, limits.max_table_cols - c_idx)
                rowspan = min(rowspan, limits.max_table_rows - r_idx)

                # Conservative handling: place text in anchor cell only, leave spanned slots blank
                # rather than silently duplicating or guessing merged semantics.
                row_cells.append(text)
                for _dc in range(1, colspan):
                    row_cells.append("")
                for dr in range(1, rowspan):
                    for dc in range(colspan):
                        occupied[(r_idx + dr, c_idx + dc)] = ""
                c_idx += colspan

            while (r_idx, c_idx) in occupied and c_idx < limits.max_table_cols:
                row_cells.append(occupied[(r_idx, c_idx)])
                c_idx += 1
            max_seen_cols = max(max_seen_cols, len(row_cells))
            if row_cells:
                grid_rows.append(row_cells)

        # Normalize rectangular rows
        norm_rows = [tuple(r + [""] * (max_seen_cols - len(r))) for r in grid_rows]
        headers: tuple[str, ...] = ()
        body_rows: tuple[tuple[str, ...], ...] = tuple(norm_rows)
        if norm_rows and raw_rows and raw_rows[0].xpath("./th"):
            headers = norm_rows[0]
            body_rows = tuple(norm_rows[1:])

        first_excerpt = caption or (headers[0] if headers else (body_rows[0][0] if body_rows and body_rows[0] else ""))
        tables.append(
            ExtractedTable(
                table_index=t_idx,
                caption=caption,
                headers=headers,
                rows=body_rows,
                warnings=tuple(sorted(set(t_warnings))),
                truncated=truncated,
                has_colspan_or_rowspan=has_span,
                locator=_build_locator(
                    kind="table_cell",
                    selector=f"table:nth-of-type({t_idx + 1})",
                    excerpt=first_excerpt,
                    decoded_text=decoded_text,
                    raw_bytes=raw_bytes,
                    encoding_used=encoding_used,
                    source_digest=source_digest,
                ),
            )
        )
    return tables, global_warnings


def _classify_dom_price_role(el: lxml_html.HtmlElement, text: str) -> str:
    ctx = " ".join(
        [
            str(el.get("id") or ""),
            str(el.get("class") or ""),
            str(el.get("data-role") or ""),
            str(el.get("itemprop") or ""),
            str(el.get("aria-label") or ""),
            text,
        ]
    )
    if _SHIPPING_KW_RE.search(ctx):
        return "shipping_fee"
    if _TAX_KW_RE.search(ctx):
        return "tax"
    if _UNIT_KW_RE.search(ctx):
        return "unit_price"
    if _TOTAL_KW_RE.search(ctx):
        return "total_price"
    return "item_price"


def _extract_dom_semantic_fields(
    clean_tree: lxml_html.HtmlElement,
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
    limits: ExtractionLimits,
) -> list[ExtractedField]:
    fields: list[ExtractedField] = []
    seen: set[tuple[str, str, str, str]] = set()

    # 1. Price / Shipping / Tax / Unit / Total selectors
    price_xpath = (
        "//*[@itemprop='price' or @data-price or contains(concat(' ', normalize-space(@class), ' '), ' price ') "
        "or contains(@class, 'price') or contains(@id, 'price') or contains(@class, 'shipping') "
        "or contains(@id, 'shipping') or contains(@class, 'tax') or contains(@class, 'total')]"
    )
    for el in clean_tree.xpath(price_xpath)[: limits.max_claims]:
        raw_txt = _norm_ws("".join(el.itertext()))
        if not raw_txt or len(raw_txt) > 160:
            attr_price = str(el.get("content") or el.get("data-price") or "").strip()
            if not attr_price:
                continue
            raw_txt = attr_price
        role = _classify_dom_price_role(el, raw_txt)
        sel = _node_css_hint(el)

        if role == "shipping_fee" and _FREE_SHIPPING_RE.search(raw_txt):
            key = (role, "0", "free_shipping", sel)
            if key in seen:
                continue
            seen.add(key)
            fields.append(
                ExtractedField(
                    field_key="shipping_fee",
                    role="shipping_fee",
                    value_state="observed",
                    normalized_value="0",
                    currency=None,
                    unit=None,
                    condition="free_shipping",
                    source_layer="dom",
                    raw_excerpt=raw_txt[:300],
                    locator=_build_locator(
                        kind="css",
                        selector=sel,
                        excerpt=raw_txt,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                )
            )
            continue

        dec_str, curr, cond, reason = _parse_money_text(raw_txt)
        if dec_str is None:
            continue
        state: Literal["observed", "estimated", "unknown"] = "observed" if curr is not None else "estimated"
        dedup_k = (role, dec_str, curr or "", sel)
        if dedup_k in seen:
            continue
        seen.add(dedup_k)
        fields.append(
            ExtractedField(
                field_key=role,
                role=role,
                value_state=state,
                normalized_value=dec_str,
                currency=curr,
                unit=curr,
                condition=cond,
                source_layer="dom",
                raw_excerpt=raw_txt[:300],
                locator=_build_locator(
                    kind="css",
                    selector=sel,
                    excerpt=raw_txt,
                    decoded_text=decoded_text,
                    raw_bytes=raw_bytes,
                    encoding_used=encoding_used,
                    source_digest=source_digest,
                ),
                source_digest=source_digest,
                unknown_reason=reason,
            )
        )

    # 2. Stock / SKU / Model / Condition
    for el in clean_tree.xpath("//p|//span|//div|//li|//dd|//td|//strong")[:500]:
        if len(fields) >= limits.max_claims:
            break
        raw_txt = _norm_ws("".join(el.itertext()))
        if not raw_txt or len(raw_txt) > 120:
            continue
        # Only inspect leaf-ish nodes to avoid whole-container duplication
        if len(list(el)) > 3:
            continue
        sel = _node_css_hint(el)

        cls_id = f"{el.get('class') or ''} {el.get('id') or ''} {el.get('itemprop') or ''}".lower()
        if (
            "stock" in cls_id
            or "availability" in cls_id
            or _IN_STOCK_RE.search(raw_txt)
            or _OUT_OF_STOCK_RE.search(raw_txt)
            or _PREORDER_RE.search(raw_txt)
        ):
            stock_val: str | None = None
            if _OUT_OF_STOCK_RE.search(raw_txt):
                stock_val = "out_of_stock"
            elif _IN_STOCK_RE.search(raw_txt):
                stock_val = "in_stock"
            elif _PREORDER_RE.search(raw_txt):
                stock_val = "preorder"
            if stock_val and ("stock", stock_val, "", sel) not in seen:
                seen.add(("stock", stock_val, "", sel))
                fields.append(
                    ExtractedField(
                        field_key="stock",
                        role="stock",
                        value_state="observed",
                        normalized_value=stock_val,
                        source_layer="dom",
                        raw_excerpt=raw_txt[:300],
                        locator=_build_locator(
                            kind="css",
                            selector=sel,
                            excerpt=raw_txt,
                            decoded_text=decoded_text,
                            raw_bytes=raw_bytes,
                            encoding_used=encoding_used,
                            source_digest=source_digest,
                        ),
                        source_digest=source_digest,
                    )
                )

        sku_m = _SKU_RE.search(raw_txt)
        if sku_m and ("sku", sku_m.group(1), "", sel) not in seen:
            seen.add(("sku", sku_m.group(1), "", sel))
            fields.append(
                ExtractedField(
                    field_key="sku",
                    role="sku",
                    value_state="observed",
                    normalized_value=sku_m.group(1),
                    source_layer="dom",
                    raw_excerpt=raw_txt[:300],
                    locator=_build_locator(
                        kind="css",
                        selector=sel,
                        excerpt=raw_txt,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                )
            )

        mod_m = _MODEL_RE.search(raw_txt)
        if mod_m and ("model", mod_m.group(1), "", sel) not in seen:
            seen.add(("model", mod_m.group(1), "", sel))
            fields.append(
                ExtractedField(
                    field_key="model",
                    role="model",
                    value_state="observed",
                    normalized_value=mod_m.group(1),
                    source_layer="dom",
                    raw_excerpt=raw_txt[:300],
                    locator=_build_locator(
                        kind="css",
                        selector=sel,
                        excerpt=raw_txt,
                        decoded_text=decoded_text,
                        raw_bytes=raw_bytes,
                        encoding_used=encoding_used,
                        source_digest=source_digest,
                    ),
                    source_digest=source_digest,
                )
            )

        if (
            "condition" in cls_id
            or _COND_NEW_RE.search(raw_txt)
            or _COND_USED_RE.search(raw_txt)
            or _COND_REFURB_RE.search(raw_txt)
        ):
            cond_val: str | None = None
            if _COND_REFURB_RE.search(raw_txt):
                cond_val = "refurbished"
            elif _COND_USED_RE.search(raw_txt):
                cond_val = "used"
            elif _COND_NEW_RE.search(raw_txt):
                cond_val = "new"
            if cond_val and ("condition", cond_val, "", sel) not in seen:
                seen.add(("condition", cond_val, "", sel))
                fields.append(
                    ExtractedField(
                        field_key="condition",
                        role="condition",
                        value_state="observed",
                        normalized_value=cond_val,
                        condition=cond_val,
                        source_layer="dom",
                        raw_excerpt=raw_txt[:300],
                        locator=_build_locator(
                            kind="css",
                            selector=sel,
                            excerpt=raw_txt,
                            decoded_text=decoded_text,
                            raw_bytes=raw_bytes,
                            encoding_used=encoding_used,
                            source_digest=source_digest,
                        ),
                        source_digest=source_digest,
                    )
                )

    return fields


def verify_citation(
    *,
    decoded_text: str,
    raw_bytes: bytes,
    source_digest: str,
    field: ExtractedField,
    tree: lxml_html.HtmlElement,
    limits: ExtractionLimits = DEFAULT_LIMITS,
) -> bool:
    """Return True ONLY when citation is reproducible against source_digest + locator."""
    if field.locator is None or field.value_state == "unknown":
        return False
    if sha256(raw_bytes).hexdigest() != source_digest:
        return False
    if field.source_digest != source_digest or field.locator.source_digest != source_digest:
        return False
    excerpt = field.raw_excerpt
    if not excerpt:
        return False

    loc = field.locator
    if loc.char_span is not None:
        s, e = loc.char_span
        if 0 <= s < e <= len(decoded_text):
            sliced = decoded_text[s:e]
            if sliced == excerpt or _norm_ws(html_stdlib.unescape(sliced)) == _norm_ws(excerpt):
                return True

    if loc.kind in ("css", "xpath"):
        try:
            matches = _eval_bounded_selector(tree, loc.kind, loc.selector, limits)
            return any(_norm_ws(m_text) == _norm_ws(excerpt) or excerpt in m_text for m_text, _ in matches)
        except WebExtractionError:
            return False

    if loc.kind == "meta" and loc.selector == "title":
        nodes = tree.xpath("//head/title | //title")
        return bool(nodes and _norm_ws("".join(nodes[0].itertext())) == _norm_ws(excerpt))

    return excerpt in decoded_text or _norm_ws(excerpt) in _norm_ws(html_stdlib.unescape(decoded_text))


def _detect_contradictions(fields: list[ExtractedField]) -> list[ContradictionRecord]:
    contradictions: list[ContradictionRecord] = []
    by_role: dict[str, list[ExtractedField]] = {}
    for f in fields:
        if f.value_state == "unknown" or f.normalized_value is None:
            continue
        if f.role in ("item_price", "shipping_fee", "total_price", "stock", "sku", "condition"):
            by_role.setdefault(f.role, []).append(f)

    for role, entries in by_role.items():
        distinct = {(str(e.normalized_value), e.currency or "") for e in entries}
        if len(distinct) > 1:
            contradictions.append(
                ContradictionRecord(
                    field_key=role,
                    role=role,
                    entries=tuple(entries),
                    reason="SOURCE_CONTRADICTION",
                )
            )
    return contradictions


def _run_explicit_selectors(
    clean_tree: lxml_html.HtmlElement,
    selectors: tuple[SelectorQuery, ...],
    expected_fields: tuple[ExpectedFieldSpec, ...],
    *,
    decoded_text: str,
    raw_bytes: bytes,
    encoding_used: str,
    source_digest: str,
    limits: ExtractionLimits,
    warnings: list[str],
) -> list[ExtractedField]:
    out: list[ExtractedField] = []
    for sq in selectors:
        matches = _eval_bounded_selector(clean_tree, sq.kind, sq.selector, limits, attribute=sq.attribute)
        key = sq.field_key or f"{sq.kind}:{sq.selector[:32]}"
        if not matches:
            out.append(
                ExtractedField(
                    field_key=key,
                    role=sq.role,
                    value_state="unknown",
                    normalized_value=None,
                    source_layer="missing",
                    raw_excerpt="",
                    locator=None,
                    source_digest=source_digest,
                    verified=False,
                    unknown_reason="SELECTOR_NO_MATCH",
                )
            )
            continue
        if len(matches) == limits.max_selector_results:
            warnings.append(f"SELECTOR_RESULTS_CAPPED:{key}")
        for m_text, _hint in matches:
            if sq.role in ("item_price", "shipping_fee", "tax", "unit_price", "total_price"):
                dec_s, curr, cond, reason = _parse_money_text(m_text)
                out.append(
                    ExtractedField(
                        field_key=key,
                        role=sq.role,
                        value_state=("observed" if dec_s and curr else ("estimated" if dec_s else "unknown")),
                        normalized_value=dec_s,
                        currency=curr,
                        unit=curr,
                        condition=cond,
                        source_layer="selector",
                        raw_excerpt=m_text[:300],
                        locator=_build_locator(
                            kind=sq.kind,
                            selector=sq.selector,
                            excerpt=m_text,
                            decoded_text=decoded_text,
                            raw_bytes=raw_bytes,
                            encoding_used=encoding_used,
                            source_digest=source_digest,
                        ),
                        source_digest=source_digest,
                        unknown_reason=reason,
                    )
                )
            else:
                out.append(
                    ExtractedField(
                        field_key=key,
                        role=sq.role,
                        value_state="observed",
                        normalized_value=m_text,
                        source_layer="selector",
                        raw_excerpt=m_text[:300],
                        locator=_build_locator(
                            kind=sq.kind,
                            selector=sq.selector,
                            excerpt=m_text,
                            decoded_text=decoded_text,
                            raw_bytes=raw_bytes,
                            encoding_used=encoding_used,
                            source_digest=source_digest,
                        ),
                        source_digest=source_digest,
                    )
                )

    for ef in expected_fields:
        if ef.selector_kind in ("css", "xpath") and ef.selector:
            sel_kind: Literal["css", "xpath"] = ef.selector_kind
            matches = _eval_bounded_selector(
                clean_tree,
                sel_kind,
                ef.selector,
                limits,
                attribute=ef.attribute,
            )
            if matches:
                m_text, _ = matches[0]
                if ef.kind == "money":
                    dec_s, curr, cond, reason = _parse_money_text(m_text)
                    out.append(
                        ExtractedField(
                            field_key=ef.key,
                            role=ef.role,
                            value_state=("observed" if dec_s and curr else ("estimated" if dec_s else "unknown")),
                            normalized_value=dec_s,
                            currency=curr,
                            unit=curr,
                            condition=cond,
                            source_layer="selector",
                            raw_excerpt=m_text[:300],
                            locator=_build_locator(
                                kind=sel_kind,
                                selector=ef.selector,
                                excerpt=m_text,
                                decoded_text=decoded_text,
                                raw_bytes=raw_bytes,
                                encoding_used=encoding_used,
                                source_digest=source_digest,
                            ),
                            source_digest=source_digest,
                            unknown_reason=reason,
                        )
                    )
                else:
                    out.append(
                        ExtractedField(
                            field_key=ef.key,
                            role=ef.role,
                            value_state="observed",
                            normalized_value=m_text,
                            source_layer="selector",
                            raw_excerpt=m_text[:300],
                            locator=_build_locator(
                                kind=sel_kind,
                                selector=ef.selector,
                                excerpt=m_text,
                                decoded_text=decoded_text,
                                raw_bytes=raw_bytes,
                                encoding_used=encoding_used,
                                source_digest=source_digest,
                            ),
                            source_digest=source_digest,
                        )
                    )
    return out


def extract_document(request: ExtractRequest) -> ExtractResult:
    """Pure offline extraction against an immutable ResponseArtifact.

    Must only be invoked inside the isolated extraction worker in production/gateway paths.
    """
    art = request.artifact
    limits = request.limits
    decoded_text, encoding_used, warnings = decode_html_bytes(
        art.content_bytes,
        content_type=art.content_type,
        declared_encoding=art.encoding,
    )

    if art.truncated:
        warnings.append("SOURCE_TRUNCATED")

    blocked = art.status_code in (401, 403, 429) or art.status_code >= 400
    if blocked:
        warnings.append(f"HTTP_STATUS_{art.status_code}")

    if not decoded_text.strip():
        warnings.append("EMPTY_HTML")

    tree = parse_html_tree(decoded_text, content_type=art.content_type)
    prompt_signals = _scan_prompt_injections(tree, decoded_text)

    json_ld_blocks, dup_records = _extract_json_ld_blocks(tree, limits, warnings)
    json_ld_fields: list[ExtractedField] = []
    for b_idx, block in enumerate(json_ld_blocks):
        _walk_json_ld(
            block,
            f"/{b_idx}",
            decoded_text=decoded_text,
            raw_bytes=art.content_bytes,
            encoding_used=encoding_used,
            source_digest=art.source_digest,
            out_fields=json_ld_fields,
        )
    for ptr, dup_key, raw_dup, _val in dup_records:
        if dup_key.lower() in ("price", "lowprice", "sku", "availability", "name"):
            role = (
                "item_price"
                if dup_key.lower() in ("price", "lowprice")
                else (
                    "stock" if dup_key.lower() == "availability" else ("title" if dup_key.lower() == "name" else "sku")
                )
            )
            norm_v: str | None = raw_dup.strip('"')
            if role == "item_price" and norm_v is not None:
                try:
                    norm_v = format(Decimal(norm_v.replace(",", "")), "f")
                except InvalidOperation:
                    norm_v = None
            json_ld_fields.append(
                ExtractedField(
                    field_key=f"dup_{dup_key}",
                    role=role,
                    value_state="estimated" if norm_v is not None else "unknown",
                    normalized_value=norm_v,
                    source_layer="json_ld",
                    raw_excerpt=raw_dup[:300],
                    locator=_build_locator(
                        kind="json_ld",
                        selector=ptr,
                        excerpt=raw_dup.strip('"'),
                        decoded_text=decoded_text,
                        raw_bytes=art.content_bytes,
                        encoding_used=encoding_used,
                        source_digest=art.source_digest,
                    ),
                    source_digest=art.source_digest,
                    unknown_reason="DUPLICATE_JSON_KEY",
                )
            )

    meta_tags, title, meta_fields = _extract_meta_tags(
        tree,
        art.base_url,
        decoded_text=decoded_text,
        raw_bytes=art.content_bytes,
        encoding_used=encoding_used,
        source_digest=art.source_digest,
    )

    clean_tree = _strip_non_content_nodes(tree)
    max_text_chars = min(request.char_budget, limits.max_text_chars, request.token_budget * 4)
    main_text, text_truncated = _extract_main_text(clean_tree, max_text_chars) if request.include_text else ("", False)

    partial_dynamic = False
    if _CHALLENGE_RE.search(decoded_text):
        partial_dynamic = True
        warnings.append("CHALLENGE_DETECTED")
    elif (
        len(main_text.strip()) < 40
        and len(tree.xpath("//script")) > 0
        and tree.xpath("//*[@id='root' or @id='app' or @id='__next']")
    ):
        partial_dynamic = True
        warnings.append("PARTIAL_DYNAMIC_COVERAGE")

    dom_fields = _extract_dom_semantic_fields(
        clean_tree,
        decoded_text=decoded_text,
        raw_bytes=art.content_bytes,
        encoding_used=encoding_used,
        source_digest=art.source_digest,
        limits=limits,
    )
    selector_fields = _run_explicit_selectors(
        clean_tree,
        request.selectors,
        request.expected_fields,
        decoded_text=decoded_text,
        raw_bytes=art.content_bytes,
        encoding_used=encoding_used,
        source_digest=art.source_digest,
        limits=limits,
        warnings=warnings,
    )

    all_fields: list[ExtractedField] = [*json_ld_fields, *meta_fields, *dom_fields, *selector_fields]

    # Ensure missing expected fields remain explicit `unknown` (NEVER 0)
    present_keys = {f.field_key for f in all_fields if f.value_state != "unknown"}
    present_roles = {f.role for f in all_fields if f.value_state != "unknown"}
    for ef in request.expected_fields:
        if ef.key not in present_keys and ef.role not in present_roles:
            all_fields.append(
                ExtractedField(
                    field_key=ef.key,
                    role=ef.role,
                    value_state="unknown",
                    normalized_value=None,
                    source_layer="missing",
                    raw_excerpt="",
                    locator=None,
                    source_digest=art.source_digest,
                    verified=False,
                    unknown_reason=f"HTTP_{art.status_code}"
                    if blocked
                    else ("PARTIAL_DYNAMIC_COVERAGE" if partial_dynamic else "MISSING_VALUE"),
                )
            )

    # Cap total claims conservatively
    if len(all_fields) > request.max_claims:
        all_fields = all_fields[: request.max_claims]
        warnings.append("CLAIMS_TRUNCATED")

    # Verify each citation reproducibly against source_digest + locator
    verified_fields: list[ExtractedField] = []
    for f in all_fields:
        is_ver = verify_citation(
            decoded_text=decoded_text,
            raw_bytes=art.content_bytes,
            source_digest=art.source_digest,
            field=f,
            tree=clean_tree if f.source_layer in ("dom", "selector") else tree,
            limits=limits,
        )
        verified_fields.append(
            ExtractedField(
                field_key=f.field_key,
                role=f.role,
                value_state=f.value_state,
                normalized_value=f.normalized_value,
                currency=f.currency,
                unit=f.unit,
                condition=f.condition,
                source_layer=f.source_layer,
                raw_excerpt=f.raw_excerpt,
                locator=f.locator,
                source_digest=f.source_digest,
                verified=is_ver,
                unknown_reason=f.unknown_reason,
            )
        )

    contradictions = _detect_contradictions(verified_fields)
    if contradictions:
        warnings.append("CONTRADICTIONS_DETECTED")

    links = (
        _extract_links(
            clean_tree,
            art.base_url,
            limits,
            decoded_text=decoded_text,
            raw_bytes=art.content_bytes,
            encoding_used=encoding_used,
            source_digest=art.source_digest,
        )
        if request.include_links
        else []
    )
    if request.include_tables:
        tables, tbl_warnings = _extract_tables(
            clean_tree,
            limits,
            decoded_text=decoded_text,
            raw_bytes=art.content_bytes,
            encoding_used=encoding_used,
            source_digest=art.source_digest,
        )
        warnings.extend(tbl_warnings)
    else:
        tables = []

    if title is None:
        h1_nodes = clean_tree.xpath("//h1")
        if h1_nodes:
            title = _norm_ws("".join(h1_nodes[0].itertext()))[:240] or None

    status: Literal["complete", "partial", "unavailable", "failed"] = "complete"
    if blocked:
        status = "unavailable"
    elif art.truncated or partial_dynamic or text_truncated or any(f.value_state == "unknown" for f in verified_fields):
        status = "partial"
    elif not decoded_text.strip():
        status = "failed"

    chars_used = len(main_text)
    tokens_est = max(1, (chars_used + 3) // 4) if chars_used else 0
    observed_count = sum(1 for f in verified_fields if f.value_state == "observed")
    unknown_count = sum(1 for f in verified_fields if f.value_state == "unknown")
    budget = ContextBudgetMetadata(
        char_budget=request.char_budget,
        chars_used=chars_used,
        token_budget=request.token_budget,
        tokens_estimated=tokens_est,
        truncated=text_truncated or art.truncated or any(t.truncated for t in tables),
        coverage={
            "expectedFields": len(request.expected_fields),
            "observedFields": observed_count,
            "unknownFields": unknown_count,
            "partialDynamic": partial_dynamic,
            "blockedOrRestricted": blocked,
            "jsonLdCount": len(json_ld_blocks),
            "tableCount": len(tables),
            "linkCount": len(links),
            "contradictionCount": len(contradictions),
        },
    )

    return ExtractResult(
        source_digest=art.source_digest,
        base_url=art.base_url,
        status_code=art.status_code,
        encoding_used=encoding_used,
        fetched_at=art.fetched_at,
        extracted_at=utc_now_iso(),
        status=status,
        title=title,
        main_text=main_text,
        prompt_injection_signals=tuple(prompt_signals),
        fields=tuple(verified_fields),
        contradictions=tuple(contradictions),
        json_ld=tuple(json_ld_blocks),
        meta_tags=meta_tags,
        links=tuple(links),
        tables=tuple(tables),
        warnings=tuple(dict.fromkeys(warnings)),
        budget=budget,
        parser_name=PARSER_NAME,
        parser_version=PARSER_VERSION,
        provenance_kind=art.provenance_kind,
    )
