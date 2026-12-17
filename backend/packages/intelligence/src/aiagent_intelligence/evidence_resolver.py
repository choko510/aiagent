"""Canonical Evidence & Artifact verification for Intelligence Foundation (WEX + MMI).

Resolves referenced `artifactId` + `evidenceRef` directly from DB/store, verifying
owner/tenant/workspace scope, revocation, expiry, immutable SHA-256 bytes,
acquisition provenance, and locator fidelity against original bytes.

User-supplied strings without verified server acquisition + byte-verified locator
remain `USER_PROVIDED` and can never forge `VERIFIED_ACQUISITION` or reliability receipts.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from .contracts import IntelligenceError, Principal, RecordProvenance, SourceRecord, currency_exponent, ensure_utc

_CSS_TOKEN_RE = re.compile(r"[a-z0-9_-]+")
_ALNUM_TOKEN_RE = re.compile(r"[a-z0-9]+")
_ASCII_TITLE_TOKEN_RE = re.compile(r"[A-Za-z0-9-]{2,}")
_CJK_TITLE_TOKEN_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]{2,}")


def _is_valid_uuid(value: str) -> bool:
    try:
        UUID(value)
        return True
    except ValueError:
        return False


def _extract_artifact_id(raw: Mapping[str, Any], ev_ref: Mapping[str, Any]) -> str | None:
    for candidate in (
        ev_ref.get("artifact_id"),
        ev_ref.get("artifactId"),
        raw.get("artifact_id"),
        raw.get("artifactId"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _extract_declared_sha256(raw: Mapping[str, Any], ev_ref: Mapping[str, Any]) -> str | None:
    for candidate in (
        ev_ref.get("content_sha256"),
        ev_ref.get("contentSha256"),
        ev_ref.get("sourceDigest"),
        raw.get("sourceDigest"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _normalize_ev_ref_dict(raw_ev: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize camelCase/snake_case keys into EvidenceRef field names."""
    out = dict(raw_ev)
    aliases = {
        "evidenceId": "evidence_id",
        "sourceId": "source_id",
        "fetchedAt": "fetched_at",
        "observedAt": "observed_at",
        "sourcePublishedAt": "source_published_at",
        "validUntil": "valid_until",
        "artifactId": "artifact_id",
        "sourceUrlSanitized": "source_url_sanitized",
        "contentSha256": "content_sha256",
        "sourceDigest": "content_sha256",
    }
    for camel, snake in aliases.items():
        if camel in out:
            val = out.pop(camel)
            out.setdefault(snake, val)
    return out


_BUYBACK_CUE_RE = re.compile(r"(?i)(?:買取|買い取り|査定|下取り|buyback|trade[\s-]*in|payout|sell\s*(?:to\s*us|back))")
_NET_PAYOUT_CUE_RE = re.compile(
    r"(?i)(?:手取|手取り|実質受取|純受取|振込額|振込予定|控除後|手数料控除|net[\s_-]*payout|after[\s_-]*fees|take[\s_-]*home)"
)
_BUYBACK_CAP_RE = re.compile(r"(?i)(?:買取上限|最大買取|最大査定|上限価格|上限額|up\s+to\b)")
_SHIPPING_ONLY_RE = re.compile(r"(?i)(?:送料|配送料|postage|shipping\s*(?:fee|cost)?|delivery\s*(?:fee|cost))")
_OUT_OF_STOCK_RE = re.compile(r"(?i)(?:在庫切れ|売り切れ|品切れ|入荷待ち|out\s*of\s*stock|sold\s*out|unavailable)")
_IN_STOCK_RE = re.compile(r"(?i)(?:在庫あり|在庫有り|在庫僅少|即納|販売中|in\s*stock|instock|available)")
_USED_CONDITION_RE = re.compile(r"(?i)(?:中古|美品|訳あり|ジャンク|pre-?owned|second[\s-]*hand|\bused\b|\bjunk\b)")
_NEW_CONDITION_RE = re.compile(r"(?i)(?:新品|未使用|未開封|brand[\s-]*new|\bnew\b|\bmint\b)")
_REFURBISHED_CONDITION_RE = re.compile(r"(?i)(?:再生品|整備済|整備済み|リファービッシュ|\brefurbished\b|\brenewed\b)")
_OPEN_BOX_CONDITION_RE = re.compile(r"(?i)(?:(?<!未)開封済|(?<!未)開封品|展示品|\bopen[\s-]*box\b)")
_EXACT_SKU_RE = re.compile(r"(?:SKU|商品コード)\s*[:：#]?\s*([A-Za-z0-9._-]{3,64})", re.IGNORECASE)
_EXACT_ASIN_RE = re.compile(r"\bASIN\s*[:：#]?\s*([A-Za-z0-9]{10})\b", re.IGNORECASE)
_EXACT_GTIN_RE = re.compile(r"\bGTIN\s*[:：#]?\s*(\d{8}|\d{12,14})\b", re.IGNORECASE)
_EXACT_JAN_RE = re.compile(r"\bJAN\s*[:：#]?\s*(\d{8}|\d{13})\b", re.IGNORECASE)
_EXACT_EAN_RE = re.compile(r"\bEAN\s*[:：#]?\s*(\d{8}|\d{13})\b", re.IGNORECASE)
_EXACT_UPC_RE = re.compile(r"\bUPC\s*[:：#]?\s*(\d{12})\b", re.IGNORECASE)
_EXACT_MPN_RE = re.compile(r"\bMPN\s*[:：#]?\s*([A-Za-z0-9._/-]{2,64})", re.IGNORECASE)
_EXACT_MODEL_RE = re.compile(r"(?:型番|モデル|Model(?:\s*No\.?)?)\s*[:：#]?\s*([A-Za-z0-9._/-]{2,64})", re.IGNORECASE)
_BARCODE_DIGITS_RE = re.compile(r"^\d{8}$|^\d{12,14}$")
_CAPACITY_VALUE_RE = re.compile(
    r"(?i)^\d+(?:\.\d+)?\s*(?:kb|mb|gb|tb|ml|l|g|kg|mah|wh|w|v|mm|cm|in|inch|インチ|個|枚|本)$"
)
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9._/-]+")
_CLAUSE_SPLIT_RE = re.compile(r"[;\n/／|｜・]+")


def _token_present_in_scope(val: str, scope_low: str) -> bool:
    if _ASCII_TOKEN_RE.fullmatch(val):
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(val)}(?![a-z0-9])", scope_low))
    return val in scope_low


_OFFER_CONTAINER_TAGS = frozenset({"article", "section"})
_OFFER_CLASS_TOKENS = frozenset({"offer", "product", "item", "card", "listing", "buyback-offer"})
_AD_OR_NOISE_TOKENS = frozenset(
    {"ad", "ads", "advert", "advertisement", "promo", "sponsored", "banner", "recommend", "related", "other-item"}
)


def _is_offer_container(el: Any) -> bool:
    tag = str(getattr(el, "tag", "") or "").lower()
    if tag in _OFFER_CONTAINER_TAGS:
        return True
    if el.get("data-offer") is not None or el.get("data-product") is not None or el.get("itemscope") is not None:
        return True
    tokens = set(_CSS_TOKEN_RE.findall(f"{el.get('class') or ''} {el.get('id') or ''}".lower()))
    return bool(tokens & _OFFER_CLASS_TOKENS)


def _is_noise_subtree(el: Any) -> bool:
    tag = str(getattr(el, "tag", "") or "").lower()
    if tag in {"aside", "script", "style", "noscript"}:
        return True
    tokens = set(_CSS_TOKEN_RE.findall(f"{el.get('class') or ''} {el.get('id') or ''}".lower()))
    return bool(tokens & _AD_OR_NOISE_TOKENS)


def _node_contains(ancestor: Any, target: Any) -> bool:
    cur = target
    while cur is not None:
        if cur is ancestor:
            return True
        cur = cur.getparent()
    return False


def _scoped_text_without_sibling_offers(root: Any, matched_node: Any) -> str:
    parts: list[str] = []

    def _walk(el: Any) -> None:
        if el is not matched_node and not _node_contains(el, matched_node):
            if _is_noise_subtree(el) or _is_offer_container(el):
                return
        elif str(getattr(el, "tag", "") or "").lower() in {"script", "style", "noscript"}:
            return
        if el.text:
            parts.append(el.text)
        for child in el:
            _walk(child)
            if child.tail:
                parts.append(child.tail)

    _walk(root)
    return " ".join(parts)


def _node_attr_ctx(el: Any) -> str:
    return " ".join(
        str(el.get(k) or "") for k in ("class", "id", "data-role", "itemprop", "aria-label") if el.get(k)
    ).strip()


def _currency_money_matches(txt: str, money_re: re.Pattern[str]) -> list[re.Match[str]]:
    return [m for m in money_re.finditer(txt) if (m.group("prefix") or m.group("suffix"))]


def _resolve_amount_role_scope(
    matched_node: Any | None,
    offer_root: Any | None,
    offer_scope_text: str,
    located_text: str,
    money_re: re.Pattern[str],
    parsed_minor: int | None,
    currency_exp: int,
) -> tuple[str, int]:
    """Bind the located price to its narrowest enclosing single-amount scope inside the offer."""
    if matched_node is not None:
        best_el = matched_node
        best_txt = _scoped_text_without_sibling_offers(matched_node, matched_node)
        best_count = len(_currency_money_matches(best_txt, money_re))
        cur = matched_node.getparent() if hasattr(matched_node, "getparent") else None
        while cur is not None:
            cand_txt = _scoped_text_without_sibling_offers(cur, matched_node)
            cand_count = len(_currency_money_matches(cand_txt, money_re))
            if cand_count > 1:
                break
            best_el = cur
            best_txt = cand_txt
            best_count = cand_count
            if cur is offer_root or str(getattr(cur, "tag", "") or "").lower() == "body":
                break
            cur = cur.getparent()
        combined = f"{_node_attr_ctx(best_el)} {best_txt}".strip()
        if best_count <= 1:
            return combined, best_count
        if parsed_minor is not None:
            matching_clauses: list[str] = []
            for raw_clause in _CLAUSE_SPLIT_RE.split(best_txt):
                clause = raw_clause.strip()
                ms = _currency_money_matches(clause, money_re)
                if len(ms) != 1:
                    continue
                with contextlib.suppress(InvalidOperation, ValueError):
                    c_scaled = Decimal(ms[0].group("number").replace(",", "")) * (Decimal(10) ** currency_exp)
                    if c_scaled == c_scaled.to_integral_value() and int(c_scaled) == parsed_minor:
                        matching_clauses.append(clause)
            if len(matching_clauses) == 1:
                return f"{_node_attr_ctx(matched_node)} {matching_clauses[0]}".strip(), 1
        return f"{_node_attr_ctx(matched_node)} {located_text}".strip(), best_count

    offer_money_count = len(_currency_money_matches(offer_scope_text, money_re))
    if offer_money_count <= 1:
        return f"{located_text} {offer_scope_text}".strip(), offer_money_count
    loc_count = len(_currency_money_matches(located_text, money_re))
    return located_text.strip(), loc_count


def _extract_offer_scope_text(tree: Any, matched_node: Any | None, located_text: str) -> tuple[str, bool, Any | None]:
    """Return `(offer_scope_text, is_multi_offer, offer_root)` isolated to `matched_node`'s enclosing offer/product."""
    all_containers = [el for el in tree.iter() if isinstance(getattr(el, "tag", None), str) and _is_offer_container(el)]
    top_containers = [
        c for c in all_containers if not any(anc is not c and _is_offer_container(anc) for anc in c.iterancestors())
    ]
    is_multi_offer = len(top_containers) >= 2
    if matched_node is not None:
        cur = matched_node
        offer_root = None
        while cur is not None:
            if cur is not matched_node and _is_offer_container(cur):
                offer_root = cur
                break
            tag = str(getattr(cur, "tag", "") or "").lower()
            if tag == "body":
                offer_root = cur
                break
            cur = cur.getparent()
        if offer_root is not None:
            scope_txt = _scoped_text_without_sibling_offers(offer_root, matched_node)
            if not is_multi_offer:
                title_nodes = tree.xpath("//head/title | //title")
                title_txt = " ".join("".join(n.itertext()) for n in title_nodes)
                return f"{title_txt} {scope_txt}".strip(), False, offer_root
            return scope_txt.strip(), True, offer_root
    if is_multi_offer:
        return located_text, True, None
    title_nodes = tree.xpath("//head/title | //title | //h1 | //h2 | //h3")
    head_txt = " ".join("".join(n.itertext()) for n in title_nodes)
    body_nodes = tree.xpath("//body")
    body_txt = (
        _scoped_text_without_sibling_offers(body_nodes[0], matched_node)
        if body_nodes
        else _scoped_text_without_sibling_offers(tree, matched_node)
    )
    return f"{head_txt} {body_txt}".strip(), False, None


def _verify_wex_record_claims(
    scoped: dict[str, Any],
    ev_dict: Mapping[str, Any],
    stored: Any,
    located_text: str,
    *,
    matched_node: Any | None = None,
    parsed_tree: Any | None = None,
) -> bool:
    """Independently verify SourceRecord scalar values, role, stock, condition, entity attributes, and source_id."""
    from aiagent_web_extraction.extractor import (
        _CURRENCY_DECIMALS,
        _MONEY_RE,
        _TAX_EXCLUDED_RE,
        _TAX_INCLUDED_RE,
        _norm_ws,
        _parse_money_text,
        decode_html_bytes,
        parse_html_tree,
    )

    decoded_html, _, _ = decode_html_bytes(
        stored.artifact.content_bytes,
        content_type=stored.artifact.content_type,
        declared_encoding=stored.artifact.encoding,
    )
    tree = (
        parsed_tree
        if parsed_tree is not None
        else parse_html_tree(decoded_html, content_type=stored.artifact.content_type)
    )
    offer_scope_text, _is_multi_offer, offer_root = _extract_offer_scope_text(tree, matched_node, located_text)

    # 1. source_id consistency with evidence_ref & artifact origin/url
    rec_sid = str(scoped.get("source_id") or "").strip()
    ev_sid = str(ev_dict.get("source_id") or "").strip()
    if not rec_sid or (ev_sid and ev_sid != rec_sid):
        return False
    sid_tokens = [
        tok
        for tok in _ALNUM_TOKEN_RE.findall(rec_sid.lower())
        if tok not in {"com", "jp", "net", "org", "test", "www", "http", "https"}
    ]
    url_tokens = set(_ALNUM_TOKEN_RE.findall(stored.artifact.base_url.lower()))
    if sid_tokens and not all(tok in url_tokens for tok in sid_tokens):
        return False

    # 2. Exact price, currency, and non-truncating decimal exponent binding against exact locator text
    raw_minor = scoped.get("price_minor")
    raw_curr = scoped.get("currency")
    raw_exp = scoped.get("price_exponent")
    parsed_minor_val: int | None = None
    currency_exp = 0
    if raw_minor is not None or raw_curr is not None:
        if raw_minor is None or raw_curr is None or isinstance(raw_minor, (bool, float)):
            return False
        dec_str, parsed_cur, _cond, _reason = _parse_money_text(located_text)
        if dec_str is None or parsed_cur is None:
            return False
        expected_cur = str(raw_curr).strip().upper()
        if parsed_cur.upper() != expected_cur:
            return False
        exp = _CURRENCY_DECIMALS.get(expected_cur, currency_exponent(expected_cur))
        currency_exp = exp
        if raw_exp is not None and int(raw_exp) != exp:
            return False
        try:
            raw_m = _MONEY_RE.search(_norm_ws(located_text))
            if raw_m is not None:
                raw_scaled = Decimal(raw_m.group("number").replace(",", "")) * (Decimal(10) ** exp)
                if raw_scaled != raw_scaled.to_integral_value():
                    return False
            scaled = Decimal(dec_str) * (Decimal(10) ** exp)
            if scaled != scaled.to_integral_value():
                return False
            parsed_minor = int(scaled)
        except Exception:
            return False
        if int(raw_minor) != parsed_minor:
            return False
        parsed_minor_val = parsed_minor

    # 3. Unique amount <-> price role binding (never let another amount's net_payout/buyback cue promote this amount)
    role = str(scoped.get("price_role") or "retail_reference")
    local_role_scope, local_money_cnt = _resolve_amount_role_scope(
        matched_node, offer_root, offer_scope_text, located_text, _MONEY_RE, parsed_minor_val, currency_exp
    )
    if _SHIPPING_ONLY_RE.search(local_role_scope):
        return False
    if role == "buyback_quote":
        if (
            local_money_cnt > 1
            or not _BUYBACK_CUE_RE.search(local_role_scope)
            or _BUYBACK_CAP_RE.search(local_role_scope)
            or _BUYBACK_CAP_RE.search(offer_scope_text)
        ):
            return False
    elif role == "net_payout":
        if (
            local_money_cnt > 1
            or not _NET_PAYOUT_CUE_RE.search(local_role_scope)
            or _BUYBACK_CAP_RE.search(local_role_scope)
            or _BUYBACK_CAP_RE.search(offer_scope_text)
        ):
            return False
    elif role == "purchase_offer" and (
        _BUYBACK_CUE_RE.search(local_role_scope) or _NET_PAYOUT_CUE_RE.search(local_role_scope)
    ):
        return False

    # 4. Stock availability binding strictly within offer_scope_text
    stock_claim = scoped.get("stock_available")
    if stock_claim is True:
        if _OUT_OF_STOCK_RE.search(located_text) or _OUT_OF_STOCK_RE.search(offer_scope_text):
            return False
        if not _IN_STOCK_RE.search(offer_scope_text):
            return False
    elif (
        stock_claim is False and _IN_STOCK_RE.search(offer_scope_text) and not _OUT_OF_STOCK_RE.search(offer_scope_text)
    ):
        return False

    # 5. Mutually exclusive condition classification within offer_scope_text
    claimed_cond = str(scoped.get("condition") or "UNKNOWN").strip().upper()
    valid_conditions = {"NEW", "USED", "REFURBISHED", "OPEN_BOX", "UNKNOWN"}
    if claimed_cond not in valid_conditions:
        return False
    detected_conds: set[str] = set()
    if _NEW_CONDITION_RE.search(offer_scope_text):
        detected_conds.add("NEW")
    if _USED_CONDITION_RE.search(offer_scope_text):
        detected_conds.add("USED")
    if _REFURBISHED_CONDITION_RE.search(offer_scope_text):
        detected_conds.add("REFURBISHED")
    if _OPEN_BOX_CONDITION_RE.search(offer_scope_text):
        detected_conds.add("OPEN_BOX")
    if len(detected_conds) > 1:
        return False
    if claimed_cond != "UNKNOWN":
        if detected_conds and detected_conds != {claimed_cond}:
            return False
        if claimed_cond in ("REFURBISHED", "OPEN_BOX") and detected_conds != {claimed_cond}:
            return False
    if scoped.get("condition_verified") is True and (claimed_cond == "UNKNOWN" or detected_conds != {claimed_cond}):
        return False

    # 6. Typed entity / product attributes, title, tax mode, and validity_until binding
    scope_low = offer_scope_text.lower()
    sku_vals = {m.strip().lower() for m in _EXACT_SKU_RE.findall(offer_scope_text)}
    asin_vals = {m.strip().lower() for m in _EXACT_ASIN_RE.findall(offer_scope_text)}
    gtin_label_vals = {m.strip().lower() for m in _EXACT_GTIN_RE.findall(offer_scope_text)}
    jan_label_vals = {m.strip().lower() for m in _EXACT_JAN_RE.findall(offer_scope_text)}
    ean_label_vals = {m.strip().lower() for m in _EXACT_EAN_RE.findall(offer_scope_text)}
    upc_label_vals = {m.strip().lower() for m in _EXACT_UPC_RE.findall(offer_scope_text)}
    gtin_all_vals = gtin_label_vals | jan_label_vals | ean_label_vals | upc_label_vals
    mpn_label_vals = {m.strip().lower() for m in _EXACT_MPN_RE.findall(offer_scope_text)}
    model_label_vals = {m.strip().lower() for m in _EXACT_MODEL_RE.findall(offer_scope_text)}
    all_typed_ids = sku_vals | asin_vals | gtin_all_vals | mpn_label_vals | model_label_vals

    raw_attrs = scoped.get("attributes")
    if isinstance(raw_attrs, Mapping):
        for raw_k, raw_v in raw_attrs.items():
            if raw_v is None:
                continue
            attr_key = str(raw_k).strip().lower()
            if attr_key == "tax_included":
                if raw_v is True:
                    if _TAX_EXCLUDED_RE.search(located_text) or not _TAX_INCLUDED_RE.search(offer_scope_text):
                        return False
                elif raw_v is False:
                    if _TAX_INCLUDED_RE.search(located_text) or not _TAX_EXCLUDED_RE.search(offer_scope_text):
                        return False
                else:
                    return False
                continue
            if isinstance(raw_v, (bool, dict, list, tuple, set)):
                return False
            val = str(raw_v).strip().lower()
            if not val:
                continue
            if attr_key == "sku":
                if not sku_vals or val not in sku_vals:
                    return False
                continue
            if attr_key == "asin":
                if not re.fullmatch(r"[a-z0-9]{10}", val) or not asin_vals or val not in asin_vals:
                    return False
                continue
            if attr_key == "gtin":
                if not _BARCODE_DIGITS_RE.fullmatch(val) or not gtin_all_vals or val not in gtin_all_vals:
                    return False
                continue
            if attr_key == "jan":
                if not re.fullmatch(r"\d{8}|\d{13}", val) or not jan_label_vals or val not in jan_label_vals:
                    return False
                continue
            if attr_key == "ean":
                if not re.fullmatch(r"\d{8}|\d{13}", val) or not ean_label_vals or val not in ean_label_vals:
                    return False
                continue
            if attr_key == "upc":
                if not re.fullmatch(r"\d{12}", val) or not upc_label_vals or val not in upc_label_vals:
                    return False
                continue
            if attr_key == "mpn":
                allowed_mpns = mpn_label_vals if mpn_label_vals else model_label_vals
                if not allowed_mpns or val not in allowed_mpns:
                    return False
                continue
            if attr_key == "model":
                allowed_models = model_label_vals if model_label_vals else mpn_label_vals
                if not allowed_models or val not in allowed_models:
                    return False
                continue
            if attr_key == "capacity":
                if not _CAPACITY_VALUE_RE.fullmatch(val) or not _token_present_in_scope(val, scope_low):
                    return False
                continue
            if attr_key == "brand":
                if (
                    _CAPACITY_VALUE_RE.fullmatch(val)
                    or _BARCODE_DIGITS_RE.fullmatch(val)
                    or val in (sku_vals | asin_vals | gtin_all_vals)
                    or not _token_present_in_scope(val, scope_low)
                ):
                    return False
                continue
            if val in all_typed_ids or not _token_present_in_scope(val, scope_low):
                return False

    title_raw = str(scoped.get("title") or "").strip()
    if title_raw:
        ascii_tokens = [tok.lower() for tok in _ASCII_TITLE_TOKEN_RE.findall(title_raw) if len(tok) >= 2]
        cjk_tokens = _CJK_TITLE_TOKEN_RE.findall(title_raw)
        if not ascii_tokens and not cjk_tokens:
            if title_raw.lower() not in scope_low:
                return False
        else:
            if any(not _token_present_in_scope(tok, scope_low) for tok in ascii_tokens):
                return False
            if any(tok not in offer_scope_text for tok in cjk_tokens):
                return False

    vu_raw = scoped.get("valid_until") or ev_dict.get("valid_until")
    if isinstance(vu_raw, str) and vu_raw.strip():
        iso_date = vu_raw.strip()[:10]
        if iso_date not in offer_scope_text:
            return False

    return True


class CanonicalEvidenceResolver:
    """Resolves and verifies WEX / MMI artifact evidence for incoming Intelligence SourceRecords."""

    def __init__(
        self,
        *,
        db: Any = None,
        wex_store: Any = None,
        mmi_store: Any = None,
        profile: str | None = None,
    ) -> None:
        self._db = db
        self._wex_store = wex_store
        self._mmi_store = mmi_store
        self._profile = profile

    def _effective_wex_store(self) -> Any:
        if self._wex_store is not None:
            return self._wex_store
        if self._db is not None:
            from aiagent_web_extraction.service import PostgresWebArtifactStore, load_web_artifact_key_ring

            return PostgresWebArtifactStore(
                self._db,
                key_ring=load_web_artifact_key_ring(profile=self._profile),
            )
        return None

    def _resolve_mmi_artifact(
        self,
        principal: Principal,
        artifact_id: str,
        *,
        declared_sha: str | None,
        locator: Mapping[str, Any] | None,
        eval_now: datetime,
    ) -> dict[str, Any] | None:
        art_row: dict[str, Any] | None = None
        job_outcome: dict[str, Any] | None = None

        if self._mmi_store is not None:
            from aiagent_multimodal.store import Principal as MmiPrincipal

            mmi_p = MmiPrincipal(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
            )
            art = self._mmi_store.get_artifact(mmi_p, artifact_id)
            if art is None:
                return None
            art_row = {
                "id": art.id,
                "owner_user_id": art.owner_user_id,
                "workspace_id": art.workspace_id,
                "content_sha256": art.content_sha256,
                "quarantine_state": art.quarantine_state,
                "expires_at": art.expires_at,
                "revoked_at": art.revoked_at,
                "created_at": art.created_at,
            }
            job = self._mmi_store.latest_job(mmi_p, artifact_id)
            if job is not None and job.status == "succeeded" and isinstance(job.outcome, dict):
                job_outcome = job.outcome
        elif self._db is not None and _is_valid_uuid(artifact_id):
            with self._db.tx(tenant=principal.tenant_id) as c:
                row = c.execute(
                    "SELECT id, owner_user_id, workspace_id, content_sha256, quarantine_state,"
                    " expires_at, revoked_at, created_at"
                    " FROM agent.mmi_artifacts"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (principal.tenant_id, artifact_id, principal.owner_user_id, principal.workspace_id),
                ).fetchone()
                if row is None:
                    return None
                art_row = dict(row)
                jrow = c.execute(
                    "SELECT status, outcome_json FROM agent.mmi_parse_jobs"
                    " WHERE tenant_id=%s AND artifact_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND status='succeeded' ORDER BY created_at DESC LIMIT 1",
                    (principal.tenant_id, artifact_id, principal.owner_user_id, principal.workspace_id),
                ).fetchone()
                if jrow is not None and isinstance(jrow.get("outcome_json"), dict):
                    job_outcome = jrow["outcome_json"]
        else:
            return None

        assert art_row is not None
        if (
            str(art_row["owner_user_id"]) != principal.owner_user_id
            or str(art_row["workspace_id"]) != principal.workspace_id
        ):
            return None
        q_state = str(art_row["quarantine_state"])
        if art_row.get("revoked_at") is not None or q_state == "revoked":
            raise IntelligenceError("EVIDENCE_REVOKED", "referenced MMI artifact is revoked", http_status=410)
        if q_state != "admitted":
            raise IntelligenceError("EVIDENCE_QUARANTINED", "referenced MMI artifact is not admitted", http_status=409)
        exp_dt = ensure_utc(art_row["expires_at"], field_name="expires_at")
        if exp_dt is not None and exp_dt <= eval_now:
            raise IntelligenceError("EVIDENCE_EXPIRED", "referenced MMI artifact is expired", http_status=410)

        sha = str(art_row["content_sha256"]).strip()
        if declared_sha is not None and declared_sha != sha:
            raise IntelligenceError("EVIDENCE_DIGEST_MISMATCH", "MMI artifact SHA-256 mismatch", http_status=422)

        if locator is not None:
            loc_sha = locator.get("sourceSha256") or locator.get("sourceDigest")
            if loc_sha is not None and str(loc_sha) != sha:
                raise IntelligenceError("EVIDENCE_DIGEST_MISMATCH", "MMI locator digest mismatch", http_status=422)
            loc_aid = locator.get("artifactId") or locator.get("artifact_id")
            if loc_aid is not None and str(loc_aid) != artifact_id:
                raise IntelligenceError("EVIDENCE_LOCATOR_MISMATCH", "MMI locator artifactId mismatch", http_status=422)
            if job_outcome is not None and locator.get("excerpt"):
                excerpt = str(locator["excerpt"])
                candidates = job_outcome.get("candidates") or []
                matched_excerpt = any(
                    isinstance(cand, Mapping) and excerpt in str(cand.get("rawText") or cand.get("value") or "")
                    for cand in candidates
                )
                if candidates and not matched_excerpt:
                    raise IntelligenceError(
                        "EVIDENCE_LOCATOR_MISMATCH",
                        "MMI locator excerpt not found in parse outcome",
                        http_status=422,
                    )

        created_dt = ensure_utc(art_row["created_at"], field_name="created_at") or eval_now
        return {
            "artifact_id": str(art_row["id"]),
            "content_sha256": sha,
            "fetched_at": created_dt,
            "verified_acquisition": False,  # MMI uploads are USER_PROVIDED, never SERVER_FETCH/SERVER_BROWSER
        }

    def resolve_record(
        self,
        principal: Principal,
        raw: Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> SourceRecord:
        if not isinstance(raw, Mapping):
            raise IntelligenceError("INVALID_SOURCE_RECORD", "record must be an object", http_status=422)
        for field_name, expected in (
            ("tenant_id", principal.tenant_id),
            ("owner_user_id", principal.owner_user_id),
            ("workspace_id", principal.workspace_id),
        ):
            if field_name in raw and str(raw[field_name]) != expected:
                raise IntelligenceError("CROSS_OWNER_DENIED", "record scope mismatch", http_status=404)

        eval_now = ensure_utc(now, field_name="now") or datetime.now(UTC)
        raw_ev_in = raw.get("evidence_ref") if isinstance(raw.get("evidence_ref"), Mapping) else raw.get("evidenceRef")
        ev_dict = _normalize_ev_ref_dict(raw_ev_in) if isinstance(raw_ev_in, Mapping) else {}
        artifact_id = _extract_artifact_id(raw, ev_dict)

        scoped = dict(raw)
        scoped.pop("artifact_id", None)
        scoped.pop("artifactId", None)
        scoped.pop("evidenceRef", None)
        scoped["tenant_id"] = principal.tenant_id
        scoped["owner_user_id"] = principal.owner_user_id
        scoped["workspace_id"] = principal.workspace_id

        if artifact_id is None:
            # User-supplied strings can NEVER self-assert VERIFIED_ACQUISITION.
            scoped["provenance"] = "USER_PROVIDED"
            if ev_dict:
                scoped["evidence_ref"] = ev_dict
            try:
                return SourceRecord.model_validate(scoped)
            except IntelligenceError:
                raise
            except Exception as exc:
                raise IntelligenceError("INVALID_SOURCE_RECORD", str(exc), http_status=422) from exc

        declared_sha = _extract_declared_sha256(raw, ev_dict)
        locator_raw = ev_dict.get("locator")
        locator = locator_raw if isinstance(locator_raw, Mapping) else None

        wex = self._effective_wex_store()
        if wex is not None:
            from aiagent_web_extraction.adapters import resolve_locator_node_against_bytes
            from aiagent_web_extraction.contracts import WebExtractionError
            from aiagent_web_extraction.service import OwnerPrincipal

            owner = OwnerPrincipal(principal.tenant_id, principal.owner_user_id, principal.workspace_id)
            stored = None
            try:
                stored = wex.get(owner, artifact_id, allow_expired=True, allow_revoked=True)
            except WebExtractionError as exc:
                if exc.code != "NOT_FOUND":
                    raise IntelligenceError(exc.code, exc.detail, http_status=exc.http_status) from exc

            if stored is not None:
                if stored.revoked_at is not None:
                    raise IntelligenceError("EVIDENCE_REVOKED", "referenced WEX artifact is revoked", http_status=410)
                if stored.expires_at is not None:
                    exp_dt = ensure_utc(stored.expires_at, field_name="expires_at")
                    if exp_dt is not None and exp_dt <= eval_now:
                        raise IntelligenceError(
                            "EVIDENCE_EXPIRED", "referenced WEX artifact is expired", http_status=410
                        )
                actual_sha = sha256(stored.artifact.content_bytes).hexdigest()
                if actual_sha != stored.artifact.source_digest:
                    raise IntelligenceError(
                        "EVIDENCE_DIGEST_MISMATCH",
                        "stored artifact bytes failed integrity verification",
                        http_status=422,
                    )
                if declared_sha is not None and declared_sha != stored.artifact.source_digest:
                    raise IntelligenceError(
                        "EVIDENCE_DIGEST_MISMATCH",
                        "evidenceRef content_sha256 does not match immutable artifact",
                        http_status=422,
                    )

                verified_acq = stored.artifact.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER")
                verified_loc = False
                located_text = ""
                matched_node: Any = None
                parsed_tree: Any = None
                if locator is not None:
                    try:
                        verified_loc, located_text, matched_node, parsed_tree = resolve_locator_node_against_bytes(
                            stored.artifact, locator
                        )
                    except WebExtractionError as exc:
                        raise IntelligenceError("EVIDENCE_DIGEST_MISMATCH", exc.detail, http_status=422) from exc
                    if not verified_loc:
                        raise IntelligenceError(
                            "EVIDENCE_LOCATOR_MISMATCH",
                            "evidence locator failed verification against original bytes",
                            http_status=422,
                        )

                values_verified = verified_loc and _verify_wex_record_claims(
                    scoped,
                    ev_dict,
                    stored,
                    located_text,
                    matched_node=matched_node,
                    parsed_tree=parsed_tree,
                )
                provenance: RecordProvenance = (
                    "VERIFIED_ACQUISITION" if (verified_acq and verified_loc and values_verified) else "USER_PROVIDED"
                )
                origin_host = (urlsplit(stored.artifact.base_url).netloc or "").lower()
                if origin_host:
                    scoped["upstream_origin_id"] = origin_host
                ev_dict["artifact_id"] = stored.artifact_id
                ev_dict["content_sha256"] = stored.artifact.source_digest
                ev_dict["fetched_at"] = stored.artifact.fetched_at
                ev_dict["source_url_sanitized"] = stored.artifact.base_url
                ev_dict.setdefault("evidence_id", f"ev:{stored.artifact_id[:16]}")
                ev_dict["source_id"] = str(scoped.get("source_id") or ev_dict.get("source_id") or "web_extraction")
                scoped["fetched_at"] = stored.artifact.fetched_at
                scoped["evidence_ref"] = ev_dict
                scoped["provenance"] = provenance
                try:
                    return SourceRecord.model_validate(scoped)
                except IntelligenceError:
                    raise
                except Exception as exc:
                    raise IntelligenceError("INVALID_SOURCE_RECORD", str(exc), http_status=422) from exc

        mmi_meta = self._resolve_mmi_artifact(
            principal,
            artifact_id,
            declared_sha=declared_sha,
            locator=locator,
            eval_now=eval_now,
        )
        if mmi_meta is not None:
            ev_dict["artifact_id"] = mmi_meta["artifact_id"]
            ev_dict["content_sha256"] = mmi_meta["content_sha256"]
            ev_dict.setdefault("fetched_at", mmi_meta["fetched_at"])
            ev_dict.setdefault("evidence_id", f"ev:{mmi_meta['artifact_id'][:16]}")
            ev_dict.setdefault("source_id", str(scoped.get("source_id") or "multimodal"))
            scoped.setdefault("fetched_at", mmi_meta["fetched_at"])
            scoped["evidence_ref"] = ev_dict
            scoped["provenance"] = "USER_PROVIDED"
            try:
                return SourceRecord.model_validate(scoped)
            except IntelligenceError:
                raise
            except Exception as exc:
                raise IntelligenceError("INVALID_SOURCE_RECORD", str(exc), http_status=422) from exc

        raise IntelligenceError("EVIDENCE_NOT_FOUND", "referenced artifact not found", http_status=404)

    def resolve_records(
        self,
        principal: Principal,
        raw_list: Sequence[Mapping[str, Any]],
        *,
        now: datetime | None = None,
    ) -> list[SourceRecord]:
        return [self.resolve_record(principal, raw, now=now) for raw in raw_list]
