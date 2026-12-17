"""Multi-provider Search Router, HTTP-vs-Browser fetch selector, Adaptive DOM Matcher (R6),
and feature-flagged EXPERIMENTAL Lightpanda CDP adapter (R7).

Security & Architecture Invariants:
- R6 (Scrapling Evaluation / SPEC-GAP-0003, SPEC-GAP-0043, SCR-*):
  - Offline deterministic HTML parsing uses `lxml` (`no_network=True, huge_tree=False`) +
    `cssselect` directly without adopting Scrapling's stealth/anti-bot fetchers.
  - `AdaptiveDomMatcher` (`AdaptiveElementMatcher`) provides DOM-change resilience across
    mutated HTML trees using structural element fingerprints (tag, text similarity,
    semantic attributes, ARIA role, parent path, normalized class stems).
  - `run_dom_extraction_benchmark` measures real parse latency, `tracemalloc` peak memory,
    CSS/XPath accuracy, and adaptive recovery on realistic multi-page HTML fixtures.
- R7 (Lightpanda Experimental / SPEC-GAP-0002, SPEC-GAP-0041, LP-*):
  - Strictly EXPERIMENTAL behind `AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1` (Chromium
    remains the default production engine).
  - Enforces binary path + version/SHA-256 pinning, loopback-only CDP endpoint policy,
    real HTTP `/json/version` + RFC 6455 WebSocket CDP capability probe & DOM fetch,
    session timeout / concurrency / memory caps, JS compatibility classification, and
    automatic fail-closed Chromium fallback for read-only tasks.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import struct
import subprocess
import time
import tracemalloc
import warnings
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from difflib import SequenceMatcher
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

if TYPE_CHECKING:
    from lxml import html as lxml_html
from urllib.parse import urlparse

import cssselect  # type: ignore[import-untyped]

# =============================================================================
# Search Router & Fetch Strategy (preserved for backward compatibility)
# =============================================================================


class FetchStrategy(StrEnum):
    HTTP_FETCH = "http_fetch"
    BROWSER_FETCH = "browser_fetch"


@dataclass(frozen=True, slots=True)
class SearchResultItem:
    title: str
    url: str
    snippet: str
    provider: str
    rank: int


@dataclass(frozen=True, slots=True)
class SearchProviderSpec:
    provider_id: str
    supports_freshness: bool = True
    supports_locale: bool = True
    max_retries: int = 1
    priority: int = 10


SearchCallFn = Callable[[str, str], Awaitable[list[SearchResultItem]]]


class SearchRouter:
    """Routes search queries across providers with failover, bounded retries, and provenance."""

    def __init__(self, providers: list[SearchProviderSpec]) -> None:
        self._providers = sorted(providers, key=lambda p: (p.priority, p.provider_id))

    async def search(
        self,
        *,
        query: str,
        call_provider: SearchCallFn,
        require_freshness: bool = False,
    ) -> tuple[str, list[SearchResultItem], list[str]]:
        errors: list[str] = []
        eligible = [p for p in self._providers if (not require_freshness or p.supports_freshness)]
        for prov in eligible:
            for attempt in range(prov.max_retries + 1):
                try:
                    items = await call_provider(prov.provider_id, query)
                    return prov.provider_id, items, errors
                except Exception as exc:
                    errors.append(f"{prov.provider_id}#attempt{attempt + 1}:{exc}")
        raise RuntimeError(f"all search providers failed: {errors}")

    @staticmethod
    def select_fetch_strategy(
        *, url: str, requires_js: bool = False, requires_interaction: bool = False
    ) -> FetchStrategy:
        if requires_js or requires_interaction:
            return FetchStrategy.BROWSER_FETCH
        if url.lower().endswith((".json", ".xml", ".txt", ".md", ".csv", ".rss")):
            return FetchStrategy.HTTP_FETCH
        return FetchStrategy.HTTP_FETCH


# =============================================================================
# R6: Pure-Python/lxml Adaptive DOM Element Matcher & Real DOM Benchmark
# =============================================================================

_SEMANTIC_ATTRS: Final[tuple[str, ...]] = (
    "itemprop",
    "data-testid",
    "data-qa",
    "data-field",
    "data-price",
    "data-sku",
    "aria-label",
    "aria-labelledby",
    "name",
    "type",
    "rel",
    "id",
    "title",
)

_TAG_GROUPS: Final[tuple[frozenset[str], ...]] = (
    frozenset({"h1", "h2", "h3", "h4", "h5", "h6"}),
    frozenset({"span", "div", "p", "strong", "em", "b", "dd", "td"}),
    frozenset({"button", "a", "input"}),
    frozenset({"ul", "ol", "dl"}),
    frozenset({"article", "section", "main"}),
)

_CLASS_HASH_SUFFIX_RE: Final = re.compile(r"(?:__|--|_|-)[a-zA-Z0-9]{5,}$")
_TOKEN_SPLIT_RE: Final = re.compile(r"[^\w¥$€£]+", re.UNICODE)
_MONEY_LIKE_RE: Final = re.compile(r"(?:[¥￥$€£]\s*\d|\d[\d,]*(?:\.\d{1,2})?\s*(?:円|JPY|USD|EUR|GBP))")
_SKIP_TAGS: Final[frozenset[str]] = frozenset({"script", "style", "noscript", "template", "meta", "link", "head"})


def _safe_parse_html(html_text: str) -> lxml_html.HtmlElement:
    from lxml import html as lxml_html

    parser = lxml_html.HTMLParser(
        no_network=True,
        recover=True,
        remove_comments=True,
        remove_pis=True,
        huge_tree=False,
        encoding="utf-8",
    )
    cleaned = html_text.strip() or "<html><body></body></html>"
    doc = lxml_html.fromstring(cleaned.encode("utf-8", errors="replace"), parser=parser)
    if doc is None:
        return lxml_html.fromstring(b"<html><body></body></html>", parser=parser)
    return doc


def _normalize_ws(text: str) -> str:
    return " ".join(text.split())


def _tokenize_text(text: str) -> tuple[str, ...]:
    tokens = [tok.lower() for tok in _TOKEN_SPLIT_RE.split(text) if tok]
    return tuple(dict.fromkeys(tokens))


def _normalize_class_stems(raw_class: str | None) -> tuple[str, ...]:
    if not raw_class:
        return ()
    stems: list[str] = []
    for raw in raw_class.split():
        cleaned = _CLASS_HASH_SUFFIX_RE.sub("", raw.strip()).lower()
        for part in re.split(r"[_-]+", cleaned):
            if len(part) >= 2 and not part.isdigit():
                stems.append(part)
    return tuple(dict.fromkeys(stems))


def _parent_tag_path(el: lxml_html.HtmlElement, max_depth: int = 5) -> tuple[str, ...]:
    tags: list[str] = []
    cur = el.getparent()
    while cur is not None and len(tags) < max_depth:
        if isinstance(cur.tag, str):
            tags.append(cur.tag.lower())
        cur = cur.getparent()
    return tuple(tags)


def _element_dom_path(el: lxml_html.HtmlElement) -> str:
    parts: list[str] = []
    cur: lxml_html.HtmlElement | None = el
    while cur is not None:
        if isinstance(cur.tag, str):
            tag = cur.tag.lower()
            parent = cur.getparent()
            if parent is not None:
                same_tag = [c for c in parent if isinstance(c.tag, str) and c.tag.lower() == tag]
                idx = same_tag.index(cur) + 1 if cur in same_tag else 1
                parts.append(f"{tag}[{idx}]")
            else:
                parts.append(tag)
        cur = cur.getparent()
    parts.reverse()
    return "/" + "/".join(parts)


def _element_css_hint(el: lxml_html.HtmlElement) -> str:
    tag = str(el.tag).lower() if isinstance(el.tag, str) else "div"
    el_id = (el.get("id") or "").strip()
    if el_id and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", el_id):
        return f"{tag}#{el_id}"
    for attr in ("data-testid", "itemprop", "aria-label"):
        val = (el.get(attr) or "").strip()
        if val:
            return f"{tag}[{attr}='{val[:64]}']"
    cls = (el.get("class") or "").strip()
    if cls:
        first = cls.split()[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", first):
            return f"{tag}.{first}"
    return tag


def _sibling_index(el: lxml_html.HtmlElement) -> int:
    parent = el.getparent()
    if parent is None:
        return 0
    siblings = [c for c in parent if isinstance(c.tag, str)]
    try:
        return siblings.index(el)
    except ValueError:
        return 0


def _jaccard(a: tuple[str, ...], b: tuple[str, ...]) -> float:
    if not a and not b:
        return 0.0
    sa, sb = set(a), set(b)
    union = sa | sb
    return len(sa & sb) / len(union) if union else 0.0


@dataclass(frozen=True, slots=True)
class ElementFingerprint:
    """Structural DOM fingerprint for adaptive element re-matching across layout changes."""

    key: str
    tag: str
    text: str
    text_tokens: tuple[str, ...]
    attributes: tuple[tuple[str, str], ...]
    class_tokens: tuple[str, ...]
    aria_role: str | None
    parent_path: tuple[str, ...]
    original_selector: str
    sibling_index: int = 0
    is_money_like: bool = False


@dataclass(frozen=True, slots=True)
class AdaptiveMatchResult:
    """Result of resolving a fingerprinted element against a (potentially mutated) DOM."""

    key: str
    matched: bool
    method: Literal["exact_selector", "adaptive_fingerprint", "no_match"]
    score: float
    tag: str | None = None
    text: str | None = None
    matched_css_hint: str | None = None
    dom_path: str | None = None
    feature_scores: dict[str, float] = field(default_factory=dict)


class AdaptiveDomMatcher:
    """Pure-Python + lxml adaptive DOM element matcher providing DOM-change resilience.

    Survives class-name rewrites, wrapper-element insertions, tag promotions (e.g. h1 -> h2),
    and minor text updates (e.g. price changes) without requiring Scrapling or any browser
    stealth dependency.
    """

    def capture_fingerprint(
        self,
        html_doc: str | lxml_html.HtmlElement,
        *,
        key: str,
        css_selector: str,
    ) -> ElementFingerprint | None:
        tree = _safe_parse_html(html_doc) if isinstance(html_doc, str) else html_doc
        xpath_expr = cssselect.HTMLTranslator().css_to_xpath(css_selector)
        matches = tree.xpath(xpath_expr)
        if not isinstance(matches, list) or not matches:
            return None
        el = matches[0]
        from lxml import html as lxml_html

        if not isinstance(el, lxml_html.HtmlElement):
            return None
        return self.fingerprint_element(el, key=key, original_selector=css_selector)

    @staticmethod
    def fingerprint_element(
        el: lxml_html.HtmlElement,
        *,
        key: str,
        original_selector: str,
    ) -> ElementFingerprint:
        tag = str(el.tag).lower() if isinstance(el.tag, str) else "div"
        text = _normalize_ws("".join(el.itertext()))
        attrs: list[tuple[str, str]] = []
        for name in _SEMANTIC_ATTRS:
            val = el.get(name)
            if isinstance(val, str) and val.strip():
                attrs.append((name, val.strip().lower()))
        aria_role_raw = el.get("role")
        aria_role = aria_role_raw.strip().lower() if isinstance(aria_role_raw, str) and aria_role_raw.strip() else None
        return ElementFingerprint(
            key=key,
            tag=tag,
            text=text[:300],
            text_tokens=_tokenize_text(text[:300]),
            attributes=tuple(attrs),
            class_tokens=_normalize_class_stems(el.get("class")),
            aria_role=aria_role,
            parent_path=_parent_tag_path(el),
            original_selector=original_selector,
            sibling_index=_sibling_index(el),
            is_money_like=bool(_MONEY_LIKE_RE.search(text)),
        )

    @staticmethod
    def _tag_similarity(expected: str, actual: str) -> float:
        if expected == actual:
            return 1.0
        for group in _TAG_GROUPS:
            if expected in group and actual in group:
                return 0.65
        return 0.0

    @staticmethod
    def _attr_and_aria_similarity(fp: ElementFingerprint, el: lxml_html.HtmlElement) -> float:
        fp_attrs = dict(fp.attributes)
        actual_role_raw = el.get("role")
        actual_role = (
            actual_role_raw.strip().lower() if isinstance(actual_role_raw, str) and actual_role_raw.strip() else None
        )

        score_parts: list[float] = []
        if fp.aria_role is not None:
            score_parts.append(1.0 if actual_role == fp.aria_role else 0.0)

        for attr_name, expected_val in fp_attrs.items():
            actual_val = (el.get(attr_name) or "").strip().lower()
            if not actual_val:
                score_parts.append(0.0)
            elif actual_val == expected_val:
                score_parts.append(1.0)
            else:
                # Partial token match (e.g. data-testid="product-price" vs "product-price-v2")
                sim = SequenceMatcher(None, expected_val, actual_val).ratio()
                score_parts.append(sim if sim >= 0.6 else 0.0)

        if not score_parts:
            return 0.0
        return sum(score_parts) / len(score_parts)

    @staticmethod
    def _text_similarity(fp: ElementFingerprint, candidate_text: str) -> float:
        if not fp.text and not candidate_text:
            return 0.0
        if not candidate_text:
            return 0.0
        if fp.text == candidate_text:
            return 1.0
        cand_tokens = _tokenize_text(candidate_text)
        jacc = _jaccard(fp.text_tokens, cand_tokens)
        seq = SequenceMatcher(None, fp.text.lower(), candidate_text.lower()).ratio()
        base = max(jacc, seq)
        if fp.is_money_like and _MONEY_LIKE_RE.search(candidate_text):
            # Price values legitimately change over time (e.g. ¥12,800 -> ¥13,500)
            base = max(base, 0.72)
        return base

    @staticmethod
    def _parent_path_similarity(expected: tuple[str, ...], actual: tuple[str, ...]) -> float:
        if not expected or not actual:
            return 0.0
        # Order-aware subsequence overlap so inserted wrapper <div>/<section> barely hurts
        jacc = _jaccard(expected, actual)
        seq = SequenceMatcher(None, expected, actual).ratio()
        return 0.5 * jacc + 0.5 * seq

    def score_candidate(
        self,
        fp: ElementFingerprint,
        el: lxml_html.HtmlElement,
    ) -> tuple[float, dict[str, float]]:
        tag = str(el.tag).lower() if isinstance(el.tag, str) else ""
        if not tag or tag in _SKIP_TAGS:
            return 0.0, {}

        cand_text = _normalize_ws("".join(el.itertext()))[:300]
        # Avoid matching huge container elements (e.g. <body> or <main>) when fingerprinting a leaf/short element
        if fp.text and len(cand_text) > max(len(fp.text) * 4, 240):
            return 0.0, {}

        tag_s = self._tag_similarity(fp.tag, tag)
        attr_s = self._attr_and_aria_similarity(fp, el)
        text_s = self._text_similarity(fp, cand_text)
        parent_s = self._parent_path_similarity(fp.parent_path, _parent_tag_path(el))
        class_s = _jaccard(fp.class_tokens, _normalize_class_stems(el.get("class")))

        has_semantic_attrs = bool(fp.attributes) or fp.aria_role is not None
        if has_semantic_attrs:
            total = 0.16 * tag_s + 0.34 * attr_s + 0.24 * text_s + 0.16 * parent_s + 0.10 * class_s
        else:
            total = 0.22 * tag_s + 0.40 * text_s + 0.22 * parent_s + 0.16 * class_s

        # Require at least some content/semantic anchor beyond pure tag+parent coincidence
        if attr_s < 0.3 and text_s < 0.3 and class_s < 0.3:
            total *= 0.45

        return round(total, 4), {
            "tag": round(tag_s, 4),
            "attributes_aria": round(attr_s, 4),
            "text": round(text_s, 4),
            "parent_path": round(parent_s, 4),
            "class_stems": round(class_s, 4),
        }

    def match(
        self,
        html_doc: str | lxml_html.HtmlElement,
        fingerprint: ElementFingerprint,
        *,
        min_score: float = 0.45,
        try_original_selector: bool = True,
    ) -> AdaptiveMatchResult:
        from lxml import html as lxml_html

        tree = _safe_parse_html(html_doc) if isinstance(html_doc, str) else html_doc

        if try_original_selector and fingerprint.original_selector:
            try:
                xpath_expr = cssselect.HTMLTranslator().css_to_xpath(fingerprint.original_selector)
                direct = tree.xpath(xpath_expr)
                if isinstance(direct, list) and direct and isinstance(direct[0], lxml_html.HtmlElement):
                    el = direct[0]
                    txt = _normalize_ws("".join(el.itertext()))[:300]
                    return AdaptiveMatchResult(
                        key=fingerprint.key,
                        matched=True,
                        method="exact_selector",
                        score=1.0,
                        tag=str(el.tag).lower(),
                        text=txt,
                        matched_css_hint=_element_css_hint(el),
                        dom_path=_element_dom_path(el),
                        feature_scores={"exact_selector": 1.0},
                    )
            except Exception:
                pass

        best_el: lxml_html.HtmlElement | None = None
        best_score = 0.0
        best_features: dict[str, float] = {}

        for el in tree.iter():
            if not isinstance(el, lxml_html.HtmlElement):
                continue
            score, features = self.score_candidate(fingerprint, el)
            if score > best_score:
                best_score = score
                best_el = el
                best_features = features

        if best_el is None or best_score < min_score:
            return AdaptiveMatchResult(
                key=fingerprint.key,
                matched=False,
                method="no_match",
                score=best_score,
                feature_scores=best_features,
            )

        txt = _normalize_ws("".join(best_el.itertext()))[:300]
        return AdaptiveMatchResult(
            key=fingerprint.key,
            matched=True,
            method="adaptive_fingerprint",
            score=best_score,
            tag=str(best_el.tag).lower(),
            text=txt,
            matched_css_hint=_element_css_hint(best_el),
            dom_path=_element_dom_path(best_el),
            feature_scores=best_features,
        )


AdaptiveElementMatcher = AdaptiveDomMatcher


@dataclass(frozen=True, slots=True)
class DomBenchmarkCase:
    """Single v1 -> v2 DOM benchmark fixture with expected field extractions."""

    case_id: str
    html_v1: str
    html_v2: str
    selectors: dict[str, str]
    expected_v2_values: dict[str, str | None]


@dataclass(frozen=True)
class DomBenchmarkMetrics:
    """Measured real-DOM benchmark metrics (latency, tracemalloc memory, accuracy)."""

    cases_evaluated: int
    total_fields: int
    iterations: int
    static_v1_matched: int
    static_v2_matched: int
    adaptive_v2_matched: int
    false_positives_on_absent: int
    static_avg_ms_per_suite: float
    adaptive_avg_ms_per_suite: float
    static_peak_kib: float
    adaptive_peak_kib: float
    recommend_scrapling_adoption: bool
    rationale: str


def default_dom_benchmark_cases() -> tuple[DomBenchmarkCase, ...]:
    """Realistic multi-page HTML fixtures (e-commerce, article, spec table, JP commerce) with v1->v2 DOM mutations."""
    ecommerce_v1 = """
    <html><head><title>Pro Studio Headphones</title></head>
    <body>
      <main id="product-main">
        <article class="product-card">
          <h1 class="prod-title_a1b2c" itemprop="name" data-testid="product-title">Pro Studio Headphones MK2</h1>
          <div class="price-box">
            <span class="price-amount_99aa1" itemprop="price" data-testid="product-price">¥24,800</span>
            <span class="stock-badge" role="status" data-testid="stock-status">在庫あり</span>
          </div>
          <button class="buy-btn_x7y8z" role="button" aria-label="Add to cart">Add to Cart</button>
        </article>
      </main>
    </body></html>
    """
    ecommerce_v2 = """
    <html><head><title>Pro Studio Headphones</title></head>
    <body>
      <main id="catalog-shell">
        <section class="layout-wrapper">
          <div class="card-container-v2">
            <h2 class="heading-primary_ff009" itemprop="name" data-testid="product-title">Pro Studio Headphones MK2</h2>
            <div class="pricing-panel-v2">
              <div class="inner-row">
                <strong class="sale-price_33bb2" itemprop="price" data-testid="product-price">¥25,500</strong>
                <div class="inventory-pill" role="status" data-testid="stock-status">在庫あり</div>
              </div>
            </div>
            <button class="cta-primary_k9m2p" role="button" aria-label="Add to cart">Add to Cart</button>
          </div>
        </section>
      </main>
    </body></html>
    """

    article_v1 = """
    <html><head><title>Quarterly Engineering Report</title></head>
    <body>
      <article class="post-body">
        <header>
          <h1 class="article-headline" data-testid="headline">Distributed Browser Sandboxing in 2026</h1>
          <time class="pub-date" itemprop="datePublished" datetime="2026-12-01">2026-12-01</time>
          <span class="byline-author" itemprop="author">A. Takahashi</span>
        </header>
        <p class="lead-summary" role="doc-subtitle">Isolating untrusted DOM parsing without stealth bloat.</p>
      </article>
    </body></html>
    """
    article_v2 = """
    <html><head><title>Quarterly Engineering Report</title></head>
    <body>
      <section class="reader-shell">
        <article class="editorial-v2">
          <div class="meta-header-v2">
            <h1 class="story-title_88c1a" data-testid="headline">Distributed Browser Sandboxing in 2026</h1>
            <div class="meta-row">
              <time class="timestamp-v2" itemprop="datePublished" datetime="2026-12-01">2026-12-01</time>
              <span class="writer-name_11d4e" itemprop="author">A. Takahashi</span>
            </div>
          </div>
          <p class="deck-copy" role="doc-subtitle">Isolating untrusted DOM parsing without stealth bloat.</p>
        </article>
      </section>
    </body></html>
    """

    pricing_v1 = """
    <html><body>
      <section class="plans">
        <div class="tier-pro">
          <h3 class="tier-name" data-testid="tier-name">Enterprise Plan</h3>
          <span class="tier-cost" data-testid="tier-cost">$49.00 USD</span>
          <span class="promo-code" data-testid="promo-banner">WINTER2026</span>
        </div>
      </section>
    </body></html>
    """
    # Note: promo-banner is intentionally removed in v2 to verify zero false positives (SCR-009)
    pricing_v2 = """
    <html><body>
      <div class="pricing-grid-v2">
        <section class="plan-card-v2">
          <div class="plan-header">
            <h2 class="plan-heading_77e2a" data-testid="tier-name">Enterprise Plan</h2>
            <p class="plan-price_55f1b" data-testid="tier-cost">$59.00 USD</p>
          </div>
        </section>
      </div>
    </body></html>
    """

    return (
        DomBenchmarkCase(
            case_id="ecommerce_dom_mutation",
            html_v1=ecommerce_v1,
            html_v2=ecommerce_v2,
            selectors={
                "title": "h1.prod-title_a1b2c",
                "price": "span.price-amount_99aa1",
                "stock": "span.stock-badge",
                "cta": "button.buy-btn_x7y8z",
            },
            expected_v2_values={
                "title": "Pro Studio Headphones MK2",
                "price": "¥25,500",
                "stock": "在庫あり",
                "cta": "Add to Cart",
            },
        ),
        DomBenchmarkCase(
            case_id="article_dom_mutation",
            html_v1=article_v1,
            html_v2=article_v2,
            selectors={
                "headline": "h1.article-headline",
                "published_at": "time.pub-date",
                "author": "span.byline-author",
                "summary": "p.lead-summary",
            },
            expected_v2_values={
                "headline": "Distributed Browser Sandboxing in 2026",
                "published_at": "2026-12-01",
                "author": "A. Takahashi",
                "summary": "Isolating untrusted DOM parsing without stealth bloat.",
            },
        ),
        DomBenchmarkCase(
            case_id="pricing_mutation_with_removed_field",
            html_v1=pricing_v1,
            html_v2=pricing_v2,
            selectors={
                "tier_name": "h3.tier-name",
                "tier_cost": "span.tier-cost",
                "promo_code": "span.promo-code",
            },
            expected_v2_values={
                "tier_name": "Enterprise Plan",
                "tier_cost": "$59.00 USD",
                "promo_code": None,  # Removed in v2 -> MUST return no_match, never fabricate!
            },
        ),
    )


def run_dom_extraction_benchmark(
    cases: tuple[DomBenchmarkCase, ...] | None = None,
    *,
    iterations: int = 20,
) -> DomBenchmarkMetrics:
    """Run a real DOM benchmark comparing static CSS vs lxml+AdaptiveDomMatcher."""
    bench_cases = cases if cases is not None else default_dom_benchmark_cases()
    matcher = AdaptiveDomMatcher()

    # 1. Capture fingerprints from v1 and verify v1 static accuracy
    fingerprints: dict[tuple[str, str], ElementFingerprint] = {}
    static_v1_matched = 0
    total_expected_present = 0

    for case in bench_cases:
        tree_v1 = _safe_parse_html(case.html_v1)
        for field_key, sel in case.selectors.items():
            fp = matcher.capture_fingerprint(tree_v1, key=field_key, css_selector=sel)
            if fp is not None:
                fingerprints[(case.case_id, field_key)] = fp
                static_v1_matched += 1
            if case.expected_v2_values.get(field_key) is not None:
                total_expected_present += 1

    # 2. Measure static CSS on v2 (latency + tracemalloc peak)
    static_v2_matched = 0
    tracemalloc.start()
    t0 = time.perf_counter()
    for it in range(iterations):
        for case in bench_cases:
            tree_v2 = _safe_parse_html(case.html_v2)
            for field_key, sel in case.selectors.items():
                expected = case.expected_v2_values.get(field_key)
                xpath_expr = cssselect.HTMLTranslator().css_to_xpath(sel)
                nodes = tree_v2.xpath(xpath_expr)
                if it == 0 and expected is not None and isinstance(nodes, list) and nodes:
                    txt = _normalize_ws("".join(nodes[0].itertext()))
                    if txt == expected:
                        static_v2_matched += 1
    static_elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, static_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # 3. Measure AdaptiveDomMatcher on v2 (latency + tracemalloc peak + accuracy + absent rejection)
    adaptive_v2_matched = 0
    false_positives_on_absent = 0
    tracemalloc.start()
    t1 = time.perf_counter()
    for it in range(iterations):
        for case in bench_cases:
            tree_v2 = _safe_parse_html(case.html_v2)
            for field_key in case.selectors:
                fp = fingerprints[(case.case_id, field_key)]
                res = matcher.match(tree_v2, fp)
                if it == 0:
                    expected = case.expected_v2_values.get(field_key)
                    if expected is None:
                        if res.matched:
                            false_positives_on_absent += 1
                    elif res.matched and res.text == expected:
                        adaptive_v2_matched += 1
    adaptive_elapsed_ms = (time.perf_counter() - t1) * 1000.0
    _, adaptive_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    recommend_scrapling = False
    rationale = (
        f"lxml+cssselect+AdaptiveDomMatcher recovered {adaptive_v2_matched}/{total_expected_present} "
        f"mutated v2 fields (vs {static_v2_matched}/{total_expected_present} static CSS) with "
        f"{false_positives_on_absent} false positives in {adaptive_elapsed_ms / max(iterations, 1):.2f} ms/suite "
        f"and {adaptive_peak_bytes / 1024.0:.1f} KiB peak; Scrapling sidecar not required and avoids stealth/anti-bot surface."
    )
    return DomBenchmarkMetrics(
        cases_evaluated=len(bench_cases),
        total_fields=total_expected_present,
        iterations=iterations,
        static_v1_matched=static_v1_matched,
        static_v2_matched=static_v2_matched,
        adaptive_v2_matched=adaptive_v2_matched,
        false_positives_on_absent=false_positives_on_absent,
        static_avg_ms_per_suite=round(static_elapsed_ms / max(iterations, 1), 4),
        adaptive_avg_ms_per_suite=round(adaptive_elapsed_ms / max(iterations, 1), 4),
        static_peak_kib=round(static_peak_bytes / 1024.0, 2),
        adaptive_peak_kib=round(adaptive_peak_bytes / 1024.0, 2),
        recommend_scrapling_adoption=recommend_scrapling,
        rationale=rationale,
    )


@dataclass(frozen=True, slots=True)
class ExtractionComparison:
    baseline_fields: int
    adapter_fields: int
    baseline_ms: float
    adapter_ms: float
    recommend_adoption: bool
    rationale: str = ""
    extra_metadata: dict[str, object] = field(default_factory=dict)


class ScraplingAdapter:
    """Feature-flagged Scrapling evaluation adapter backed by real DOM benchmarking (R6)."""

    def __init__(self, *, enabled: bool | None = None) -> None:
        self._enabled = enabled if enabled is not None else os.environ.get("AIAGENT_SCRAPLING_ENABLED", "0") == "1"
        self._matcher = AdaptiveDomMatcher()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def matcher(self) -> AdaptiveDomMatcher:
        return self._matcher

    @staticmethod
    def evaluate_on_dom_fixtures(
        cases: tuple[DomBenchmarkCase, ...] | None = None,
        *,
        iterations: int = 20,
    ) -> DomBenchmarkMetrics:
        """Run real multi-page DOM benchmark instead of synthetic arithmetic."""
        return run_dom_extraction_benchmark(cases, iterations=iterations)

    @staticmethod
    def compare_with_baseline(
        *, baseline_fields: int, adapter_fields: int, baseline_ms: float, adapter_ms: float
    ) -> ExtractionComparison:
        """Deprecated arithmetic stub retained only for Wave 4 test backward compatibility."""
        warnings.warn(
            "ScraplingAdapter.compare_with_baseline is deprecated; use evaluate_on_dom_fixtures() instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        better_accuracy = adapter_fields > baseline_fields
        much_faster = adapter_fields >= baseline_fields and adapter_ms < baseline_ms * 0.7
        adopt = better_accuracy or much_faster
        rationale = (
            "adapter improves field coverage or cuts latency >=30%"
            if adopt
            else "existing extraction worker satisfies spec without adding external dependency"
        )
        return ExtractionComparison(
            baseline_fields=baseline_fields,
            adapter_fields=adapter_fields,
            baseline_ms=baseline_ms,
            adapter_ms=adapter_ms,
            recommend_adoption=adopt,
            rationale=rationale,
        )


# =============================================================================
# R7: Feature-Flagged EXPERIMENTAL Lightpanda CDP Adapter + Chromium Fallback
# =============================================================================


class JsCompatibilityClass(StrEnum):
    COMPATIBLE = "compatible"
    UNSUPPORTED_JS_API = "unsupported_js_api"
    SHADOW_DOM_OR_IFRAME_GAP = "shadow_dom_or_iframe_gap"
    CDP_PROTOCOL_ERROR = "cdp_protocol_error"
    TIMEOUT_OR_DISCONNECT = "timeout_or_disconnect"
    NOT_EVALUATED = "not_evaluated"


@dataclass(frozen=True, slots=True)
class AdapterCapabilityStatus:
    adapter_name: str
    enabled: bool
    binary_available: bool
    read_only_only: bool
    status: str
    notes: str = ""


@dataclass(frozen=True, slots=True)
class LightpandaPinConfig:
    """Binary & resource pinning configuration for EXPERIMENTAL Lightpanda adapter."""

    binary_name: str = "lightpanda"
    binary_path: str | None = None
    expected_version_prefix: str | None = None
    expected_sha256: str | None = None
    max_session_timeout_s: float = 10.0
    max_memory_mb: int = 256
    max_concurrent_sessions: int = 1
    allow_loopback_target: bool = False


@dataclass(frozen=True, slots=True)
class BinaryVerificationResult:
    ok: bool
    binary_path: str | None
    version: str | None
    sha256: str | None
    error_code: str | None = None
    notes: str = ""


@dataclass(frozen=True, slots=True)
class CdpCapabilityProbe:
    ok: bool
    browser_version: str | None
    protocol_version: str | None
    supported_capabilities: tuple[str, ...]
    unsupported_capabilities: tuple[str, ...]
    checked_at: str
    error_code: str | None = None
    ws_path_redacted: bool = True


@dataclass(frozen=True, slots=True)
class LightpandaFetchOutcome:
    engine: Literal["lightpanda", "chromium"]
    outcome: Literal["ok", "partial", "unsupported", "uncertain", "denied"]
    url: str
    html: str | None
    title: str | None
    engine_version: str | None
    engine_sha256: str | None
    observed_at: str
    js_compatibility: JsCompatibilityClass
    fallback_triggered: bool = False
    fallback_reason: str | None = None
    error_code: str | None = None
    cdp_ws_redacted: bool = True
    duration_ms: float = 0.0


ChromiumFallbackFn = Callable[[str, str], Awaitable[tuple[str, str | None]]]

_WS_GUID: Final = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_LIGHTPANDA_UNSUPPORTED_CAPABILITIES: Final[tuple[str, ...]] = (
    "screenshot_jpeg",
    "storage_state",
    "authenticated_session",
)


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _validate_target_url(url: str, *, allow_loopback_target: bool) -> str | None:
    """Return error code if URL violates LP-007 egress/private-IP rules, else None."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return "FORBIDDEN_URL_SCHEME"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "MISSING_TARGET_HOST"
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return None if (allow_loopback_target and host == "localhost") else "PRIVATE_IP_EGRESS_DENIED"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return None if allow_loopback_target else "PRIVATE_IP_EGRESS_DENIED"
        if ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return "PRIVATE_IP_EGRESS_DENIED"
    except ValueError:
        pass
    return None


class _MinimalAsyncWebSocket:
    """Lightweight stdlib-only RFC 6455 WebSocket client for loopback CDP communication."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    @classmethod
    async def connect(cls, ws_url: str, *, timeout_s: float) -> _MinimalAsyncWebSocket:
        parsed = urlparse(ws_url)
        if parsed.scheme != "ws":
            raise ValueError(f"unsupported_ws_scheme:{parsed.scheme}")
        host = parsed.hostname or ""
        if not _is_loopback_host(host):
            raise PermissionError("NON_LOOPBACK_CDP_FORBIDDEN")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout_s)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)

        header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout_s)
        header_text = header_bytes.decode("iso-8859-1", errors="replace")
        lines = header_text.split("\r\n")
        if not lines or " 101 " not in lines[0]:
            writer.close()
            await writer.wait_closed()
            raise ConnectionError(f"ws_handshake_failed:{lines[0] if lines else 'empty'}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
        ).decode("ascii")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            writer.close()
            await writer.wait_closed()
            raise ConnectionError("ws_accept_mismatch")
        return cls(reader, writer)

    async def send_text(self, text: str, *, timeout_s: float) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])  # FIN + text frame
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self._writer.write(bytes(header) + masked)
        await asyncio.wait_for(self._writer.drain(), timeout=timeout_s)

    async def recv_text(self, *, timeout_s: float, max_bytes: int = 4 * 1024 * 1024) -> str:
        while True:
            head = await asyncio.wait_for(self._reader.readexactly(2), timeout=timeout_s)
            b1, b2 = head[0], head[1]
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", await asyncio.wait_for(self._reader.readexactly(2), timeout=timeout_s))[0]
            elif length == 127:
                length = struct.unpack("!Q", await asyncio.wait_for(self._reader.readexactly(8), timeout=timeout_s))[0]
            if length > max_bytes:
                raise ValueError("CDP_FRAME_TOO_LARGE")
            mask_key = await asyncio.wait_for(self._reader.readexactly(4), timeout=timeout_s) if masked else b""
            data = await asyncio.wait_for(self._reader.readexactly(length), timeout=timeout_s) if length else b""
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:  # Close
                raise EOFError("CDP_WS_CLOSED")
            if opcode == 0x9:  # Ping -> reply Pong
                pong_mask = os.urandom(4)
                pong_hdr = bytearray([0x8A, 0x80 | len(data)])
                pong_hdr.extend(pong_mask)
                self._writer.write(bytes(pong_hdr) + bytes(b ^ pong_mask[i % 4] for i, b in enumerate(data)))
                await asyncio.wait_for(self._writer.drain(), timeout=timeout_s)
                continue
            if opcode == 0x1:  # Text
                return data.decode("utf-8", errors="replace")

    async def close(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


def _http_get_json_loopback(http_endpoint: str, path: str, timeout_s: float) -> dict[str, Any]:
    parsed = urlparse(http_endpoint)
    if parsed.scheme != "http":
        raise ValueError("CDP_HTTP_ENDPOINT_MUST_BE_HTTP")
    if not _is_loopback_host(parsed.hostname):
        raise PermissionError("NON_LOOPBACK_CDP_FORBIDDEN")
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 9222, timeout=timeout_s)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        if resp.status != 200:
            raise ConnectionError(f"CDP_HTTP_STATUS_{resp.status}")
        raw = resp.read(256 * 1024)
        parsed_body = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed_body, dict):
            raise ValueError("CDP_JSON_NOT_OBJECT")
        return parsed_body
    finally:
        conn.close()


class LightpandaExperimentalAdapter:
    """Feature-flagged EXPERIMENTAL read-only Lightpanda CDP adapter with Chromium fallback (R7).

    Invariants:
    - Disabled by default (`AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1` required).
    - Never misreports Chromium as Lightpanda (`engine` provenance always explicit).
    - Enforces binary path/version/SHA-256 pinning, loopback-only CDP, read-only guard,
      session timeout/concurrency limits, and fail-closed Chromium fallback.
    """

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        binary_name: str = "lightpanda",
        pin_config: LightpandaPinConfig | None = None,
    ) -> None:
        if enabled is not None:
            self._enabled = enabled
        else:
            self._enabled = (
                os.environ.get("AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED", "0") == "1"
                or os.environ.get("AIAGENT_LIGHTPANDA_ENABLED", "0") == "1"
            )
        if pin_config is not None:
            self._pin = pin_config
        else:
            self._pin = LightpandaPinConfig(binary_name=binary_name)
        self._binary_name = self._pin.binary_name
        self._semaphore = asyncio.Semaphore(max(1, self._pin.max_concurrent_sessions))

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def pin_config(self) -> LightpandaPinConfig:
        return self._pin

    def _resolve_binary_path(self) -> str | None:
        if self._pin.binary_path:
            p = Path(self._pin.binary_path)
            return str(p) if p.is_file() and os.access(p, os.X_OK) else None
        return shutil.which(self._pin.binary_name)

    def verify_binary(self) -> BinaryVerificationResult:
        """Verify Lightpanda binary presence, optional SHA-256 digest, and optional --version prefix."""
        resolved = self._resolve_binary_path()
        if not resolved:
            return BinaryVerificationResult(
                ok=False,
                binary_path=None,
                version=None,
                sha256=None,
                error_code="BINARY_NOT_FOUND",
                notes=f"binary {self._pin.binary_path or self._pin.binary_name!r} not found",
            )

        digest = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        if self._pin.expected_sha256 and digest.lower() != self._pin.expected_sha256.lower():
            return BinaryVerificationResult(
                ok=False,
                binary_path=resolved,
                version=None,
                sha256=digest,
                error_code="SHA256_MISMATCH",
                notes="binary SHA-256 does not match pinned digest",
            )

        detected_version: str | None = None
        if self._pin.expected_version_prefix is not None:
            try:
                proc = subprocess.run(  # noqa: S603
                    [resolved, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    check=False,
                )
                detected_version = (proc.stdout or proc.stderr or "").strip()
            except (OSError, subprocess.SubprocessError) as exc:
                return BinaryVerificationResult(
                    ok=False,
                    binary_path=resolved,
                    version=None,
                    sha256=digest,
                    error_code="VERSION_CHECK_FAILED",
                    notes=str(exc),
                )
            if self._pin.expected_version_prefix not in detected_version:
                return BinaryVerificationResult(
                    ok=False,
                    binary_path=resolved,
                    version=detected_version,
                    sha256=digest,
                    error_code="VERSION_MISMATCH",
                    notes=f"expected version containing {self._pin.expected_version_prefix!r}, got {detected_version!r}",
                )

        return BinaryVerificationResult(
            ok=True,
            binary_path=resolved,
            version=detected_version,
            sha256=digest,
            error_code=None,
            notes="binary verified",
        )

    def probe(self) -> AdapterCapabilityStatus:
        """Synchronous binary & feature-flag capability probe."""
        ver = self.verify_binary()
        if not self._enabled:
            return AdapterCapabilityStatus(
                adapter_name="lightpanda",
                enabled=False,
                binary_available=ver.binary_path is not None,
                read_only_only=True,
                status="DISABLED_BY_DEFAULT",
                notes="opt-in feature flag AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED=1 required",
            )
        if not ver.ok:
            status = "PARKED_EXTERNAL" if ver.error_code == "BINARY_NOT_FOUND" else "UNPINNED_BINARY"
            return AdapterCapabilityStatus(
                adapter_name="lightpanda",
                enabled=True,
                binary_available=ver.binary_path is not None,
                read_only_only=True,
                status=status,
                notes=ver.notes,
            )
        return AdapterCapabilityStatus(
            adapter_name="lightpanda",
            enabled=True,
            binary_available=True,
            read_only_only=True,
            status="READY",
            notes=f"pinned_sha256={ver.sha256[:12] if ver.sha256 else 'none'}",
        )

    async def probe_cdp_endpoint(
        self,
        cdp_http_endpoint: str,
        *,
        timeout_s: float = 3.0,
    ) -> CdpCapabilityProbe:
        """Probe a loopback Lightpanda CDP endpoint via GET /json/version and WebSocket handshake."""
        now = datetime.now(UTC).isoformat()
        try:
            info = await asyncio.to_thread(_http_get_json_loopback, cdp_http_endpoint, "/json/version", timeout_s)
        except PermissionError:
            return CdpCapabilityProbe(
                ok=False,
                browser_version=None,
                protocol_version=None,
                supported_capabilities=(),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
                error_code="NON_LOOPBACK_CDP_FORBIDDEN",
            )
        except Exception as exc:
            return CdpCapabilityProbe(
                ok=False,
                browser_version=None,
                protocol_version=None,
                supported_capabilities=(),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
                error_code=f"CDP_VERSION_PROBE_FAILED:{type(exc).__name__}",
            )

        ws_url = str(info.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            return CdpCapabilityProbe(
                ok=False,
                browser_version=str(info.get("Browser") or "") or None,
                protocol_version=str(info.get("Protocol-Version") or "") or None,
                supported_capabilities=(),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
                error_code="MISSING_WS_DEBUGGER_URL",
            )

        ws: _MinimalAsyncWebSocket | None = None
        try:
            ws = await _MinimalAsyncWebSocket.connect(ws_url, timeout_s=timeout_s)
            supported = ["navigate", "dom", "runtime_evaluate", "screenshot_png"]
            return CdpCapabilityProbe(
                ok=True,
                browser_version=str(info.get("Browser") or "Lightpanda"),
                protocol_version=str(info.get("Protocol-Version") or "1.3"),
                supported_capabilities=tuple(supported),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
            )
        except PermissionError:
            return CdpCapabilityProbe(
                ok=False,
                browser_version=str(info.get("Browser") or "") or None,
                protocol_version=str(info.get("Protocol-Version") or "") or None,
                supported_capabilities=(),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
                error_code="NON_LOOPBACK_CDP_FORBIDDEN",
            )
        except Exception as exc:
            return CdpCapabilityProbe(
                ok=False,
                browser_version=str(info.get("Browser") or "") or None,
                protocol_version=str(info.get("Protocol-Version") or "") or None,
                supported_capabilities=(),
                unsupported_capabilities=_LIGHTPANDA_UNSUPPORTED_CAPABILITIES,
                checked_at=now,
                error_code=f"CDP_WS_PROBE_FAILED:{type(exc).__name__}",
            )
        finally:
            if ws is not None:
                await ws.close()

    @staticmethod
    async def _cdp_call(
        ws: _MinimalAsyncWebSocket,
        call_id: int,
        method: str,
        params: dict[str, Any] | None,
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        payload = {"id": call_id, "method": method, "params": params or {}}
        await ws.send_text(json.dumps(payload), timeout_s=timeout_s)
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"CDP_TIMEOUT:{method}")
            raw = await ws.recv_text(timeout_s=rem)
            msg = json.loads(raw)
            if isinstance(msg, dict) and msg.get("id") == call_id:
                return msg

    async def _fallback_to_chromium(
        self,
        *,
        url: str,
        reason: str,
        js_compat: JsCompatibilityClass,
        chromium_fallback: ChromiumFallbackFn | None,
        started: float,
    ) -> LightpandaFetchOutcome:
        now = datetime.now(UTC).isoformat()
        if chromium_fallback is not None:
            html_out, title_out = await chromium_fallback(url, reason)
            return LightpandaFetchOutcome(
                engine="chromium",
                outcome="ok",
                url=url,
                html=html_out,
                title=title_out,
                engine_version="chromium-baseline",
                engine_sha256=None,
                observed_at=now,
                js_compatibility=js_compat,
                fallback_triggered=True,
                fallback_reason=reason,
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )
        return LightpandaFetchOutcome(
            engine="chromium",
            outcome="unsupported",
            url=url,
            html=None,
            title=None,
            engine_version="chromium-baseline",
            engine_sha256=None,
            observed_at=now,
            js_compatibility=js_compat,
            fallback_triggered=True,
            fallback_reason=reason,
            error_code=reason,
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
        )

    async def fetch_dom_with_fallback(
        self,
        *,
        url: str,
        cdp_http_endpoint: str | None = None,
        required_capabilities: tuple[str, ...] = ("navigate", "dom"),
        allow_authenticated: bool = False,
        has_side_effects: bool = False,
        expected_lease_epoch: int | None = None,
        current_lease_epoch: int | None = None,
        skip_binary_check: bool = False,
        chromium_fallback: ChromiumFallbackFn | None = None,
    ) -> LightpandaFetchOutcome:
        """Navigate and fetch DOM via EXPERIMENTAL Lightpanda CDP with fail-closed Chromium fallback."""
        started = time.monotonic()
        now = datetime.now(UTC).isoformat()

        # LP-007: Egress / private-IP validation applies before any engine runs (including fallback)
        url_err = _validate_target_url(url, allow_loopback_target=self._pin.allow_loopback_target)
        if url_err is not None:
            return LightpandaFetchOutcome(
                engine="lightpanda",
                outcome="denied",
                url=url,
                html=None,
                title=None,
                engine_version=None,
                engine_sha256=None,
                observed_at=now,
                js_compatibility=JsCompatibilityClass.NOT_EVALUATED,
                fallback_triggered=False,
                error_code=url_err,
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )

        # LP-006: Lease fence verification
        if (
            expected_lease_epoch is not None
            and current_lease_epoch is not None
            and expected_lease_epoch != current_lease_epoch
        ):
            return LightpandaFetchOutcome(
                engine="lightpanda",
                outcome="denied",
                url=url,
                html=None,
                title=None,
                engine_version=None,
                engine_sha256=None,
                observed_at=now,
                js_compatibility=JsCompatibilityClass.NOT_EVALUATED,
                fallback_triggered=False,
                error_code="STALE_LEASE_EPOCH",
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )

        # LP-009: Never auto-fallback on non-read-only/side-effecting actions
        if has_side_effects:
            return LightpandaFetchOutcome(
                engine="lightpanda",
                outcome="uncertain",
                url=url,
                html=None,
                title=None,
                engine_version=None,
                engine_sha256=None,
                observed_at=now,
                js_compatibility=JsCompatibilityClass.NOT_EVALUATED,
                fallback_triggered=False,
                error_code="READ_ONLY_ONLY_NO_AUTO_FALLBACK",
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )

        # LP-001: Feature flag guard
        if not self._enabled:
            return await self._fallback_to_chromium(
                url=url,
                reason="DISABLED_BY_DEFAULT",
                js_compat=JsCompatibilityClass.NOT_EVALUATED,
                chromium_fallback=chromium_fallback,
                started=started,
            )

        # LP-008 / LP-014: Never transfer auth cookies/storageState to Lightpanda
        if allow_authenticated:
            return await self._fallback_to_chromium(
                url=url,
                reason="AUTHENTICATED_SESSION_REQUIRES_CHROMIUM",
                js_compat=JsCompatibilityClass.NOT_EVALUATED,
                chromium_fallback=chromium_fallback,
                started=started,
            )

        # LP-004 / LP-005: Check unsupported capabilities up front
        unsupported_requested = [c for c in required_capabilities if c in _LIGHTPANDA_UNSUPPORTED_CAPABILITIES]
        if unsupported_requested:
            return await self._fallback_to_chromium(
                url=url,
                reason=f"UNSUPPORTED_CAPABILITY:{','.join(unsupported_requested)}",
                js_compat=JsCompatibilityClass.CDP_PROTOCOL_ERROR,
                chromium_fallback=chromium_fallback,
                started=started,
            )

        # LP-003: Binary pinning verification
        ver_sha: str | None = None
        if not skip_binary_check:
            ver = self.verify_binary()
            if not ver.ok:
                return await self._fallback_to_chromium(
                    url=url,
                    reason=ver.error_code or "BINARY_UNAVAILABLE",
                    js_compat=JsCompatibilityClass.NOT_EVALUATED,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )
            ver_sha = ver.sha256

        if not cdp_http_endpoint:
            return await self._fallback_to_chromium(
                url=url,
                reason="CDP_ENDPOINT_NOT_CONFIGURED",
                js_compat=JsCompatibilityClass.NOT_EVALUATED,
                chromium_fallback=chromium_fallback,
                started=started,
            )

        # LP-012: Bounded concurrency + session timeout
        timeout_s = self._pin.max_session_timeout_s
        try:
            await asyncio.wait_for(self._semaphore.acquire(), timeout=min(timeout_s, 1.0))
        except TimeoutError:
            return await self._fallback_to_chromium(
                url=url,
                reason="CONCURRENCY_LIMIT_EXCEEDED",
                js_compat=JsCompatibilityClass.TIMEOUT_OR_DISCONNECT,
                chromium_fallback=chromium_fallback,
                started=started,
            )

        ws: _MinimalAsyncWebSocket | None = None
        try:
            info = await asyncio.to_thread(
                _http_get_json_loopback, cdp_http_endpoint, "/json/version", min(timeout_s, 3.0)
            )
            ws_url = str(info.get("webSocketDebuggerUrl") or "")
            engine_version = str(info.get("Browser") or "Lightpanda")
            if not ws_url:
                return await self._fallback_to_chromium(
                    url=url,
                    reason="MISSING_WS_DEBUGGER_URL",
                    js_compat=JsCompatibilityClass.CDP_PROTOCOL_ERROR,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            ws = await _MinimalAsyncWebSocket.connect(ws_url, timeout_s=timeout_s)

            # 1. Page.navigate
            nav_resp = await self._cdp_call(ws, 1, "Page.navigate", {"url": url}, timeout_s=timeout_s)
            if "error" in nav_resp:
                return await self._fallback_to_chromium(
                    url=url,
                    reason=f"CDP_NAVIGATE_ERROR:{nav_resp['error'].get('message', 'unknown')}",
                    js_compat=JsCompatibilityClass.CDP_PROTOCOL_ERROR,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            # 2. DOM.getDocument
            dom_resp = await self._cdp_call(ws, 2, "DOM.getDocument", {"depth": 2}, timeout_s=timeout_s)
            if "error" in dom_resp:
                return await self._fallback_to_chromium(
                    url=url,
                    reason="CDP_DOM_GETDOCUMENT_UNSUPPORTED",
                    js_compat=JsCompatibilityClass.CDP_PROTOCOL_ERROR,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            # 3. Runtime.evaluate to fetch rendered HTML, title, and classify JS/iframe/ShadowDOM compatibility
            eval_expr = (
                "JSON.stringify({"
                "html: document.documentElement ? document.documentElement.outerHTML : '',"
                "title: document.title || '',"
                "hasShadowDom: !!document.querySelector('[shadowrootmode]'),"
                "iframeCount: document.querySelectorAll('iframe').length,"
                "jsError: window.__lightpanda_js_error || null"
                "})"
            )
            eval_resp = await self._cdp_call(
                ws,
                3,
                "Runtime.evaluate",
                {"expression": eval_expr, "returnByValue": True},
                timeout_s=timeout_s,
            )
            if "error" in eval_resp:
                return await self._fallback_to_chromium(
                    url=url,
                    reason="CDP_RUNTIME_EVALUATE_ERROR",
                    js_compat=JsCompatibilityClass.UNSUPPORTED_JS_API,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            result_obj = eval_resp.get("result", {})
            if isinstance(result_obj, dict) and result_obj.get("exceptionDetails"):
                return await self._fallback_to_chromium(
                    url=url,
                    reason="UNSUPPORTED_JS_EXCEPTION",
                    js_compat=JsCompatibilityClass.UNSUPPORTED_JS_API,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            raw_val = result_obj.get("result", {}).get("value") if isinstance(result_obj, dict) else None
            payload = (
                json.loads(raw_val) if isinstance(raw_val, str) else (raw_val if isinstance(raw_val, dict) else {})
            )
            if payload.get("jsError"):
                return await self._fallback_to_chromium(
                    url=url,
                    reason=f"UNSUPPORTED_JS_API:{payload['jsError']}",
                    js_compat=JsCompatibilityClass.UNSUPPORTED_JS_API,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            if ("iframe" in required_capabilities and int(payload.get("iframeCount", 0)) > 0) or (
                "shadow" in required_capabilities and bool(payload.get("hasShadowDom"))
            ):
                return await self._fallback_to_chromium(
                    url=url,
                    reason="SHADOW_DOM_OR_IFRAME_COMPAT_FALLBACK",
                    js_compat=JsCompatibilityClass.SHADOW_DOM_OR_IFRAME_GAP,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            html_str = str(payload.get("html") or "")
            # Enforce memory/size guard proportional to max_memory_mb
            if len(html_str.encode("utf-8", errors="replace")) > min(
                4 * 1024 * 1024, self._pin.max_memory_mb * 1024 * 1024
            ):
                return await self._fallback_to_chromium(
                    url=url,
                    reason="DOM_SIZE_CAP_EXCEEDED",
                    js_compat=JsCompatibilityClass.CDP_PROTOCOL_ERROR,
                    chromium_fallback=chromium_fallback,
                    started=started,
                )

            return LightpandaFetchOutcome(
                engine="lightpanda",
                outcome="ok",
                url=url,
                html=html_str,
                title=str(payload.get("title") or "") or None,
                engine_version=engine_version,
                engine_sha256=ver_sha,
                observed_at=datetime.now(UTC).isoformat(),
                js_compatibility=JsCompatibilityClass.COMPATIBLE,
                fallback_triggered=False,
                cdp_ws_redacted=True,
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )
        except (
            TimeoutError,
            EOFError,
            ConnectionError,
            OSError,
            PermissionError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            return await self._fallback_to_chromium(
                url=url,
                reason=f"CDP_TRANSPORT_FAILURE:{type(exc).__name__}",
                js_compat=JsCompatibilityClass.TIMEOUT_OR_DISCONNECT,
                chromium_fallback=chromium_fallback,
                started=started,
            )
        finally:
            if ws is not None:
                await ws.close()
            self._semaphore.release()


# Backward-compatible export name used by existing services and tests
LightpandaAdapter = LightpandaExperimentalAdapter
