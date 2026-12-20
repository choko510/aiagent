"""Multi-provider Search Router, HTTP-vs-Browser fetch selector, and Adaptive DOM Matcher (R6).

Security & Architecture Invariants:
- R6 (Scrapling Evaluation / SPEC-GAP-0003, SPEC-GAP-0043, SCR-*):
  - Offline deterministic HTML parsing uses `lxml` (`no_network=True, huge_tree=False`) +
    `cssselect` directly without adopting Scrapling's stealth/anti-bot fetchers.
  - `AdaptiveDomMatcher` (`AdaptiveElementMatcher`) provides DOM-change resilience across
    mutated HTML trees using structural element fingerprints (tag, text similarity,
    semantic attributes, ARIA role, parent path, normalized class stems).
  - `run_dom_extraction_benchmark` measures real parse latency, `tracemalloc` peak memory,
    CSS/XPath accuracy, and adaptive recovery on realistic multi-page HTML fixtures.
"""

from __future__ import annotations

import os
import re
import time
import tracemalloc
import warnings
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Literal

if TYPE_CHECKING:
    from lxml import html as lxml_html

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
