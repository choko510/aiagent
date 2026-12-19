"""CAMP-D R6 (Scrapling Evaluation / AdaptiveDomMatcher) tests."""

from __future__ import annotations

import json

import pytest
from aiagent_web_extraction.search_and_adapters import (
    AdaptiveDomMatcher,
    AdaptiveElementMatcher,
    ScraplingAdapter,
    run_dom_extraction_benchmark,
)

# =============================================================================
# R6: AdaptiveDomMatcher & Real Multi-Page DOM Benchmark Tests
# =============================================================================


def test_r6_adaptive_dom_matcher_survives_class_and_nesting_mutations() -> None:
    html_v1 = """
    <html><body>
      <main>
        <div class="card_aa11b">
          <h1 class="title_99x1a" itemprop="name" data-testid="item-title">Noise Cancelling Earbuds</h1>
          <span class="price_33c9f" itemprop="price" data-testid="item-price">¥18,900</span>
          <button class="btn_buy_77a" role="button" aria-label="Buy now">Buy Now</button>
        </div>
      </main>
    </body></html>
    """
    html_v2 = """
    <html><body>
      <section class="new-shell">
        <article class="redesigned-card">
          <div class="header-wrap">
            <h2 class="heading_zz88q" itemprop="name" data-testid="item-title">Noise Cancelling Earbuds</h2>
          </div>
          <div class="price-wrap">
            <strong class="amount_kk44p" itemprop="price" data-testid="item-price">¥19,400</strong>
          </div>
          <div class="actions-wrap">
            <button class="cta_primary_00m" role="button" aria-label="Buy now">Buy Now</button>
          </div>
        </article>
      </section>
    </body></html>
    """

    matcher = AdaptiveElementMatcher()
    assert AdaptiveElementMatcher is AdaptiveDomMatcher

    fp_title = matcher.capture_fingerprint(html_v1, key="title", css_selector="h1.title_99x1a")
    fp_price = matcher.capture_fingerprint(html_v1, key="price", css_selector="span.price_33c9f")
    fp_cta = matcher.capture_fingerprint(html_v1, key="cta", css_selector="button.btn_buy_77a")
    assert fp_title is not None and fp_price is not None and fp_cta is not None

    # Exact match on v1
    r_v1 = matcher.match(html_v1, fp_title)
    assert r_v1.matched is True
    assert r_v1.method == "exact_selector"
    assert r_v1.score == 1.0
    assert r_v1.text == "Noise Cancelling Earbuds"

    # Adaptive match on mutated v2
    r_title = matcher.match(html_v2, fp_title)
    assert r_title.matched is True
    assert r_title.method == "adaptive_fingerprint"
    assert r_title.text == "Noise Cancelling Earbuds"
    assert r_title.score >= 0.7

    r_price = matcher.match(html_v2, fp_price)
    assert r_price.matched is True
    assert r_price.method == "adaptive_fingerprint"
    assert r_price.text == "¥19,400"

    r_cta = matcher.match(html_v2, fp_cta)
    assert r_cta.matched is True
    assert r_cta.method == "adaptive_fingerprint"
    assert r_cta.text == "Buy Now"


def test_r6_adaptive_dom_matcher_rejects_removed_element_no_false_positive() -> None:
    html_v1 = """
    <html><body>
      <div class="summary">
        <span class="coupon-tag" data-testid="coupon-code">SAVE20</span>
      </div>
    </body></html>
    """
    html_v2 = """
    <html><body>
      <div class="summary">
        <p class="footer-note">Standard shipping applies.</p>
      </div>
    </body></html>
    """
    matcher = AdaptiveDomMatcher()
    fp = matcher.capture_fingerprint(html_v1, key="coupon", css_selector="span.coupon-tag")
    assert fp is not None

    res = matcher.match(html_v2, fp)
    assert res.matched is False
    assert res.method == "no_match"
    assert res.text is None


def test_r6_real_dom_extraction_benchmark_metrics_and_deprecation() -> None:
    metrics = ScraplingAdapter.evaluate_on_dom_fixtures(iterations=50)
    print("BENCHMARK_METRICS:", json.dumps(metrics.__dict__, ensure_ascii=False))
    assert metrics.cases_evaluated == 3
    assert metrics.total_fields == 10
    assert metrics.static_v1_matched == 11
    assert metrics.static_v2_matched == 0  # All static CSS selectors break on v2 mutations
    assert metrics.adaptive_v2_matched == 10  # 100% adaptive recovery on v2 mutations
    assert metrics.false_positives_on_absent == 0
    assert metrics.static_avg_ms_per_suite > 0.0
    assert metrics.adaptive_avg_ms_per_suite > 0.0
    assert metrics.adaptive_peak_kib > 0.0
    assert metrics.recommend_scrapling_adoption is False

    # Direct function entry point matches
    metrics2 = run_dom_extraction_benchmark(iterations=5)
    assert metrics2.adaptive_v2_matched == metrics2.total_fields

    # Legacy arithmetic stub emits DeprecationWarning
    with pytest.warns(DeprecationWarning, match="deprecated"):
        legacy = ScraplingAdapter.compare_with_baseline(
            baseline_fields=10, adapter_fields=10, baseline_ms=50.0, adapter_ms=45.0
        )
    assert legacy.recommend_adoption is False
