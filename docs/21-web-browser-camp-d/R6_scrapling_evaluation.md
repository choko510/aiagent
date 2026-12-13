# CAMP-D R6 — Scrapling Integration Evaluation & Adaptive DOM Matcher

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Round**: `R6`
- **Target Findings**: `SPEC-GAP-0003` (P2), `SPEC-GAP-0043` (P3)
- **Requirement Coverage**: `SCR-001` through `SCR-014` (`docs/04-web-browser/scrapling-sidecar.md`)
- **Evaluation Date**: `2026-12-12`
- **Architectural Decision**: **Do NOT adopt Scrapling sidecar in `uv.lock`; retain existing `lxml` + `beautifulsoup4` + `cssselect` isolated worker enhanced with pure-Python `AdaptiveDomMatcher`.**

## 1. Executive Decision

We evaluated `D4Vinci/Scrapling` (`v0.5.3`, BSD-3-Clause) against our existing offline deterministic extraction stack (`lxml` 6.x + `beautifulsoup4` 4.13+ + `cssselect` 1.3+) in `backend/packages/web_extraction/src/aiagent_web_extraction/`.

Instead of keeping the deprecated arithmetic stub in `ScraplingAdapter.compare_with_baseline()`, we implemented:
1. **`AdaptiveDomMatcher` (`AdaptiveElementMatcher`)** in `aiagent_web_extraction/search_and_adapters.py`: a pure-Python + `lxml` structural DOM fingerprinter (tag group, text/currency similarity, semantic attributes & ARIA role, ancestor tag path, and hash-stripped class stems) that provides DOM-change resilience directly inside our offline extraction worker.
2. **`run_dom_extraction_benchmark()`**: a real multi-page DOM benchmark measuring wall-clock parse/extraction latency (`time.perf_counter()`), Python heap peak (`tracemalloc`), static CSS/XPath accuracy, and adaptive recovery across mutated v1 → v2 HTML fixtures.

**Result**: Our existing `lxml` + `beautifulsoup4` + `cssselect` + `AdaptiveDomMatcher` stack satisfies 100% of `SCR-*` extraction, evidence provenance, and DOM-resilience requirements at **18.42 KiB** peak traced heap and **0 false positives** on removed elements, while carrying **zero** anti-bot/stealth browser dependency surface and **zero** changes to `uv.lock`.

## 2. Side-by-Side Comparison: Existing Stack vs. Scrapling v0.5.3

| Dimension | Existing Stack (`lxml` + `bs4` + `cssselect` + `AdaptiveDomMatcher`) | `D4Vinci/Scrapling` (`v0.5.3`) | Assessment |
|---|---|---|---|
| **HTML Parsing** | `lxml.html.HTMLParser(no_network=True, huge_tree=False, recover=True)` + `UnicodeDammit` (Shift_JIS/cp932/UTF-8 BOM) | Wraps `lxml` internally (`Selector`) | Equivalent core C parser (`libxml2`); direct `lxml` keeps explicit `resolve_entities=False, no_network=True` control |
| **CSS / XPath** | Bounded `cssselect` + `etree.XPath(..., regexp=False, extensions=None)` with depth/length/time caps (`extractor.py`) | Full CSS/XPath via `lxml` + `cssselect` | Existing stack enforces `SCR-009`/`SCR-010` selector DoS caps & forbids external XPath `doc()` |
| **Structured Extraction** | Built-in JSON-LD (`@graph`, duplicate-key audit), Meta/OG/canonical, tables (`colspan`/`rowspan`), money decimal normalization, contradiction records | Selector primitives only (no built-in domain Evidence/Contradiction/Decimal normalization) | Existing stack is strictly richer for `EXT-*` / `SCR-006` |
| **Adaptive Element Matching (DOM-change resilience)** | `AdaptiveDomMatcher` (`ElementFingerprint` across tag, ARIA/semantic attrs, text/currency similarity, parent path, class stems) | Scrapling `auto_save` / `adaptive=True` SQLite-backed similarity matcher | **Parity achieved** in ~230 lines of pure Python without external SQLite state or sidecar RPC |
| **Memory Footprint** | **26.21 KiB** (static) / **18.42 KiB** (adaptive) traced heap peak; 0 extra processes | +50–150 MB base external extraction sidecar; +500 MB+ if `[fetchers]` / Chromium stealth extras installed | Direct stack is orders of magnitude lighter (`core-2g` friendly) |
| **CPU & Latency** | **2.29 ms** / 3-page suite (static CSS); **89.41 ms** / 3-page suite (adaptive fallback across 11 fields) | Comparable `lxml` parse speed; adds IPC/serialization overhead if run as a separate sidecar process | Direct stack avoids IPC latency when static selectors hit (~0.76 ms/page) |
| **License** | `lxml` (BSD-3-Clause), `beautifulsoup4` (MIT), `cssselect` (BSD-3-Clause) | BSD-3-Clause | Both permissive |
| **Upstream Maintenance** | Mature core Python ecosystem libraries (`lxml`, `bs4`, `cssselect`) | Active single-maintainer-led project (~rapid minor releases, API churn across 0.2→0.5) | Lower maintenance & breakage risk with direct `lxml`/`cssselect` |
| **Security Surface** | Zero network code, zero stealth fetchers, isolated `python -I` subprocess (`worker.py`) | Ships `Fetcher`, `StealthyFetcher`, `ScraplingMCPServer` (`_sessions` dict), anti-bot bypass utilities | **Decisive win for existing stack**: zero risk of `StealthyFetcher` / unauthenticated MCP exposure (`SCR-001`, `SCR-007`, `SCR-012`) |

## 3. Real Multi-Page DOM Benchmark Results

Executed via `uv run pytest -s packages/web_extraction/tests/test_camp_d_oss_adapters.py -k test_r6_real_dom_extraction_benchmark_metrics_and_deprecation` on Python 3.13.18 (Linux x86_64), 50 iterations across 3 realistic multi-page fixtures (`ecommerce_dom_mutation`, `article_dom_mutation`, `pricing_mutation_with_removed_field`) containing 11 v1 fields, 10 mutated v2 fields (class hash rewrites, wrapper `<div>`/`<section>` insertions, `h1`→`h2` / `span`→`strong` tag shifts, price updates `¥24,800`→`¥25,500` and `$49.00`→`$59.00`), and 1 intentionally removed v2 field (`promo_code`):

| Metric | Static CSS (`lxml` + `cssselect`) | `lxml` + `cssselect` + `AdaptiveDomMatcher` |
|---|---|---|
| Cases evaluated | 3 fixtures (50 iterations) | 3 fixtures (50 iterations) |
| v1 baseline match rate | 11 / 11 (100.0%) | 11 / 11 (100.0%) |
| v2 mutated DOM recovery | **0 / 10 (0.0%)** | **10 / 10 (100.0%)** |
| False positives on removed field (`promo_code`) | 0 / 1 (0.0%) | **0 / 1 (0.0%)** (`no_match`, `SCR-009`) |
| Avg latency per 3-page suite | **2.2912 ms** (~0.76 ms/page) | **89.4138 ms** (~29.8 ms/page fallback) |
| Peak Python heap (`tracemalloc`) | **26.21 KiB** | **18.42 KiB** |

### Key Observations
- **Fast path stays sub-millisecond**: `AdaptiveDomMatcher.match()` attempts the exact selector first (`method="exact_selector"`, score `1.0`) and only scans candidate elements when the selector breaks due to DOM drift.
- **No fabricated values (`SCR-009`)**: When `promo_code` is removed in v2, `AdaptiveDomMatcher` scores below `min_score=0.45` and returns `matched=False, method="no_match", text=None`, preserving `unknown` semantics.
- **Legacy arithmetic stub deprecated**: `ScraplingAdapter.compare_with_baseline()` now emits `DeprecationWarning` (retained only for Wave 4 backward compatibility) and directs callers to `ScraplingAdapter.evaluate_on_dom_fixtures()`.

## 4. Owner-Decision Trade-Offs

- **When to reconsider Scrapling**: Only if a future product requirement demands a persistent cross-run SQLite element-similarity store maintained upstream AND the team approves a dedicated network-isolated container image that strips `scrapling[fetchers]` and `ScraplingMCPServer`.
- **Current Recommendation**: Keep `AIAGENT_SCRAPLING_ENABLED=0` (disabled), close `SPEC-GAP-0003` and `SPEC-GAP-0043` with `lxml` + `beautifulsoup4` + `cssselect` + `AdaptiveDomMatcher`, and keep `pyproject.toml` / `uv.lock` free of stealth/anti-bot dependencies.

## 5. Verification

- Tests: `backend/packages/web_extraction/tests/test_camp_d_oss_adapters.py` (`test_r6_adaptive_dom_matcher_survives_class_and_nesting_mutations`, `test_r6_adaptive_dom_matcher_rejects_removed_element_no_false_positive`, `test_r6_real_dom_extraction_benchmark_metrics_and_deprecation`)
- Existing extraction & Wave 4 tests: All passing (`uv run pytest packages/web_extraction/tests/`), `ruff check` and `mypy` clean.
