# CAMP-D R5 & R8 — Search / HTTP / Browser Orchestration & Browser Action Engine

- **Campaign**: `CAMP-D` (Web, Search Router & Browser Takeover Production Integration)
- **Branch**: `integration/web-browser-engine-product-closure`
- **Target Findings**: `SPEC-GAP-0040`, `BACT-001..012`
- **Date**: `2026-12-12`

## 1. Architecture & CAMP-A / CAMP-D Boundary

| Responsibility | Owner | Files / Contracts |
|---|---|---|
| Runtime tool selection, tool schema registry, planner routing | **CAMP-A** | `domain/tools.py` (Registry contract, untouched by CAMP-D) |
| Web Orchestration Executor & Browser Action Engine | **CAMP-D** | `aiagent_browser/contracts.py`, `aiagent_browser/worker.py`, `aiagent_gateways/web_orchestrator.py`, `aiagent_gateways/browser_executor.py` |
| Network Egress / SSRF Policy & Approval Records | **Core / Sentinel / Gateway** | `aiagent_sentinel.netpolicy`, `agent.approval_records`, `PostgresFencePort` |

CAMP-D strictly implements the **Web Executor** side and does not modify `domain/tools.py`, `executors.py`, or `web_fetch.py`. When CAMP-A registers the extended `browser_*` action tools (`browser_fill`, `browser_select`, `browser_scroll`, `browser_wait`, `browser_screenshot`, `browser_dom_inspect`, `browser_tab_manage`, `browser_page_content`, `browser_download`, `browser_press`), `BrowserSessionExecutor` is ready to dispatch them with full lease fencing, timeout clamping, side-effect classification, and DB-backed approval enforcement.

## 2. R5 — Deterministic 5-Tier Orchestration Ladder

Implemented in `backend/packages/gateways/src/aiagent_gateways/web_orchestrator.py` (`WebOrchestrator`, `detect_js_required_signals`) and wired into `BrowserSessionExecutor.orchestrate_web(...)`:

1. **`SEARCH_API` (`WebTier.SEARCH_API`)**: Query-only discovery without a URL; never launches Chromium.
2. **`HTTP_FETCH` (`WebTier.HTTP_FETCH`)**: Default starting tier for read-only URL requests via `safe_http_get`.
3. **`STATIC_EXTRACTION` (`WebTier.STATIC_EXTRACTION`)**: Static HTML text extraction (`extract_readable_text`). If meaningful content is extracted without SPA/hydration signals, execution terminates here without launching Chromium.
4. **`JS_RENDERING` (`WebTier.JS_RENDERING`)**: Escalates **only** when `detect_js_required_signals` identifies an SPA/hydration-only shell (`spa_root_shell`, `noscript_js_required`, `empty_body_with_scripts`, `hydration_placeholder`) or `require_js=True` is explicitly requested, **and** `BrowserNetworkPolicy.is_js_allowed_for_url(url)` permits it. Runs a temporary read-only Chromium session and closes it in `finally`.
5. **`INTERACTIVE_BROWSER` (`WebTier.INTERACTIVE_BROWSER`)**: Selected only when a stateful interactive action is requested.

### Controlled JS Rendering & Sentinel/Egress Filter

- **`BrowserNetworkPolicy`** (`aiagent_browser/contracts.py`):
  - `js_policy`: `"deny"` by default (fail-closed), `"allowlist"` (origin/host allowlist), or `"session"` (explicitly allowed session origins). Never unconditionally allows JS or arbitrary network access.
  - Blocks `file://`, `javascript:`, `data:`, `blob:`, `ws://`, `wss://`, `ftp://`, embedded credentials, control characters, unlisted hosts, and private/loopback/link-local/metadata IPs (`127.0.0.1`, `localhost`, `169.254.169.254`, RFC1918) unless explicitly listed in `allow_private_addrs` for local test fixtures.
- **Playwright Request Filter** (`PlaywrightBrowserWorker._install_egress_filter`):
  - Replaces the blanket `reject_network` stub with a policy-aware `context.route("**/*", ...)` filter.
  - Blocks disallowed resource types (`websocket`, `eventsource`, `beacon`, `ping`), blocks `script` subresources when `js_policy` denies the origin, and blocks non-document subresources when `allow_subresources=False`.
  - Vets every server-side `3xx` redirect hop via `route.fetch(max_redirects=0)` before Chromium can follow it, preventing 302-to-metadata-IP SSRF bypasses.
  - Supports `AIAGENT_CHROMIUM_EXECUTABLE` and `AIAGENT_BROWSER_CHROMIUM_EXECUTABLE` (plus Playwright default / dev system Chromium discovery) while preserving `chromium_sandbox=True`.

## 3. R8 — Browser Action Engine (`BACT-001..012`)

Every action in `PlaywrightBrowserWorker` and `BrowserSessionExecutor` carries explicit `ActionPolicy` metadata (`side_effect_class`, `default_timeout_ms`, `max_timeout_ms`, `requires_target`, `requires_approval`, `allow_auto_retry`):

| Action | Tool Name | `side_effect_class` | Default / Max Timeout | Target Required | Approval Required |
|---|---|---|---|---|---|
| `navigate` | `browser_navigate` | `read_only` | 10s / 12s | No | No |
| `scroll` | `browser_scroll` | `read_only` | 3s / 5s | Optional | No |
| `wait` | `browser_wait` | `read_only` | 5s / 10s | `selector` only | No |
| `screenshot` | `browser_screenshot` | `read_only` | 4s / 8s | No | No (privacy-gated) |
| `dom_inspect` | `browser_dom_inspect` | `read_only` | 4s / 8s | No | No |
| `page_content` | `browser_page_content` | `read_only` | 4s / 8s | No | No |
| `tab_manage` (`list`/`switch`) | `browser_tab_manage` | `read_only` | 3s / 5s | No | No |
| `tab_manage` (`open`/`close`) | `browser_tab_manage` | `state_mutating` | 5s / 8s | No | No (bounded `max_tabs`) |
| `click` | `browser_click` | `state_mutating` (escalates to `external_commit` on purchase/delete/account-change/submit patterns) | 5s / 12s | Yes (`count == 1`, visible, enabled) | Yes when escalated to `external_commit` |
| `fill` | `browser_fill` | `state_mutating` | 5s / 10s | Yes | No |
| `select` | `browser_select` | `state_mutating` | 5s / 10s | Yes | No |
| `press` | `browser_press` | `state_mutating` | 3s / 8s | Optional | No |
| `download` | `browser_download` | `state_mutating` | 10s / 12s | Yes | No (size-capped temp dir, SHA-256) |
| `submit` | `browser_submit` | `external_commit` | 8s / 12s | Yes | **Always** (`_DbApprovalPort`) |

### Safety Guarantees (`BACT-001..012`)

- **Authority & Lease Fencing (`BACT-001`, `BACT-002`, `BACT-010`)**: All actions execute inside `BrowserSessionService._operation` + per-session `asyncio.Lock` + `PostgresFencePort` lease/epoch checks.
- **Strict Target Resolution (`BACT-004`)**: Targeted actions require `count == 1`, `is_visible()`, and `is_enabled()` (never raw JS expressions or arbitrary CDP handles).
- **Approval Gate (`BACT-006`)**: `submit` and any `click` matching purchase/checkout/pay/delete/account-change/submit patterns escalate to `ActionSideEffectClass.EXTERNAL_COMMIT` and require verified `agent.approval_records` approval via `_DbApprovalPort`.
- **Bounded & Redacted Outputs (`BACT-011`)**:
  - `screenshot` enforces viewport-only capture, `max_bytes`, and pre-capture `inspect_privacy` (`SCREENSHOT_PRIVACY_BLOCKED` on password/OTP/CAPTCHA/auth walls).
  - `dom_inspect` caps element count and redacts password/sensitive names without exposing raw input `.value`.
  - `page_content` caps text/HTML lengths and passes output through `_CoreRedactor`.
  - `download` writes exclusively to an isolated per-session temp directory (sanitized basename, path-traversal check, `max_download_bytes` cap, SHA-256 digest) and removes the directory on session close/shutdown.

## 4. Verification Summary

Verified against real sandboxed Chromium (`/usr/bin/chromium`, `chromium_sandbox=True`) and a local HTTP fixture server (`backend/packages/browser/tests/test_camp_d_browser_engine.py`):

- `AIAGENT_CHROMIUM_EXECUTABLE=/usr/bin/chromium uv run pytest packages/browser/tests/ -q`: **40 passed, 0 failed, 0 skipped**.
- `uv run ruff check` on all 5 modified/added files: **All checks passed**.
- `uv run mypy` on all 5 modified/added files: **Success: no issues found in 5 source files**.
