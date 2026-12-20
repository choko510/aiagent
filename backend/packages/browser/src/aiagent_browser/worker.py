"""Only this worker imports/owns Playwright BrowserContext and Page objects."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import mimetypes
import os
import re
import shutil
import tempfile
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import urljoin, urlsplit

from .contracts import (
    BrowserError,
    BrowserNetworkPolicy,
    BrowserTarget,
    DomElementSummary,
    DomInspectResult,
    DownloadResult,
    FormInput,
    PageContentResult,
    PrivacyInspection,
    RawCaptureResult,
    ScreenshotResult,
    TabManageOperation,
    TabSummary,
    WaitCondition,
    clamp_action_timeout,
)
from .lifecycle_manager import BrowserCapacityError, OnDemandBrowserManager
from .live_observe import safe_origin_of

if TYPE_CHECKING:
    from playwright.async_api import Browser, BrowserContext, Locator, Page, Playwright, Route

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DISALLOWED_RESOURCE_TYPES = frozenset({"websocket", "eventsource", "beacon", "ping"})
_HEAVY_RESOURCE_TYPES = frozenset({"image", "media", "font"})
_LIGHTWEIGHT_FIREFOX_PREFS: dict[str, Any] = {
    "browser.cache.disk.enable": False,
    "browser.cache.memory.enable": True,
    "browser.cache.memory.capacity": 32768,
    "browser.sessionhistory.max_entries": 5,
    "browser.sessionhistory.max_total_viewers": 0,
    "network.prefetch-next": False,
    "network.dns.disablePrefetch": True,
    "network.http.speculative-parallel-limit": 0,
    "media.autoplay.default": 5,
    "dom.ipc.processPrelaunch.enabled": False,
    "dom.ipc.processCount": 1,
    "dom.ipc.processCount.webIsolated": 1,
    "media.rdd-process.enabled": False,
    "media.utility-process.enabled": False,
}


def _env_float_nonneg(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0.0, float(raw))
    except ValueError:
        return default


def _env_int_nonneg(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


@dataclass(slots=True)
class _PrivateTab:
    tab_id: str
    page: Page
    page_generation: int = 1
    logical_url: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass(slots=True)
class _PrivatePage:
    context: BrowserContext
    page: Page
    tabs: dict[str, _PrivateTab] = field(default_factory=dict)
    active_tab_id: str = "tab-1"
    next_tab_seq: int = 2
    network_policy: BrowserNetworkPolicy = field(default_factory=BrowserNetworkPolicy)
    download_dir: Path | None = None
    blocked_requests: list[tuple[str, str]] = field(default_factory=list)
    blocked_heavy_counts: dict[str, int] = field(default_factory=dict)
    egress_block_seq: list[int] = field(default_factory=lambda: [0])
    egress_doc_block_seq: list[int] = field(default_factory=lambda: [0])
    fallback_cookies: list[dict[str, Any]] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


_PRIVACY_DOM_INSPECT_JS = """() => {
  const result = {
    reason: null,
    title: String(document.title || '').slice(0, 120),
    scrollX: Math.round(window.scrollX || 0),
    scrollY: Math.round(window.scrollY || 0),
    innerWidth: Math.round(window.innerWidth || 0),
    innerHeight: Math.round(window.innerHeight || 0),
    elementCount: 0,
    textLen: 0,
  };
  const sensitiveAttrRe = /\\b(?:otp|2fa|mfa|totp|passcode|password|cvv|cvc|card[-_ ]?number|credit[-_ ]?card|verification[-_ ]?code)\\b/i;
  const checkNode = (root) => {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    const all = root.querySelectorAll('*');
    result.elementCount += all.length;
    for (const el of all) {
      const tag = (el.tagName || '').toLowerCase();
      if (tag === 'canvas' || tag === 'video' || tag === 'object' || tag === 'embed') {
        result.reason = result.reason || 'UNINSPECTABLE_MEDIA';
        return;
      }
      if (el.getAttribute && (el.getAttribute('data-drm') === 'true')) {
        result.reason = result.reason || 'UNINSPECTABLE_MEDIA';
        return;
      }
      if (el.getAttribute && (el.getAttribute('data-auth-wall') === 'true' || el.getAttribute('data-sensitive') === 'true' || el.getAttribute('data-private') === 'true')) {
        result.reason = result.reason || 'AUTH_WALL';
        return;
      }
      if (el.getAttribute && el.getAttribute('data-captcha') === 'true') {
        result.reason = result.reason || 'CAPTCHA';
        return;
      }
      if (el.classList && (el.classList.contains('g-recaptcha') || el.classList.contains('cf-turnstile') || el.classList.contains('h-captcha'))) {
        result.reason = result.reason || 'CAPTCHA';
        return;
      }
      if (tag === 'iframe') {
        const src = String(el.getAttribute('src') || '').toLowerCase();
        if (src.includes('recaptcha') || src.includes('hcaptcha') || src.includes('turnstile')) {
          result.reason = result.reason || 'CAPTCHA';
          return;
        }
      }
      if (tag === 'input' || tag === 'textarea') {
        const typ = String(el.getAttribute('type') || '').toLowerCase();
        if (typ === 'password') {
          result.reason = result.reason || 'PASSWORD_FIELD';
          return;
        }
        if (typ === 'file') {
          result.reason = result.reason || 'FILE_INPUT';
          return;
        }
        const ac = String(el.getAttribute('autocomplete') || '').toLowerCase();
        if (ac.includes('password')) {
          result.reason = result.reason || 'PASSWORD_FIELD';
          return;
        }
        if (ac.includes('one-time-code')) {
          result.reason = result.reason || 'OTP_FIELD';
          return;
        }
        if (ac.includes('cc-')) {
          result.reason = result.reason || 'PAYMENT_FIELD';
          return;
        }
        const hint = [
          el.getAttribute('name') || '',
          el.getAttribute('id') || '',
          el.getAttribute('aria-label') || '',
          el.getAttribute('placeholder') || '',
        ].join(' ');
        if (sensitiveAttrRe.test(hint)) {
          result.reason = result.reason || 'SENSITIVE_FIELD';
          return;
        }
      }
      if (el.shadowRoot) {
        checkNode(el.shadowRoot);
        if (result.reason) return;
      }
    }
  };
  try {
    checkNode(document);
    result.textLen = document.body ? String(document.body.innerText || '').length : 0;
  } catch (_err) {
    result.reason = 'INDETERMINATE';
  }
  return result;
}"""


_DOM_INSPECT_JS = """(maxElements) => {
  const selector = 'a, button, input, select, textarea, summary, [role], [data-testid], h1, h2, h3';
  const nodes = Array.from(document.querySelectorAll(selector));
  const elements = [];
  const cap = Math.max(1, Math.min(Number(maxElements) || 100, 250));
  const sensitiveRe = /\\b(?:password|passwd|otp|2fa|cvv|cvc|token|secret)\\b/i;

  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 || rect.height > 0;
  };

  for (let i = 0; i < nodes.length && elements.length < cap; i++) {
    const el = nodes[i];
    const tag = (el.tagName || '').toLowerCase();
    const role = el.getAttribute('role') || (
      tag === 'a' ? 'link' :
      tag === 'button' ? 'button' :
      tag === 'select' ? 'combobox' :
      tag === 'textarea' ? 'textbox' :
      tag === 'input' ? (el.getAttribute('type') === 'checkbox' ? 'checkbox' : 'textbox') :
      (tag === 'h1' || tag === 'h2' || tag === 'h3') ? 'heading' : null
    );
    const inputType = tag === 'input' ? String(el.getAttribute('type') || 'text').toLowerCase() : null;
    const testId = el.getAttribute('data-testid') || null;
    let rawName = (
      el.getAttribute('aria-label') ||
      el.getAttribute('placeholder') ||
      el.getAttribute('name') ||
      (tag === 'input' ? '' : (el.innerText || el.textContent || ''))
    );
    rawName = String(rawName || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
    if (inputType === 'password' || sensitiveRe.test(rawName)) {
      rawName = '[REDACTED]';
    }
    let href = null;
    if (tag === 'a') {
      const rawHref = el.getAttribute('href');
      if (rawHref && !rawHref.startsWith('#') && !rawHref.toLowerCase().startsWith('javascript:')) {
        try {
          href = new URL(rawHref, document.baseURI).origin;
        } catch (_e) {
          href = null;
        }
      }
    }
    elements.push({
      refId: 'el-' + (elements.length + 1),
      tag,
      role,
      name: rawName,
      testId: testId ? String(testId).slice(0, 120) : null,
      inputType,
      visible: isVisible(el),
      enabled: !el.disabled && el.getAttribute('aria-disabled') !== 'true',
      hrefOrigin: href,
    });
  }
  return {
    title: String(document.title || '').slice(0, 160),
    elementCount: nodes.length,
    elements,
    truncated: nodes.length > elements.length,
  };
}"""


_CAMOUFOX_BIN_NAMES: tuple[str, ...] = (
    "camoucat-bin",
    "camoufox-bin",
    "camoucat.exe",
    "camoufox.exe",
    "Camoucat.app/Contents/MacOS/camoucat",
    "Camoufox.app/Contents/MacOS/camoufox",
)


_SANDBOX_DISABLE_ENV_VARS: tuple[str, ...] = (
    "MOZ_DISABLE_CONTENT_SANDBOX",
    "MOZ_DISABLE_GMP_SANDBOX",
    "MOZ_DISABLE_RDD_SANDBOX",
    "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX",
)


def _is_executable_file(path: Path) -> bool:
    if not path.is_file():
        return False
    if os.name == "nt":
        return True
    return os.access(path, os.X_OK)


def _natural_path_sort_key(path: Path) -> tuple[tuple[int, int | str], ...]:
    parts = re.split(r"(\d+)", str(path).replace("\\", "/"))
    return tuple((1, int(p)) if p.isdigit() else (0, p) for p in parts)


def _find_camoufox_binary_under(root: Path) -> str | None:
    if _is_executable_file(root):
        return str(root)
    if not root.is_dir():
        return None
    for rel in _CAMOUFOX_BIN_NAMES:
        direct = root / rel
        if _is_executable_file(direct):
            return str(direct)
    for rel in _CAMOUFOX_BIN_NAMES:
        leaf = Path(rel).name
        matches = sorted(
            (p for p in root.rglob(leaf) if _is_executable_file(p)),
            key=_natural_path_sort_key,
            reverse=True,
        )
        for cand in matches:
            if str(cand).replace("\\", "/").endswith(rel):
                return str(cand)
    return None


def _resolve_camoufox_executable(explicit_path: str | None) -> str | None:
    """Locate a pre-installed Camoufox/Camoucat binary without triggering network downloads (fail-closed)."""
    if explicit_path:
        p = Path(explicit_path)
        return str(p) if _is_executable_file(p) else None

    for env_key in ("AIAGENT_CAMOUFOX_EXECUTABLE", "CAMOUCAT_EXECUTABLE_PATH", "CAMOUFOX_EXECUTABLE_PATH"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            p = Path(raw)
            return str(p) if _is_executable_file(p) else None

    search_roots: list[Path] = []
    if env_root := os.environ.get("CAMOUCAT_INSTALL_ROOT", "").strip():
        search_roots.append(Path(env_root))
    search_roots.append(Path("/opt/camoufox"))
    if xdg := os.environ.get("XDG_CACHE_HOME", "").strip():
        search_roots.append(Path(xdg) / "camoucat")
        search_roots.append(Path(xdg) / "camoufox")
    if local_app := os.environ.get("LOCALAPPDATA", "").strip():
        search_roots.append(Path(local_app) / "camoucat")
        search_roots.append(Path(local_app) / "camoufox")
    search_roots.append(Path.home() / ".cache" / "camoucat")
    search_roots.append(Path.home() / ".cache" / "camoufox")

    for root in search_roots:
        found = _find_camoufox_binary_under(root)
        if found:
            return found
    return None


def _split_storage_state_for_firefox(
    storage_state: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Separate host-only cookies (bare domain, no leading dot) for Firefox/Camoufox compatibility.

    Playwright Firefox's ``new_context(storage_state=...)`` treats bare ``domain`` entries as
    domain cookies (matching subdomains) and rejects single-label hostnames (e.g. ``portal``).
    Adding host-only cookies via ``context.add_cookies`` with ``url`` preserves RFC 6265 host-only
    isolation and supports single-label Compose/intranet hostnames.
    """
    raw_cookies = storage_state.get("cookies")
    if not isinstance(raw_cookies, list) or not raw_cookies:
        return storage_state, []
    now_ts = datetime.now(UTC).timestamp()
    domain_cookies: list[dict[str, Any]] = []
    host_only_cookies: list[dict[str, Any]] = []
    for c in raw_cookies:
        if not isinstance(c, dict):
            continue
        expires = c.get("expires")
        if isinstance(expires, (int, float)) and expires > 0 and float(expires) <= now_ts:
            continue
        dom = str(c.get("domain") or "").strip()
        if not dom or dom.startswith("."):
            domain_cookies.append(c)
            continue
        path = str(c.get("path") or "/").strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        scheme = "https" if bool(c.get("secure")) else "http"
        host_net = f"[{dom}]" if ":" in dom and not dom.startswith("[") else dom
        host_entry: dict[str, Any] = {
            "name": str(c.get("name") or ""),
            "value": str(c.get("value") or ""),
            "url": f"{scheme}://{host_net}{path}",
            "httpOnly": bool(c.get("httpOnly", False)),
            "secure": bool(c.get("secure", False)),
        }
        if isinstance(expires, (int, float)) and expires > 0:
            host_entry["expires"] = float(expires)
        same_site = c.get("sameSite")
        if same_site in ("Strict", "Lax", "None"):
            host_entry["sameSite"] = same_site
        host_only_cookies.append(host_entry)
    cleaned_state = dict(storage_state)
    cleaned_state["cookies"] = domain_cookies
    return cleaned_state, host_only_cookies


def _is_single_label_cookie_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    return bool(h) and "." not in h and ":" not in h


def _cookie_to_fallback_record(cookie: dict[str, Any]) -> dict[str, Any] | None:
    name = str(cookie.get("name") or "")
    if not name:
        return None
    if cookie.get("url"):
        u = urlsplit(str(cookie["url"]))
        domain = (u.hostname or "").lower()
        path = u.path or "/"
        secure = bool(cookie.get("secure", u.scheme.lower() == "https"))
    else:
        domain = str(cookie.get("domain") or "").strip().lower()
        path = str(cookie.get("path") or "/").strip() or "/"
        secure = bool(cookie.get("secure", False))
    if not domain or not _is_single_label_cookie_host(domain.lstrip(".")):
        return None
    if not path.startswith("/"):
        path = "/" + path
    rec: dict[str, Any] = {
        "name": name,
        "value": str(cookie.get("value") or ""),
        "domain": domain,
        "path": path,
        "httpOnly": bool(cookie.get("httpOnly", False)),
        "secure": secure,
    }
    expires = cookie.get("expires")
    if isinstance(expires, (int, float)) and expires > 0:
        rec["expires"] = float(expires)
    same_site = cookie.get("sameSite")
    if same_site in ("Strict", "Lax", "None"):
        rec["sameSite"] = same_site
    return rec


def _upsert_fallback_cookie(store: list[dict[str, Any]], rec: dict[str, Any]) -> None:
    key = (rec.get("domain"), rec.get("path"), rec.get("name"))
    for idx, existing in enumerate(store):
        if (existing.get("domain"), existing.get("path"), existing.get("name")) == key:
            store[idx] = rec
            return
    store.append(rec)


async def _add_cookies_with_fallback(
    context: Any,
    cookies: list[dict[str, Any]],
    fallback_store: list[dict[str, Any]],
) -> None:
    if not cookies:
        return
    try:
        await context.add_cookies(cookies)
        return
    except Exception:
        pass
    for c in cookies:
        try:
            await context.add_cookies([c])
        except Exception:
            rec = _cookie_to_fallback_record(c)
            if rec is not None:
                _upsert_fallback_cookie(fallback_store, rec)
            else:
                raise


def _matching_fallback_cookies(fallback_store: list[dict[str, Any]], url: str) -> list[dict[str, Any]]:
    if not fallback_store:
        return []
    u = urlsplit(url)
    target_host = (u.hostname or "").lower()
    req_path = u.path or "/"
    is_https = u.scheme.lower() == "https"
    now_ts = datetime.now(UTC).timestamp()
    out: list[dict[str, Any]] = []
    for c in fallback_store:
        expires = c.get("expires")
        if isinstance(expires, (int, float)) and expires > 0 and float(expires) <= now_ts:
            continue
        if bool(c.get("secure")) and not is_https:
            continue
        dom = str(c.get("domain") or "").lower()
        if not dom:
            continue
        if dom.startswith("."):
            bare = dom[1:]
            if target_host != bare and not target_host.endswith(dom):
                continue
        elif dom != target_host:
            continue
        c_path = str(c.get("path") or "/")
        if req_path != c_path and not req_path.startswith(c_path if c_path.endswith("/") else c_path + "/"):
            continue
        out.append(c)
    return out


def _sanitize_download_filename(suggested: str) -> str:
    base = Path(suggested or "download.bin").name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "download.bin"
    return cleaned[:120]


class PlaywrightBrowserWorker:
    """Sandboxed Playwright Camoufox worker enforcing Sentinel/Egress policy and Browser Action Engine."""

    def __init__(
        self,
        *,
        executable_path: str | None = None,
        proxy: str | None = None,
        lifecycle_manager: OnDemandBrowserManager | None = None,
        idle_timeout_s: float | None = None,
        max_sessions: int | None = None,
        auto_shutdown_when_idle: bool = True,
        idle_grace_s: float | None = None,
        recycle_after_sessions: int | None = None,
        block_webrtc: bool = True,
    ) -> None:
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._pages: dict[str, _PrivatePage] = {}
        self._starting_sessions: dict[str, object] = {}
        self._restore_locks: dict[str, asyncio.Lock] = {}
        self._session_scopes: dict[str, tuple[str, str, str]] = {}
        self._browser_lock = asyncio.Lock()
        self._executable_path = executable_path
        self._cached_executable_path: str | None = None
        self._cached_executable_env_key: tuple[str | None, ...] | None = None
        env_proxy = os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
        self._proxy = proxy if proxy is not None else (env_proxy or None)
        self._lifecycle = (
            lifecycle_manager
            if lifecycle_manager is not None
            else OnDemandBrowserManager.from_env(
                idle_timeout_s=idle_timeout_s,
                max_sessions=max_sessions,
                default_max_sessions=8,
            )
        )
        self._auto_shutdown_when_idle = auto_shutdown_when_idle
        self._idle_grace_s = (
            max(0.0, float(idle_grace_s))
            if idle_grace_s is not None
            else _env_float_nonneg("AIAGENT_BROWSER_IDLE_GRACE_S", 60.0)
        )
        self._recycle_after_sessions = (
            max(0, int(recycle_after_sessions))
            if recycle_after_sessions is not None
            else _env_int_nonneg("AIAGENT_BROWSER_RECYCLE_AFTER_SESSIONS", 150)
        )
        self._block_webrtc = block_webrtc
        self._idle_since: float | None = None
        self._sessions_served_since_launch: int = 0
        self._browser_launch_gen: int = 0
        self._reaper_task: asyncio.Task[None] | None = None

    @contextlib.asynccontextmanager
    async def _session_guard(self, session_id: str) -> AsyncIterator[_PrivatePage]:
        """Acquire only the target session lock so independent sessions execute in parallel."""
        obj = self._pages.get(session_id)
        if obj is None or self._browser is None or not self._browser.is_connected():
            raise BrowserError("BROWSER_CRASHED")
        async with obj.lock:
            if self._pages.get(session_id) is not obj or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            yield obj

    def _resolve_executable_cached(self) -> str | None:
        env_key: tuple[str | None, ...] = (
            self._executable_path,
            os.environ.get("AIAGENT_CAMOUFOX_EXECUTABLE", "").strip(),
            os.environ.get("CAMOUCAT_EXECUTABLE_PATH", "").strip(),
            os.environ.get("CAMOUFOX_EXECUTABLE_PATH", "").strip(),
            os.environ.get("CAMOUCAT_INSTALL_ROOT", "").strip(),
        )
        cached = self._cached_executable_path
        if cached and self._cached_executable_env_key == env_key and _is_executable_file(Path(cached)):
            return cached
        resolved = _resolve_camoufox_executable(self._executable_path)
        self._cached_executable_path = resolved
        self._cached_executable_env_key = env_key if resolved is not None else None
        return resolved

    async def _browser_or_start(self) -> Browser:
        # Import remains private so callers never obtain raw Playwright Page/Browser handles.
        from camoucat.async_api import AsyncNewBrowser  # type: ignore[import-untyped]
        from playwright.async_api import async_playwright

        if self._browser is not None and self._browser.is_connected():
            return self._browser
        if self._browser is not None or self._playwright is not None:
            # A crashed browser connection is discarded; no storage state is restored.
            await self._shutdown_browser()
        exec_path = self._resolve_executable_cached()
        if not exec_path:
            raise BrowserError("BROWSER_START_BLOCKED")
        try:
            self._playwright = await asyncio.wait_for(async_playwright().start(), timeout=30.0)
            sanitized_env = {k: v for k, v in os.environ.items() if k not in _SANDBOX_DISABLE_ENV_VARS}
            launch_kwargs: dict[str, Any] = {
                "headless": True,
                "executable_path": exec_path,
                "telemetry": False,
                "geoip": False,
                "block_webrtc": self._block_webrtc,
                "window": (1280, 720),
                "firefox_user_prefs": dict(_LIGHTWEIGHT_FIREFOX_PREFS),
                "env": sanitized_env,
            }
            if self._proxy:
                launch_kwargs["proxy"] = {"server": self._proxy}
            browser = await asyncio.wait_for(
                AsyncNewBrowser(self._playwright, **launch_kwargs),
                timeout=30.0,
            )
            self._browser = cast("Browser", browser)
            self._browser_launch_gen += 1
            self._sessions_served_since_launch = 0
            self._idle_since = None
        except Exception as exc:
            self._cached_executable_path = None
            self._cached_executable_env_key = None
            await self._shutdown_browser()
            raise BrowserError("BROWSER_START_BLOCKED") from exc
        return self._browser

    @staticmethod
    def _record_blocked(
        blocked: list[tuple[str, str]],
        reason: str,
        resource_type: str,
        *,
        block_seq: list[int] | None = None,
        doc_seq: list[int] | None = None,
    ) -> None:
        if len(blocked) >= 128:
            blocked.pop(0)
        blocked.append((reason, resource_type))
        if block_seq is not None:
            block_seq[0] += 1
        if doc_seq is not None and resource_type == "document":
            doc_seq[0] += 1

    async def _install_egress_filter(
        self,
        context: BrowserContext,
        policy: BrowserNetworkPolicy,
        blocked: list[tuple[str, str]],
        *,
        heavy_counts: dict[str, int] | None = None,
        block_seq: list[int] | None = None,
        doc_seq: list[int] | None = None,
    ) -> None:
        """Install Sentinel/Egress-aware request filter on the BrowserContext (R5)."""
        extra_blocked = (
            (_HEAVY_RESOURCE_TYPES if policy.block_heavy_resources else frozenset())
            | frozenset(t.strip().lower() for t in policy.blocked_resource_types if isinstance(t, str) and t.strip())
        ) - {"document"}

        async def _egress_route(route: Route) -> None:
            req = route.request
            res_type = str(req.resource_type or "other").lower()
            url = str(req.url or "")
            if res_type in _DISALLOWED_RESOURCE_TYPES:
                self._record_blocked(
                    blocked, f"disallowed_resource:{res_type}", res_type, block_seq=block_seq, doc_seq=doc_seq
                )
                await route.abort("blockedbyclient")
                return
            allowed, reason = policy.is_url_allowed(url)
            if not allowed:
                self._record_blocked(blocked, reason, res_type, block_seq=block_seq, doc_seq=doc_seq)
                await route.abort("blockedbyclient")
                return
            if res_type == "script" and not policy.is_js_allowed_for_url(url):
                self._record_blocked(blocked, "js_policy_denied", res_type, block_seq=block_seq, doc_seq=doc_seq)
                await route.abort("blockedbyclient")
                return
            if res_type != "document" and not policy.allow_subresources:
                self._record_blocked(blocked, "subresource_denied", res_type, block_seq=block_seq, doc_seq=doc_seq)
                await route.abort("blockedbyclient")
                return
            if res_type in extra_blocked:
                # Performance optimization only: do not pollute security egress audit log.
                if heavy_counts is not None:
                    heavy_counts[res_type] = heavy_counts.get(res_type, 0) + 1
                await route.abort("blockedbyclient")
                return
            if res_type == "document":
                # Fetch without auto-following redirects so every 3xx hop is vetted against egress policy.
                try:
                    resp = await route.fetch(max_redirects=0)
                except Exception:
                    await route.abort("failed")
                    return
                if 300 <= resp.status < 400:
                    loc = resp.headers.get("location") or resp.headers.get("Location")
                    if loc:
                        next_url = urljoin(url, loc)
                        next_ok, next_reason = policy.is_url_allowed(next_url)
                        if not next_ok:
                            self._record_blocked(
                                blocked, f"redirect:{next_reason}", res_type, block_seq=block_seq, doc_seq=doc_seq
                            )
                            await route.fulfill(
                                status=403,
                                body="EGRESS_DENIED",
                                content_type="text/plain",
                                headers={"x-aiagent-egress-denied": "1"},
                            )
                            return
                await route.fulfill(response=resp)
                return
            await route.continue_()

        if hasattr(context, "unroute"):
            await context.unroute("**/*")
        await context.route("**/*", _egress_route)

    async def start(
        self,
        session_id: str,
        *,
        storage_state: dict[str, Any] | None = None,
        allow_js: bool = False,
        network_policy: BrowserNetworkPolicy | None = None,
        accept_downloads: bool = False,
        tenant_id: str = "default",
        user_id: str = "default",
        task_id: str = "default",
    ) -> None:
        policy = network_policy if network_policy is not None else BrowserNetworkPolicy()
        effective_js = bool(allow_js or policy.js_policy != "deny")
        start_token = object()
        async with self._browser_lock:
            if session_id in self._pages or session_id in self._starting_sessions:
                raise BrowserError("DUPLICATE_SESSION")
            try:
                self._lifecycle.acquire(
                    session_id=session_id,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    task_id=task_id,
                )
            except BrowserCapacityError as exc:
                raise BrowserError("BROWSER_CAPACITY_EXCEEDED") from exc
            except PermissionError as exc:
                raise BrowserError("SESSION_ISOLATION_DENIED") from exc
            try:
                browser = await self._browser_or_start()
            except BaseException:
                self._lifecycle.close_session(session_id)
                await self._maybe_handle_idle_locked()
                raise
            self._idle_since = None
            self._starting_sessions[session_id] = start_token

        context: BrowserContext | None = None
        blocked: list[tuple[str, str]] = []
        heavy_counts: dict[str, int] = {}
        block_seq: list[int] = [0]
        doc_seq: list[int] = [0]
        fallback_cookies: list[dict[str, Any]] = []
        try:
            ctx_kwargs: dict[str, Any] = {
                "java_script_enabled": effective_js,
                "service_workers": "block",
                "accept_downloads": bool(accept_downloads or bool(policy.allowed_hosts)),
                "permissions": [],
                "viewport": {"width": 1280, "height": 720},
            }
            host_only_cookies: list[dict[str, Any]] = []
            if storage_state is not None:
                cleaned_state, host_only_cookies = _split_storage_state_for_firefox(storage_state)
                ctx_kwargs["storage_state"] = cleaned_state
            context = await browser.new_context(**ctx_kwargs)
            if host_only_cookies:
                await _add_cookies_with_fallback(context, host_only_cookies, fallback_cookies)
            await self._install_egress_filter(
                context,
                policy,
                blocked,
                heavy_counts=heavy_counts,
                block_seq=block_seq,
                doc_seq=doc_seq,
            )
            page = await context.new_page()
        except BaseException as exc:
            if context is not None:
                with contextlib.suppress(Exception):
                    await context.close()

            async def _rollback_start() -> None:
                async with self._browser_lock:
                    if self._starting_sessions.get(session_id) is start_token:
                        self._starting_sessions.pop(session_id, None)
                        self._lifecycle.close_session(session_id)
                        await self._maybe_handle_idle_locked()

            with contextlib.suppress(BaseException):
                await asyncio.shield(_rollback_start())
            if isinstance(exc, Exception):
                raise BrowserError("BROWSER_START_BLOCKED") from exc
            raise

        aborted = False
        async with self._browser_lock:
            token_valid = self._starting_sessions.get(session_id) is start_token
            browser_valid = self._browser is browser and browser.is_connected()
            if not token_valid or not browser_valid:
                if token_valid:
                    self._starting_sessions.pop(session_id, None)
                    self._lifecycle.close_session(session_id)
                    await self._maybe_handle_idle_locked()
                aborted = True
            else:
                self._starting_sessions.pop(session_id, None)
                first_tab = _PrivateTab(tab_id="tab-1", page=page)
                self._pages[session_id] = _PrivatePage(
                    context=context,
                    page=page,
                    tabs={"tab-1": first_tab},
                    active_tab_id="tab-1",
                    next_tab_seq=2,
                    network_policy=policy,
                    blocked_requests=blocked,
                    blocked_heavy_counts=heavy_counts,
                    egress_block_seq=block_seq,
                    egress_doc_block_seq=doc_seq,
                    fallback_cookies=fallback_cookies,
                )
                self._session_scopes[session_id] = (tenant_id, user_id, task_id)
                self._sessions_served_since_launch += 1

        if aborted:
            with contextlib.suppress(Exception):
                await context.close()
            raise BrowserError("BROWSER_CRASHED")

    def blocked_requests_for(self, session_id: str) -> tuple[tuple[str, str], ...]:
        """Return bounded audit log of blocked egress requests `(reason, resource_type)`."""
        obj = self._pages.get(session_id)
        if obj is None:
            return ()
        return tuple(obj.blocked_requests)

    def _tab(self, session_id: str, tab_id: str | None = None) -> _PrivateTab:
        obj = self._pages.get(session_id)
        if obj is None or self._browser is None or not self._browser.is_connected():
            raise BrowserError("BROWSER_CRASHED")
        target_id = tab_id or obj.active_tab_id
        tab = obj.tabs.get(target_id)
        if tab is None:
            raise BrowserError("TAB_NOT_FOUND")
        if tab.page.is_closed():
            raise BrowserError("BROWSER_CRASHED")
        self._lifecycle.touch(session_id)
        return tab

    def _page(self, session_id: str, tab_id: str | None = None) -> Page:
        return self._tab(session_id, tab_id).page

    def _classify_error(
        self,
        session_id: str,
        exc: Exception,
        *,
        timeout_code: str = "BROWSER_TIMEOUT",
        default_code: str = "BROWSER_CRASHED",
    ) -> BrowserError:
        obj = self._pages.get(session_id)
        if obj is None or obj.page.is_closed() or self._browser is None or not self._browser.is_connected():
            return BrowserError("BROWSER_CRASHED")
        if isinstance(exc, TimeoutError) or type(exc).__name__ == "TimeoutError":
            return BrowserError(timeout_code)
        return BrowserError(default_code)

    @staticmethod
    def _locator(page: Page, target: BrowserTarget) -> Locator:
        if target.kind == "role":
            role_arg: Any = target.selector
            if target.role_name is not None:
                return page.get_by_role(role_arg, name=target.role_name, exact=True)
            return page.get_by_role(role_arg)
        if target.kind == "label":
            return page.get_by_label(target.selector, exact=True)
        if target.kind == "test_id":
            return page.get_by_test_id(target.selector)
        return page.locator(target.selector)

    async def _strict_target(self, page: Page, target: BrowserTarget) -> Locator:
        loc = self._locator(page, target)
        count = await loc.count()
        if count == 0:
            raise BrowserError("TARGET_NOT_FOUND")
        if count > 1:
            raise BrowserError("TARGET_AMBIGUOUS")
        if not await loc.is_visible() or not await loc.is_enabled():
            raise BrowserError("TARGET_NOT_INTERACTABLE")
        return loc

    @staticmethod
    async def _detect_challenge(page: Page) -> str | None:
        if await page.locator("[data-auth-wall='true'], input[type='password']").count() > 0:
            return "NEEDS_LOGIN"
        if (
            await page.locator(
                "[data-captcha='true'], iframe[src*='recaptcha'], iframe[src*='hcaptcha'], "
                "iframe[src*='turnstile'], .g-recaptcha, .cf-turnstile"
            ).count()
            > 0
        ):
            return "CAPTCHA_CHALLENGE"
        return None

    async def render(
        self,
        session_id: str,
        html: str,
        *,
        origin_url: str | None = None,
        status: int = 200,
    ) -> str:
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id)
                page = tab.page
                if origin_url is not None:
                    obj = self._pages[session_id]

                    async def fulfill_main_only(route: Route) -> None:
                        if route.request.url == origin_url and route.request.resource_type == "document":
                            await route.fulfill(status=status, body=html, content_type="text/html; charset=utf-8")
                        else:
                            await route.abort("blockedbyclient")

                    await obj.context.unroute("**/*")
                    await obj.context.route("**/*", fulfill_main_only)
                    try:
                        try:
                            await page.goto(origin_url, wait_until="domcontentloaded", timeout=10_000)
                        except Exception as nav_exc:
                            msg = str(nav_exc)
                            if not any(
                                token in msg
                                for token in (
                                    "ERR_BLOCKED_BY_ADMINISTRATOR",
                                    "ERR_BLOCKED_BY_CLIENT",
                                    "NS_ERROR_ABORT",
                                    "NS_ERROR_FAILURE",
                                )
                            ):
                                raise
                            await asyncio.sleep(0.05)
                            with contextlib.suppress(Exception):
                                await page.goto("about:blank", wait_until="domcontentloaded", timeout=3_000)
                            await page.set_content(html, wait_until="domcontentloaded", timeout=10_000)
                    finally:
                        await self._install_egress_filter(
                            obj.context,
                            obj.network_policy,
                            obj.blocked_requests,
                            heavy_counts=obj.blocked_heavy_counts,
                            block_seq=obj.egress_block_seq,
                            doc_seq=obj.egress_doc_block_seq,
                        )
                    tab.logical_url = origin_url
                else:
                    await page.set_content(html, wait_until="domcontentloaded", timeout=10_000)
                    tab.logical_url = None
                tab.page_generation += 1
                if status in (401, 403):
                    return "NEEDS_LOGIN"
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(session_id, exc) from exc

    async def navigate_live(
        self,
        session_id: str,
        url: str,
        *,
        wait_until: Literal["domcontentloaded", "load", "networkidle"] = "domcontentloaded",
        timeout_ms: int = 10_000,
        tab_id: str | None = None,
    ) -> str:
        """Navigate directly under Sentinel/Egress policy with controlled JS rendering (R5)."""
        clamped = clamp_action_timeout("navigate", timeout_ms)
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            allowed, reason = obj.network_policy.is_url_allowed(url)
            if not allowed:
                self._record_blocked(obj.blocked_requests, reason, "document")
                raise BrowserError("EGRESS_DENIED")
            block_seq_before = obj.egress_block_seq[0]
            doc_seq_before = obj.egress_doc_block_seq[0]
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                resp = await page.goto(url, wait_until=wait_until, timeout=clamped)
                if resp is not None and resp.headers.get("x-aiagent-egress-denied") == "1":
                    raise BrowserError("EGRESS_DENIED")
                final_url = str(page.url or "")
                if final_url and final_url != "about:blank":
                    final_ok, final_reason = obj.network_policy.is_url_allowed(final_url)
                    if not final_ok:
                        self._record_blocked(obj.blocked_requests, f"redirect:{final_reason}", "document")
                        with contextlib.suppress(Exception):
                            await page.goto("about:blank", wait_until="domcontentloaded", timeout=2000)
                        raise BrowserError("EGRESS_DENIED")
                tab.logical_url = final_url or url
                tab.page_generation += 1
                status_code = resp.status if resp is not None else 200
                if status_code in (401, 403):
                    return "NEEDS_LOGIN"
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                doc_blocked = obj.egress_doc_block_seq[0] > doc_seq_before
                egress_blocked = obj.egress_block_seq[0] > block_seq_before
                err_msg = str(exc)
                if (
                    doc_blocked
                    or "ERR_BLOCKED_BY_CLIENT" in err_msg
                    or (egress_blocked and ("NS_ERROR_ABORT" in err_msg or "NS_ERROR_FAILURE" in err_msg))
                ):
                    with contextlib.suppress(Exception):
                        await page.goto("about:blank", wait_until="domcontentloaded", timeout=2000)
                    raise BrowserError("EGRESS_DENIED") from exc
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def set_tab_url(self, session_id: str, url: str | None, *, tab_id: str | None = None) -> None:
        async with self._session_guard(session_id):
            tab = self._tab(session_id, tab_id)
            tab.logical_url = url
            tab.page_generation += 1

    async def open_tab(
        self,
        session_id: str,
        *,
        html: str | None = None,
        origin_url: str | None = None,
        navigate_url: str | None = None,
        max_tabs: int = 6,
    ) -> TabSummary:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            if len(obj.tabs) >= max_tabs:
                raise BrowserError("TAB_QUOTA")
            if navigate_url is not None:
                allowed, reason = obj.network_policy.is_url_allowed(navigate_url)
                if not allowed:
                    self._record_blocked(obj.blocked_requests, reason, "document")
                    raise BrowserError("EGRESS_DENIED")
            tab_id = f"tab-{obj.next_tab_seq}"
            obj.next_tab_seq += 1
            page = await obj.context.new_page()
            tab = _PrivateTab(tab_id=tab_id, page=page, logical_url=origin_url or navigate_url)
            obj.tabs[tab_id] = tab
            if navigate_url is not None:
                resp = await page.goto(navigate_url, wait_until="domcontentloaded", timeout=10_000)
                if resp is not None and resp.headers.get("x-aiagent-egress-denied") == "1":
                    obj.tabs.pop(tab_id, None)
                    with contextlib.suppress(Exception):
                        await page.close()
                    raise BrowserError("EGRESS_DENIED")
                final_url = str(page.url or "")
                if final_url and final_url != "about:blank":
                    final_ok, final_reason = obj.network_policy.is_url_allowed(final_url)
                    if not final_ok:
                        self._record_blocked(obj.blocked_requests, f"redirect:{final_reason}", "document")
                        obj.tabs.pop(tab_id, None)
                        with contextlib.suppress(Exception):
                            await page.close()
                        raise BrowserError("EGRESS_DENIED")
                tab.logical_url = final_url or navigate_url
            elif html is not None:
                if os.environ.get("AIAGENT_PROFILE", "").strip().lower() == "production":
                    obj.tabs.pop(tab_id, None)
                    with contextlib.suppress(Exception):
                        await page.close()
                    raise BrowserError("RAW_HTML_DISABLED_IN_PRODUCTION")
                await page.set_content(html, wait_until="domcontentloaded", timeout=10_000)
            title = ""
            try:
                title = str(await page.title())[:120]
            except Exception:
                title = ""
            effective_url = tab.logical_url or (str(page.url) if page.url != "about:blank" else None)
            return TabSummary(
                tab_id=tab.tab_id,
                title=title,
                safe_origin=safe_origin_of(effective_url),
                active=(obj.active_tab_id == tab.tab_id),
                page_generation=tab.page_generation,
            )

    async def list_tabs(self, session_id: str) -> list[TabSummary]:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            out: list[TabSummary] = []
            for tid, tab in obj.tabs.items():
                if tab.page.is_closed():
                    continue
                title = ""
                try:
                    title = str(await tab.page.title())[:120]
                except Exception:
                    title = ""
                raw_url = str(tab.page.url) if tab.page.url else ""
                effective_url = tab.logical_url if raw_url in ("", "about:blank") else raw_url
                out.append(
                    TabSummary(
                        tab_id=tid,
                        title=title,
                        safe_origin=safe_origin_of(effective_url),
                        active=(obj.active_tab_id == tid),
                        page_generation=tab.page_generation,
                    )
                )
            return out

    async def select_tab(self, session_id: str, tab_id: str) -> TabSummary:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            tab = obj.tabs.get(tab_id)
            if tab is None:
                raise BrowserError("TAB_NOT_FOUND")
            if tab.page.is_closed():
                raise BrowserError("BROWSER_CRASHED")
            obj.active_tab_id = tab_id
            obj.page = tab.page
            tab.page_generation += 1
            title = ""
            try:
                title = str(await tab.page.title())[:120]
            except Exception:
                title = ""
            raw_url = str(tab.page.url) if tab.page.url else ""
            effective_url = tab.logical_url if raw_url in ("", "about:blank") else raw_url
            return TabSummary(
                tab_id=tab_id,
                title=title,
                safe_origin=safe_origin_of(effective_url),
                active=True,
                page_generation=tab.page_generation,
            )

    async def close_tab(self, session_id: str, tab_id: str) -> None:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None:
                raise BrowserError("BROWSER_CRASHED")
            if len(obj.tabs) <= 1 or tab_id not in obj.tabs:
                raise BrowserError("TAB_NOT_CLOSABLE")
            tab = obj.tabs.pop(tab_id)
            try:
                await tab.page.close()
            except Exception:
                pass
            if obj.active_tab_id == tab_id:
                next_id, next_tab = next(iter(obj.tabs.items()))
                obj.active_tab_id = next_id
                obj.page = next_tab.page

    async def tab_manage(
        self,
        session_id: str,
        operation: TabManageOperation,
        *,
        tab_id: str | None = None,
        url: str | None = None,
        html: str | None = None,
        max_tabs: int = 6,
    ) -> dict[str, Any]:
        """Unified tab management (`list`, `open`, `switch`, `close`) within bounded max_tabs."""
        if operation == "list":
            tabs = await self.list_tabs(session_id)
            return {
                "operation": "list",
                "tabs": [
                    {
                        "tabId": t.tab_id,
                        "title": t.title,
                        "safeOrigin": t.safe_origin,
                        "active": t.active,
                        "pageGeneration": t.page_generation,
                    }
                    for t in tabs
                ],
            }
        if operation == "open":
            created = await self.open_tab(
                session_id,
                html=html,
                navigate_url=url,
                max_tabs=max_tabs,
            )
            return {
                "operation": "open",
                "tab": {
                    "tabId": created.tab_id,
                    "title": created.title,
                    "safeOrigin": created.safe_origin,
                    "active": created.active,
                    "pageGeneration": created.page_generation,
                },
            }
        if operation == "switch":
            if not tab_id:
                raise BrowserError("TAB_NOT_FOUND")
            selected = await self.select_tab(session_id, tab_id)
            return {
                "operation": "switch",
                "tab": {
                    "tabId": selected.tab_id,
                    "title": selected.title,
                    "safeOrigin": selected.safe_origin,
                    "active": selected.active,
                    "pageGeneration": selected.page_generation,
                },
            }
        if operation == "close":
            if not tab_id:
                raise BrowserError("TAB_NOT_CLOSABLE")
            await self.close_tab(session_id, tab_id)
            tabs = await self.list_tabs(session_id)
            return {
                "operation": "close",
                "closedTabId": tab_id,
                "remainingTabs": len(tabs),
            }
        raise BrowserError("INVALID_TAB_OPERATION")

    async def scroll(
        self,
        session_id: str,
        *,
        delta_y: int = 400,
        delta_x: int = 0,
        target: BrowserTarget | None = None,
        timeout_ms: int = 3000,
        tab_id: str | None = None,
    ) -> dict[str, int]:
        clamped = clamp_action_timeout("scroll", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                if target is not None:
                    loc = await self._strict_target(page, target)
                    await loc.scroll_into_view_if_needed(timeout=clamped)
                elif int(delta_x) == 0:
                    await page.evaluate("(dy) => window.scrollBy(0, dy)", int(delta_y))
                else:
                    await page.evaluate("([dx, dy]) => window.scrollBy(dx, dy)", [int(delta_x), int(delta_y)])
                pos = await page.evaluate(
                    "() => ({ scrollX: Math.round(window.scrollX || 0), scrollY: Math.round(window.scrollY || 0) })"
                )
                return {
                    "scrollX": int(pos.get("scrollX", 0)) if isinstance(pos, dict) else 0,
                    "scrollY": int(pos.get("scrollY", 0)) if isinstance(pos, dict) else 0,
                }
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def fill(
        self,
        session_id: str,
        target: BrowserTarget,
        value: str,
        *,
        timeout_ms: int = 5000,
        tab_id: str | None = None,
    ) -> str:
        if not isinstance(value, str) or len(value) > 4096:
            raise BrowserError("INVALID_TARGET")
        clamped = clamp_action_timeout("fill", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                loc = await self._strict_target(page, target)
                await loc.fill(value, timeout=clamped)
                tab.page_generation += 1
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def select(
        self,
        session_id: str,
        target: BrowserTarget,
        *,
        value: str | None = None,
        label: str | None = None,
        index: int | None = None,
        timeout_ms: int = 5000,
        tab_id: str | None = None,
    ) -> list[str]:
        if value is None and label is None and index is None:
            raise BrowserError("INVALID_SELECT_OPTION")
        clamped = clamp_action_timeout("select", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                loc = await self._strict_target(page, target)
                if value is not None:
                    selected = await loc.select_option(value=value, timeout=clamped)
                elif label is not None:
                    selected = await loc.select_option(label=label, timeout=clamped)
                else:
                    selected = await loc.select_option(index=int(index or 0), timeout=clamped)
                tab.page_generation += 1
                return [str(x) for x in selected]
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def press(
        self,
        session_id: str,
        key: str,
        *,
        target: BrowserTarget | None = None,
        timeout_ms: int = 3000,
        tab_id: str | None = None,
    ) -> str:
        if not isinstance(key, str) or not key.strip() or len(key) > 64 or any(c in key for c in ("\r", "\n", "\0")):
            raise BrowserError("INVALID_KEY")
        clamped = clamp_action_timeout("press", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                if target is not None:
                    loc = await self._strict_target(page, target)
                    await loc.press(key, timeout=clamped)
                else:
                    await page.keyboard.press(key)
                tab.page_generation += 1
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def wait(
        self,
        session_id: str,
        *,
        condition: WaitCondition = "timeout",
        target: BrowserTarget | None = None,
        timeout_ms: int = 2000,
        tab_id: str | None = None,
    ) -> str:
        if condition not in ("selector", "networkidle", "timeout"):
            raise BrowserError("INVALID_WAIT_CONDITION")
        clamped = clamp_action_timeout("wait", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                if condition == "selector":
                    if target is None:
                        raise BrowserError("INVALID_TARGET")
                    loc = self._locator(page, target)
                    await loc.first.wait_for(state="visible", timeout=clamped)
                elif condition == "networkidle":
                    await page.wait_for_load_state("networkidle", timeout=clamped)
                else:
                    await asyncio.sleep(clamped / 1000.0)
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def screenshot(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format: Literal["png", "jpeg"] = "png",
        quality: int = 75,
        max_bytes: int = 1024 * 1024,
        timeout_ms: int = 4000,
        redact_sensitive: bool = True,
    ) -> ScreenshotResult:
        if image_format not in ("png", "jpeg"):
            raise BrowserError("INVALID_IMAGE_FORMAT")
        clamped = clamp_action_timeout("screenshot", timeout_ms)
        bounded_max = max(4096, min(int(max_bytes), 2 * 1024 * 1024))
        if redact_sensitive:
            privacy = await self.inspect_privacy(session_id, tab_id=tab_id)
            if not privacy.allowed:
                raise BrowserError("SCREENSHOT_PRIVACY_BLOCKED")
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                vp = page.viewport_size or {"width": 1280, "height": 720}
                cur_w = int(vp.get("width") or 1280)
                cur_h = int(vp.get("height") or 720)
                shot_kwargs: dict[str, Any] = {
                    "type": image_format,
                    "full_page": False,
                    "timeout": clamped,
                }
                if image_format == "jpeg":
                    shot_kwargs["quality"] = max(1, min(int(quality), 100))
                raw_bytes = bytes(await page.screenshot(**shot_kwargs))
                if len(raw_bytes) > bounded_max:
                    raise BrowserError("SCREENSHOT_TOO_LARGE")
                mime: Literal["image/png", "image/jpeg"] = "image/png" if image_format == "png" else "image/jpeg"
                return ScreenshotResult(
                    data=raw_bytes,
                    width=cur_w,
                    height=cur_h,
                    mime_type=mime,
                    tab_id=tab.tab_id,
                    page_generation=tab.page_generation,
                    size_bytes=len(raw_bytes),
                    sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    redacted=redact_sensitive,
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def dom_inspect(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        max_elements: int = 100,
        timeout_ms: int = 4000,
    ) -> DomInspectResult:
        clamped = clamp_action_timeout("dom_inspect", timeout_ms)
        cap = max(1, min(int(max_elements), 250))
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                raw = await asyncio.wait_for(page.evaluate(_DOM_INSPECT_JS, cap), timeout=clamped / 1000.0)
                if not isinstance(raw, dict):
                    raise BrowserError("ACTION_FAILED")
                raw_url = str(page.url) if page.url else ""
                effective_url = tab.logical_url if raw_url in ("", "about:blank") else raw_url
                elems: list[DomElementSummary] = []
                for item in raw.get("elements") or ():
                    if not isinstance(item, dict):
                        continue
                    elems.append(
                        DomElementSummary(
                            ref_id=str(item.get("refId") or ""),
                            tag=str(item.get("tag") or ""),
                            role=str(item["role"]) if item.get("role") else None,
                            name=str(item.get("name") or ""),
                            test_id=str(item["testId"]) if item.get("testId") else None,
                            input_type=str(item["inputType"]) if item.get("inputType") else None,
                            visible=bool(item.get("visible", False)),
                            enabled=bool(item.get("enabled", False)),
                            href_origin=str(item["hrefOrigin"]) if item.get("hrefOrigin") else None,
                        )
                    )
                return DomInspectResult(
                    tab_id=tab.tab_id,
                    page_generation=tab.page_generation,
                    title=str(raw.get("title") or "")[:160],
                    safe_origin=safe_origin_of(effective_url),
                    element_count=int(raw.get("elementCount") or len(elems)),
                    elements=tuple(elems),
                    truncated=bool(raw.get("truncated", False)),
                    observed_at=datetime.now(UTC).isoformat(),
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def page_content(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        max_chars: int = 16_384,
        include_html: bool = False,
        max_html_chars: int = 32_768,
        timeout_ms: int = 4000,
    ) -> PageContentResult:
        clamped = clamp_action_timeout("page_content", timeout_ms)
        text_cap = max(128, min(int(max_chars), 65_536))
        html_cap = max(256, min(int(max_html_chars), 131_072))
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                title = str(await page.title())[:160]
                raw_text = await page.locator("body").inner_text(timeout=clamped)
                text_truncated = len(raw_text) > text_cap
                bounded_text = raw_text[:text_cap]
                bounded_html: str | None = None
                html_truncated = False
                if include_html:
                    raw_html = await asyncio.wait_for(page.content(), timeout=clamped / 1000.0)
                    html_truncated = len(raw_html) > html_cap
                    bounded_html = raw_html[:html_cap]
                raw_url = str(page.url) if page.url else ""
                effective_url = tab.logical_url if raw_url in ("", "about:blank") else raw_url
                return PageContentResult(
                    tab_id=tab.tab_id,
                    page_generation=tab.page_generation,
                    title=title,
                    safe_origin=safe_origin_of(effective_url),
                    text=bounded_text,
                    html=bounded_html,
                    text_truncated=text_truncated,
                    html_truncated=html_truncated,
                    observed_at=datetime.now(UTC).isoformat(),
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def download(
        self,
        session_id: str,
        target: BrowserTarget,
        *,
        tab_id: str | None = None,
        max_bytes: int | None = None,
        timeout_ms: int = 10_000,
    ) -> DownloadResult:
        """Trigger a bounded download to an isolated session temp dir; never arbitrary paths."""
        clamped = clamp_action_timeout("download", timeout_ms)
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            size_cap = min(
                int(max_bytes) if max_bytes is not None else obj.network_policy.max_download_bytes,
                obj.network_policy.max_download_bytes,
            )
            if size_cap < 1:
                raise BrowserError("INVALID_DOWNLOAD_CAP")
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                loc = await self._strict_target(page, target)
                async with page.expect_download(timeout=clamped) as dl_info:
                    await loc.click(timeout=clamped)
                dl = await dl_info.value
                dl_url = str(dl.url or "")
                if dl_url:
                    ok, reason = obj.network_policy.is_url_allowed(dl_url)
                    if not ok:
                        with contextlib.suppress(Exception):
                            await dl.cancel()
                        self._record_blocked(obj.blocked_requests, f"download:{reason}", "download")
                        raise BrowserError("EGRESS_DENIED")
                if obj.download_dir is None:
                    obj.download_dir = Path(tempfile.mkdtemp(prefix="aiagent-browser-dl-"))
                suggested = str(dl.suggested_filename or "download.bin")
                safe_name = _sanitize_download_filename(suggested)
                dest_path = (obj.download_dir / safe_name).resolve()
                # Defense-in-depth: ensure destination stays strictly inside session temp dir.
                if obj.download_dir.resolve() not in dest_path.parents:
                    raise BrowserError("INVALID_DOWNLOAD_PATH")
                await dl.save_as(str(dest_path))
                size = dest_path.stat().st_size
                if size > size_cap:
                    with contextlib.suppress(OSError):
                        dest_path.unlink()
                    raise BrowserError("DOWNLOAD_TOO_LARGE")
                digest = hashlib.sha256(dest_path.read_bytes()).hexdigest()
                mime_type, _ = mimetypes.guess_type(safe_name)
                tab.page_generation += 1
                return DownloadResult(
                    filename=safe_name,
                    suggested_filename=suggested[:120],
                    mime_type=mime_type,
                    size_bytes=size,
                    sha256=digest,
                    temp_path=str(dest_path),
                    safe_origin=safe_origin_of(dl_url or tab.logical_url),
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def inspect_privacy(self, session_id: str, tab_id: str | None = None) -> PrivacyInspection:
        async with self._session_guard(session_id):
            tab = self._tab(session_id, tab_id)
            page = tab.page
            raw_url = str(page.url) if page.url else ""
            effective_url = tab.logical_url if raw_url in ("", "about:blank") else raw_url
            main_origin = safe_origin_of(effective_url)
            frames = list(page.frames)
            frame_origins: list[str] = []
            for frame in frames:
                if frame is page.main_frame:
                    continue
                f_url = str(frame.url or "")
                if f_url and f_url not in ("about:blank", "about:srcdoc"):
                    f_origin = safe_origin_of(f_url)
                    if f_origin is None or main_origin is None or f_origin != main_origin:
                        return PrivacyInspection(
                            allowed=False,
                            reason="CROSS_ORIGIN_IFRAME",
                            tab_id=tab.tab_id,
                            page_generation=tab.page_generation,
                            frame_count=len(frames),
                            dom_signature="blocked:cross-origin-iframe",
                            safe_origin=main_origin,
                            url=effective_url,
                        )
                    frame_origins.append(f_origin)

            dom_summaries: list[dict[str, Any]] = []
            for frame in frames:
                try:
                    res = await asyncio.wait_for(frame.evaluate(_PRIVACY_DOM_INSPECT_JS), timeout=1.5)
                except Exception:
                    return PrivacyInspection(
                        allowed=False,
                        reason="INDETERMINATE",
                        tab_id=tab.tab_id,
                        page_generation=tab.page_generation,
                        frame_count=len(frames),
                        dom_signature="blocked:indeterminate",
                        safe_origin=main_origin,
                        url=effective_url,
                    )
                if not isinstance(res, dict):
                    return PrivacyInspection(
                        allowed=False,
                        reason="INDETERMINATE",
                        tab_id=tab.tab_id,
                        page_generation=tab.page_generation,
                        frame_count=len(frames),
                        dom_signature="blocked:invalid-inspect",
                        safe_origin=main_origin,
                        url=effective_url,
                    )
                reason = res.get("reason")
                if isinstance(reason, str) and reason:
                    return PrivacyInspection(
                        allowed=False,
                        reason=reason,
                        tab_id=tab.tab_id,
                        page_generation=tab.page_generation,
                        frame_count=len(frames),
                        dom_signature=f"blocked:{reason}",
                        safe_origin=main_origin,
                        url=effective_url,
                    )
                dom_summaries.append(res)

            sig_payload = json.dumps(
                {
                    "url": effective_url,
                    "tab": tab.tab_id,
                    "gen": tab.page_generation,
                    "frames": frame_origins,
                    "dom": dom_summaries,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            return PrivacyInspection(
                allowed=True,
                reason=None,
                tab_id=tab.tab_id,
                page_generation=tab.page_generation,
                frame_count=len(frames),
                dom_signature=hashlib.sha256(sig_payload).hexdigest(),
                safe_origin=main_origin,
                url=effective_url,
            )

    async def capture_frame(
        self,
        session_id: str,
        *,
        tab_id: str | None = None,
        image_format: Literal["jpeg", "webp"] = "jpeg",
        quality: int = 70,
        max_width: int = 1280,
        max_height: int = 720,
        max_bytes: int = 512 * 1024,
        skip_if_busy: bool = True,
    ) -> RawCaptureResult | None:
        if skip_if_busy:
            probe = self._pages.get(session_id)
            if probe is not None and probe.lock.locked():
                return None
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                vp = page.viewport_size or {"width": max_width, "height": max_height}
                cur_w = int(vp.get("width") or max_width)
                cur_h = int(vp.get("height") or max_height)
                if cur_w > max_width or cur_h > max_height:
                    cur_w = min(cur_w, max_width)
                    cur_h = min(cur_h, max_height)
                    await page.set_viewport_size({"width": cur_w, "height": cur_h})
                # Playwright screenshot natively supports jpeg/png; capture bounded JPEG frame.
                del image_format
                raw_bytes = bytes(
                    await page.screenshot(
                        type="jpeg",
                        quality=quality,
                        full_page=False,
                        timeout=3000,
                    )
                )
                if len(raw_bytes) > max_bytes:
                    raise BrowserError("FRAME_TOO_LARGE")
                return RawCaptureResult(
                    data=raw_bytes,
                    width=cur_w,
                    height=cur_h,
                    mime_type="image/jpeg",
                    tab_id=tab.tab_id,
                    page_generation=tab.page_generation,
                )
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(session_id, exc) from exc

    async def export_storage_state(self, session_id: str) -> dict[str, Any]:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or obj.page.is_closed():
                raise BrowserError("BROWSER_CRASHED")
            state: dict[str, Any] = dict(await obj.context.storage_state())
            if obj.fallback_cookies:
                now_ts = datetime.now(UTC).timestamp()
                raw_existing = state.get("cookies")
                existing: list[dict[str, Any]] = list(raw_existing) if isinstance(raw_existing, list) else []
                seen = {
                    (str(c.get("domain") or "").lower(), str(c.get("path") or "/"), str(c.get("name") or ""))
                    for c in existing
                    if isinstance(c, dict)
                }
                for fc in obj.fallback_cookies:
                    exp = fc.get("expires")
                    if isinstance(exp, (int, float)) and exp > 0 and float(exp) <= now_ts:
                        continue
                    fkey = (str(fc.get("domain") or "").lower(), str(fc.get("path") or "/"), str(fc.get("name") or ""))
                    if fkey not in seen:
                        existing.append(dict(fc))
                        seen.add(fkey)
                state["cookies"] = existing
            return state

    async def cookies_for_url(self, session_id: str, url: str) -> str:
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or obj.page.is_closed():
                raise BrowserError("BROWSER_CRASHED")
            target_host = (urlsplit(url).hostname or "").lower()
            cookies = await obj.context.cookies([url])
            matched: list[dict[str, Any]] = [
                dict(c)
                for c in cookies
                if c.get("name")
                and (
                    not target_host
                    or str(c.get("domain") or "").startswith(".")
                    or str(c.get("domain") or "").lower() == target_host
                )
            ]
            if obj.fallback_cookies:
                seen_names = {str(c.get("name") or "") for c in matched}
                for fc in _matching_fallback_cookies(obj.fallback_cookies, url):
                    if fc["name"] not in seen_names:
                        matched.append(fc)
                        seen_names.add(fc["name"])
            return "; ".join(f"{c['name']}={c['value']}" for c in matched)

    async def apply_set_cookies(self, session_id: str, origin_url: str, set_cookies: tuple[str, ...]) -> None:
        if not set_cookies:
            return
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or obj.page.is_closed():
                raise BrowserError("BROWSER_CRASHED")
            u = urlsplit(origin_url)
            host = (u.hostname or "").lower()
            is_https = u.scheme.lower() == "https"
            to_add: list[dict[str, Any]] = []
            for raw_hdr in set_cookies:
                jar = SimpleCookie()
                try:
                    jar.load(raw_hdr)
                except CookieError:
                    jar.clear()
                for name, morsel in jar.items():
                    if not name:
                        continue
                    secure = bool(morsel["secure"])
                    if secure and not is_https:
                        continue
                    domain_attr = str(morsel["domain"] or "").strip().lstrip(".").lower()
                    if domain_attr and not (host == domain_attr or host.endswith("." + domain_attr)):
                        continue
                    path_attr = str(morsel["path"] or "").strip() or "/"
                    cookie: dict[str, Any] = {
                        "name": name,
                        "value": morsel.value,
                        "httpOnly": bool(morsel["httponly"]),
                        "secure": secure,
                    }
                    if domain_attr:
                        cookie["domain"] = domain_attr
                        cookie["path"] = path_attr
                    else:
                        cookie["url"] = f"{u.scheme.lower()}://{u.netloc}{path_attr}"
                    max_age = str(morsel["max-age"] or "").strip()
                    expires_raw = str(morsel["expires"] or "").strip()
                    if max_age.isdigit():
                        cookie["expires"] = datetime.now(UTC).timestamp() + int(max_age)
                    elif expires_raw:
                        try:
                            cookie["expires"] = parsedate_to_datetime(expires_raw).timestamp()
                        except Exception:
                            pass
                    to_add.append(cookie)
            if to_add:
                await _add_cookies_with_fallback(obj.context, to_add, obj.fallback_cookies)

    async def restore_storage_state(
        self,
        session_id: str,
        storage_state: dict[str, Any],
        *,
        allow_js: bool = False,
        network_policy: BrowserNetworkPolicy | None = None,
    ) -> None:
        restore_lock = self._restore_locks.setdefault(session_id, asyncio.Lock())
        try:
            async with restore_lock:
                async with self._browser_lock:
                    tenant_id, user_id, task_id = self._session_scopes.get(
                        session_id, ("default", "default", "default")
                    )
                    prev_obj = self._pages.get(session_id)
                    effective_policy = (
                        network_policy
                        if network_policy is not None
                        else (prev_obj.network_policy if prev_obj is not None else None)
                    )
                await self._close_session(session_id, shutdown_if_idle=False)
                await self.start(
                    session_id,
                    storage_state=storage_state,
                    allow_js=allow_js,
                    network_policy=effective_policy,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    task_id=task_id,
                )
        finally:
            if (
                not restore_lock.locked()
                and session_id not in self._pages
                and self._restore_locks.get(session_id) is restore_lock
            ):
                self._restore_locks.pop(session_id, None)

    async def observe(self, session_id: str, *, tab_id: str | None = None) -> str:
        async with self._session_guard(session_id):
            try:
                return await self._page(session_id, tab_id).locator("body").inner_text(timeout=10_000)
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(session_id, exc) from exc

    async def click(
        self,
        session_id: str,
        target: BrowserTarget,
        *,
        timeout_ms: int = 5000,
        tab_id: str | None = None,
    ) -> str:
        clamped = clamp_action_timeout("click", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                loc = await self._strict_target(page, target)
                await loc.click(timeout=clamped)
                tab.page_generation += 1
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def extract_click_navigation(
        self,
        session_id: str,
        target: BrowserTarget,
        *,
        current_url: str,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        clamped = clamp_action_timeout("click", timeout_ms)
        async with self._session_guard(session_id):
            try:
                page = self._page(session_id)
                loc = await self._strict_target(page, target)
                info = await loc.evaluate(
                    """el => {
                        const anchor = el.closest('a[href]');
                        if (!anchor) return { navUrl: null };
                        const raw = (anchor.getAttribute('href') || '').trim();
                        if (!raw || raw.startsWith('#')) return { navUrl: null };
                        return { navUrl: raw };
                    }""",
                    timeout=clamped,
                )
                raw = info.get("navUrl") if isinstance(info, dict) else None
                if not isinstance(raw, str) or not raw:
                    return {"navUrl": None}
                return {"navUrl": urljoin(current_url, raw)}
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def extract_form_submission(
        self,
        session_id: str,
        target: BrowserTarget,
        inputs: tuple[FormInput, ...] = (),
        *,
        current_url: str,
        timeout_ms: int = 5000,
        apply_inputs: bool = True,
    ) -> dict[str, Any]:
        clamped = clamp_action_timeout("submit", timeout_ms)
        async with self._session_guard(session_id):
            handles: list[Any] = []
            try:
                page = self._page(session_id)
                if apply_inputs:
                    for item in inputs:
                        field_loc = await self._strict_target(page, item.target)
                        await field_loc.fill(item.value, timeout=clamped)
                    submit_loc = await self._strict_target(page, target)
                    info = await submit_loc.evaluate(
                        """el => {
                            const form = el.form || el.closest('form');
                            if (!form) return { hasForm: false };
                            const fields = [];
                            for (const ctrl of Array.from(form.elements)) {
                                if (!ctrl.name || ctrl.disabled) continue;
                                const typ = (ctrl.type || '').toLowerCase();
                                if ((typ === 'checkbox' || typ === 'radio') && !ctrl.checked) continue;
                                if (typ === 'submit' || typ === 'button') {
                                    if (ctrl !== el) continue;
                                }
                                fields.push([String(ctrl.name), String(ctrl.value ?? '')]);
                            }
                            return {
                                hasForm: true,
                                action: String(form.getAttribute('action') || ''),
                                method: String(form.getAttribute('method') || 'GET').toUpperCase(),
                                fields: fields,
                            };
                        }""",
                        timeout=clamped,
                    )
                else:
                    # Non-mutating DOM preview: resolve elements strictly without writing .fill() values.
                    override_pairs: list[tuple[Any, str]] = []
                    for item in inputs:
                        field_loc = await self._strict_target(page, item.target)
                        fh = await field_loc.element_handle(timeout=clamped)
                        if fh is None:
                            raise BrowserError("ACTION_FAILED")
                        handles.append(fh)
                        override_pairs.append((fh, item.value))
                    submit_loc = await self._strict_target(page, target)
                    submit_handle = await submit_loc.element_handle(timeout=clamped)
                    if submit_handle is None:
                        raise BrowserError("ACTION_FAILED")
                    handles.append(submit_handle)
                    info = await asyncio.wait_for(
                        page.evaluate(
                            """([submitEl, overrides]) => {
                                const form = submitEl.form || submitEl.closest('form');
                                if (!form) return { hasForm: false };
                                const ov = new Map();
                                for (const pair of overrides) {
                                    ov.set(pair[0], String(pair[1] ?? ''));
                                }
                                const fields = [];
                                for (const ctrl of Array.from(form.elements)) {
                                    if (!ctrl.name || ctrl.disabled) continue;
                                    const typ = (ctrl.type || '').toLowerCase();
                                    if ((typ === 'checkbox' || typ === 'radio') && !ctrl.checked) continue;
                                    if (typ === 'submit' || typ === 'button') {
                                        if (ctrl !== submitEl) continue;
                                    }
                                    const val = ov.has(ctrl) ? ov.get(ctrl) : String(ctrl.value ?? '');
                                    fields.push([String(ctrl.name), val]);
                                }
                                return {
                                    hasForm: true,
                                    action: String(form.getAttribute('action') || ''),
                                    method: String(form.getAttribute('method') || 'GET').toUpperCase(),
                                    fields: fields,
                                };
                            }""",
                            [submit_handle, [[fh, val] for fh, val in override_pairs]],
                        ),
                        timeout=clamped / 1000.0,
                    )
                if not isinstance(info, dict) or not info.get("hasForm"):
                    return {"hasForm": False}
                raw_action = str(info.get("action") or "").strip()
                action_url = urljoin(current_url, raw_action) if raw_action else current_url
                method = str(info.get("method") or "GET").upper()
                if method not in ("GET", "POST"):
                    method = "GET"
                pairs = [
                    (str(pair[0]), str(pair[1]))
                    for pair in (info.get("fields") or [])
                    if isinstance(pair, (list, tuple)) and len(pair) == 2
                ]
                return {"hasForm": True, "action": action_url, "method": method, "fields": pairs}
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc
            finally:
                for fh in handles:
                    try:
                        await fh.dispose()
                    except Exception:
                        pass

    async def submit(
        self,
        session_id: str,
        target: BrowserTarget,
        inputs: tuple[FormInput, ...] = (),
        *,
        timeout_ms: int = 8000,
        tab_id: str | None = None,
    ) -> str:
        clamped = clamp_action_timeout("submit", timeout_ms)
        async with self._session_guard(session_id):
            try:
                tab = self._tab(session_id, tab_id)
                page = tab.page
                for item in inputs:
                    field_loc = await self._strict_target(page, item.target)
                    await field_loc.fill(item.value, timeout=clamped)
                submit_loc = await self._strict_target(page, target)
                await submit_loc.click(timeout=clamped)
                tab.page_generation += 1
                challenge = await self._detect_challenge(page)
                return challenge or "OK"
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    def set_human_takeover(self, session_id: str, active: bool, *, now: float | None = None) -> None:
        """Protect or unprotect a session from idle reaping during Human Takeover."""
        self._lifecycle.set_human_takeover(session_id, active, now=now)

    def set_live_observe(self, session_id: str, active: bool, *, now: float | None = None) -> None:
        """Protect or unprotect a session from idle reaping during Live Observation."""
        self._lifecycle.set_live_observe(session_id, active, now=now)

    def lifecycle_status(self) -> dict[str, Any]:
        """Expose on-demand browser lifecycle metrics alongside live Camoufox process status."""
        snap = self._lifecycle.status()
        snap["browserProcessRunning"] = self._browser is not None and self._browser.is_connected()
        snap["warmGraceSeconds"] = self._idle_grace_s
        snap["sessionsServedSinceLaunch"] = self._sessions_served_since_launch
        snap["recycleAfterSessions"] = self._recycle_after_sessions
        return snap

    async def _maybe_handle_idle_locked(
        self,
        *,
        force_shutdown: bool = False,
        now: float | None = None,
    ) -> None:
        """Keep browser warm during grace period, or shut down / recycle when eligible."""
        if self._pages or self._starting_sessions:
            self._idle_since = None
            return
        if self._browser is None and self._playwright is None:
            self._idle_since = None
            return
        if not force_shutdown and not self._auto_shutdown_when_idle:
            return
        ts = time.monotonic() if now is None else now
        needs_recycle = (
            self._recycle_after_sessions > 0 and self._sessions_served_since_launch >= self._recycle_after_sessions
        )
        browser_dead = self._browser is not None and not self._browser.is_connected()
        if force_shutdown or needs_recycle or browser_dead or self._idle_grace_s <= 0.0:
            await self._shutdown_browser()
            return
        if self._idle_since is None:
            self._idle_since = ts
        elif (ts - self._idle_since) >= self._idle_grace_s:
            await self._shutdown_browser()

    async def _dispose_page_obj(self, obj: _PrivatePage) -> None:
        async with obj.lock:
            self._cleanup_download_dir(obj.download_dir)
            try:
                await obj.context.close()
            except Exception:
                pass  # crash cleanup: no secrets or raw exception to caller

    async def reap_idle_sessions(self, *, now: float | None = None) -> list[str]:
        """Reap idle sessions past AIAGENT_BROWSER_IDLE_TIMEOUT_S and shut down browser past grace."""
        popped: list[_PrivatePage] = []
        ts = time.monotonic() if now is None else now
        async with self._browser_lock:
            launch_gen = self._browser_launch_gen
            served_before = self._sessions_served_since_launch
            for starting_sid in self._starting_sessions:
                self._lifecycle.touch(starting_sid, now=ts)
            reaped = self._lifecycle.reap_idle(now=now)
            for session_id in reaped:
                self._session_scopes.pop(session_id, None)
                obj = self._pages.pop(session_id, None)
                if obj is not None:
                    popped.append(obj)
        for obj in popped:
            await self._dispose_page_obj(obj)
        async with self._browser_lock:
            same_generation = (
                self._browser_launch_gen == launch_gen and self._sessions_served_since_launch == served_before
            )
            await self._maybe_handle_idle_locked(
                force_shutdown=bool(reaped) and same_generation and self._auto_shutdown_when_idle,
                now=now,
            )
        return reaped

    def start_idle_reaper(self, *, interval_s: float = 15.0) -> None:
        """Start a background task that periodically reaps idle browser sessions."""
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        poll = max(1.0, float(interval_s))

        async def _loop() -> None:
            while True:
                await asyncio.sleep(poll)
                await self.reap_idle_sessions()

        self._reaper_task = asyncio.create_task(_loop())

    async def stop_idle_reaper(self) -> None:
        task = self._reaper_task
        self._reaper_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    @staticmethod
    def _cleanup_download_dir(download_dir: Path | None) -> None:
        if download_dir is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(download_dir, ignore_errors=True)

    async def _close_session(self, session_id: str, *, shutdown_if_idle: bool = True) -> None:
        async with self._browser_lock:
            self._starting_sessions.pop(session_id, None)
            self._session_scopes.pop(session_id, None)
            obj = self._pages.pop(session_id, None)
            self._lifecycle.close_session(session_id)
            rlock = self._restore_locks.get(session_id)
            if rlock is not None and not rlock.locked():
                self._restore_locks.pop(session_id, None)
        if obj is not None:
            await self._dispose_page_obj(obj)
        if shutdown_if_idle:
            async with self._browser_lock:
                await self._maybe_handle_idle_locked()

    async def apply_takeover_input(
        self,
        session_id: str,
        event: Any,
        *,
        timeout_ms: int = 8_000,
    ) -> dict[str, Any]:
        """Execute a human takeover input event directly inside the real Playwright BrowserContext and await completion (R16-05)."""
        clamped = max(500, min(int(timeout_ms), 12_000))
        async with self._session_guard(session_id):
            obj = self._pages.get(session_id)
            if obj is None or self._browser is None or not self._browser.is_connected():
                raise BrowserError("BROWSER_CRASHED")
            tab = self._tab(session_id, None)
            page = tab.page
            kind = str(getattr(event, "kind", "") or "").strip().lower()
            try:
                if kind == "click":
                    selector = getattr(event, "selector", None)
                    x = getattr(event, "x", None)
                    y = getattr(event, "y", None)
                    if selector:
                        await page.locator(str(selector)).first.click(timeout=clamped)
                    elif x is not None and y is not None:
                        await page.mouse.click(float(x), float(y))
                    else:
                        raise BrowserError("INVALID_TAKEOVER_INPUT")
                elif kind == "type":
                    text = getattr(event, "text", None)
                    if text is None:
                        raise BrowserError("INVALID_TAKEOVER_INPUT")
                    selector = getattr(event, "selector", None)
                    if selector:
                        await page.locator(str(selector)).first.fill(str(text), timeout=clamped)
                    else:
                        await page.keyboard.insert_text(str(text))
                elif kind == "key":
                    key = getattr(event, "key", None)
                    if not key:
                        raise BrowserError("INVALID_TAKEOVER_INPUT")
                    selector = getattr(event, "selector", None)
                    if selector:
                        await page.locator(str(selector)).first.press(str(key), timeout=clamped)
                    else:
                        await page.keyboard.press(str(key))
                elif kind == "scroll":
                    dx = int(getattr(event, "delta_x", 0) or 0)
                    dy = int(getattr(event, "delta_y", 0) or 0)
                    await page.mouse.wheel(dx, dy)
                elif kind == "navigate":
                    url = str(getattr(event, "url", "") or "").strip()
                    if not url:
                        raise BrowserError("INVALID_TAKEOVER_INPUT")
                    allowed, reason = obj.network_policy.is_url_allowed(url)
                    if not allowed:
                        self._record_blocked(obj.blocked_requests, f"takeover_nav:{reason}", "document")
                        raise BrowserError("EGRESS_DENIED")
                    resp = await page.goto(url, wait_until="domcontentloaded", timeout=clamped)
                    if resp is not None and resp.headers.get("x-aiagent-egress-denied") == "1":
                        raise BrowserError("EGRESS_DENIED")
                    final_url = str(page.url or "")
                    if final_url and final_url != "about:blank":
                        final_ok, final_reason = obj.network_policy.is_url_allowed(final_url)
                        if not final_ok:
                            self._record_blocked(obj.blocked_requests, f"takeover_redirect:{final_reason}", "document")
                            raise BrowserError("EGRESS_DENIED")
                    tab.logical_url = final_url or url
                elif kind == "submit":
                    selector = getattr(event, "selector", None)
                    if selector:
                        await page.locator(str(selector)).first.click(timeout=clamped)
                    else:
                        await page.keyboard.press("Enter")
                else:
                    raise BrowserError("UNSUPPORTED_TAKEOVER_INPUT")
                tab.page_generation += 1
                title = ""
                with contextlib.suppress(Exception):
                    title = str(await page.title())[:120]
                return {
                    "applied": True,
                    "executed": True,
                    "kind": kind,
                    "tabId": tab.tab_id,
                    "pageGeneration": tab.page_generation,
                    "title": title,
                    "safeOrigin": safe_origin_of(str(page.url or tab.logical_url or "")),
                }
            except BrowserError:
                raise
            except Exception as exc:
                raise self._classify_error(
                    session_id, exc, timeout_code="ACTION_TIMEOUT", default_code="ACTION_FAILED"
                ) from exc

    async def close(self, session_id: str) -> None:
        await self._close_session(session_id, shutdown_if_idle=True)

    async def _shutdown_browser(self) -> None:
        browser, pw = self._browser, self._playwright
        self._browser, self._playwright = None, None
        self._idle_since = None
        self._sessions_served_since_launch = 0
        if browser is not None:
            try:
                await asyncio.wait_for(browser.close(), timeout=10.0)
            except Exception:
                pass
        if pw is not None:
            try:
                await asyncio.wait_for(pw.stop(), timeout=10.0)
            except Exception:
                pass

    async def shutdown_if_idle(self) -> bool:
        """Close the underlying browser process immediately when zero sessions remain open."""
        async with self._browser_lock:
            if self._pages or self._starting_sessions:
                return False
            await self._shutdown_browser()
            return True

    async def shutdown(self) -> None:
        await self.stop_idle_reaper()
        async with self._browser_lock:
            objs = list(self._pages.values())
            self._pages.clear()
            self._session_scopes.clear()
            self._starting_sessions.clear()
            self._restore_locks.clear()
            self._lifecycle.close_all()
        for obj in objs:
            await self._dispose_page_obj(obj)
        async with self._browser_lock:
            await self._shutdown_browser()
