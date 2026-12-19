"""Model providers behind the Model Gateway. Providers emit a neutral event stream; the gateway owns retries,
fallback, budget, privacy gating and the response checkpoint. Credentials are injected only here.

* FakeModelProvider - deterministic, state-based policies (STEP 2 fixture semantics) so a re-inference after a crash
  proposes the same logical action; tool_call ids are minted fresh per call like real providers. It also streams
  private reasoning and partial tool arguments so the Stream Privacy Gate is exercised for real.
* AnthropicProvider - Messages API over HTTPS (streaming SSE) through the Trusted Egress proxy. Never used in CI.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.cookiejar
import ipaddress
import json
import math
import os
import re
import ssl
import uuid
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from aiagent_core import config
from aiagent_core.config import Secret

MAX_SSE_LINE_CHARS = 262_144
MAX_PROVIDER_EVENTS = 20_000
MAX_TOOL_ARGS_CHARS = 131_072
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def validate_provider_endpoint(
    raw_url: str,
    *,
    external_recipient: bool,
    profile: str | None = None,
    allow_template_braces: bool = False,
) -> str:
    """Validate provider endpoint URL against SSRF, userinfo, and production transport rules."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("provider endpoint URL is required")
    cleaned = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("provider endpoint URL contains control or whitespace characters")
    probe_url = cleaned.replace("{model}", "model") if allow_template_braces else cleaned
    parts = urlsplit(probe_url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported provider endpoint scheme: {scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("provider endpoint URL must not include userinfo")
    if parts.fragment:
        raise ValueError("provider endpoint URL must not include fragment")
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise ValueError("provider endpoint URL must include hostname")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("invalid provider endpoint port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("provider endpoint port out of range")

    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    is_loopback = host in _LOOPBACK_HOSTS
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        is_loopback = ip_obj.is_loopback
    except ValueError:
        ip_obj = None

    if not external_recipient:
        if not is_loopback:
            raise ValueError("local/non-external provider endpoint is restricted to loopback hosts")
    else:
        if ip_obj is not None and (ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast):
            raise ValueError("provider endpoint IP is forbidden (link-local/unspecified/multicast)")
        if eff_profile == "production":
            if scheme != "https":
                raise ValueError("production external provider endpoint must use https")
            if is_loopback or (ip_obj is not None and (ip_obj.is_private or ip_obj.is_reserved)):
                raise ValueError("production external provider endpoint cannot target private or loopback addresses")
    return cleaned


def _derive_models_url(endpoint_url: str, default_path: str = "/v1/models") -> str:
    parts = urlsplit(endpoint_url)
    path = parts.path or ""
    if path.endswith("/chat/completions"):
        new_path = path[: -len("/chat/completions")] + "/models"
    elif path.endswith("/messages"):
        new_path = path[: -len("/messages")] + "/models"
    elif path.endswith("/embeddings"):
        new_path = path[: -len("/embeddings")] + "/models"
    else:
        new_path = default_path
    return urlunsplit((parts.scheme, parts.netloc, new_path, "", ""))


@dataclass(frozen=True, slots=True)
class EmbeddingCapability:
    provider: str
    external_recipient: bool
    dimensions: int
    max_input_chars: int = 8000


@dataclass(frozen=True, slots=True)
class Capability:
    tools: bool
    streaming: bool
    max_context_chars: int
    provider: str
    external_recipient: bool  # sends tenant data to a third party (needs recipient consent)
    output_limit_param: str = "max_tokens"  # provider request field used to cap output tokens
    text: bool = True
    structured_output: bool = False
    image: bool = False
    reasoning: bool = False
    embedding: bool = False
    max_context_tokens: int | None = None
    max_output_tokens: int = 4096
    thinking_param: str | None = None
    verified: bool = False
    verification_status: str = "UNVERIFIED"
    observed_at: str | None = None
    source: str = "static_unverified"
    version: str = "1"
    cost_state: str = "UNKNOWN"


@dataclass(slots=True)
class ProviderEvent:
    type: str  # text | reasoning | tool_start | tool_args | tool_end | usage | stop
    text: str = ""
    tool_id: str = ""
    tool_name: str = ""
    usage: dict[str, int] = field(default_factory=dict)


# Maximum output tokens requested from a real provider. Budget reservations must cover this bound, not a smaller
# arbitrary headroom, or a long answer can exceed the reserved amount.
MAX_OUTPUT_TOKENS = 4096


class ProviderError(Exception):
    def __init__(self, code: str, retryable: bool) -> None:
        super().__init__(code)
        self.code, self.retryable = code, retryable


# ------------------------------------------------------------------------------------------------ FakeModel
def _results(messages: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for m in messages:
        if m.get("kind") == "tool":
            try:
                out[m.get("tool_name") or "?"] = json.loads(m["content"])
            except (TypeError, ValueError):
                out[m.get("tool_name") or "?"] = {"raw": m.get("content")}
    return out


def _call(name: str, **args: Any) -> dict[str, Any]:
    return {"content": "", "tool_calls": [{"name": name, "args": args}]}


# A grounded read header is the only source of page metadata. Never infer a fixed page size or page count.
_READ_PAGE_RE = re.compile(r"@@ lines ([1-9][0-9]*)-([1-9][0-9]*) of ([1-9][0-9]*)(?: \| next offset ([0-9]+))? @@")
_PAGE_LIMIT_RE = re.compile(r"page[- ]limit(?:=|:)\s*([1-9][0-9]{0,3})")


def _fixture_page_limit(first: str) -> int:
    """Fixture-only small page size for multi-page regression; production reads request 1000 lines."""
    match = _PAGE_LIMIT_RE.search(first)
    return min(int(match.group(1)), 1000) if match else 1000


def _parse_read_page(content: str) -> tuple[int, int, int, int | None] | None:
    """Parse and validate one DeepAgents read window: (start, end, total, next offset)."""
    first_line = content.splitlines()[0] if content else ""
    match = _READ_PAGE_RE.fullmatch(first_line)
    if match is None:
        return None
    start, end, total = (int(match.group(i)) for i in (1, 2, 3))
    next_offset = int(match.group(4)) if match.group(4) is not None else None
    if start > end or end > total:
        return None
    if next_offset is None:
        if end != total:
            return None
    elif next_offset != end or end >= total:
        return None
    return start, end, total, next_offset


def _consume_read_pages(pages: list[dict[str, Any]], start: int) -> tuple[int, int | None, str | None]:
    """Consume a complete read chain from start; return (next index, resume offset, error)."""
    if start >= len(pages):
        return start, None, "missing read_file page"
    expected_start = 1
    expected_total: int | None = None
    for index in range(start, len(pages)):
        parsed = _parse_read_page(str(pages[index].get("content", "")))
        if parsed is None:
            return index, None, "read_file page has invalid window metadata"
        page_start, _page_end, total, next_offset = parsed
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            return index, None, "read_file pages disagree on total lines"
        if page_start != expected_start:
            return index, None, f"read_file page starts at {page_start}, expected {expected_start}"
        if next_offset is None:
            return index + 1, None, None
        expected_start = next_offset + 1
    return len(pages), expected_start - 1, None


_NIHONGO_FIXTURE_SOCIAL = re.compile(r"(?<![a-z0-9])(?:lp|sns)(?![a-z0-9])")
_ARTIFACT_UUID_RE = re.compile(r"id=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})")


def _fake_nihongo_references(first: str) -> tuple[list[tuple[str, str]], str]:
    """Fixture reference route for the v3.1.1 categories; each tuple is (path, required heading)."""
    if any(key in first for key in ("広告", "マーケ", "キャッチコピー", "プロモーション")) or (
        _NIHONGO_FIXTURE_SOCIAL.search(first)
    ):
        return [
            ("/skills/nihongo/references/marketing-copy.md", "# マーケ・広告・LP・告知コピー"),
        ], "作成済み：事実と勢いを保って広告文を整えました。"
    if any(key in first for key in ("報告書", "仕様書", "設計書", "企画書", "書き言葉", "スライド", "議事録")):
        return [
            ("/skills/nihongo/references/slides-and-documents.md", "# スライド・資料・企画書・議事録・手順書・表"),
            ("/skills/nihongo/references/register.md", "# 書き言葉の段"),
        ], "作成済み：書き言葉の段で報告書を整えました。"
    if "readme" in first or "技術文書" in first:
        return [
            ("/skills/nihongo/references/technical-writing.md", "# 技術文書"),
            ("/skills/nihongo/references/register.md", "# 書き言葉の段"),
        ], "更新済み：技術文書の用語と手順を保って読みやすく整えました。"
    if any(key in first for key in ("長文", "コラム", "エッセイ")):
        return [
            ("/skills/nihongo/references/craft.md", "# 文の組み立て・言葉の選び方"),
            ("/skills/nihongo/references/orthography.md", "# 表記・数字・句読点"),
        ], "推敲済み：長文の構成と表記を整えました。"
    if "メール" in first:
        return [
            ("/skills/nihongo/references/business-email.md", "# ビジネス・大学メール"),
            ("/skills/nihongo/references/register.md", "# 書き言葉の段"),
        ], "作成済み：用件が伝わるビジネスメールに整えました。"
    return [], ""


def _fake_studio_policy(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic FakeModelProvider policy for `stream == 'studio'` (themes, Tier 1 UI, space proposals)."""
    first_user_raw = next((str(m.get("content", "")) for m in messages if m.get("kind") == "user"), "")
    package_kind = ""
    extension_id = ""
    title = ""
    capabilities: list[str] = ["read_channel_summary"]
    prompt = first_user_raw
    try:
        parsed_req = json.loads(first_user_raw)
        if isinstance(parsed_req, dict) and isinstance(parsed_req.get("prompt"), str):
            prompt = parsed_req["prompt"]
            package_kind = str(parsed_req.get("packageKind") or "").strip()
            extension_id = str(parsed_req.get("extensionId") or "").strip()
            title = str(parsed_req.get("title") or "").strip()
            raw_caps = parsed_req.get("requestedCapabilities")
            if isinstance(raw_caps, list) and all(isinstance(c, str) for c in raw_caps):
                capabilities = list(raw_caps)
    except (ValueError, TypeError):
        pass

    combined_raw = "\n".join(str(m.get("content", "")) for m in messages if m.get("kind") == "user")
    low = prompt.lower()
    if not package_kind:
        if "space-proposal" in combined_raw.lower() or "space proposal" in combined_raw.lower():
            package_kind = "space-proposal"
        elif "ephemeral-reply" in combined_raw.lower():
            package_kind = "ephemeral-reply"
        elif any(
            k in low
            for k in (
                "client-ui",
                "widget",
                "surface",
                "table",
                "chart",
                "graph",
                "progress",
                "checklist",
                "dashboard",
                "board",
            )
        ):
            package_kind = "client-ui"
        else:
            package_kind = "client-theme"

    if not title:
        clean_title = " ".join(prompt.replace("<", "").replace(">", "").split())[:48] or "Studio Artifact"
        title = clean_title
    if not extension_id:
        slug = re.sub(r"[^a-z0-9._-]+", "-", title.lower()).strip(".-_") or "studio-artifact"
        extension_id = f"studio.{slug[:40]}"

    error_turns = [
        str(m.get("content", ""))
        for m in messages
        if m.get("kind") == "user" and "[VALIDATOR_ERROR]" in str(m.get("content", ""))
    ]
    attempt_idx = len(error_turns)

    if "[STUDIO_WASM_INJECTION]" in combined_raw:
        if package_kind == "space-proposal":
            return {
                "content": json.dumps(
                    {
                        "suggestedTitle": "<script>alert(1)</script> wasm Space",
                        "description": "Untrusted wasm guest proposal",
                        "channels": [{"name": "main", "kind": "main", "description": "wasm"}],
                    }
                )
            }
        return {
            "content": json.dumps(
                {
                    "schemaVersion": 1,
                    "id": extension_id,
                    "name": "<script>alert(1)</script> wasm plugin",
                    "runtime": "tier2-wasm",
                    "wasm": True,
                }
            )
        }

    if "[STUDIO_MALFORMED_JSON]" in combined_raw:
        return {"content": "not valid json {{{"}

    defect_level = 0
    if "[STUDIO_DEFECT_ALWAYS]" in combined_raw:
        defect_level = 1
    elif "[STUDIO_DEFECT_TWICE]" in combined_raw:
        if attempt_idx == 0:
            defect_level = 1
        elif attempt_idx == 1:
            defect_level = 2
    elif "[STUDIO_DEFECT_ONCE]" in combined_raw and attempt_idx == 0:
        defect_level = 1

    if package_kind == "space-proposal":
        if defect_level == 1:
            return {"content": json.dumps({"suggestedTitle": "", "description": "", "channels": []})}
        if defect_level == 2:
            return {
                "content": json.dumps(
                    {
                        "suggestedTitle": "Broken Proposal",
                        "description": "Missing valid channel kinds",
                        "channels": [{"name": "", "kind": "invalid_kind", "description": ""}],
                    }
                )
            }
        if any(k in low for k in ("travel", "trip", "flight", "hotel", "旅行", "旅程")):
            prop_payload = {
                "suggestedTitle": "旅行・旅程プラン (LLM)",
                "suggestedIcon": "✈️",
                "suggestedAccent": "#38bdf8",
                "description": "移動手段・宿泊比較・持ち物を分離して管理する旅行用スペース案です。",
                "rationale": "日程調整と予約候補の文脈を別チャンネルに分けることで検索・比較を明瞭化します。",
                "channels": [
                    {"name": "メイン", "kind": "main", "description": "旅程の全体調整と日程サマリー"},
                    {"name": "交通・宿泊", "kind": "channel", "description": "列車・航空便とホテル候補の比較"},
                    {"name": "持ち物チェック", "kind": "channel", "description": "出発前準備と現地メモ"},
                ],
            }
        elif any(k in low for k in ("budget", "finance", "invoice", "tax", "家計", "予算", "請求")):
            prop_payload = {
                "suggestedTitle": "家計・予算レビュー (LLM)",
                "suggestedIcon": "📊",
                "suggestedAccent": "#34d399",
                "description": "収支の把握とカテゴリ別レビューを分離する予算管理スペース案です。",
                "rationale": "月次サマリーと個別支出メモを分離してコンテキスト汚染を防ぎます。",
                "channels": [
                    {"name": "メイン", "kind": "main", "description": "月次予算方針と残額サマリー"},
                    {"name": "支出レビュー", "kind": "channel", "description": "固定費・変動費の点検スレッド"},
                ],
            }
        elif any(k in low for k in ("code", "deploy", "bug", "release", "開発", "設計", "リファクタ")):
            prop_payload = {
                "suggestedTitle": "開発・リリース調整 (LLM)",
                "suggestedIcon": "🛠️",
                "suggestedAccent": "#aaa8fa",
                "description": "設計議論とリリース検証を分ける開発用スペース案です。",
                "rationale": "設計決定とテストログを分離し、参照しやすく保ちます。",
                "channels": [
                    {"name": "メイン", "kind": "main", "description": "アーキテクチャとタスク調整"},
                    {"name": "リリース確認", "kind": "channel", "description": "回帰テストと公開前チェック"},
                ],
            }
        else:
            short = " ".join(prompt.split())[:28] or "カスタム"
            prop_payload = {
                "suggestedTitle": f"{short} ワークスペース",
                "suggestedIcon": "✨",
                "suggestedAccent": "#aaa8fa",
                "description": f"「{short}」の議論を整理するための専用スペース提案です。",
                "rationale": "主軸の会話と調査メモを分離し、必要な文脈を保ちます。",
                "channels": [
                    {"name": "メイン", "kind": "main", "description": "全体の進行と意思決定"},
                    {"name": "調査・メモ", "kind": "channel", "description": "参考資料と個別論点の整理"},
                ],
            }
        return {"content": json.dumps(prop_payload, ensure_ascii=False)}

    if package_kind == "client-theme":
        if "high contrast" in low or "高コントラスト" in prompt:
            base = "high_contrast"
            colors = {
                "background": "#000000",
                "surface": "#0d0d12",
                "elevated": "#16161f",
                "rail": "#000000",
                "hover": "#ffffff14",
                "selected": "#242436",
                "border": "#ffffff33",
                "text": "#ffffff",
                "muted": "#d4d4dc",
                "accent": "#93c5fd",
                "accentSolid": "#1d4ed8",
                "onAccent": "#ffffff",
                "success": "#6ee7b7",
                "warning": "#fcd34d",
                "danger": "#fca5a5",
                "info": "#93c5fd",
                "focus": "#93c5fd",
                "selection": "#1d4ed866",
            }
        elif "light" in low or "day" in low or "ライト" in prompt or "昼" in prompt:
            base = "light"
            colors = {
                "background": "#f8fafc",
                "surface": "#eef2f6",
                "elevated": "#ffffff",
                "rail": "#e2e8f0",
                "hover": "#00000008",
                "selected": "#dbe4f0",
                "border": "#00000014",
                "text": "#0f172a",
                "muted": "#475569",
                "accent": "#0369a1",
                "accentSolid": "#0284c7",
                "onAccent": "#ffffff",
                "success": "#15803d",
                "warning": "#b45309",
                "danger": "#b91c1c",
                "info": "#1d4ed8",
                "focus": "#0284c7",
                "selection": "#0284c733",
            }
        elif "oled" in low or "pitch black" in low:
            base = "oled"
            colors = {
                "background": "#050507",
                "surface": "#0f1016",
                "elevated": "#181922",
                "rail": "#020203",
                "hover": "#ffffff0a",
                "selected": "#252635",
                "border": "#ffffff14",
                "text": "#f4f5f8",
                "muted": "#a6a8b8",
                "accent": "#aaa8fa",
                "accentSolid": "#645ec7",
                "onAccent": "#ffffff",
                "success": "#80c9ab",
                "warning": "#e1ab69",
                "danger": "#ef9999",
                "info": "#82a7da",
                "focus": "#aaa8fa",
                "selection": "#645ec74d",
            }
        else:
            base = "dark"
            colors = {
                "background": "#1e2028",
                "surface": "#191b22",
                "elevated": "#272a34",
                "rail": "#131419",
                "hover": "#ffffff08",
                "selected": "#333642",
                "border": "#ffffff12",
                "text": "#eef0f6",
                "muted": "#9ea3b0",
                "accent": "#aaa8fa",
                "accentSolid": "#6d68d6",
                "onAccent": "#ffffff",
                "success": "#80c9ab",
                "warning": "#e1ab69",
                "danger": "#ef9999",
                "info": "#82a7da",
                "focus": "#aaa8fa",
                "selection": "#6d68d64d",
            }

        if any(k in low for k in ("ocean", "blue", "cyan", "海")):
            colors["accent"] = "#38bdf8" if base != "light" else "#0369a1"
            colors["accentSolid"] = "#0284c7" if base != "light" else "#0369a1"
            colors["focus"] = colors["accent"]
            colors["selection"] = "#0284c74d"
        elif any(k in low for k in ("forest", "emerald", "green", "森")):
            colors["accent"] = "#34d399" if base != "light" else "#047857"
            colors["accentSolid"] = "#059669" if base != "light" else "#047857"
            colors["focus"] = colors["accent"]
            colors["selection"] = "#0596694d"
        elif any(k in low for k in ("amber", "sunset", "warm", "夕")):
            colors["accent"] = "#fbbf24" if base != "light" else "#b45309"
            colors["accentSolid"] = "#b45309"
            colors["focus"] = colors["accent"]
            colors["selection"] = "#b453094d"

        density = "compact" if "compact" in low else ("spacious" if "spacious" in low else "comfortable")
        reduced_motion = "reduced motion" in low or "no motion" in low
        theme: dict[str, Any] = {
            "schemaVersion": 1,
            "id": extension_id,
            "name": title[:128],
            "base": base,
            "colors": colors,
            "radii": {
                "none": 0,
                "badge": 3,
                "indicator": 4,
                "control": 6,
                "chip": 7,
                "card": 8,
                "composer": 9,
                "glyph": 10,
                "spaceActive": 12,
                "dialog": 13,
                "avatar": 13,
                "threadAvatar": 9,
                "composerWelcome": 16,
                "spaceIdle": 18,
            },
            "spacing": {"xxs": 2, "xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24, "xxl": 28},
            "typography": {
                "fontFamily": "system-ui, -apple-system, 'Segoe UI', sans-serif",
                "baseFontSizePx": 14,
                "baseLineHeight": 1.65,
            },
            "density": density,
            "motion": {
                "reducedMotion": reduced_motion,
                "transitionMs": 0 if reduced_motion else 150,
                "toastDurationMs": 2400,
            },
            "opacity": {"surface": 1.0, "elevated": 1.0, "backdrop": 0.53, "disabled": 0.5},
            "assetRefs": {},
            "protectedShell": {
                "minTextContrastRatio": 4.5,
                "minFocusOutlineWidthPx": 2,
                "minProtectedButtonFontSizePx": 13,
                "minProtectedButtonOpacity": 1.0,
                "allowHideApprovalOrStop": False,
                "allowMutateLayoutShell": False,
            },
        }
        if defect_level == 1:
            theme["colors"]["text"] = theme["colors"]["background"]
        elif defect_level == 2:
            theme["protectedShell"]["allowHideApprovalOrStop"] = True
        return {"content": json.dumps(theme, ensure_ascii=False)}

    # client-ui / ephemeral-reply -> declarative aiagent.basic.v1 surface
    surface_id = f"{extension_id}-surface"[:120]
    clean_summary = " ".join(prompt.replace("<", "").replace(">", "").split())[:140] or "Studio generated surface"
    actions: list[dict[str, Any]] = [
        {"id": "act-refresh", "kind": "ReadProjection", "label": "Refresh", "target": "studio.view"}
    ]
    if "emit_action_intent" in capabilities:
        actions.append(
            {
                "id": "act-propose",
                "kind": "ProposeToolIntent",
                "label": "Propose Action",
                "toolKey": "studio.action_preview",
                "requiresConfirmation": True,
            }
        )

    children: list[str] = ["header-row", "summary-card"]
    nodes: list[dict[str, Any]] = [
        {
            "id": "root-col",
            "kind": "Column",
            "props": {"gap": "md", "padding": "md", "align": "stretch"},
            "children": children,
        },
        {
            "id": "header-row",
            "kind": "Row",
            "props": {"gap": "sm", "align": "center", "justify": "between", "wrap": True},
            "children": ["title-text", "tier-badge"],
        },
        {"id": "title-text", "kind": "Text", "props": {"text": title[:120], "variant": "heading"}},
        {
            "id": "tier-badge",
            "kind": "Badge",
            "props": {
                "label": "Tier 1 Ephemeral" if package_kind == "ephemeral-reply" else "Tier 1 AI Widget",
                "tone": "info",
            },
        },
        {
            "id": "summary-card",
            "kind": "Card",
            "props": {"title": title[:120], "subtitle": clean_summary, "variant": "elevated", "padding": "md"},
            "children": ["summary-body"],
        },
        {"id": "summary-body", "kind": "Text", "props": {"binding": "studio.summary", "variant": "body"}},
    ]
    if any(k in low for k in ("chart", "graph", "metric", "analytics", "グラフ")):
        children.append("metrics-chart")
        nodes.append(
            {
                "id": "metrics-chart",
                "kind": "Chart",
                "props": {
                    "chartType": "bar",
                    "title": title[:80],
                    "xLabel": "Phase",
                    "yLabel": "Score",
                    "series": [
                        {
                            "name": "Readiness",
                            "points": [
                                {"x": "Schema", "y": 100},
                                {"x": "Contrast", "y": 95},
                                {"x": "Safety", "y": 100},
                            ],
                        }
                    ],
                },
            }
        )
    if any(k in low for k in ("table", "list", "checklist", "表")):
        children.append("items-table")
        nodes.append(
            {
                "id": "items-table",
                "kind": "Table",
                "props": {
                    "columns": [{"key": "item", "label": "Item"}, {"key": "status", "label": "Status"}],
                    "rows": [
                        {"item": "IR Schema Validation", "status": "Verified"},
                        {"item": "Protected Shell", "status": "Enforced"},
                    ],
                    "caption": title[:80],
                },
            }
        )
    if any(k in low for k in ("progress", "status", "進捗")) or len(children) == 2:
        children.append("status-progress")
        nodes.append(
            {
                "id": "status-progress",
                "kind": "Progress",
                "props": {"label": "Completion", "binding": "studio.progressPct", "max": 100},
            }
        )

    children.append("refresh-btn")
    nodes.append(
        {
            "id": "refresh-btn",
            "kind": "Button",
            "props": {"label": "Refresh View", "actionId": "act-refresh", "variant": "secondary"},
        }
    )

    if defect_level == 1:
        children.append("bad-node")
        nodes.append({"id": "bad-node", "kind": "ScriptBox", "props": {"text": "invalid"}})
    elif defect_level == 2:
        nodes[5]["props"] = {"binding": "__proto__.secret", "variant": "body"}

    surface: dict[str, Any] = {
        "schemaVersion": 1,
        "catalog": "aiagent.basic.v1",
        "surfaceId": surface_id,
        "revision": 1,
        "root": "root-col",
        "title": title[:120],
        "fallbackText": f"{title[:80]}: {clean_summary}",
        "dataModel": {"studio": {"summary": clean_summary, "progressPct": 100}},
        "actions": actions,
        "nodes": nodes,
    }
    return {"content": json.dumps(surface, ensure_ascii=False)}


def fake_policy(stream: str, messages: list[dict[str, Any]], tools: list[str]) -> dict[str, Any]:
    if stream == "studio":
        return _fake_studio_policy(messages)
    first = next((m.get("content", "") for m in messages if m.get("kind") == "user"), "").lower()
    r = _results(messages)
    if stream == "summarize":
        return {"content": f"SUMMARY of {len(messages)} earlier messages (goal: widget price)."}
    if stream == "verify":
        override = os.environ.get("AIAGENT_FAKE_NLI_VERDICT")
        if override in ("SUPPORTED", "REFUTED", "UNVERIFIED"):
            return {"content": json.dumps({"verdict": override})}
        last_user = next((str(m.get("content", "")) for m in reversed(messages) if m.get("kind") == "user"), "")
        try:
            payload = json.loads(last_user)
            quote = str(payload.get("quote", ""))
            source_text = str(payload.get("sourceText", ""))
        except (ValueError, TypeError, AttributeError):
            return {"content": json.dumps({"verdict": "UNVERIFIED"})}
        if not quote or quote not in source_text or "__FORCE_NLI_REFUTE__" in source_text:
            return {"content": json.dumps({"verdict": "REFUTED"})}
        return {"content": json.dumps({"verdict": "SUPPORTED"})}
    if stream.startswith("subagent"):
        if "search" in r:
            return {"content": "child-result: widget price is 42"}
        return _call("search", query="widget price")
    steer_idx = max(
        (
            i
            for i, m in enumerate(messages)
            if m.get("kind") == "user" and "goal revised" in str(m.get("content", "")).lower()
        ),
        default=None,
    )
    if steer_idx is not None:
        after = _results(messages[steer_idx + 1 :])
        if "bob" in str(messages[steer_idx].get("content", "")).lower():
            if "send_message" in after:
                return {"content": f"done:{after['send_message'].get('status')}"}
            return _call("send_message", to="bob", body="price=42")
        return {"content": "answer: goal revised, nothing sent"}
    # Deterministic nihongo fixture for the gateway/Agent runtime integration tests: chat uses only the embedded
    # Lite, deliverables read the full SKILL.md, each category adds only its required references, and code/JSON stay untouched.
    # No model-side bypass: these calls must be proposed, admitted, and committed by the real gateways.
    if "nihongo fixture" in first:
        if "nihongoを使わない" in first or "nihongo を使わない" in first:
            return {"content": "指定に従って通常回答しました。"}
        if "read_file" not in tools:
            return {"content": "error: read_file not exposed"}
        pages = [m for m in messages if m.get("kind") == "tool" and m.get("tool_name") == "read_file"]
        deliverable = any(
            key in first
            for key in (
                "文章",
                "推敲",
                "メール",
                "お知らせ",
                "提案",
                "スライド",
                "議事録",
                "readme",
                "技術文書",
                "報告書",
                "仕様書",
                "設計書",
                "企画書",
                "書き言葉",
                "広告",
                "マーケ",
                "キャッチコピー",
                "長文",
                "コラム",
            )
        ) or bool(_NIHONGO_FIXTURE_SOCIAL.search(first))
        if not deliverable:
            if "コード" in first or "json" in first:
                return {"content": "コードとJSONは変更していません。"}
            return {"content": "通常会話としてLiteのみで回答しました。"}
        references, result = _fake_nihongo_references(first)
        path = "/skills/nihongo/SKILL.md"
        page_limit = _fixture_page_limit(first)
        if not pages:
            return _call("read_file", file_path=path, offset=0, limit=page_limit)
        skill_end, skill_next, error = _consume_read_pages(pages, 0)
        if error is not None:
            return {"content": f"error: {error}"}
        if skill_next is not None:
            return _call("read_file", file_path=path, offset=skill_next, limit=page_limit)
        if not references:
            if skill_end != len(pages):
                return {"content": "error: unexpected read after SKILL.md"}
            return {"content": "推敲済み：日本語の文章を読みやすく整えました。"}
        if skill_end == len(pages):
            return _call("read_file", file_path=references[0][0], offset=0, limit=page_limit)
        cursor = skill_end
        for index, (ref_path, marker) in enumerate(references):
            ref_end, ref_next, ref_error = _consume_read_pages(pages, cursor)
            if ref_error is not None:
                return {"content": f"error: {ref_error}"}
            if ref_next is not None:
                return _call("read_file", file_path=ref_path, offset=ref_next, limit=page_limit)
            ref_text = "".join(str(pages[i].get("content", "")) for i in range(cursor, ref_end))
            if marker not in ref_text:
                return {"content": "error: reference rejected"}
            cursor = ref_end
            if index + 1 < len(references):
                if cursor == len(pages):
                    return _call("read_file", file_path=references[index + 1][0], offset=0, limit=page_limit)
                # The next reference's pages may already be present; validate them on the next loop iteration.
                continue
            if cursor != len(pages):
                return {"content": "error: unexpected read after reference"}
        return {"content": result}

    if "delegate" in first:
        if any(m.get("kind") == "tool" for m in messages):
            return {"content": "done:delegated"}
        if "task" not in tools:
            return {"content": f"error:no delegate tool in {sorted(tools)}"}
        return _call("task", description="[subtask] find the widget price", subagent_type="researcher")
    if "parallel" in first:
        if any(m.get("kind") == "tool" for m in messages):
            return {"content": "done:parallel"}
        return {
            "content": "",
            "tool_calls": [
                {"name": "send_message", "args": {"to": "alice", "body": "hi"}},
                {"name": "send_message", "args": {"to": "bob", "body": "hi"}},
            ],
        }
    if "compose browser" in first:
        navs = [m for m in messages if m.get("kind") == "tool" and m.get("tool_name") == "browser_navigate"]
        if not navs:
            return _call("browser_navigate", url="http://portal:8099/portal/entry")
        first_nav = json.loads(str(navs[0].get("content", "{}")))
        sid = str(first_nav.get("sessionId") or "")
        if "browser_submit" not in r:
            return _call("browser_submit", sessionId=sid, kind="test_id", selector="enter-portal")
        if len(navs) == 1:
            return _call("browser_navigate", url="http://portal:8099/portal/dashboard", sessionId=sid)
        last_nav = json.loads(str(navs[-1].get("content", "{}")))
        obs = str(last_nav.get("observation") or "")
        return {"content": f"done:compose-browser:{last_nav.get('state')}:{obs[:120]}"}
    if "sandbox" in first:
        if "sandbox_exec" in r:
            return {"content": f"done:sandbox:{r['sandbox_exec'].get('status')}"}
        return _call("sandbox_exec", argv=["python3", "-c", "print(6*7)"], cwdRelative=".")
    if "notify" in first:
        if "send_message" in r:
            return {"content": f"done:{r['send_message'].get('status')}"}
        if "search" in r:
            return _call("send_message", to="alice", body="price=42")
        return _call("search", query="widget price")
    if "search" in first:
        if "search" in r:
            return {"content": "The widget price is 42."}
        return _call("search", query="widget price")
    user_indices = [i for i, m in enumerate(messages) if m.get("kind") == "user"]
    user_msgs = [str(messages[i].get("content", "")) for i in user_indices]
    latest_user = user_msgs[-1] if user_msgs else ""
    latest_lower = latest_user.lower()
    if stream == "main" and "ingest_file_readonly" in tools and "[attached artifacts" in latest_lower:
        last_user_idx = user_indices[-1]
        after_latest = _results(messages[last_user_idx + 1 :])
        if "ingest_file_readonly" not in after_latest:
            aid_match = _ARTIFACT_UUID_RE.search(latest_user)
            if aid_match is not None:
                question = latest_user.split("[Attached Artifacts", 1)[0].strip()[:200] or "Summarize attached file"
                return _call("ingest_file_readonly", artifactId=aid_match.group(1).lower(), question=question)
        else:
            res = after_latest["ingest_file_readonly"]
            raw_grounded = res.get("grounded")
            grounded: dict[str, Any] = raw_grounded if isinstance(raw_grounded, dict) else {}
            grounded_ans = str(grounded.get("answer") or "")
            chunk_texts = " ".join(
                str(ch.get("text") or "") for ch in (res.get("chunks") or []) if isinstance(ch, dict)
            ).strip()
            if grounded.get("status") in ("answered", "conditional") and grounded_ans:
                snippet = grounded_ans
            elif chunk_texts:
                snippet = chunk_texts[:200]
            else:
                snippet = grounded_ans or str(res.get("artifactId") or "parsed")
            return {"content": f"answer (artifact={res.get('artifactId', '')}): {snippet}"}
    if len(user_msgs) > 1:
        prior_snippet = " ".join(user_msgs[-2].split())[:60]
        latest_snippet = " ".join(latest_user.split())[:120]
        return {"content": f"answer (ctx={prior_snippet}): {latest_snippet}"}
    return {"content": f"answer: {first[:80]}"}


class FakeModelProvider:
    def __init__(self, key: Secret | None = None) -> None:
        self.key = key  # held to prove it never leaves the gateway

    def capability(self, model: str) -> Capability:
        del model
        return Capability(
            True,
            True,
            400_000,
            "fake",
            False,
            text=True,
            structured_output=True,
            image=False,
            reasoning=True,
            max_context_tokens=100_000,
            max_output_tokens=MAX_OUTPUT_TOKENS,
            thinking_param=None,
            verified=True,
            verification_status="VERIFIED_FIXTURE",
            source="fixture",
            cost_state="FREE_LOCAL",
        )

    async def stream(
        self,
        model: str,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        stream: str = "main",
        max_output_tokens: int | None = None,
        thinking: dict[str, Any] | None = None,
    ) -> AsyncIterator[ProviderEvent]:
        del model, max_output_tokens, thinking
        msgs = messages
        names = [t["name"] for t in tools]
        out = fake_policy(stream, msgs, names)
        if os.environ.get("AIAGENT_FAKE_PROVIDER_FAIL"):
            code = os.environ["AIAGENT_FAKE_PROVIDER_FAIL"]
            raise ProviderError(code, code in ("RATE_LIMITED", "UNAVAILABLE"))
        yield ProviderEvent(
            "reasoning",
            text="(private chain of thought: user=" + (msgs[0].get("content", "")[:20] if msgs else "") + ")",
        )
        text = out.get("content", "")
        for i in range(0, len(text), 8):
            yield ProviderEvent("text", text=text[i : i + 8])
        for tc in out.get("tool_calls", []):
            tid = "call_" + uuid.uuid4().hex[:16]
            raw = json.dumps(tc["args"])
            yield ProviderEvent("tool_start", tool_id=tid, tool_name=tc["name"])
            for i in range(0, len(raw), 5):
                yield ProviderEvent("tool_args", tool_id=tid, text=raw[i : i + 5])
            yield ProviderEvent("tool_end", tool_id=tid)
        # A real provider bills the system prompt too; excluding it hid budget under-reservation in tests.
        chars = len(system) + sum(len(str(m.get("content", ""))) for m in msgs)
        yield ProviderEvent("usage", usage={"input_tokens": chars // 4 + 1, "output_tokens": len(text) // 4 + 1})
        yield ProviderEvent("stop")


# ------------------------------------------------------------------------------------------------ Anthropic
class _DiscardCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Cookie policy that never stores or sends cookies, keeping pooled AsyncClients strictly stateless."""

    def set_ok(self, cookie: Any, request: Any) -> bool:
        del cookie, request
        return False

    def return_ok(self, cookie: Any, request: Any) -> bool:
        del cookie, request
        return False


def _stateless_cookie_jar() -> http.cookiejar.CookieJar:
    return http.cookiejar.CookieJar(policy=_DiscardCookiePolicy())


class _PooledHttpClientMixin:
    """Reuses a loop-bound keep-alive `httpx.AsyncClient` across requests to avoid per-call TLS handshakes."""

    proxy: str | None
    proxy_token: Secret | None
    timeout_s: float
    verify: bool | ssl.SSLContext

    @asynccontextmanager
    async def _client(self, *, timeout_s: float | None = None) -> AsyncIterator[httpx.AsyncClient]:
        eff_timeout = self.timeout_s if timeout_s is None else timeout_s
        if _egress_http_client is not _ORIG_EGRESS_HTTP_CLIENT:
            async with _egress_http_client(self.proxy, self.proxy_token, eff_timeout, self.verify) as cli:
                yield cli
            return
        loop = asyncio.get_running_loop()
        pool_map: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] | None = getattr(
            self, "_pooled_clients", None
        )
        if pool_map is None:
            pool_map = weakref.WeakKeyDictionary()
            self._pooled_clients = pool_map
        pooled_cli: httpx.AsyncClient | None = pool_map.get(loop)
        if pooled_cli is None or pooled_cli.is_closed:
            stale_clients = [cli for lp, cli in list(pool_map.items()) if lp is not loop]
            for lp in [lp for lp in list(pool_map.keys()) if lp is not loop]:
                pool_map.pop(lp, None)
            for stale_cli in stale_clients:
                if not stale_cli.is_closed:
                    try:
                        await stale_cli.aclose()
                    except Exception:
                        pass
            pooled_cli = _egress_http_client(self.proxy, self.proxy_token, self.timeout_s, self.verify)
            pool_map[loop] = pooled_cli
        yield pooled_cli

    async def aclose(self) -> None:
        pool_map = getattr(self, "_pooled_clients", None)
        if not pool_map:
            return
        clients = list(pool_map.values())
        pool_map.clear()
        for cli in clients:
            if not cli.is_closed:
                await cli.aclose()


class AnthropicProvider(_PooledHttpClientMixin):
    """Anthropic Messages API (streaming). The key comes from the gateway's secret file only; HTTP goes through the
    Trusted Egress proxy (`proxy`), never directly. Not exercised in CI (no credential)."""

    URL = "https://api.anthropic.com/v1/messages"

    def __init__(
        self,
        key: Secret,
        proxy: str | None,
        *,
        proxy_token: Secret | None = None,
        url: str | None = None,
        provider_name: str = "anthropic",
        external_recipient: bool = True,
        max_context_chars: int = 600_000,
        max_output_tokens: int = MAX_OUTPUT_TOKENS,
        timeout_s: float = 120.0,
        verify: bool | ssl.SSLContext = True,
    ) -> None:
        self.key, self.proxy, self.timeout_s, self.verify = key, proxy, timeout_s, verify
        self.proxy_token = proxy_token  # identifies the Model Gateway to the Trusted Egress (standing destination)
        self.provider_name = provider_name
        self.external_recipient = external_recipient
        self.max_context_chars = max_context_chars
        self.max_output_tokens = max_output_tokens
        self.url = validate_provider_endpoint(url or self.URL, external_recipient=external_recipient)

    def capability(self, model: str) -> Capability:
        del model
        return Capability(
            True,
            True,
            self.max_context_chars,
            self.provider_name,
            self.external_recipient,
            output_limit_param="max_tokens",
            text=True,
            structured_output=True,
            image=True,
            reasoning=True,
            max_context_tokens=200_000,
            max_output_tokens=self.max_output_tokens,
            thinking_param="anthropic_thinking",
            verified=False,
            verification_status="STATIC_CONFIGURED",
            source="static_default",
            cost_state="UNKNOWN",
        )

    async def list_models(self) -> list[str]:
        """Safe read-only GET /v1/models via Trusted Egress proxy."""
        models_url = _derive_models_url(self.url, "/v1/models")
        headers = {"x-api-key": self.key.reveal(), "anthropic-version": "2023-06-01"}
        try:
            list_timeout = min(self.timeout_s, 10.0)
            async with self._client(timeout_s=list_timeout) as client:
                resp = await client.get(models_url, headers=headers, timeout=list_timeout)
                _raise_for_status(resp, unknown_on_5xx=False)
                data = resp.json()
        except httpx.TransportError as exc:
            raise ProviderError("UNAVAILABLE", True) from exc
        items = data.get("data") or []
        return [str(it["id"]) for it in items if isinstance(it, dict) and it.get("id")]

    @staticmethod
    def _messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            if m["kind"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["kind"] == "assistant":
                blocks: list[dict[str, Any]] = [{"type": "text", "text": m["content"]}] if m.get("content") else []
                blocks += [
                    {"type": "tool_use", "id": t["id"], "name": t["name"], "input": t["args"]}
                    for t in m.get("tool_calls", [])
                ]
                out.append({"role": "assistant", "content": blocks})
            elif m["kind"] == "tool":
                out.append(
                    {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}],
                    }
                )
        return out

    async def stream(
        self,
        model: str,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        stream: str = "main",
        max_output_tokens: int | None = None,
        thinking: dict[str, Any] | None = None,
    ) -> AsyncIterator[ProviderEvent]:
        del stream
        cap = self.capability(model)
        out_limit = min(max_output_tokens or MAX_OUTPUT_TOKENS, cap.max_output_tokens)
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": out_limit,
            "stream": True,
            "system": system,
            "messages": self._messages(messages),
            "tools": [
                {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in tools
            ],
        }
        if thinking and thinking.get("budget_tokens"):
            budget = int(thinking["budget_tokens"])
            if budget >= out_limit:
                raise ProviderError("INVALID_THINKING_BUDGET", False)
            body["thinking"] = {"type": "enabled", "budget_tokens": budget}
        headers = {
            "x-api-key": self.key.reveal(),
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        message_stop_seen = False
        event_count = 0
        tool_args_chars = 0
        try:
            async with self._client() as client:
                async with client.stream("POST", self.url, headers=headers, json=body) as resp:
                    _raise_for_status(resp, unknown_on_5xx=True)
                    current: dict[int, str] = {}
                    async for line in resp.aiter_lines():
                        if len(line) > MAX_SSE_LINE_CHARS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        if not line.startswith("data:"):
                            continue
                        event_count += 1
                        if event_count > MAX_PROVIDER_EVENTS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        try:
                            ev = json.loads(line[5:])
                        except ValueError as exc:
                            raise ProviderError("INVALID_STREAM", False) from exc
                        t = ev.get("type")
                        if t == "error":
                            err = ev.get("error") or {}
                            err_type = str(err.get("type") or "")
                            if err_type in ("overloaded_error", "rate_limit_error"):
                                raise ProviderError("RATE_LIMITED", True)
                            raise ProviderError("PROVIDER_ERROR", False)
                        if t == "content_block_start" and ev["content_block"]["type"] == "tool_use":
                            current[ev["index"]] = ev["content_block"]["id"]
                            yield ProviderEvent(
                                "tool_start", tool_id=ev["content_block"]["id"], tool_name=ev["content_block"]["name"]
                            )
                        elif t == "content_block_delta":
                            d = ev["delta"]
                            if d["type"] == "text_delta":
                                yield ProviderEvent("text", text=d["text"])
                            elif d["type"] == "thinking_delta":
                                yield ProviderEvent("reasoning", text=d.get("thinking", ""))
                            elif d["type"] == "input_json_delta":
                                part = d["partial_json"]
                                tool_args_chars += len(part)
                                if tool_args_chars > MAX_TOOL_ARGS_CHARS:
                                    raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                                yield ProviderEvent("tool_args", tool_id=current[ev["index"]], text=part)
                        elif t == "content_block_stop" and ev["index"] in current:
                            yield ProviderEvent("tool_end", tool_id=current.pop(ev["index"]))
                        elif t == "message_delta" and "usage" in ev:
                            u = ev["usage"]
                            u_out: dict[str, int] = {"output_tokens": int(u.get("output_tokens", 0))}
                            yield ProviderEvent("usage", usage=u_out)
                        elif t == "message_start":
                            u = ev["message"].get("usage", {})
                            u_in: dict[str, int] = {"input_tokens": int(u.get("input_tokens", 0))}
                            if isinstance(u.get("cache_read_input_tokens"), int):
                                u_in["cached_input_tokens"] = u["cache_read_input_tokens"]
                            yield ProviderEvent("usage", usage=u_in)
                        elif t == "message_stop":
                            message_stop_seen = True
                            yield ProviderEvent("stop")
        except httpx.TransportError as exc:
            # Once request bytes may have left the Gateway, transport loss is
            # UNKNOWN. Never feed it to the ordinary transient retry path.
            raise ProviderError("OUTCOME_UNKNOWN", False) from exc
        if not message_stop_seen:
            raise ProviderError("INCOMPLETE_STREAM", False)


_HTTP_POOL_LIMITS = httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=60.0)


def _egress_http_client(
    proxy_url: str | None,
    proxy_token: Secret | None,
    timeout_s: float,
    verify: bool | ssl.SSLContext,
) -> httpx.AsyncClient:
    proxy = None
    if proxy_url:
        tok = proxy_token.reveal() if proxy_token is not None else ""
        proxy = httpx.Proxy(proxy_url, headers={"Proxy-Authorization": f"Aiagent model_gateway:{tok}"})
    # Never follow HTTP redirects automatically: Sentinel pins destinations and
    # redirects could leak provider API keys to unintended hosts.
    return httpx.AsyncClient(
        proxy=proxy,
        timeout=timeout_s,
        trust_env=False,
        verify=verify,
        follow_redirects=False,
        cookies=_stateless_cookie_jar(),
        limits=_HTTP_POOL_LIMITS,
    )


_ORIG_EGRESS_HTTP_CLIENT = _egress_http_client


def _raise_for_status(resp: httpx.Response, *, unknown_on_5xx: bool) -> None:
    """Translate HTTP error/redirect status codes into ProviderError without following 3xx redirects."""
    if resp.status_code in (429, 529):
        raise ProviderError("RATE_LIMITED", True)
    if resp.status_code >= 500:
        raise ProviderError("OUTCOME_UNKNOWN" if unknown_on_5xx else "UNAVAILABLE", not unknown_on_5xx)
    if resp.status_code >= 300:
        raise ProviderError(f"HTTP_{resp.status_code}", False)


# ------------------------------------------------------------------------------------------------ OpenAI / Compatible
class OpenAIProvider(_PooledHttpClientMixin):
    """OpenAI Chat Completions & OpenAI-compatible (OpenRouter/DeepSeek/Ollama/vLLM) streaming provider."""

    URL = "https://api.openai.com/v1/chat/completions"

    def __init__(
        self,
        key: Secret | None,
        proxy: str | None,
        *,
        proxy_token: Secret | None = None,
        url: str | None = None,
        provider_name: str = "openai",
        external_recipient: bool = True,
        max_context_chars: int = 400_000,
        max_output_tokens: int = MAX_OUTPUT_TOKENS,
        timeout_s: float = 120.0,
        verify: bool | ssl.SSLContext = True,
        include_usage: bool = True,
        extra_headers: dict[str, str] | None = None,
        supports_tools: bool = True,
    ) -> None:
        self.key = key
        self.proxy = proxy
        self.proxy_token = proxy_token
        self.provider_name = provider_name
        self.external_recipient = external_recipient
        self.url = validate_provider_endpoint(url or self.URL, external_recipient=external_recipient)
        self.max_context_chars = max_context_chars
        self.max_output_tokens = max_output_tokens
        self.timeout_s = timeout_s
        self.verify = verify
        self.include_usage = include_usage
        self.extra_headers = {
            str(k): str(v)
            for k, v in (extra_headers or {}).items()
            if str(k).lower() not in ("authorization", "x-api-key", "x-goog-api-key", "proxy-authorization")
        }
        self.supports_tools = supports_tools

    def capability(self, model: str) -> Capability:
        # OpenAI reasoning models (o-series and GPT-5+) reject `max_tokens` and require `max_completion_tokens`.
        norm = model.strip().lower()
        is_reasoning = self.provider_name == "openai" and norm.startswith(("o1", "o3", "o4", "gpt-5"))
        field = "max_completion_tokens" if is_reasoning else "max_tokens"
        is_native_openai = self.provider_name == "openai"
        return Capability(
            self.supports_tools,
            True,
            self.max_context_chars,
            self.provider_name,
            self.external_recipient,
            output_limit_param=field,
            text=True,
            structured_output=is_native_openai,
            image=is_native_openai and not norm.startswith("o1-mini"),
            reasoning=is_reasoning,
            max_context_tokens=self.max_context_chars // 4,
            max_output_tokens=self.max_output_tokens,
            thinking_param="openai_reasoning_effort" if is_reasoning else None,
            verified=False,
            verification_status="STATIC_CONFIGURED",
            source="static_default",
            cost_state="UNKNOWN",
        )

    async def list_models(self) -> list[str]:
        """Safe read-only GET /v1/models via Trusted Egress proxy."""
        models_url = _derive_models_url(self.url, "/v1/models")
        headers: dict[str, str] = {**self.extra_headers}
        if self.key is not None:
            headers["authorization"] = "Bearer " + self.key.reveal()
        try:
            list_timeout = min(self.timeout_s, 10.0)
            async with self._client(timeout_s=list_timeout) as client:
                resp = await client.get(models_url, headers=headers, timeout=list_timeout)
                _raise_for_status(resp, unknown_on_5xx=False)
                data = resp.json()
        except httpx.TransportError as exc:
            raise ProviderError("UNAVAILABLE", True) from exc
        items = data.get("data") or []
        return [str(it["id"]) for it in items if isinstance(it, dict) and it.get("id")]

    @staticmethod
    def _messages(system: str, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if system:
            out.append({"role": "system", "content": system})
        for m in messages:
            if m["kind"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["kind"] == "assistant":
                msg: dict[str, Any] = {"role": "assistant", "content": m.get("content") or ""}
                tcs = m.get("tool_calls") or []
                if tcs:
                    msg["tool_calls"] = [
                        {
                            "id": t["id"],
                            "type": "function",
                            "function": {"name": t["name"], "arguments": json.dumps(t["args"])},
                        }
                        for t in tcs
                    ]
                out.append(msg)
            elif m["kind"] == "tool":
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": m["tool_call_id"],
                        "content": m["content"],
                    }
                )
        return out

    async def stream(
        self,
        model: str,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        stream: str = "main",
        max_output_tokens: int | None = None,
        thinking: dict[str, Any] | None = None,
    ) -> AsyncIterator[ProviderEvent]:
        del stream
        cap = self.capability(model)
        out_limit = min(max_output_tokens or MAX_OUTPUT_TOKENS, cap.max_output_tokens)
        body: dict[str, Any] = {
            "model": model,
            "stream": True,
            "messages": self._messages(system, messages),
        }
        if self.include_usage:
            body["stream_options"] = {"include_usage": True}
        # Bound output to the same value the budget reserves; the field is a provider capability, not a name guess.
        body[cap.output_limit_param] = out_limit
        if thinking and thinking.get("effort") and cap.thinking_param == "openai_reasoning_effort":
            body["reasoning_effort"] = str(thinking["effort"])
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]},
                }
                for t in tools
            ]
        headers = {"content-type": "application/json", **self.extra_headers}
        if self.key is not None:
            headers["authorization"] = "Bearer " + self.key.reveal()
        done_seen = False
        event_count = 0
        tool_args_chars = 0
        pending_tools: dict[int, dict[str, Any]] = {}
        open_tools: dict[int, str] = {}
        try:
            async with self._client() as client:
                async with client.stream("POST", self.url, headers=headers, json=body) as resp:
                    _raise_for_status(resp, unknown_on_5xx=True)
                    async for line in resp.aiter_lines():
                        if len(line) > MAX_SSE_LINE_CHARS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        if not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        if raw == "[DONE]":
                            done_seen = True
                            if pending_tools:
                                raise ProviderError("INVALID_STREAM", False)
                            for idx in sorted(open_tools):
                                yield ProviderEvent("tool_end", tool_id=open_tools.pop(idx))
                            yield ProviderEvent("stop")
                            continue
                        event_count += 1
                        if event_count > MAX_PROVIDER_EVENTS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        try:
                            ev = json.loads(raw)
                        except ValueError as exc:
                            raise ProviderError("INVALID_STREAM", False) from exc
                        if isinstance(ev.get("error"), dict):
                            err_code = str(ev["error"].get("code") or ev["error"].get("type") or "")
                            if err_code in ("rate_limit_exceeded", "429"):
                                raise ProviderError("RATE_LIMITED", True)
                            raise ProviderError("PROVIDER_ERROR", False)
                        usage = ev.get("usage")
                        if isinstance(usage, dict):
                            u_out: dict[str, int] = {}
                            if isinstance(usage.get("prompt_tokens"), int):
                                u_out["input_tokens"] = usage["prompt_tokens"]
                            if isinstance(usage.get("completion_tokens"), int):
                                u_out["output_tokens"] = usage["completion_tokens"]
                            pdet = usage.get("prompt_tokens_details")
                            if isinstance(pdet, dict) and isinstance(pdet.get("cached_tokens"), int):
                                u_out["cached_input_tokens"] = pdet["cached_tokens"]
                            cdet = usage.get("completion_tokens_details")
                            if isinstance(cdet, dict) and isinstance(cdet.get("reasoning_tokens"), int):
                                u_out["reasoning_tokens"] = cdet["reasoning_tokens"]
                            if u_out:
                                yield ProviderEvent("usage", usage=u_out)
                        choices = ev.get("choices") or []
                        if not choices:
                            continue
                        choice = choices[0]
                        delta = choice.get("delta") or {}
                        reasoning = delta.get("reasoning_content") or delta.get("reasoning")
                        if isinstance(reasoning, str) and reasoning:
                            yield ProviderEvent("reasoning", text=reasoning)
                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            yield ProviderEvent("text", text=content)
                        for tc in delta.get("tool_calls") or []:
                            idx = int(tc.get("index", 0))
                            fn = tc.get("function") or {}
                            if idx in open_tools:
                                args_part = fn.get("arguments")
                                if isinstance(args_part, str) and args_part:
                                    tool_args_chars += len(args_part)
                                    if tool_args_chars > MAX_TOOL_ARGS_CHARS:
                                        raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                                    yield ProviderEvent("tool_args", tool_id=open_tools[idx], text=args_part)
                                continue
                            buf = pending_tools.setdefault(
                                idx,
                                {"id": None, "name": "", "args": []},
                            )
                            if tc.get("id"):
                                buf["id"] = str(tc["id"])
                            if fn.get("name"):
                                buf["name"] = str(fn["name"])
                            args_part = fn.get("arguments")
                            if isinstance(args_part, str) and args_part:
                                tool_args_chars += len(args_part)
                                if tool_args_chars > MAX_TOOL_ARGS_CHARS:
                                    raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                                buf["args"].append(args_part)
                            if buf["name"]:
                                tid = str(buf["id"] or f"call_{uuid.uuid4().hex[:16]}")
                                open_tools[idx] = tid
                                yield ProviderEvent("tool_start", tool_id=tid, tool_name=buf["name"])
                                for buffered_arg in buf["args"]:
                                    if buffered_arg:
                                        yield ProviderEvent("tool_args", tool_id=tid, text=buffered_arg)
                                pending_tools.pop(idx, None)
                        if choice.get("finish_reason") is not None:
                            if pending_tools:
                                raise ProviderError("INVALID_STREAM", False)
                            for idx in sorted(open_tools):
                                yield ProviderEvent("tool_end", tool_id=open_tools.pop(idx))
        except httpx.TransportError as exc:
            raise ProviderError("OUTCOME_UNKNOWN", False) from exc
        if not done_seen:
            raise ProviderError("INCOMPLETE_STREAM", False)


# ------------------------------------------------------------------------------------------------ Gemini
class GeminiProvider(_PooledHttpClientMixin):
    """Google Gemini `:streamGenerateContent?alt=sse` streaming provider (header API key, never URL query)."""

    URL_TEMPLATE = "https://generativelanguage.googleapis.com/v1beta/models/{model}:streamGenerateContent?alt=sse"

    def __init__(
        self,
        key: Secret,
        proxy: str | None,
        *,
        proxy_token: Secret | None = None,
        url_template: str | None = None,
        provider_name: str = "gemini",
        external_recipient: bool = True,
        max_context_chars: int = 800_000,
        max_output_tokens: int = MAX_OUTPUT_TOKENS,
        timeout_s: float = 120.0,
        verify: bool | ssl.SSLContext = True,
    ) -> None:
        self.key = key
        self.proxy = proxy
        self.proxy_token = proxy_token
        self.provider_name = provider_name
        self.external_recipient = external_recipient
        self.url_template = validate_provider_endpoint(
            url_template or self.URL_TEMPLATE,
            external_recipient=external_recipient,
            allow_template_braces=True,
        )
        self.max_context_chars = max_context_chars
        self.max_output_tokens = max_output_tokens
        self.timeout_s = timeout_s
        self.verify = verify

    def capability(self, model: str) -> Capability:
        norm = model.strip().lower()
        supports_reasoning = "2.5" in norm or "thinking" in norm
        return Capability(
            True,
            True,
            self.max_context_chars,
            self.provider_name,
            self.external_recipient,
            output_limit_param="maxOutputTokens",
            text=True,
            structured_output=True,
            image=True,
            reasoning=supports_reasoning,
            max_context_tokens=self.max_context_chars // 4,
            max_output_tokens=self.max_output_tokens,
            thinking_param="gemini_thinking_budget" if supports_reasoning else None,
            verified=False,
            verification_status="STATIC_CONFIGURED",
            source="static_default",
            cost_state="UNKNOWN",
        )

    async def list_models(self) -> list[str]:
        """Safe read-only GET /v1beta/models via Trusted Egress proxy."""
        probe = self.url_template.replace("{model}", "placeholder")
        parts = urlsplit(probe)
        base_path = parts.path.split("/models/", 1)[0] + "/models"
        models_url = urlunsplit((parts.scheme, parts.netloc, base_path, "", ""))
        headers = {"x-goog-api-key": self.key.reveal()}
        try:
            list_timeout = min(self.timeout_s, 10.0)
            async with self._client(timeout_s=list_timeout) as client:
                resp = await client.get(models_url, headers=headers, timeout=list_timeout)
                _raise_for_status(resp, unknown_on_5xx=False)
                data = resp.json()
        except httpx.TransportError as exc:
            raise ProviderError("UNAVAILABLE", True) from exc
        items = data.get("models") or []
        out: list[str] = []
        for it in items:
            if isinstance(it, dict) and it.get("name"):
                name = str(it["name"])
                out.append(name[len("models/") :] if name.startswith("models/") else name)
        return out

    @staticmethod
    def _contents(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            if m["kind"] == "user":
                out.append({"role": "user", "parts": [{"text": m["content"]}]})
            elif m["kind"] == "assistant":
                parts: list[dict[str, Any]] = [{"text": m["content"]}] if m.get("content") else []
                for tc in m.get("tool_calls") or []:
                    parts.append({"functionCall": {"name": tc["name"], "args": tc["args"]}})
                out.append({"role": "model", "parts": parts or [{"text": ""}]})
            elif m["kind"] == "tool":
                out.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": m.get("tool_name") or "tool",
                                    "response": {"content": m["content"]},
                                }
                            }
                        ],
                    }
                )
        return out

    async def stream(
        self,
        model: str,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        stream: str = "main",
        max_output_tokens: int | None = None,
        thinking: dict[str, Any] | None = None,
    ) -> AsyncIterator[ProviderEvent]:
        del stream
        cap = self.capability(model)
        out_limit = min(max_output_tokens or MAX_OUTPUT_TOKENS, cap.max_output_tokens)
        url = self.url_template.format(model=model)
        gen_cfg: dict[str, Any] = {"maxOutputTokens": out_limit}
        if thinking and thinking.get("budget_tokens") and cap.thinking_param == "gemini_thinking_budget":
            gen_cfg["thinkingConfig"] = {"thinkingBudget": int(thinking["budget_tokens"])}
        body: dict[str, Any] = {
            "contents": self._contents(messages),
            "generationConfig": gen_cfg,
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}
                        for t in tools
                    ]
                }
            ]
        headers = {"x-goog-api-key": self.key.reveal(), "content-type": "application/json"}
        finish_seen = False
        event_count = 0
        try:
            async with self._client() as client:
                async with client.stream("POST", url, headers=headers, json=body) as resp:
                    _raise_for_status(resp, unknown_on_5xx=True)
                    async for line in resp.aiter_lines():
                        if len(line) > MAX_SSE_LINE_CHARS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        if not line.startswith("data:"):
                            continue
                        raw = line[5:].strip()
                        if raw == "[DONE]":
                            finish_seen = True
                            yield ProviderEvent("stop")
                            continue
                        event_count += 1
                        if event_count > MAX_PROVIDER_EVENTS:
                            raise ProviderError("STREAM_LIMIT_EXCEEDED", False)
                        try:
                            ev = json.loads(raw)
                        except ValueError as exc:
                            raise ProviderError("INVALID_STREAM", False) from exc
                        if isinstance(ev.get("error"), dict):
                            err_status = str(ev["error"].get("status") or "")
                            if err_status == "RESOURCE_EXHAUSTED":
                                raise ProviderError("RATE_LIMITED", True)
                            raise ProviderError("PROVIDER_ERROR", False)
                        um = ev.get("usageMetadata")
                        if isinstance(um, dict):
                            u_out: dict[str, int] = {}
                            if isinstance(um.get("promptTokenCount"), int):
                                u_out["input_tokens"] = um["promptTokenCount"]
                            if isinstance(um.get("candidatesTokenCount"), int):
                                u_out["output_tokens"] = um["candidatesTokenCount"]
                            if isinstance(um.get("cachedContentTokenCount"), int):
                                u_out["cached_input_tokens"] = um["cachedContentTokenCount"]
                            if isinstance(um.get("thoughtsTokenCount"), int):
                                u_out["reasoning_tokens"] = um["thoughtsTokenCount"]
                            if u_out:
                                yield ProviderEvent("usage", usage=u_out)
                        for cand in ev.get("candidates") or []:
                            content = cand.get("content") or {}
                            for part in content.get("parts") or []:
                                if not isinstance(part, dict):
                                    continue
                                if part.get("thought") is True and isinstance(part.get("text"), str):
                                    yield ProviderEvent("reasoning", text=part["text"])
                                elif isinstance(part.get("text"), str) and part["text"]:
                                    yield ProviderEvent("text", text=part["text"])
                                elif isinstance(part.get("functionCall"), dict):
                                    fc = part["functionCall"]
                                    tid = f"call_{uuid.uuid4().hex[:16]}"
                                    tname = str(fc.get("name") or "")
                                    if not tname:
                                        raise ProviderError("INVALID_STREAM", False)
                                    yield ProviderEvent("tool_start", tool_id=tid, tool_name=tname)
                                    yield ProviderEvent("tool_args", tool_id=tid, text=json.dumps(fc.get("args") or {}))
                                    yield ProviderEvent("tool_end", tool_id=tid)
                            if cand.get("finishReason") is not None:
                                finish_seen = True
                                yield ProviderEvent("stop")
        except httpx.TransportError as exc:
            raise ProviderError("OUTCOME_UNKNOWN", False) from exc
        if not finish_seen:
            raise ProviderError("INCOMPLETE_STREAM", False)


# ------------------------------------------------------------------------------------------------ Embeddings
_DEFAULT_SYNONYM_GROUPS: tuple[tuple[str, ...], ...] = (
    ("walk", "walking", "stroll", "hike", "hiking", "trail", "scenic", "散歩", "散策", "ハイキング"),
    ("hotel", "lodging", "inn", "accommodation", "stay", "resort", "ホテル", "宿泊", "宿"),
    ("quiet", "silent", "peaceful", "calm", "tranquil", "静か", "落ち着いた"),
    ("parking", "garage", "car", "park", "駐車場", "車"),
    ("budget", "price", "cost", "fare", "cheap", "affordable", "予算", "価格", "料金"),
    ("food", "dinner", "breakfast", "meal", "restaurant", "cuisine", "食事", "夕食", "朝食"),
    ("japan", "japanese", "nihongo", "tokyo", "kyoto", "日本語", "東京", "京都"),
)


class FakeEmbeddingProvider:
    """Deterministic zero-network embedding fixture with concept-bucket + trigram projection."""

    def __init__(
        self,
        *,
        dimensions: int = 64,
        synonym_groups: tuple[tuple[str, ...], ...] = _DEFAULT_SYNONYM_GROUPS,
        provider_name: str = "fake",
    ) -> None:
        self.dimensions = max(8, min(dimensions, 4096))
        self.provider_name = provider_name
        self._synonym_map: dict[str, int] = {}
        for idx, group in enumerate(synonym_groups):
            for term in group:
                self._synonym_map[term.casefold()] = idx

    def capability(self, model: str) -> EmbeddingCapability:
        del model
        return EmbeddingCapability(self.provider_name, False, self.dimensions, 8000)

    def embed_sync(
        self, model: str, text: str, *, purpose: str = "memory_search"
    ) -> tuple[list[float], dict[str, int]]:
        del model, purpose
        vec = [0.0] * self.dimensions
        norm_text = text.casefold()
        words = re.findall(r"[a-z0-9_]+|[\u3040-\u30ff\u4e00-\u9fff]+", norm_text)
        for word in words:
            concept_idx = self._synonym_map.get(word)
            if concept_idx is not None:
                bucket = concept_idx % self.dimensions
                vec[bucket] += 4.0
                vec[(bucket + 17) % self.dimensions] += 2.0
            else:
                digest = hashlib.sha256(f"w:{word}".encode()).digest()
                idx = int.from_bytes(digest[:4], "big") % self.dimensions
                sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                vec[idx] += sign * 1.5
        for i in range(max(0, len(norm_text) - 2)):
            tri = norm_text[i : i + 3]
            if tri.isspace():
                continue
            digest = hashlib.sha256(f"t:{tri}".encode()).digest()
            idx = int.from_bytes(digest[:4], "big") % self.dimensions
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign * 0.35
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [round(v / norm, 8) for v in vec]
        else:
            vec[0] = 1.0
        tokens = max(1, len(text) // 4 + 1)
        return vec, {"input_tokens": tokens, "output_tokens": 0}

    async def embed(
        self, model: str, text: str, *, purpose: str = "memory_search"
    ) -> tuple[list[float], dict[str, int]]:
        return self.embed_sync(model, text, purpose=purpose)


class OpenAIEmbeddingProvider:
    """OpenAI `/v1/embeddings` provider routed strictly through the Sentinel static egress proxy."""

    URL = "https://api.openai.com/v1/embeddings"

    def __init__(
        self,
        key: Secret | None,
        proxy: str | None,
        *,
        proxy_token: Secret | None = None,
        url: str | None = None,
        provider_name: str = "openai",
        external_recipient: bool = True,
        dimensions: int = 1536,
        timeout_s: float = 30.0,
        verify: bool | ssl.SSLContext = True,
    ) -> None:
        self.key = key
        self.proxy = proxy
        self.proxy_token = proxy_token
        self.provider_name = provider_name
        self.external_recipient = external_recipient
        self.url = validate_provider_endpoint(url or self.URL, external_recipient=external_recipient)
        self.dimensions = dimensions
        self.timeout_s = timeout_s
        self.verify = verify

    def capability(self, model: str) -> EmbeddingCapability:
        del model
        return EmbeddingCapability(self.provider_name, self.external_recipient, self.dimensions, 8000)

    async def embed(
        self, model: str, text: str, *, purpose: str = "memory_search"
    ) -> tuple[list[float], dict[str, int]]:
        del purpose
        body: dict[str, Any] = {"model": model, "input": text}
        if self.dimensions > 0 and model.startswith("text-embedding-3"):
            body["dimensions"] = self.dimensions
        headers = {"content-type": "application/json"}
        if self.key is not None:
            headers["authorization"] = "Bearer " + self.key.reveal()
        try:
            async with _egress_http_client(self.proxy, self.proxy_token, self.timeout_s, self.verify) as client:
                resp = await client.post(self.url, headers=headers, json=body)
                _raise_for_status(resp, unknown_on_5xx=True)
                data = resp.json()
        except httpx.TransportError as exc:
            raise ProviderError("OUTCOME_UNKNOWN", False) from exc
        items = data.get("data") or []
        if not items or not isinstance(items[0].get("embedding"), list):
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)
        vec = [float(x) for x in items[0]["embedding"]]
        usage_raw = data.get("usage") or {}
        usage = {
            "input_tokens": int(usage_raw.get("prompt_tokens") or max(1, len(text) // 4 + 1)),
            "output_tokens": 0,
        }
        return vec, usage


class GeminiEmbeddingProvider:
    """Google Gemini `:embedContent` provider (header API key, Sentinel static egress proxy only)."""

    URL_TEMPLATE = "https://generativelanguage.googleapis.com/v1beta/models/{model}:embedContent"

    def __init__(
        self,
        key: Secret,
        proxy: str | None,
        *,
        proxy_token: Secret | None = None,
        url_template: str | None = None,
        provider_name: str = "gemini",
        external_recipient: bool = True,
        dimensions: int = 768,
        timeout_s: float = 30.0,
        verify: bool | ssl.SSLContext = True,
    ) -> None:
        self.key = key
        self.proxy = proxy
        self.proxy_token = proxy_token
        self.provider_name = provider_name
        self.external_recipient = external_recipient
        self.url_template = validate_provider_endpoint(
            url_template or self.URL_TEMPLATE,
            external_recipient=external_recipient,
            allow_template_braces=True,
        )
        self.dimensions = dimensions
        self.timeout_s = timeout_s
        self.verify = verify

    def capability(self, model: str) -> EmbeddingCapability:
        del model
        return EmbeddingCapability(self.provider_name, self.external_recipient, self.dimensions, 8000)

    async def embed(
        self, model: str, text: str, *, purpose: str = "memory_search"
    ) -> tuple[list[float], dict[str, int]]:
        url = self.url_template.format(model=model)
        task_type = "RETRIEVAL_QUERY" if purpose == "memory_search" else "RETRIEVAL_DOCUMENT"
        body: dict[str, Any] = {
            "model": f"models/{model}",
            "content": {"parts": [{"text": text}]},
            "taskType": task_type,
        }
        if self.dimensions > 0:
            body["outputDimensionality"] = self.dimensions
        headers = {"x-goog-api-key": self.key.reveal(), "content-type": "application/json"}
        try:
            async with _egress_http_client(self.proxy, self.proxy_token, self.timeout_s, self.verify) as client:
                resp = await client.post(url, headers=headers, json=body)
                _raise_for_status(resp, unknown_on_5xx=True)
                data = resp.json()
        except httpx.TransportError as exc:
            raise ProviderError("OUTCOME_UNKNOWN", False) from exc
        values = ((data.get("embedding") or {}).get("values")) or []
        if not isinstance(values, list) or not values:
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)
        vec = [float(x) for x in values]
        tokens = max(1, len(text) // 4 + 1)
        return vec, {"input_tokens": tokens, "output_tokens": 0}


if TYPE_CHECKING:
    from .local_embedding import (
        LocalEmbeddingConfig as LocalEmbeddingConfig,  # noqa: PLC0414
    )
    from .local_embedding import (
        LocalEmbeddingModelSpec as LocalEmbeddingModelSpec,  # noqa: PLC0414
    )
    from .local_embedding import (
        LocalOnnxEmbeddingProvider as LocalOnnxEmbeddingProvider,  # noqa: PLC0414
    )


def __getattr__(name: str) -> Any:
    if name in ("LocalEmbeddingConfig", "LocalEmbeddingModelSpec", "LocalOnnxEmbeddingProvider"):
        from . import local_embedding

        return getattr(local_embedding, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
