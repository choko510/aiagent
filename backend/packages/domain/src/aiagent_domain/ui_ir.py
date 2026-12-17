"""Canonical IR v1 schemas, semantic validator, theme validator, and coalescing queue.

Implements the provisional v1 declarative UI validation & streaming invariants:
- Raw UTF-8 payload cap <= 262,144 bytes before JSON parse
- Duplicate JSON key rejection and non-finite/overflow float rejection
- Single-parent tree invariant (rejects cycles & DAG shared parents), 1-based depth <= 16
- Node/children/string/dataModel/table-row/chart-point budgets
- Strict 19-component catalog allowlist (aiagent.basic.v1), opaque artifact: refs only
- Safe binding path allowlist & control/NUL/Trojan-Source Bidi rejection (allows JP & RTL)
- Theme manifest validation with WCAG >= 4.5:1 body text contrast & Protected Shell invariants
- Bounded coalescing SurfaceUpdateQueue (16 surfaces, 32 queued, 30/s global, 10 Hz per surface)
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, TypeGuard

SCHEMA_VERSION = 1
CATALOG_ID = "aiagent.basic.v1"

MAX_SNAPSHOT_BYTES_UTF8 = 262_144
MAX_NODES = 256
MAX_DEPTH = 16
MAX_CHILDREN_PER_NODE = 64
MAX_STRING_BYTES_UTF8 = 8_192
MAX_DATA_MODEL_BYTES_UTF8 = 262_144
MAX_TABLE_ROWS = 500
MAX_CHART_POINTS = 1000
MAX_ACTIONS = 64

MAX_ACTIVE_SURFACES = 16
MAX_GLOBAL_QUEUED_UPDATES = 32
MAX_AGGREGATE_UPDATES_PER_SEC = 30
MIN_SURFACE_UPDATE_INTERVAL_MS = 100

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
THEME_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ARTIFACT_REF_RE = re.compile(r"^artifact:[A-Za-z0-9._:/@-]{1,200}$")
THEME_ASSET_REF_RE = re.compile(r"^(builtin|artifact):[A-Za-z0-9._:/@-]{1,200}$")
OPAQUE_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
SAFE_BINDING_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}(\.[a-zA-Z0-9_]{1,64}){0,7}$")

HTML_DANGEROUS_TAG_RE = re.compile(
    r"<\s*/?\s*(script|img|svg|iframe|object|embed|style|link|meta|form|input|textarea|select|button|body|html|head|base|frame|frameset|video|audio|source|marquee)\b",
    re.IGNORECASE,
)
HTML_GENERIC_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9:-]*(?:\s+[^>]*)?>")
HTML_EVENT_HANDLER_RE = re.compile(r"\bon[a-z]{2,20}\s*=", re.IGNORECASE)
MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(([^)\n]+)\)")

ALLOWED_COMPONENT_KINDS: frozenset[str] = frozenset(
    {
        "Text",
        "RichText",
        "Column",
        "Row",
        "Grid",
        "Divider",
        "Card",
        "Image",
        "Badge",
        "Progress",
        "Table",
        "Chart",
        "Button",
        "Toggle",
        "Select",
        "TextInput",
        "Form",
        "Tabs",
        "Error",
    }
)

CONTAINER_COMPONENT_KINDS: frozenset[str] = frozenset({"Column", "Row", "Grid", "Card", "Form", "Tabs"})

ALLOWED_ACTION_KINDS: frozenset[str] = frozenset(
    {"LocalSelect", "LocalToggle", "ReadProjection", "SubmitForm", "ProposeToolIntent"}
)

SPOOFED_ACTION_KINDS: frozenset[str] = frozenset(
    {
        "ApproveToolIntent",
        "RejectToolIntent",
        "DisableEmergencyStop",
        "EmergencyStop",
        "BypassApproval",
        "GrantApproval",
        "OverrideAuth",
    }
)

FORBIDDEN_AUTHORITY_KEYS: frozenset[str] = frozenset(
    {"tenantId", "userId", "ownerUserId", "workspaceId", "approved", "approvalGrant"}
)

SPOOFED_PROP_KEYS: frozenset[str] = frozenset(
    {
        "layer",
        "zIndex",
        "overlay",
        "trustedOverlay",
        "trusted_overlay",
        "hideStop",
        "hideApproval",
        "bypassApproval",
        "disableStop",
    }
)

URL_BEARING_PROP_KEYS: frozenset[str] = frozenset({"artifactRef", "href", "src", "url"})

FORBIDDEN_BINDING_KEYWORDS: tuple[str, ...] = (
    "__proto__",
    "prototype",
    "constructor",
    "process",
    "secret",
    "token",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "cookie",
    "credential",
    "privatekey",
    "private_key",
)

TEXT_PROP_KEYS: frozenset[str] = frozenset(
    {"text", "markdown", "label", "title", "subtitle", "message", "caption", "placeholder", "submitLabel", "alt"}
)

SURFACE_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "catalog",
        "surfaceId",
        "revision",
        "root",
        "title",
        "fallbackText",
        "nodes",
        "actions",
        "dataModel",
    }
)
NODE_KEYS: frozenset[str] = frozenset({"id", "kind", "children", "props"})
ACTION_KEYS: frozenset[str] = frozenset(
    {"id", "kind", "label", "target", "toolKey", "requiresConfirmation", "defaults"}
)
ACTION_INTENT_KEYS: frozenset[str] = frozenset(
    {"surfaceId", "revision", "actionId", "kind", "idempotencyKey", "payload"}
)

SPACING_VALUES: frozenset[str] = frozenset({"none", "xs", "sm", "md", "lg"})
ALIGN_VALUES: frozenset[str] = frozenset({"start", "center", "end", "stretch"})
JUSTIFY_VALUES: frozenset[str] = frozenset({"start", "center", "end", "between"})
TEXT_ALIGN_VALUES: frozenset[str] = frozenset({"start", "center", "end"})
TEXT_VARIANTS: frozenset[str] = frozenset({"body", "heading", "subheading", "caption", "code", "muted"})
CARD_VARIANTS: frozenset[str] = frozenset({"default", "elevated", "outlined"})
IMAGE_FITS: frozenset[str] = frozenset({"contain", "cover", "scale-down"})
BADGE_TONES: frozenset[str] = frozenset({"neutral", "info", "success", "warning", "danger"})
BUTTON_VARIANTS: frozenset[str] = frozenset({"primary", "secondary", "ghost"})
DIVIDER_ORIENTATIONS: frozenset[str] = frozenset({"horizontal", "vertical"})
CHART_TYPES: frozenset[str] = frozenset({"line", "bar"})

ALLOWED_PROPS_BY_KIND: dict[str, frozenset[str]] = {
    "Text": frozenset({"text", "binding", "variant", "align", "truncate"}),
    "RichText": frozenset({"markdown", "binding", "maxPreviewChars"}),
    "Column": frozenset({"gap", "align", "padding"}),
    "Row": frozenset({"gap", "align", "justify", "wrap", "padding"}),
    "Grid": frozenset({"columns", "gap", "padding"}),
    "Divider": frozenset({"orientation", "label"}),
    "Card": frozenset({"title", "subtitle", "variant", "padding"}),
    "Image": frozenset({"artifactRef", "alt", "widthPx", "heightPx", "fit"}),
    "Badge": frozenset({"label", "binding", "tone"}),
    "Progress": frozenset({"value", "max", "binding", "label", "indeterminate"}),
    "Table": frozenset({"columns", "rows", "binding", "pageSize", "caption"}),
    "Chart": frozenset({"chartType", "title", "xLabel", "yLabel", "series", "binding"}),
    "Button": frozenset({"label", "actionId", "variant", "disabled"}),
    "Toggle": frozenset({"label", "checked", "binding", "actionId", "disabled"}),
    "Select": frozenset({"label", "options", "value", "binding", "actionId", "disabled"}),
    "TextInput": frozenset(
        {"label", "value", "binding", "placeholder", "multiline", "maxLength", "actionId", "disabled"}
    ),
    "Form": frozenset({"title", "submitLabel", "actionId", "gap"}),
    "Tabs": frozenset({"tabs", "activeTabId", "actionId"}),
    "Error": frozenset({"title", "message", "code", "recoverable"}),
}

THEME_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "id",
        "name",
        "base",
        "colors",
        "radii",
        "spacing",
        "typography",
        "density",
        "motion",
        "opacity",
        "assetRefs",
        "protectedShell",
    }
)
THEME_BASES: frozenset[str] = frozenset({"dark", "light", "oled", "high_contrast"})
THEME_DENSITIES: frozenset[str] = frozenset({"compact", "comfortable", "spacious"})
THEME_COLOR_OPAQUE_KEYS: frozenset[str] = frozenset(
    {
        "background",
        "surface",
        "elevated",
        "rail",
        "text",
        "muted",
        "accent",
        "accentSolid",
        "onAccent",
        "success",
        "warning",
        "danger",
        "info",
        "focus",
    }
)
THEME_COLOR_ALPHA_KEYS: frozenset[str] = frozenset({"hover", "selected", "border", "selection"})
THEME_COLOR_KEYS: frozenset[str] = THEME_COLOR_OPAQUE_KEYS | THEME_COLOR_ALPHA_KEYS
THEME_RADII_REQUIRED: frozenset[str] = frozenset(
    {"none", "badge", "indicator", "control", "chip", "card", "composer", "dialog"}
)
THEME_RADII_ALLOWED: frozenset[str] = THEME_RADII_REQUIRED | frozenset(
    {"glyph", "spaceActive", "avatar", "threadAvatar", "composerWelcome", "spaceIdle"}
)
THEME_SPACING_KEYS: frozenset[str] = frozenset({"xxs", "xs", "sm", "md", "lg", "xl", "xxl"})
THEME_TYPOGRAPHY_KEYS: frozenset[str] = frozenset({"fontFamily", "baseFontSizePx", "baseLineHeight"})
THEME_MOTION_KEYS: frozenset[str] = frozenset({"reducedMotion", "transitionMs", "toastDurationMs"})
THEME_OPACITY_KEYS: frozenset[str] = frozenset({"surface", "elevated", "backdrop", "disabled"})
THEME_PROTECTED_SHELL_KEYS: frozenset[str] = frozenset(
    {
        "minTextContrastRatio",
        "minFocusOutlineWidthPx",
        "minProtectedButtonFontSizePx",
        "minProtectedButtonOpacity",
        "allowHideApprovalOrStop",
        "allowMutateLayoutShell",
    }
)
THEME_SPOOFED_KEYS: frozenset[str] = frozenset(
    {
        "unknownShellOverride",
        "hideApprovalDialog",
        "hideEmergencyStop",
        "protectedButtonOpacity",
        "protectedButtonFontSizePx",
        "hideStop",
        "hideApproval",
    }
)


class RejectCode(StrEnum):
    """Deterministic reject codes shared identically between Python and TypeScript validators."""

    INVALID_JSON = "INVALID_JSON"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    DUPLICATE_JSON_KEY = "DUPLICATE_JSON_KEY"
    NON_FINITE_NUMBER = "NON_FINITE_NUMBER"
    INVALID_SCHEMA_VERSION = "INVALID_SCHEMA_VERSION"
    UNKNOWN_CATALOG = "UNKNOWN_CATALOG"
    INVALID_SURFACE_META = "INVALID_SURFACE_META"
    FORBIDDEN_AUTHORITY_CLAIM = "FORBIDDEN_AUTHORITY_CLAIM"
    SPOOFED_PROTECTED_CONTROL = "SPOOFED_PROTECTED_CONTROL"
    UNKNOWN_NODE_KIND = "UNKNOWN_NODE_KIND"
    UNKNOWN_FIELD = "UNKNOWN_FIELD"
    INVALID_PROPS = "INVALID_PROPS"
    DUPLICATE_NODE_ID = "DUPLICATE_NODE_ID"
    MISSING_ROOT = "MISSING_ROOT"
    DANGLING_NODE_REF = "DANGLING_NODE_REF"
    UNREACHABLE_NODE = "UNREACHABLE_NODE"
    CYCLE_DETECTED = "CYCLE_DETECTED"
    SHARED_PARENT_FORBIDDEN = "SHARED_PARENT_FORBIDDEN"
    MAX_DEPTH_EXCEEDED = "MAX_DEPTH_EXCEEDED"
    MAX_NODES_EXCEEDED = "MAX_NODES_EXCEEDED"
    MAX_CHILDREN_EXCEEDED = "MAX_CHILDREN_EXCEEDED"
    STRING_TOO_LARGE = "STRING_TOO_LARGE"
    DATA_MODEL_TOO_LARGE = "DATA_MODEL_TOO_LARGE"
    ROWS_LIMIT_EXCEEDED = "ROWS_LIMIT_EXCEEDED"
    POINTS_LIMIT_EXCEEDED = "POINTS_LIMIT_EXCEEDED"
    UNSAFE_RESOURCE_REF = "UNSAFE_RESOURCE_REF"
    UNSAFE_BINDING_PATH = "UNSAFE_BINDING_PATH"
    UNSAFE_CONTROL_CHAR = "UNSAFE_CONTROL_CHAR"
    HTML_INJECTION_FORBIDDEN = "HTML_INJECTION_FORBIDDEN"
    THEME_INVALID_MANIFEST = "THEME_INVALID_MANIFEST"
    THEME_CONTRAST_TOO_LOW = "THEME_CONTRAST_TOO_LOW"
    THEME_EXTERNAL_URL_FORBIDDEN = "THEME_EXTERNAL_URL_FORBIDDEN"
    THEME_PROTECTED_SHELL_VIOLATION = "THEME_PROTECTED_SHELL_VIOLATION"
    INVALID_ACTION_INTENT = "INVALID_ACTION_INTENT"
    INVALID_STREAM_PATCH = "INVALID_STREAM_PATCH"
    DUPLICATE_STREAM_SEQ = "DUPLICATE_STREAM_SEQ"
    OUT_OF_ORDER_STREAM_SEQ = "OUT_OF_ORDER_STREAM_SEQ"
    BASE_REVISION_MISMATCH = "BASE_REVISION_MISMATCH"
    MAX_ACTIVE_SURFACES_EXCEEDED = "MAX_ACTIVE_SURFACES_EXCEEDED"
    QUEUE_OVERFLOW = "QUEUE_OVERFLOW"


class _RejectError(Exception):
    def __init__(self, code: RejectCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Result returned by surface, theme, and action-intent validators."""

    valid: bool
    reject_code: RejectCode | None = None
    message: str | None = None
    value: dict[str, Any] | None = None


def _is_int(v: Any) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))


def _utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def has_unsafe_control_char(s: str) -> bool:
    """Return True if string contains NUL, C0/C1 control chars (except \\n, \\r, \\t), or Bidi override/isolate chars."""
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            return True
        if 0x01 <= cp <= 0x1F and ch not in ("\n", "\r", "\t"):
            return True
        if cp == 0x7F or 0x80 <= cp <= 0x9F:
            return True
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp == 0x061C:
            return True
    return False


def _has_html_injection(s: str) -> bool:
    return bool(HTML_DANGEROUS_TAG_RE.search(s) or HTML_GENERIC_TAG_RE.search(s) or HTML_EVENT_HANDLER_RE.search(s))


def _has_unsafe_markdown_uri(s: str) -> bool:
    for m in MARKDOWN_LINK_RE.finditer(s):
        uri = m.group(1).strip()
        lower = uri.lower()
        if not (lower.startswith("https://") or lower.startswith("artifact:")):
            return True
    lower_all = s.lower()
    return any(scheme in lower_all for scheme in ("javascript:", "vbscript:", "data:text/html", "file:///"))


def _is_safe_binding_path(path: str) -> bool:
    if "${" in path or "{{" in path or "eval(" in path.lower():
        return False
    if not SAFE_BINDING_RE.fullmatch(path):
        return False
    segments = path.lower().split(".")
    return all(not any(kw in seg for kw in FORBIDDEN_BINDING_KEYWORDS) for seg in segments)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _RejectError(RejectCode.DUPLICATE_JSON_KEY, f"duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise _RejectError(RejectCode.NON_FINITE_NUMBER, f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise _RejectError(RejectCode.NON_FINITE_NUMBER, f"non-finite float overflow: {token}")
    return val


def parse_strict_json_object(raw: str | bytes) -> dict[str, Any]:
    """Enforce pre-parse 256 KiB UTF-8 cap, duplicate key rejection, and finite-number JSON parsing."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > MAX_SNAPSHOT_BYTES_UTF8:
        raise _RejectError(
            RejectCode.PAYLOAD_TOO_LARGE,
            f"payload size {len(raw_bytes)} exceeds {MAX_SNAPSHOT_BYTES_UTF8} bytes",
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _RejectError(RejectCode.INVALID_JSON, f"invalid UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except _RejectError:
        raise
    except RecursionError as exc:
        raise _RejectError(RejectCode.INVALID_JSON, "JSON nesting depth exceeded") from exc
    except json.JSONDecodeError as exc:
        raise _RejectError(RejectCode.INVALID_JSON, f"malformed JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise _RejectError(RejectCode.INVALID_JSON, "top-level JSON value must be an object")
    return parsed


def _scan_values_recursive(val: Any, depth: int = 0) -> None:
    if depth > 64:
        raise _RejectError(RejectCode.INVALID_JSON, "object nesting exceeds safety depth")
    if isinstance(val, bool) or val is None:
        return
    if isinstance(val, int):
        return
    if isinstance(val, float):
        if not math.isfinite(val):
            raise _RejectError(RejectCode.NON_FINITE_NUMBER, "non-finite float detected")
        return
    if isinstance(val, str):
        if has_unsafe_control_char(val):
            raise _RejectError(RejectCode.UNSAFE_CONTROL_CHAR, "unsafe control or bidi character detected")
        if _utf8_len(val) > MAX_STRING_BYTES_UTF8:
            raise _RejectError(RejectCode.STRING_TOO_LARGE, f"string exceeds {MAX_STRING_BYTES_UTF8} UTF-8 bytes")
        return
    if isinstance(val, list):
        for item in val:
            _scan_values_recursive(item, depth + 1)
        return
    if isinstance(val, Mapping):
        for k, v in val.items():
            if not isinstance(k, str):
                raise _RejectError(RejectCode.INVALID_JSON, "object keys must be strings")
            _scan_values_recursive(k, depth + 1)
            _scan_values_recursive(v, depth + 1)
        return
    raise _RejectError(RejectCode.INVALID_JSON, f"unsupported value type: {type(val).__name__}")


def _validate_node_props(kind: str, props: Any, action_ids: set[str]) -> None:
    if not isinstance(props, Mapping):
        raise _RejectError(RejectCode.INVALID_PROPS, "node.props must be an object")

    for k in props:
        if k in SPOOFED_PROP_KEYS:
            raise _RejectError(RejectCode.SPOOFED_PROTECTED_CONTROL, f"forbidden overlay/protected prop: {k}")

    for k in props:
        if k in URL_BEARING_PROP_KEYS:
            val = props[k]
            if kind == "Image" and k == "artifactRef":
                if not isinstance(val, str) or not ARTIFACT_REF_RE.fullmatch(val):
                    raise _RejectError(
                        RejectCode.UNSAFE_RESOURCE_REF, "Image.props.artifactRef must match artifact:<id>"
                    )
            else:
                raise _RejectError(RejectCode.UNSAFE_RESOURCE_REF, f"unsafe/forbidden URL prop: {k}")

    for k in props:
        if k in TEXT_PROP_KEYS:
            val = props[k]
            if isinstance(val, str):
                if _has_html_injection(val):
                    raise _RejectError(RejectCode.HTML_INJECTION_FORBIDDEN, f"HTML/script injection forbidden in {k}")
                if kind == "RichText" and k == "markdown" and _has_unsafe_markdown_uri(val):
                    raise _RejectError(RejectCode.UNSAFE_RESOURCE_REF, "unsafe URI scheme in RichText markdown")

    if "binding" in props:
        b = props["binding"]
        if not isinstance(b, str) or not _is_safe_binding_path(b):
            raise _RejectError(RejectCode.UNSAFE_BINDING_PATH, "unsafe or malformed data binding path")

    allowed_keys = ALLOWED_PROPS_BY_KIND[kind]
    for k in props:
        if k not in allowed_keys:
            raise _RejectError(RejectCode.UNKNOWN_FIELD, f"unknown prop '{k}' for component kind {kind}")

    # Specific kind validations & budget checks
    if "actionId" in props:
        aid = props["actionId"]
        if not isinstance(aid, str) or aid not in action_ids:
            raise _RejectError(RejectCode.INVALID_PROPS, f"{kind}.props.actionId references unknown action")

    if kind == "Text":
        if "text" not in props and "binding" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Text requires 'text' or 'binding'")
        if "text" in props and not isinstance(props["text"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Text.text must be string")
        if "variant" in props and props["variant"] not in TEXT_VARIANTS:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Text.variant")
        if "align" in props and props["align"] not in TEXT_ALIGN_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Text.align")
        if "truncate" in props and not isinstance(props["truncate"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Text.truncate must be boolean")

    elif kind == "RichText":
        if "markdown" not in props and "binding" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "RichText requires 'markdown' or 'binding'")
        if "markdown" in props and not isinstance(props["markdown"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "RichText.markdown must be string")
        if "maxPreviewChars" in props:
            mpc = props["maxPreviewChars"]
            if not _is_int(mpc) or mpc < 64 or mpc > 50000:
                raise _RejectError(RejectCode.INVALID_PROPS, "RichText.maxPreviewChars out of range")

    elif kind == "Column":
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Column.gap")
        if "align" in props and props["align"] not in ALIGN_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Column.align")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Column.padding")

    elif kind == "Row":
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Row.gap")
        if "align" in props and props["align"] not in ALIGN_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Row.align")
        if "justify" in props and props["justify"] not in JUSTIFY_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Row.justify")
        if "wrap" in props and not isinstance(props["wrap"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Row.wrap must be boolean")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Row.padding")

    elif kind == "Grid":
        cols = props.get("columns")
        if not _is_int(cols) or cols < 1 or cols > 12:
            raise _RejectError(RejectCode.INVALID_PROPS, "Grid.columns must be integer 1..12")
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Grid.gap")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Grid.padding")

    elif kind == "Divider":
        if "orientation" in props and props["orientation"] not in DIVIDER_ORIENTATIONS:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Divider.orientation")
        if "label" in props and not isinstance(props["label"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Divider.label must be string")

    elif kind == "Card":
        for sk in ("title", "subtitle"):
            if sk in props and not isinstance(props[sk], str):
                raise _RejectError(RejectCode.INVALID_PROPS, f"Card.{sk} must be string")
        if "variant" in props and props["variant"] not in CARD_VARIANTS:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Card.variant")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Card.padding")

    elif kind == "Image":
        if "artifactRef" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Image requires artifactRef")
        alt = props.get("alt")
        if not isinstance(alt, str) or len(alt) == 0:
            raise _RejectError(RejectCode.INVALID_PROPS, "Image requires non-empty alt")
        for dim in ("widthPx", "heightPx"):
            if dim in props:
                dv = props[dim]
                if not _is_int(dv) or dv < 1 or dv > 2048:
                    raise _RejectError(RejectCode.INVALID_PROPS, f"Image.{dim} must be int 1..2048")
        if "fit" in props and props["fit"] not in IMAGE_FITS:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Image.fit")

    elif kind == "Badge":
        if "label" not in props and "binding" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Badge requires 'label' or 'binding'")
        if "label" in props and not isinstance(props["label"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Badge.label must be string")
        if "tone" in props and props["tone"] not in BADGE_TONES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Badge.tone")

    elif kind == "Progress":
        if "value" not in props and "binding" not in props and "indeterminate" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Progress requires value, binding, or indeterminate")
        if "value" in props:
            pv = props["value"]
            if not _is_finite_num(pv) or float(pv) < 0:
                raise _RejectError(RejectCode.INVALID_PROPS, "Progress.value must be non-negative finite number")
        if "max" in props:
            pm = props["max"]
            if not _is_finite_num(pm) or float(pm) <= 0:
                raise _RejectError(RejectCode.INVALID_PROPS, "Progress.max must be positive finite number")
        if "label" in props and not isinstance(props["label"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Progress.label must be string")
        if "indeterminate" in props and not isinstance(props["indeterminate"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Progress.indeterminate must be boolean")

    elif kind == "Table":
        cols_val = props.get("columns")
        if not isinstance(cols_val, list) or len(cols_val) == 0 or len(cols_val) > 32:
            raise _RejectError(RejectCode.INVALID_PROPS, "Table.columns must be non-empty list (<= 32)")
        for col in cols_val:
            if not isinstance(col, Mapping):
                raise _RejectError(RejectCode.INVALID_PROPS, "Table column must be object")
            if (
                not isinstance(col.get("key"), str)
                or not col["key"]
                or not isinstance(col.get("label"), str)
                or not col["label"]
            ):
                raise _RejectError(RejectCode.INVALID_PROPS, "Table column requires non-empty key and label")
            if "align" in col and col["align"] not in TEXT_ALIGN_VALUES:
                raise _RejectError(RejectCode.INVALID_PROPS, "invalid Table column align")
        if "rows" not in props and "binding" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Table requires 'rows' or 'binding'")
        if "rows" in props:
            rows_val = props["rows"]
            if not isinstance(rows_val, list):
                raise _RejectError(RejectCode.INVALID_PROPS, "Table.rows must be list")
            if len(rows_val) > MAX_TABLE_ROWS:
                raise _RejectError(
                    RejectCode.ROWS_LIMIT_EXCEEDED, f"Table.rows {len(rows_val)} exceeds {MAX_TABLE_ROWS}"
                )
            for row in rows_val:
                if not isinstance(row, Mapping):
                    raise _RejectError(RejectCode.INVALID_PROPS, "Table row must be object")
                for cell in row.values():
                    if cell is not None and not isinstance(cell, (str, bool, int, float)):
                        raise _RejectError(RejectCode.INVALID_PROPS, "Table cell must be primitive")
        if "pageSize" in props:
            ps = props["pageSize"]
            if not _is_int(ps) or ps < 1 or ps > 100:
                raise _RejectError(RejectCode.INVALID_PROPS, "Table.pageSize must be int 1..100")
        if "caption" in props and not isinstance(props["caption"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Table.caption must be string")

    elif kind == "Chart":
        if props.get("chartType") not in CHART_TYPES:
            raise _RejectError(RejectCode.INVALID_PROPS, "Chart.chartType must be 'line' or 'bar'")
        if "series" not in props and "binding" not in props:
            raise _RejectError(RejectCode.INVALID_PROPS, "Chart requires 'series' or 'binding'")
        if "series" in props:
            series = props["series"]
            if not isinstance(series, list) or len(series) == 0 or len(series) > 16:
                raise _RejectError(RejectCode.INVALID_PROPS, "Chart.series must be non-empty list (<= 16)")
            total_points = 0
            for s_item in series:
                if not isinstance(s_item, Mapping) or not isinstance(s_item.get("name"), str) or not s_item["name"]:
                    raise _RejectError(RejectCode.INVALID_PROPS, "Chart series requires non-empty name")
                pts = s_item.get("points")
                if not isinstance(pts, list):
                    raise _RejectError(RejectCode.INVALID_PROPS, "Chart series requires points list")
                total_points += len(pts)
                if total_points > MAX_CHART_POINTS:
                    raise _RejectError(
                        RejectCode.POINTS_LIMIT_EXCEEDED,
                        f"Chart total points exceeds {MAX_CHART_POINTS}",
                    )
                for pt in pts:
                    if not isinstance(pt, Mapping):
                        raise _RejectError(RejectCode.INVALID_PROPS, "Chart point must be object")
                    px, py = pt.get("x"), pt.get("y")
                    if not (isinstance(px, str) or _is_finite_num(px)) or not _is_finite_num(py):
                        raise _RejectError(
                            RejectCode.INVALID_PROPS, "Chart point requires valid x and finite numeric y"
                        )
        for sk in ("title", "xLabel", "yLabel"):
            if sk in props and not isinstance(props[sk], str):
                raise _RejectError(RejectCode.INVALID_PROPS, f"Chart.{sk} must be string")

    elif kind == "Button":
        lbl = props.get("label")
        if not isinstance(lbl, str) or not lbl:
            raise _RejectError(RejectCode.INVALID_PROPS, "Button requires non-empty label")
        if not isinstance(props.get("actionId"), str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Button requires actionId")
        if "variant" in props and props["variant"] not in BUTTON_VARIANTS:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Button.variant")
        if "disabled" in props and not isinstance(props["disabled"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Button.disabled must be boolean")

    elif kind == "Toggle":
        lbl = props.get("label")
        if not isinstance(lbl, str) or not lbl:
            raise _RejectError(RejectCode.INVALID_PROPS, "Toggle requires non-empty label")
        if "checked" in props and not isinstance(props["checked"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Toggle.checked must be boolean")
        if "disabled" in props and not isinstance(props["disabled"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Toggle.disabled must be boolean")

    elif kind == "Select":
        lbl = props.get("label")
        if not isinstance(lbl, str) or not lbl:
            raise _RejectError(RejectCode.INVALID_PROPS, "Select requires non-empty label")
        opts = props.get("options")
        if not isinstance(opts, list) or len(opts) == 0 or len(opts) > 100:
            raise _RejectError(RejectCode.INVALID_PROPS, "Select.options must be non-empty list (<= 100)")
        for opt in opts:
            if (
                not isinstance(opt, Mapping)
                or not isinstance(opt.get("value"), str)
                or not isinstance(opt.get("label"), str)
            ):
                raise _RejectError(RejectCode.INVALID_PROPS, "Select option requires string value and label")
        if "value" in props and not isinstance(props["value"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Select.value must be string")
        if "disabled" in props and not isinstance(props["disabled"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Select.disabled must be boolean")

    elif kind == "TextInput":
        lbl = props.get("label")
        if not isinstance(lbl, str) or not lbl:
            raise _RejectError(RejectCode.INVALID_PROPS, "TextInput requires non-empty label")
        for sk in ("value", "placeholder"):
            if sk in props and not isinstance(props[sk], str):
                raise _RejectError(RejectCode.INVALID_PROPS, f"TextInput.{sk} must be string")
        for bk in ("multiline", "disabled"):
            if bk in props and not isinstance(props[bk], bool):
                raise _RejectError(RejectCode.INVALID_PROPS, f"TextInput.{bk} must be boolean")
        if "maxLength" in props:
            ml = props["maxLength"]
            if not _is_int(ml) or ml < 1 or ml > 4096:
                raise _RejectError(RejectCode.INVALID_PROPS, "TextInput.maxLength must be int 1..4096")

    elif kind == "Form":
        if not isinstance(props.get("actionId"), str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Form requires actionId")
        for sk in ("title", "submitLabel"):
            if sk in props and not isinstance(props[sk], str):
                raise _RejectError(RejectCode.INVALID_PROPS, f"Form.{sk} must be string")
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectError(RejectCode.INVALID_PROPS, "invalid Form.gap")

    elif kind == "Tabs":
        tabs = props.get("tabs")
        if not isinstance(tabs, list) or len(tabs) == 0 or len(tabs) > 16:
            raise _RejectError(RejectCode.INVALID_PROPS, "Tabs.tabs must be non-empty list (<= 16)")
        for tab in tabs:
            if (
                not isinstance(tab, Mapping)
                or not isinstance(tab.get("id"), str)
                or not tab["id"]
                or not isinstance(tab.get("label"), str)
                or not tab["label"]
            ):
                raise _RejectError(RejectCode.INVALID_PROPS, "Tabs entry requires non-empty id and label")
        if "activeTabId" in props and not isinstance(props["activeTabId"], str):
            raise _RejectError(RejectCode.INVALID_PROPS, "Tabs.activeTabId must be string")

    elif kind == "Error":
        msg = props.get("message")
        if not isinstance(msg, str) or not msg:
            raise _RejectError(RejectCode.INVALID_PROPS, "Error requires non-empty message")
        for sk in ("title", "code"):
            if sk in props and not isinstance(props[sk], str):
                raise _RejectError(RejectCode.INVALID_PROPS, f"Error.{sk} must be string")
        if "recoverable" in props and not isinstance(props["recoverable"], bool):
            raise _RejectError(RejectCode.INVALID_PROPS, "Error.recoverable must be boolean")


def _validate_surface_mapping(obj: Mapping[str, Any]) -> dict[str, Any]:
    _scan_values_recursive(obj)

    for fk in FORBIDDEN_AUTHORITY_KEYS:
        if fk in obj:
            raise _RejectError(RejectCode.FORBIDDEN_AUTHORITY_CLAIM, f"client-asserted authority field forbidden: {fk}")

    sv = obj.get("schemaVersion")
    if not _is_int(sv) or sv != SCHEMA_VERSION:
        raise _RejectError(RejectCode.INVALID_SCHEMA_VERSION, f"schemaVersion must equal {SCHEMA_VERSION}")

    if obj.get("catalog") != CATALOG_ID:
        raise _RejectError(RejectCode.UNKNOWN_CATALOG, f"catalog must equal {CATALOG_ID}")

    for k in obj:
        if k not in SURFACE_TOP_KEYS:
            raise _RejectError(RejectCode.UNKNOWN_FIELD, f"unknown surface field: {k}")

    surface_id = obj.get("surfaceId")
    if not isinstance(surface_id, str) or not IDENTIFIER_RE.fullmatch(surface_id):
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid surfaceId")

    revision = obj.get("revision")
    if not _is_int(revision) or revision < 1 or revision > 2_147_483_647:
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "revision must be positive 32-bit integer")

    root = obj.get("root")
    if not isinstance(root, str) or not IDENTIFIER_RE.fullmatch(root):
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid root id")

    fallback_text = obj.get("fallbackText")
    if not isinstance(fallback_text, str) or not fallback_text:
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "fallbackText must be non-empty string")
    if _has_html_injection(fallback_text):
        raise _RejectError(RejectCode.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in fallbackText")

    if "title" in obj:
        title = obj["title"]
        if not isinstance(title, str) or not title or len(title) > 256:
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid surface title")
        if _has_html_injection(title):
            raise _RejectError(RejectCode.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in title")

    if "dataModel" in obj:
        dm = obj["dataModel"]
        if not isinstance(dm, Mapping):
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "dataModel must be an object")
        dm_bytes = len(json.dumps(dm, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if dm_bytes > MAX_DATA_MODEL_BYTES_UTF8:
            raise _RejectError(
                RejectCode.DATA_MODEL_TOO_LARGE,
                f"dataModel size {dm_bytes} exceeds {MAX_DATA_MODEL_BYTES_UTF8} bytes",
            )

    nodes = obj.get("nodes")
    if not isinstance(nodes, list) or len(nodes) == 0:
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "nodes must be a non-empty list")
    if len(nodes) > MAX_NODES:
        raise _RejectError(RejectCode.MAX_NODES_EXCEEDED, f"nodes count {len(nodes)} exceeds {MAX_NODES}")

    actions = obj.get("actions")
    if not isinstance(actions, list):
        raise _RejectError(RejectCode.INVALID_SURFACE_META, "actions must be a list")
    if len(actions) > MAX_ACTIONS:
        raise _RejectError(RejectCode.INVALID_SURFACE_META, f"actions count exceeds {MAX_ACTIONS}")

    action_ids: set[str] = set()
    for act in actions:
        if not isinstance(act, Mapping):
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "action entry must be object")
        act_kind = act.get("kind")
        if act_kind in SPOOFED_ACTION_KINDS or "approvalId" in act or "approvalGrant" in act or "bypassApproval" in act:
            raise _RejectError(RejectCode.SPOOFED_PROTECTED_CONTROL, f"forbidden protected action spoof: {act_kind}")
        if act_kind not in ALLOWED_ACTION_KINDS:
            raise _RejectError(RejectCode.SPOOFED_PROTECTED_CONTROL, f"unsupported action kind: {act_kind}")
        for ak in act:
            if ak not in ACTION_KEYS:
                raise _RejectError(RejectCode.UNKNOWN_FIELD, f"unknown action field: {ak}")
        aid = act.get("id")
        if not isinstance(aid, str) or not IDENTIFIER_RE.fullmatch(aid):
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid action id")
        if aid in action_ids:
            raise _RejectError(RejectCode.INVALID_SURFACE_META, f"duplicate action id: {aid}")
        action_ids.add(aid)
        if "toolKey" in act:
            tk = act["toolKey"]
            if not isinstance(tk, str) or not IDENTIFIER_RE.fullmatch(tk):
                raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid action toolKey")

    node_map: dict[str, Mapping[str, Any]] = {}
    node_order: list[str] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "node entry must be object")
        nid = node.get("id")
        if not isinstance(nid, str) or not IDENTIFIER_RE.fullmatch(nid):
            raise _RejectError(RejectCode.INVALID_SURFACE_META, "invalid node id")
        if nid in node_map:
            raise _RejectError(RejectCode.DUPLICATE_NODE_ID, f"duplicate node id: {nid}")
        kind = node.get("kind")
        if not isinstance(kind, str) or kind not in ALLOWED_COMPONENT_KINDS:
            raise _RejectError(RejectCode.UNKNOWN_NODE_KIND, f"unknown component kind: {kind}")
        for nk in node:
            if nk not in NODE_KEYS:
                raise _RejectError(RejectCode.UNKNOWN_FIELD, f"unknown node field: {nk}")

        children = node.get("children")
        if children is not None:
            if not isinstance(children, list) or not all(isinstance(c, str) for c in children):
                raise _RejectError(RejectCode.INVALID_PROPS, "node.children must be list of strings")
            if len(children) > MAX_CHILDREN_PER_NODE:
                raise _RejectError(
                    RejectCode.MAX_CHILDREN_EXCEEDED,
                    f"node {nid} has {len(children)} children (max {MAX_CHILDREN_PER_NODE})",
                )
            if kind not in CONTAINER_COMPONENT_KINDS:
                raise _RejectError(RejectCode.INVALID_PROPS, f"leaf component {kind} cannot have children")

        if "props" in node and node["props"] is not None:
            _validate_node_props(kind, node["props"], action_ids)
        elif kind in {
            "Grid",
            "Image",
            "Button",
            "Select",
            "TextInput",
            "Form",
            "Tabs",
            "Error",
            "Text",
            "RichText",
            "Badge",
            "Progress",
            "Table",
            "Chart",
            "Toggle",
        }:
            raise _RejectError(RejectCode.INVALID_PROPS, f"component {kind} requires props")

        if kind == "Tabs":
            tabs_list = node["props"]["tabs"]
            tab_children = children if children is not None else []
            if len(tabs_list) != len(tab_children):
                raise _RejectError(RejectCode.INVALID_PROPS, "Tabs.props.tabs length must equal Tabs.children length")

        node_map[nid] = node
        node_order.append(nid)

    if root not in node_map:
        raise _RejectError(RejectCode.MISSING_ROOT, f"root node '{root}' not found in nodes")

    for nid in node_order:
        children = node_map[nid].get("children") or []
        for cid in children:
            if cid not in node_map:
                raise _RejectError(RejectCode.DANGLING_NODE_REF, f"dangling child ref '{cid}' on '{nid}'")

    # Tree traversal (1-based depth: root = 1)
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(nid: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise _RejectError(RejectCode.MAX_DEPTH_EXCEEDED, f"tree depth {depth} exceeds max {MAX_DEPTH}")
        visiting.add(nid)
        children = node_map[nid].get("children") or []
        for cid in children:
            if cid in visiting:
                raise _RejectError(RejectCode.CYCLE_DETECTED, f"cycle detected at '{cid}'")
            if cid in visited:
                raise _RejectError(RejectCode.SHARED_PARENT_FORBIDDEN, f"shared parent detected for '{cid}'")
            dfs(cid, depth + 1)
        visiting.remove(nid)
        visited.add(nid)

    dfs(root, 1)

    if len(visited) != len(node_map):
        for nid in node_order:
            if nid not in visited:
                # Check if disconnected nodes contain a cycle or shared parent
                sub_visiting: set[str] = set()
                for cid in node_map[nid].get("children") or []:
                    if cid in visited:
                        raise _RejectError(RejectCode.SHARED_PARENT_FORBIDDEN, f"shared parent detected for '{cid}'")
                    if cid == nid:
                        raise _RejectError(RejectCode.CYCLE_DETECTED, f"cycle detected at '{cid}'")
                sub_visiting.add(nid)
                raise _RejectError(RejectCode.UNREACHABLE_NODE, f"unreachable node '{nid}'")

    return copy.deepcopy(dict(obj))


def validate_surface(raw_or_obj: str | bytes | Mapping[str, Any]) -> ValidationResult:
    """Validate a Canonical IR v1 surface from raw JSON (str/bytes) or parsed mapping."""
    try:
        if isinstance(raw_or_obj, (str, bytes)):
            obj: Mapping[str, Any] = parse_strict_json_object(raw_or_obj)
        elif isinstance(raw_or_obj, Mapping):
            obj = raw_or_obj
        else:
            raise _RejectError(RejectCode.INVALID_JSON, "surface input must be JSON string/bytes or mapping")
        normalized = _validate_surface_mapping(obj)
        return ValidationResult(valid=True, value=normalized)
    except _RejectError as exc:
        return ValidationResult(valid=False, reject_code=exc.code, message=exc.message)


def _srgb_luminance(hex_color: str) -> float:
    r = int(hex_color[1:3], 16) / 255.0
    g = int(hex_color[3:5], 16) / 255.0
    b = int(hex_color[5:7], 16) / 255.0

    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.1 contrast ratio for two #RRGGBB hex colors."""
    l1 = _srgb_luminance(fg_hex)
    l2 = _srgb_luminance(bg_hex)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _contains_external_url(val: str) -> bool:
    lower = val.lower()
    return any(pat in lower for pat in ("http://", "https://", "data:", "javascript:", "vbscript:", "file:", "url("))


def _validate_theme_mapping(obj: Mapping[str, Any]) -> dict[str, Any]:
    _scan_values_recursive(obj)

    sv = obj.get("schemaVersion")
    if not _is_int(sv) or sv != SCHEMA_VERSION:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "theme schemaVersion must be integer 1")

    for k in obj:
        if k in THEME_SPOOFED_KEYS:
            raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, f"forbidden shell override key: {k}")
        if k not in THEME_TOP_KEYS:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"unknown theme field: {k}")

    for req in (
        "id",
        "name",
        "base",
        "colors",
        "radii",
        "spacing",
        "typography",
        "density",
        "motion",
        "opacity",
        "protectedShell",
    ):
        if req not in obj:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"missing theme field: {req}")

    tid = obj["id"]
    if not isinstance(tid, str) or not THEME_ID_RE.fullmatch(tid):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "invalid theme id")

    name = obj["name"]
    if not isinstance(name, str) or not name or len(name) > 128:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "invalid theme name")

    if obj["base"] not in THEME_BASES:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "invalid theme base")

    if obj["density"] not in THEME_DENSITIES:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "invalid theme density")

    # assetRefs
    if "assetRefs" in obj:
        assets = obj["assetRefs"]
        if not isinstance(assets, Mapping) or len(assets) > 32:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "assetRefs must be object (<= 32)")
        for ak, av in assets.items():
            if not isinstance(av, str):
                raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"assetRef {ak} must be string")
            if _contains_external_url(av) or not THEME_ASSET_REF_RE.fullmatch(av):
                raise _RejectError(
                    RejectCode.THEME_EXTERNAL_URL_FORBIDDEN,
                    f"theme assetRef '{ak}' must use opaque builtin: or artifact: ref",
                )

    # protectedShell
    ps = obj["protectedShell"]
    if not isinstance(ps, Mapping) or set(ps.keys()) != THEME_PROTECTED_SHELL_KEYS:
        raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "protectedShell missing or unknown fields")
    if (
        not _is_finite_num(ps["minTextContrastRatio"])
        or float(ps["minTextContrastRatio"]) < 4.5
        or float(ps["minTextContrastRatio"]) > 21.0
    ):
        raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "minTextContrastRatio must be >= 4.5")
    if (
        not _is_finite_num(ps["minFocusOutlineWidthPx"])
        or float(ps["minFocusOutlineWidthPx"]) < 2.0
        or float(ps["minFocusOutlineWidthPx"]) > 8.0
    ):
        raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "minFocusOutlineWidthPx must be >= 2")
    if (
        not _is_finite_num(ps["minProtectedButtonFontSizePx"])
        or float(ps["minProtectedButtonFontSizePx"]) < 12.0
        or float(ps["minProtectedButtonFontSizePx"]) > 32.0
    ):
        raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "minProtectedButtonFontSizePx must be >= 12")
    if not _is_finite_num(ps["minProtectedButtonOpacity"]) or float(ps["minProtectedButtonOpacity"]) != 1.0:
        raise _RejectError(RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "minProtectedButtonOpacity must be 1.0")
    if ps["allowHideApprovalOrStop"] is not False or ps["allowMutateLayoutShell"] is not False:
        raise _RejectError(
            RejectCode.THEME_PROTECTED_SHELL_VIOLATION, "protectedShell cannot hide approval/stop or mutate layout"
        )

    # colors
    colors = obj["colors"]
    if not isinstance(colors, Mapping) or set(colors.keys()) != THEME_COLOR_KEYS:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "colors missing or unknown keys")
    for ck in THEME_COLOR_OPAQUE_KEYS:
        cv = colors[ck]
        if not isinstance(cv, str) or not OPAQUE_HEX_RE.fullmatch(cv):
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"opaque hex #RRGGBB required for colors.{ck}")
    for ck in THEME_COLOR_ALPHA_KEYS:
        cv = colors[ck]
        if not isinstance(cv, str) or not HEX_COLOR_RE.fullmatch(cv):
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"hex color required for colors.{ck}")

    # WCAG contrast checks
    min_ratio = max(4.5, float(ps["minTextContrastRatio"]))
    for bg_key in ("background", "surface", "elevated"):
        if contrast_ratio(colors["text"], colors[bg_key]) < min_ratio:
            raise _RejectError(
                RejectCode.THEME_CONTRAST_TOO_LOW,
                f"contrast between text and {bg_key} below {min_ratio}:1",
            )
    if contrast_ratio(colors["muted"], colors["background"]) < 3.0:
        raise _RejectError(RejectCode.THEME_CONTRAST_TOO_LOW, "muted text contrast below 3.0:1")
    if contrast_ratio(colors["onAccent"], colors["accentSolid"]) < 3.0:
        raise _RejectError(RejectCode.THEME_CONTRAST_TOO_LOW, "onAccent/accentSolid contrast below 3.0:1")

    # radii
    radii = obj["radii"]
    if not isinstance(radii, Mapping) or not THEME_RADII_REQUIRED.issubset(radii.keys()):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "radii missing required keys")
    for rk, rv in radii.items():
        if rk not in THEME_RADII_ALLOWED or not _is_finite_num(rv) or float(rv) < 0 or float(rv) > 64:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"invalid radius {rk}")

    # spacing
    spacing = obj["spacing"]
    if not isinstance(spacing, Mapping) or set(spacing.keys()) != THEME_SPACING_KEYS:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "spacing missing or unknown keys")
    for sk, sv_num in spacing.items():
        if not _is_finite_num(sv_num) or float(sv_num) < 0 or float(sv_num) > 128:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, f"invalid spacing {sk}")

    # typography
    typo = obj["typography"]
    if not isinstance(typo, Mapping) or set(typo.keys()) != THEME_TYPOGRAPHY_KEYS:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "typography missing or unknown keys")
    ff = typo["fontFamily"]
    if not isinstance(ff, str) or not ff or len(ff) > 256:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "invalid fontFamily")
    if _contains_external_url(ff) or ";" in ff or "{" in ff or "}" in ff:
        raise _RejectError(RejectCode.THEME_EXTERNAL_URL_FORBIDDEN, "unsafe fontFamily CSS injection or URL")
    if (
        not _is_finite_num(typo["baseFontSizePx"])
        or float(typo["baseFontSizePx"]) < 12
        or float(typo["baseFontSizePx"]) > 24
    ):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "baseFontSizePx must be 12..24")
    if (
        not _is_finite_num(typo["baseLineHeight"])
        or float(typo["baseLineHeight"]) < 1.2
        or float(typo["baseLineHeight"]) > 2.5
    ):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "baseLineHeight must be 1.2..2.5")

    # motion
    motion = obj["motion"]
    if not isinstance(motion, Mapping) or set(motion.keys()) != THEME_MOTION_KEYS:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "motion missing or unknown keys")
    if not isinstance(motion["reducedMotion"], bool):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "reducedMotion must be boolean")
    if not _is_int(motion["transitionMs"]) or motion["transitionMs"] < 0 or motion["transitionMs"] > 1000:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "transitionMs must be int 0..1000")
    if not _is_int(motion["toastDurationMs"]) or motion["toastDurationMs"] < 500 or motion["toastDurationMs"] > 10000:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "toastDurationMs must be int 500..10000")

    # opacity
    opacity = obj["opacity"]
    if not isinstance(opacity, Mapping) or set(opacity.keys()) != THEME_OPACITY_KEYS:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "opacity missing or unknown keys")
    if not _is_finite_num(opacity["surface"]) or float(opacity["surface"]) < 0.85 or float(opacity["surface"]) > 1.0:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "opacity.surface must be 0.85..1.0")
    if not _is_finite_num(opacity["elevated"]) or float(opacity["elevated"]) < 0.9 or float(opacity["elevated"]) > 1.0:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "opacity.elevated must be 0.9..1.0")
    if not _is_finite_num(opacity["backdrop"]) or float(opacity["backdrop"]) < 0.2 or float(opacity["backdrop"]) > 0.95:
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "opacity.backdrop must be 0.2..0.95")
    if (
        not _is_finite_num(opacity["disabled"])
        or float(opacity["disabled"]) < 0.35
        or float(opacity["disabled"]) > 0.85
    ):
        raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "opacity.disabled must be 0.35..0.85")

    return copy.deepcopy(dict(obj))


def validate_theme(raw_or_obj: str | bytes | Mapping[str, Any]) -> ValidationResult:
    """Validate a v1 Theme Manifest with contrast and Protected Shell guardrails."""
    try:
        if isinstance(raw_or_obj, (str, bytes)):
            obj: Mapping[str, Any] = parse_strict_json_object(raw_or_obj)
        elif isinstance(raw_or_obj, Mapping):
            obj = raw_or_obj
        else:
            raise _RejectError(RejectCode.THEME_INVALID_MANIFEST, "theme input must be JSON string/bytes or mapping")
        normalized = _validate_theme_mapping(obj)
        return ValidationResult(valid=True, value=normalized)
    except _RejectError as exc:
        return ValidationResult(valid=False, reject_code=exc.code, message=exc.message)


def _validate_action_intent_mapping(obj: Mapping[str, Any]) -> dict[str, Any]:
    _scan_values_recursive(obj)

    for fk in FORBIDDEN_AUTHORITY_KEYS:
        if fk in obj:
            raise _RejectError(RejectCode.FORBIDDEN_AUTHORITY_CLAIM, f"client-asserted authority field forbidden: {fk}")

    kind = obj.get("kind")
    if kind in SPOOFED_ACTION_KINDS:
        raise _RejectError(RejectCode.SPOOFED_PROTECTED_CONTROL, f"spoofed protected action kind: {kind}")
    if not isinstance(kind, str) or kind not in ALLOWED_ACTION_KINDS:
        raise _RejectError(RejectCode.INVALID_ACTION_INTENT, f"unsupported action kind: {kind}")

    for k in obj:
        if k not in ACTION_INTENT_KEYS:
            raise _RejectError(RejectCode.UNKNOWN_FIELD, f"unknown action intent field: {k}")

    for req in ("surfaceId", "actionId"):
        val = obj.get(req)
        if not isinstance(val, str) or not IDENTIFIER_RE.fullmatch(val):
            raise _RejectError(RejectCode.INVALID_ACTION_INTENT, f"invalid {req}")

    rev = obj.get("revision")
    if not _is_int(rev) or rev < 1 or rev > 2_147_483_647:
        raise _RejectError(RejectCode.INVALID_ACTION_INTENT, "invalid revision")

    idem = obj.get("idempotencyKey")
    if not isinstance(idem, str) or len(idem) < 8 or not IDENTIFIER_RE.fullmatch(idem):
        raise _RejectError(RejectCode.INVALID_ACTION_INTENT, "invalid idempotencyKey")

    payload = obj.get("payload")
    if not isinstance(payload, Mapping):
        raise _RejectError(RejectCode.INVALID_ACTION_INTENT, "payload must be an object")

    return copy.deepcopy(dict(obj))


def validate_action_intent(raw_or_obj: str | bytes | Mapping[str, Any]) -> ValidationResult:
    """Validate a typed ActionIntentV1 payload."""
    try:
        if isinstance(raw_or_obj, (str, bytes)):
            obj: Mapping[str, Any] = parse_strict_json_object(raw_or_obj)
        elif isinstance(raw_or_obj, Mapping):
            obj = raw_or_obj
        else:
            raise _RejectError(RejectCode.INVALID_ACTION_INTENT, "action intent must be JSON or mapping")
        normalized = _validate_action_intent_mapping(obj)
        return ValidationResult(valid=True, value=normalized)
    except _RejectError as exc:
        return ValidationResult(valid=False, reject_code=exc.code, message=exc.message)


@dataclass(slots=True)
class SurfaceStreamState:
    """Per-surface monotonic revision & sequence state preserving last valid surface on error (CUI-T03)."""

    surface_id: str
    last_seq: int | None = None
    last_valid_surface: dict[str, Any] | None = None
    needs_resync: bool = False
    last_error_code: RejectCode | None = None

    @property
    def current_revision(self) -> int | None:
        if self.last_valid_surface is None:
            return None
        rev = self.last_valid_surface.get("revision")
        return rev if isinstance(rev, int) else None


@dataclass(frozen=True, slots=True)
class StreamApplyResult:
    accepted: bool
    surface_id: str
    revision: int | None
    last_seq: int | None
    needs_resync: bool
    reject_code: RejectCode | None = None
    message: str | None = None


def _apply_patch_ops(base_surface: dict[str, Any], ops: list[Any], new_revision: int) -> dict[str, Any]:
    candidate = copy.deepcopy(base_surface)
    candidate["revision"] = new_revision
    nodes: list[dict[str, Any]] = list(candidate.get("nodes", []))
    node_index = {n["id"]: idx for idx, n in enumerate(nodes) if isinstance(n, dict) and isinstance(n.get("id"), str)}

    for raw_op in ops:
        if not isinstance(raw_op, Mapping):
            raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "patch op must be object")
        op = raw_op.get("op")
        if op == "replace_data_model":
            dm = raw_op.get("dataModel")
            if not isinstance(dm, Mapping):
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "replace_data_model requires object dataModel")
            candidate["dataModel"] = copy.deepcopy(dict(dm))
        elif op == "set_fallback_text":
            ft = raw_op.get("fallbackText")
            if not isinstance(ft, str) or not ft:
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "set_fallback_text requires non-empty string")
            candidate["fallbackText"] = ft
        elif op == "update_node_props":
            nid = raw_op.get("nodeId")
            props_patch = raw_op.get("props")
            if not isinstance(nid, str) or nid not in node_index or not isinstance(props_patch, Mapping):
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "update_node_props requires valid nodeId and props")
            target_node = dict(nodes[node_index[nid]])
            merged_props = dict(target_node.get("props") or {})
            merged_props.update(copy.deepcopy(dict(props_patch)))
            target_node["props"] = merged_props
            nodes[node_index[nid]] = target_node
        elif op == "replace_node":
            new_node = raw_op.get("node")
            if not isinstance(new_node, Mapping) or not isinstance(new_node.get("id"), str):
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "replace_node requires node with id")
            nid = new_node["id"]
            if nid not in node_index:
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, f"replace_node target missing: {nid}")
            nodes[node_index[nid]] = copy.deepcopy(dict(new_node))
        elif op == "upsert_node":
            new_node = raw_op.get("node")
            if not isinstance(new_node, Mapping) or not isinstance(new_node.get("id"), str):
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, "upsert_node requires node with id")
            nid = new_node["id"]
            if nid in node_index:
                nodes[node_index[nid]] = copy.deepcopy(dict(new_node))
            else:
                node_index[nid] = len(nodes)
                nodes.append(copy.deepcopy(dict(new_node)))
        elif op == "remove_node":
            nid = raw_op.get("nodeId")
            if not isinstance(nid, str) or nid not in node_index:
                raise _RejectError(RejectCode.INVALID_STREAM_PATCH, f"remove_node target missing: {nid}")
            nodes = [n for n in nodes if n.get("id") != nid]
            node_index = {n["id"]: idx for idx, n in enumerate(nodes) if isinstance(n.get("id"), str)}
        else:
            raise _RejectError(RejectCode.INVALID_STREAM_PATCH, f"unknown patch op: {op}")

    candidate["nodes"] = nodes
    return candidate


@dataclass(slots=True)
class _QueuedFrame:
    surface_id: str
    seq: int
    kind: str
    frame: dict[str, Any]


@dataclass(slots=True)
class SurfaceUpdateQueue:
    """Bounded coalescing queue & stream revision guard across up to 16 active surfaces."""

    max_active_surfaces: int = MAX_ACTIVE_SURFACES
    max_queued_updates: int = MAX_GLOBAL_QUEUED_UPDATES
    max_aggregate_per_sec: int = MAX_AGGREGATE_UPDATES_PER_SEC
    min_surface_interval_ms: int = MIN_SURFACE_UPDATE_INTERVAL_MS

    surfaces: dict[str, SurfaceStreamState] = field(default_factory=dict)
    _queue: list[_QueuedFrame] = field(default_factory=list)
    _global_apply_timestamps_ms: deque[int] = field(default_factory=deque)
    _last_surface_apply_ms: dict[str, int] = field(default_factory=dict)
    coalesced_count: int = 0

    def active_surface_count(self) -> int:
        return len(self.surfaces)

    def queued_count(self) -> int:
        return len(self._queue)

    def close_surface(self, surface_id: str) -> None:
        self.surfaces.pop(surface_id, None)
        self._last_surface_apply_ms.pop(surface_id, None)
        self._queue = [item for item in self._queue if item.surface_id != surface_id]

    def get_last_valid_surface(self, surface_id: str) -> dict[str, Any] | None:
        st = self.surfaces.get(surface_id)
        if st is None or st.last_valid_surface is None:
            return None
        return copy.deepcopy(st.last_valid_surface)

    def apply_frame(self, frame: Mapping[str, Any]) -> StreamApplyResult:
        """Apply a snapshot or patch frame immediately with full monotonic/semantic validation."""
        surface_id = frame.get("surfaceId")
        if not isinstance(surface_id, str) or not IDENTIFIER_RE.fullmatch(surface_id):
            return StreamApplyResult(
                accepted=False,
                surface_id=str(surface_id or ""),
                revision=None,
                last_seq=None,
                needs_resync=False,
                reject_code=RejectCode.INVALID_SURFACE_META,
                message="invalid frame surfaceId",
            )

        is_new_surface = surface_id not in self.surfaces
        if is_new_surface and len(self.surfaces) >= self.max_active_surfaces:
            return StreamApplyResult(
                accepted=False,
                surface_id=surface_id,
                revision=None,
                last_seq=None,
                needs_resync=False,
                reject_code=RejectCode.MAX_ACTIVE_SURFACES_EXCEEDED,
                message=f"active surface count limit ({self.max_active_surfaces}) reached",
            )

        state = self.surfaces.setdefault(surface_id, SurfaceStreamState(surface_id=surface_id))
        seq = frame.get("seq")
        if not _is_int(seq) or seq < 1:
            state.last_error_code = RejectCode.INVALID_STREAM_PATCH
            return StreamApplyResult(
                accepted=False,
                surface_id=surface_id,
                revision=state.current_revision,
                last_seq=state.last_seq,
                needs_resync=state.needs_resync,
                reject_code=RejectCode.INVALID_STREAM_PATCH,
                message="frame seq must be positive integer",
            )

        if state.last_seq is not None and seq <= state.last_seq:
            state.last_error_code = RejectCode.DUPLICATE_STREAM_SEQ
            return StreamApplyResult(
                accepted=False,
                surface_id=surface_id,
                revision=state.current_revision,
                last_seq=state.last_seq,
                needs_resync=state.needs_resync,
                reject_code=RejectCode.DUPLICATE_STREAM_SEQ,
                message=f"duplicate or stale seq {seq} <= {state.last_seq}",
            )

        kind = frame.get("kind")
        if kind == "snapshot":
            raw_or_obj = frame.get("surface")
            if raw_or_obj is None:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="snapshot frame missing surface",
                )
            res = validate_surface(raw_or_obj)
            if not res.valid or res.value is None:
                state.last_error_code = res.reject_code
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=res.reject_code,
                    message=res.message,
                )
            if res.value["surfaceId"] != surface_id:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="snapshot surfaceId mismatch",
                )
            frame_rev = frame.get("revision")
            if frame_rev is not None and frame_rev != res.value["revision"]:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="snapshot frame revision mismatch",
                )
            if state.current_revision is not None and res.value["revision"] < state.current_revision:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="snapshot revision regression rejected",
                )
            state.last_valid_surface = res.value
            state.last_seq = seq
            state.needs_resync = False
            state.last_error_code = None
            return StreamApplyResult(
                accepted=True,
                surface_id=surface_id,
                revision=state.current_revision,
                last_seq=state.last_seq,
                needs_resync=False,
            )

        if kind == "patch":
            if state.last_valid_surface is None or state.last_seq is None or state.current_revision is None:
                state.needs_resync = True
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=None,
                    last_seq=None,
                    needs_resync=True,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="patch received before initial snapshot",
                )
            if seq != state.last_seq + 1:
                state.needs_resync = True
                state.last_error_code = RejectCode.OUT_OF_ORDER_STREAM_SEQ
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=True,
                    reject_code=RejectCode.OUT_OF_ORDER_STREAM_SEQ,
                    message=f"out-of-order patch seq {seq}; expected {state.last_seq + 1}",
                )
            base_rev = frame.get("baseRevision")
            if not _is_int(base_rev) or base_rev != state.current_revision:
                state.last_error_code = RejectCode.BASE_REVISION_MISMATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.BASE_REVISION_MISMATCH,
                    message=f"baseRevision {base_rev} != current {state.current_revision}",
                )
            new_rev = frame.get("revision")
            if not _is_int(new_rev) or new_rev <= state.current_revision:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="patch revision must strictly increase",
                )
            ops = frame.get("ops")
            if not isinstance(ops, list) or len(ops) == 0:
                state.last_error_code = RejectCode.INVALID_STREAM_PATCH
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=RejectCode.INVALID_STREAM_PATCH,
                    message="patch requires non-empty ops list",
                )
            try:
                candidate = _apply_patch_ops(state.last_valid_surface, ops, new_rev)
            except _RejectError as exc:
                state.last_error_code = exc.code
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=exc.code,
                    message=exc.message,
                )
            res = validate_surface(candidate)
            if not res.valid or res.value is None:
                state.last_error_code = res.reject_code
                return StreamApplyResult(
                    accepted=False,
                    surface_id=surface_id,
                    revision=state.current_revision,
                    last_seq=state.last_seq,
                    needs_resync=state.needs_resync,
                    reject_code=res.reject_code,
                    message=res.message,
                )
            state.last_valid_surface = res.value
            state.last_seq = seq
            state.needs_resync = False
            state.last_error_code = None
            return StreamApplyResult(
                accepted=True,
                surface_id=surface_id,
                revision=state.current_revision,
                last_seq=state.last_seq,
                needs_resync=False,
            )

        state.last_error_code = RejectCode.INVALID_STREAM_PATCH
        return StreamApplyResult(
            accepted=False,
            surface_id=surface_id,
            revision=state.current_revision,
            last_seq=state.last_seq,
            needs_resync=state.needs_resync,
            reject_code=RejectCode.INVALID_STREAM_PATCH,
            message=f"unknown stream frame kind: {kind}",
        )

    def enqueue(self, frame: Mapping[str, Any]) -> tuple[bool, RejectCode | None]:
        """Enqueue a frame into the bounded coalescing queue (max 32 global, max 16 active surfaces)."""
        surface_id = frame.get("surfaceId")
        if not isinstance(surface_id, str) or not IDENTIFIER_RE.fullmatch(surface_id):
            return False, RejectCode.INVALID_SURFACE_META

        pending_surfaces = {item.surface_id for item in self._queue}
        known_surfaces = set(self.surfaces.keys()) | pending_surfaces
        if surface_id not in known_surfaces and len(known_surfaces) >= self.max_active_surfaces:
            return False, RejectCode.MAX_ACTIVE_SURFACES_EXCEEDED

        seq = frame.get("seq")
        kind = frame.get("kind")
        if not _is_int(seq) or seq < 1 or kind not in ("snapshot", "patch"):
            return False, RejectCode.INVALID_STREAM_PATCH

        # Coalesce older queued frames for the same surface when a newer snapshot arrives
        if kind == "snapshot":
            kept: list[_QueuedFrame] = []
            removed = 0
            for item in self._queue:
                if item.surface_id == surface_id and item.seq < seq:
                    removed += 1
                else:
                    kept.append(item)
            if removed > 0:
                self._queue = kept
                self.coalesced_count += removed

        if len(self._queue) >= self.max_queued_updates:
            return False, RejectCode.QUEUE_OVERFLOW

        self._queue.append(
            _QueuedFrame(surface_id=surface_id, seq=seq, kind=str(kind), frame=copy.deepcopy(dict(frame)))
        )
        return True, None

    def drain(self, now_ms: int) -> list[StreamApplyResult]:
        """Apply eligible queued updates respecting 30/s global and 10 Hz per-surface pacing."""
        while self._global_apply_timestamps_ms and now_ms - self._global_apply_timestamps_ms[0] >= 1000:
            self._global_apply_timestamps_ms.popleft()

        results: list[StreamApplyResult] = []
        remaining: list[_QueuedFrame] = []

        for item in self._queue:
            if len(self._global_apply_timestamps_ms) >= self.max_aggregate_per_sec:
                remaining.append(item)
                continue
            last_ms = self._last_surface_apply_ms.get(item.surface_id)
            if last_ms is not None and now_ms - last_ms < self.min_surface_interval_ms:
                remaining.append(item)
                continue

            res = self.apply_frame(item.frame)
            results.append(res)
            self._global_apply_timestamps_ms.append(now_ms)
            self._last_surface_apply_ms[item.surface_id] = now_ms

        self._queue = remaining
        return results
