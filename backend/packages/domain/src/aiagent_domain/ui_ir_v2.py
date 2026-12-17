"""Canonical UI IR v2 validator, iterative bounded ExprAst evaluator, v1->v2 upgrader,
and Extension Manifest v2 validator.

Enforces 1:1 parity with Rust ``client-ui-model`` v2 and ADR-044:
- Strict integer ``schemaVersion`` (``1`` or ``2``; booleans, strings, floats, and
  other integers fail closed with ``INVALID_SCHEMA_VERSION``).
- 29-component catalog ``aiagent.rich.v2`` (19 v1 components + 10 v2 components).
- Iterative (zero-recursion) bounded ``ExprAst`` validator & evaluator with
  ADR-044 limits (depth <= 4, nodes <= 16, ops <= 2048/render, string <= 8192 UTF-8
  bytes, collection <= 256 items, finite-only IEEE-754 arithmetic where div/0 or
  non-finite -> None, rejecting prototype/secret/auth/credential/token paths).
- Extension Manifest v2 validator enforcing 16 stable slots, reserved namespace
  prefixes (``protected.``, ``trusted_shell.``, ``builtin.``, ``core.``, ``host.``,
  ``system.``, ``aiagent.``), canonical 3-segment ``CapabilityContractV2`` IDs,
  strict SemVer 2.0.0, Tier 0/1 only, banning ``invoke_tool``, string ``when``,
  dynamic ``$expr``/``$ref`` on ``artifactRef``/link targets, HTML/JS/CSS/WASM/eval,
  and password/secret inputs.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, TypeGuard

from aiagent_domain.semver import SemVerError, parse_req, parse_semver
from aiagent_domain.ui_ir import (
    ALIGN_VALUES,
    ARTIFACT_REF_RE,
    BADGE_TONES,
    BUTTON_VARIANTS,
    CARD_VARIANTS,
    CHART_TYPES,
    DIVIDER_ORIENTATIONS,
    FORBIDDEN_AUTHORITY_KEYS,
    FORBIDDEN_BINDING_KEYWORDS,
    HTML_DANGEROUS_TAG_RE,
    HTML_EVENT_HANDLER_RE,
    HTML_GENERIC_TAG_RE,
    IDENTIFIER_RE,
    IMAGE_FITS,
    JUSTIFY_VALUES,
    MARKDOWN_LINK_RE,
    MAX_ACTIONS,
    MAX_CHART_POINTS,
    MAX_CHILDREN_PER_NODE,
    MAX_DATA_MODEL_BYTES_UTF8,
    MAX_DEPTH,
    MAX_NODES,
    MAX_STRING_BYTES_UTF8,
    MAX_TABLE_ROWS,
    SAFE_BINDING_RE,
    SPACING_VALUES,
    SPOOFED_ACTION_KINDS,
    SPOOFED_PROP_KEYS,
    TEXT_ALIGN_VALUES,
    TEXT_PROP_KEYS,
    TEXT_VARIANTS,
    URL_BEARING_PROP_KEYS,
    has_unsafe_control_char,
    parse_strict_json_object,
)
from aiagent_domain.ui_ir import (
    ALLOWED_ACTION_KINDS as ALLOWED_ACTION_KINDS_V1,
)
from aiagent_domain.ui_ir import (
    ALLOWED_COMPONENT_KINDS as ALLOWED_COMPONENT_KINDS_V1,
)
from aiagent_domain.ui_ir import (
    ALLOWED_PROPS_BY_KIND as ALLOWED_PROPS_BY_KIND_V1,
)
from aiagent_domain.ui_ir import (
    CATALOG_ID as CATALOG_ID_V1,
)
from aiagent_domain.ui_ir import (
    _RejectError as _RejectErrorV1,
)
from aiagent_domain.ui_ir import (
    validate_surface as validate_surface_v1,
)

# ---------------------------------------------------------------------------
# Authoritative ADR-044 Budgets & Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION_V1 = 1
SCHEMA_VERSION_V2 = 2
CATALOG_ID_V2 = "aiagent.rich.v2"
ALLOWED_CATALOGS_V2: frozenset[str] = frozenset({CATALOG_ID_V1, CATALOG_ID_V2})

MAX_EXPANDED_NODES_PER_SURFACE = 512
MAX_GLOBAL_EXPANDED_NODES = 2048
MAX_EXPR_DEPTH = 4
MAX_EXPR_NODES = 16
MAX_EXPRS_PER_SURFACE = 128
MAX_EXPR_OPS_PER_RENDER = 2048
MAX_COLLECTION_ITEMS = 256
MAX_REPEAT_NESTING = 2
MAX_REPEAT_ITEMS_PER_NODE = 64
MAX_LOCAL_STATE_BYTES_UTF8 = 65_536
MAX_SETTINGS_BYTES_UTF8 = 16_384
MAX_SETTINGS_KEYS = 32
MAX_PATCH_OPS_PER_FRAME = 64
MAX_EVENT_HOPS = 3
MAX_CHAIN_EVENTS = 16
MAX_EVENT_SUBS_PER_EXT = 16
MAX_GLOBAL_EVENT_SUBS = 128
MAX_KV_BYTES_PER_EXT = 65_536
MAX_KV_KEYS_PER_EXT = 32
MAX_KV_BYTES_PER_KEY = 16_384
SOFT_ACTIVE_EXTENSIONS_CAP = 24
HARD_ACTIVE_EXTENSIONS_CAP = 50
MAX_MANIFEST_SLOTS = 32
MAX_MANIFEST_COMMANDS = 32
MAX_MANIFEST_ROUTES = 16
MAX_MANIFEST_SETTINGS = 12

# ---------------------------------------------------------------------------
# Component Catalog (29 components = 19 v1 + 10 v2)
# ---------------------------------------------------------------------------

V2_ADDED_COMPONENT_KINDS: frozenset[str] = frozenset(
    {
        "Metric",
        "Callout",
        "KeyValue",
        "Accordion",
        "List",
        "Slider",
        "NumberInput",
        "DateTimeInput",
        "ChoiceGroup",
        "CodeBlock",
    }
)

ALLOWED_COMPONENT_KINDS_V2: frozenset[str] = ALLOWED_COMPONENT_KINDS_V1 | V2_ADDED_COMPONENT_KINDS
CONTAINER_COMPONENT_KINDS_V2: frozenset[str] = frozenset(
    {"Column", "Row", "Grid", "Card", "Form", "Tabs", "Accordion", "List"}
)
REPEATABLE_COMPONENT_KINDS_V2: frozenset[str] = frozenset({"Column", "Row", "Grid", "List"})
TWO_WAY_INPUT_KINDS_V2: frozenset[str] = frozenset(
    {"Toggle", "Select", "TextInput", "Slider", "NumberInput", "DateTimeInput", "ChoiceGroup"}
)

ALLOWED_ACTION_KINDS_V2: frozenset[str] = ALLOWED_ACTION_KINDS_V1 | frozenset({"LocalSetState"})
FORBIDDEN_ACTION_KINDS_V2: frozenset[str] = frozenset({"invoke_tool", "InvokeTool", "eval", "ExecScript", "RunWasm"})

ALLOWED_MANIFEST_COMMAND_ACTION_KINDS: frozenset[str] = ALLOWED_ACTION_KINDS_V2 | frozenset(
    {"navigate", "RunCapability"}
)

# ---------------------------------------------------------------------------
# 16 Stable Slot IDs & Reserved Prefixes
# ---------------------------------------------------------------------------

SHARED_SLOT_IDS: frozenset[str] = frozenset(
    {
        "navigation.items",
        "chat.header.actions",
        "chat.header.widgets",
        "chat.message.actions",
        "chat.message.footer",
        "composer.actions",
        "composer.shortcuts",
        "workspace.panels",
        "home.widgets",
        "settings.sections",
        "mobile.bottom_navigation",
        "app.routes",
        "command.palette",
        "notifications.items",
    }
)

EXCLUSIVE_SLOT_IDS: frozenset[str] = frozenset({"workspace.dashboard", "home.layout"})
STABLE_SLOT_IDS: frozenset[str] = SHARED_SLOT_IDS | EXCLUSIVE_SLOT_IDS

SHARED_MUTATION_VERBS: frozenset[str] = frozenset({"append", "insert", "move", "hide"})
EXCLUSIVE_MUTATION_VERBS: frozenset[str] = frozenset({"replace"})

RESERVED_NAMESPACE_PREFIXES: tuple[str, ...] = (
    "protected.",
    "trusted_shell.",
    "trusted.",
    "builtin.",
    "core.",
    "host.",
    "system.",
    "aiagent.",
)

PROTECTED_SLOT_PREFIXES: tuple[str, ...] = ("protected.", "trusted_shell.", "trusted.")

# ---------------------------------------------------------------------------
# Canonical 3-Segment CapabilityContractV2 IDs (ADR-044)
# ---------------------------------------------------------------------------

CAPABILITY_ID_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")

CANONICAL_CAPABILITY_IDS: frozenset[str] = frozenset(
    {
        "context.usage.read",
        "context.compact.run",
        "usage.summary.read",
        "chat.message.translate",
        "chat.messages.send",
        "storage.kv.get",
        "storage.kv.set",
        "agent.task.read",
        "ui.navigation.open",
        "ui.composer.insert",
        # Slot mount permissions (3-segment ui.slot.*)
        "ui.slot.navigation",
        "ui.slot.chat_header",
        "ui.slot.message_actions",
        "ui.slot.message_footer",
        "ui.slot.composer",
        "ui.slot.composer_shortcuts",
        "ui.slot.workspace_panels",
        "ui.slot.workspace_dashboard",
        "ui.slot.home_widgets",
        "ui.slot.home_layout",
        "ui.slot.settings",
        "ui.slot.mobile_nav",
        "ui.slot.routes",
        "ui.slot.command_palette",
        "ui.slot.notifications",
    }
)

# ---------------------------------------------------------------------------
# Validation Regexes & Security Sets
# ---------------------------------------------------------------------------

EXTENSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}\.[a-z0-9][a-z0-9-]{1,47}$")
JSON_POINTER_READ_RE = re.compile(r"^/(data|local|settings|context|host)(/[A-Za-z0-9_-]{1,64}){0,7}$")
JSON_POINTER_WRITE_RE = re.compile(r"^/(local|settings)(/[A-Za-z0-9_-]{1,64}){1,7}$")
ITEM_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9_-]{1,64}){0,4}$")
CODE_LANGUAGE_RE = re.compile(r"^[A-Za-z0-9_+#.-]{1,32}$")
ISO8601_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ISO8601_TIME_RE = re.compile(r"^\d{2}:\d{2}(:\d{2})?$")
ISO8601_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SURFACE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
ACTIVATION_EVENT_RE = re.compile(r"^(onSlot|onCommand|onRoute|onSection):[A-Za-z0-9._:/-]{1,128}$")

V2_FORBIDDEN_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "__proto__",
        "prototype",
        "constructor",
        "secret",
        "secrets",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "token",
        "tokens",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "cookie",
        "cookies",
        "privatekey",
        "private_key",
        "process",
        "bearer",
    }
)

CODE_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"vbscript\s*:", re.IGNORECASE),
    re.compile(r"data\s*:\s*text/html", re.IGNORECASE),
    re.compile(r"\beval\s*\(", re.IGNORECASE),
    re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE),
    re.compile(r"\bWebAssembly\b", re.IGNORECASE),
    re.compile(r"<\s*style\b", re.IGNORECASE),
    re.compile(r"\bstyle\s*=", re.IGNORECASE),
    re.compile(r"url\s*\(\s*['\"]?\s*https?://", re.IGNORECASE),
)

PASSWORD_PROP_KEYS: frozenset[str] = frozenset({"password", "isPassword", "secret", "isSecret", "masked", "sensitive"})
PASSWORD_TYPE_VALUES: frozenset[str] = frozenset({"password", "secret", "passphrase", "pin"})

DYNAMIC_REF_KEYS: frozenset[str] = frozenset({"$expr", "$ref", "$item", "$index"})

SURFACE_V2_TOP_KEYS: frozenset[str] = frozenset(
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
        "localState",
        "settingsSchema",
    }
)
NODE_V2_KEYS: frozenset[str] = frozenset({"id", "kind", "children", "props", "visible", "repeat"})
REPEAT_KEYS: frozenset[str] = frozenset({"source", "key", "maxItems"})
ACTION_V2_KEYS: frozenset[str] = frozenset(
    {"id", "kind", "label", "target", "toolKey", "requiresConfirmation", "defaults", "path", "value"}
)

DELTA_TONES: frozenset[str] = frozenset({"neutral", "positive", "negative"})
CALLOUT_TONES: frozenset[str] = frozenset({"info", "success", "warning", "danger"})
KEYVALUE_LAYOUTS: frozenset[str] = frozenset({"stacked", "inline"})
DATETIME_MODES: frozenset[str] = frozenset({"date", "time", "datetime"})
CHOICE_MODES: frozenset[str] = frozenset({"single", "multi"})
ORIENTATION_VALUES: frozenset[str] = frozenset({"vertical", "horizontal"})

ALLOWED_PROPS_BY_KIND_V2: dict[str, frozenset[str]] = {
    **{k: (v | frozenset({"bind"}) if k in TWO_WAY_INPUT_KINDS_V2 else v) for k, v in ALLOWED_PROPS_BY_KIND_V1.items()},
    "Metric": frozenset({"label", "value", "binding", "unit", "delta", "deltaTone", "caption"}),
    "Callout": frozenset({"message", "tone", "title", "dismissible"}),
    "KeyValue": frozenset({"items", "binding", "layout", "dividers"}),
    "Accordion": frozenset({"sections", "allowMultiple", "actionId"}),
    "List": frozenset({"gap", "dividers", "emptyText", "maxVisibleItems"}),
    "Slider": frozenset({"label", "min", "max", "step", "value", "bind", "binding", "actionId", "unit", "disabled"}),
    "NumberInput": frozenset(
        {"label", "value", "min", "max", "step", "unit", "bind", "binding", "actionId", "disabled"}
    ),
    "DateTimeInput": frozenset({"label", "mode", "value", "min", "max", "bind", "binding", "actionId", "disabled"}),
    "ChoiceGroup": frozenset(
        {"label", "mode", "options", "value", "values", "bind", "binding", "actionId", "orientation", "disabled"}
    ),
    "CodeBlock": frozenset({"code", "binding", "language", "copyable", "maxLines"}),
}

TEXT_PROP_KEYS_V2: frozenset[str] = TEXT_PROP_KEYS | frozenset({"unit", "delta", "emptyText", "code"})

MANIFEST_TOP_KEYS: frozenset[str] = frozenset(
    {
        "$schema",
        "schemaVersion",
        "extensionId",
        "publisher",
        "name",
        "displayName",
        "version",
        "minHostVersion",
        "tier",
        "kind",
        "platforms",
        "permissions",
        "capabilities",
        "activationEvents",
        "dependencies",
        "conflicts",
        "contributes",
        "integrity",
        "description",
    }
)
MANIFEST_CONTRIBUTES_KEYS: frozenset[str] = frozenset({"slots", "commands", "routes", "settings"})
MANIFEST_SLOT_KEYS: frozenset[str] = frozenset(
    {
        "contributionId",
        "slotId",
        "mutation",
        "anchorId",
        "position",
        "priorityGroup",
        "orderWeight",
        "when",
        "platforms",
        "title",
        "icon",
        "surfaceRef",
        "surface",
        "commandId",
    }
)
MANIFEST_COMMAND_KEYS: frozenset[str] = frozenset(
    {
        "commandId",
        "title",
        "category",
        "actionKind",
        "capabilityId",
        "target",
        "toolKey",
        "requiresConfirmation",
        "when",
        "keybinding",
    }
)
MANIFEST_ROUTE_KEYS: frozenset[str] = frozenset({"routeId", "path", "title", "surfaceRef", "surface"})
MANIFEST_SETTING_KEYS: frozenset[str] = frozenset({"sectionId", "title", "surfaceRef", "surface"})
MANIFEST_INTEGRITY_KEYS: frozenset[str] = frozenset(
    {"manifestSha256", "bundleSha256", "catalogId", "wasmAllowed", "scriptAllowed"}
)
ALLOWED_PLATFORMS: frozenset[str] = frozenset(
    {"desktop_egui", "web_wasm_dom", "android", "ios", "windows", "macos", "linux", "web"}
)
ALLOWED_MANIFEST_KINDS: frozenset[str] = frozenset({"ui-extension", "theme"})
CORE_RESERVED_ROUTES: frozenset[str] = frozenset(
    {"/", "/chat", "/space", "/console", "/settings", "/marketplace", "/studio", "/auth", "/recovery"}
)

# ---------------------------------------------------------------------------
# RejectCodeV2 (All 40 v1 codes + additive v2 codes)
# ---------------------------------------------------------------------------


class RejectCodeV2(StrEnum):
    """Deterministic v1 + v2 reject codes mirrored 1:1 with Rust client-ui-model."""

    # Preserved v1 codes (40)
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

    # Additive v2 codes
    EXPR_INVALID_AST = "EXPR_INVALID_AST"
    EXPR_DEPTH_EXCEEDED = "EXPR_DEPTH_EXCEEDED"
    EXPR_BUDGET_EXCEEDED = "EXPR_BUDGET_EXCEEDED"
    EXPR_RUNTIME_BUDGET_EXCEEDED = "EXPR_RUNTIME_BUDGET_EXCEEDED"
    REPEAT_NESTING_EXCEEDED = "REPEAT_NESTING_EXCEEDED"
    REPEAT_EXPANSION_LIMIT_EXCEEDED = "REPEAT_EXPANSION_LIMIT_EXCEEDED"
    UNSAFE_STATE_WRITE_PATH = "UNSAFE_STATE_WRITE_PATH"
    INVALID_SETTINGS_SCHEMA = "INVALID_SETTINGS_SCHEMA"
    PATCH_OPS_LIMIT_EXCEEDED = "PATCH_OPS_LIMIT_EXCEEDED"
    SLOT_UNKNOWN_ID = "SLOT_UNKNOWN_ID"
    SLOT_PROTECTED_MUTATION_FORBIDDEN = "SLOT_PROTECTED_MUTATION_FORBIDDEN"
    SLOT_MUTATION_VERB_FORBIDDEN = "SLOT_MUTATION_VERB_FORBIDDEN"
    SLOT_COMPONENT_FORBIDDEN = "SLOT_COMPONENT_FORBIDDEN"
    SLOT_ITEM_CAP_EXCEEDED = "SLOT_ITEM_CAP_EXCEEDED"
    SLOT_EXCLUSIVE_CONFLICT = "SLOT_EXCLUSIVE_CONFLICT"
    NAMESPACE_VIOLATION = "NAMESPACE_VIOLATION"
    FORBIDDEN_ACTION_KIND = "FORBIDDEN_ACTION_KIND"
    INVALID_CAPABILITY_ID = "INVALID_CAPABILITY_ID"
    INVALID_MANIFEST = "INVALID_MANIFEST"
    INVALID_SEMVER = "INVALID_SEMVER"
    FORBIDDEN_TIER = "FORBIDDEN_TIER"
    FORBIDDEN_PASSWORD_INPUT = "FORBIDDEN_PASSWORD_INPUT"  # noqa: S105
    STRING_WHEN_FORBIDDEN = "STRING_WHEN_FORBIDDEN"
    DYNAMIC_RESOURCE_REF_FORBIDDEN = "DYNAMIC_RESOURCE_REF_FORBIDDEN"
    CODE_EXECUTION_FORBIDDEN = "CODE_EXECUTION_FORBIDDEN"


class _RejectErrorV2(Exception):
    def __init__(self, code: RejectCodeV2, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class ValidationResultV2:
    """Result returned by v2 surface, expression, and manifest validators."""

    valid: bool
    reject_code: RejectCodeV2 | None = None
    message: str | None = None
    value: dict[str, Any] | None = None


@dataclass(slots=True)
class ExprEvalBudget:
    """Mutable per-render operation fuel counter (ADR-044: MAX_EXPR_OPS_PER_RENDER=2048)."""

    remaining: int = MAX_EXPR_OPS_PER_RENDER

    def consume(self, ops: int = 1) -> None:
        self.remaining -= ops
        if self.remaining < 0:
            raise _RejectErrorV2(
                RejectCodeV2.EXPR_RUNTIME_BUDGET_EXCEEDED,
                f"expression render budget exceeded ({MAX_EXPR_OPS_PER_RENDER} ops)",
            )


# ---------------------------------------------------------------------------
# Low-level Type & Security Helpers
# ---------------------------------------------------------------------------


def _is_strict_int(v: Any) -> TypeGuard[int]:
    """Strict integer check: rejects bool (since isinstance(True, int) is True in Python)."""
    return type(v) is int


def _is_finite_num(v: Any) -> TypeGuard[int | float]:
    return (type(v) is int or type(v) is float) and math.isfinite(float(v))


def _utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def _has_html_or_code_injection(s: str) -> bool:
    if HTML_DANGEROUS_TAG_RE.search(s) or HTML_GENERIC_TAG_RE.search(s) or HTML_EVENT_HANDLER_RE.search(s):
        return True
    return any(pat.search(s) for pat in CODE_INJECTION_PATTERNS)


def _has_unsafe_markdown_uri(s: str) -> bool:
    for m in MARKDOWN_LINK_RE.finditer(s):
        uri = m.group(1).strip().lower()
        if not (uri.startswith("https://") or uri.startswith("artifact:")):
            return True
    lower_all = s.lower()
    return any(scheme in lower_all for scheme in ("javascript:", "vbscript:", "data:text/html", "file:///"))


def _has_forbidden_path_segment(segments: list[str]) -> bool:
    for seg in segments:
        low = seg.lower()
        if low in V2_FORBIDDEN_PATH_SEGMENTS:
            return True
        if any(kw in low for kw in FORBIDDEN_BINDING_KEYWORDS):
            return True
    return False


def is_safe_ref_path(path: str) -> bool:
    """Validate a read path (RFC 6901 JSON Pointer or v1 dot-path) against security rules."""
    if not isinstance(path, str) or not path or _utf8_len(path) > 256:
        return False
    if ".." in path or "~" in path or "${" in path or "{{" in path or "eval(" in path.lower():
        return False
    if has_unsafe_control_char(path):
        return False

    if path.startswith("/"):
        if not JSON_POINTER_READ_RE.fullmatch(path):
            return False
        segments = [s for s in path.split("/") if s]
        return not _has_forbidden_path_segment(segments)

    if not SAFE_BINDING_RE.fullmatch(path):
        return False
    segments = path.split(".")
    return not _has_forbidden_path_segment(segments)


def is_safe_write_path(path: str) -> bool:
    """Validate a two-way bind / LocalSetState write path (only /local/... or /settings/...)."""
    if not isinstance(path, str) or not path or _utf8_len(path) > 256:
        return False
    if ".." in path or "~" in path or has_unsafe_control_char(path):
        return False
    if not JSON_POINTER_WRITE_RE.fullmatch(path):
        return False
    segments = [s for s in path.split("/") if s]
    return not _has_forbidden_path_segment(segments)


def is_safe_item_field(field: str) -> bool:
    if not isinstance(field, str) or not field or _utf8_len(field) > 128:
        return False
    if not ITEM_FIELD_RE.fullmatch(field):
        return False
    return not _has_forbidden_path_segment(field.split("."))


def _is_dynamic_wrapper(v: Any) -> bool:
    return isinstance(v, Mapping) and any(k in v for k in DYNAMIC_REF_KEYS)


def _scan_values_iterative(root_val: Any) -> None:
    """Iterative (non-recursive) scanner for control chars, string byte cap, and finite numbers."""
    stack: list[tuple[Any, int]] = [(root_val, 0)]
    while stack:
        val, depth = stack.pop()
        if depth > 64:
            raise _RejectErrorV2(RejectCodeV2.INVALID_JSON, "object nesting exceeds safety depth")
        if val is None or type(val) is bool or type(val) is int:
            continue
        if type(val) is float:
            if not math.isfinite(val):
                raise _RejectErrorV2(RejectCodeV2.NON_FINITE_NUMBER, "non-finite float detected")
            continue
        if isinstance(val, str):
            if has_unsafe_control_char(val):
                raise _RejectErrorV2(RejectCodeV2.UNSAFE_CONTROL_CHAR, "unsafe control or bidi character detected")
            if _utf8_len(val) > MAX_STRING_BYTES_UTF8:
                raise _RejectErrorV2(
                    RejectCodeV2.STRING_TOO_LARGE, f"string exceeds {MAX_STRING_BYTES_UTF8} UTF-8 bytes"
                )
            continue
        if isinstance(val, list):
            for item in val:
                stack.append((item, depth + 1))
            continue
        if isinstance(val, Mapping):
            for k, v in val.items():
                if not isinstance(k, str):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_JSON, "object keys must be strings")
                stack.append((k, depth + 1))
                stack.append((v, depth + 1))
            continue
        raise _RejectErrorV2(RejectCodeV2.INVALID_JSON, f"unsupported value type: {type(val).__name__}")


def _parse_input_object(payload: str | bytes | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(payload, (str, bytes)):
        try:
            return parse_strict_json_object(payload)
        except _RejectErrorV1 as exc:
            raise _RejectErrorV2(RejectCodeV2(exc.code.value), exc.message) from exc
    if isinstance(payload, Mapping):
        return dict(payload)
    raise _RejectErrorV2(RejectCodeV2.INVALID_JSON, "input must be JSON string, bytes, or mapping")


# ---------------------------------------------------------------------------
# Iterative Bounded ExprAst Validator & Evaluator (Zero Recursion)
# ---------------------------------------------------------------------------

EXPR_BINARY_COMPARE_OPS: frozenset[str] = frozenset({"eq", "neq", "gt", "gte", "lt", "lte"})
EXPR_VARIADIC_BOOL_OPS: frozenset[str] = frozenset({"and", "or"})
EXPR_UNARY_OPS: frozenset[str] = frozenset({"not", "exists", "isEmpty", "len", "abs", "round"})
EXPR_ARITH_VARIADIC_OPS: frozenset[str] = frozenset({"add", "mul", "min", "max"})
EXPR_ARITH_BINARY_OPS: frozenset[str] = frozenset({"sub", "div", "mod"})
EXPR_ALL_OPS: frozenset[str] = (
    EXPR_BINARY_COMPARE_OPS
    | EXPR_VARIADIC_BOOL_OPS
    | EXPR_UNARY_OPS
    | EXPR_ARITH_VARIADIC_OPS
    | EXPR_ARITH_BINARY_OPS
    | frozenset({"coalesce", "if", "concat", "formatNumber", "clamp"})
)


def _extract_expr_children(node: Mapping[str, Any]) -> tuple[str, list[Any]]:
    """Validate an operator node's shape and return (op, child_exprs)."""
    op = node.get("op")
    if not isinstance(op, str) or op not in EXPR_ALL_OPS:
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"unknown or invalid ExprAst op: {op!r}")

    if op == "if":
        allowed = {"op", "cond", "then", "else"}
        if set(node.keys()) != allowed:
            raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "'if' requires exactly op, cond, then, else")
        return op, [node["cond"], node["then"], node["else"]]

    if op == "formatNumber":
        keys = set(node.keys())
        if keys == {"op", "value", "decimals"}:
            dec = node["decimals"]
            if not _is_strict_int(dec) or dec < 0 or dec > 6:
                raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "formatNumber.decimals must be int 0..6")
            return op, [node["value"], dec]
        if keys == {"op", "args"}:
            args = node["args"]
            if not isinstance(args, list) or len(args) != 2:
                raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "formatNumber args must have length 2")
            dec = args[1]
            if not _is_strict_int(dec) or dec < 0 or dec > 6:
                raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "formatNumber decimals must be int 0..6")
            return op, list(args)
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "invalid formatNumber shape")

    if op == "clamp":
        keys = set(node.keys())
        if keys == {"op", "value", "min", "max"}:
            return op, [node["value"], node["min"], node["max"]]
        if keys == {"op", "args"}:
            args = node["args"]
            if not isinstance(args, list) or len(args) != 3:
                raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "clamp args must have length 3")
            return op, list(args)
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "invalid clamp shape")

    if op in EXPR_UNARY_OPS:
        keys = set(node.keys())
        if keys == {"op", "arg"}:
            return op, [node["arg"]]
        if keys == {"op", "args"}:
            args = node["args"]
            if not isinstance(args, list) or len(args) != 1:
                raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires exactly 1 arg")
            return op, list(args)
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires 'arg' or 1-element 'args'")

    # Remaining ops use {"op": ..., "args": [...]}
    if set(node.keys()) != {"op", "args"}:
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires exactly 'op' and 'args'")
    args = node["args"]
    if not isinstance(args, list):
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op}.args must be a list")

    if op in EXPR_BINARY_COMPARE_OPS or op in EXPR_ARITH_BINARY_OPS:
        if len(args) != 2:
            raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires exactly 2 args")
    elif op in EXPR_VARIADIC_BOOL_OPS:
        if not (1 <= len(args) <= 8):
            raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires 1..8 args")
    elif op == "coalesce" and not (2 <= len(args) <= 4):
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "coalesce requires 2..4 args")
    elif (op in EXPR_ARITH_VARIADIC_OPS or op == "concat") and not (2 <= len(args) <= 8):
        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"{op} requires 2..8 args")

    return op, list(args)


def validate_expr_ast(expr: Any, *, allow_item: bool = False) -> ValidationResultV2:
    """Validate an ExprAst iteratively (zero recursion) against ADR-044 budgets."""
    try:
        _validate_expr_ast_inner(expr, allow_item=allow_item)
        return ValidationResultV2(valid=True)
    except _RejectErrorV2 as exc:
        return ValidationResultV2(valid=False, reject_code=exc.code, message=exc.message)


def _validate_expr_ast_inner(expr: Any, *, allow_item: bool = False) -> None:
    """Internal iterative ExprAst validator; raises _RejectErrorV2 on failure."""
    # Unwrap outer {"$expr": ...} if present
    root = expr["$expr"] if isinstance(expr, Mapping) and set(expr.keys()) == {"$expr"} else expr

    stack: list[tuple[Any, int]] = [(root, 1)]
    node_count = 0

    while stack:
        cur, depth = stack.pop()
        if depth > MAX_EXPR_DEPTH:
            raise _RejectErrorV2(
                RejectCodeV2.EXPR_DEPTH_EXCEEDED,
                f"ExprAst depth {depth} exceeds MAX_EXPR_DEPTH ({MAX_EXPR_DEPTH})",
            )
        node_count += 1
        if node_count > MAX_EXPR_NODES:
            raise _RejectErrorV2(
                RejectCodeV2.EXPR_BUDGET_EXCEEDED,
                f"ExprAst node count exceeds MAX_EXPR_NODES ({MAX_EXPR_NODES})",
            )

        if cur is None or type(cur) is bool or type(cur) is int:
            continue
        if type(cur) is float:
            if not math.isfinite(cur):
                raise _RejectErrorV2(RejectCodeV2.NON_FINITE_NUMBER, "non-finite float in ExprAst")
            continue
        if isinstance(cur, str):
            if has_unsafe_control_char(cur):
                raise _RejectErrorV2(RejectCodeV2.UNSAFE_CONTROL_CHAR, "unsafe control char in ExprAst string")
            if _utf8_len(cur) > MAX_STRING_BYTES_UTF8:
                raise _RejectErrorV2(RejectCodeV2.STRING_TOO_LARGE, "ExprAst string exceeds 8192 bytes")
            continue
        if isinstance(cur, Mapping):
            keys = set(cur.keys())
            if keys == {"$ref"}:
                path = cur["$ref"]
                if not isinstance(path, str) or not is_safe_ref_path(path):
                    raise _RejectErrorV2(RejectCodeV2.UNSAFE_BINDING_PATH, f"unsafe $ref path: {path!r}")
                continue
            if keys == {"$item"}:
                if not allow_item:
                    raise _RejectErrorV2(
                        RejectCodeV2.EXPR_INVALID_AST, "$item is only permitted inside a repeat subtree"
                    )
                field = cur["$item"]
                if not isinstance(field, str) or not is_safe_item_field(field):
                    raise _RejectErrorV2(RejectCodeV2.UNSAFE_BINDING_PATH, f"unsafe $item field: {field!r}")
                continue
            if keys == {"$index"}:
                if not allow_item:
                    raise _RejectErrorV2(
                        RejectCodeV2.EXPR_INVALID_AST, "$index is only permitted inside a repeat subtree"
                    )
                if cur["$index"] is not True:
                    raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, "$index must be boolean true")
                continue
            if "op" in cur:
                _, children = _extract_expr_children(cur)
                for child in reversed(children):
                    stack.append((child, depth + 1))
                continue
            raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"invalid ExprAst object keys: {sorted(keys)}")

        raise _RejectErrorV2(RejectCodeV2.EXPR_INVALID_AST, f"unsupported ExprAst node type: {type(cur).__name__}")


def _resolve_ref_path(path: str, context: Mapping[str, Any]) -> Any:
    """Resolve a validated RFC 6901 JSON Pointer or dot-path strictly on own keys."""
    if path.startswith("/"):
        segments = [s for s in path.split("/") if s]
    else:
        segments = path.split(".")
        # v1 dot paths resolve under 'data' if present, else top-level context
        if "data" in context and isinstance(context["data"], Mapping) and segments[0] not in context:
            segments = ["data", *segments]

    cur: Any = context
    for seg in segments:
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit():
            idx = int(seg)
            if 0 <= idx < len(cur) and idx < MAX_COLLECTION_ITEMS:
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _json_equal(a: Any, b: Any) -> bool:
    """JSON equality: bool != int/float (unlike Python's True == 1)."""
    if type(a) is bool or type(b) is bool:
        return type(a) is bool and type(b) is bool and a is b
    if _is_finite_num(a) and _is_finite_num(b):
        return float(a) == float(b)
    return type(a) is type(b) and a == b


def _is_truthy(v: Any) -> bool:
    if v is None or v is False:
        return False
    if v is True:
        return True
    if _is_finite_num(v):
        return float(v) != 0.0
    if isinstance(v, (str, list, Mapping)):
        return len(v) > 0
    return False


def _to_plain_text(v: Any) -> str:
    if v is None:
        return ""
    if type(v) is bool:
        return "true" if v else "false"
    if type(v) is int:
        return str(v)
    if type(v) is float:
        if not math.isfinite(v):
            return ""
        return str(int(v)) if v.is_integer() else str(v)
    if isinstance(v, str):
        return v
    return ""


def _apply_expr_op(op: str, vals: list[Any]) -> Any:
    if op == "eq":
        return _json_equal(vals[0], vals[1])
    if op == "neq":
        return not _json_equal(vals[0], vals[1])
    if op in ("gt", "gte", "lt", "lte"):
        a, b = vals[0], vals[1]
        if not (_is_finite_num(a) and _is_finite_num(b)):
            return False
        fa, fb = float(a), float(b)
        if op == "gt":
            return fa > fb
        if op == "gte":
            return fa >= fb
        if op == "lt":
            return fa < fb
        return fa <= fb

    if op == "and":
        return all(_is_truthy(v) for v in vals)
    if op == "or":
        return any(_is_truthy(v) for v in vals)
    if op == "not":
        return not _is_truthy(vals[0])

    if op == "exists":
        return vals[0] is not None
    if op == "isEmpty":
        v = vals[0]
        if v is None:
            return True
        if isinstance(v, (str, list, Mapping)):
            return len(v) == 0
        return False
    if op == "coalesce":
        for v in vals:
            if v is not None:
                return v
        return None

    if op == "if":
        return vals[1] if _is_truthy(vals[0]) else vals[2]

    if op == "add":
        total = 0.0
        for v in vals:
            if not _is_finite_num(v):
                return None
            total += float(v)
            if not math.isfinite(total):
                return None
        return total

    if op == "sub":
        if not (_is_finite_num(vals[0]) and _is_finite_num(vals[1])):
            return None
        res = float(vals[0]) - float(vals[1])
        return res if math.isfinite(res) else None

    if op == "mul":
        prod = 1.0
        for v in vals:
            if not _is_finite_num(v):
                return None
            prod *= float(v)
            if not math.isfinite(prod):
                return None
        return prod

    if op == "div":
        if not (_is_finite_num(vals[0]) and _is_finite_num(vals[1])):
            return None
        denom = float(vals[1])
        if denom == 0.0:
            return None
        res = float(vals[0]) / denom
        return res if math.isfinite(res) else None

    if op == "mod":
        if not (_is_finite_num(vals[0]) and _is_finite_num(vals[1])):
            return None
        denom = float(vals[1])
        if denom == 0.0:
            return None
        res = math.fmod(float(vals[0]), denom)
        return res if math.isfinite(res) else None

    if op == "min":
        if not all(_is_finite_num(v) for v in vals):
            return None
        return min(float(v) for v in vals)

    if op == "max":
        if not all(_is_finite_num(v) for v in vals):
            return None
        return max(float(v) for v in vals)

    if op == "abs":
        if not _is_finite_num(vals[0]):
            return None
        res = abs(float(vals[0]))
        return res if math.isfinite(res) else None

    if op == "round":
        if not _is_finite_num(vals[0]):
            return None
        return float(round(float(vals[0])))

    if op == "concat":
        out = "".join(_to_plain_text(v) for v in vals)
        if _utf8_len(out) > MAX_STRING_BYTES_UTF8:
            # Hard-cap UTF-8 output safely on char boundary
            encoded = out.encode("utf-8")[:MAX_STRING_BYTES_UTF8]
            out = encoded.decode("utf-8", errors="ignore")
        return out

    if op == "formatNumber":
        val, dec = vals[0], vals[1]
        if not _is_finite_num(val) or not _is_strict_int(dec) or dec < 0 or dec > 6:
            return None
        return f"{float(val):.{dec}f}"

    if op == "clamp":
        val, lo, hi = vals[0], vals[1], vals[2]
        if not (_is_finite_num(val) and _is_finite_num(lo) and _is_finite_num(hi)):
            return None
        fv, flo, fhi = float(val), float(lo), float(hi)
        if flo > fhi:
            return None
        return max(flo, min(fhi, fv))

    if op == "len":
        v = vals[0]
        if isinstance(v, str):
            return len(v)
        if isinstance(v, list):
            return min(len(v), MAX_COLLECTION_ITEMS)
        return None

    return None


def eval_expr_ast(
    expr: Any,
    context: Mapping[str, Any] | None = None,
    *,
    item: Any = None,
    index: int | None = None,
    budget: ExprEvalBudget | None = None,
    allow_item: bool = False,
) -> Any:
    """Validate and iteratively evaluate an ExprAst (zero recursion, bounded fuel).

    Raises:
        ValueError: if the AST fails static validation or exceeds runtime fuel.
    """
    try:
        _validate_expr_ast_inner(expr, allow_item=allow_item or (item is not None or index is not None))
    except _RejectErrorV2 as exc:
        raise ValueError(f"{exc.code.value}: {exc.message}") from exc

    ctx = context if context is not None else {}
    eval_budget = budget if budget is not None else ExprEvalBudget()

    root = expr["$expr"] if isinstance(expr, Mapping) and set(expr.keys()) == {"$expr"} else expr

    # Explicit post-order evaluation stack:
    # ("eval", node) -> push children then ("apply", op, num_children)
    # ("apply", op, n) -> pop n values from val_stack, apply op, push result
    work_stack: list[tuple[Any, ...]] = [("eval", root)]
    val_stack: list[Any] = []

    try:
        while work_stack:
            frame = work_stack.pop()
            tag = frame[0]
            if tag == "eval":
                eval_budget.consume(1)
                cur = frame[1]
                if cur is None or type(cur) in (bool, int, float) or isinstance(cur, str):
                    val_stack.append(cur)
                elif isinstance(cur, Mapping):
                    if "$ref" in cur:
                        val_stack.append(_resolve_ref_path(cur["$ref"], ctx))
                    elif "$item" in cur:
                        val_stack.append(_resolve_ref_path(cur["$item"], item) if isinstance(item, Mapping) else None)
                    elif "$index" in cur:
                        val_stack.append(index)
                    else:
                        op, children = _extract_expr_children(cur)
                        work_stack.append(("apply", op, len(children)))
                        for child in reversed(children):
                            work_stack.append(("eval", child))
                else:
                    val_stack.append(None)
            elif tag == "apply":
                _, op, count = frame
                if count == 0:
                    args: list[Any] = []
                else:
                    args = val_stack[-count:]
                    del val_stack[-count:]
                val_stack.append(_apply_expr_op(op, args))
    except _RejectErrorV2 as exc:
        raise ValueError(f"{exc.code.value}: {exc.message}") from exc

    return val_stack[0] if val_stack else None


# ---------------------------------------------------------------------------
# UI IR v2 Surface Validator & v1 -> v2 Upgrader
# ---------------------------------------------------------------------------


def _validate_dynamic_or_typed(
    val: Any,
    *,
    allow_item: bool,
    expr_counter: list[int],
    allow_string: bool = False,
    allow_number: bool = False,
    allow_bool: bool = False,
    allowed_enum: frozenset[str] | None = None,
    prop_name: str = "prop",
) -> None:
    if _is_dynamic_wrapper(val):
        expr_counter[0] += 1
        if expr_counter[0] > MAX_EXPRS_PER_SURFACE:
            raise _RejectErrorV2(
                RejectCodeV2.EXPR_BUDGET_EXCEEDED,
                f"surface exceeds MAX_EXPRS_PER_SURFACE ({MAX_EXPRS_PER_SURFACE})",
            )
        _validate_expr_ast_inner(val, allow_item=allow_item)
        return

    if allow_bool and type(val) is bool:
        return
    if allow_number and _is_finite_num(val):
        return
    if allowed_enum is not None:
        if isinstance(val, str) and val in allowed_enum:
            return
        raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, f"invalid enum value for {prop_name}")
    if allow_string and isinstance(val, str):
        return
    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, f"invalid value type for {prop_name}")


def _validate_settings_schema(schema: Any) -> None:
    if not isinstance(schema, Mapping):
        raise _RejectErrorV2(RejectCodeV2.INVALID_SETTINGS_SCHEMA, "settingsSchema must be an object")
    encoded_len = len(json.dumps(schema, separators=(",", ":")).encode("utf-8"))
    if encoded_len > MAX_SETTINGS_BYTES_UTF8:
        raise _RejectErrorV2(
            RejectCodeV2.INVALID_SETTINGS_SCHEMA,
            f"settingsSchema exceeds {MAX_SETTINGS_BYTES_UTF8} UTF-8 bytes",
        )
    if len(schema) > MAX_SETTINGS_KEYS:
        raise _RejectErrorV2(
            RejectCodeV2.INVALID_SETTINGS_SCHEMA,
            f"settingsSchema exceeds MAX_SETTINGS_KEYS ({MAX_SETTINGS_KEYS})",
        )
    forbidden_kw = {"$ref", "pattern", "oneOf", "anyOf", "allOf", "not", "additionalProperties"}
    allowed_types = {"string", "number", "integer", "boolean", "enum"}
    for key, spec in schema.items():
        if not isinstance(key, str) or not IDENTIFIER_RE.fullmatch(key) or _has_forbidden_path_segment([key]):
            raise _RejectErrorV2(RejectCodeV2.INVALID_SETTINGS_SCHEMA, f"invalid settings key: {key!r}")
        if not isinstance(spec, Mapping):
            raise _RejectErrorV2(RejectCodeV2.INVALID_SETTINGS_SCHEMA, f"settings spec for {key} must be object")
        for fk in forbidden_kw:
            if fk in spec:
                raise _RejectErrorV2(RejectCodeV2.INVALID_SETTINGS_SCHEMA, f"forbidden settingsSchema keyword: {fk}")
        stype = spec.get("type")
        if stype not in allowed_types:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SETTINGS_SCHEMA, f"unsupported settingsSchema type: {stype!r}")


def _validate_node_props_v2(
    kind: str,
    props: Any,
    action_ids: set[str],
    *,
    allow_item: bool,
    expr_counter: list[int],
    children_count: int,
) -> None:
    if not isinstance(props, Mapping):
        raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "node.props must be an object")

    # 1. Spoofed protected controls
    for k in props:
        if k in SPOOFED_PROP_KEYS:
            raise _RejectErrorV2(RejectCodeV2.SPOOFED_PROTECTED_CONTROL, f"forbidden overlay/protected prop: {k}")

    # 2. Password / secret inputs banned in extensions
    for k, v in props.items():
        if k in PASSWORD_PROP_KEYS:
            raise _RejectErrorV2(
                RejectCodeV2.FORBIDDEN_PASSWORD_INPUT, f"password/secret input prop '{k}' is forbidden in extensions"
            )
        if k in ("type", "inputType") and isinstance(v, str) and v.lower() in PASSWORD_TYPE_VALUES:
            raise _RejectErrorV2(
                RejectCodeV2.FORBIDDEN_PASSWORD_INPUT, f"password/secret input type '{v}' is forbidden in extensions"
            )

    # 3. URL-bearing props: ban dynamic $expr/$ref and arbitrary URLs
    for k in props:
        if k in URL_BEARING_PROP_KEYS:
            val = props[k]
            if _is_dynamic_wrapper(val):
                raise _RejectErrorV2(
                    RejectCodeV2.DYNAMIC_RESOURCE_REF_FORBIDDEN,
                    f"dynamic $expr/$ref is forbidden on resource/link prop '{k}'",
                )
            if kind == "Image" and k == "artifactRef":
                if not isinstance(val, str) or not ARTIFACT_REF_RE.fullmatch(val):
                    raise _RejectErrorV2(
                        RejectCodeV2.UNSAFE_RESOURCE_REF, "Image.props.artifactRef must match artifact:<id>"
                    )
            else:
                raise _RejectErrorV2(RejectCodeV2.UNSAFE_RESOURCE_REF, f"unsafe/forbidden URL prop: {k}")

    # 4. HTML / JS / CSS / eval injection check on text props
    for k in props:
        if k in TEXT_PROP_KEYS_V2:
            val = props[k]
            if isinstance(val, str):
                if kind != "CodeBlock" and _has_html_or_code_injection(val):
                    raise _RejectErrorV2(
                        RejectCodeV2.HTML_INJECTION_FORBIDDEN, f"HTML/script/CSS injection forbidden in {k}"
                    )
                if kind == "RichText" and k == "markdown" and _has_unsafe_markdown_uri(val):
                    raise _RejectErrorV2(RejectCodeV2.UNSAFE_RESOURCE_REF, "unsafe URI scheme in RichText markdown")

    # 5. Data binding paths (v1 binding + v2 bind)
    if "binding" in props:
        b = props["binding"]
        if not isinstance(b, str) or not is_safe_ref_path(b):
            raise _RejectErrorV2(RejectCodeV2.UNSAFE_BINDING_PATH, "unsafe or malformed data binding path")

    if "bind" in props:
        bp = props["bind"]
        if not isinstance(bp, str) or not is_safe_write_path(bp):
            raise _RejectErrorV2(
                RejectCodeV2.UNSAFE_STATE_WRITE_PATH,
                "two-way 'bind' must target /local/... or /settings/...",
            )

    # 6. Unknown prop rejection
    allowed_keys = ALLOWED_PROPS_BY_KIND_V2[kind]
    for k in props:
        if k not in allowed_keys:
            raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown prop '{k}' for component kind {kind}")

    # 7. Action reference check
    if "actionId" in props:
        aid = props["actionId"]
        if not isinstance(aid, str) or aid not in action_ids:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, f"{kind}.props.actionId references unknown action")

    # 8. Common dynamic-capable `disabled` prop
    if "disabled" in props:
        _validate_dynamic_or_typed(
            props["disabled"],
            allow_item=allow_item,
            expr_counter=expr_counter,
            allow_bool=True,
            prop_name=f"{kind}.disabled",
        )

    # 9. Component-specific checks
    if kind == "Text":
        if "text" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Text requires 'text' or 'binding'")
        if "text" in props:
            _validate_dynamic_or_typed(
                props["text"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="Text.text",
            )
        if "variant" in props and props["variant"] not in TEXT_VARIANTS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Text.variant")
        if "align" in props and props["align"] not in TEXT_ALIGN_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Text.align")
        if "truncate" in props and type(props["truncate"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Text.truncate must be boolean")

    elif kind == "RichText":
        if "markdown" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "RichText requires 'markdown' or 'binding'")
        if "markdown" in props:
            _validate_dynamic_or_typed(
                props["markdown"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="RichText.markdown",
            )
        if "maxPreviewChars" in props:
            mpc = props["maxPreviewChars"]
            if not _is_strict_int(mpc) or mpc < 64 or mpc > 50000:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "RichText.maxPreviewChars out of range")

    elif kind == "Column":
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Column.gap")
        if "align" in props and props["align"] not in ALIGN_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Column.align")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Column.padding")

    elif kind == "Row":
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Row.gap")
        if "align" in props and props["align"] not in ALIGN_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Row.align")
        if "justify" in props and props["justify"] not in JUSTIFY_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Row.justify")
        if "wrap" in props and type(props["wrap"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Row.wrap must be boolean")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Row.padding")

    elif kind == "Grid":
        cols = props.get("columns")
        if not _is_strict_int(cols) or cols < 1 or cols > 12:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Grid.columns must be integer 1..12")
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Grid.gap")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Grid.padding")

    elif kind == "Divider":
        if "orientation" in props and props["orientation"] not in DIVIDER_ORIENTATIONS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Divider.orientation")
        if "label" in props and not isinstance(props["label"], str):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Divider.label must be string")

    elif kind == "Card":
        for sk in ("title", "subtitle"):
            if sk in props:
                _validate_dynamic_or_typed(
                    props[sk],
                    allow_item=allow_item,
                    expr_counter=expr_counter,
                    allow_string=True,
                    prop_name=f"Card.{sk}",
                )
        if "variant" in props and props["variant"] not in CARD_VARIANTS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Card.variant")
        if "padding" in props and props["padding"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Card.padding")

    elif kind == "Image":
        if "artifactRef" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Image requires artifactRef")
        alt = props.get("alt")
        if not isinstance(alt, str) or len(alt) == 0:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Image requires non-empty alt")
        for dim in ("widthPx", "heightPx"):
            if dim in props:
                dv = props[dim]
                if not _is_strict_int(dv) or dv < 1 or dv > 2048:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, f"Image.{dim} must be int 1..2048")
        if "fit" in props and props["fit"] not in IMAGE_FITS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Image.fit")

    elif kind == "Badge":
        if "label" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Badge requires 'label' or 'binding'")
        if "label" in props:
            _validate_dynamic_or_typed(
                props["label"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="Badge.label",
            )
        if "tone" in props:
            _validate_dynamic_or_typed(
                props["tone"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allowed_enum=BADGE_TONES,
                prop_name="Badge.tone",
            )

    elif kind == "Progress":
        if "value" not in props and "binding" not in props and "indeterminate" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Progress requires value, binding, or indeterminate")
        if "value" in props:
            pv = props["value"]
            if _is_dynamic_wrapper(pv):
                _validate_dynamic_or_typed(
                    pv, allow_item=allow_item, expr_counter=expr_counter, allow_number=True, prop_name="Progress.value"
                )
            elif not _is_finite_num(pv) or float(pv) < 0:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Progress.value must be non-negative finite number")
        if "max" in props:
            pm = props["max"]
            if _is_dynamic_wrapper(pm):
                _validate_dynamic_or_typed(
                    pm, allow_item=allow_item, expr_counter=expr_counter, allow_number=True, prop_name="Progress.max"
                )
            elif not _is_finite_num(pm) or float(pm) <= 0:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Progress.max must be positive finite number")
        if "label" in props:
            _validate_dynamic_or_typed(
                props["label"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="Progress.label",
            )
        if "indeterminate" in props and type(props["indeterminate"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Progress.indeterminate must be boolean")

    elif kind == "Table":
        cols_val = props.get("columns")
        if not isinstance(cols_val, list) or len(cols_val) == 0 or len(cols_val) > 32:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table.columns must be non-empty list (<= 32)")
        for col in cols_val:
            if (
                not isinstance(col, Mapping)
                or not isinstance(col.get("key"), str)
                or not col["key"]
                or not isinstance(col.get("label"), str)
                or not col["label"]
            ):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table column requires non-empty key and label")
            if "align" in col and col["align"] not in TEXT_ALIGN_VALUES:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Table column align")
        if "rows" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table requires 'rows' or 'binding'")
        if "rows" in props:
            rows_val = props["rows"]
            if not isinstance(rows_val, list):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table.rows must be list")
            if len(rows_val) > MAX_TABLE_ROWS:
                raise _RejectErrorV2(RejectCodeV2.ROWS_LIMIT_EXCEEDED, f"Table.rows exceeds {MAX_TABLE_ROWS}")
            for row in rows_val:
                if not isinstance(row, Mapping):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table row must be object")
        if "pageSize" in props:
            ps = props["pageSize"]
            if not _is_strict_int(ps) or ps < 1 or ps > 100:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Table.pageSize must be int 1..100")

    elif kind == "Chart":
        if props.get("chartType") not in CHART_TYPES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Chart.chartType must be 'line' or 'bar'")
        if "series" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Chart requires 'series' or 'binding'")
        if "series" in props:
            series = props["series"]
            if not isinstance(series, list) or len(series) == 0 or len(series) > 16:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Chart.series must be non-empty list (<= 16)")
            total_points = 0
            for s_item in series:
                if not isinstance(s_item, Mapping) or not isinstance(s_item.get("name"), str) or not s_item["name"]:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Chart series requires non-empty name")
                pts = s_item.get("points")
                if not isinstance(pts, list):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Chart series requires points list")
                total_points += len(pts)
                if total_points > MAX_CHART_POINTS:
                    raise _RejectErrorV2(RejectCodeV2.POINTS_LIMIT_EXCEEDED, f"Chart points exceeds {MAX_CHART_POINTS}")

    elif kind == "Button":
        if "label" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Button requires label")
        _validate_dynamic_or_typed(
            props["label"],
            allow_item=allow_item,
            expr_counter=expr_counter,
            allow_string=True,
            prop_name="Button.label",
        )
        if not isinstance(props.get("actionId"), str):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Button requires actionId")
        if "variant" in props and props["variant"] not in BUTTON_VARIANTS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Button.variant")

    elif kind == "Toggle":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Toggle requires non-empty label")
        if "checked" in props:
            _validate_dynamic_or_typed(
                props["checked"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_bool=True,
                prop_name="Toggle.checked",
            )

    elif kind == "Select":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Select requires non-empty label")
        opts = props.get("options")
        if not isinstance(opts, list) or len(opts) == 0 or len(opts) > 100:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Select.options must be non-empty list (<= 100)")
        for opt in opts:
            if (
                not isinstance(opt, Mapping)
                or not isinstance(opt.get("value"), str)
                or not isinstance(opt.get("label"), str)
            ):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Select option requires string value and label")

    elif kind == "TextInput":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "TextInput requires non-empty label")
        if "multiline" in props and type(props["multiline"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "TextInput.multiline must be boolean")
        if "maxLength" in props:
            ml = props["maxLength"]
            if not _is_strict_int(ml) or ml < 1 or ml > 4096:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "TextInput.maxLength must be int 1..4096")

    elif kind == "Form":
        if not isinstance(props.get("actionId"), str):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Form requires actionId")
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid Form.gap")

    elif kind == "Tabs":
        tabs = props.get("tabs")
        if not isinstance(tabs, list) or len(tabs) == 0 or len(tabs) > 16:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Tabs.tabs must be non-empty list (<= 16)")
        if len(tabs) != children_count:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Tabs.tabs count must match children count")

    elif kind == "Error":
        if not isinstance(props.get("message"), str) or not props["message"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Error requires non-empty message")

    # ---- 10 New UI IR v2 Components ----
    elif kind == "Metric":
        if "label" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Metric requires label")
        _validate_dynamic_or_typed(
            props["label"],
            allow_item=allow_item,
            expr_counter=expr_counter,
            allow_string=True,
            prop_name="Metric.label",
        )
        if "value" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Metric requires value or binding")
        if "value" in props:
            _validate_dynamic_or_typed(
                props["value"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                allow_number=True,
                prop_name="Metric.value",
            )
        if "deltaTone" in props:
            _validate_dynamic_or_typed(
                props["deltaTone"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allowed_enum=DELTA_TONES,
                prop_name="Metric.deltaTone",
            )
        for sk in ("unit", "delta", "caption"):
            if sk in props:
                _validate_dynamic_or_typed(
                    props[sk],
                    allow_item=allow_item,
                    expr_counter=expr_counter,
                    allow_string=True,
                    prop_name=f"Metric.{sk}",
                )

    elif kind == "Callout":
        if "message" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Callout requires message")
        _validate_dynamic_or_typed(
            props["message"],
            allow_item=allow_item,
            expr_counter=expr_counter,
            allow_string=True,
            prop_name="Callout.message",
        )
        if "tone" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Callout requires tone")
        _validate_dynamic_or_typed(
            props["tone"],
            allow_item=allow_item,
            expr_counter=expr_counter,
            allowed_enum=CALLOUT_TONES,
            prop_name="Callout.tone",
        )
        if "title" in props:
            _validate_dynamic_or_typed(
                props["title"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="Callout.title",
            )
        if "dismissible" in props and type(props["dismissible"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Callout.dismissible must be boolean")

    elif kind == "KeyValue":
        if "items" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "KeyValue requires items or binding")
        if "items" in props:
            items = props["items"]
            if not isinstance(items, list) or len(items) == 0 or len(items) > 64:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "KeyValue.items must be 1..64 items")
            for item in items:
                if not isinstance(item, Mapping) or "key" not in item or "value" not in item:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "KeyValue item requires key and value")
                if not isinstance(item["key"], str) or not item["key"]:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "KeyValue item.key must be non-empty string")
                if _has_html_or_code_injection(item["key"]):
                    raise _RejectErrorV2(
                        RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in KeyValue.key"
                    )
                if isinstance(item["value"], str) and _has_html_or_code_injection(item["value"]):
                    raise _RejectErrorV2(
                        RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in KeyValue.value"
                    )
                _validate_dynamic_or_typed(
                    item["value"],
                    allow_item=allow_item,
                    expr_counter=expr_counter,
                    allow_string=True,
                    allow_number=True,
                    prop_name="KeyValue.item.value",
                )
                if "tone" in item and item["tone"] not in BADGE_TONES:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid KeyValue item tone")
        if "layout" in props and props["layout"] not in KEYVALUE_LAYOUTS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid KeyValue.layout")
        if "dividers" in props and type(props["dividers"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "KeyValue.dividers must be boolean")

    elif kind == "Accordion":
        sections = props.get("sections")
        if not isinstance(sections, list) or len(sections) == 0 or len(sections) > 16:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Accordion.sections must be 1..16 items")
        if len(sections) != children_count:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Accordion.sections count must match children count")
        for sec in sections:
            if (
                not isinstance(sec, Mapping)
                or not isinstance(sec.get("id"), str)
                or not sec["id"]
                or not isinstance(sec.get("title"), str)
                or not sec["title"]
            ):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Accordion section requires non-empty id and title")
            if _has_html_or_code_injection(sec["title"]):
                raise _RejectErrorV2(
                    RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in Accordion.title"
                )
            if "defaultOpen" in sec and type(sec["defaultOpen"]) is not bool:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Accordion section.defaultOpen must be boolean")
        if "allowMultiple" in props and type(props["allowMultiple"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Accordion.allowMultiple must be boolean")

    elif kind == "List":
        if "gap" in props and props["gap"] not in SPACING_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid List.gap")
        if "dividers" in props and type(props["dividers"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "List.dividers must be boolean")
        if "emptyText" in props and not isinstance(props["emptyText"], str):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "List.emptyText must be string")
        if "maxVisibleItems" in props:
            mvi = props["maxVisibleItems"]
            if not _is_strict_int(mvi) or mvi < 1 or mvi > MAX_COLLECTION_ITEMS:
                raise _RejectErrorV2(
                    RejectCodeV2.INVALID_PROPS, f"List.maxVisibleItems must be int 1..{MAX_COLLECTION_ITEMS}"
                )

    elif kind == "Slider":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Slider requires non-empty label")
        smin, smax = props.get("min"), props.get("max")
        if not _is_finite_num(smin) or not _is_finite_num(smax) or float(smin) >= float(smax):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Slider requires finite min < max")
        if "step" in props and (not _is_finite_num(props["step"]) or float(props["step"]) <= 0):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "Slider.step must be positive finite number")
        if "value" in props:
            _validate_dynamic_or_typed(
                props["value"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_number=True,
                prop_name="Slider.value",
            )

    elif kind == "NumberInput":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "NumberInput requires non-empty label")
        if "min" in props and not _is_finite_num(props["min"]):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "NumberInput.min must be finite number")
        if "max" in props and not _is_finite_num(props["max"]):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "NumberInput.max must be finite number")
        if "min" in props and "max" in props and float(props["min"]) > float(props["max"]):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "NumberInput.min must be <= max")
        if "step" in props and (not _is_finite_num(props["step"]) or float(props["step"]) <= 0):
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "NumberInput.step must be positive finite number")
        if "value" in props:
            _validate_dynamic_or_typed(
                props["value"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_number=True,
                prop_name="NumberInput.value",
            )

    elif kind == "DateTimeInput":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "DateTimeInput requires non-empty label")
        mode = props.get("mode")
        if mode not in DATETIME_MODES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "DateTimeInput.mode must be date, time, or datetime")
        mode_re = ISO8601_DATE_RE if mode == "date" else (ISO8601_TIME_RE if mode == "time" else ISO8601_DATETIME_RE)
        for dk in ("value", "min", "max"):
            if dk in props:
                dv = props[dk]
                if _is_dynamic_wrapper(dv):
                    _validate_dynamic_or_typed(
                        dv,
                        allow_item=allow_item,
                        expr_counter=expr_counter,
                        allow_string=True,
                        prop_name=f"DateTimeInput.{dk}",
                    )
                elif not isinstance(dv, str) or not mode_re.fullmatch(dv):
                    raise _RejectErrorV2(
                        RejectCodeV2.INVALID_PROPS, f"DateTimeInput.{dk} must be strict ISO-8601 {mode}"
                    )

    elif kind == "ChoiceGroup":
        if not isinstance(props.get("label"), str) or not props["label"]:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "ChoiceGroup requires non-empty label")
        if props.get("mode") not in CHOICE_MODES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "ChoiceGroup.mode must be single or multi")
        opts = props.get("options")
        if not isinstance(opts, list) or len(opts) == 0 or len(opts) > 32:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "ChoiceGroup.options must be 1..32 items")
        for opt in opts:
            if (
                not isinstance(opt, Mapping)
                or not isinstance(opt.get("value"), str)
                or not isinstance(opt.get("label"), str)
            ):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "ChoiceGroup option requires string value and label")
            if _has_html_or_code_injection(opt["label"]):
                raise _RejectErrorV2(
                    RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML injection forbidden in ChoiceGroup option"
                )
        if "orientation" in props and props["orientation"] not in ORIENTATION_VALUES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid ChoiceGroup.orientation")

    elif kind == "CodeBlock":
        if "code" not in props and "binding" not in props:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "CodeBlock requires code or binding")
        if "code" in props:
            _validate_dynamic_or_typed(
                props["code"],
                allow_item=allow_item,
                expr_counter=expr_counter,
                allow_string=True,
                prop_name="CodeBlock.code",
            )
        if "language" in props:
            lang = props["language"]
            if not isinstance(lang, str) or not CODE_LANGUAGE_RE.fullmatch(lang):
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "invalid CodeBlock.language tag")
        if "copyable" in props and type(props["copyable"]) is not bool:
            raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "CodeBlock.copyable must be boolean")
        if "maxLines" in props:
            ml = props["maxLines"]
            if not _is_strict_int(ml) or ml < 1 or ml > 200:
                raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "CodeBlock.maxLines must be int 1..200")


_PROTO_POLLUTION_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})


def _scan_nested_cui_t18_and_proto(
    value: Any,
    *,
    context: str,
    skip_keys: frozenset[str] = frozenset(),
) -> None:
    """Iteratively scan nested dicts/lists for prototype-pollution keys and CUI-T18 HTML/JS injection."""
    stack: list[tuple[Any, str | None]] = [(value, None)]
    while stack:
        cur, parent_key = stack.pop()
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, str):
                    if k in _PROTO_POLLUTION_KEYS:
                        raise _RejectErrorV2(
                            RejectCodeV2.UNSAFE_BINDING_PATH,
                            f"forbidden key '{k}' in {context}",
                        )
                    if _has_html_or_code_injection(k):
                        raise _RejectErrorV2(
                            RejectCodeV2.HTML_INJECTION_FORBIDDEN,
                            f"HTML/code injection forbidden in key of {context}",
                        )
                stack.append((v, k if isinstance(k, str) else None))
        elif isinstance(cur, list):
            for item in cur:
                stack.append((item, parent_key))
        elif isinstance(cur, str) and parent_key not in skip_keys and _has_html_or_code_injection(cur):
            raise _RejectErrorV2(
                RejectCodeV2.HTML_INJECTION_FORBIDDEN,
                f"HTML/code injection forbidden in {context}",
            )


def validate_surface_v2(payload: str | bytes | Mapping[str, Any]) -> ValidationResultV2:
    """Validate a UI IR v1 or v2 surface (strict integer schemaVersion 1 | 2)."""
    try:
        obj = _parse_input_object(payload)
        _scan_values_iterative(obj)

        for fk in FORBIDDEN_AUTHORITY_KEYS:
            if fk in obj:
                raise _RejectErrorV2(
                    RejectCodeV2.FORBIDDEN_AUTHORITY_CLAIM,
                    f"client-asserted authority field forbidden: {fk}",
                )

        sv = obj.get("schemaVersion")
        if not _is_strict_int(sv):
            raise _RejectErrorV2(
                RejectCodeV2.INVALID_SCHEMA_VERSION,
                f"schemaVersion must be integer 1 or 2, got {type(sv).__name__}: {sv!r}",
            )

        if sv == SCHEMA_VERSION_V1:
            v1_res = validate_surface_v1(obj)
            if v1_res.valid:
                return ValidationResultV2(valid=True, value=v1_res.value)
            code = RejectCodeV2(v1_res.reject_code.value) if v1_res.reject_code else RejectCodeV2.INVALID_SURFACE_META
            return ValidationResultV2(valid=False, reject_code=code, message=v1_res.message)

        if sv != SCHEMA_VERSION_V2:
            raise _RejectErrorV2(
                RejectCodeV2.INVALID_SCHEMA_VERSION,
                f"unsupported schemaVersion: {sv} (only integer 1 or 2 allowed)",
            )

        catalog = obj.get("catalog")
        if catalog not in ALLOWED_CATALOGS_V2:
            raise _RejectErrorV2(
                RejectCodeV2.UNKNOWN_CATALOG,
                f"catalog must be {CATALOG_ID_V2!r} or {CATALOG_ID_V1!r}",
            )
        allowed_kinds = ALLOWED_COMPONENT_KINDS_V2 if catalog == CATALOG_ID_V2 else ALLOWED_COMPONENT_KINDS_V1

        for k in obj:
            if k not in SURFACE_V2_TOP_KEYS:
                raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown surface field: {k}")

        surface_id = obj.get("surfaceId")
        if not isinstance(surface_id, str) or not IDENTIFIER_RE.fullmatch(surface_id):
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "invalid surfaceId")

        revision = obj.get("revision")
        if not _is_strict_int(revision) or revision < 1 or revision > 2_147_483_647:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "revision must be positive 32-bit integer")

        root = obj.get("root")
        if not isinstance(root, str) or not IDENTIFIER_RE.fullmatch(root):
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "invalid root id")

        fallback_text = obj.get("fallbackText")
        if not isinstance(fallback_text, str) or not fallback_text:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "fallbackText must be non-empty string")
        if _has_html_or_code_injection(fallback_text):
            raise _RejectErrorV2(RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML/code injection forbidden in fallbackText")

        if "title" in obj:
            title = obj["title"]
            if not isinstance(title, str) or not title or len(title) > 256:
                raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "invalid surface title")
            if _has_html_or_code_injection(title):
                raise _RejectErrorV2(RejectCodeV2.HTML_INJECTION_FORBIDDEN, "HTML/code injection forbidden in title")

        if "dataModel" in obj:
            dm = obj["dataModel"]
            if not isinstance(dm, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "dataModel must be an object")
            if len(json.dumps(dm, separators=(",", ":")).encode("utf-8")) > MAX_DATA_MODEL_BYTES_UTF8:
                raise _RejectErrorV2(
                    RejectCodeV2.DATA_MODEL_TOO_LARGE, f"dataModel exceeds {MAX_DATA_MODEL_BYTES_UTF8} bytes"
                )
            _scan_nested_cui_t18_and_proto(dm, context="dataModel")

        if "localState" in obj:
            ls = obj["localState"]
            if not isinstance(ls, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "localState must be an object")
            if len(json.dumps(ls, separators=(",", ":")).encode("utf-8")) > MAX_LOCAL_STATE_BYTES_UTF8:
                raise _RejectErrorV2(
                    RejectCodeV2.DATA_MODEL_TOO_LARGE, f"localState exceeds {MAX_LOCAL_STATE_BYTES_UTF8} bytes"
                )
            _scan_nested_cui_t18_and_proto(ls, context="localState")

        if "settingsSchema" in obj:
            _validate_settings_schema(obj["settingsSchema"])

        # Validate actions
        actions = obj.get("actions", [])
        if not isinstance(actions, list) or len(actions) > MAX_ACTIONS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, f"actions must be list (<= {MAX_ACTIONS})")
        action_ids: set[str] = set()
        for act in actions:
            if not isinstance(act, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_ACTION_INTENT, "action must be an object")
            for fk in FORBIDDEN_AUTHORITY_KEYS:
                if fk in act:
                    raise _RejectErrorV2(RejectCodeV2.FORBIDDEN_AUTHORITY_CLAIM, f"forbidden authority field: {fk}")
            akind = act.get("kind")
            if isinstance(akind, str) and akind in SPOOFED_ACTION_KINDS:
                raise _RejectErrorV2(RejectCodeV2.SPOOFED_PROTECTED_CONTROL, f"spoofed action kind: {akind}")
            if isinstance(akind, str) and akind in FORBIDDEN_ACTION_KINDS_V2:
                raise _RejectErrorV2(RejectCodeV2.FORBIDDEN_ACTION_KIND, f"forbidden action kind: {akind}")
            if akind not in ALLOWED_ACTION_KINDS_V2:
                raise _RejectErrorV2(RejectCodeV2.INVALID_ACTION_INTENT, f"unknown action kind: {akind!r}")
            for k in act:
                if k not in ACTION_V2_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown action field: {k}")
            aid = act.get("id")
            if not isinstance(aid, str) or not IDENTIFIER_RE.fullmatch(aid) or aid in action_ids:
                raise _RejectErrorV2(RejectCodeV2.INVALID_ACTION_INTENT, f"invalid or duplicate action id: {aid!r}")
            if "target" in act and _is_dynamic_wrapper(act["target"]):
                raise _RejectErrorV2(
                    RejectCodeV2.DYNAMIC_RESOURCE_REF_FORBIDDEN, "dynamic $expr/$ref forbidden on action.target"
                )
            if akind == "LocalSetState":
                apath = act.get("path")
                if not isinstance(apath, str) or not is_safe_write_path(apath) or not apath.startswith("/local/"):
                    raise _RejectErrorV2(
                        RejectCodeV2.UNSAFE_STATE_WRITE_PATH, "LocalSetState.path must target /local/..."
                    )
            action_ids.add(aid)

        # Validate nodes
        nodes = obj.get("nodes")
        if not isinstance(nodes, list) or len(nodes) == 0:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "nodes must be non-empty list")
        if len(nodes) > MAX_NODES:
            raise _RejectErrorV2(RejectCodeV2.MAX_NODES_EXCEEDED, f"nodes count {len(nodes)} exceeds {MAX_NODES}")

        node_map: dict[str, Mapping[str, Any]] = {}
        for node in nodes:
            if not isinstance(node, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, "node must be an object")
            for k in node:
                if k not in NODE_V2_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown node field: {k}")
            nid = node.get("id")
            if not isinstance(nid, str) or not IDENTIFIER_RE.fullmatch(nid):
                raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, f"invalid node id: {nid!r}")
            if nid in node_map:
                raise _RejectErrorV2(RejectCodeV2.DUPLICATE_NODE_ID, f"duplicate node id: {nid}")
            kind = node.get("kind")
            if not isinstance(kind, str) or kind not in allowed_kinds:
                raise _RejectErrorV2(RejectCodeV2.UNKNOWN_NODE_KIND, f"unknown component kind: {kind!r}")
            children = node.get("children", [])
            if children is not None:
                if not isinstance(children, list):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_SURFACE_META, f"node {nid}.children must be list")
                if children and kind not in CONTAINER_COMPONENT_KINDS_V2:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, f"non-container {kind} cannot have children")
                if len(children) > MAX_CHILDREN_PER_NODE:
                    raise _RejectErrorV2(
                        RejectCodeV2.MAX_CHILDREN_EXCEEDED,
                        f"node {nid} children {len(children)} exceeds {MAX_CHILDREN_PER_NODE}",
                    )
            node_map[nid] = node

        if root not in node_map:
            raise _RejectErrorV2(RejectCodeV2.MISSING_ROOT, f"root node '{root}' not found")

        # Iterative tree DFS: single-parent invariant, cycle detection, depth <= 16, repeat nesting <= 2
        visited: set[str] = set()
        in_stack: set[str] = set()
        repeat_depth_by_node: dict[str, int] = {}
        expr_counter = [0]
        expanded_node_estimate = 0

        # Stack frames: (nid, depth, repeat_depth, expansion_multiplier, entering)
        dfs_stack: list[tuple[str, int, int, int, bool]] = [(root, 1, 0, 1, True)]
        while dfs_stack:
            nid, depth, rdepth, mult, entering = dfs_stack.pop()
            if not entering:
                in_stack.discard(nid)
                continue

            if nid in in_stack:
                raise _RejectErrorV2(RejectCodeV2.CYCLE_DETECTED, f"cycle detected at node '{nid}'")
            if nid in visited:
                raise _RejectErrorV2(RejectCodeV2.SHARED_PARENT_FORBIDDEN, f"shared parent detected for node '{nid}'")
            if depth > MAX_DEPTH:
                raise _RejectErrorV2(RejectCodeV2.MAX_DEPTH_EXCEEDED, f"tree depth exceeds MAX_DEPTH ({MAX_DEPTH})")

            visited.add(nid)
            in_stack.add(nid)
            node = node_map[nid]
            kind = node["kind"]

            # Validate visible
            if "visible" in node:
                if nid == root:
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "root node cannot declare 'visible'")
                vis = node["visible"]
                if isinstance(vis, str):
                    raise _RejectErrorV2(RejectCodeV2.STRING_WHEN_FORBIDDEN, "string expression forbidden in visible")
                _validate_dynamic_or_typed(
                    vis,
                    allow_item=rdepth > 0,
                    expr_counter=expr_counter,
                    allow_bool=True,
                    prop_name=f"{nid}.visible",
                )

            # Validate repeat
            child_rdepth = rdepth
            child_mult = mult
            if "repeat" in node and node["repeat"] is not None:
                if kind not in REPEATABLE_COMPONENT_KINDS_V2:
                    raise _RejectErrorV2(
                        RejectCodeV2.REPEAT_NESTING_EXCEEDED, f"repeat is not permitted on component kind {kind}"
                    )
                rep = node["repeat"]
                if not isinstance(rep, Mapping):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "node.repeat must be an object")
                for rk in rep:
                    if rk not in REPEAT_KEYS:
                        raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown repeat field: {rk}")
                src = rep.get("source")
                if not _is_dynamic_wrapper(src):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_PROPS, "repeat.source must be a $ref or $item binding")
                _validate_expr_ast_inner(src, allow_item=rdepth > 0)
                max_items = rep.get("maxItems", MAX_REPEAT_ITEMS_PER_NODE)
                if not _is_strict_int(max_items) or max_items < 1 or max_items > MAX_REPEAT_ITEMS_PER_NODE:
                    raise _RejectErrorV2(
                        RejectCodeV2.REPEAT_EXPANSION_LIMIT_EXCEEDED,
                        f"repeat.maxItems must be int 1..{MAX_REPEAT_ITEMS_PER_NODE}",
                    )
                child_rdepth = rdepth + 1
                if child_rdepth > MAX_REPEAT_NESTING:
                    raise _RejectErrorV2(
                        RejectCodeV2.REPEAT_NESTING_EXCEEDED,
                        f"repeat nesting exceeds MAX_REPEAT_NESTING ({MAX_REPEAT_NESTING})",
                    )
                child_mult = mult * max_items

            expanded_node_estimate += mult
            if expanded_node_estimate > MAX_EXPANDED_NODES_PER_SURFACE:
                raise _RejectErrorV2(
                    RejectCodeV2.REPEAT_EXPANSION_LIMIT_EXCEEDED,
                    f"expanded node count exceeds MAX_EXPANDED_NODES_PER_SURFACE ({MAX_EXPANDED_NODES_PER_SURFACE})",
                )

            repeat_depth_by_node[nid] = rdepth
            children = node.get("children") or []

            # Validate props
            _validate_node_props_v2(
                kind,
                node.get("props", {}),
                action_ids,
                allow_item=rdepth > 0,
                expr_counter=expr_counter,
                children_count=len(children),
            )
            _scan_nested_cui_t18_and_proto(
                node.get("props", {}),
                context=f"node {nid}.props",
                skip_keys=frozenset({"code"}) if kind == "CodeBlock" else frozenset(),
            )

            dfs_stack.append((nid, depth, rdepth, mult, False))
            for cid in reversed(children):
                if not isinstance(cid, str) or cid not in node_map:
                    raise _RejectErrorV2(RejectCodeV2.DANGLING_NODE_REF, f"dangling child ref '{cid}' in node '{nid}'")
                dfs_stack.append((cid, depth + 1, child_rdepth, child_mult, True))

        if len(visited) != len(node_map):
            unreachable = sorted(set(node_map.keys()) - visited)
            raise _RejectErrorV2(RejectCodeV2.UNREACHABLE_NODE, f"unreachable nodes: {unreachable}")

        return ValidationResultV2(valid=True, value=copy.deepcopy(obj))

    except _RejectErrorV2 as exc:
        return ValidationResultV2(valid=False, reject_code=exc.code, message=exc.message)


def upgrade_v1_to_v2(surface: str | bytes | Mapping[str, Any]) -> dict[str, Any]:
    """Losslessly upgrade a valid UI IR v1 surface to UI IR v2.

    Maps v1 ``schemaVersion: 1`` -> ``2``, ``catalog: "aiagent.basic.v1"`` ->
    ``"aiagent.rich.v2"``, and converts dot-path ``props.binding: "a.b"`` to
    RFC 6901 ``"/data/a/b"`` while preserving all nodes, actions, and dataModel.
    """
    obj = _parse_input_object(surface)
    sv = obj.get("schemaVersion")
    if not _is_strict_int(sv) or sv != SCHEMA_VERSION_V1:
        raise ValueError(f"upgrade_v1_to_v2 requires integer schemaVersion == 1, got {sv!r}")

    v1_res = validate_surface_v1(obj)
    if not v1_res.valid:
        raise ValueError(f"invalid v1 surface: {v1_res.reject_code}: {v1_res.message}")

    upgraded = copy.deepcopy(obj)
    upgraded["schemaVersion"] = SCHEMA_VERSION_V2
    upgraded["catalog"] = CATALOG_ID_V2

    for node in upgraded.get("nodes", []):
        props = node.get("props")
        if isinstance(props, dict) and isinstance(props.get("binding"), str):
            b = props["binding"]
            if not b.startswith("/"):
                props["binding"] = "/data/" + b.replace(".", "/")

    v2_res = validate_surface_v2(upgraded)
    if not v2_res.valid:
        raise ValueError(f"upgraded surface failed v2 validation: {v2_res.reject_code}: {v2_res.message}")

    return upgraded


# ---------------------------------------------------------------------------
# Extension Manifest v2 Validator
# ---------------------------------------------------------------------------


def _has_reserved_prefix(identifier: str) -> bool:
    low = identifier.lower()
    return any(low.startswith(prefix) for prefix in RESERVED_NAMESPACE_PREFIXES)


def _validate_manifest_strings_cui_t18(obj: Any) -> None:
    """Iteratively reject HTML/JS/CSS/WASM/eval payloads in manifest string values."""
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _has_html_or_code_injection(cur):
                raise _RejectErrorV2(
                    RejectCodeV2.HTML_INJECTION_FORBIDDEN,
                    "HTML/JS/CSS/eval injection forbidden in Manifest v2",
                )
            if cur.lower().endswith(".wasm") or ".wasm?" in cur.lower():
                raise _RejectErrorV2(
                    RejectCodeV2.CODE_EXECUTION_FORBIDDEN,
                    "WASM asset references are forbidden (CUI-T18)",
                )
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, Mapping):
            stack.extend(cur.values())


def validate_manifest_v2(payload: str | bytes | Mapping[str, Any]) -> ValidationResultV2:
    """Validate an Extension Manifest v2 strictly fail-closed per ADR-044 & Threat Model."""
    try:
        obj = _parse_input_object(payload)
        _scan_values_iterative(obj)

        # 1. Strict integer schemaVersion == 2
        sv = obj.get("schemaVersion")
        if not _is_strict_int(sv) or sv != SCHEMA_VERSION_V2:
            raise _RejectErrorV2(
                RejectCodeV2.INVALID_SCHEMA_VERSION,
                f"manifest schemaVersion must be integer 2, got {sv!r}",
            )

        # 2. Tier check (Tier 0 and Tier 1 only; Tier 2 forbidden)
        if "tier" in obj:
            tier = obj["tier"]
            if not _is_strict_int(tier) or tier not in (0, 1):
                raise _RejectErrorV2(
                    RejectCodeV2.FORBIDDEN_TIER,
                    f"only Tier 0 and Tier 1 extensions are allowed, got tier={tier!r}",
                )

        # 3. Unknown top-level fields
        for k in obj:
            if k not in MANIFEST_TOP_KEYS:
                raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown manifest field: {k}")

        # 4. CUI-T18 string scan (skip inline surface bodies since validate_surface_v2 checks them with CodeBlock rules)
        for k, v in obj.items():
            if k != "contributes":
                _validate_manifest_strings_cui_t18(v)

        # 5. Extension ID & reserved prefixes
        ext_id = obj.get("extensionId")
        if not isinstance(ext_id, str) or not EXTENSION_ID_RE.fullmatch(ext_id):
            raise _RejectErrorV2(RejectCodeV2.NAMESPACE_VIOLATION, f"invalid extensionId format: {ext_id!r}")
        if _has_reserved_prefix(ext_id):
            raise _RejectErrorV2(
                RejectCodeV2.NAMESPACE_VIOLATION,
                f"extensionId uses reserved namespace prefix: {ext_id}",
            )

        # 6. Display name & kind
        display_name = obj.get("displayName")
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "displayName must be non-empty string (<= 128 chars)")

        kind = obj.get("kind", "ui-extension")
        if not isinstance(kind, str) or kind not in ALLOWED_MANIFEST_KINDS:
            if isinstance(kind, str) and kind.lower() in ("wasm", "script", "native", "tier2", "guest-wasm"):
                raise _RejectErrorV2(RejectCodeV2.FORBIDDEN_TIER, f"forbidden extension kind: {kind}")
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"unsupported manifest kind: {kind!r}")

        # 7. Strict SemVer 2.0.0 version & minHostVersion
        version = obj.get("version")
        if not isinstance(version, str):
            raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, "manifest version must be a SemVer 2.0.0 string")
        try:
            parse_semver(version)
        except SemVerError as exc:
            raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, f"invalid manifest version: {exc}") from exc

        if "minHostVersion" in obj:
            mhv = obj["minHostVersion"]
            if not isinstance(mhv, str):
                raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, "minHostVersion must be a SemVer 2.0.0 string")
            try:
                parse_semver(mhv)
            except SemVerError as exc:
                raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, f"invalid minHostVersion: {exc}") from exc

        # 8. Platforms
        if "platforms" in obj:
            plats = obj["platforms"]
            if not isinstance(plats, list) or not plats or any(p not in ALLOWED_PLATFORMS for p in plats):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "invalid platforms list")

        # 9. Canonical 3-segment CapabilityContractV2 IDs
        for cap_key in ("permissions", "capabilities"):
            if cap_key in obj:
                caps = obj[cap_key]
                if not isinstance(caps, list):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_CAPABILITY_ID, f"{cap_key} must be a list")
                for cap in caps:
                    if (
                        not isinstance(cap, str)
                        or not CAPABILITY_ID_RE.fullmatch(cap)
                        or cap not in CANONICAL_CAPABILITY_IDS
                    ):
                        raise _RejectErrorV2(
                            RejectCodeV2.INVALID_CAPABILITY_ID,
                            f"non-canonical or unknown capability ID: {cap!r}",
                        )

        # 10. Activation events (no wildcard "*")
        if "activationEvents" in obj:
            evts = obj["activationEvents"]
            if not isinstance(evts, list):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "activationEvents must be a list")
            for ev in evts:
                if not isinstance(ev, str) or ev == "*" or not ACTIVATION_EVENT_RE.fullmatch(ev):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"invalid activationEvent: {ev!r}")

        # 11. Dependencies & conflicts SemVer ranges
        for dep_key in ("dependencies", "conflicts"):
            if dep_key in obj:
                deps = obj[dep_key]
                if not isinstance(deps, Mapping):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"{dep_key} must be a mapping")
                for dep_id, req_spec in deps.items():
                    if not isinstance(dep_id, str) or not EXTENSION_ID_RE.fullmatch(dep_id):
                        raise _RejectErrorV2(RejectCodeV2.NAMESPACE_VIOLATION, f"invalid {dep_key} id: {dep_id!r}")
                    if isinstance(req_spec, str):
                        req_str = req_spec
                    elif dep_key == "dependencies" and isinstance(req_spec, Mapping):
                        allowed_dep_fields = {"range", "optional"}
                        for fk in req_spec:
                            if fk not in allowed_dep_fields:
                                raise _RejectErrorV2(
                                    RejectCodeV2.UNKNOWN_FIELD,
                                    f"unknown dependency field for {dep_id}: {fk}",
                                )
                        req_val = req_spec.get("range")
                        if not isinstance(req_val, str):
                            raise _RejectErrorV2(
                                RejectCodeV2.INVALID_SEMVER,
                                f"invalid {dep_key} range for {dep_id}",
                            )
                        if "optional" in req_spec and type(req_spec["optional"]) is not bool:
                            raise _RejectErrorV2(
                                RejectCodeV2.INVALID_MANIFEST,
                                f"dependency optional flag for {dep_id} must be boolean",
                            )
                        req_str = req_val
                    else:
                        raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, f"invalid {dep_key} range for {dep_id}")
                    try:
                        parse_req(req_str)
                    except SemVerError as exc:
                        raise _RejectErrorV2(RejectCodeV2.INVALID_SEMVER, f"invalid {dep_key} range: {exc}") from exc

        # 12. Integrity block (CUI-T18)
        if "integrity" in obj:
            integ = obj["integrity"]
            if not isinstance(integ, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "integrity must be an object")
            for ik in integ:
                if ik not in MANIFEST_INTEGRITY_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown integrity field: {ik}")
            if integ.get("wasmAllowed") is not False and "wasmAllowed" in integ:
                raise _RejectErrorV2(RejectCodeV2.CODE_EXECUTION_FORBIDDEN, "integrity.wasmAllowed must be false")
            if integ.get("scriptAllowed") is not False and "scriptAllowed" in integ:
                raise _RejectErrorV2(RejectCodeV2.CODE_EXECUTION_FORBIDDEN, "integrity.scriptAllowed must be false")
            if "catalogId" in integ and integ["catalogId"] not in ALLOWED_CATALOGS_V2:
                raise _RejectErrorV2(
                    RejectCodeV2.UNKNOWN_CATALOG, f"unknown integrity.catalogId: {integ['catalogId']!r}"
                )
            for hkey in ("manifestSha256", "bundleSha256"):
                if hkey in integ:
                    hv = integ[hkey]
                    if not isinstance(hv, str) or not SHA256_HEX_RE.fullmatch(hv):
                        raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"invalid {hkey}")

        # 13. Contributes (slots, commands, routes, settings)
        contributes = obj.get("contributes", {})
        if not isinstance(contributes, Mapping):
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "contributes must be an object")
        for ck in contributes:
            if ck not in MANIFEST_CONTRIBUTES_KEYS:
                raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown contributes field: {ck}")

        # 13a. Slots
        slots = contributes.get("slots", [])
        if not isinstance(slots, list) or len(slots) > MAX_MANIFEST_SLOTS:
            raise _RejectErrorV2(RejectCodeV2.SLOT_ITEM_CAP_EXCEEDED, f"contributes.slots exceeds {MAX_MANIFEST_SLOTS}")
        seen_contrib_ids: set[str] = set()
        for slot in slots:
            if not isinstance(slot, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "slot contribution must be an object")
            for sk in slot:
                if sk not in MANIFEST_SLOT_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown slot field: {sk}")
            for sk, sv_item in slot.items():
                if sk != "surface":
                    _validate_manifest_strings_cui_t18(sv_item)

            cid = slot.get("contributionId")
            if not isinstance(cid, str) or not IDENTIFIER_RE.fullmatch(cid) or cid in seen_contrib_ids:
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"invalid or duplicate contributionId: {cid!r}")
            seen_contrib_ids.add(cid)

            slot_id = slot.get("slotId")
            if not isinstance(slot_id, str):
                raise _RejectErrorV2(RejectCodeV2.SLOT_UNKNOWN_ID, "slotId must be a string")
            if any(slot_id.lower().startswith(p) for p in PROTECTED_SLOT_PREFIXES):
                raise _RejectErrorV2(
                    RejectCodeV2.SLOT_PROTECTED_MUTATION_FORBIDDEN,
                    f"targeting protected slot '{slot_id}' is strictly forbidden",
                )
            if slot_id not in STABLE_SLOT_IDS:
                raise _RejectErrorV2(RejectCodeV2.SLOT_UNKNOWN_ID, f"unknown slotId: {slot_id!r}")

            mutation = slot.get("mutation", "replace" if slot_id in EXCLUSIVE_SLOT_IDS else "append")
            if slot_id in EXCLUSIVE_SLOT_IDS and mutation not in EXCLUSIVE_MUTATION_VERBS:
                raise _RejectErrorV2(
                    RejectCodeV2.SLOT_MUTATION_VERB_FORBIDDEN,
                    f"Exclusive slot '{slot_id}' only allows 'replace', got {mutation!r}",
                )
            if slot_id in SHARED_SLOT_IDS and mutation not in SHARED_MUTATION_VERBS:
                raise _RejectErrorV2(
                    RejectCodeV2.SLOT_MUTATION_VERB_FORBIDDEN,
                    f"Shared slot '{slot_id}' forbids mutation verb {mutation!r}",
                )

            if "when" in slot and slot["when"] is not None:
                if isinstance(slot["when"], str):
                    raise _RejectErrorV2(
                        RejectCodeV2.STRING_WHEN_FORBIDDEN,
                        "string-parsed 'when' predicates are forbidden; use structured JSON ExprAst",
                    )
                _validate_expr_ast_inner(slot["when"], allow_item=False)

            if "surfaceRef" in slot and slot["surfaceRef"] is not None:
                sref = slot["surfaceRef"]
                if _is_dynamic_wrapper(sref):
                    raise _RejectErrorV2(
                        RejectCodeV2.DYNAMIC_RESOURCE_REF_FORBIDDEN, "dynamic $expr/$ref forbidden on surfaceRef"
                    )
                if not isinstance(sref, str) or ".." in sref or not SURFACE_REF_RE.fullmatch(sref):
                    raise _RejectErrorV2(RejectCodeV2.UNSAFE_RESOURCE_REF, f"invalid surfaceRef: {sref!r}")

            if "surface" in slot and slot["surface"] is not None:
                sres = validate_surface_v2(slot["surface"])
                if not sres.valid:
                    raise _RejectErrorV2(
                        sres.reject_code or RejectCodeV2.INVALID_SURFACE_META, sres.message or "invalid surface"
                    )

        # 13b. Commands
        commands = contributes.get("commands", [])
        if not isinstance(commands, list) or len(commands) > MAX_MANIFEST_COMMANDS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"contributes.commands exceeds {MAX_MANIFEST_COMMANDS}")
        for cmd in commands:
            if not isinstance(cmd, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "command must be an object")
            _validate_manifest_strings_cui_t18(cmd)
            for ck in cmd:
                if ck not in MANIFEST_COMMAND_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown command field: {ck}")
            cmd_id = cmd.get("commandId")
            if not isinstance(cmd_id, str) or not cmd_id.startswith(f"{ext_id}:cmd:"):
                raise _RejectErrorV2(
                    RejectCodeV2.NAMESPACE_VIOLATION,
                    f"commandId must be namespaced as '{ext_id}:cmd:<local_id>', got {cmd_id!r}",
                )
            ak = cmd.get("actionKind")
            if isinstance(ak, str) and ak in FORBIDDEN_ACTION_KINDS_V2:
                raise _RejectErrorV2(
                    RejectCodeV2.FORBIDDEN_ACTION_KIND,
                    f"actionKind '{ak}' is strictly forbidden (use ProposeToolIntent)",
                )
            if isinstance(ak, str) and ak in SPOOFED_ACTION_KINDS:
                raise _RejectErrorV2(RejectCodeV2.SPOOFED_PROTECTED_CONTROL, f"spoofed actionKind: {ak}")
            if ak not in ALLOWED_MANIFEST_COMMAND_ACTION_KINDS:
                raise _RejectErrorV2(RejectCodeV2.INVALID_ACTION_INTENT, f"unsupported command actionKind: {ak!r}")
            if "capabilityId" in cmd:
                cap = cmd["capabilityId"]
                if (
                    not isinstance(cap, str)
                    or not CAPABILITY_ID_RE.fullmatch(cap)
                    or cap not in CANONICAL_CAPABILITY_IDS
                ):
                    raise _RejectErrorV2(RejectCodeV2.INVALID_CAPABILITY_ID, f"invalid command capabilityId: {cap!r}")
            if "target" in cmd and _is_dynamic_wrapper(cmd["target"]):
                raise _RejectErrorV2(
                    RejectCodeV2.DYNAMIC_RESOURCE_REF_FORBIDDEN, "dynamic $expr/$ref forbidden on command.target"
                )
            if "when" in cmd and cmd["when"] is not None:
                if isinstance(cmd["when"], str):
                    raise _RejectErrorV2(
                        RejectCodeV2.STRING_WHEN_FORBIDDEN,
                        "string-parsed 'when' predicates are forbidden; use structured JSON ExprAst",
                    )
                _validate_expr_ast_inner(cmd["when"], allow_item=False)

        # 13c. Routes
        routes = contributes.get("routes", [])
        if not isinstance(routes, list) or len(routes) > MAX_MANIFEST_ROUTES:
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"contributes.routes exceeds {MAX_MANIFEST_ROUTES}")
        for route in routes:
            if not isinstance(route, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "route must be an object")
            for rk in route:
                if rk not in MANIFEST_ROUTE_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown route field: {rk}")
            for rk, rv in route.items():
                if rk != "surface":
                    _validate_manifest_strings_cui_t18(rv)
            rpath = route.get("path")
            if not isinstance(rpath, str) or rpath in CORE_RESERVED_ROUTES or not rpath.startswith(f"/ext/{ext_id}/"):
                raise _RejectErrorV2(
                    RejectCodeV2.NAMESPACE_VIOLATION,
                    f"route path must be mounted under '/ext/{ext_id}/', got {rpath!r}",
                )
            if "surface" in route and route["surface"] is not None:
                sres = validate_surface_v2(route["surface"])
                if not sres.valid:
                    raise _RejectErrorV2(
                        sres.reject_code or RejectCodeV2.INVALID_SURFACE_META, sres.message or "invalid route surface"
                    )

        # 13d. Settings
        settings = contributes.get("settings", [])
        if not isinstance(settings, list) or len(settings) > MAX_MANIFEST_SETTINGS:
            raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, f"contributes.settings exceeds {MAX_MANIFEST_SETTINGS}")
        for sec in settings:
            if not isinstance(sec, Mapping):
                raise _RejectErrorV2(RejectCodeV2.INVALID_MANIFEST, "settings section must be an object")
            for sk in sec:
                if sk not in MANIFEST_SETTING_KEYS:
                    raise _RejectErrorV2(RejectCodeV2.UNKNOWN_FIELD, f"unknown settings section field: {sk}")
            for sk, sv_item in sec.items():
                if sk != "surface":
                    _validate_manifest_strings_cui_t18(sv_item)
            sid = sec.get("sectionId")
            if not isinstance(sid, str) or not sid.startswith(f"{ext_id}:settings:"):
                raise _RejectErrorV2(
                    RejectCodeV2.NAMESPACE_VIOLATION,
                    f"sectionId must be namespaced as '{ext_id}:settings:<local_id>', got {sid!r}",
                )
            if "surface" in sec and sec["surface"] is not None:
                sres = validate_surface_v2(sec["surface"])
                if not sres.valid:
                    raise _RejectErrorV2(
                        sres.reject_code or RejectCodeV2.INVALID_SURFACE_META,
                        sres.message or "invalid settings surface",
                    )

        return ValidationResultV2(valid=True, value=copy.deepcopy(obj))

    except _RejectErrorV2 as exc:
        return ValidationResultV2(valid=False, reject_code=exc.code, message=exc.message)
