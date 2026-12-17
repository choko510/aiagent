"""AI Customization Platform 2.0 backend engine: Compatibility Engine, CAS Store
(InMemory + Postgres 0066), Studio 2.0 Service, and Capability Dispatcher v2.

Conforms verbatim to ADR-044, architecture.md, compatibility-matrix.md,
threat-model.md, and migration 0066_ui_customization_platform_v2.up.sql.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import inspect
import json
import math
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol

from aiagent_domain import uuid7
from aiagent_domain.semver import SemVerError, compare_semver, matches_req, parse_semver
from aiagent_domain.ui_ir import MAX_NODES, contrast_ratio
from aiagent_domain.ui_ir_v2 import (
    CANONICAL_CAPABILITY_IDS,
    EXCLUSIVE_SLOT_IDS,
    EXTENSION_ID_RE,
    HARD_ACTIVE_EXTENSIONS_CAP,
    MAX_EVENT_SUBS_PER_EXT,
    MAX_EXPANDED_NODES_PER_SURFACE,
    MAX_GLOBAL_EVENT_SUBS,
    MAX_GLOBAL_EXPANDED_NODES,
    MAX_KV_BYTES_PER_EXT,
    MAX_KV_BYTES_PER_KEY,
    MAX_KV_KEYS_PER_EXT,
    MAX_REPEAT_ITEMS_PER_NODE,
    PROTECTED_SLOT_PREFIXES,
    RESERVED_NAMESPACE_PREFIXES,
    SHARED_SLOT_IDS,
    SOFT_ACTIVE_EXTENSIONS_CAP,
    STABLE_SLOT_IDS,
    validate_manifest_v2,
)

from aiagent_core.commands import Scope
from aiagent_core.db import Database

# ---------------------------------------------------------------------------
# Constants & Errors
# ---------------------------------------------------------------------------

HOST_RESERVED_SHORTCUTS: frozenset[str] = frozenset(
    {"ctrl+k", "cmd+k", "esc", "escape", "cmd+q", "ctrl+q", "alt+f4", "ctrl+shift+p", "cmd+shift+p"}
)

SLOT_ITEM_CAPS: dict[str, int] = {
    "navigation.items": 8,
    "chat.header.actions": 4,
    "chat.header.widgets": 2,
    "chat.message.actions": 12,
    "chat.message.footer": 3,
    "composer.actions": 5,
    "composer.shortcuts": 24,
    "workspace.panels": 6,
    "workspace.dashboard": 1,
    "home.widgets": 8,
    "home.layout": 1,
    "settings.sections": 12,
    "mobile.bottom_navigation": 2,
    "app.routes": 16,
    "command.palette": 64,
    "notifications.items": 20,
}

ALLOWED_DEVICE_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "density",
        "fontScale",
        "reducedMotion",
        "sidebarCollapsed",
        "colorMode",
        "compactHeader",
        "panelWidthPx",
        "slotOrderOverrides",
    }
)

FORBIDDEN_DEVICE_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "permissions",
        "capabilities",
        "tier",
        "wasmAllowed",
        "scriptAllowed",
        "approved",
        "approvalGrant",
        "revocationEpoch",
        "bypassApproval",
        "protectedShell",
        "disableSafeMode",
        "extensions",
    }
)

TRANSLATE_MAX_INPUT_BYTES = 16_384
TRANSLATE_MAX_OUTPUT_TOKENS = 2048
TRANSLATE_RATE_LIMIT_PER_MIN = 20

SECRET_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"ghp_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{8,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(api[_-]?key|password|passwd|secret|token)\s*[:=]\s*['\"]?[^\s'\",;]+", re.IGNORECASE),
)

UNSAFE_PROMPT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\beval\s*\(", re.IGNORECASE),
    re.compile(r"\bWebAssembly\b|\bguest\s*wasm\b|\btier\s*2\b", re.IGNORECASE),
    re.compile(r"\binvoke_tool\b", re.IGNORECASE),
)

KV_FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = (
    "secret",
    "token",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "cookie",
    "credential",
    "authorization",
    "bearer",
    "private_key",
    "privatekey",
    "access_key",
    "client_secret",
)

_PROTO_POLLUTION_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})

THEME_MANIFEST_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schemaVersion",
        "tier",
        "extensionId",
        "publisher",
        "name",
        "displayName",
        "description",
        "version",
        "minHostVersion",
        "kind",
        "platforms",
        "permissions",
        "colors",
        "typography",
        "spacing",
        "radii",
        "density",
        "tokens",
        "integrity",
    }
)

ALLOWED_THEME_COLOR_KEYS: frozenset[str] = frozenset(
    {
        "background",
        "surface",
        "surfaceAlt",
        "text",
        "foreground",
        "textMuted",
        "primary",
        "primaryFg",
        "accent",
        "accentFg",
        "border",
        "success",
        "warning",
        "danger",
        "info",
        "focusRing",
    }
)

_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_THEME_UNSAFE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*(script|iframe|object|embed|svg|style|link)\b", re.IGNORECASE),
    re.compile(r"on[a-z]{2,20}\s*=", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\beval\s*\(", re.IGNORECASE),
    re.compile(r"https?://", re.IGNORECASE),
    re.compile(r"\burl\s*\(", re.IGNORECASE),
    re.compile(r"@import\b", re.IGNORECASE),
    re.compile(r"data\s*:", re.IGNORECASE),
)

_ALLOWED_NAV_EXACT_ROUTES: frozenset[str] = frozenset({"/chat", "/workspace", "/settings", "/studio"})
_ALLOWED_NAV_PREFIXES: tuple[str, ...] = ("/chat/", "/workspace/", "/settings/", "/studio/", "/ext/")
_SAFE_NAV_ROUTE_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,255}$")

CAPABILITY_APPROVAL_TIERS: dict[str, str] = {
    "context.usage.read": "never",
    "context.compact.run": "user_confirm",
    "usage.summary.read": "never",
    "chat.message.translate": "never",
    "chat.messages.send": "user_confirm",
    "agent.task.read": "never",
    "storage.kv.get": "never",
    "storage.kv.set": "never",
    "ui.navigation.open": "never",
    "ui.composer.insert": "never",
}

CAPABILITY_CONFIRMATION_MODES: dict[str, str] = {
    "context.usage.read": "never",
    "context.compact.run": "always",
    "usage.summary.read": "never",
    "chat.message.translate": "never",
    "chat.messages.send": "always",
    "agent.task.read": "never",
    "storage.kv.get": "never",
    "storage.kv.set": "never",
    "ui.navigation.open": "never",
    "ui.composer.insert": "never",
}

CONFIRMATION_CHALLENGE_TTL_S = 120.0
CONFIRMATION_TOKEN_PREFIX = "v2c_"  # noqa: S105
MAX_UNRESOLVED_OPERATIONS_PER_WORKSPACE = 64
MAX_OPERATION_ID_LENGTH = 120
_UNRESOLVED_EXPIRES_AT_PG = "9999-12-31T00:00:00+00:00"
_UNRESOLVED_STATES: frozenset[str] = frozenset({"IN_PROGRESS", "OUTCOME_UNKNOWN"})

_CONFIRM_CHALLENGE_KEY_PREFIX = "__confirm_challenge__:"
_CONFIRM_TOKEN_KEY_PREFIX = "__confirm_token__:"  # noqa: S105

PAYLOAD_FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "csrf",
    "sessiontoken",
    "session_token",
    "password",
    "passwd",
    "secret",
    "apikey",
    "api_key",
    "internalstate",
    "internal_state",
    "otherextensionstorage",
    "other_extension_storage",
)


def _requires_confirmation(capability_id: str) -> bool:
    mode = CAPABILITY_CONFIRMATION_MODES.get(capability_id)
    if mode in ("always", "conditional"):
        return True
    return CAPABILITY_APPROVAL_TIERS.get(capability_id) == "user_confirm"


def _token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _auth_session_binding_matches(stored: Any, provided: str | None) -> bool:
    if stored is None and provided is None:
        return True
    if isinstance(stored, str) and isinstance(provided, str):
        return hmac.compare_digest(stored, provided)
    return False


def validate_operation_id(raw: Any, *, required: bool = False) -> str | None:
    """Validate optional or required operationId / Idempotency-Key (1 <= len <= 120)."""
    if raw is None:
        if required:
            raise UiCustomizationV2Error("INVALID_OPERATION_ID", 422, {"maxLength": MAX_OPERATION_ID_LENGTH})
        return None
    if not isinstance(raw, str):
        raise UiCustomizationV2Error("INVALID_OPERATION_ID", 422, {"maxLength": MAX_OPERATION_ID_LENGTH})
    trimmed = raw.strip()
    if not trimmed:
        if required:
            raise UiCustomizationV2Error("INVALID_OPERATION_ID", 422, {"maxLength": MAX_OPERATION_ID_LENGTH})
        return None
    if len(trimmed) > MAX_OPERATION_ID_LENGTH:
        raise UiCustomizationV2Error(
            "INVALID_OPERATION_ID",
            422,
            {"maxLength": MAX_OPERATION_ID_LENGTH, "length": len(trimmed)},
        )
    return trimmed


def _lease_matches(
    rec: Mapping[str, Any],
    *,
    lease_token: str | None,
    execution_generation: int | None,
) -> bool:
    if lease_token is not None:
        stored_lease = rec.get("leaseToken")
        if not isinstance(stored_lease, str) or not hmac.compare_digest(stored_lease, lease_token):
            return False
    if execution_generation is not None:
        stored_gen = rec.get("executionGeneration")
        if not isinstance(stored_gen, int) or stored_gen != int(execution_generation):
            return False
    return True


def _sanitize_preview_text(text: str, *, max_len: int = 160) -> str:
    cleaned = redact_prompt_secrets(text)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return f"{cleaned[: max_len - 1].rstrip()}…"
    return cleaned


def _extract_safe_resource_id(obj: Mapping[str, Any] | None) -> str | None:
    if not isinstance(obj, Mapping):
        return None
    for key in ("messageId", "summaryMessageId", "taskId", "id", "channelId"):
        raw = obj.get(key)
        if isinstance(raw, str):
            trimmed = raw.strip()
            if 1 <= len(trimmed) <= 128:
                return trimmed
    return None


def build_confirmation_preview(
    capability_id: str,
    extension_id: str,
    validated_body: Mapping[str, Any],
    payload_sha256: str,
) -> dict[str, Any]:
    """Build a sanitized, typed, human-readable confirmationPreview dict (R12-01)."""
    if capability_id == "context.compact.run":
        raw_target = validated_body.get("channelId") or validated_body.get("chatId")
        target_id = (
            _sanitize_preview_text(str(raw_target), max_len=80)
            if isinstance(raw_target, str) and raw_target.strip()
            else None
        )
        target = f"Channel {target_id}" if target_id else "Active conversation channel"
        destination = f"{target} context history"
        ratio_raw = validated_body.get("targetRatio")
        ratio_str = (
            f"{round(float(ratio_raw) * 100)}%"
            if isinstance(ratio_raw, (int, float)) and not isinstance(ratio_raw, bool)
            else "Default"
        )
        summary = (
            f"Compact and summarize message history for {target} (target ratio: {ratio_str})."
            if ratio_raw is not None
            else f"Compact and summarize message history for {target}."
        )
        return {
            "actionTitle": "Compact Conversation Context",
            "summary": summary,
            "target": target,
            "destination": destination,
            "sideEffects": [
                "Summarizes older messages in the target channel",
                "Appends a system compaction summary message",
                "May trigger a background compaction task",
            ],
            "riskLevel": "medium",
            "structuredFields": [
                {"label": "Capability", "value": capability_id},
                {"label": "Extension", "value": extension_id},
                {"label": "Target Channel", "value": target},
                {"label": "Target Ratio", "value": ratio_str},
            ],
            "capabilityId": capability_id,
            "extensionId": extension_id,
            "payloadSha256": payload_sha256,
        }

    if capability_id == "chat.messages.send":
        raw_text = str(validated_body.get("text") or "")
        text_preview = _sanitize_preview_text(raw_text, max_len=140) or "(empty message)"
        raw_channel = validated_body.get("channelId") or validated_body.get("chatId")
        raw_thread = validated_body.get("threadId")
        channel_str = (
            _sanitize_preview_text(str(raw_channel), max_len=80)
            if isinstance(raw_channel, str) and raw_channel.strip()
            else None
        )
        thread_str = (
            _sanitize_preview_text(str(raw_thread), max_len=80)
            if isinstance(raw_thread, str) and raw_thread.strip()
            else None
        )
        if channel_str and thread_str:
            target = f"Channel {channel_str} (Thread {thread_str})"
            destination = f"Channel {channel_str} / Thread {thread_str}"
        elif channel_str:
            target = f"Channel {channel_str}"
            destination = f"Channel {channel_str}"
        else:
            target = "Active chat channel"
            destination = "Active workspace chat channel"
        fields: list[dict[str, str]] = [
            {"label": "Capability", "value": capability_id},
            {"label": "Extension", "value": extension_id},
            {"label": "Destination", "value": destination},
        ]
        if thread_str:
            fields.append({"label": "Thread", "value": thread_str})
        fields.append({"label": "Message Preview", "value": text_preview})
        fields.append({"label": "Character Count", "value": str(len(raw_text))})
        return {
            "actionTitle": "Send Chat Message",
            "summary": f'Send message to {destination}: "{text_preview}"',
            "target": target,
            "destination": destination,
            "sideEffects": [
                "Posts a new user message to the destination channel",
                "Message becomes visible in workspace chat history and may trigger assistant responses",
            ],
            "riskLevel": "high",
            "structuredFields": fields,
            "capabilityId": capability_id,
            "extensionId": extension_id,
            "payloadSha256": payload_sha256,
        }

    # Safe generic typed fallback for any other confirm-required capability
    raw_target = (
        validated_body.get("channelId")
        or validated_body.get("chatId")
        or validated_body.get("key")
        or validated_body.get("route")
    )
    target = (
        _sanitize_preview_text(str(raw_target), max_len=80)
        if isinstance(raw_target, str) and raw_target.strip()
        else "Current workspace"
    )
    destination = "Current workspace"
    generic_fields: list[dict[str, str]] = [
        {"label": "Capability", "value": capability_id},
        {"label": "Extension", "value": extension_id},
    ]
    for k in sorted(validated_body.keys()):
        if len(generic_fields) >= 8:
            break
        v = validated_body[k]
        if isinstance(v, (str, int, float, bool)):
            generic_fields.append({"label": str(k), "value": _sanitize_preview_text(str(v), max_len=120)})
    return {
        "actionTitle": f"Confirm {capability_id}",
        "summary": f"Allow extension {extension_id} to execute {capability_id} on {target}.",
        "target": target,
        "destination": destination,
        "sideEffects": ["Executes a privileged workspace capability with explicit user confirmation"],
        "riskLevel": "medium",
        "structuredFields": generic_fields,
        "capabilityId": capability_id,
        "extensionId": extension_id,
        "payloadSha256": payload_sha256,
    }


_ALLOWED_SIDE_EFFECT_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "status",
        "outcomeClassification",
        "resourceId",
        "channelId",
        "operationKey",
        "httpStatus",
        "error",
        "completedAt",
        "createdAt",
    }
)


def _build_v2_guard_key(extension_id: str, operation_id: str) -> str:
    """Build a collision-free <=256-char guard_key that NEVER starts with '__confirm_' (P1-02)."""
    ext = extension_id.strip()
    op = operation_id.strip()
    raw = f"{ext}:{op}"
    if len(raw) <= 256 and not raw.startswith("__confirm_"):
        return raw
    digest = hashlib.sha256(f"{len(ext)}:{ext}:{op}".encode()).hexdigest()
    return f"v2k:{digest}"


def _build_downstream_op_key(namespace: str, extension_id: str, operation_id: str, extra: str = "") -> str:
    """Build a collision-free <=64-char downstream idempotency key scoped by extensionId + operationId (P1-02)."""
    ns = namespace.strip()
    ext = extension_id.strip()
    op = operation_id.strip()
    ex = extra.strip()
    digest = hashlib.sha256(f"{len(ext)}:{ext}:{len(op)}:{op}:{ex}".encode()).hexdigest()[:40]
    return f"v2:{ns}:{digest}"


def _sanitize_side_effects(raw: Any) -> list[dict[str, Any]] | None:
    """Return a secret-free list of side-effect records containing only safe scalar metadata."""
    if not isinstance(raw, list):
        return None
    sanitized: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        clean: dict[str, Any] = {}
        for k in _ALLOWED_SIDE_EFFECT_KEYS:
            if k not in item:
                continue
            v = item[k]
            if v is None or isinstance(v, (str, int, bool)):
                clean[k] = v
        if clean:
            sanitized.append(clean)
    return sanitized


def _accepts_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _scope_dict(scope: Scope | None) -> dict[str, str] | None:
    if scope is None:
        return None
    return {
        "tenantId": str(scope.tenant_id),
        "userId": str(scope.user_id),
        "workspaceId": str(scope.workspace_id),
    }


def _format_operation_receipt(
    *,
    operation_key: str,
    rec: Mapping[str, Any] | None,
    is_expired: bool = False,
    updated_at: str | None = None,
    expires_at: str | None = None,
    scope: Scope | None = None,
    extension_id: str | None = None,
) -> dict[str, Any]:
    scope_obj = _scope_dict(scope)
    if rec is None:
        out_nf: dict[str, Any] = {
            "status": "NOT_FOUND",
            "operationName": "ui.v2.capability",
            "operationKey": operation_key,
            "operationId": operation_key,
            "extensionId": extension_id,
            "capabilityId": None,
            "payloadSha256": None,
            "artifactSha256": None,
            "httpStatus": None,
            "resourceId": None,
            "completedAt": None,
            "expiresAt": None,
            "authoritativeProof": False,
            "absenceProvesNotExecuted": False,
            "outcomeClassification": "OUTCOME_UNKNOWN",
            "reconciliationStatus": None,
            "failureStage": None,
            "downstreamCommitted": None,
            "result": None,
        }
        if scope_obj is not None:
            out_nf["scope"] = scope_obj
        return out_nf
    state = str(rec.get("state") or "COMPLETED")
    env = rec.get("envelope") if isinstance(rec.get("envelope"), Mapping) else None
    raw_res = env.get("result") if isinstance(env, Mapping) and isinstance(env.get("result"), Mapping) else None
    res_id = (
        str(rec["downstreamRef"]).strip()
        if isinstance(rec.get("downstreamRef"), str) and str(rec["downstreamRef"]).strip()
        else _extract_safe_resource_id(raw_res)
    )
    recon = str(rec["reconciliationStatus"]) if rec.get("reconciliationStatus") is not None else None
    failure_stage = str(rec["failureStage"]) if rec.get("failureStage") is not None else None
    downstream_committed = bool(rec["downstreamCommitted"]) if rec.get("downstreamCommitted") is not None else None
    resolved_op_id = str(rec.get("operationId") or operation_key)
    resolved_ext_id = str(rec["extensionId"]) if rec.get("extensionId") is not None else extension_id
    base: dict[str, Any] = {
        "operationName": "ui.v2.capability",
        "operationKey": resolved_op_id,
        "operationId": resolved_op_id,
        "extensionId": resolved_ext_id,
        "capabilityId": str(rec["capabilityId"]) if rec.get("capabilityId") is not None else None,
        "payloadSha256": str(rec["payloadSha256"]) if rec.get("payloadSha256") is not None else None,
        "artifactSha256": str(rec["artifactSha256"]) if rec.get("artifactSha256") is not None else None,
        "resourceId": res_id,
        "authoritativeProof": True,
        "absenceProvesNotExecuted": False,
        "failureStage": failure_stage,
        "downstreamCommitted": downstream_committed,
    }
    if scope_obj is not None:
        base["scope"] = scope_obj
    if isinstance(rec.get("executionGeneration"), int):
        base["executionGeneration"] = int(rec["executionGeneration"])
    sanitized_se = _sanitize_side_effects(rec.get("sideEffects"))
    if sanitized_se is not None:
        base["sideEffects"] = sanitized_se
    if isinstance(rec.get("nonExecutionProof"), Mapping):
        base["nonExecutionProof"] = copy.deepcopy(dict(rec["nonExecutionProof"]))
    if state == "IN_PROGRESS":
        return {
            **base,
            "status": "IN_PROGRESS",
            "outcomeClassification": "IN_PROGRESS",
            "httpStatus": None,
            "completedAt": None,
            "expiresAt": None,
            "reconciliationStatus": recon or "PENDING",
            "result": None,
        }
    if state == "OUTCOME_UNKNOWN":
        return {
            **base,
            "status": "OUTCOME_UNKNOWN",
            "outcomeClassification": "OUTCOME_UNKNOWN",
            "httpStatus": None,
            "completedAt": None,
            "expiresAt": None,
            "reconciliationStatus": recon or "PENDING",
            "result": None,
        }
    if state == "RECONCILED_NOT_EXECUTED":
        return {
            **base,
            "status": "RECONCILED_NOT_EXECUTED",
            "outcomeClassification": "COMMITTED_FAILURE",
            "httpStatus": 409,
            "completedAt": str(rec.get("reconciledAt") or updated_at or "") or None,
            "expiresAt": expires_at,
            "reconciliationStatus": recon or "RECONCILED_NOT_EXECUTED",
            "result": None,
        }
    if is_expired:
        return {
            **base,
            "status": "EXPIRED",
            "outcomeClassification": "OUTCOME_UNKNOWN",
            "httpStatus": None,
            "completedAt": str(rec.get("completedAt") or updated_at or "") or None,
            "expiresAt": expires_at,
            "reconciliationStatus": recon or "NONE",
            "result": None,
        }
    if state == "FAILED" or str(rec.get("outcomeClassification") or "") == "COMMITTED_FAILURE":
        raw_http = rec.get("httpStatus")
        fail_http = (
            int(raw_http) if isinstance(raw_http, int) and not isinstance(raw_http, bool) and raw_http >= 400 else 502
        )
        return {
            **base,
            "status": "COMMITTED",
            "outcomeClassification": "COMMITTED_FAILURE",
            "httpStatus": fail_http,
            "completedAt": str(rec.get("reconciledAt") or rec.get("completedAt") or updated_at or "") or None,
            "expiresAt": expires_at,
            "reconciliationStatus": recon or "RECONCILED_FAILED",
            "result": None,
        }
    return {
        **base,
        "status": "COMMITTED",
        "outcomeClassification": "COMMITTED_SUCCESS",
        "httpStatus": 200,
        "completedAt": str(rec.get("completedAt") or updated_at or "") or None,
        "expiresAt": expires_at,
        "reconciliationStatus": recon or "NONE",
        "result": copy.deepcopy(dict(raw_res)) if isinstance(raw_res, Mapping) else None,
    }


class DiagnosticSeverity(StrEnum):
    INFO = "INFO"
    AUTO_RESOLVED = "AUTO_RESOLVED"
    WARNING = "WARNING"
    USER_DECISION = "USER_DECISION"
    BLOCKED = "BLOCKED"


class UiCustomizationV2Error(Exception):
    """Domain error mapped cleanly to HTTP status codes by FastAPI routes."""

    def __init__(self, code: str, http_status: int = 400, detail: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.http_status = http_status
        self.detail = detail or {}


def _normalize_canonical_json(obj: Any) -> Any:
    """Normalize whole-number floats (e.g. 1.0 -> 1, -0.0 -> 0) and reject non-finite floats (P2-3)."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, str)):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise UiCustomizationV2Error("NON_FINITE_NUMBER", 422)
        if obj.is_integer():
            return int(obj)
        return obj
    if isinstance(obj, dict):
        return {str(k): _normalize_canonical_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_canonical_json(v) for v in obj]
    return obj


def canonical_sha256(obj: Any) -> str:
    normalized = _normalize_canonical_json(obj)
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def redact_prompt_secrets(text: str) -> str:
    out = text
    for pat in SECRET_REDACT_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _utc_epoch_s() -> float:
    return time.monotonic()


def _iso(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.isoformat()
    return str(v)


def _normalize_semver_str(v: str) -> str:
    s = v.strip()
    parts = s.split(".")
    if len(parts) == 2 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.0"
    return s


def _validate_theme_manifest_v2(extension_id: str, manifest: Mapping[str, Any]) -> None:
    """Strict P1-1 validator for client-theme manifests (reserved prefix, token allowlist, contrast, no URLs/XSS)."""
    if not isinstance(extension_id, str) or not EXTENSION_ID_RE.fullmatch(extension_id):
        raise UiCustomizationV2Error("NAMESPACE_VIOLATION", 422, {"extensionId": extension_id})
    if any(extension_id.lower().startswith(p) for p in RESERVED_NAMESPACE_PREFIXES):
        raise UiCustomizationV2Error("NAMESPACE_VIOLATION", 422, {"extensionId": extension_id})
    if not isinstance(manifest, Mapping):
        raise UiCustomizationV2Error("INVALID_THEME_MANIFEST", 422)

    if "schemaVersion" in manifest:
        sv = manifest["schemaVersion"]
        if type(sv) is not int or sv != 2:
            raise UiCustomizationV2Error("INVALID_SCHEMA_VERSION", 422)
    if "tier" in manifest:
        tier = manifest["tier"]
        if type(tier) is not int or tier not in (0, 1):
            raise UiCustomizationV2Error("FORBIDDEN_TIER", 422)
    if "extensionId" in manifest and manifest["extensionId"] != extension_id:
        raise UiCustomizationV2Error("NAMESPACE_VIOLATION", 422, {"detail": "extensionId mismatch"})

    for k in manifest:
        if k not in THEME_MANIFEST_TOP_KEYS:
            raise UiCustomizationV2Error("INVALID_THEME_MANIFEST", 422, {"unknownField": k})

    # Recursive scan for prototype keys, HTML/JS injection, and external URLs
    stack: list[Any] = [manifest]
    while stack:
        cur = stack.pop()
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, str):
                    if k in _PROTO_POLLUTION_KEYS:
                        raise UiCustomizationV2Error("INVALID_THEME_MANIFEST", 422, {"forbiddenKey": k})
                    if any(pat.search(k) for pat in _THEME_UNSAFE_PATTERNS):
                        raise UiCustomizationV2Error("UNSAFE_THEME_CONTENT", 422)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str) and any(pat.search(cur) for pat in _THEME_UNSAFE_PATTERNS):
            raise UiCustomizationV2Error("UNSAFE_THEME_CONTENT", 422)

    colors = manifest.get("colors")
    if colors is None and isinstance(manifest.get("tokens"), Mapping):
        colors = manifest["tokens"].get("colors") or manifest["tokens"]
    if not isinstance(colors, Mapping) or not colors:
        raise UiCustomizationV2Error("INVALID_THEME_MANIFEST", 422, {"detail": "colors mapping required"})

    for ck, cv in colors.items():
        if ck not in ALLOWED_THEME_COLOR_KEYS:
            raise UiCustomizationV2Error("INVALID_THEME_TOKEN", 422, {"token": ck})
        if not isinstance(cv, str) or not _HEX_COLOR_RE.fullmatch(cv):
            raise UiCustomizationV2Error("THEME_INVALID_COLORS", 422, {"token": ck})

    fg = colors.get("text") or colors.get("foreground")
    bg = colors.get("background")
    if isinstance(fg, str) and isinstance(bg, str):
        try:
            ratio = contrast_ratio(fg, bg)
        except Exception as exc:
            raise UiCustomizationV2Error("THEME_INVALID_COLORS", 422) from exc
        if ratio < 4.5:
            raise UiCustomizationV2Error(
                "THEME_CONTRAST_TOO_LOW",
                422,
                {"contrastRatio": round(ratio, 2), "minContrastRatio": 4.5},
            )


def _estimate_expanded_surface_nodes(surf: Mapping[str, Any]) -> tuple[int, int]:
    """Return (raw_node_count, expanded_node_count) accounting for repeat.maxItems."""
    nodes = surf.get("nodes")
    if not isinstance(nodes, list):
        return 0, 0
    raw_count = len(nodes)
    node_map: dict[str, Mapping[str, Any]] = {}
    for n in nodes:
        if isinstance(n, Mapping) and isinstance(n.get("id"), str):
            node_map[n["id"]] = n
    root = surf.get("root")
    if not isinstance(root, str) or root not in node_map:
        return raw_count, raw_count

    expanded = 0
    visited_guard = 0
    stack: list[tuple[str, int]] = [(root, 1)]
    while stack:
        nid, mult = stack.pop()
        visited_guard += 1
        if visited_guard > MAX_NODES * 4:
            break
        node = node_map.get(nid)
        if node is None:
            continue
        expanded += mult
        child_mult = mult
        rep = node.get("repeat")
        if isinstance(rep, Mapping):
            mi = rep.get("maxItems", MAX_REPEAT_ITEMS_PER_NODE)
            if type(mi) is int and mi >= 1:
                child_mult = mult * mi
        children = node.get("children")
        if isinstance(children, list):
            for cid in children:
                if isinstance(cid, str):
                    stack.append((cid, child_mult))
    return raw_count, expanded


# ---------------------------------------------------------------------------
# 1. Compatibility Engine (11 Categories + Deterministic CompositionPlan)
# ---------------------------------------------------------------------------


def compute_cascade_dependents(
    target_extension_id: str,
    dependency_edges: list[tuple[str, str, bool]],
) -> list[str]:
    """Return sorted transitive dependents of ``target_extension_id`` (required edges).

    Each edge is ``(dependent_ext_id, depends_on_ext_id, optional)``.
    """
    rev: dict[str, list[str]] = {}
    for dep_ext, target_ext, optional in dependency_edges:
        if optional:
            continue
        rev.setdefault(target_ext, []).append(dep_ext)

    visited: set[str] = set()
    stack = list(rev.get(target_extension_id, []))
    while stack:
        cur = stack.pop()
        if cur in visited or cur == target_extension_id:
            continue
        visited.add(cur)
        stack.extend(rev.get(cur, []))
    return sorted(visited)


def _detect_directed_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    """Iterative cycle detection returning cycle path if a directed cycle exists."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    for start in sorted(graph.keys()):
        if state.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        path: list[str] = [start]
        state[start] = 1
        while stack:
            node, idx = stack[-1]
            neighbors = sorted(graph.get(node, []))
            if idx < len(neighbors):
                stack[-1] = (node, idx + 1)
                nxt = neighbors[idx]
                st = state.get(nxt, 0)
                if st == 1:
                    cyc_start = path.index(nxt)
                    return [*path[cyc_start:], nxt]
                if st == 0:
                    state[nxt] = 1
                    path.append(nxt)
                    stack.append((nxt, 0))
            else:
                state[node] = 2
                stack.pop()
                path.pop()
    return None


def compose_configuration(
    releases: list[dict[str, Any]],
    *,
    theme: dict[str, Any] | None = None,
    platform: str = "desktop_egui",
    exclusive_owners: Mapping[str, str] | None = None,
    host_policy_version: str = "2.0",
) -> dict[str, Any]:
    """Deterministic Platform 2.0 Compatibility Engine & Composition Planner.

    Covers all 11 conflict categories from ``compatibility-matrix.md`` and
    produces a canonical ``CompositionPlan`` with deterministic ``snapshotSha256``.
    """
    diagnostics: list[dict[str, Any]] = []

    def add_diag(
        severity: DiagnosticSeverity,
        category: int,
        code: str,
        message: str,
        **extra: Any,
    ) -> None:
        item = {
            "severity": severity.value,
            "category": category,
            "code": code,
            "message": message,
        }
        item.update(extra)
        diagnostics.append(item)

    sorted_releases = sorted(
        releases,
        key=lambda r: (str(r.get("extensionId", "")), str(r.get("releaseId", ""))),
    )

    # Category 10: Active extension caps (soft 16, hard 24)
    if len(sorted_releases) > HARD_ACTIVE_EXTENSIONS_CAP:
        add_diag(
            DiagnosticSeverity.BLOCKED,
            10,
            "HARD_ACTIVE_EXTENSIONS_CAP_EXCEEDED",
            f"active extensions {len(sorted_releases)} exceeds hard cap {HARD_ACTIVE_EXTENSIONS_CAP}",
        )
    elif len(sorted_releases) > SOFT_ACTIVE_EXTENSIONS_CAP:
        add_diag(
            DiagnosticSeverity.WARNING,
            10,
            "SOFT_ACTIVE_EXTENSIONS_CAP_EXCEEDED",
            f"active extensions {len(sorted_releases)} exceeds soft cap {SOFT_ACTIVE_EXTENSIONS_CAP}",
        )

    # Category 3: Theme exclusivity & WCAG AA 4.5:1 floor
    theme_sha: str | None = None
    if theme is not None:
        theme_manifest = (
            theme.get("manifest") if isinstance(theme.get("manifest"), Mapping) else theme.get("artifact", theme)
        )
        theme_sha = str(theme.get("artifactSha256") or canonical_sha256(theme_manifest))
        if isinstance(theme_manifest, Mapping):
            t_ext_id = str(theme.get("extensionId") or theme_manifest.get("extensionId") or "")
            if t_ext_id:
                try:
                    _validate_theme_manifest_v2(t_ext_id, theme_manifest)
                except UiCustomizationV2Error as exc:
                    add_diag(DiagnosticSeverity.BLOCKED, 3, exc.code, str(exc.detail or exc.code))
            else:
                colors = theme_manifest.get("colors")
                if isinstance(colors, Mapping):
                    fg = colors.get("text") or colors.get("foreground")
                    bg = colors.get("background")
                    if isinstance(fg, str) and isinstance(bg, str):
                        try:
                            ratio = contrast_ratio(fg, bg)
                            if ratio < 4.5:
                                add_diag(
                                    DiagnosticSeverity.BLOCKED,
                                    3,
                                    "THEME_CONTRAST_TOO_LOW",
                                    f"theme text/background contrast {ratio:.2f}:1 below WCAG AA 4.5:1 floor",
                                )
                        except Exception:
                            add_diag(
                                DiagnosticSeverity.BLOCKED, 3, "THEME_INVALID_COLORS", "invalid theme color format"
                            )

    norm_host_ver = _normalize_semver_str(host_policy_version)

    # Indexing structures for cross-extension checks
    ext_by_id: dict[str, dict[str, Any]] = {}
    seen_routes: dict[str, str] = {}
    seen_commands: dict[str, str] = {}
    seen_shortcuts: dict[str, list[str]] = {}
    slot_entries: dict[str, list[dict[str, Any]]] = {}
    exclusive_claimants: dict[str, list[str]] = {}
    dep_graph: dict[str, list[str]] = {}
    event_pub_by_topic: dict[str, list[str]] = {}
    event_sub_by_topic: dict[str, list[str]] = {}
    total_event_subs = 0
    global_nodes = 0
    active_ids: list[str] = []

    for rel in sorted_releases:
        ext_id = str(rel.get("extensionId", ""))
        manifest = rel.get("manifest") if isinstance(rel.get("manifest"), Mapping) else rel.get("artifact", {})
        if not isinstance(manifest, Mapping):
            add_diag(
                DiagnosticSeverity.BLOCKED,
                8,
                "INVALID_MANIFEST",
                f"{ext_id}: manifest must be object",
                extensionId=ext_id,
            )
            continue

        # Category 1: Duplicate extensionId & reserved prefixes
        if ext_id in ext_by_id:
            add_diag(
                DiagnosticSeverity.BLOCKED,
                1,
                "DUPLICATE_EXTENSION_ID",
                f"duplicate extensionId: {ext_id}",
                extensionId=ext_id,
            )
            continue
        if any(ext_id.lower().startswith(p) for p in RESERVED_NAMESPACE_PREFIXES):
            add_diag(
                DiagnosticSeverity.BLOCKED,
                1,
                "RESERVED_NAMESPACE_PREFIX",
                f"reserved extensionId prefix: {ext_id}",
                extensionId=ext_id,
            )
            continue
        ext_by_id[ext_id] = rel

        # Category 8: Manifest v2 validation (protected slots, invoke_tool, canonical capabilities, Tier 2)
        mres = validate_manifest_v2(manifest)
        if not mres.valid:
            add_diag(
                DiagnosticSeverity.BLOCKED,
                8,
                mres.reject_code.value if mres.reject_code else "INVALID_MANIFEST",
                mres.message or "manifest validation failed",
                extensionId=ext_id,
            )
            continue

        # Category 11 (P1-5): minHostVersion enforcement
        mhv = manifest.get("minHostVersion")
        if isinstance(mhv, str) and mhv.strip():
            try:
                if compare_semver(norm_host_ver, _normalize_semver_str(mhv)) < 0:
                    add_diag(
                        DiagnosticSeverity.BLOCKED,
                        11,
                        "HOST_VERSION_TOO_OLD",
                        f"{ext_id} requires minHostVersion {mhv}, host is {host_policy_version}",
                        extensionId=ext_id,
                        minHostVersion=mhv,
                        hostPolicyVersion=host_policy_version,
                    )
                    continue
            except SemVerError as exc:
                add_diag(DiagnosticSeverity.BLOCKED, 11, "INVALID_SEMVER", str(exc), extensionId=ext_id)
                continue

        # Category 11: Platform compatibility
        plats = manifest.get("platforms")
        if isinstance(plats, list) and plats and platform not in plats:
            add_diag(
                DiagnosticSeverity.WARNING,
                11,
                "PLATFORM_DEGRADED_SKIP",
                f"{ext_id} does not declare platform {platform}; skipped on this platform",
                extensionId=ext_id,
            )
            continue

        active_ids.append(ext_id)
        contributes = manifest.get("contributes", {})
        if not isinstance(contributes, Mapping):
            contributes = {}

        # Category 2 & 8 & 9 & 10: Slots & surface expanded node counts
        for slot in contributes.get("slots", []):
            slot_id = str(slot.get("slotId", ""))
            if any(slot_id.lower().startswith(p) for p in PROTECTED_SLOT_PREFIXES):
                add_diag(
                    DiagnosticSeverity.BLOCKED,
                    8,
                    "PROTECTED_SLOT_FORBIDDEN",
                    f"{ext_id} targets protected slot {slot_id}",
                    extensionId=ext_id,
                )
                continue
            if slot_id not in STABLE_SLOT_IDS:
                add_diag(
                    DiagnosticSeverity.BLOCKED,
                    8,
                    "UNKNOWN_SLOT_ID",
                    f"{ext_id} targets unknown slot {slot_id}",
                    extensionId=ext_id,
                )
                continue

            if slot_id in EXCLUSIVE_SLOT_IDS:
                exclusive_claimants.setdefault(slot_id, []).append(ext_id)

            # Node budget accounting (P1-5: account for repeat expansion!)
            surf = slot.get("surface")
            if isinstance(surf, Mapping) and isinstance(surf.get("nodes"), list):
                raw_count, exp_count = _estimate_expanded_surface_nodes(surf)
                if raw_count > MAX_NODES:
                    add_diag(
                        DiagnosticSeverity.BLOCKED,
                        10,
                        "MAX_NODES_EXCEEDED",
                        f"{ext_id} exceeds {MAX_NODES} nodes",
                        extensionId=ext_id,
                    )
                if exp_count > MAX_EXPANDED_NODES_PER_SURFACE:
                    add_diag(
                        DiagnosticSeverity.BLOCKED,
                        10,
                        "REPEAT_EXPANSION_LIMIT_EXCEEDED",
                        f"{ext_id} expanded nodes {exp_count} exceeds {MAX_EXPANDED_NODES_PER_SURFACE}",
                        extensionId=ext_id,
                    )
                global_nodes += exp_count
            else:
                global_nodes += 4  # conservative default for surfaceRef

            # Category 9: Mobile adaptive check
            if platform in ("android", "ios") and slot_id == "workspace.panels":
                add_diag(
                    DiagnosticSeverity.AUTO_RESOLVED,
                    9,
                    "MOBILE_ADAPTIVE_SHEET",
                    f"{ext_id} panel adapted to mobile bottom sheet",
                    extensionId=ext_id,
                    slotId=slot_id,
                )

            slot_entries.setdefault(slot_id, []).append(
                {
                    "extensionId": ext_id,
                    "contributionId": str(slot.get("contributionId", "")),
                    "priorityGroup": str(slot.get("priorityGroup", "standard")),
                    "orderWeight": int(slot.get("orderWeight", 0)),
                    "title": str(slot.get("title", "")),
                    "surfaceRef": slot.get("surfaceRef"),
                }
            )

        # Category 1 & 4: Commands & keybinding collisions
        for cmd in contributes.get("commands", []):
            cid = str(cmd.get("commandId", ""))
            if cid in seen_commands:
                add_diag(
                    DiagnosticSeverity.BLOCKED,
                    1,
                    "DUPLICATE_COMMAND_ID",
                    f"duplicate commandId {cid}",
                    extensionId=ext_id,
                )
            else:
                seen_commands[cid] = ext_id
            kb = cmd.get("keybinding")
            if isinstance(kb, str) and kb.strip():
                norm_kb = kb.strip().lower()
                if norm_kb in HOST_RESERVED_SHORTCUTS:
                    add_diag(
                        DiagnosticSeverity.BLOCKED,
                        4,
                        "HOST_SHORTCUT_RESERVED",
                        f"{ext_id} collides with host shortcut {kb}",
                        extensionId=ext_id,
                    )
                else:
                    seen_shortcuts.setdefault(norm_kb, []).append(ext_id)

        # Category 1: Route collisions
        for route in contributes.get("routes", []):
            rpath = str(route.get("path", ""))
            if rpath in seen_routes:
                add_diag(
                    DiagnosticSeverity.BLOCKED,
                    1,
                    "DUPLICATE_ROUTE_PATH",
                    f"duplicate route {rpath}",
                    extensionId=ext_id,
                )
            else:
                seen_routes[rpath] = ext_id

        # Category 5: Storage quota metadata check
        kv_meta = rel.get("storageQuota")
        if isinstance(kv_meta, Mapping) and (
            int(kv_meta.get("bytes", 0)) > MAX_KV_BYTES_PER_EXT or int(kv_meta.get("keys", 0)) > MAX_KV_KEYS_PER_EXT
        ):
            add_diag(
                DiagnosticSeverity.BLOCKED,
                5,
                "STORAGE_QUOTA_EXCEEDED",
                f"{ext_id} exceeds 64 KiB / 32 keys KV quota",
                extensionId=ext_id,
            )

        # Category 7: Event pub/sub static cycle & subscription caps
        ev_cfg = rel.get("events")
        if isinstance(ev_cfg, Mapping):
            pubs = ev_cfg.get("publishes", [])
            subs = ev_cfg.get("subscribes", [])
            if isinstance(subs, list):
                if len(subs) > MAX_EVENT_SUBS_PER_EXT:
                    add_diag(
                        DiagnosticSeverity.BLOCKED,
                        7,
                        "EVENT_SUB_EXT_CAP_EXCEEDED",
                        f"{ext_id} exceeds {MAX_EVENT_SUBS_PER_EXT} event subs",
                        extensionId=ext_id,
                    )
                total_event_subs += len(subs)
                for topic in subs:
                    event_sub_by_topic.setdefault(str(topic), []).append(ext_id)
            if isinstance(pubs, list):
                for topic in pubs:
                    event_pub_by_topic.setdefault(str(topic), []).append(ext_id)

    # Category 10: Global expanded node cap
    if global_nodes > MAX_GLOBAL_EXPANDED_NODES:
        add_diag(
            DiagnosticSeverity.BLOCKED,
            10,
            "GLOBAL_EXPANDED_NODES_EXCEEDED",
            f"global active nodes {global_nodes} exceeds {MAX_GLOBAL_EXPANDED_NODES}",
        )

    # Category 7: Global event subs & static directed cycle check
    if total_event_subs > MAX_GLOBAL_EVENT_SUBS:
        add_diag(
            DiagnosticSeverity.BLOCKED,
            7,
            "EVENT_SUB_GLOBAL_CAP_EXCEEDED",
            f"global event subs {total_event_subs} exceeds {MAX_GLOBAL_EVENT_SUBS}",
        )

    event_graph: dict[str, list[str]] = {}
    for topic, publishers in event_pub_by_topic.items():
        subscribers = event_sub_by_topic.get(topic, [])
        for pub in publishers:
            for sub in subscribers:
                event_graph.setdefault(pub, []).append(sub)
    ev_cycle = _detect_directed_cycle(event_graph)
    if ev_cycle is not None:
        add_diag(
            DiagnosticSeverity.BLOCKED,
            7,
            "EVENT_CYCLE_DETECTED",
            f"static event pub/sub cycle detected: {' -> '.join(ev_cycle)}",
            cycle=ev_cycle,
        )

    # Category 6: Dependencies, SemVer 2.0.0 ranges, cycles, and explicit conflicts
    for ext_id, rel in sorted(ext_by_id.items()):
        manifest = rel.get("manifest") if isinstance(rel.get("manifest"), Mapping) else rel.get("artifact", {})
        if not isinstance(manifest, Mapping):
            continue
        deps = manifest.get("dependencies", {})
        if isinstance(deps, Mapping):
            for dep_id, req_spec in sorted(deps.items()):
                optional = False
                req_str = req_spec
                if isinstance(req_spec, Mapping):
                    req_str = str(req_spec.get("range", "*"))
                    optional = bool(req_spec.get("optional", False))
                dep_graph.setdefault(ext_id, []).append(dep_id)
                if dep_id not in ext_by_id:
                    sev = DiagnosticSeverity.WARNING if optional else DiagnosticSeverity.BLOCKED
                    add_diag(
                        sev,
                        6,
                        "MISSING_DEPENDENCY",
                        f"{ext_id} depends on missing {dep_id}",
                        extensionId=ext_id,
                        dependency=dep_id,
                    )
                else:
                    dep_ver = str(
                        ext_by_id[dep_id].get("version") or ext_by_id[dep_id].get("manifest", {}).get("version", "")
                    )
                    try:
                        if not matches_req(dep_ver, str(req_str)):
                            add_diag(
                                DiagnosticSeverity.BLOCKED,
                                6,
                                "SEMVER_RANGE_UNSATISFIED",
                                f"{ext_id} requires {dep_id} {req_str}, found {dep_ver}",
                                extensionId=ext_id,
                                dependency=dep_id,
                            )
                    except SemVerError as exc:
                        add_diag(DiagnosticSeverity.BLOCKED, 6, "INVALID_SEMVER", str(exc), extensionId=ext_id)

        conflicts = manifest.get("conflicts", {})
        if isinstance(conflicts, Mapping):
            for conf_id, req_str in sorted(conflicts.items()):
                if conf_id in ext_by_id:
                    conf_ver = str(
                        ext_by_id[conf_id].get("version") or ext_by_id[conf_id].get("manifest", {}).get("version", "")
                    )
                    try:
                        if matches_req(conf_ver, str(req_str)):
                            add_diag(
                                DiagnosticSeverity.BLOCKED,
                                6,
                                "EXPLICIT_CONFLICT_MATCH",
                                f"{ext_id} conflicts with {conf_id}@{conf_ver} ({req_str})",
                                extensionId=ext_id,
                                conflictWith=conf_id,
                            )
                    except SemVerError:
                        add_diag(
                            DiagnosticSeverity.BLOCKED,
                            6,
                            "EXPLICIT_CONFLICT_MATCH",
                            f"{ext_id} conflicts with {conf_id}",
                            extensionId=ext_id,
                        )

    dep_cycle = _detect_directed_cycle(dep_graph)
    if dep_cycle is not None:
        add_diag(
            DiagnosticSeverity.BLOCKED,
            6,
            "DEPENDENCY_CYCLE_DETECTED",
            f"circular dependency detected: {' -> '.join(dep_cycle)}",
            cycle=dep_cycle,
        )

    # Category 4: Extension-vs-Extension shortcut collision
    for kb, owners in sorted(seen_shortcuts.items()):
        if len(owners) > 1:
            add_diag(
                DiagnosticSeverity.USER_DECISION,
                4,
                "SHORTCUT_COLLISION",
                f"shortcut '{kb}' claimed by multiple extensions: {sorted(owners)}",
                extensions=sorted(owners),
            )

    # Category 2: Exclusive slot conflicts & Shared slot deterministic ordering + overflow
    resolved_slots: dict[str, list[dict[str, Any]]] = {}
    owners_map = dict(exclusive_owners or {})
    for slot_id, claimants in sorted(exclusive_claimants.items()):
        if len(claimants) > 1:
            chosen = owners_map.get(slot_id)
            if chosen not in claimants:
                add_diag(
                    DiagnosticSeverity.USER_DECISION,
                    2,
                    "EXCLUSIVE_SLOT_CONFLICT",
                    f"exclusive slot '{slot_id}' claimed by {sorted(claimants)}",
                    slotId=slot_id,
                    candidates=sorted(claimants),
                )
            else:
                add_diag(
                    DiagnosticSeverity.INFO,
                    2,
                    "EXCLUSIVE_SLOT_OWNER_SELECTED",
                    f"exclusive slot '{slot_id}' assigned to {chosen}",
                    slotId=slot_id,
                    owner=chosen,
                )

    group_rank = {"primary": 10, "secondary": 50, "standard": 50, "utility": 90}
    for slot_id, raw_entries in sorted(slot_entries.items()):
        filtered_entries = (
            [e for e in raw_entries if e["extensionId"] == owners_map[slot_id]]
            if slot_id in EXCLUSIVE_SLOT_IDS and slot_id in owners_map
            else raw_entries
        )

        ordered = sorted(
            filtered_entries,
            key=lambda e: (
                group_rank.get(e["priorityGroup"], 50),
                max(-1000, min(1000, e["orderWeight"])),
                e["extensionId"],
                e["contributionId"],
            ),
        )
        cap = SLOT_ITEM_CAPS.get(slot_id, 16)
        if slot_id in SHARED_SLOT_IDS and len(ordered) > cap:
            add_diag(
                DiagnosticSeverity.AUTO_RESOLVED,
                2,
                "SHARED_SLOT_OVERFLOW",
                f"slot '{slot_id}' has {len(ordered)} items (> cap {cap}); excess moved to overflow",
                slotId=slot_id,
                visibleCount=cap,
                overflowCount=len(ordered) - cap,
            )
        resolved_slots[slot_id] = ordered

    # Determine overall status
    severities = {d["severity"] for d in diagnostics}
    if DiagnosticSeverity.BLOCKED.value in severities:
        overall = DiagnosticSeverity.BLOCKED.value
    elif DiagnosticSeverity.USER_DECISION.value in severities:
        overall = DiagnosticSeverity.USER_DECISION.value
    elif DiagnosticSeverity.WARNING.value in severities:
        overall = DiagnosticSeverity.WARNING.value
    elif DiagnosticSeverity.AUTO_RESOLVED.value in severities:
        overall = DiagnosticSeverity.AUTO_RESOLVED.value
    else:
        overall = DiagnosticSeverity.INFO.value

    active_release_refs = [
        {
            "extensionId": str(r.get("extensionId")),
            "releaseId": str(r.get("releaseId")),
            "version": str(r.get("version")),
            "artifactSha256": str(r.get("artifactSha256")),
        }
        for r in sorted_releases
        if str(r.get("extensionId")) in active_ids
    ]

    plan_payload = {
        "hostPolicyVersion": host_policy_version,
        "platform": platform,
        "themeSha256": theme_sha,
        "activeReleases": active_release_refs,
        "slots": resolved_slots,
    }
    snapshot_sha256 = canonical_sha256(plan_payload)

    return {
        "status": overall,
        "canActivate": overall not in (DiagnosticSeverity.BLOCKED.value, DiagnosticSeverity.USER_DECISION.value),
        "snapshotSha256": snapshot_sha256,
        "themeSha256": theme_sha,
        "activeReleases": active_release_refs,
        "slots": resolved_slots,
        "diagnostics": diagnostics,
        "globalNodes": global_nodes,
    }


# ---------------------------------------------------------------------------
# 2. Six Reference Production Extensions & StudioV2Service
# ---------------------------------------------------------------------------


def _build_reference_extensions() -> dict[str, dict[str, Any]]:
    def _make_ext(
        ext_id: str,
        display_name: str,
        permissions: list[str],
        slots: list[dict[str, Any]],
        commands: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        manifest: dict[str, Any] = {
            "schemaVersion": 2,
            "tier": 1,
            "extensionId": ext_id,
            "publisher": ext_id.split(".", 1)[0],
            "name": ext_id.split(".", 1)[1],
            "displayName": display_name,
            "version": "1.0.0",
            "minHostVersion": "2.0.0",
            "kind": "ui-extension",
            "platforms": ["desktop_egui", "web_wasm_dom", "android", "ios"],
            "permissions": permissions,
            "contributes": {"slots": slots},
            "integrity": {
                "catalogId": "aiagent.rich.v2",
                "wasmAllowed": False,
                "scriptAllowed": False,
            },
        }
        if commands:
            manifest["contributes"]["commands"] = commands
        return manifest

    def _simple_surface(surface_id: str, title: str, kind: str, props: dict[str, Any]) -> dict[str, Any]:
        return {
            "schemaVersion": 2,
            "catalog": "aiagent.rich.v2",
            "surfaceId": surface_id,
            "revision": 1,
            "root": "root",
            "title": title,
            "fallbackText": title,
            "actions": [],
            "nodes": [{"id": "root", "kind": kind, "props": props}],
        }

    return {
        "ext.context-meter": _make_ext(
            "ext.context-meter",
            "Context Meter",
            ["ui.slot.chat_header", "context.usage.read", "context.compact.run"],
            [
                {
                    "contributionId": "context-meter-widget",
                    "slotId": "chat.header.widgets",
                    "mutation": "append",
                    "title": "Context Meter",
                    "surface": _simple_surface(
                        "surf-context-meter", "Context Meter", "Progress", {"value": 42, "max": 100, "label": "Context"}
                    ),
                }
            ],
            [
                {
                    "commandId": "ext.context-meter:cmd:read-usage",
                    "title": "Read Context Usage",
                    "actionKind": "RunCapability",
                    "capabilityId": "context.usage.read",
                    "requiresConfirmation": False,
                },
                {
                    "commandId": "ext.context-meter:cmd:compact",
                    "title": "Compact Context",
                    "actionKind": "ProposeToolIntent",
                    "capabilityId": "context.compact.run",
                    "requiresConfirmation": True,
                },
            ],
        ),
        "ext.cost-tracker": _make_ext(
            "ext.cost-tracker",
            "Cost Tracker",
            ["ui.slot.chat_header", "usage.summary.read"],
            [
                {
                    "contributionId": "cost-tracker-widget",
                    "slotId": "chat.header.widgets",
                    "mutation": "append",
                    "title": "Cost Tracker",
                    "surface": _simple_surface(
                        "surf-cost-tracker", "Cost Tracker", "Metric", {"label": "Cost", "value": "0.12", "unit": "USD"}
                    ),
                }
            ],
        ),
        "ext.message-translator": _make_ext(
            "ext.message-translator",
            "Message Translator",
            ["ui.slot.message_actions", "ui.slot.message_footer", "chat.message.translate"],
            [
                {
                    "contributionId": "translate-action",
                    "slotId": "chat.message.actions",
                    "mutation": "append",
                    "title": "Translate",
                    "commandId": "ext.message-translator:cmd:translate",
                },
                {
                    "contributionId": "translate-footer",
                    "slotId": "chat.message.footer",
                    "mutation": "append",
                    "title": "Translation",
                    "surface": _simple_surface(
                        "surf-msg-translate", "Translation", "Text", {"text": "Translated message"}
                    ),
                },
            ],
            [
                {
                    "commandId": "ext.message-translator:cmd:translate",
                    "title": "Translate Message",
                    "actionKind": "RunCapability",
                    "capabilityId": "chat.message.translate",
                    "requiresConfirmation": False,
                }
            ],
        ),
        "ext.quick-prompts": _make_ext(
            "ext.quick-prompts",
            "Quick Prompts",
            [
                "ui.slot.composer",
                "ui.slot.composer_shortcuts",
                "ui.composer.insert",
                "chat.messages.send",
                "storage.kv.get",
                "storage.kv.set",
            ],
            [
                {
                    "contributionId": "quick-prompt-action",
                    "slotId": "composer.actions",
                    "mutation": "append",
                    "title": "Quick Prompts",
                    "commandId": "ext.quick-prompts:cmd:insert",
                },
                {
                    "contributionId": "quick-prompt-shortcuts",
                    "slotId": "composer.shortcuts",
                    "mutation": "append",
                    "title": "Prompt Shortcuts",
                    "surface": _simple_surface(
                        "surf-quick-prompts", "Quick Prompts", "Text", {"text": "Saved prompt templates"}
                    ),
                },
            ],
            [
                {
                    "commandId": "ext.quick-prompts:cmd:insert",
                    "title": "Insert Quick Prompt",
                    "actionKind": "RunCapability",
                    "capabilityId": "ui.composer.insert",
                    "requiresConfirmation": False,
                },
                {
                    "commandId": "ext.quick-prompts:cmd:send",
                    "title": "Send Quick Prompt",
                    "actionKind": "ProposeToolIntent",
                    "capabilityId": "chat.messages.send",
                    "requiresConfirmation": True,
                },
            ],
        ),
        "ext.agent-progress": _make_ext(
            "ext.agent-progress",
            "Agent Progress",
            ["ui.slot.workspace_panels", "agent.task.read"],
            [
                {
                    "contributionId": "agent-progress-panel",
                    "slotId": "workspace.panels",
                    "mutation": "append",
                    "title": "Agent Progress",
                    "surface": _simple_surface(
                        "surf-agent-progress", "Agent Progress", "Callout", {"message": "Agent running", "tone": "info"}
                    ),
                }
            ],
            [
                {
                    "commandId": "ext.agent-progress:cmd:refresh-tasks",
                    "title": "Refresh Agent Tasks",
                    "actionKind": "RunCapability",
                    "capabilityId": "agent.task.read",
                    "requiresConfirmation": False,
                }
            ],
        ),
        "ext.custom-home": _make_ext(
            "ext.custom-home",
            "Custom Home",
            [
                "ui.slot.home_layout",
                "ui.slot.home_widgets",
                "usage.summary.read",
                "context.usage.read",
                "ui.navigation.open",
            ],
            [
                {
                    "contributionId": "custom-home-layout",
                    "slotId": "home.layout",
                    "mutation": "replace",
                    "title": "Custom Home",
                    "surface": _simple_surface("surf-custom-home", "Custom Home", "Column", {"gap": "md"}),
                },
                {
                    "contributionId": "custom-home-widgets",
                    "slotId": "home.widgets",
                    "mutation": "append",
                    "title": "Home Metrics",
                    "surface": _simple_surface(
                        "surf-custom-home-widgets", "Home Metrics", "Metric", {"label": "Active Tasks", "value": 3}
                    ),
                },
            ],
            [
                {
                    "commandId": "ext.custom-home:cmd:open-workspace",
                    "title": "Open Workspace",
                    "actionKind": "RunCapability",
                    "capabilityId": "ui.navigation.open",
                    "requiresConfirmation": False,
                }
            ],
        ),
    }


REFERENCE_EXTENSIONS: dict[str, dict[str, Any]] = _build_reference_extensions()

# ---------------------------------------------------------------------------
# 3. UiCustomizationV2Store Protocol + InMemory & Standalone Postgres Stores
# ---------------------------------------------------------------------------


class UiCustomizationV2Store(Protocol):
    def get_state(self, scope: Scope) -> dict[str, Any]: ...
    def list_releases(self, scope: Scope, *, extension_id: str | None = None) -> list[dict[str, Any]]: ...
    def get_release(self, scope: Scope, release_id: str) -> dict[str, Any]: ...
    def create_release(
        self,
        scope: Scope,
        *,
        extension_id: str,
        version: str,
        package_kind: str,
        manifest: dict[str, Any],
        install_source: str = "studio",
        events: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    def approve_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        approved_capabilities: list[str] | None = None,
    ) -> dict[str, Any]: ...
    def activate_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        expected_config_revision: int | None = None,
        expected_revocation_epoch: int | None = None,
        expected_snapshot_sha256: str | None = None,
        exclusive_owners: Mapping[str, str] | None = None,
        platform: str = "desktop_egui",
    ) -> dict[str, Any]: ...
    def promote_lkg(self, scope: Scope, *, expected_config_revision: int | None = None) -> dict[str, Any]: ...
    def disable_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]: ...
    def quarantine_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]: ...
    def uninstall_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
        force: bool = False,
        purge_storage: bool = True,
        reason: str = "uninstalled_by_user",
    ) -> dict[str, Any]: ...
    def rollback(
        self,
        scope: Scope,
        *,
        confirm_reauth: bool,
        target_revision: int | None = None,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]: ...
    def revoke_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]: ...
    def export_release(self, scope: Scope, *, release_id: str) -> dict[str, Any]: ...
    def import_release(self, scope: Scope, *, bundle: dict[str, Any]) -> dict[str, Any]: ...
    def sync_device(
        self,
        scope: Scope,
        *,
        device_id: str,
        platform: str,
        applied_config_revision: int = 0,
        applied_revocation_epoch: int = 0,
        safe_mode_active: bool = False,
        device_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    def kv_get(self, scope: Scope, *, extension_id: str, key: str) -> dict[str, Any] | None: ...
    def kv_set(
        self,
        scope: Scope,
        *,
        extension_id: str,
        key: str,
        value: Any,
        expected_revision: int | None = None,
    ) -> dict[str, Any]: ...
    def kv_delete(self, scope: Scope, *, extension_id: str, key: str) -> bool: ...
    def kv_list(self, scope: Scope, *, extension_id: str) -> list[dict[str, Any]]: ...
    def publish_marketplace_package(
        self,
        scope: Scope,
        *,
        release_id: str,
        visibility: str = "private",
        license_name: str = "UNLICENSED",
    ) -> dict[str, Any]: ...
    def list_marketplace_packages(self, scope: Scope, *, visibility: str | None = None) -> list[dict[str, Any]]: ...
    def install_marketplace_package(self, scope: Scope, *, package_id: str) -> dict[str, Any]: ...


def _validate_kv_key_and_value(key: str, value: Any) -> int:
    """Validate KV key and recursively scan nested dicts/lists for secret keys and secret value patterns (P0-4)."""
    if not isinstance(key, str) or not key or len(key) > 128:
        raise UiCustomizationV2Error("INVALID_KV_KEY", 422)
    low_k = key.lower()
    if any(sub in low_k for sub in KV_FORBIDDEN_KEY_SUBSTRINGS) or key in _PROTO_POLLUTION_KEYS:
        raise UiCustomizationV2Error("UNSAFE_KV_KEY", 400, {"key": key})

    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_KV_BYTES_PER_KEY:
        raise UiCustomizationV2Error(
            "KV_KEY_TOO_LARGE",
            413,
            {"bytes": len(encoded), "maxBytes": MAX_KV_BYTES_PER_KEY},
        )

    # Iterative recursive walk over all nested dicts, lists, keys, and string values
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, Mapping):
            for nk, nv in cur.items():
                if isinstance(nk, str):
                    low_nk = nk.lower()
                    if nk in _PROTO_POLLUTION_KEYS or any(sub in low_nk for sub in KV_FORBIDDEN_KEY_SUBSTRINGS):
                        raise UiCustomizationV2Error("UNSAFE_KV_VALUE", 400, {"key": nk})
                stack.append(nv)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str) and any(pat.search(cur) for pat in SECRET_REDACT_PATTERNS):
            raise UiCustomizationV2Error("UNSAFE_KV_VALUE", 400)

    raw_text = encoded.decode("utf-8", errors="ignore")
    if any(pat.search(raw_text) for pat in SECRET_REDACT_PATTERNS):
        raise UiCustomizationV2Error("UNSAFE_KV_VALUE", 400)
    return len(encoded)


def require_kv_capability(
    store: UiCustomizationV2Store,
    scope: Scope,
    extension_id: str,
    capability_id: str,
) -> None:
    """P0-4: Verify extension_id is ACTIVE and granted storage.kv.get / storage.kv.set."""
    state = store.get_state(scope)
    inst = next((i for i in state["installations"] if i["extensionId"] == extension_id), None)
    if inst is None or not inst["enabled"] or inst["quarantined"] or not inst["activeReleaseId"]:
        raise UiCustomizationV2Error("EXTENSION_NOT_ACTIVE", 403, {"extensionId": extension_id})
    rel = store.get_release(scope, inst["activeReleaseId"])
    if rel["status"] == "REVOKED":
        raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
    granted = set(rel.get("approvedCapabilities") or rel.get("permissions", []))
    if capability_id not in granted or capability_id not in set(rel.get("permissions", [])):
        raise UiCustomizationV2Error(
            "CAPABILITY_NOT_GRANTED",
            403,
            {"extensionId": extension_id, "capabilityId": capability_id},
        )


def _validate_device_overrides(overrides: dict[str, Any] | None) -> dict[str, Any]:
    if overrides is None:
        return {}
    if not isinstance(overrides, dict):
        raise UiCustomizationV2Error("INVALID_DEVICE_OVERRIDES", 422)
    for k in overrides:
        if k in FORBIDDEN_DEVICE_OVERRIDE_KEYS:
            raise UiCustomizationV2Error("FORBIDDEN_DEVICE_OVERRIDE", 403, {"key": k})
        if k not in ALLOWED_DEVICE_OVERRIDE_KEYS:
            raise UiCustomizationV2Error("FORBIDDEN_DEVICE_OVERRIDE", 403, {"key": k})
    return copy.deepcopy(overrides)


def _validate_release_inputs(extension_id: str, version: str, package_kind: str, manifest: dict[str, Any]) -> None:
    if package_kind not in ("client-ui", "client-theme"):
        raise UiCustomizationV2Error("INVALID_PACKAGE_KIND", 422)
    try:
        parse_semver(version)
    except SemVerError as exc:
        raise UiCustomizationV2Error("INVALID_SEMVER", 422, {"detail": str(exc)}) from exc

    if package_kind == "client-ui":
        mres = validate_manifest_v2(manifest)
        if not mres.valid:
            raise UiCustomizationV2Error(
                mres.reject_code.value if mres.reject_code else "INVALID_MANIFEST",
                422,
                {"detail": mres.message},
            )
    else:
        _validate_theme_manifest_v2(extension_id, manifest)


@dataclass(slots=True)
class _WorkspaceV2State:
    config_revision: int = 1
    revocation_epoch: int = 1
    active_snapshot_id: str | None = None
    lkg_snapshot_id: str | None = None
    host_policy_version: str = "2.0"
    releases: dict[str, dict[str, Any]] = field(default_factory=dict)
    installations: dict[str, dict[str, Any]] = field(default_factory=dict)
    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    snapshots_by_rev: dict[int, str] = field(default_factory=dict)
    dependencies: list[tuple[str, str, str, str, bool]] = field(default_factory=list)
    devices: dict[str, dict[str, Any]] = field(default_factory=dict)
    kv: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    marketplace: dict[str, dict[str, Any]] = field(default_factory=dict)
    confirm_challenges: dict[str, tuple[dict[str, Any], float]] = field(default_factory=dict)
    confirm_tokens: dict[str, tuple[dict[str, Any], float]] = field(default_factory=dict)
    idempotency_guards: dict[str, tuple[dict[str, Any], float]] = field(default_factory=dict)


class InMemoryUiCustomizationV2Store:
    """Thread-safe in-memory Platform 2.0 store enforcing exact 0066 CAS & RLS invariants."""

    def __init__(self, *, max_unresolved_operations: int = MAX_UNRESOLVED_OPERATIONS_PER_WORKSPACE) -> None:
        self._lock = threading.RLock()
        self._workspaces: dict[tuple[str, str, str], _WorkspaceV2State] = {}
        self._max_unresolved_operations = max(1, int(max_unresolved_operations))

    def _ws(self, scope: Scope) -> _WorkspaceV2State:
        key = (scope.tenant_id, scope.user_id, scope.workspace_id)
        ws = self._workspaces.get(key)
        if ws is None:
            ws = _WorkspaceV2State()
            self._workspaces[key] = ws
        return ws

    def _check_cas(self, ws: _WorkspaceV2State, expected: int | None) -> None:
        if expected is not None and expected != ws.config_revision:
            raise UiCustomizationV2Error(
                "CONFIG_REVISION_CONFLICT",
                409,
                {"expectedConfigRevision": expected, "currentConfigRevision": ws.config_revision},
            )

    def _active_releases_list(self, ws: _WorkspaceV2State) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        ext_releases: list[dict[str, Any]] = []
        active_theme: dict[str, Any] | None = None
        for inst in ws.installations.values():
            if not inst["enabled"] or inst["quarantined"] or not inst["activeReleaseId"]:
                continue
            rel = ws.releases.get(inst["activeReleaseId"])
            if rel is None or rel["status"] == "REVOKED":
                continue
            if inst["packageKind"] == "client-theme":
                active_theme = rel
            else:
                ext_releases.append(rel)
        return ext_releases, active_theme

    def _active_dependency_edges(self, ws: _WorkspaceV2State) -> list[tuple[str, str, bool]]:
        """P1-4: Compute dependency edges strictly from currently ACTIVE installations."""
        active_rel_ids: set[str] = set()
        for inst in ws.installations.values():
            if inst["enabled"] and not inst["quarantined"] and inst["activeReleaseId"]:
                active_rel_ids.add(inst["activeReleaseId"])
        return [(ext, dep, opt) for (rel_id, ext, dep, _, opt) in ws.dependencies if rel_id in active_rel_ids]

    def _commit_snapshot(
        self,
        ws: _WorkspaceV2State,
        plan: dict[str, Any],
        *,
        theme_release_id: str | None,
        status: str = "ACTIVE",
        is_lkg: bool = False,
    ) -> dict[str, Any]:
        parent_rev = ws.config_revision
        ws.config_revision += 1
        snap_id = uuid7()
        snap = {
            "id": snap_id,
            "parentRevision": parent_rev,
            "configRevision": ws.config_revision,
            "snapshotSha256": plan["snapshotSha256"],
            "themeReleaseId": theme_release_id,
            "themeSha256": plan["themeSha256"],
            "activeReleases": copy.deepcopy(plan["activeReleases"]),
            "compositionPlan": copy.deepcopy(plan["slots"]),
            "diagnostics": copy.deepcopy(plan["diagnostics"]),
            "hostPolicyVersion": ws.host_policy_version,
            "revocationEpoch": ws.revocation_epoch,
            "status": status,
            "isLkg": is_lkg,
            "createdAt": _now_iso(),
            "activatedAt": _now_iso(),
        }
        ws.snapshots[snap_id] = snap
        ws.snapshots_by_rev[ws.config_revision] = snap_id
        ws.active_snapshot_id = snap_id
        if is_lkg:
            ws.lkg_snapshot_id = snap_id
        return snap

    def get_state(self, scope: Scope) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            active_snap = copy.deepcopy(ws.snapshots.get(ws.active_snapshot_id)) if ws.active_snapshot_id else None
            lkg_snap = copy.deepcopy(ws.snapshots.get(ws.lkg_snapshot_id)) if ws.lkg_snapshot_id else None
            active_manifests: list[dict[str, Any]] = []
            for inst in sorted(ws.installations.values(), key=lambda x: x["extensionId"]):
                rel_id = inst.get("activeReleaseId")
                rel = ws.releases.get(rel_id) if isinstance(rel_id, str) else None
                if rel is not None and rel.get("status") != "REVOKED":
                    manifest = rel.get("manifest")
                    if not isinstance(manifest, dict):
                        art = rel.get("artifact")
                        manifest = art.get("manifest") if isinstance(art, dict) else None
                    if isinstance(manifest, dict):
                        active_manifests.append(copy.deepcopy(manifest))
            if isinstance(active_snap, dict):
                active_snap["manifests"] = copy.deepcopy(active_manifests)
            return {
                "schemaVersion": 2,
                "configRevision": ws.config_revision,
                "revocationEpoch": ws.revocation_epoch,
                "hostPolicyVersion": ws.host_policy_version,
                "activeSnapshotId": ws.active_snapshot_id,
                "lkgSnapshotId": ws.lkg_snapshot_id,
                "activeSnapshot": active_snap,
                "lkgSnapshot": lkg_snap,
                "activeManifests": active_manifests,
                "installations": [
                    copy.deepcopy(v) for v in sorted(ws.installations.values(), key=lambda x: x["extensionId"])
                ],
                "policy": {
                    "wasmEnabled": False,
                    "softActiveExtensionsCap": SOFT_ACTIVE_EXTENSIONS_CAP,
                    "hardActiveExtensionsCap": HARD_ACTIVE_EXTENSIONS_CAP,
                },
            }

    def list_releases(self, scope: Scope, *, extension_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            ws = self._ws(scope)
            items = list(ws.releases.values())
            if extension_id is not None:
                items = [r for r in items if r["extensionId"] == extension_id]
            return [copy.deepcopy(r) for r in sorted(items, key=lambda x: (x["createdAt"], x["releaseId"]))]

    def get_release(self, scope: Scope, release_id: str) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            return copy.deepcopy(rel)

    def create_release(
        self,
        scope: Scope,
        *,
        extension_id: str,
        version: str,
        package_kind: str,
        manifest: dict[str, Any],
        install_source: str = "studio",
        events: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        _validate_release_inputs(extension_id, version, package_kind, manifest)
        artifact_sha = canonical_sha256(manifest)
        rel_id = uuid7()
        rel = {
            "releaseId": rel_id,
            "extensionId": extension_id,
            "version": version,
            "packageKind": package_kind,
            "status": "PENDING_APPROVAL",
            "artifactSha256": artifact_sha,
            "manifest": copy.deepcopy(manifest),
            "permissions": list(manifest.get("permissions", [])),
            "approvedCapabilities": [],
            "installSource": install_source,
            "events": copy.deepcopy(events) if events else None,
            "createdAt": _now_iso(),
            "approvedAt": None,
            "revokedAt": None,
        }

        with self._lock:
            ws = self._ws(scope)
            ws.releases[rel_id] = rel
            deps = manifest.get("dependencies", {})
            if isinstance(deps, Mapping):
                for dep_ext, req_spec in deps.items():
                    req_range = req_spec.get("range", "*") if isinstance(req_spec, Mapping) else str(req_spec)
                    opt = bool(req_spec.get("optional", False)) if isinstance(req_spec, Mapping) else False
                    ws.dependencies.append((rel_id, extension_id, str(dep_ext), str(req_range), opt))
            return copy.deepcopy(rel)

    def approve_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        approved_capabilities: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            if rel["status"] != "PENDING_APPROVAL":
                raise UiCustomizationV2Error(
                    "INVALID_RELEASE_STATE",
                    409,
                    {"status": rel["status"], "requiredStatus": "PENDING_APPROVAL"},
                )
            if approved_capabilities is None or not isinstance(approved_capabilities, list):
                raise UiCustomizationV2Error("APPROVED_CAPABILITIES_REQUIRED", 422)
            req_caps = set(rel.get("permissions", []))
            if set(approved_capabilities) != req_caps:
                raise UiCustomizationV2Error(
                    "CAPABILITY_APPROVAL_MISMATCH",
                    409,
                    {"requested": sorted(req_caps), "approved": sorted(set(approved_capabilities))},
                )
            recomputed = canonical_sha256(rel["manifest"])
            if recomputed != rel["artifactSha256"] or recomputed != expected_artifact_sha256:
                raise UiCustomizationV2Error(
                    "ARTIFACT_DIGEST_MISMATCH",
                    409,
                    {"expected": expected_artifact_sha256, "actual": recomputed},
                )
            rel["status"] = "APPROVED"
            rel["approvedCapabilities"] = sorted(req_caps)
            rel["approvedAt"] = _now_iso()
            return copy.deepcopy(rel)

    def activate_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        expected_config_revision: int | None = None,
        expected_revocation_epoch: int | None = None,
        expected_snapshot_sha256: str | None = None,
        exclusive_owners: Mapping[str, str] | None = None,
        platform: str = "desktop_egui",
    ) -> dict[str, Any]:
        if expected_config_revision is None or type(expected_config_revision) is not int:
            raise UiCustomizationV2Error("EXPECTED_CONFIG_REVISION_REQUIRED", 422)
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            if expected_revocation_epoch is not None and expected_revocation_epoch != ws.revocation_epoch:
                raise UiCustomizationV2Error(
                    "REVOCATION_EPOCH_CONFLICT",
                    409,
                    {
                        "expectedRevocationEpoch": expected_revocation_epoch,
                        "currentRevocationEpoch": ws.revocation_epoch,
                    },
                )
            if expected_snapshot_sha256 is not None:
                cur_snap = ws.snapshots.get(ws.active_snapshot_id) if ws.active_snapshot_id else None
                cur_sha = cur_snap["snapshotSha256"] if cur_snap else None
                if cur_sha != expected_snapshot_sha256:
                    raise UiCustomizationV2Error(
                        "SNAPSHOT_DIGEST_CONFLICT",
                        409,
                        {"expectedSnapshotSha256": expected_snapshot_sha256, "currentSnapshotSha256": cur_sha},
                    )

            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            if rel["status"] != "APPROVED" and rel["status"] != "ACTIVE":
                raise UiCustomizationV2Error("APPROVAL_REQUIRED", 409)
            recomputed = canonical_sha256(rel["manifest"])
            if recomputed != rel["artifactSha256"] or recomputed != expected_artifact_sha256:
                raise UiCustomizationV2Error(
                    "ARTIFACT_DIGEST_MISMATCH",
                    409,
                    {"expected": expected_artifact_sha256, "actual": recomputed},
                )

            ext_id = rel["extensionId"]
            pkg_kind = rel["packageKind"]
            candidate_exts, candidate_theme = self._active_releases_list(ws)
            if pkg_kind == "client-theme":
                candidate_theme = rel
            else:
                candidate_exts = [r for r in candidate_exts if r["extensionId"] != ext_id] + [rel]

            plan = compose_configuration(
                candidate_exts,
                theme=candidate_theme,
                platform=platform,
                exclusive_owners=exclusive_owners,
                host_policy_version=ws.host_policy_version,
            )
            if not plan["canActivate"]:
                code = (
                    "USER_DECISION_REQUIRED"
                    if plan["status"] == DiagnosticSeverity.USER_DECISION.value
                    else "COMPOSITION_BLOCKED"
                )
                raise UiCustomizationV2Error(code, 409, {"plan": plan})

            if pkg_kind == "client-theme":
                for other_inst in ws.installations.values():
                    if other_inst["packageKind"] == "client-theme" and other_inst["extensionId"] != ext_id:
                        other_inst["enabled"] = False
                        other_inst["previousReleaseId"] = other_inst["activeReleaseId"]
                        other_inst["activeReleaseId"] = None

            inst = ws.installations.get(ext_id)
            if inst is None:
                inst = {
                    "extensionId": ext_id,
                    "activeReleaseId": release_id,
                    "lkgReleaseId": None,
                    "previousReleaseId": None,
                    "packageKind": pkg_kind,
                    "enabled": True,
                    "quarantined": False,
                    "quarantineReason": None,
                    "crashCount": 0,
                    "userSettings": {},
                    "installSource": rel["installSource"],
                    "revision": 1,
                }
                ws.installations[ext_id] = inst
            else:
                inst["previousReleaseId"] = inst["activeReleaseId"]
                inst["activeReleaseId"] = release_id
                inst["enabled"] = True
                inst["quarantined"] = False
                inst["quarantineReason"] = None
                inst["revision"] += 1

            rel["status"] = "ACTIVE"
            theme_rel_id = candidate_theme["releaseId"] if candidate_theme else None
            snap = self._commit_snapshot(ws, plan, theme_release_id=theme_rel_id)
            return {
                "configRevision": ws.config_revision,
                "revocationEpoch": ws.revocation_epoch,
                "snapshot": copy.deepcopy(snap),
                "installation": copy.deepcopy(inst),
                "plan": plan,
            }

    def promote_lkg(self, scope: Scope, *, expected_config_revision: int | None = None) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            if not ws.active_snapshot_id or ws.active_snapshot_id not in ws.snapshots:
                raise UiCustomizationV2Error("NO_ACTIVE_SNAPSHOT", 409)
            snap = ws.snapshots[ws.active_snapshot_id]
            snap["isLkg"] = True
            snap["status"] = "LKG"
            ws.lkg_snapshot_id = snap["id"]
            for inst in ws.installations.values():
                if inst["enabled"] and inst["activeReleaseId"]:
                    inst["lkgReleaseId"] = inst["activeReleaseId"]
            return {
                "lkgSnapshotId": ws.lkg_snapshot_id,
                "configRevision": ws.config_revision,
                "snapshot": copy.deepcopy(snap),
            }

    def disable_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            inst = ws.installations.get(extension_id)
            if inst is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._active_dependency_edges(ws)
            cascade = compute_cascade_dependents(extension_id, edges)
            inst["enabled"] = False
            inst["revision"] += 1
            for dep_ext in cascade:
                dinst = ws.installations.get(dep_ext)
                if dinst and dinst["enabled"]:
                    dinst["enabled"] = False
                    dinst["revision"] += 1
            active_exts, active_theme = self._active_releases_list(ws)
            plan = compose_configuration(active_exts, theme=active_theme, host_policy_version=ws.host_policy_version)
            snap = self._commit_snapshot(ws, plan, theme_release_id=active_theme["releaseId"] if active_theme else None)
            return {
                "configRevision": ws.config_revision,
                "disabled": extension_id,
                "cascadeDisabled": cascade,
                "snapshot": copy.deepcopy(snap),
            }

    def quarantine_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            inst = ws.installations.get(extension_id)
            if inst is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._active_dependency_edges(ws)
            cascade = compute_cascade_dependents(extension_id, edges)
            inst["enabled"] = False
            inst["quarantined"] = True
            inst["quarantineReason"] = reason[:1000]
            inst["crashCount"] += 1
            inst["revision"] += 1

            for dep_ext in cascade:
                dinst = ws.installations.get(dep_ext)
                if dinst and dinst["enabled"]:
                    dinst["enabled"] = False
                    dinst["revision"] += 1

            active_exts, active_theme = self._active_releases_list(ws)
            plan = compose_configuration(active_exts, theme=active_theme, host_policy_version=ws.host_policy_version)
            snap = self._commit_snapshot(ws, plan, theme_release_id=active_theme["releaseId"] if active_theme else None)
            return {
                "configRevision": ws.config_revision,
                "quarantined": extension_id,
                "cascadeDisabled": cascade,
                "snapshot": copy.deepcopy(snap),
            }

    def uninstall_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
        force: bool = False,
        purge_storage: bool = True,
        reason: str = "uninstalled_by_user",
    ) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            inst = ws.installations.get(extension_id)
            if inst is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._active_dependency_edges(ws)
            cascade = compute_cascade_dependents(extension_id, edges)
            if cascade and not force:
                raise UiCustomizationV2Error(
                    "EXTENSION_HAS_DEPENDENTS",
                    409,
                    {"extensionId": extension_id, "dependents": cascade},
                )

            ws.revocation_epoch += 1
            revoked_release_id: str | None = None
            active_rel_id = inst.get("activeReleaseId")
            now_iso = _now_iso()
            for rel in ws.releases.values():
                if rel.get("extensionId") == extension_id and rel.get("status") != "REVOKED":
                    rel["status"] = "REVOKED"
                    rel["revokedAt"] = rel.get("revokedAt") or now_iso
                    rel["revokeReason"] = reason[:500]
                    rel["revocationEpoch"] = ws.revocation_epoch
            if isinstance(active_rel_id, str) and active_rel_id in ws.releases:
                revoked_release_id = active_rel_id

            ws.installations.pop(extension_id, None)

            for dep_ext in cascade:
                dinst = ws.installations.get(dep_ext)
                if dinst and dinst["enabled"]:
                    dinst["enabled"] = False
                    dinst["revision"] += 1

            purged_keys = 0
            if purge_storage:
                to_del = [k for k in ws.kv if k[0] == extension_id]
                for k in to_del:
                    ws.kv.pop(k, None)
                purged_keys = len(to_del)

            active_exts, active_theme = self._active_releases_list(ws)
            plan = compose_configuration(active_exts, theme=active_theme, host_policy_version=ws.host_policy_version)
            snap = self._commit_snapshot(ws, plan, theme_release_id=active_theme["releaseId"] if active_theme else None)
            return {
                "uninstalled": extension_id,
                "revokedReleaseId": revoked_release_id,
                "configRevision": ws.config_revision,
                "revocationEpoch": ws.revocation_epoch,
                "cascadeDisabled": cascade,
                "purgedStorage": purge_storage,
                "purgedStorageKeys": purged_keys,
                "snapshot": copy.deepcopy(snap),
            }

    def rollback(
        self,
        scope: Scope,
        *,
        confirm_reauth: bool,
        target_revision: int | None = None,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        if not confirm_reauth:
            raise UiCustomizationV2Error("REAUTH_REQUIRED", 403)
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)

            target_snap: dict[str, Any] | None = None
            if target_revision is not None:
                sid = ws.snapshots_by_rev.get(target_revision)
                target_snap = ws.snapshots.get(sid) if sid else None
            elif ws.lkg_snapshot_id:
                target_snap = ws.snapshots.get(ws.lkg_snapshot_id)

            if target_snap is None:
                raise UiCustomizationV2Error("ROLLBACK_TARGET_NOT_FOUND", 404)

            restored_exts: list[dict[str, Any]] = []
            for ref in target_snap["activeReleases"]:
                rel = ws.releases.get(ref["releaseId"])
                if rel is None or rel["status"] == "REVOKED":
                    raise UiCustomizationV2Error(
                        "ROLLBACK_CONTAINS_REVOKED_RELEASE", 410, {"releaseId": ref["releaseId"]}
                    )
                if rel["extensionId"] not in ws.installations:
                    raise UiCustomizationV2Error(
                        "ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION",
                        410,
                        {"releaseId": ref["releaseId"], "extensionId": rel["extensionId"]},
                    )
                restored_exts.append(rel)

            restored_theme: dict[str, Any] | None = None
            if target_snap.get("themeReleaseId"):
                trel = ws.releases.get(target_snap["themeReleaseId"])
                if trel is None or trel["status"] == "REVOKED":
                    raise UiCustomizationV2Error("ROLLBACK_CONTAINS_REVOKED_RELEASE", 410)
                if trel["extensionId"] not in ws.installations:
                    raise UiCustomizationV2Error(
                        "ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION",
                        410,
                        {"releaseId": target_snap["themeReleaseId"], "extensionId": trel["extensionId"]},
                    )
                restored_theme = trel

            active_map = {r["extensionId"]: r["releaseId"] for r in restored_exts}
            if restored_theme:
                active_map[restored_theme["extensionId"]] = restored_theme["releaseId"]

            for ext_id, inst in ws.installations.items():
                if ext_id in active_map:
                    inst["enabled"] = True
                    inst["activeReleaseId"] = active_map[ext_id]
                    inst["quarantined"] = False
                else:
                    inst["enabled"] = False
                inst["revision"] += 1

            plan = compose_configuration(
                restored_exts, theme=restored_theme, host_policy_version=ws.host_policy_version
            )
            snap = self._commit_snapshot(
                ws,
                plan,
                theme_release_id=restored_theme["releaseId"] if restored_theme else None,
                status="ACTIVE",
            )
            return {
                "configRevision": ws.config_revision,
                "revocationEpoch": ws.revocation_epoch,
                "rolledBackToRevision": target_snap["configRevision"],
                "snapshot": copy.deepcopy(snap),
            }

    def revoke_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            self._check_cas(ws, expected_config_revision)
            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            ext_id = rel["extensionId"]
            edges = self._active_dependency_edges(ws)
            cascade = compute_cascade_dependents(ext_id, edges)

            rel["status"] = "REVOKED"
            rel["revokedAt"] = _now_iso()
            rel["revokeReason"] = reason[:500]
            ws.revocation_epoch += 1

            inst = ws.installations.get(ext_id)
            if inst is not None and inst["activeReleaseId"] == release_id:
                inst["enabled"] = False
                inst["activeReleaseId"] = None
                inst["revision"] += 1

            for dep_ext in cascade:
                dinst = ws.installations.get(dep_ext)
                if dinst and dinst["enabled"]:
                    dinst["enabled"] = False
                    dinst["revision"] += 1

            active_exts, active_theme = self._active_releases_list(ws)
            plan = compose_configuration(active_exts, theme=active_theme, host_policy_version=ws.host_policy_version)
            snap = self._commit_snapshot(ws, plan, theme_release_id=active_theme["releaseId"] if active_theme else None)
            return {
                "revokedReleaseId": release_id,
                "extensionId": ext_id,
                "revocationEpoch": ws.revocation_epoch,
                "configRevision": ws.config_revision,
                "cascadeDisabled": cascade,
                "snapshot": copy.deepcopy(snap),
            }

    def export_release(self, scope: Scope, *, release_id: str) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            return {
                "schemaVersion": 2,
                "extensionId": rel["extensionId"],
                "version": rel["version"],
                "packageKind": rel["packageKind"],
                "artifactSha256": rel["artifactSha256"],
                "manifest": copy.deepcopy(rel["manifest"]),
            }

    def import_release(self, scope: Scope, *, bundle: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(bundle, Mapping) or bundle.get("schemaVersion") != 2:
            raise UiCustomizationV2Error("INVALID_IMPORT_BUNDLE", 422)
        manifest = bundle.get("manifest")
        if not isinstance(manifest, dict):
            raise UiCustomizationV2Error("INVALID_IMPORT_BUNDLE", 422)
        expected_sha = bundle.get("artifactSha256")
        if not isinstance(expected_sha, str) or not expected_sha.strip():
            raise UiCustomizationV2Error("ARTIFACT_DIGEST_REQUIRED", 422)
        if canonical_sha256(manifest) != expected_sha:
            raise UiCustomizationV2Error("ARTIFACT_DIGEST_MISMATCH", 409)
        return self.create_release(
            scope,
            extension_id=str(bundle.get("extensionId") or manifest.get("extensionId", "")),
            version=str(bundle.get("version") or manifest.get("version", "")),
            package_kind=str(bundle.get("packageKind", "client-ui")),
            manifest=manifest,
            install_source="import",
        )

    def sync_device(
        self,
        scope: Scope,
        *,
        device_id: str,
        platform: str,
        applied_config_revision: int = 0,
        applied_revocation_epoch: int = 0,
        safe_mode_active: bool = False,
        device_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if platform not in ("windows", "web", "android", "ios"):
            raise UiCustomizationV2Error("INVALID_PLATFORM", 422)
        clean_overrides = _validate_device_overrides(device_overrides)
        with self._lock:
            ws = self._ws(scope)
            rec = {
                "deviceId": device_id,
                "platform": platform,
                "appliedSnapshotId": ws.active_snapshot_id,
                "appliedConfigRevision": applied_config_revision,
                "appliedRevocationEpoch": applied_revocation_epoch,
                "safeModeActive": safe_mode_active,
                "deviceOverrides": clean_overrides,
                "lastSyncedAt": _now_iso(),
            }
            ws.devices[device_id] = rec
            needs_purge = applied_revocation_epoch < ws.revocation_epoch
            desired_snap = ws.snapshots.get(ws.active_snapshot_id) if ws.active_snapshot_id else None
            return {
                "device": copy.deepcopy(rec),
                "desiredConfigRevision": ws.config_revision,
                "desiredRevocationEpoch": ws.revocation_epoch,
                "mustPurgeRevokedState": needs_purge,
                "desiredSnapshot": copy.deepcopy(desired_snap),
            }

    def kv_get(self, scope: Scope, *, extension_id: str, key: str) -> dict[str, Any] | None:
        with self._lock:
            ws = self._ws(scope)
            item = ws.kv.get((extension_id, key))
            return copy.deepcopy(item) if item is not None else None

    def kv_set(
        self,
        scope: Scope,
        *,
        extension_id: str,
        key: str,
        value: Any,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        val_bytes = _validate_kv_key_and_value(key, value)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.kv.get((extension_id, key))
            if expected_revision is not None:
                cur_rev = existing["revision"] if existing else 0
                if cur_rev != expected_revision:
                    raise UiCustomizationV2Error(
                        "KV_REVISION_CONFLICT",
                        409,
                        {"expectedRevision": expected_revision, "currentRevision": cur_rev},
                    )
            ext_entries = [(k, v) for (e, k), v in ws.kv.items() if e == extension_id]
            if existing is None and len(ext_entries) >= MAX_KV_KEYS_PER_EXT:
                raise UiCustomizationV2Error("KV_QUOTA_EXCEEDED", 413, {"maxKeys": MAX_KV_KEYS_PER_EXT})
            total_bytes = sum(v["bytes"] for k, v in ext_entries if k != key) + val_bytes
            if total_bytes > MAX_KV_BYTES_PER_EXT:
                raise UiCustomizationV2Error(
                    "KV_QUOTA_EXCEEDED", 413, {"totalBytes": total_bytes, "maxBytes": MAX_KV_BYTES_PER_EXT}
                )
            new_rev = (existing["revision"] + 1) if existing else 1
            rec = {
                "extensionId": extension_id,
                "key": key,
                "value": copy.deepcopy(value),
                "bytes": val_bytes,
                "revision": new_rev,
                "updatedAt": _now_iso(),
            }
            ws.kv[(extension_id, key)] = rec
            return copy.deepcopy(rec)

    def kv_delete(self, scope: Scope, *, extension_id: str, key: str) -> bool:
        with self._lock:
            ws = self._ws(scope)
            return ws.kv.pop((extension_id, key), None) is not None

    def kv_list(self, scope: Scope, *, extension_id: str) -> list[dict[str, Any]]:
        with self._lock:
            ws = self._ws(scope)
            return [copy.deepcopy(v) for (e, _), v in sorted(ws.kv.items()) if e == extension_id]

    def publish_marketplace_package(
        self,
        scope: Scope,
        *,
        release_id: str,
        visibility: str = "private",
        license_name: str = "UNLICENSED",
    ) -> dict[str, Any]:
        if visibility not in ("private", "workspace", "curated"):
            raise UiCustomizationV2Error("INVALID_VISIBILITY", 422)
        with self._lock:
            ws = self._ws(scope)
            rel = ws.releases.get(release_id)
            if rel is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            for existing in ws.marketplace.values():
                if existing["extensionId"] == rel["extensionId"] and existing["version"] == rel["version"]:
                    raise UiCustomizationV2Error("PACKAGE_VERSION_EXISTS", 409)
            pkg_id = uuid7()
            pkg = {
                "id": pkg_id,
                "extensionId": rel["extensionId"],
                "version": rel["version"],
                "packageKind": rel["packageKind"],
                "visibility": visibility,
                "publisher": str(rel["manifest"].get("publisher", "user")),
                "license": license_name,
                "artifactSha256": rel["artifactSha256"],
                "manifest": copy.deepcopy(rel["manifest"]),
                "publishedAt": _now_iso(),
            }
            ws.marketplace[pkg_id] = pkg
            return copy.deepcopy(pkg)

    def list_marketplace_packages(self, scope: Scope, *, visibility: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            ws = self._ws(scope)
            items = list(ws.marketplace.values())
            if visibility is not None:
                items = [p for p in items if p["visibility"] == visibility]
            return [copy.deepcopy(p) for p in sorted(items, key=lambda x: x["publishedAt"], reverse=True)]

    def install_marketplace_package(self, scope: Scope, *, package_id: str) -> dict[str, Any]:
        with self._lock:
            ws = self._ws(scope)
            pkg = ws.marketplace.get(package_id)
            if pkg is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            if canonical_sha256(pkg["manifest"]) != pkg["artifactSha256"]:
                raise UiCustomizationV2Error("ARTIFACT_DIGEST_MISMATCH", 409)
            return self.create_release(
                scope,
                extension_id=pkg["extensionId"],
                version=pkg["version"],
                package_kind=pkg["packageKind"],
                manifest=pkg["manifest"],
                install_source="marketplace",
            )

    def create_confirmation_challenge(
        self,
        scope: Scope,
        *,
        challenge_id: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        summary: str,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
        confirmation_preview: dict[str, Any] | None = None,
        ttl_s: float = CONFIRMATION_CHALLENGE_TTL_S,
    ) -> dict[str, Any]:
        now = time.time()
        exp_ts = now + float(ttl_s)
        expires_at_iso = datetime.fromtimestamp(exp_ts, tz=UTC).isoformat()
        record: dict[str, Any] = {
            "guardKind": "confirm_challenge",
            "challengeId": challenge_id,
            "tenantId": scope.tenant_id,
            "ownerUserId": scope.user_id,
            "workspaceId": scope.workspace_id,
            "extensionId": extension_id,
            "capabilityId": capability_id,
            "releaseId": release_id,
            "artifactSha256": artifact_sha256,
            "payloadSha256": payload_sha256,
            "configRevision": config_revision,
            "revocationEpoch": revocation_epoch,
            "authSessionBinding": auth_session_binding,
            "operationId": operation_id,
            "status": "PENDING",
            "expiresAt": expires_at_iso,
            "summary": summary,
            "confirmationPreview": copy.deepcopy(confirmation_preview) if confirmation_preview is not None else None,
        }
        with self._lock:
            ws = self._ws(scope)
            expired_keys = [k for k, (_, exp) in ws.confirm_challenges.items() if exp <= now]
            for k in expired_keys:
                ws.confirm_challenges.pop(k, None)
            ws.confirm_challenges[challenge_id] = (copy.deepcopy(record), exp_ts)
        return copy.deepcopy(record)

    def confirm_capability_challenge(
        self,
        scope: Scope,
        *,
        challenge_id: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            ws = self._ws(scope)
            entry = ws.confirm_challenges.get(challenge_id)
            if entry is None:
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409, {"challengeId": challenge_id})
            rec, exp_ts = entry
            if rec.get("status") != "PENDING":
                raise UiCustomizationV2Error("CONFIRMATION_ALREADY_USED", 409, {"challengeId": challenge_id})
            if exp_ts <= now:
                raise UiCustomizationV2Error("CONFIRMATION_EXPIRED", 409, {"challengeId": challenge_id})
            if not _auth_session_binding_matches(rec.get("authSessionBinding"), auth_session_binding):
                raise UiCustomizationV2Error("CONFIRMATION_SESSION_MISMATCH", 409, {"challengeId": challenge_id})
            expected_fields = {
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
            }
            mismatched = [k for k, v in expected_fields.items() if rec.get(k) != v]
            if (
                operation_id is not None
                and rec.get("operationId") is not None
                and rec.get("operationId") != operation_id
            ):
                mismatched.append("operationId")
            if mismatched:
                raise UiCustomizationV2Error(
                    "CONFIRMATION_BINDING_MISMATCH",
                    409,
                    {"challengeId": challenge_id, "mismatchedFields": mismatched},
                )
            rec["status"] = "CONFIRMED"
            token = f"{CONFIRMATION_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
            tok_hash = _token_sha256(token)
            bound_op_id = rec.get("operationId") if rec.get("operationId") is not None else operation_id
            token_rec: dict[str, Any] = {
                "guardKind": "confirm_token",
                "challengeId": challenge_id,
                "tenantId": scope.tenant_id,
                "ownerUserId": scope.user_id,
                "workspaceId": scope.workspace_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
                "authSessionBinding": auth_session_binding,
                "operationId": bound_op_id,
                "status": "ISSUED",
                "expiresAt": rec["expiresAt"],
            }
            ws.confirm_tokens[tok_hash] = (token_rec, exp_ts)
            out: dict[str, Any] = {
                "confirmationToken": token,
                "challengeId": challenge_id,
                "expiresAt": rec["expiresAt"],
            }
            if isinstance(rec.get("confirmationPreview"), dict):
                out["confirmationPreview"] = copy.deepcopy(rec["confirmationPreview"])
            if bound_op_id is not None:
                out["operationId"] = bound_op_id
            return out

    def consume_confirmation_token(
        self,
        scope: Scope,
        *,
        confirmation_token: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        tok_hash = _token_sha256(confirmation_token)
        with self._lock:
            ws = self._ws(scope)
            entry = ws.confirm_tokens.get(tok_hash)
            if entry is None:
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409)
            rec, exp_ts = entry
            if rec.get("status") != "ISSUED":
                raise UiCustomizationV2Error("CONFIRMATION_ALREADY_USED", 409)
            if exp_ts <= now:
                raise UiCustomizationV2Error("CONFIRMATION_EXPIRED", 409)
            if not _auth_session_binding_matches(rec.get("authSessionBinding"), auth_session_binding):
                raise UiCustomizationV2Error("CONFIRMATION_SESSION_MISMATCH", 409)
            expected_fields = {
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
            }
            mismatched = [k for k, v in expected_fields.items() if rec.get(k) != v]
            if rec.get("operationId") is not None and operation_id != rec.get("operationId"):
                mismatched.append("operationId")
            if mismatched:
                raise UiCustomizationV2Error(
                    "CONFIRMATION_BINDING_MISMATCH",
                    409,
                    {"mismatchedFields": mismatched},
                )
            rec["status"] = "CONSUMED"
            return copy.deepcopy(rec)

    def gc_idempotency_guards(self, scope: Scope) -> dict[str, int]:
        """Evict ONLY expired COMPLETED / FAILED / RECONCILED_NOT_EXECUTED / confirmation records; NEVER unresolved ops."""
        now = time.time()
        deleted = 0
        with self._lock:
            ws = self._ws(scope)
            for k in [k for k, (_, exp) in ws.confirm_challenges.items() if exp <= now]:
                ws.confirm_challenges.pop(k, None)
                deleted += 1
            for k in [k for k, (_, exp) in ws.confirm_tokens.items() if exp <= now]:
                ws.confirm_tokens.pop(k, None)
                deleted += 1
            for k in list(ws.idempotency_guards.keys()):
                rec, exp_ts = ws.idempotency_guards[k]
                if not k.startswith("__confirm_") and rec.get("state") in _UNRESOLVED_STATES:
                    continue
                if exp_ts <= now:
                    ws.idempotency_guards.pop(k, None)
                    deleted += 1
            retained = sum(
                1
                for k, (rec, _) in ws.idempotency_guards.items()
                if not k.startswith("__confirm_") and rec.get("state") in _UNRESOLVED_STATES
            )
        return {"deleted": deleted, "retainedUnresolved": retained}

    def get_idempotency_record(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        now = time.time()
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is None or guard_key.startswith("__confirm_"):
                return None
            rec, exp_ts = existing
            if rec.get("state") in _UNRESOLVED_STATES:
                return copy.deepcopy(rec)
            if exp_ts <= now:
                return None
            return copy.deepcopy(rec)

    def lookup_operation_receipt(
        self,
        scope: Scope,
        *,
        operation_key: str,
        extension_id: str | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        key = operation_key.strip()
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        if ext is None:
            raise UiCustomizationV2Error("EXTENSION_ID_REQUIRED", 400)
        guard_key = _build_v2_guard_key(ext, key)
        with self._lock:
            ws = self._ws(scope)
            matched = None if guard_key.startswith("__confirm_") else ws.idempotency_guards.get(guard_key)
            if matched is None:
                return _format_operation_receipt(operation_key=key, rec=None, scope=scope, extension_id=ext)
            rec, exp_ts = matched
            is_expired = rec.get("state") not in _UNRESOLVED_STATES and exp_ts <= now
            exp_iso = (
                None
                if rec.get("state") in _UNRESOLVED_STATES or not math.isfinite(exp_ts)
                else datetime.fromtimestamp(exp_ts, tz=UTC).isoformat()
            )
            return _format_operation_receipt(
                operation_key=key,
                rec=rec,
                is_expired=is_expired,
                updated_at=str(rec.get("updatedAt") or "") or None,
                expires_at=exp_iso,
                scope=scope,
                extension_id=ext,
            )

    def acquire_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        ttl_s: float = 86400.0,
    ) -> tuple[str, dict[str, Any] | None]:
        del ttl_s
        now = time.time()
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is not None:
                rec, exp_ts = existing
                st_val = rec.get("state")
                if st_val not in _UNRESOLVED_STATES and exp_ts <= now:
                    ws.idempotency_guards.pop(guard_key, None)
                else:
                    if (
                        rec.get("capabilityId") != capability_id
                        or rec.get("payloadSha256") != payload_sha256
                        or rec.get("artifactSha256") != artifact_sha256
                    ):
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_KEY_CONFLICT",
                            409,
                            {"idempotencyKey": idempotency_key},
                        )
                    if st_val == "IN_PROGRESS":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_IN_PROGRESS",
                            409,
                            {"idempotencyKey": idempotency_key},
                        )
                    if st_val == "OUTCOME_UNKNOWN":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_OUTCOME_UNKNOWN",
                            409,
                            {"idempotencyKey": idempotency_key},
                        )
                    if st_val == "RECONCILED_NOT_EXECUTED":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_RECONCILED_NOT_EXECUTED",
                            409,
                            {"idempotencyKey": idempotency_key},
                        )
                    if st_val == "FAILED":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_OPERATION_FAILED",
                            409,
                            {"idempotencyKey": idempotency_key, "outcomeClassification": "COMMITTED_FAILURE"},
                        )
                    if st_val == "COMPLETED" and isinstance(rec.get("envelope"), dict):
                        return ("COMPLETED", copy.deepcopy(rec["envelope"]))
                    return ("COMPLETED", copy.deepcopy(rec))

            # Run safe GC (never evicts IN_PROGRESS/OUTCOME_UNKNOWN) and enforce unresolved capacity cap
            for k in list(ws.idempotency_guards.keys()):
                rec_g, exp_g = ws.idempotency_guards[k]
                if (k.startswith("__confirm_") or rec_g.get("state") not in _UNRESOLVED_STATES) and exp_g <= now:
                    ws.idempotency_guards.pop(k, None)
            unresolved_count = sum(
                1
                for k, (rec_u, _) in ws.idempotency_guards.items()
                if not k.startswith("__confirm_") and rec_u.get("state") in _UNRESOLVED_STATES
            )
            if unresolved_count >= self._max_unresolved_operations:
                raise UiCustomizationV2Error(
                    "UNRESOLVED_OPERATIONS_LIMIT",
                    429,
                    {
                        "unresolvedCount": unresolved_count,
                        "maxUnresolvedOperations": self._max_unresolved_operations,
                    },
                )
            now_iso = _now_iso()
            lease_token = uuid7()
            in_prog: dict[str, Any] = {
                "state": "IN_PROGRESS",
                "operationId": op_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "payloadSha256": payload_sha256,
                "artifactSha256": artifact_sha256,
                "leaseToken": lease_token,
                "executionGeneration": 1,
                "leaseAcquiredAt": now_iso,
                "fenced": False,
                "createdAt": now_iso,
                "updatedAt": now_iso,
                "reconciliationStatus": "PENDING",
            }
            ws.idempotency_guards[guard_key] = (in_prog, float("inf"))
            return ("CLAIMED", {"leaseToken": lease_token, "executionGeneration": 1})

    def complete_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        envelope: dict[str, Any],
        lease_token: str | None = None,
        execution_generation: int | None = None,
        ttl_s: float = 86400.0,
    ) -> bool:
        now = time.time()
        now_iso = _now_iso()
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is None:
                return False
            rec = existing[0]
            if str(rec.get("state") or "") != "IN_PROGRESS":
                return False
            if rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            completed: dict[str, Any] = {
                "state": "COMPLETED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationId": op_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "payloadSha256": payload_sha256,
                "artifactSha256": artifact_sha256,
                "leaseToken": rec.get("leaseToken"),
                "executionGeneration": rec.get("executionGeneration", 1),
                "leaseAcquiredAt": rec.get("leaseAcquiredAt"),
                "createdAt": rec.get("createdAt") or now_iso,
                "fenced": True,
                "downstreamCommitted": True,
                "completedAt": now_iso,
                "updatedAt": now_iso,
                "reconciliationStatus": "NONE",
                "envelope": copy.deepcopy(envelope),
            }
            ws.idempotency_guards[guard_key] = (completed, now + float(ttl_s))
            return True

    def mark_idempotency_outcome_unknown(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        error_detail: str | None = None,
        failure_stage: str | None = None,
        downstream_committed: bool = False,
        downstream_ref: str | None = None,
        lease_token: str | None = None,
        execution_generation: int | None = None,
        ttl_s: float = 86400.0,
    ) -> bool:
        del ttl_s  # R12-04: OUTCOME_UNKNOWN records are retained indefinitely until reconciled
        now_iso = _now_iso()
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is None:
                return False
            rec = existing[0]
            if str(rec.get("state") or "") not in _UNRESOLVED_STATES:
                return False
            if rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            unknown: dict[str, Any] = {
                "state": "OUTCOME_UNKNOWN",
                "operationId": op_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "payloadSha256": payload_sha256,
                "artifactSha256": artifact_sha256,
                "leaseToken": rec.get("leaseToken"),
                "executionGeneration": rec.get("executionGeneration", 1),
                "leaseAcquiredAt": rec.get("leaseAcquiredAt"),
                "createdAt": rec.get("createdAt") or now_iso,
                "fenced": False,
                "error": error_detail or "ambiguous_downstream_error",
                "failureStage": failure_stage,
                "downstreamCommitted": bool(downstream_committed),
                "downstreamRef": downstream_ref,
                "updatedAt": now_iso,
                "reconciliationStatus": "PENDING",
            }
            ws.idempotency_guards[guard_key] = (unknown, float("inf"))
            return True

    def reconcile_idempotency_record(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        outcome: str,
        envelope: dict[str, Any] | None = None,
        downstream_ref: str | None = None,
        proven_not_executed: bool = False,
        non_execution_proof: Mapping[str, Any] | None = None,
        side_effects: list[dict[str, Any]] | None = None,
        expected_generation: int | None = None,
        http_status: int | None = None,
        downstream_committed: bool | None = None,
        ttl_s: float = 86400.0,
    ) -> dict[str, Any]:
        if outcome not in ("COMPLETED", "FAILED", "RECONCILED_NOT_EXECUTED"):
            raise UiCustomizationV2Error("INVALID_RECONCILIATION_OUTCOME", 422, {"outcome": outcome})
        now = time.time()
        now_iso = _now_iso()
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is None:
                raise UiCustomizationV2Error(
                    "OPERATION_NOT_FOUND", 404, {"extensionId": extension_id, "operationId": op_id}
                )
            rec_orig, orig_exp_ts = existing
            rec = copy.deepcopy(rec_orig)
            current_state = str(rec.get("state") or "")
            if current_state not in _UNRESOLVED_STATES:
                is_expired = orig_exp_ts <= now
                orig_exp_iso = (
                    None if not math.isfinite(orig_exp_ts) else datetime.fromtimestamp(orig_exp_ts, tz=UTC).isoformat()
                )
                return _format_operation_receipt(
                    operation_key=op_id,
                    rec=rec,
                    is_expired=is_expired,
                    updated_at=str(rec.get("updatedAt") or "") or None,
                    expires_at=orig_exp_iso,
                    scope=scope,
                    extension_id=extension_id,
                )
            current_gen = int(rec.get("executionGeneration") or 0)
            if expected_generation is not None and current_gen != int(expected_generation):
                raise UiCustomizationV2Error(
                    "STALE_RECONCILIATION_GENERATION",
                    409,
                    {
                        "extensionId": extension_id,
                        "operationId": op_id,
                        "expectedGeneration": int(expected_generation),
                        "actualGeneration": current_gen,
                    },
                )
            sanitized_se = _sanitize_side_effects(side_effects)
            if outcome == "COMPLETED":
                rec["executionGeneration"] = current_gen + 1
                rec["fenced"] = True
                rec["state"] = "COMPLETED"
                rec["outcomeClassification"] = "COMMITTED_SUCCESS"
                rec["reconciliationStatus"] = "RECONCILED_COMMITTED"
                rec["reconciledAt"] = now_iso
                rec["completedAt"] = rec.get("completedAt") or now_iso
                rec["updatedAt"] = now_iso
                rec["downstreamCommitted"] = True
                if downstream_ref is not None:
                    rec["downstreamRef"] = downstream_ref
                if envelope is not None:
                    rec["envelope"] = copy.deepcopy(envelope)
                if sanitized_se is not None:
                    rec["sideEffects"] = sanitized_se
                exp_ts = now + float(ttl_s)
                ws.idempotency_guards[guard_key] = (rec, exp_ts)
                return _format_operation_receipt(
                    operation_key=op_id,
                    rec=rec,
                    is_expired=False,
                    updated_at=now_iso,
                    expires_at=datetime.fromtimestamp(exp_ts, tz=UTC).isoformat(),
                    scope=scope,
                    extension_id=extension_id,
                )
            if outcome == "FAILED":
                fail_http = int(http_status) if isinstance(http_status, int) and http_status >= 400 else 502
                rec["executionGeneration"] = current_gen + 1
                rec["fenced"] = True
                rec["state"] = "FAILED"
                rec["outcomeClassification"] = "COMMITTED_FAILURE"
                rec["httpStatus"] = fail_http
                rec["reconciliationStatus"] = "RECONCILED_FAILED"
                rec["reconciledAt"] = now_iso
                rec["completedAt"] = rec.get("completedAt") or now_iso
                rec["updatedAt"] = now_iso
                rec["downstreamCommitted"] = bool(downstream_committed) if downstream_committed is not None else False
                if downstream_ref is not None:
                    rec["downstreamRef"] = downstream_ref
                if sanitized_se is not None:
                    rec["sideEffects"] = sanitized_se
                exp_ts = now + float(ttl_s)
                ws.idempotency_guards[guard_key] = (rec, exp_ts)
                return _format_operation_receipt(
                    operation_key=op_id,
                    rec=rec,
                    is_expired=False,
                    updated_at=now_iso,
                    expires_at=datetime.fromtimestamp(exp_ts, tz=UTC).isoformat(),
                    scope=scope,
                    extension_id=extension_id,
                )
            has_proof_payload = isinstance(non_execution_proof, Mapping) and len(non_execution_proof) > 0
            if not proven_not_executed or not has_proof_payload:
                raise UiCustomizationV2Error(
                    "NON_EXECUTION_PROOF_REQUIRED",
                    409,
                    {
                        "extensionId": extension_id,
                        "operationId": op_id,
                        "state": current_state,
                        "reason": "ABSENCE_IS_NOT_PROOF_OF_NON_EXECUTION",
                    },
                )
            rec["executionGeneration"] = current_gen + 1
            rec["fenced"] = True
            rec["state"] = "RECONCILED_NOT_EXECUTED"
            rec["outcomeClassification"] = "COMMITTED_FAILURE"
            rec["reconciliationStatus"] = "RECONCILED_NOT_EXECUTED"
            rec["reconciledAt"] = now_iso
            rec["updatedAt"] = now_iso
            rec["downstreamCommitted"] = False
            if non_execution_proof is not None:
                rec["nonExecutionProof"] = copy.deepcopy(dict(non_execution_proof))
            if sanitized_se is not None:
                rec["sideEffects"] = sanitized_se
            exp_ts = now + float(ttl_s)
            ws.idempotency_guards[guard_key] = (rec, exp_ts)
            return _format_operation_receipt(
                operation_key=op_id,
                rec=rec,
                is_expired=False,
                updated_at=now_iso,
                expires_at=datetime.fromtimestamp(exp_ts, tz=UTC).isoformat(),
                scope=scope,
                extension_id=extension_id,
            )

    def release_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        lease_token: str | None = None,
        execution_generation: int | None = None,
    ) -> bool:
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._lock:
            ws = self._ws(scope)
            existing = ws.idempotency_guards.get(guard_key)
            if existing is None:
                return False
            rec = existing[0]
            if str(rec.get("state") or "") != "IN_PROGRESS" or rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            ws.idempotency_guards.pop(guard_key, None)
            return True


# ---------------------------------------------------------------------------
# Standalone PostgreSQL 0066 Persistence Store (P0-1 & P1-6)
# ---------------------------------------------------------------------------

_PG_TO_V2_STATUS: dict[str, str] = {
    "PREVIEW_READY": "PENDING_APPROVAL",
    "USER_APPROVED": "APPROVED",
    "ACTIVE": "ACTIVE",
    "REVOKED": "REVOKED",
    "DISABLED": "DISABLED",
    "QUARANTINED": "QUARANTINED",
    "DRAFT": "PENDING_APPROVAL",
}


class PostgresUiCustomizationV2Store:
    """Standalone PostgreSQL 0066 CAS store across all 7 tables + ui_customization_releases.

    Enforces FORCED RLS (`aiagent.tenant_id` & `aiagent.owner_user_id`) and acquires
    `SELECT ... FOR UPDATE` on `agent.ui_workspace_config_head` for all mutating operations.
    """

    def __init__(
        self, db: Database, *, max_unresolved_operations: int = MAX_UNRESOLVED_OPERATIONS_PER_WORKSPACE
    ) -> None:
        self._db = db
        self._max_unresolved_operations = max(1, int(max_unresolved_operations))

    def _set_owner_rls(self, cur: Any, scope: Scope) -> None:
        cur.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (scope.user_id,))

    def _ensure_and_lock_head(
        self,
        cur: Any,
        scope: Scope,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        self._set_owner_rls(cur, scope)
        cur.execute(
            """
            INSERT INTO agent.ui_workspace_config_head (tenant_id, owner_user_id, workspace_id)
            VALUES (%s, %s, %s)
            ON CONFLICT (tenant_id, owner_user_id, workspace_id) DO NOTHING
            """,
            (scope.tenant_id, scope.user_id, scope.workspace_id),
        )
        cur.execute(
            """
            SELECT config_revision, revocation_epoch, active_snapshot_id, lkg_snapshot_id, host_policy_version
            FROM agent.ui_workspace_config_head
            WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
            FOR UPDATE
            """,
            (scope.tenant_id, scope.user_id, scope.workspace_id),
        )
        row = cur.fetchone()
        if row is None:
            raise UiCustomizationV2Error("WORKSPACE_NOT_FOUND", 404)
        cur_rev = int(row["config_revision"])
        if expected_config_revision is not None and expected_config_revision != cur_rev:
            raise UiCustomizationV2Error(
                "CONFIG_REVISION_CONFLICT",
                409,
                {"expectedConfigRevision": expected_config_revision, "currentConfigRevision": cur_rev},
            )
        return {
            "config_revision": cur_rev,
            "revocation_epoch": int(row["revocation_epoch"]),
            "active_snapshot_id": str(row["active_snapshot_id"]) if row["active_snapshot_id"] else None,
            "lkg_snapshot_id": str(row["lkg_snapshot_id"]) if row["lkg_snapshot_id"] else None,
            "host_policy_version": str(row["host_policy_version"]),
        }

    def _row_to_release(self, row: Mapping[str, Any]) -> dict[str, Any]:
        manifest = row["artifact_json"] if isinstance(row["artifact_json"], dict) else {}
        req_caps = list(row["requested_capabilities_json"] or [])
        app_caps = list(row["approved_capabilities_json"] or [])
        return {
            "releaseId": str(row["id"]),
            "extensionId": str(row["extension_id"]),
            "version": str(row["version"]),
            "packageKind": str(row["package_kind"]),
            "status": _PG_TO_V2_STATUS.get(str(row["status"]), str(row["status"])),
            "artifactSha256": str(row["artifact_sha256"] or ""),
            "manifest": copy.deepcopy(manifest),
            "permissions": req_caps,
            "approvedCapabilities": app_caps,
            "installSource": "studio",
            "events": None,
            "createdAt": _iso(row["created_at"]),
            "approvedAt": _iso(row["approved_at"]),
            "revokedAt": _iso(row["revoked_at"]),
        }

    def _row_to_installation(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "extensionId": str(row["extension_id"]),
            "activeReleaseId": str(row["active_release_id"]) if row["active_release_id"] else None,
            "lkgReleaseId": str(row["lkg_release_id"]) if row["lkg_release_id"] else None,
            "previousReleaseId": str(row["previous_release_id"]) if row["previous_release_id"] else None,
            "packageKind": str(row["package_kind"]),
            "enabled": bool(row["enabled"]),
            "quarantined": bool(row["quarantined"]),
            "quarantineReason": row["quarantine_reason"],
            "crashCount": int(row["crash_count"]),
            "userSettings": copy.deepcopy(row["user_settings_json"] or {}),
            "installSource": str(row["install_source"]),
            "revision": int(row["revision"]),
        }

    def _row_to_snapshot(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "parentRevision": int(row["parent_revision"]),
            "configRevision": int(row["config_revision"]),
            "snapshotSha256": str(row["snapshot_sha256"]),
            "themeReleaseId": str(row["theme_release_id"]) if row["theme_release_id"] else None,
            "themeSha256": str(row["theme_sha256"]) if row["theme_sha256"] else None,
            "activeReleases": copy.deepcopy(row["active_releases_json"] or []),
            "compositionPlan": copy.deepcopy(row["composition_plan_json"] or {}),
            "diagnostics": copy.deepcopy(row["diagnostics_json"] or []),
            "hostPolicyVersion": str(row["host_policy_version"]),
            "revocationEpoch": int(row["revocation_epoch"]),
            "status": str(row["status"]),
            "isLkg": bool(row["is_lkg"]),
            "createdAt": _iso(row["created_at"]),
            "activatedAt": _iso(row["activated_at"]),
        }

    def _fetch_snapshot(self, cur: Any, scope: Scope, snap_id: str | None) -> dict[str, Any] | None:
        if not snap_id:
            return None
        cur.execute(
            """
            SELECT id, parent_revision, config_revision, snapshot_sha256, theme_release_id, theme_sha256,
                   active_releases_json, composition_plan_json, diagnostics_json, host_policy_version,
                   revocation_epoch, status, is_lkg, created_at, activated_at
            FROM agent.ui_config_snapshots
            WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
            """,
            (scope.tenant_id, scope.user_id, scope.workspace_id, snap_id),
        )
        row = cur.fetchone()
        return self._row_to_snapshot(row) if row is not None else None

    def _fetch_active_releases_pg(self, cur: Any, scope: Scope) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        cur.execute(
            """
            SELECT r.id, r.extension_id, r.version, r.package_kind, r.status, r.artifact_json,
                   r.artifact_sha256, r.requested_capabilities_json, r.approved_capabilities_json,
                   r.created_at, r.approved_at, r.revoked_at, i.install_source
            FROM agent.ui_extension_installations i
            JOIN agent.ui_customization_releases r
              ON r.id = i.active_release_id
             AND r.tenant_id = i.tenant_id
             AND r.owner_user_id = i.owner_user_id
             AND r.workspace_id = i.workspace_id
            WHERE i.tenant_id = %s AND i.owner_user_id = %s AND i.workspace_id = %s
              AND i.enabled = true AND i.quarantined = false AND i.active_release_id IS NOT NULL
              AND r.status <> 'REVOKED'
            ORDER BY i.extension_id
            """,
            (scope.tenant_id, scope.user_id, scope.workspace_id),
        )
        ext_releases: list[dict[str, Any]] = []
        active_theme: dict[str, Any] | None = None
        for row in cur.fetchall():
            rel = self._row_to_release(row)
            rel["installSource"] = str(row["install_source"])
            if rel["packageKind"] == "client-theme":
                active_theme = rel
            else:
                ext_releases.append(rel)
        return ext_releases, active_theme

    def _fetch_active_dep_edges_pg(self, cur: Any, scope: Scope) -> list[tuple[str, str, bool]]:
        """P1-4: Compute reverse-dependency edges strictly from currently ACTIVE installations."""
        cur.execute(
            """
            SELECT i.extension_id, d.depends_on_extension_id, d.optional
            FROM agent.ui_extension_installations i
            JOIN agent.ui_release_dependencies d
              ON d.release_id = i.active_release_id
             AND d.tenant_id = i.tenant_id
             AND d.owner_user_id = i.owner_user_id
             AND d.workspace_id = i.workspace_id
            WHERE i.tenant_id = %s AND i.owner_user_id = %s AND i.workspace_id = %s
              AND i.enabled = true AND i.quarantined = false AND i.active_release_id IS NOT NULL
            """,
            (scope.tenant_id, scope.user_id, scope.workspace_id),
        )
        return [
            (str(r["extension_id"]), str(r["depends_on_extension_id"]), bool(r["optional"])) for r in cur.fetchall()
        ]

    def _commit_snapshot_pg(
        self,
        cur: Any,
        scope: Scope,
        head: dict[str, Any],
        plan: dict[str, Any],
        *,
        theme_release_id: str | None,
        status: str = "ACTIVE",
        is_lkg: bool = False,
    ) -> dict[str, Any]:
        parent_rev = head["config_revision"]
        new_rev = parent_rev + 1
        snap_id = uuid7()
        cur.execute(
            """
            INSERT INTO agent.ui_config_snapshots (
              id, tenant_id, owner_user_id, workspace_id, parent_revision, config_revision,
              snapshot_sha256, theme_release_id, theme_sha256, active_releases_json,
              composition_plan_json, diagnostics_json, host_policy_version, revocation_epoch,
              status, is_lkg, activated_at
            )
            VALUES (
              %s, %s, %s, %s, %s, %s,
              %s, %s, %s, %s::jsonb,
              %s::jsonb, %s::jsonb, %s, %s,
              %s, %s, now()
            )
            RETURNING id, parent_revision, config_revision, snapshot_sha256, theme_release_id, theme_sha256,
                      active_releases_json, composition_plan_json, diagnostics_json, host_policy_version,
                      revocation_epoch, status, is_lkg, created_at, activated_at
            """,
            (
                snap_id,
                scope.tenant_id,
                scope.user_id,
                scope.workspace_id,
                parent_rev,
                new_rev,
                plan["snapshotSha256"],
                theme_release_id,
                plan["themeSha256"],
                json.dumps(plan["activeReleases"]),
                json.dumps(plan["slots"]),
                json.dumps(plan["diagnostics"]),
                head["host_policy_version"],
                head["revocation_epoch"],
                status,
                is_lkg,
            ),
        )
        snap = self._row_to_snapshot(cur.fetchone())
        head["config_revision"] = new_rev
        head["active_snapshot_id"] = snap_id
        if is_lkg:
            head["lkg_snapshot_id"] = snap_id
        cur.execute(
            """
            UPDATE agent.ui_workspace_config_head
            SET config_revision = %s,
                revocation_epoch = %s,
                active_snapshot_id = %s,
                lkg_snapshot_id = %s,
                updated_at = now()
            WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
            """,
            (
                new_rev,
                head["revocation_epoch"],
                snap_id,
                head["lkg_snapshot_id"],
                scope.tenant_id,
                scope.user_id,
                scope.workspace_id,
            ),
        )
        return snap

    def get_state(self, scope: Scope) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT config_revision, revocation_epoch, active_snapshot_id, lkg_snapshot_id, host_policy_version
                FROM agent.ui_workspace_config_head
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            row = cur.fetchone()
            if row is None:
                cfg_rev, rev_epoch, active_sid, lkg_sid, host_ver = 1, 1, None, None, "2.0"
            else:
                cfg_rev = int(row["config_revision"])
                rev_epoch = int(row["revocation_epoch"])
                active_sid = str(row["active_snapshot_id"]) if row["active_snapshot_id"] else None
                lkg_sid = str(row["lkg_snapshot_id"]) if row["lkg_snapshot_id"] else None
                host_ver = str(row["host_policy_version"])
            active_snap = self._fetch_snapshot(cur, scope, active_sid)
            lkg_snap = self._fetch_snapshot(cur, scope, lkg_sid)
            cur.execute(
                """
                SELECT extension_id, active_release_id, lkg_release_id, previous_release_id,
                       package_kind, enabled, quarantined, quarantine_reason, crash_count,
                       user_settings_json, install_source, revision
                FROM agent.ui_extension_installations
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                ORDER BY extension_id
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            installations = [self._row_to_installation(r) for r in cur.fetchall()]
            active_rels, _ = self._fetch_active_releases_pg(cur, scope)
            active_manifests: list[dict[str, Any]] = []
            for rel in active_rels:
                manifest = rel.get("manifest")
                if not isinstance(manifest, dict):
                    art = rel.get("artifact")
                    manifest = art.get("manifest") if isinstance(art, dict) else None
                if isinstance(manifest, dict):
                    active_manifests.append(copy.deepcopy(manifest))
            if isinstance(active_snap, dict):
                active_snap["manifests"] = copy.deepcopy(active_manifests)
            return {
                "schemaVersion": 2,
                "configRevision": cfg_rev,
                "revocationEpoch": rev_epoch,
                "hostPolicyVersion": host_ver,
                "activeSnapshotId": active_sid,
                "lkgSnapshotId": lkg_sid,
                "activeSnapshot": active_snap,
                "lkgSnapshot": lkg_snap,
                "activeManifests": active_manifests,
                "installations": installations,
                "policy": {
                    "wasmEnabled": False,
                    "softActiveExtensionsCap": SOFT_ACTIVE_EXTENSIONS_CAP,
                    "hardActiveExtensionsCap": HARD_ACTIVE_EXTENSIONS_CAP,
                },
            }

    def list_releases(self, scope: Scope, *, extension_id: str | None = None) -> list[dict[str, Any]]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            if extension_id is not None:
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, status, artifact_json,
                           artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                           created_at, approved_at, revoked_at
                    FROM agent.ui_customization_releases
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                    ORDER BY created_at ASC, id ASC
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
                )
            else:
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, status, artifact_json,
                           artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                           created_at, approved_at, revoked_at
                    FROM agent.ui_customization_releases
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                    ORDER BY created_at ASC, id ASC
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
            return [self._row_to_release(r) for r in cur.fetchall()]

    def get_release(self, scope: Scope, release_id: str) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT id, extension_id, version, package_kind, status, artifact_json,
                       artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                       created_at, approved_at, revoked_at
                FROM agent.ui_customization_releases
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            return self._row_to_release(row)

    def create_release(
        self,
        scope: Scope,
        *,
        extension_id: str,
        version: str,
        package_kind: str,
        manifest: dict[str, Any],
        install_source: str = "studio",
        events: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        _validate_release_inputs(extension_id, version, package_kind, manifest)
        artifact_sha = canonical_sha256(manifest)
        rel_id = uuid7()
        title = str(manifest.get("displayName") or extension_id).strip()[:256] or extension_id
        perms = list(manifest.get("permissions", []))

        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                INSERT INTO agent.ui_customization_releases (
                  id, tenant_id, owner_user_id, workspace_id, package_kind, extension_id,
                  version, title, status, artifact_json, artifact_sha256,
                  requested_capabilities_json, approved_capabilities_json
                )
                VALUES (
                  %s, %s, %s, %s, %s, %s,
                  %s, %s, 'PREVIEW_READY', %s::jsonb, %s,
                  %s::jsonb, '[]'::jsonb
                )
                RETURNING id, extension_id, version, package_kind, status, artifact_json,
                          artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                          created_at, approved_at, revoked_at
                """,
                (
                    rel_id,
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    package_kind,
                    extension_id,
                    version,
                    title,
                    json.dumps(manifest),
                    artifact_sha,
                    json.dumps(perms),
                ),
            )
            created_row = cur.fetchone()
            assert created_row is not None
            rel = self._row_to_release(created_row)
            rel["installSource"] = install_source
            rel["events"] = copy.deepcopy(events) if events else None

            deps = manifest.get("dependencies", {})
            if isinstance(deps, Mapping):
                for dep_ext, req_spec in deps.items():
                    req_range = req_spec.get("range", "*") if isinstance(req_spec, Mapping) else str(req_spec)
                    opt = bool(req_spec.get("optional", False)) if isinstance(req_spec, Mapping) else False
                    cur.execute(
                        """
                        INSERT INTO agent.ui_release_dependencies (
                          tenant_id, owner_user_id, workspace_id, release_id,
                          depends_on_extension_id, version_range, optional
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, owner_user_id, workspace_id, release_id, depends_on_extension_id)
                        DO UPDATE SET version_range = EXCLUDED.version_range, optional = EXCLUDED.optional
                        """,
                        (scope.tenant_id, scope.user_id, scope.workspace_id, rel_id, str(dep_ext), str(req_range), opt),
                    )
            return rel

    def approve_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        approved_capabilities: list[str] | None = None,
    ) -> dict[str, Any]:
        if approved_capabilities is None or not isinstance(approved_capabilities, list):
            raise UiCustomizationV2Error("APPROVED_CAPABILITIES_REQUIRED", 422)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT id, extension_id, version, package_kind, status, artifact_json,
                       artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                       created_at, approved_at, revoked_at
                FROM agent.ui_customization_releases
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            rel = self._row_to_release(row)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            if rel["status"] != "PENDING_APPROVAL":
                raise UiCustomizationV2Error(
                    "INVALID_RELEASE_STATE",
                    409,
                    {"status": rel["status"], "requiredStatus": "PENDING_APPROVAL"},
                )
            req_caps = set(rel.get("permissions", []))
            if set(approved_capabilities) != req_caps:
                raise UiCustomizationV2Error(
                    "CAPABILITY_APPROVAL_MISMATCH",
                    409,
                    {"requested": sorted(req_caps), "approved": sorted(set(approved_capabilities))},
                )
            recomputed = canonical_sha256(rel["manifest"])
            if recomputed != rel["artifactSha256"] or recomputed != expected_artifact_sha256:
                raise UiCustomizationV2Error(
                    "ARTIFACT_DIGEST_MISMATCH",
                    409,
                    {"expected": expected_artifact_sha256, "actual": recomputed},
                )
            cur.execute(
                """
                UPDATE agent.ui_customization_releases
                SET status = 'USER_APPROVED',
                    approved_capabilities_json = %s::jsonb,
                    approved_at = now(),
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                RETURNING id, extension_id, version, package_kind, status, artifact_json,
                          artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                          created_at, approved_at, revoked_at
                """,
                (json.dumps(sorted(req_caps)), scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            approved_row = cur.fetchone()
            assert approved_row is not None
            return self._row_to_release(approved_row)

    def activate_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        expected_artifact_sha256: str,
        expected_config_revision: int | None = None,
        expected_revocation_epoch: int | None = None,
        expected_snapshot_sha256: str | None = None,
        exclusive_owners: Mapping[str, str] | None = None,
        platform: str = "desktop_egui",
    ) -> dict[str, Any]:
        if expected_config_revision is None or type(expected_config_revision) is not int:
            raise UiCustomizationV2Error("EXPECTED_CONFIG_REVISION_REQUIRED", 422)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            if expected_revocation_epoch is not None and expected_revocation_epoch != head["revocation_epoch"]:
                raise UiCustomizationV2Error(
                    "REVOCATION_EPOCH_CONFLICT",
                    409,
                    {
                        "expectedRevocationEpoch": expected_revocation_epoch,
                        "currentRevocationEpoch": head["revocation_epoch"],
                    },
                )
            if expected_snapshot_sha256 is not None:
                cur_snap = self._fetch_snapshot(cur, scope, head["active_snapshot_id"])
                cur_sha = cur_snap["snapshotSha256"] if cur_snap else None
                if cur_sha != expected_snapshot_sha256:
                    raise UiCustomizationV2Error(
                        "SNAPSHOT_DIGEST_CONFLICT",
                        409,
                        {"expectedSnapshotSha256": expected_snapshot_sha256, "currentSnapshotSha256": cur_sha},
                    )

            cur.execute(
                """
                SELECT id, extension_id, version, package_kind, status, artifact_json,
                       artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                       created_at, approved_at, revoked_at
                FROM agent.ui_customization_releases
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            rel = self._row_to_release(row)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            if rel["status"] != "APPROVED" and rel["status"] != "ACTIVE":
                raise UiCustomizationV2Error("APPROVAL_REQUIRED", 409)
            recomputed = canonical_sha256(rel["manifest"])
            if recomputed != rel["artifactSha256"] or recomputed != expected_artifact_sha256:
                raise UiCustomizationV2Error(
                    "ARTIFACT_DIGEST_MISMATCH",
                    409,
                    {"expected": expected_artifact_sha256, "actual": recomputed},
                )

            ext_id = rel["extensionId"]
            pkg_kind = rel["packageKind"]
            candidate_exts, candidate_theme = self._fetch_active_releases_pg(cur, scope)
            if pkg_kind == "client-theme":
                candidate_theme = rel
            else:
                candidate_exts = [r for r in candidate_exts if r["extensionId"] != ext_id] + [rel]

            plan = compose_configuration(
                candidate_exts,
                theme=candidate_theme,
                platform=platform,
                exclusive_owners=exclusive_owners,
                host_policy_version=head["host_policy_version"],
            )
            if not plan["canActivate"]:
                code = (
                    "USER_DECISION_REQUIRED"
                    if plan["status"] == DiagnosticSeverity.USER_DECISION.value
                    else "COMPOSITION_BLOCKED"
                )
                raise UiCustomizationV2Error(code, 409, {"plan": plan})

            if pkg_kind == "client-theme":
                cur.execute(
                    """
                    UPDATE agent.ui_extension_installations
                    SET enabled = false,
                        previous_release_id = active_release_id,
                        active_release_id = NULL,
                        revision = revision + 1,
                        updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND package_kind = 'client-theme' AND extension_id <> %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, ext_id),
                )

            cur.execute(
                """
                INSERT INTO agent.ui_extension_installations (
                  tenant_id, owner_user_id, workspace_id, extension_id,
                  active_release_id, package_kind, enabled, quarantined, quarantine_reason,
                  install_source, revision
                )
                VALUES (%s, %s, %s, %s, %s, %s, true, false, NULL, 'studio', 1)
                ON CONFLICT (tenant_id, owner_user_id, workspace_id, extension_id)
                DO UPDATE SET
                  previous_release_id = agent.ui_extension_installations.active_release_id,
                  active_release_id = EXCLUDED.active_release_id,
                  enabled = true,
                  quarantined = false,
                  quarantine_reason = NULL,
                  revision = agent.ui_extension_installations.revision + 1,
                  updated_at = now()
                RETURNING extension_id, active_release_id, lkg_release_id, previous_release_id,
                          package_kind, enabled, quarantined, quarantine_reason, crash_count,
                          user_settings_json, install_source, revision
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, ext_id, release_id, pkg_kind),
            )
            inst_row = cur.fetchone()
            assert inst_row is not None
            inst = self._row_to_installation(inst_row)

            cur.execute(
                """
                UPDATE agent.ui_customization_releases
                SET status = 'ACTIVE', activated_at = now(), updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )

            theme_rel_id = candidate_theme["releaseId"] if candidate_theme else None
            snap = self._commit_snapshot_pg(cur, scope, head, plan, theme_release_id=theme_rel_id)
            return {
                "configRevision": head["config_revision"],
                "revocationEpoch": head["revocation_epoch"],
                "snapshot": snap,
                "installation": inst,
                "plan": plan,
            }

    def promote_lkg(self, scope: Scope, *, expected_config_revision: int | None = None) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            if not head["active_snapshot_id"]:
                raise UiCustomizationV2Error("NO_ACTIVE_SNAPSHOT", 409)
            cur.execute(
                """
                UPDATE agent.ui_config_snapshots
                SET is_lkg = true, status = 'LKG'
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                RETURNING id, parent_revision, config_revision, snapshot_sha256, theme_release_id, theme_sha256,
                          active_releases_json, composition_plan_json, diagnostics_json, host_policy_version,
                          revocation_epoch, status, is_lkg, created_at, activated_at
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, head["active_snapshot_id"]),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("NO_ACTIVE_SNAPSHOT", 409)
            snap = self._row_to_snapshot(row)
            cur.execute(
                """
                UPDATE agent.ui_workspace_config_head
                SET lkg_snapshot_id = %s, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                """,
                (snap["id"], scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            cur.execute(
                """
                UPDATE agent.ui_extension_installations
                SET lkg_release_id = active_release_id, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND enabled = true AND active_release_id IS NOT NULL
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            return {"lkgSnapshotId": snap["id"], "configRevision": head["config_revision"], "snapshot": snap}

    def disable_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            cur.execute(
                """
                SELECT extension_id FROM agent.ui_extension_installations
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            if cur.fetchone() is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._fetch_active_dep_edges_pg(cur, scope)
            cascade = compute_cascade_dependents(extension_id, edges)
            to_disable = [extension_id, *cascade]
            cur.execute(
                """
                UPDATE agent.ui_extension_installations
                SET enabled = false, revision = revision + 1, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = ANY(%s)
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, to_disable),
            )
            active_exts, active_theme = self._fetch_active_releases_pg(cur, scope)
            plan = compose_configuration(
                active_exts, theme=active_theme, host_policy_version=head["host_policy_version"]
            )
            snap = self._commit_snapshot_pg(
                cur,
                scope,
                head,
                plan,
                theme_release_id=active_theme["releaseId"] if active_theme else None,
            )
            return {
                "configRevision": head["config_revision"],
                "disabled": extension_id,
                "cascadeDisabled": cascade,
                "snapshot": snap,
            }

    def quarantine_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            cur.execute(
                """
                SELECT extension_id FROM agent.ui_extension_installations
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            if cur.fetchone() is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._fetch_active_dep_edges_pg(cur, scope)
            cascade = compute_cascade_dependents(extension_id, edges)
            cur.execute(
                """
                UPDATE agent.ui_extension_installations
                SET enabled = false,
                    quarantined = true,
                    quarantine_reason = %s,
                    crash_count = crash_count + 1,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                """,
                (reason[:1000], scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            if cascade:
                cur.execute(
                    """
                    UPDATE agent.ui_extension_installations
                    SET enabled = false, revision = revision + 1, updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND extension_id = ANY(%s)
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, cascade),
                )
            active_exts, active_theme = self._fetch_active_releases_pg(cur, scope)
            plan = compose_configuration(
                active_exts, theme=active_theme, host_policy_version=head["host_policy_version"]
            )
            snap = self._commit_snapshot_pg(
                cur,
                scope,
                head,
                plan,
                theme_release_id=active_theme["releaseId"] if active_theme else None,
            )
            return {
                "configRevision": head["config_revision"],
                "quarantined": extension_id,
                "cascadeDisabled": cascade,
                "snapshot": snap,
            }

    def uninstall_extension(
        self,
        scope: Scope,
        *,
        extension_id: str,
        expected_config_revision: int | None = None,
        force: bool = False,
        purge_storage: bool = True,
        reason: str = "uninstalled_by_user",
    ) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            cur.execute(
                """
                SELECT extension_id, active_release_id FROM agent.ui_extension_installations
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            inst_row = cur.fetchone()
            if inst_row is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            edges = self._fetch_active_dep_edges_pg(cur, scope)
            cascade = compute_cascade_dependents(extension_id, edges)
            if cascade and not force:
                raise UiCustomizationV2Error(
                    "EXTENSION_HAS_DEPENDENTS",
                    409,
                    {"extensionId": extension_id, "dependents": cascade},
                )

            head["revocation_epoch"] += 1
            active_rel_id = str(inst_row["active_release_id"]) if inst_row["active_release_id"] is not None else None
            cur.execute(
                """
                UPDATE agent.ui_customization_releases
                SET status = 'REVOKED',
                    revoked_at = COALESCE(revoked_at, now()),
                    quarantine_reason = %s,
                    revocation_epoch = %s,
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = %s AND status <> 'REVOKED'
                """,
                (
                    reason[:500],
                    head["revocation_epoch"],
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    extension_id,
                ),
            )

            cur.execute(
                """
                DELETE FROM agent.ui_extension_installations
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )

            if cascade:
                cur.execute(
                    """
                    UPDATE agent.ui_extension_installations
                    SET enabled = false, revision = revision + 1, updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND extension_id = ANY(%s)
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, cascade),
                )

            purged_keys = 0
            if purge_storage:
                cur.execute(
                    """
                    DELETE FROM agent.ui_extension_storage
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
                )
                purged_keys = max(0, int(cur.rowcount or 0))

            active_exts, active_theme = self._fetch_active_releases_pg(cur, scope)
            plan = compose_configuration(
                active_exts, theme=active_theme, host_policy_version=head["host_policy_version"]
            )
            snap = self._commit_snapshot_pg(
                cur,
                scope,
                head,
                plan,
                theme_release_id=active_theme["releaseId"] if active_theme else None,
            )
            return {
                "uninstalled": extension_id,
                "revokedReleaseId": active_rel_id,
                "configRevision": head["config_revision"],
                "revocationEpoch": head["revocation_epoch"],
                "cascadeDisabled": cascade,
                "purgedStorage": purge_storage,
                "purgedStorageKeys": purged_keys,
                "snapshot": snap,
            }

    def rollback(
        self,
        scope: Scope,
        *,
        confirm_reauth: bool,
        target_revision: int | None = None,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        if not confirm_reauth:
            raise UiCustomizationV2Error("REAUTH_REQUIRED", 403)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            target_snap: dict[str, Any] | None = None
            if target_revision is not None:
                cur.execute(
                    """
                    SELECT id, parent_revision, config_revision, snapshot_sha256, theme_release_id, theme_sha256,
                           active_releases_json, composition_plan_json, diagnostics_json, host_policy_version,
                           revocation_epoch, status, is_lkg, created_at, activated_at
                    FROM agent.ui_config_snapshots
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND config_revision = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, target_revision),
                )
                row = cur.fetchone()
                target_snap = self._row_to_snapshot(row) if row is not None else None
            elif head["lkg_snapshot_id"]:
                target_snap = self._fetch_snapshot(cur, scope, head["lkg_snapshot_id"])

            if target_snap is None:
                raise UiCustomizationV2Error("ROLLBACK_TARGET_NOT_FOUND", 404)

            restored_exts: list[dict[str, Any]] = []
            for ref in target_snap["activeReleases"]:
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, status, artifact_json,
                           artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                           created_at, approved_at, revoked_at
                    FROM agent.ui_customization_releases
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, ref["releaseId"]),
                )
                rrow = cur.fetchone()
                if rrow is None or str(rrow["status"]) == "REVOKED":
                    raise UiCustomizationV2Error(
                        "ROLLBACK_CONTAINS_REVOKED_RELEASE", 410, {"releaseId": ref["releaseId"]}
                    )
                restored_exts.append(self._row_to_release(rrow))

            restored_theme: dict[str, Any] | None = None
            if target_snap.get("themeReleaseId"):
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, status, artifact_json,
                           artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                           created_at, approved_at, revoked_at
                    FROM agent.ui_customization_releases
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, target_snap["themeReleaseId"]),
                )
                trow = cur.fetchone()
                if trow is None or str(trow["status"]) == "REVOKED":
                    raise UiCustomizationV2Error("ROLLBACK_CONTAINS_REVOKED_RELEASE", 410)
                restored_theme = self._row_to_release(trow)

            active_map = {r["extensionId"]: r["releaseId"] for r in restored_exts}
            if restored_theme:
                active_map[restored_theme["extensionId"]] = restored_theme["releaseId"]

            if active_map:
                cur.execute(
                    """
                    SELECT extension_id FROM agent.ui_extension_installations
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
                installed_ext_ids = {str(row["extension_id"]) for row in cur.fetchall()}
                for ext_id, rel_id in active_map.items():
                    if ext_id not in installed_ext_ids:
                        raise UiCustomizationV2Error(
                            "ROLLBACK_CONTAINS_UNINSTALLED_EXTENSION",
                            410,
                            {"extensionId": ext_id, "releaseId": rel_id},
                        )

            cur.execute(
                """
                UPDATE agent.ui_extension_installations
                SET enabled = false, revision = revision + 1, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            for ext_id, rel_id in active_map.items():
                cur.execute(
                    """
                    UPDATE agent.ui_extension_installations
                    SET enabled = true, active_release_id = %s, quarantined = false, updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                    """,
                    (rel_id, scope.tenant_id, scope.user_id, scope.workspace_id, ext_id),
                )

            plan = compose_configuration(
                restored_exts, theme=restored_theme, host_policy_version=head["host_policy_version"]
            )
            snap = self._commit_snapshot_pg(
                cur,
                scope,
                head,
                plan,
                theme_release_id=restored_theme["releaseId"] if restored_theme else None,
                status="ACTIVE",
            )
            return {
                "configRevision": head["config_revision"],
                "revocationEpoch": head["revocation_epoch"],
                "rolledBackToRevision": target_snap["configRevision"],
                "snapshot": snap,
            }

    def revoke_release(
        self,
        scope: Scope,
        *,
        release_id: str,
        reason: str,
        expected_config_revision: int | None = None,
    ) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope, expected_config_revision)
            cur.execute(
                """
                SELECT id, extension_id, status
                FROM agent.ui_customization_releases
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            ext_id = str(row["extension_id"])
            edges = self._fetch_active_dep_edges_pg(cur, scope)
            cascade = compute_cascade_dependents(ext_id, edges)

            head["revocation_epoch"] += 1
            cur.execute(
                """
                UPDATE agent.ui_customization_releases
                SET status = 'REVOKED',
                    revoked_at = now(),
                    quarantine_reason = %s,
                    revocation_epoch = %s,
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (
                    reason[:500],
                    head["revocation_epoch"],
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    release_id,
                ),
            )
            cur.execute(
                """
                UPDATE agent.ui_extension_installations
                SET enabled = false, active_release_id = NULL, revision = revision + 1, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = %s AND active_release_id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, ext_id, release_id),
            )
            if cascade:
                cur.execute(
                    """
                    UPDATE agent.ui_extension_installations
                    SET enabled = false, revision = revision + 1, updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND extension_id = ANY(%s)
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, cascade),
                )

            active_exts, active_theme = self._fetch_active_releases_pg(cur, scope)
            plan = compose_configuration(
                active_exts, theme=active_theme, host_policy_version=head["host_policy_version"]
            )
            snap = self._commit_snapshot_pg(
                cur,
                scope,
                head,
                plan,
                theme_release_id=active_theme["releaseId"] if active_theme else None,
            )
            return {
                "revokedReleaseId": release_id,
                "extensionId": ext_id,
                "revocationEpoch": head["revocation_epoch"],
                "configRevision": head["config_revision"],
                "cascadeDisabled": cascade,
                "snapshot": snap,
            }

    def export_release(self, scope: Scope, *, release_id: str) -> dict[str, Any]:
        rel = self.get_release(scope, release_id)
        return {
            "schemaVersion": 2,
            "extensionId": rel["extensionId"],
            "version": rel["version"],
            "packageKind": rel["packageKind"],
            "artifactSha256": rel["artifactSha256"],
            "manifest": copy.deepcopy(rel["manifest"]),
        }

    def import_release(self, scope: Scope, *, bundle: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(bundle, Mapping) or bundle.get("schemaVersion") != 2:
            raise UiCustomizationV2Error("INVALID_IMPORT_BUNDLE", 422)
        manifest = bundle.get("manifest")
        if not isinstance(manifest, dict):
            raise UiCustomizationV2Error("INVALID_IMPORT_BUNDLE", 422)
        expected_sha = bundle.get("artifactSha256")
        if not isinstance(expected_sha, str) or not expected_sha.strip():
            raise UiCustomizationV2Error("ARTIFACT_DIGEST_REQUIRED", 422)
        if canonical_sha256(manifest) != expected_sha:
            raise UiCustomizationV2Error("ARTIFACT_DIGEST_MISMATCH", 409)
        return self.create_release(
            scope,
            extension_id=str(bundle.get("extensionId") or manifest.get("extensionId", "")),
            version=str(bundle.get("version") or manifest.get("version", "")),
            package_kind=str(bundle.get("packageKind", "client-ui")),
            manifest=manifest,
            install_source="import",
        )

    def sync_device(
        self,
        scope: Scope,
        *,
        device_id: str,
        platform: str,
        applied_config_revision: int = 0,
        applied_revocation_epoch: int = 0,
        safe_mode_active: bool = False,
        device_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if platform not in ("windows", "web", "android", "ios"):
            raise UiCustomizationV2Error("INVALID_PLATFORM", 422)
        clean_overrides = _validate_device_overrides(device_overrides)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            head = self._ensure_and_lock_head(cur, scope)
            cur.execute(
                """
                INSERT INTO agent.ui_device_sync_state (
                  tenant_id, owner_user_id, workspace_id, device_id, platform,
                  applied_snapshot_id, applied_config_revision, applied_revocation_epoch,
                  safe_mode_active, device_overrides_json, last_synced_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, now(), now())
                ON CONFLICT (tenant_id, owner_user_id, workspace_id, device_id)
                DO UPDATE SET
                  platform = EXCLUDED.platform,
                  applied_snapshot_id = EXCLUDED.applied_snapshot_id,
                  applied_config_revision = EXCLUDED.applied_config_revision,
                  applied_revocation_epoch = EXCLUDED.applied_revocation_epoch,
                  safe_mode_active = EXCLUDED.safe_mode_active,
                  device_overrides_json = EXCLUDED.device_overrides_json,
                  last_synced_at = now(),
                  updated_at = now()
                RETURNING device_id, platform, applied_snapshot_id, applied_config_revision,
                          applied_revocation_epoch, safe_mode_active, device_overrides_json, last_synced_at
                """,
                (
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    device_id,
                    platform,
                    head["active_snapshot_id"],
                    applied_config_revision,
                    applied_revocation_epoch,
                    safe_mode_active,
                    json.dumps(clean_overrides),
                ),
            )
            drow = cur.fetchone()
            assert drow is not None
            desired_snap = self._fetch_snapshot(cur, scope, head["active_snapshot_id"])
            rec = {
                "deviceId": str(drow["device_id"]),
                "platform": str(drow["platform"]),
                "appliedSnapshotId": str(drow["applied_snapshot_id"]) if drow["applied_snapshot_id"] else None,
                "appliedConfigRevision": int(drow["applied_config_revision"]),
                "appliedRevocationEpoch": int(drow["applied_revocation_epoch"]),
                "safeModeActive": bool(drow["safe_mode_active"]),
                "deviceOverrides": copy.deepcopy(drow["device_overrides_json"] or {}),
                "lastSyncedAt": _iso(drow["last_synced_at"]),
            }
            return {
                "device": rec,
                "desiredConfigRevision": head["config_revision"],
                "desiredRevocationEpoch": head["revocation_epoch"],
                "mustPurgeRevokedState": applied_revocation_epoch < head["revocation_epoch"],
                "desiredSnapshot": desired_snap,
            }

    def kv_get(self, scope: Scope, *, extension_id: str, key: str) -> dict[str, Any] | None:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT extension_id, storage_key, value_json, revision, updated_at
                FROM agent.ui_extension_storage
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = %s AND storage_key = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id, key),
            )
            row = cur.fetchone()
            if row is None:
                return None
            val = row["value_json"]
            val_bytes = len(json.dumps(val, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            return {
                "extensionId": str(row["extension_id"]),
                "key": str(row["storage_key"]),
                "value": copy.deepcopy(val),
                "bytes": val_bytes,
                "revision": int(row["revision"]),
                "updatedAt": _iso(row["updated_at"]),
            }

    def kv_set(
        self,
        scope: Scope,
        *,
        extension_id: str,
        key: str,
        value: Any,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        val_bytes = _validate_kv_key_and_value(key, value)
        val_json_str = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            # P1-6: lock workspace head FOR UPDATE so 32-key & 64-KiB quota enforcement is strictly transactional
            self._ensure_and_lock_head(cur, scope)
            cur.execute(
                """
                SELECT storage_key, value_json, revision
                FROM agent.ui_extension_storage
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            rows = cur.fetchall()
            existing_by_key = {str(r["storage_key"]): r for r in rows}
            existing = existing_by_key.get(key)
            if expected_revision is not None:
                cur_rev = int(existing["revision"]) if existing else 0
                if cur_rev != expected_revision:
                    raise UiCustomizationV2Error(
                        "KV_REVISION_CONFLICT",
                        409,
                        {"expectedRevision": expected_revision, "currentRevision": cur_rev},
                    )
            if existing is None and len(existing_by_key) >= MAX_KV_KEYS_PER_EXT:
                raise UiCustomizationV2Error("KV_QUOTA_EXCEEDED", 413, {"maxKeys": MAX_KV_KEYS_PER_EXT})
            other_bytes = sum(
                len(json.dumps(r["value_json"], separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                for k, r in existing_by_key.items()
                if k != key
            )
            if other_bytes + val_bytes > MAX_KV_BYTES_PER_EXT:
                raise UiCustomizationV2Error(
                    "KV_QUOTA_EXCEEDED",
                    413,
                    {"totalBytes": other_bytes + val_bytes, "maxBytes": MAX_KV_BYTES_PER_EXT},
                )
            new_rev = (int(existing["revision"]) + 1) if existing else 1
            cur.execute(
                """
                INSERT INTO agent.ui_extension_storage (
                  tenant_id, owner_user_id, workspace_id, extension_id, storage_key,
                  value_json, revision, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, now())
                ON CONFLICT (tenant_id, owner_user_id, workspace_id, extension_id, storage_key)
                DO UPDATE SET
                  value_json = EXCLUDED.value_json,
                  revision = EXCLUDED.revision,
                  updated_at = now()
                RETURNING extension_id, storage_key, value_json, revision, updated_at
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id, key, val_json_str, new_rev),
            )
            row = cur.fetchone()
            assert row is not None
            return {
                "extensionId": str(row["extension_id"]),
                "key": str(row["storage_key"]),
                "value": copy.deepcopy(row["value_json"]),
                "bytes": val_bytes,
                "revision": int(row["revision"]),
                "updatedAt": _iso(row["updated_at"]),
            }

    def kv_delete(self, scope: Scope, *, extension_id: str, key: str) -> bool:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._ensure_and_lock_head(cur, scope)
            cur.execute(
                """
                DELETE FROM agent.ui_extension_storage
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = %s AND storage_key = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id, key),
            )
            return cur.rowcount > 0

    def kv_list(self, scope: Scope, *, extension_id: str) -> list[dict[str, Any]]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT extension_id, storage_key, value_json, revision, updated_at
                FROM agent.ui_extension_storage
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND extension_id = %s
                ORDER BY storage_key ASC
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id),
            )
            out: list[dict[str, Any]] = []
            for row in cur.fetchall():
                val = row["value_json"]
                val_bytes = len(json.dumps(val, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                out.append(
                    {
                        "extensionId": str(row["extension_id"]),
                        "key": str(row["storage_key"]),
                        "value": copy.deepcopy(val),
                        "bytes": val_bytes,
                        "revision": int(row["revision"]),
                        "updatedAt": _iso(row["updated_at"]),
                    }
                )
            return out

    def publish_marketplace_package(
        self,
        scope: Scope,
        *,
        release_id: str,
        visibility: str = "private",
        license_name: str = "UNLICENSED",
    ) -> dict[str, Any]:
        if visibility not in ("private", "workspace", "curated"):
            raise UiCustomizationV2Error("INVALID_VISIBILITY", 422)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT id, extension_id, version, package_kind, status, artifact_json,
                       artifact_sha256, requested_capabilities_json, approved_capabilities_json,
                       created_at, approved_at, revoked_at
                FROM agent.ui_customization_releases
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, release_id),
            )
            rrow = cur.fetchone()
            if rrow is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            rel = self._row_to_release(rrow)
            if rel["status"] == "REVOKED":
                raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
            cur.execute(
                """
                SELECT id FROM agent.ui_extension_marketplace_packages
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND extension_id = %s AND version = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, rel["extensionId"], rel["version"]),
            )
            if cur.fetchone() is not None:
                raise UiCustomizationV2Error("PACKAGE_VERSION_EXISTS", 409)
            pkg_id = uuid7()
            publisher = str(rel["manifest"].get("publisher", "user"))[:256] or "user"
            cur.execute(
                """
                INSERT INTO agent.ui_extension_marketplace_packages (
                  id, tenant_id, owner_user_id, workspace_id, extension_id, version,
                  package_kind, visibility, publisher, license, manifest_json, artifact_sha256
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                RETURNING id, extension_id, version, package_kind, visibility, publisher,
                          license, manifest_json, artifact_sha256, published_at
                """,
                (
                    pkg_id,
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    rel["extensionId"],
                    rel["version"],
                    rel["packageKind"],
                    visibility,
                    publisher,
                    license_name[:128],
                    json.dumps(rel["manifest"]),
                    rel["artifactSha256"],
                ),
            )
            prow = cur.fetchone()
            assert prow is not None
            return {
                "id": str(prow["id"]),
                "extensionId": str(prow["extension_id"]),
                "version": str(prow["version"]),
                "packageKind": str(prow["package_kind"]),
                "visibility": str(prow["visibility"]),
                "publisher": str(prow["publisher"]),
                "license": str(prow["license"]),
                "artifactSha256": str(prow["artifact_sha256"]),
                "manifest": copy.deepcopy(prow["manifest_json"] or {}),
                "publishedAt": _iso(prow["published_at"]),
            }

    def list_marketplace_packages(self, scope: Scope, *, visibility: str | None = None) -> list[dict[str, Any]]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            if visibility is not None:
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, visibility, publisher,
                           license, manifest_json, artifact_sha256, published_at
                    FROM agent.ui_extension_marketplace_packages
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND visibility = %s
                    ORDER BY published_at DESC
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, visibility),
                )
            else:
                cur.execute(
                    """
                    SELECT id, extension_id, version, package_kind, visibility, publisher,
                           license, manifest_json, artifact_sha256, published_at
                    FROM agent.ui_extension_marketplace_packages
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                    ORDER BY published_at DESC
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
            return [
                {
                    "id": str(r["id"]),
                    "extensionId": str(r["extension_id"]),
                    "version": str(r["version"]),
                    "packageKind": str(r["package_kind"]),
                    "visibility": str(r["visibility"]),
                    "publisher": str(r["publisher"]),
                    "license": str(r["license"]),
                    "artifactSha256": str(r["artifact_sha256"]),
                    "manifest": copy.deepcopy(r["manifest_json"] or {}),
                    "publishedAt": _iso(r["published_at"]),
                }
                for r in cur.fetchall()
            ]

    def install_marketplace_package(self, scope: Scope, *, package_id: str) -> dict[str, Any]:
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT extension_id, version, package_kind, manifest_json, artifact_sha256
                FROM agent.ui_extension_marketplace_packages
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, package_id),
            )
            prow = cur.fetchone()
            if prow is None:
                raise UiCustomizationV2Error("NOT_FOUND", 404)
            manifest = copy.deepcopy(prow["manifest_json"] or {})
            if canonical_sha256(manifest) != str(prow["artifact_sha256"]):
                raise UiCustomizationV2Error("ARTIFACT_DIGEST_MISMATCH", 409)
            ext_id = str(prow["extension_id"])
            ver = str(prow["version"])
            pkg_kind = str(prow["package_kind"])
        return self.create_release(
            scope,
            extension_id=ext_id,
            version=ver,
            package_kind=pkg_kind,
            manifest=manifest,
            install_source="marketplace",
        )

    def check_and_record_rate_limit(
        self,
        scope: Scope,
        *,
        extension_id: str,
        limit_per_min: int,
        window_s: float = 60.0,
    ) -> None:
        """Multi-worker atomic sliding-window T-11 rate limiter backed by agent.ui_capability_runtime_guard."""
        now = _utc_epoch_s()
        guard_key = f"{extension_id}:rate_limit"
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                INSERT INTO agent.ui_capability_runtime_guard (
                    tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at
                )
                VALUES (%s, %s, %s, 'rate_limit', %s, '{"timestamps":[]}'::jsonb, now() + make_interval(secs => %s))
                ON CONFLICT (tenant_id, owner_user_id, workspace_id, guard_kind, guard_key) DO NOTHING
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key, float(window_s)),
            )
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'rate_limit' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            payload = dict((row or {}).get("payload_json") or {})
            raw_ts = payload.get("timestamps")
            active_ts = [
                float(t)
                for t in (raw_ts if isinstance(raw_ts, list) else [])
                if isinstance(t, (int, float)) and not isinstance(t, bool) and (now - float(t)) <= window_s
            ]
            if len(active_ts) >= limit_per_min:
                raise UiCustomizationV2Error("RATE_LIMITED", 429, {"limitPerMin": limit_per_min})
            active_ts.append(now)
            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb,
                    expires_at = now() + make_interval(secs => %s),
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'rate_limit' AND guard_key = %s
                """,
                (
                    json.dumps({"timestamps": active_ts}),
                    float(window_s),
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                ),
            )

    def get_idempotent(self, scope: Scope, *, extension_id: str, idempotency_key: str) -> dict[str, Any] | None:
        """Multi-worker idempotency replay lookup backed by agent.ui_capability_runtime_guard."""
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                  AND NOT starts_with(guard_key, '__confirm_')
                  AND expires_at > now()
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None:
                return None
            payload = row.get("payload_json")
            if not isinstance(payload, dict):
                return None
            return copy.deepcopy(payload)

    def put_idempotent(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        envelope: dict[str, Any],
        ttl_s: float = 86400.0,
    ) -> None:
        """Multi-worker idempotency replay store backed by agent.ui_capability_runtime_guard."""
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                DELETE FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND expires_at < now()
                  AND (
                    guard_kind <> 'idempotency'
                    OR starts_with(guard_key, '__confirm_')
                    OR COALESCE(payload_json->>'state', '') NOT IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                  )
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            cur.execute(
                """
                INSERT INTO agent.ui_capability_runtime_guard (
                    tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at
                )
                VALUES (%s, %s, %s, 'idempotency', %s, %s::jsonb, now() + make_interval(secs => %s))
                ON CONFLICT (tenant_id, owner_user_id, workspace_id, guard_kind, guard_key)
                DO UPDATE SET
                    payload_json = EXCLUDED.payload_json,
                    expires_at = EXCLUDED.expires_at,
                    updated_at = now()
                WHERE COALESCE(agent.ui_capability_runtime_guard.payload_json->>'state', '') NOT IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                """,
                (
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                    json.dumps(envelope, ensure_ascii=False),
                    float(ttl_s),
                ),
            )

    def create_confirmation_challenge(
        self,
        scope: Scope,
        *,
        challenge_id: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        summary: str,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
        confirmation_preview: dict[str, Any] | None = None,
        ttl_s: float = CONFIRMATION_CHALLENGE_TTL_S,
    ) -> dict[str, Any]:
        guard_key = f"{_CONFIRM_CHALLENGE_KEY_PREFIX}{challenge_id}"[:256]
        expires_dt = datetime.now(UTC) + timedelta(seconds=float(ttl_s))
        expires_at_iso = expires_dt.isoformat()
        record: dict[str, Any] = {
            "guardKind": "confirm_challenge",
            "challengeId": challenge_id,
            "tenantId": scope.tenant_id,
            "ownerUserId": scope.user_id,
            "workspaceId": scope.workspace_id,
            "extensionId": extension_id,
            "capabilityId": capability_id,
            "releaseId": release_id,
            "artifactSha256": artifact_sha256,
            "payloadSha256": payload_sha256,
            "configRevision": config_revision,
            "revocationEpoch": revocation_epoch,
            "authSessionBinding": auth_session_binding,
            "operationId": operation_id,
            "status": "PENDING",
            "expiresAt": expires_at_iso,
            "summary": summary,
            "confirmationPreview": copy.deepcopy(confirmation_preview) if confirmation_preview is not None else None,
        }
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                INSERT INTO agent.ui_capability_runtime_guard (
                    tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at
                )
                VALUES (%s, %s, %s, 'idempotency', %s, %s::jsonb, now() + make_interval(secs => %s))
                RETURNING expires_at
                """,
                (
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                    json.dumps(record, ensure_ascii=False),
                    float(ttl_s),
                ),
            )
            row = cur.fetchone()
            if row and row.get("expires_at") is not None:
                record["expiresAt"] = _iso(row["expires_at"]) or expires_at_iso
        return record

    def confirm_capability_challenge(
        self,
        scope: Scope,
        *,
        challenge_id: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        guard_key = f"{_CONFIRM_CHALLENGE_KEY_PREFIX}{challenge_id}"[:256]
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json, expires_at, (expires_at <= now()) AS is_expired
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409, {"challengeId": challenge_id})
            rec = dict(row["payload_json"])
            if rec.get("guardKind") != "confirm_challenge":
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409, {"challengeId": challenge_id})
            if rec.get("status") != "PENDING":
                raise UiCustomizationV2Error("CONFIRMATION_ALREADY_USED", 409, {"challengeId": challenge_id})
            if bool(row.get("is_expired")):
                raise UiCustomizationV2Error("CONFIRMATION_EXPIRED", 409, {"challengeId": challenge_id})
            if not _auth_session_binding_matches(rec.get("authSessionBinding"), auth_session_binding):
                raise UiCustomizationV2Error("CONFIRMATION_SESSION_MISMATCH", 409, {"challengeId": challenge_id})
            expected_fields = {
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
            }
            mismatched = [k for k, v in expected_fields.items() if rec.get(k) != v]
            if (
                operation_id is not None
                and rec.get("operationId") is not None
                and rec.get("operationId") != operation_id
            ):
                mismatched.append("operationId")
            if mismatched:
                raise UiCustomizationV2Error(
                    "CONFIRMATION_BINDING_MISMATCH",
                    409,
                    {"challengeId": challenge_id, "mismatchedFields": mismatched},
                )
            rec["status"] = "CONFIRMED"
            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (
                    json.dumps(rec, ensure_ascii=False),
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                ),
            )
            token = f"{CONFIRMATION_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
            tok_key = f"{_CONFIRM_TOKEN_KEY_PREFIX}{_token_sha256(token)}"[:256]
            exp_iso = _iso(row["expires_at"]) or str(rec.get("expiresAt", ""))
            bound_op_id = rec.get("operationId") if rec.get("operationId") is not None else operation_id
            token_rec: dict[str, Any] = {
                "guardKind": "confirm_token",
                "challengeId": challenge_id,
                "tenantId": scope.tenant_id,
                "ownerUserId": scope.user_id,
                "workspaceId": scope.workspace_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
                "authSessionBinding": auth_session_binding,
                "operationId": bound_op_id,
                "status": "ISSUED",
                "expiresAt": exp_iso,
            }
            cur.execute(
                """
                INSERT INTO agent.ui_capability_runtime_guard (
                    tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at
                )
                VALUES (%s, %s, %s, 'idempotency', %s, %s::jsonb, %s)
                """,
                (
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    tok_key,
                    json.dumps(token_rec, ensure_ascii=False),
                    row["expires_at"],
                ),
            )
            out: dict[str, Any] = {
                "confirmationToken": token,
                "challengeId": challenge_id,
                "expiresAt": exp_iso,
            }
            if isinstance(rec.get("confirmationPreview"), dict):
                out["confirmationPreview"] = copy.deepcopy(rec["confirmationPreview"])
            if bound_op_id is not None:
                out["operationId"] = bound_op_id
            return out

    def consume_confirmation_token(
        self,
        scope: Scope,
        *,
        confirmation_token: str,
        extension_id: str,
        capability_id: str,
        release_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        tok_key = f"{_CONFIRM_TOKEN_KEY_PREFIX}{_token_sha256(confirmation_token)}"[:256]
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json, (expires_at <= now()) AS is_expired
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, tok_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409)
            rec = dict(row["payload_json"])
            if rec.get("guardKind") != "confirm_token":
                raise UiCustomizationV2Error("CONFIRMATION_INVALID", 409)
            if rec.get("status") != "ISSUED":
                raise UiCustomizationV2Error("CONFIRMATION_ALREADY_USED", 409)
            if bool(row.get("is_expired")):
                raise UiCustomizationV2Error("CONFIRMATION_EXPIRED", 409)
            if not _auth_session_binding_matches(rec.get("authSessionBinding"), auth_session_binding):
                raise UiCustomizationV2Error("CONFIRMATION_SESSION_MISMATCH", 409)
            expected_fields = {
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "releaseId": release_id,
                "artifactSha256": artifact_sha256,
                "payloadSha256": payload_sha256,
                "configRevision": config_revision,
                "revocationEpoch": revocation_epoch,
            }
            mismatched = [k for k, v in expected_fields.items() if rec.get(k) != v]
            if rec.get("operationId") is not None and operation_id != rec.get("operationId"):
                mismatched.append("operationId")
            if mismatched:
                raise UiCustomizationV2Error(
                    "CONFIRMATION_BINDING_MISMATCH",
                    409,
                    {"mismatchedFields": mismatched},
                )
            rec["status"] = "CONSUMED"
            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb, updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (
                    json.dumps(rec, ensure_ascii=False),
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    tok_key,
                ),
            )
            return rec

    def gc_idempotency_guards(self, scope: Scope) -> dict[str, int]:
        """Evict ONLY expired COMPLETED / FAILED / RECONCILED_NOT_EXECUTED / confirmation rows; NEVER unresolved ops."""
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                DELETE FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency'
                  AND expires_at <= now()
                  AND (
                    starts_with(guard_key, '__confirm_')
                    OR COALESCE(payload_json->>'state', '') NOT IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                  )
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            deleted = int(cur.rowcount or 0)
            cur.execute(
                """
                SELECT COUNT(*)::int AS cnt
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency'
                  AND NOT starts_with(guard_key, '__confirm_')
                  AND COALESCE(payload_json->>'state', '') IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            row = cur.fetchone()
            retained = int(row["cnt"]) if row else 0
        return {"deleted": deleted, "retainedUnresolved": retained}

    def get_idempotency_record(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json, (expires_at <= now()) AS is_expired
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                  AND NOT starts_with(guard_key, '__confirm_')
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                return None
            rec = dict(row["payload_json"])
            if rec.get("state") in _UNRESOLVED_STATES:
                return rec
            if bool(row.get("is_expired")):
                return None
            return rec

    def lookup_operation_receipt(
        self,
        scope: Scope,
        *,
        operation_key: str,
        extension_id: str | None = None,
    ) -> dict[str, Any]:
        key = operation_key.strip()
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        if ext is None:
            raise UiCustomizationV2Error("EXTENSION_ID_REQUIRED", 400)
        guard_key = _build_v2_guard_key(ext, key)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json, updated_at, expires_at, (expires_at <= now()) AS is_expired
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                  AND NOT starts_with(guard_key, '__confirm_')
                LIMIT 1
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                return _format_operation_receipt(operation_key=key, rec=None, scope=scope, extension_id=ext)
            rec = dict(row["payload_json"])
            is_expired = rec.get("state") not in _UNRESOLVED_STATES and bool(row.get("is_expired"))
            exp_iso = None if rec.get("state") in _UNRESOLVED_STATES else _iso(row.get("expires_at"))
            return _format_operation_receipt(
                operation_key=key,
                rec=rec,
                is_expired=is_expired,
                updated_at=_iso(row.get("updated_at")),
                expires_at=exp_iso,
                scope=scope,
                extension_id=ext,
            )

    def acquire_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        ttl_s: float = 86400.0,
    ) -> tuple[str, dict[str, Any] | None]:
        """Atomically acquire IN_PROGRESS idempotency lock via INSERT ... ON CONFLICT DO NOTHING."""
        del ttl_s  # R12-04: IN_PROGRESS rows are retained indefinitely until completed/reconciled
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        now_iso = _now_iso()
        lease_token = uuid7()
        in_prog: dict[str, Any] = {
            "state": "IN_PROGRESS",
            "operationId": op_id,
            "extensionId": extension_id,
            "capabilityId": capability_id,
            "payloadSha256": payload_sha256,
            "artifactSha256": artifact_sha256,
            "leaseToken": lease_token,
            "executionGeneration": 1,
            "leaseAcquiredAt": now_iso,
            "fenced": False,
            "createdAt": now_iso,
            "updatedAt": now_iso,
            "reconciliationStatus": "PENDING",
        }
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            # R12-04 / P1-01: NEVER delete IN_PROGRESS or OUTCOME_UNKNOWN rows even if expires_at <= now()
            cur.execute(
                """
                DELETE FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency'
                  AND expires_at <= now()
                  AND (
                    starts_with(guard_key, '__confirm_')
                    OR COALESCE(payload_json->>'state', '') NOT IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                  )
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            pre_row = cur.fetchone()
            if pre_row is None:
                cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"ui_v2_unresolved:{scope.tenant_id}:{scope.user_id}:{scope.workspace_id}",),
                )
                cur.execute(
                    """
                    SELECT payload_json
                    FROM agent.ui_capability_runtime_guard
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND guard_kind = 'idempotency' AND guard_key = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
                )
                pre_row = cur.fetchone()
            if pre_row is None:
                cur.execute(
                    """
                    SELECT COUNT(*)::int AS cnt
                    FROM agent.ui_capability_runtime_guard
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND guard_kind = 'idempotency'
                      AND NOT starts_with(guard_key, '__confirm_')
                      AND COALESCE(payload_json->>'state', '') IN ('IN_PROGRESS', 'OUTCOME_UNKNOWN')
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
                cnt_row = cur.fetchone()
                unresolved_count = int(cnt_row["cnt"]) if cnt_row else 0
                if unresolved_count >= self._max_unresolved_operations:
                    raise UiCustomizationV2Error(
                        "UNRESOLVED_OPERATIONS_LIMIT",
                        429,
                        {
                            "unresolvedCount": unresolved_count,
                            "maxUnresolvedOperations": self._max_unresolved_operations,
                        },
                    )
                cur.execute(
                    """
                    INSERT INTO agent.ui_capability_runtime_guard (
                        tenant_id, owner_user_id, workspace_id, guard_kind, guard_key, payload_json, expires_at
                    )
                    VALUES (%s, %s, %s, 'idempotency', %s, %s::jsonb, %s::timestamptz)
                    ON CONFLICT (tenant_id, owner_user_id, workspace_id, guard_kind, guard_key) DO NOTHING
                    RETURNING guard_key
                    """,
                    (
                        scope.tenant_id,
                        scope.user_id,
                        scope.workspace_id,
                        guard_key,
                        json.dumps(in_prog, ensure_ascii=False),
                        _UNRESOLVED_EXPIRES_AT_PG,
                    ),
                )
                if cur.fetchone() is not None:
                    return ("CLAIMED", {"leaseToken": lease_token, "executionGeneration": 1})
                cur.execute(
                    """
                    SELECT payload_json
                    FROM agent.ui_capability_runtime_guard
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                      AND guard_kind = 'idempotency' AND guard_key = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
                )
                pre_row = cur.fetchone()

            if pre_row is None or not isinstance(pre_row.get("payload_json"), dict):
                raise UiCustomizationV2Error("IDEMPOTENCY_IN_PROGRESS", 409, {"idempotencyKey": idempotency_key})
            existing = dict(pre_row["payload_json"])
            if "state" in existing:
                if (
                    existing.get("capabilityId") != capability_id
                    or existing.get("payloadSha256") != payload_sha256
                    or existing.get("artifactSha256") != artifact_sha256
                ):
                    raise UiCustomizationV2Error("IDEMPOTENCY_KEY_CONFLICT", 409, {"idempotencyKey": idempotency_key})
                st_val = existing.get("state")
                if st_val == "IN_PROGRESS":
                    raise UiCustomizationV2Error("IDEMPOTENCY_IN_PROGRESS", 409, {"idempotencyKey": idempotency_key})
                if st_val == "OUTCOME_UNKNOWN":
                    raise UiCustomizationV2Error(
                        "IDEMPOTENCY_OUTCOME_UNKNOWN", 409, {"idempotencyKey": idempotency_key}
                    )
                if st_val == "RECONCILED_NOT_EXECUTED":
                    raise UiCustomizationV2Error(
                        "IDEMPOTENCY_RECONCILED_NOT_EXECUTED", 409, {"idempotencyKey": idempotency_key}
                    )
                if st_val == "FAILED":
                    raise UiCustomizationV2Error(
                        "IDEMPOTENCY_OPERATION_FAILED",
                        409,
                        {"idempotencyKey": idempotency_key, "outcomeClassification": "COMMITTED_FAILURE"},
                    )
                if st_val == "COMPLETED" and isinstance(existing.get("envelope"), dict):
                    return ("COMPLETED", copy.deepcopy(existing["envelope"]))
            return ("COMPLETED", copy.deepcopy(existing))

    def complete_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        envelope: dict[str, Any],
        lease_token: str | None = None,
        execution_generation: int | None = None,
        ttl_s: float = 86400.0,
    ) -> bool:
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        now_iso = _now_iso()
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                return False
            rec = dict(row["payload_json"])
            if str(rec.get("state") or "") != "IN_PROGRESS":
                return False
            if rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            completed: dict[str, Any] = {
                "state": "COMPLETED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationId": op_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "payloadSha256": payload_sha256,
                "artifactSha256": artifact_sha256,
                "leaseToken": rec.get("leaseToken"),
                "executionGeneration": rec.get("executionGeneration", 1),
                "leaseAcquiredAt": rec.get("leaseAcquiredAt"),
                "createdAt": rec.get("createdAt") or now_iso,
                "fenced": True,
                "downstreamCommitted": True,
                "completedAt": now_iso,
                "updatedAt": now_iso,
                "reconciliationStatus": "NONE",
                "envelope": envelope,
            }
            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb,
                    expires_at = now() + make_interval(secs => %s),
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (
                    json.dumps(completed, ensure_ascii=False),
                    float(ttl_s),
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                ),
            )
            return True

    def mark_idempotency_outcome_unknown(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        error_detail: str | None = None,
        failure_stage: str | None = None,
        downstream_committed: bool = False,
        downstream_ref: str | None = None,
        lease_token: str | None = None,
        execution_generation: int | None = None,
        ttl_s: float = 86400.0,
    ) -> bool:
        del ttl_s  # R12-04: OUTCOME_UNKNOWN rows are retained indefinitely until reconciled
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        now_iso = _now_iso()
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                return False
            rec = dict(row["payload_json"])
            if str(rec.get("state") or "") not in _UNRESOLVED_STATES:
                return False
            if rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            unknown: dict[str, Any] = {
                "state": "OUTCOME_UNKNOWN",
                "operationId": op_id,
                "extensionId": extension_id,
                "capabilityId": capability_id,
                "payloadSha256": payload_sha256,
                "artifactSha256": artifact_sha256,
                "leaseToken": rec.get("leaseToken"),
                "executionGeneration": rec.get("executionGeneration", 1),
                "leaseAcquiredAt": rec.get("leaseAcquiredAt"),
                "createdAt": rec.get("createdAt") or now_iso,
                "fenced": False,
                "error": error_detail or "ambiguous_downstream_error",
                "failureStage": failure_stage,
                "downstreamCommitted": bool(downstream_committed),
                "downstreamRef": downstream_ref,
                "updatedAt": now_iso,
                "reconciliationStatus": "PENDING",
            }
            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb,
                    expires_at = %s::timestamptz,
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (
                    json.dumps(unknown, ensure_ascii=False),
                    _UNRESOLVED_EXPIRES_AT_PG,
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                ),
            )
            return True

    def reconcile_idempotency_record(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        outcome: str,
        envelope: dict[str, Any] | None = None,
        downstream_ref: str | None = None,
        proven_not_executed: bool = False,
        non_execution_proof: Mapping[str, Any] | None = None,
        side_effects: list[dict[str, Any]] | None = None,
        expected_generation: int | None = None,
        http_status: int | None = None,
        downstream_committed: bool | None = None,
        ttl_s: float = 86400.0,
    ) -> dict[str, Any]:
        if outcome not in ("COMPLETED", "FAILED", "RECONCILED_NOT_EXECUTED"):
            raise UiCustomizationV2Error("INVALID_RECONCILIATION_OUTCOME", 422, {"outcome": outcome})
        op_id = idempotency_key.strip()
        guard_key = _build_v2_guard_key(extension_id, op_id)
        now_iso = _now_iso()
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json, updated_at, expires_at, (expires_at <= now()) AS is_expired
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                raise UiCustomizationV2Error(
                    "OPERATION_NOT_FOUND", 404, {"extensionId": extension_id, "operationId": op_id}
                )
            rec = dict(row["payload_json"])
            current_state = str(rec.get("state") or "")
            if current_state not in _UNRESOLVED_STATES:
                return _format_operation_receipt(
                    operation_key=op_id,
                    rec=rec,
                    is_expired=bool(row.get("is_expired")),
                    updated_at=_iso(row.get("updated_at")),
                    expires_at=_iso(row.get("expires_at")),
                    scope=scope,
                    extension_id=extension_id,
                )
            current_gen = int(rec.get("executionGeneration") or 0)
            if expected_generation is not None and current_gen != int(expected_generation):
                raise UiCustomizationV2Error(
                    "STALE_RECONCILIATION_GENERATION",
                    409,
                    {
                        "extensionId": extension_id,
                        "operationId": op_id,
                        "expectedGeneration": int(expected_generation),
                        "actualGeneration": current_gen,
                    },
                )
            sanitized_se = _sanitize_side_effects(side_effects)
            if outcome == "COMPLETED":
                rec["executionGeneration"] = current_gen + 1
                rec["fenced"] = True
                rec["state"] = "COMPLETED"
                rec["outcomeClassification"] = "COMMITTED_SUCCESS"
                rec["reconciliationStatus"] = "RECONCILED_COMMITTED"
                rec["reconciledAt"] = now_iso
                rec["completedAt"] = rec.get("completedAt") or now_iso
                rec["updatedAt"] = now_iso
                rec["downstreamCommitted"] = True
                if downstream_ref is not None:
                    rec["downstreamRef"] = downstream_ref
                if envelope is not None:
                    rec["envelope"] = copy.deepcopy(envelope)
                if sanitized_se is not None:
                    rec["sideEffects"] = sanitized_se
            elif outcome == "FAILED":
                fail_http = int(http_status) if isinstance(http_status, int) and http_status >= 400 else 502
                rec["executionGeneration"] = current_gen + 1
                rec["fenced"] = True
                rec["state"] = "FAILED"
                rec["outcomeClassification"] = "COMMITTED_FAILURE"
                rec["httpStatus"] = fail_http
                rec["reconciliationStatus"] = "RECONCILED_FAILED"
                rec["reconciledAt"] = now_iso
                rec["completedAt"] = rec.get("completedAt") or now_iso
                rec["updatedAt"] = now_iso
                rec["downstreamCommitted"] = bool(downstream_committed) if downstream_committed is not None else False
                if downstream_ref is not None:
                    rec["downstreamRef"] = downstream_ref
                if sanitized_se is not None:
                    rec["sideEffects"] = sanitized_se
            else:
                has_proof_payload = isinstance(non_execution_proof, Mapping) and len(non_execution_proof) > 0
                if not proven_not_executed or not has_proof_payload:
                    raise UiCustomizationV2Error(
                        "NON_EXECUTION_PROOF_REQUIRED",
                        409,
                        {
                            "extensionId": extension_id,
                            "operationId": op_id,
                            "state": current_state,
                            "reason": "ABSENCE_IS_NOT_PROOF_OF_NON_EXECUTION",
                        },
                    )
                rec["executionGeneration"] = current_gen + 1
                rec["fenced"] = True
                rec["state"] = "RECONCILED_NOT_EXECUTED"
                rec["outcomeClassification"] = "COMMITTED_FAILURE"
                rec["reconciliationStatus"] = "RECONCILED_NOT_EXECUTED"
                rec["reconciledAt"] = now_iso
                rec["updatedAt"] = now_iso
                rec["downstreamCommitted"] = False
                if non_execution_proof is not None:
                    rec["nonExecutionProof"] = copy.deepcopy(dict(non_execution_proof))
                if sanitized_se is not None:
                    rec["sideEffects"] = sanitized_se

            cur.execute(
                """
                UPDATE agent.ui_capability_runtime_guard
                SET payload_json = %s::jsonb,
                    expires_at = now() + make_interval(secs => %s),
                    updated_at = now()
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                RETURNING updated_at, expires_at
                """,
                (
                    json.dumps(rec, ensure_ascii=False),
                    float(ttl_s),
                    scope.tenant_id,
                    scope.user_id,
                    scope.workspace_id,
                    guard_key,
                ),
            )
            upd = cur.fetchone()
            return _format_operation_receipt(
                operation_key=op_id,
                rec=rec,
                is_expired=False,
                updated_at=_iso(upd["updated_at"]) if upd else now_iso,
                expires_at=_iso(upd["expires_at"]) if upd else None,
                scope=scope,
                extension_id=extension_id,
            )

    def _has_cross_extension_op_conflict(
        self,
        scope: Scope,
        *,
        operation_id: str,
        extension_id: str | None,
    ) -> bool:
        if not extension_id or not extension_id.strip():
            return False
        ext = extension_id.strip()
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT 1
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency'
                  AND NOT starts_with(guard_key, '__confirm_')
                  AND payload_json->>'operationId' = %s
                  AND COALESCE(payload_json->>'extensionId', '') <> %s
                LIMIT 1
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, operation_id, ext),
            )
            return cur.fetchone() is not None

    def lookup_downstream_message_receipt(
        self,
        scope: Scope,
        *,
        idempotency_key: str,
        message_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Inspect authoritative agent.ui_messages for downstream side-effect reconciliation (R12-04)."""
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT id, channel_id, created_at
                FROM agent.ui_messages
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND idempotency_key = %s
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, idempotency_key),
            )
            row = cur.fetchone()
            if row is None and isinstance(message_id, str) and message_id.strip():
                try:
                    import uuid as _uuid

                    valid_id = str(_uuid.UUID(message_id.strip()))
                except ValueError:
                    valid_id = None
                if valid_id is not None:
                    cur.execute(
                        """
                        SELECT id, channel_id, created_at
                        FROM agent.ui_messages
                        WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                          AND id = %s
                        LIMIT 1
                        """,
                        (scope.tenant_id, scope.user_id, scope.workspace_id, valid_id),
                    )
                    row = cur.fetchone()
            if row is None:
                return None
            return {
                "found": True,
                "resourceId": str(row["id"]),
                "messageId": str(row["id"]),
                "channelId": str(row["channel_id"]),
                "createdAt": _iso(row.get("created_at")),
            }

    def lookup_downstream_side_effects(
        self,
        scope: Scope,
        *,
        capability_id: str,
        idempotency_key: str,
        extension_id: str | None = None,
        downstream_ref: str | None = None,
        require_compact_task: bool = True,
    ) -> dict[str, Any]:
        """Inspect all authoritative PostgreSQL downstream side effects for a capability (HF-02 / P1-02 / P1-04)."""
        op_id = idempotency_key.strip()
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        allow_legacy = not self._has_cross_extension_op_conflict(scope, operation_id=op_id, extension_id=ext)

        if capability_id == "chat.messages.send":
            msg: dict[str, Any] | None = None
            if ext is not None:
                ns_key = _build_downstream_op_key("chat", ext, op_id)
                msg = self.lookup_downstream_message_receipt(scope, idempotency_key=ns_key, message_id=downstream_ref)
            if msg is None and allow_legacy:
                msg = self.lookup_downstream_message_receipt(scope, idempotency_key=op_id, message_id=downstream_ref)
            if (
                msg is not None
                and msg.get("found") is True
                and isinstance(msg.get("resourceId"), str)
                and msg["resourceId"].strip()
            ):
                se: dict[str, Any] = {
                    "kind": "chat_message",
                    "status": "COMMITTED",
                    "outcomeClassification": "COMMITTED_SUCCESS",
                    "resourceId": msg.get("resourceId"),
                    "channelId": msg.get("channelId"),
                    "createdAt": msg.get("createdAt"),
                }
                return {
                    "sideEffects": [se],
                    "allCommitted": True,
                    "anyCommitted": True,
                    "anyFailed": False,
                    "anyInProgress": False,
                    "allProvenNotExecuted": False,
                    "outcomeClassification": "COMMITTED_SUCCESS",
                    "failedHttpStatus": None,
                    "primaryResourceId": msg.get("resourceId"),
                    "channelId": msg.get("channelId"),
                }
            return {
                "sideEffects": [
                    {
                        "kind": "chat_message",
                        "status": "ABSENT",
                        "outcomeClassification": "ABSENT",
                        "resourceId": None,
                        "channelId": None,
                    }
                ],
                "allCommitted": False,
                "anyCommitted": False,
                "anyFailed": False,
                "anyInProgress": False,
                "allProvenNotExecuted": False,
                "outcomeClassification": "OUTCOME_UNKNOWN",
                "failedHttpStatus": None,
                "primaryResourceId": None,
                "channelId": None,
            }

        if capability_id == "context.compact.run":
            msg = None
            if ext is not None:
                ns_msg_key = _build_downstream_op_key("compact_msg", ext, op_id)
                msg = self.lookup_downstream_message_receipt(
                    scope, idempotency_key=ns_msg_key, message_id=downstream_ref
                )
            if msg is None and allow_legacy:
                msg = self.lookup_downstream_message_receipt(
                    scope, idempotency_key=f"compact:{op_id}", message_id=downstream_ref
                )
            if (
                msg is not None
                and msg.get("found") is True
                and isinstance(msg.get("resourceId"), str)
                and msg["resourceId"].strip()
            ):
                msg_effect: dict[str, Any] = {
                    "kind": "compact_summary_message",
                    "status": "COMMITTED",
                    "outcomeClassification": "COMMITTED_SUCCESS",
                    "resourceId": msg.get("resourceId"),
                    "channelId": msg.get("channelId"),
                    "createdAt": msg.get("createdAt"),
                }
            else:
                msg_effect = {
                    "kind": "compact_summary_message",
                    "status": "ABSENT",
                    "outcomeClassification": "ABSENT",
                    "resourceId": None,
                    "channelId": None,
                }

            task_row: dict[str, Any] | None = None
            expected_task_key: str | None = None
            with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
                self._set_owner_rls(cur, scope)
                if ext is not None:
                    expected_task_key = _build_downstream_op_key("compact_task", ext, op_id)
                    cur.execute(
                        """
                        SELECT operation_name, operation_key, response_http_status, response_json, completed_at, created_at
                        FROM agent.api_idempotency
                        WHERE tenant_id = %s AND actor_user_id = %s
                          AND operation_name = 'task.submit'
                          AND operation_key = %s
                        LIMIT 1
                        """,
                        (scope.tenant_id, scope.user_id, expected_task_key),
                    )
                    task_row = cur.fetchone()
                if task_row is None and allow_legacy:
                    escaped_op = op_id.replace("!", "!!").replace("%", "!%").replace("_", "!_")
                    like_pattern = f"ctx-compact:%:{escaped_op}"
                    cur.execute(
                        """
                        SELECT operation_name, operation_key, response_http_status, response_json, completed_at, created_at
                        FROM agent.api_idempotency
                        WHERE tenant_id = %s AND actor_user_id = %s
                          AND operation_name = 'task.submit'
                          AND operation_key LIKE %s ESCAPE '!'
                        ORDER BY created_at DESC
                        LIMIT 1
                        """,
                        (scope.tenant_id, scope.user_id, like_pattern),
                    )
                    task_row = cur.fetchone()
                    expected_task_key = None

            if task_row is not None:
                row_op_name = str(task_row.get("operation_name") or "")
                row_op_key = str(task_row.get("operation_key") or "")
                key_matches = (
                    row_op_key == expected_task_key
                    if expected_task_key is not None
                    else row_op_key.startswith("ctx-compact:") and row_op_key.endswith(f":{op_id}")
                )
                resp_json = task_row.get("response_json")
                task_res_id: str | None = None
                if isinstance(resp_json, Mapping):
                    raw_tid = resp_json.get("taskId") or resp_json.get("id")
                    if isinstance(raw_tid, str):
                        trimmed = raw_tid.strip()
                        if 1 <= len(trimmed) <= 128:
                            task_res_id = trimmed
                raw_http = task_row.get("response_http_status")
                task_http = int(raw_http) if isinstance(raw_http, int) and not isinstance(raw_http, bool) else None
                completed_at = task_row.get("completed_at")

                if completed_at is None:
                    task_effect: dict[str, Any] = {
                        "kind": "compact_task",
                        "status": "IN_PROGRESS",
                        "outcomeClassification": "IN_PROGRESS",
                        "resourceId": task_res_id,
                        "operationKey": row_op_key,
                        "httpStatus": task_http,
                        "completedAt": None,
                        "createdAt": _iso(task_row.get("created_at")),
                    }
                elif (
                    row_op_name == "task.submit"
                    and key_matches
                    and task_http is not None
                    and 200 <= task_http <= 299
                    and task_res_id is not None
                ):
                    task_effect = {
                        "kind": "compact_task",
                        "status": "COMMITTED",
                        "outcomeClassification": "COMMITTED_SUCCESS",
                        "resourceId": task_res_id,
                        "operationKey": row_op_key,
                        "httpStatus": task_http,
                        "completedAt": _iso(completed_at),
                        "createdAt": _iso(task_row.get("created_at")),
                    }
                else:
                    fail_err = (
                        "TASK_HTTP_ERROR" if (task_http is not None and task_http >= 400) else "INVALID_TASK_RESPONSE"
                    )
                    task_effect = {
                        "kind": "compact_task",
                        "status": "FAILED",
                        "outcomeClassification": "COMMITTED_FAILURE",
                        "resourceId": task_res_id,
                        "operationKey": row_op_key,
                        "httpStatus": task_http if (task_http is not None and task_http >= 400) else 502,
                        "error": fail_err,
                        "completedAt": _iso(completed_at),
                        "createdAt": _iso(task_row.get("created_at")),
                    }
            else:
                task_effect = {
                    "kind": "compact_task",
                    "status": "ABSENT",
                    "outcomeClassification": "ABSENT",
                    "resourceId": None,
                    "operationKey": None,
                }

            side_effects = [msg_effect, task_effect] if (require_compact_task or task_row is not None) else [msg_effect]
            any_failed = any(item["outcomeClassification"] == "COMMITTED_FAILURE" for item in side_effects)
            any_in_progress = any(item["outcomeClassification"] == "IN_PROGRESS" for item in side_effects)
            all_committed = (not any_failed) and all(
                item["outcomeClassification"] == "COMMITTED_SUCCESS" for item in side_effects
            )
            any_committed = any(item["outcomeClassification"] == "COMMITTED_SUCCESS" for item in side_effects)
            if any_failed:
                compound_outcome = "COMMITTED_FAILURE"
                failed_http = next(
                    (
                        int(se["httpStatus"])
                        for se in side_effects
                        if se["outcomeClassification"] == "COMMITTED_FAILURE"
                        and isinstance(se.get("httpStatus"), int)
                        and int(se["httpStatus"]) >= 400
                    ),
                    502,
                )
            elif all_committed:
                compound_outcome = "COMMITTED_SUCCESS"
                failed_http = None
            elif any_in_progress:
                compound_outcome = "IN_PROGRESS"
                failed_http = None
            else:
                compound_outcome = "OUTCOME_UNKNOWN"
                failed_http = None

            primary_res = msg_effect.get("resourceId") or task_effect.get("resourceId")
            return {
                "sideEffects": side_effects,
                "allCommitted": all_committed,
                "anyCommitted": any_committed,
                "anyFailed": any_failed,
                "anyInProgress": any_in_progress,
                "allProvenNotExecuted": False,
                "outcomeClassification": compound_outcome,
                "failedHttpStatus": failed_http,
                "primaryResourceId": primary_res,
                "channelId": msg_effect.get("channelId"),
            }

        return {
            "sideEffects": [],
            "allCommitted": False,
            "anyCommitted": False,
            "anyFailed": False,
            "anyInProgress": False,
            "allProvenNotExecuted": False,
            "outcomeClassification": "OUTCOME_UNKNOWN",
            "failedHttpStatus": None,
            "primaryResourceId": None,
            "channelId": None,
        }

    def release_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        lease_token: str | None = None,
        execution_generation: int | None = None,
    ) -> bool:
        guard_key = _build_v2_guard_key(extension_id, idempotency_key)
        with self._db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            self._set_owner_rls(cur, scope)
            cur.execute(
                """
                SELECT payload_json
                FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                FOR UPDATE
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            row = cur.fetchone()
            if row is None or not isinstance(row.get("payload_json"), dict):
                return False
            rec = dict(row["payload_json"])
            if str(rec.get("state") or "") != "IN_PROGRESS" or rec.get("fenced") is True:
                return False
            if not _lease_matches(rec, lease_token=lease_token, execution_generation=execution_generation):
                return False
            cur.execute(
                """
                DELETE FROM agent.ui_capability_runtime_guard
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND guard_kind = 'idempotency' AND guard_key = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, guard_key),
            )
            return bool(cur.rowcount)


# ---------------------------------------------------------------------------
# 4. StudioV2Service (Context-Aware NL Generate & CAS Patch + Invoker Hook)
# ---------------------------------------------------------------------------


def _run_invoker_sync(invoker: Any, **kwargs: Any) -> dict[str, Any] | None:
    try:
        res = invoker.studio_complete(**kwargs)
        if inspect.iscoroutine(res):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is None:
                res = asyncio.run(res)
            else:
                res.close()
                return None
        return res if isinstance(res, dict) else None
    except Exception:
        return None


def _extract_manifest_from_llm_response(resp: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(resp, Mapping):
        return None
    manifest = resp.get("manifest")
    if isinstance(manifest, dict):
        return copy.deepcopy(manifest)
    text = resp.get("text") or resp.get("content")
    if isinstance(text, str) and text.strip():
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return None
    return None


_STUDIO_V2_CONTRACT_SYSTEM_PROMPT = (
    "You are AI Customization Platform 2.0 Studio. Output ONLY a single valid JSON object "
    "conforming to Extension Manifest v2 (schemaVersion=2, tier=1, kind='ui-extension' or 'theme', "
    "minHostVersion='2.0.0', platforms=['desktop_egui','web_wasm_dom','android','ios'], "
    "integrity={catalogId:'aiagent.rich.v2',wasmAllowed:false,scriptAllowed:false}, "
    "contributes.slots with valid UI IR v2 surfaces using catalog 'aiagent.rich.v2' and zero HTML/JS/WASM)."
)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify_prompt(prompt: str, *, fallback: str = "custom") -> str:
    words = [w for w in _SLUG_RE.sub(" ", prompt.lower()).split() if len(w) >= 2]
    slug = "-".join(words[:3])[:24].strip("-")
    return slug or fallback


def _synthesize_prompt_driven_manifest(
    *,
    sanitized_prompt: str,
    extension_id: str,
    version: str,
    title: str | None,
    requested_capabilities: list[str] | None,
    target_slot: str,
    slot_explicit: bool,
) -> dict[str, Any]:
    """Synthesize a genuinely prompt-responsive, distinct, valid UI IR v2 manifest offline."""
    low = sanitized_prompt.lower()
    inferred_slot = target_slot
    inferred_caps: list[str]
    nodes: list[dict[str, Any]]
    actions: list[dict[str, Any]] = []
    default_title: str

    if any(k in low for k in ("cost", "budget", "spend", "billing", "token", "usage")):
        default_title = "Usage & Cost Monitor"
        if not slot_explicit:
            inferred_slot = "home.widgets"
        inferred_caps = ["ui.slot.home_widgets", "usage.summary.read"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["hdr", "m1", "kv1"]},
            {"id": "hdr", "kind": "Text", "props": {"text": sanitized_prompt[:160], "variant": "caption"}},
            {"id": "m1", "kind": "Metric", "props": {"label": "Token Usage", "value": "Live telemetry"}},
            {
                "id": "kv1",
                "kind": "KeyValue",
                "props": {
                    "items": [{"key": "Source", "value": "usage.summary.read"}, {"key": "Scope", "value": "Workspace"}]
                },
            },
        ]
    elif any(k in low for k in ("translat", "language", "japanese", "spanish", "french", "i18n", "locale")):
        default_title = "Message Translator"
        if not slot_explicit:
            inferred_slot = "chat.message.actions"
        inferred_caps = ["ui.slot.message_actions", "chat.message.translate"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["note", "lang", "btn"]},
            {
                "id": "note",
                "kind": "Callout",
                "props": {"tone": "info", "title": "Translation Helper", "message": sanitized_prompt[:160]},
            },
            {
                "id": "lang",
                "kind": "ChoiceGroup",
                "props": {
                    "label": "Target Language",
                    "mode": "single",
                    "options": [
                        {"label": "Japanese", "value": "ja"},
                        {"label": "English", "value": "en"},
                        {"label": "Spanish", "value": "es"},
                    ],
                },
            },
            {
                "id": "btn",
                "kind": "Button",
                "props": {"label": "Translate", "actionId": "act_translate", "variant": "primary"},
            },
        ]
        actions = [{"id": "act_translate", "kind": "LocalSetState", "path": "/local/translateRequested", "value": True}]
    elif any(k in low for k in ("context", "compact", "window", "memory")):
        default_title = "Context Window Meter"
        if not slot_explicit:
            inferred_slot = "chat.header.widgets"
        inferred_caps = ["ui.slot.chat_header", "context.usage.read", "context.compact.run"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["m_ctx", "prog", "btn_cmp"]},
            {"id": "m_ctx", "kind": "Metric", "props": {"label": "Context Utilization", "value": "Active channel"}},
            {"id": "prog", "kind": "Progress", "props": {"value": 0, "max": 100, "label": sanitized_prompt[:120]}},
            {
                "id": "btn_cmp",
                "kind": "Button",
                "props": {"label": "Compact Context", "actionId": "act_compact", "variant": "secondary"},
            },
        ]
        actions = [{"id": "act_compact", "kind": "LocalSetState", "path": "/local/compactRequested", "value": True}]
    elif any(k in low for k in ("prompt", "snippet", "template", "quick", "macro")):
        default_title = "Quick Prompts Drawer"
        if not slot_explicit:
            inferred_slot = "composer.actions"
        inferred_caps = ["ui.slot.composer", "ui.composer.insert", "storage.kv.get", "storage.kv.set"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["intro", "lst", "btn_ins"]},
            {"id": "intro", "kind": "Text", "props": {"text": sanitized_prompt[:160]}},
            {
                "id": "lst",
                "kind": "List",
                "props": {"gap": "sm", "emptyText": "No prompts"},
                "children": ["li1", "li2"],
            },
            {"id": "li1", "kind": "Text", "props": {"text": "Summarize thread"}},
            {"id": "li2", "kind": "Text", "props": {"text": "Extract action items"}},
            {
                "id": "btn_ins",
                "kind": "Button",
                "props": {"label": "Insert Snippet", "actionId": "act_insert", "variant": "primary"},
            },
        ]
        actions = [{"id": "act_insert", "kind": "LocalSetState", "path": "/local/insertRequested", "value": True}]
    elif any(k in low for k in ("task", "agent", "run", "queue", "progress", "workflow")):
        default_title = "Agent Task Tracker"
        if not slot_explicit:
            inferred_slot = "workspace.panels"
        inferred_caps = ["ui.slot.workspace_panels", "agent.task.read"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["callout", "kv_tasks"]},
            {
                "id": "callout",
                "kind": "Callout",
                "props": {"tone": "info", "title": "Active Runs", "message": sanitized_prompt[:160]},
            },
            {
                "id": "kv_tasks",
                "kind": "KeyValue",
                "props": {
                    "items": [{"key": "Capability", "value": "agent.task.read"}, {"key": "Mode", "value": "Live"}]
                },
            },
        ]
    elif any(k in low for k in ("code", "diff", "log", "inspect", "json", "debug")):
        default_title = "Code & Log Inspector"
        if not slot_explicit:
            inferred_slot = "workspace.panels"
        inferred_caps = ["ui.slot.workspace_panels", "storage.kv.get"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["desc", "cb"]},
            {"id": "desc", "kind": "Text", "props": {"text": sanitized_prompt[:160]}},
            {"id": "cb", "kind": "CodeBlock", "props": {"language": "text", "code": f"// {sanitized_prompt[:120]}"}},
        ]
    else:
        default_title = sanitized_prompt[:48] or "Custom Extension"
        inferred_caps = ["ui.slot.workspace_panels", "storage.kv.get", "storage.kv.set"]
        nodes = [
            {"id": "root", "kind": "Column", "props": {"gap": "sm"}, "children": ["banner", "kv", "note"]},
            {
                "id": "banner",
                "kind": "Callout",
                "props": {"tone": "info", "title": default_title, "message": sanitized_prompt[:180]},
            },
            {
                "id": "kv",
                "kind": "KeyValue",
                "props": {
                    "items": [{"key": "Extension", "value": extension_id}, {"key": "Slot", "value": inferred_slot}]
                },
            },
            {"id": "note", "kind": "Text", "props": {"text": sanitized_prompt[:200]}},
        ]

    display_name = redact_prompt_secrets(title or default_title)
    caps = list(requested_capabilities) if requested_capabilities is not None else inferred_caps
    mutation = "replace" if inferred_slot in EXCLUSIVE_SLOT_IDS else "append"
    pub = extension_id.split(".", 1)[0]
    name = extension_id.split(".", 1)[1] if "." in extension_id else extension_id
    return {
        "schemaVersion": 2,
        "tier": 1,
        "extensionId": extension_id,
        "publisher": pub,
        "name": name,
        "displayName": display_name,
        "version": version,
        "minHostVersion": "2.0.0",
        "kind": "ui-extension",
        "platforms": ["desktop_egui", "web_wasm_dom", "android", "ios"],
        "permissions": caps,
        "contributes": {
            "slots": [
                {
                    "contributionId": f"main-{_slugify_prompt(display_name, fallback='widget')[:24]}",
                    "slotId": inferred_slot,
                    "mutation": mutation,
                    "title": display_name,
                    "surface": {
                        "schemaVersion": 2,
                        "catalog": "aiagent.rich.v2",
                        "surfaceId": f"surf-{extension_id.replace('.', '-')}",
                        "revision": 1,
                        "root": "root",
                        "title": display_name,
                        "fallbackText": display_name,
                        "actions": actions,
                        "nodes": nodes,
                    },
                }
            ]
        },
        "integrity": {
            "catalogId": "aiagent.rich.v2",
            "wasmAllowed": False,
            "scriptAllowed": False,
        },
    }


class StudioV2Service:
    """Studio 2.0 NL generator and CAS patcher with secret redaction, bounded LLM repair, & capability-delta fencing."""

    MAX_LLM_REPAIR_ATTEMPTS = 3

    def __init__(self, *, invoker: Any | None = None) -> None:
        self._invoker = invoker

    def list_reference_extensions(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(m) for _, m in sorted(REFERENCE_EXTENSIONS.items())]

    def _try_llm_manifest(
        self,
        scope: Scope,
        *,
        prompt: str,
        package_kind: str,
        extension_id: str,
        version: str,
        base_manifest: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, int]:
        if self._invoker is None:
            return None, 0
        messages: list[dict[str, str]] = []
        if base_manifest is not None:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Patch the following Extension Manifest v2 according to the user request.\n"
                        f"Target extensionId={extension_id}, version={version}.\n"
                        f"Base manifest JSON:\n{json.dumps(base_manifest, ensure_ascii=False)}\n\n"
                        f"Patch request: {prompt}"
                    ),
                }
            )
        else:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"Generate an Extension Manifest v2 for extensionId={extension_id}, "
                        f"version={version}, packageKind={package_kind}.\n"
                        f"User request: {prompt}"
                    ),
                }
            )

        attempts = 0
        for _ in range(self.MAX_LLM_REPAIR_ATTEMPTS):
            attempts += 1
            raw = _run_invoker_sync(
                self._invoker,
                tenant_id=scope.tenant_id,
                owner_user_id=scope.user_id,
                workspace_id=scope.workspace_id,
                system=_STUDIO_V2_CONTRACT_SYSTEM_PROMPT,
                messages=list(messages),
            )
            cand = _extract_manifest_from_llm_response(raw)
            if not isinstance(cand, dict):
                messages.append(
                    {
                        "role": "user",
                        "content": "Previous response was not a valid JSON object. Return ONLY valid JSON for Extension Manifest v2.",
                    }
                )
                continue
            cand["extensionId"] = extension_id
            cand["version"] = version
            try:
                _validate_release_inputs(extension_id, version, package_kind, cand)
                return cand, attempts
            except UiCustomizationV2Error as exc:
                messages.append(
                    {
                        "role": "user",
                        "content": f"Validation failed with {exc.code} ({exc.detail}). Fix the manifest and return ONLY valid JSON.",
                    }
                )
        return None, attempts

    def generate_v2(
        self,
        scope: Scope,
        store: UiCustomizationV2Store,
        *,
        prompt: str,
        extension_id: str | None = None,
        package_kind: str = "client-ui",
        version: str = "1.0.0",
        title: str | None = None,
        requested_capabilities: list[str] | None = None,
        target_slot: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(prompt, str) or not prompt.strip():
            raise UiCustomizationV2Error("PROMPT_REQUIRED", 422)
        for pat in UNSAFE_PROMPT_PATTERNS:
            if pat.search(prompt):
                raise UiCustomizationV2Error("UNSAFE_GENERATION_REQUEST", 403)

        sanitized_prompt = redact_prompt_secrets(prompt.strip())
        generation_mode = "deterministic_template"
        llm_attempts = 0

        if extension_id and extension_id in REFERENCE_EXTENSIONS:
            manifest = copy.deepcopy(REFERENCE_EXTENSIONS[extension_id])
            manifest["version"] = version
            if title:
                manifest["displayName"] = redact_prompt_secrets(title)
            if requested_capabilities is not None:
                manifest["permissions"] = list(requested_capabilities)
        else:
            slug = _slugify_prompt(sanitized_prompt, fallback="ext")
            ext_id = extension_id or f"studio.{slug}-{uuid7()[:8]}"
            if any(ext_id.lower().startswith(p) for p in RESERVED_NAMESPACE_PREFIXES):
                raise UiCustomizationV2Error("NAMESPACE_VIOLATION", 422)

            llm_manifest, llm_attempts = self._try_llm_manifest(
                scope,
                prompt=sanitized_prompt,
                package_kind=package_kind,
                extension_id=ext_id,
                version=version,
            )
            if llm_manifest is not None:
                manifest = llm_manifest
                generation_mode = "llm_gateway"
            else:
                slot_explicit = target_slot is not None
                manifest = _synthesize_prompt_driven_manifest(
                    sanitized_prompt=sanitized_prompt,
                    extension_id=ext_id,
                    version=version,
                    title=title,
                    requested_capabilities=requested_capabilities,
                    target_slot=target_slot or "workspace.panels",
                    slot_explicit=slot_explicit,
                )

        rel = store.create_release(
            scope,
            extension_id=manifest["extensionId"],
            version=manifest["version"],
            package_kind=package_kind,
            manifest=manifest,
            install_source="studio",
        )
        return {
            "release": rel,
            "sanitizedPrompt": sanitized_prompt,
            "generationMode": generation_mode,
            "llmAttempts": llm_attempts,
        }

    def patch_v2(
        self,
        scope: Scope,
        store: UiCustomizationV2Store,
        *,
        base_release_id: str,
        expected_base_artifact_sha256: str,
        prompt: str,
        version: str | None = None,
        add_capabilities: list[str] | None = None,
        patch_title: str | None = None,
    ) -> dict[str, Any]:
        for pat in UNSAFE_PROMPT_PATTERNS:
            if pat.search(prompt):
                raise UiCustomizationV2Error("UNSAFE_GENERATION_REQUEST", 403)

        base = store.get_release(scope, base_release_id)
        if base["artifactSha256"] != expected_base_artifact_sha256:
            raise UiCustomizationV2Error(
                "STALE_BASE_ARTIFACT",
                409,
                {"expected": expected_base_artifact_sha256, "actual": base["artifactSha256"]},
            )

        sanitized_prompt = redact_prompt_secrets(prompt.strip())
        base_sv = parse_semver(base["version"])
        new_version = version or f"{base_sv.major}.{base_sv.minor}.{base_sv.patch + 1}"
        generation_mode = "deterministic_template"
        llm_attempts = 0

        llm_manifest, llm_attempts = self._try_llm_manifest(
            scope,
            prompt=sanitized_prompt,
            package_kind=base["packageKind"],
            extension_id=base["extensionId"],
            version=new_version,
            base_manifest=base["manifest"],
        )
        if llm_manifest is not None:
            patched_manifest = llm_manifest
            generation_mode = "llm_gateway"
        else:
            patched_manifest = copy.deepcopy(base["manifest"])
            patched_manifest["version"] = new_version

        if patch_title:
            patched_manifest["displayName"] = redact_prompt_secrets(patch_title)

        old_caps = set(base.get("permissions", []))
        new_caps_list = list(patched_manifest.get("permissions", []))
        for cap in add_capabilities or []:
            if cap not in new_caps_list:
                new_caps_list.append(cap)
        patched_manifest["permissions"] = new_caps_list
        added_caps = sorted(set(new_caps_list) - old_caps)

        rel = store.create_release(
            scope,
            extension_id=base["extensionId"],
            version=new_version,
            package_kind=base["packageKind"],
            manifest=patched_manifest,
            install_source="studio",
        )
        return {
            "release": rel,
            "baseReleaseId": base_release_id,
            "capabilityDelta": added_caps,
            "requiresReapproval": True,
            "permissionEscalated": bool(added_caps),
            "generationMode": generation_mode,
            "llmAttempts": llm_attempts,
        }


# ---------------------------------------------------------------------------
# 5. CapabilityRuntimeTracker & CapabilityDispatcherV2 (P0-2, P0-3, P2-1, P2-2)
# ---------------------------------------------------------------------------


class CapabilityRuntimeTracker:
    """Bounded, thread-safe in-memory fallback tracker for T-11 rate-limit windows & idempotency records."""

    def __init__(self, *, max_idempotency_entries: int = 4096, max_rate_limit_keys: int = 4096) -> None:
        self._lock = threading.RLock()
        self._max_idem = max_idempotency_entries
        self._max_rl = max_rate_limit_keys
        self._idempotency: OrderedDict[tuple[str, str, str, str, str], dict[str, Any]] = OrderedDict()
        self._rate_limits: OrderedDict[tuple[str, str, str], deque[float]] = OrderedDict()

    def get_idempotent(self, key: tuple[str, str, str, str, str]) -> dict[str, Any] | None:
        with self._lock:
            val = self._idempotency.get(key)
            if val is None:
                return None
            self._idempotency.move_to_end(key)
            return copy.deepcopy(val)

    def put_idempotent(self, key: tuple[str, str, str, str, str], envelope: dict[str, Any]) -> None:
        with self._lock:
            self._idempotency[key] = copy.deepcopy(envelope)
            self._idempotency.move_to_end(key)
            while len(self._idempotency) > self._max_idem:
                self._idempotency.popitem(last=False)

    def check_and_record_rate_limit(
        self,
        key: tuple[str, str, str],
        *,
        limit_per_min: int,
        window_s: float = 60.0,
    ) -> None:
        now = _utc_epoch_s()
        with self._lock:
            dq = self._rate_limits.get(key)
            if dq is None:
                dq = deque()
                self._rate_limits[key] = dq
            else:
                self._rate_limits.move_to_end(key)
            while dq and now - dq[0] > window_s:
                dq.popleft()
            if len(dq) >= limit_per_min:
                raise UiCustomizationV2Error("RATE_LIMITED", 429, {"limitPerMin": limit_per_min})
            dq.append(now)
            while len(self._rate_limits) > self._max_rl:
                self._rate_limits.popitem(last=False)


def _validate_navigation_route(route: Any) -> str:
    """P0-3: Strict internal route allowlist for ui.navigation.open."""
    if not isinstance(route, str) or not route.strip():
        raise UiCustomizationV2Error("INVALID_NAVIGATION_ROUTE", 400, {"route": route})
    r = route.strip()
    if ".." in r or "//" in r or not _SAFE_NAV_ROUTE_RE.fullmatch(r):
        raise UiCustomizationV2Error("INVALID_NAVIGATION_ROUTE", 400, {"route": r})
    if r in _ALLOWED_NAV_EXACT_ROUTES or any(r.startswith(p) for p in _ALLOWED_NAV_PREFIXES):
        return r
    raise UiCustomizationV2Error("INVALID_NAVIGATION_ROUTE", 400, {"route": r})


def _scan_forbidden_payload_keys(obj: Any) -> str | None:
    """Recursively reject sensitive/internal or prototype-pollution keys in capability payloads."""
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, str):
                    kl = k.strip().lower()
                    if kl in _PROTO_POLLUTION_KEYS:
                        return k
                    if any(sub in kl for sub in PAYLOAD_FORBIDDEN_KEY_SUBSTRINGS):
                        return k
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _opt_nonempty_str(body: Mapping[str, Any], key: str) -> str | None:
    if key not in body or body[key] is None:
        return None
    val = body[key]
    if not isinstance(val, str) or not val.strip():
        raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": key})
    return val.strip()


def _req_nonempty_str(body: Mapping[str, Any], key: str) -> str:
    val = body.get(key)
    if not isinstance(val, str) or not val.strip():
        raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": key})
    return val.strip()


def _validate_capability_payload(capability_id: str, payload: dict[str, Any] | None) -> dict[str, Any]:
    """Strict R11-02 per-capability input schema validation & sensitive key rejection."""
    if payload is not None and not isinstance(payload, dict):
        raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"detail": "payload must be an object"})
    body: dict[str, Any] = dict(payload) if payload is not None else {}
    forbidden = _scan_forbidden_payload_keys(body)
    if forbidden is not None:
        raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"forbiddenKey": forbidden})

    if capability_id == "context.usage.read":
        _opt_nonempty_str(body, "chatId")
        _opt_nonempty_str(body, "channelId")
        if "contextWindowTokens" in body and body["contextWindowTokens"] is not None:
            cwt = body["contextWindowTokens"]
            if type(cwt) is not int or cwt <= 0:
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "contextWindowTokens"})
    elif capability_id == "context.compact.run":
        _opt_nonempty_str(body, "chatId")
        _opt_nonempty_str(body, "channelId")
        if "targetRatio" in body and body["targetRatio"] is not None:
            tr = body["targetRatio"]
            if isinstance(tr, bool) or not isinstance(tr, (int, float)) or not math.isfinite(float(tr)):
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "targetRatio"})
            if not (0.1 <= float(tr) <= 0.9):
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "targetRatio"})
    elif capability_id == "usage.summary.read":
        if "window" in body and body["window"] is not None:
            w = body["window"]
            if not isinstance(w, str) or w not in ("day", "week", "month"):
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "window"})
    elif capability_id == "chat.message.translate":
        text = body.get("text")
        if not isinstance(text, str) or not text.strip():
            raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "text"})
        raw_bytes = len(text.encode("utf-8"))
        if raw_bytes > TRANSLATE_MAX_INPUT_BYTES:
            raise UiCustomizationV2Error(
                "INPUT_TOO_LARGE",
                413,
                {"bytes": raw_bytes, "maxBytes": TRANSLATE_MAX_INPUT_BYTES},
            )
        if "targetLanguage" in body and body["targetLanguage"] is not None:
            _req_nonempty_str(body, "targetLanguage")
        _opt_nonempty_str(body, "messageId")
        _opt_nonempty_str(body, "chatId")
        _opt_nonempty_str(body, "channelId")
    elif capability_id == "ui.composer.insert":
        snippet = body.get("text")
        if not isinstance(snippet, str) or not snippet.strip() or len(snippet.encode("utf-8")) > 8192:
            raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "text"})
        if "mode" in body and body["mode"] is not None:
            mode = body["mode"]
            if not isinstance(mode, str) or mode not in ("append", "replace"):
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "mode"})
    elif capability_id == "chat.messages.send":
        _req_nonempty_str(body, "text")
        _opt_nonempty_str(body, "chatId")
        _opt_nonempty_str(body, "channelId")
        _opt_nonempty_str(body, "threadId")
    elif capability_id == "agent.task.read":
        if "limit" in body and body["limit"] is not None:
            lim = body["limit"]
            if type(lim) is not int or not (1 <= lim <= 100):
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "limit"})
    elif capability_id == "storage.kv.get":
        _req_nonempty_str(body, "key")
    elif capability_id == "storage.kv.set":
        _req_nonempty_str(body, "key")
        if "expectedRevision" in body and body["expectedRevision"] is not None:
            er = body["expectedRevision"]
            if type(er) is not int or er < 1:
                raise UiCustomizationV2Error("INVALID_CAPABILITY_PAYLOAD", 422, {"field": "expectedRevision"})
    elif capability_id == "ui.navigation.open":
        _validate_navigation_route(body.get("route"))
    return body


def _validate_capability_output(
    capability_id: str, result: dict[str, Any], request_body: Mapping[str, Any]
) -> dict[str, Any]:
    """Validate and normalize typed output dicts from backing services (R11-02)."""
    if not isinstance(result, dict):
        raise UiCustomizationV2Error("INVALID_CAPABILITY_OUTPUT", 502, {"capabilityId": capability_id})
    out = dict(result)
    forbidden = _scan_forbidden_payload_keys(out)
    if forbidden is not None:
        raise UiCustomizationV2Error("INVALID_CAPABILITY_OUTPUT", 502, {"capabilityId": capability_id})
    if capability_id == "context.usage.read":
        used = out.get("usedTokens", out.get("estimatedTokens"))
        max_tok = out.get("maxTokens", out.get("contextWindowTokens"))
        pct = out.get("utilizationPct", out.get("usagePercent"))
        if isinstance(used, (int, float)) and not isinstance(used, bool):
            out["usedTokens"] = int(used)
        if isinstance(max_tok, (int, float)) and not isinstance(max_tok, bool):
            out["maxTokens"] = int(max_tok)
        if isinstance(pct, (int, float)) and not isinstance(pct, bool):
            out["utilizationPct"] = float(pct)
    elif capability_id == "usage.summary.read":
        if "currency" not in out:
            out["currency"] = "USD"
        if "totalCostUsd" not in out:
            out["totalCostUsd"] = 0.0
    elif capability_id == "chat.message.translate":
        if "messageId" not in out and isinstance(request_body.get("messageId"), str):
            out["messageId"] = request_body["messageId"].strip()
    elif capability_id == "agent.task.read":
        tasks = out.get("tasks")
        if isinstance(tasks, list) and "activeCount" not in out:
            out["activeCount"] = sum(
                1
                for t in tasks
                if isinstance(t, Mapping)
                and str(t.get("status") or "").upper() in ("RUNNING", "QUEUED", "PENDING", "IN_PROGRESS", "ACTIVE")
            )
    return out


_DETERMINISTIC_PRE_SIDE_EFFECT_STATUSES: frozenset[int] = frozenset({400, 403, 404, 409, 410, 413, 422, 429, 501})


class CapabilityDispatcherV2:
    """Authoritative backend capability dispatcher with trusted confirmation, typed schemas, & concurrent safety."""

    def __init__(
        self,
        store: UiCustomizationV2Store,
        *,
        tracker: CapabilityRuntimeTracker | None = None,
        context_service: Any | None = None,
        usage_service: Any | None = None,
        translate_service: Any | None = None,
        chat_service: Any | None = None,
        agent_service: Any | None = None,
    ) -> None:
        self._store = store
        self._tracker = tracker or CapabilityRuntimeTracker()
        self._context_service = context_service
        self._usage_service = usage_service
        self._translate_service = translate_service
        self._chat_service = chat_service
        self._agent_service = agent_service

    def _authorize_execution(
        self,
        scope: Scope,
        *,
        extension_id: str,
        capability_id: str,
        release_sha256: str,
        revocation_epoch: int,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        state = self._store.get_state(scope)
        if revocation_epoch < state["revocationEpoch"]:
            raise UiCustomizationV2Error(
                "REVOCATION_EPOCH_STALE",
                409,
                {"clientEpoch": revocation_epoch, "currentEpoch": state["revocationEpoch"]},
            )
        inst = next((i for i in state["installations"] if i["extensionId"] == extension_id), None)
        if inst is None or not inst["enabled"] or inst["quarantined"] or not inst["activeReleaseId"]:
            raise UiCustomizationV2Error("EXTENSION_NOT_ACTIVE", 403, {"extensionId": extension_id})

        rel = self._store.get_release(scope, inst["activeReleaseId"])
        if rel["status"] == "REVOKED":
            raise UiCustomizationV2Error("RELEASE_REVOKED", 410)
        if rel["artifactSha256"] != release_sha256:
            raise UiCustomizationV2Error(
                "RELEASE_DIGEST_MISMATCH",
                409,
                {"expected": rel["artifactSha256"], "provided": release_sha256},
            )
        # P2-2: Verify capability is in BOTH declared permissions AND explicitly approvedCapabilities
        if capability_id not in rel.get("permissions", []) or capability_id not in rel.get("approvedCapabilities", []):
            raise UiCustomizationV2Error(
                "CAPABILITY_NOT_GRANTED",
                403,
                {"extensionId": extension_id, "capabilityId": capability_id},
            )
        return state, rel

    def _check_rate_limit(self, scope: Scope, extension_id: str, *, limit_per_min: int) -> None:
        fn = getattr(self._store, "check_and_record_rate_limit", None)
        if callable(fn):
            fn(scope, extension_id=extension_id, limit_per_min=limit_per_min)
            return
        rl_key = (scope.tenant_id, scope.user_id, extension_id)
        self._tracker.check_and_record_rate_limit(rl_key, limit_per_min=limit_per_min)

    def _acquire_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
    ) -> tuple[str, dict[str, Any] | None]:
        fn = getattr(self._store, "acquire_idempotency", None)
        if callable(fn):
            res = fn(
                scope,
                extension_id=extension_id,
                idempotency_key=idempotency_key,
                capability_id=capability_id,
                payload_sha256=payload_sha256,
                artifact_sha256=artifact_sha256,
            )
            return (str(res[0]), res[1] if isinstance(res[1], dict) else None)
        idem_k = (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id, idempotency_key.strip())
        cached = self._tracker.get_idempotent(idem_k)
        if cached is not None:
            return ("COMPLETED", cached)
        return ("CLAIMED", None)

    def _complete_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        envelope: dict[str, Any],
        lease_token: str | None = None,
        execution_generation: int | None = None,
    ) -> bool:
        fn = getattr(self._store, "complete_idempotency", None)
        if callable(fn):
            res = fn(
                scope,
                extension_id=extension_id,
                idempotency_key=idempotency_key,
                capability_id=capability_id,
                payload_sha256=payload_sha256,
                artifact_sha256=artifact_sha256,
                envelope=envelope,
                lease_token=lease_token,
                execution_generation=execution_generation,
            )
            return bool(res)
        idem_k = (scope.tenant_id, scope.user_id, scope.workspace_id, extension_id, idempotency_key.strip())
        self._tracker.put_idempotent(idem_k, envelope)
        return True

    def _mark_idempotency_unknown(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        capability_id: str,
        payload_sha256: str,
        artifact_sha256: str,
        error_detail: str,
        failure_stage: str | None = None,
        downstream_committed: bool = False,
        downstream_ref: str | None = None,
        lease_token: str | None = None,
        execution_generation: int | None = None,
    ) -> bool:
        fn = getattr(self._store, "mark_idempotency_outcome_unknown", None)
        if callable(fn):
            return bool(
                fn(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=idempotency_key,
                    capability_id=capability_id,
                    payload_sha256=payload_sha256,
                    artifact_sha256=artifact_sha256,
                    error_detail=error_detail,
                    failure_stage=failure_stage,
                    downstream_committed=downstream_committed,
                    downstream_ref=downstream_ref,
                    lease_token=lease_token,
                    execution_generation=execution_generation,
                )
            )
        return False

    def _release_idempotency(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        lease_token: str | None = None,
        execution_generation: int | None = None,
    ) -> bool:
        fn = getattr(self._store, "release_idempotency", None)
        if callable(fn):
            return bool(
                fn(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=idempotency_key,
                    lease_token=lease_token,
                    execution_generation=execution_generation,
                )
            )
        return False

    def _get_idempotency_record(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        fn = getattr(self._store, "get_idempotency_record", None)
        if callable(fn):
            rec = fn(scope, extension_id=extension_id, idempotency_key=idempotency_key)
            return dict(rec) if isinstance(rec, Mapping) else None
        return None

    def get_operation_receipt(
        self,
        scope: Scope,
        *,
        operation_key: str,
        extension_id: str | None = None,
    ) -> dict[str, Any]:
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        if ext is None:
            raise UiCustomizationV2Error("EXTENSION_ID_REQUIRED", 400)
        fn = getattr(self._store, "lookup_operation_receipt", None)
        if not callable(fn):
            return _format_operation_receipt(
                operation_key=operation_key.strip(), rec=None, scope=scope, extension_id=ext
            )
        return dict(fn(scope, operation_key=operation_key.strip(), extension_id=ext))

    def reconcile_unresolved_operation(
        self,
        scope: Scope,
        *,
        extension_id: str,
        idempotency_key: str,
        mark_not_executed_if_absent: bool = False,
    ) -> dict[str, Any]:
        """Reconcile an IN_PROGRESS / OUTCOME_UNKNOWN operation against authoritative downstream side effects (HF-02/P1-04)."""
        del mark_not_executed_if_absent  # HF-02: absence alone is NEVER proof of non-execution
        op_id = validate_operation_id(idempotency_key, required=True)
        assert op_id is not None
        rec = self._get_idempotency_record(scope, extension_id=extension_id, idempotency_key=op_id)
        if rec is None:
            raise UiCustomizationV2Error(
                "OPERATION_NOT_FOUND", 404, {"extensionId": extension_id, "operationId": op_id}
            )
        state_val = str(rec.get("state") or "")
        if state_val in ("COMPLETED", "FAILED", "RECONCILED_NOT_EXECUTED"):
            return self.get_operation_receipt(scope, operation_key=op_id, extension_id=extension_id)

        cap_id = str(rec.get("capabilityId") or "")
        downstream_ref = str(rec["downstreamRef"]) if isinstance(rec.get("downstreamRef"), str) else None
        expected_gen = int(rec["executionGeneration"]) if isinstance(rec.get("executionGeneration"), int) else None

        side_effects: list[dict[str, Any]] | None = None
        all_committed = False
        any_committed = False
        any_failed = False
        failed_http_status: int | None = None
        any_in_progress = False
        all_proven_not_executed = False
        non_execution_proof: dict[str, Any] | None = None
        reconciled_proof: dict[str, Any] | None = None

        # 1. Check downstream service receipt hook if implemented (supports single or multi-side-effect results)
        svc = (
            self._chat_service
            if cap_id == "chat.messages.send"
            else (self._context_service if cap_id == "context.compact.run" else None)
        )
        hook = getattr(svc, "lookup_receipt", None) if svc is not None else None
        if callable(hook):
            if _accepts_kwarg(hook, "extension_id"):
                hook_res = hook(scope, idempotency_key=op_id, extension_id=extension_id)
            else:
                hook_res = hook(scope, idempotency_key=op_id)
            if isinstance(hook_res, Mapping):
                raw_se = hook_res.get("sideEffects")
                if isinstance(raw_se, list) and raw_se:
                    side_effects = [dict(se) for se in raw_se if isinstance(se, Mapping)]
                    if side_effects:
                        any_failed = any(
                            str(se.get("status") or "").upper() in ("FAILED", "COMMITTED_FAILURE")
                            or str(se.get("outcomeClassification") or "").upper() == "COMMITTED_FAILURE"
                            for se in side_effects
                        )
                        all_committed = (not any_failed) and all(
                            str(se.get("status") or "").upper() == "COMMITTED"
                            or str(se.get("outcomeClassification") or "").upper() == "COMMITTED_SUCCESS"
                            for se in side_effects
                        )
                        any_committed = any(
                            str(se.get("status") or "").upper() == "COMMITTED"
                            or str(se.get("outcomeClassification") or "").upper() == "COMMITTED_SUCCESS"
                            for se in side_effects
                        )
                        any_in_progress = any(
                            str(se.get("status") or "").upper() == "IN_PROGRESS"
                            or str(se.get("outcomeClassification") or "").upper() == "IN_PROGRESS"
                            for se in side_effects
                        )
                        all_proven_not_executed = all(
                            str(se.get("status") or "").upper() == "PROVEN_NOT_EXECUTED" for se in side_effects
                        )
                        if any_failed:
                            failed_http_status = next(
                                (
                                    int(se["httpStatus"])
                                    for se in side_effects
                                    if isinstance(se.get("httpStatus"), int) and int(se["httpStatus"]) >= 400
                                ),
                                502,
                            )
                        elif all_committed:
                            reconciled_proof = dict(hook_res)
                        elif all_proven_not_executed:
                            raw_proof = hook_res.get("nonExecutionProof")
                            non_execution_proof = (
                                dict(raw_proof)
                                if isinstance(raw_proof, Mapping) and len(raw_proof) > 0
                                else {
                                    "source": "downstream_service_hook",
                                    "authoritative": True,
                                    "capabilityId": cap_id,
                                }
                            )
                elif (
                    str(hook_res.get("status") or "").upper() in ("FAILED", "COMMITTED_FAILURE")
                    or str(hook_res.get("outcomeClassification") or "").upper() == "COMMITTED_FAILURE"
                ):
                    any_failed = True
                    raw_h = hook_res.get("httpStatus")
                    failed_http_status = int(raw_h) if isinstance(raw_h, int) and raw_h >= 400 else 502
                elif hook_res.get("found") is True or hook_res.get("committed") is True:
                    all_committed = True
                    any_committed = True
                    reconciled_proof = dict(hook_res)
                elif str(hook_res.get("status") or "").upper() == "IN_PROGRESS":
                    any_in_progress = True
                elif hook_res.get("provenNotExecuted") is True:
                    all_proven_not_executed = True
                    raw_proof = hook_res.get("nonExecutionProof")
                    non_execution_proof = (
                        dict(raw_proof)
                        if isinstance(raw_proof, Mapping) and len(raw_proof) > 0
                        else {
                            "source": "downstream_service_hook",
                            "authoritative": True,
                            "capabilityId": cap_id,
                        }
                    )

        # 2. Check authoritative PostgreSQL side effects when PG store is used
        if (
            not all_committed
            and not any_committed
            and not any_failed
            and not any_in_progress
            and not all_proven_not_executed
        ):
            pg_side_effects_fn = getattr(self._store, "lookup_downstream_side_effects", None)
            if callable(pg_side_effects_fn) and cap_id in ("chat.messages.send", "context.compact.run"):
                require_task = not (
                    isinstance(self._context_service, ProductionContextService)
                    and self._context_service._task_dispatcher is None
                )
                pg_kwargs: dict[str, Any] = {
                    "capability_id": cap_id,
                    "idempotency_key": op_id,
                    "downstream_ref": downstream_ref,
                }
                if _accepts_kwarg(pg_side_effects_fn, "extension_id"):
                    pg_kwargs["extension_id"] = extension_id
                if _accepts_kwarg(pg_side_effects_fn, "require_compact_task"):
                    pg_kwargs["require_compact_task"] = require_task
                pg_se = pg_side_effects_fn(scope, **pg_kwargs)
                if isinstance(pg_se, Mapping):
                    raw_pg_se = pg_se.get("sideEffects")
                    if isinstance(raw_pg_se, list) and raw_pg_se:
                        side_effects = [dict(se) for se in raw_pg_se if isinstance(se, Mapping)]
                    any_failed = bool(pg_se.get("anyFailed"))
                    all_committed = bool(pg_se.get("allCommitted")) and not any_failed
                    any_committed = bool(pg_se.get("anyCommitted"))
                    any_in_progress = bool(pg_se.get("anyInProgress"))
                    all_proven_not_executed = bool(pg_se.get("allProvenNotExecuted"))
                    raw_fh = pg_se.get("failedHttpStatus")
                    if isinstance(raw_fh, int) and raw_fh >= 400:
                        failed_http_status = raw_fh
                    if all_committed:
                        reconciled_proof = {
                            "found": True,
                            "resourceId": pg_se.get("primaryResourceId"),
                            "channelId": pg_se.get("channelId"),
                            "sideEffects": side_effects,
                        }

        # 3. Check stored post-commit proof (e.g. RESPONSE_VALIDATION failure after downstream committed)
        if (
            not all_committed
            and not any_committed
            and not any_failed
            and not any_in_progress
            and not all_proven_not_executed
            and rec.get("downstreamCommitted") is True
        ):
            all_committed = True
            any_committed = True
            reconciled_proof = {
                "found": True,
                "resourceId": downstream_ref,
                "downstreamCommitted": True,
            }

        reconcile_fn = getattr(self._store, "reconcile_idempotency_record", None)
        if not callable(reconcile_fn):
            raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"reason": "reconciliation_unsupported"})

        if any_failed:
            primary_fail_ref = downstream_ref
            if primary_fail_ref is None and isinstance(side_effects, list):
                for se in side_effects:
                    if isinstance(se.get("resourceId"), str) and se["resourceId"].strip():
                        primary_fail_ref = se["resourceId"].strip()
                        break
            return dict(
                reconcile_fn(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=op_id,
                    outcome="FAILED",
                    downstream_ref=primary_fail_ref,
                    side_effects=side_effects,
                    expected_generation=expected_gen,
                    http_status=failed_http_status or 502,
                    downstream_committed=any_committed,
                )
            )

        if all_committed and reconciled_proof is not None:
            res_id = (
                str(reconciled_proof["resourceId"])
                if isinstance(reconciled_proof.get("resourceId"), str)
                else _extract_safe_resource_id(reconciled_proof) or downstream_ref
            )
            result_obj: dict[str, Any] = {"reconciled": True}
            if cap_id == "chat.messages.send":
                result_obj.update(
                    {
                        "sent": True,
                        "messageId": res_id,
                        "channelId": reconciled_proof.get("channelId"),
                    }
                )
            elif cap_id == "context.compact.run":
                task_id_val: str | None = None
                if isinstance(side_effects, list):
                    for se in side_effects:
                        if se.get("kind") == "compact_task" and isinstance(se.get("resourceId"), str):
                            task_id_val = se["resourceId"]
                result_obj.update(
                    {
                        "compacted": True,
                        "summaryMessageId": res_id,
                        "channelId": reconciled_proof.get("channelId"),
                    }
                )
                if task_id_val is not None:
                    result_obj["taskId"] = task_id_val
            elif res_id is not None:
                result_obj["id"] = res_id
            envelope = {
                "ok": True,
                "capabilityId": cap_id,
                "extensionId": extension_id,
                "operationId": op_id,
                "reconciled": True,
                "result": result_obj,
            }
            return dict(
                reconcile_fn(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=op_id,
                    outcome="COMPLETED",
                    envelope=envelope,
                    downstream_ref=res_id,
                    side_effects=side_effects,
                    expected_generation=expected_gen,
                )
            )

        if any_in_progress:
            receipt = self.get_operation_receipt(scope, operation_key=op_id, extension_id=extension_id)
            receipt["outcomeClassification"] = "IN_PROGRESS"
            receipt["reconciliationStatus"] = "PARTIAL_SIDE_EFFECTS_UNRESOLVED"
            receipt["sideEffects"] = _sanitize_side_effects(side_effects) or []
            receipt["nonExecutionProofRequired"] = True
            return receipt

        if any_committed and not all_committed:
            receipt = self.get_operation_receipt(scope, operation_key=op_id, extension_id=extension_id)
            receipt["outcomeClassification"] = "OUTCOME_UNKNOWN"
            receipt["reconciliationStatus"] = "PARTIAL_SIDE_EFFECTS_UNRESOLVED"
            receipt["sideEffects"] = _sanitize_side_effects(side_effects) or []
            receipt["nonExecutionProofRequired"] = True
            return receipt

        if all_proven_not_executed:
            proof_obj = (
                non_execution_proof
                if isinstance(non_execution_proof, Mapping) and len(non_execution_proof) > 0
                else {"source": "downstream_service_hook", "authoritative": True, "capabilityId": cap_id}
            )
            return dict(
                reconcile_fn(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=op_id,
                    outcome="RECONCILED_NOT_EXECUTED",
                    proven_not_executed=True,
                    non_execution_proof=proof_obj,
                    side_effects=side_effects,
                    expected_generation=expected_gen,
                )
            )

        receipt = self.get_operation_receipt(scope, operation_key=op_id, extension_id=extension_id)
        receipt["outcomeClassification"] = "OUTCOME_UNKNOWN"
        receipt["reconciliationStatus"] = "STILL_UNRESOLVED"
        receipt["nonExecutionProofRequired"] = True
        receipt["reason"] = "ABSENCE_IS_NOT_PROOF_OF_NON_EXECUTION"
        if side_effects is not None:
            receipt["sideEffects"] = _sanitize_side_effects(side_effects) or []
        return receipt

    def confirm_challenge(
        self,
        scope: Scope,
        *,
        challenge_id: str,
        extension_id: str,
        capability_id: str,
        artifact_sha256: str,
        payload_sha256: str,
        config_revision: int,
        revocation_epoch: int,
        auth_session_binding: str | None = None,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Step B (R11-01/R12-01): Verify challenge against live workspace head & active release, mint single-use token."""
        norm_op_id = validate_operation_id(operation_id)
        if capability_id not in CAPABILITY_APPROVAL_TIERS or capability_id not in CANONICAL_CAPABILITY_IDS:
            raise UiCustomizationV2Error("CAPABILITY_FORBIDDEN", 403, {"capabilityId": capability_id})
        state, rel = self._authorize_execution(
            scope,
            extension_id=extension_id,
            capability_id=capability_id,
            release_sha256=artifact_sha256,
            revocation_epoch=revocation_epoch,
        )
        if state["configRevision"] != config_revision or state["revocationEpoch"] != revocation_epoch:
            raise UiCustomizationV2Error(
                "CONFIRMATION_BINDING_MISMATCH",
                409,
                {
                    "expectedConfigRevision": state["configRevision"],
                    "expectedRevocationEpoch": state["revocationEpoch"],
                },
            )
        fn = getattr(self._store, "confirm_capability_challenge", None)
        if not callable(fn):
            raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"reason": "confirmation_store_unavailable"})
        res = fn(
            scope,
            challenge_id=challenge_id,
            extension_id=extension_id,
            capability_id=capability_id,
            release_id=str(rel["releaseId"]),
            artifact_sha256=str(rel["artifactSha256"]),
            payload_sha256=payload_sha256,
            config_revision=int(state["configRevision"]),
            revocation_epoch=int(state["revocationEpoch"]),
            auth_session_binding=auth_session_binding,
            operation_id=norm_op_id,
        )
        return dict(res)

    def execute(
        self,
        scope: Scope,
        *,
        extension_id: str,
        capability_id: str,
        release_sha256: str,
        revocation_epoch: int,
        payload: dict[str, Any] | None = None,
        user_confirmed: bool = False,
        confirmation_token: str | None = None,
        idempotency_key: str | None = None,
        operation_id: str | None = None,
        auth_session_binding: str | None = None,
    ) -> dict[str, Any]:
        del user_confirmed  # R11-01: NEVER trust bare userConfirmed boolean as confirmation proof!
        if capability_id not in CAPABILITY_APPROVAL_TIERS or capability_id not in CANONICAL_CAPABILITY_IDS:
            raise UiCustomizationV2Error("CAPABILITY_FORBIDDEN", 403, {"capabilityId": capability_id})

        norm_idem = validate_operation_id(idempotency_key)
        norm_op = validate_operation_id(operation_id)
        if norm_idem is not None and norm_op is not None and norm_idem != norm_op:
            raise UiCustomizationV2Error(
                "OPERATION_ID_MISMATCH",
                422,
                {"idempotencyKey": norm_idem, "operationId": norm_op},
            )
        effective_op_key = norm_idem or norm_op

        body = _validate_capability_payload(capability_id, payload)
        state, rel = self._authorize_execution(
            scope,
            extension_id=extension_id,
            capability_id=capability_id,
            release_sha256=release_sha256,
            revocation_epoch=revocation_epoch,
        )

        payload_sha256 = canonical_sha256(body)
        release_id = str(rel["releaseId"])
        artifact_sha256 = str(rel["artifactSha256"])
        config_revision = int(state["configRevision"])
        current_epoch = int(state["revocationEpoch"])

        needs_confirm = _requires_confirmation(capability_id)
        claimed_idempotency = False
        claim_lease_token: str | None = None
        claim_generation: int | None = None

        if needs_confirm:
            # R12-03: Check existing operation receipt BEFORE confirmation challenge/token consumption.
            # If the same (extensionId, operationId) is already COMPLETED with identical capability, payloadSha256,
            # and releaseDigest, replay the stored receipt without requiring or consuming a fresh confirmationToken.
            if effective_op_key is not None:
                existing_rec = self._get_idempotency_record(
                    scope, extension_id=extension_id, idempotency_key=effective_op_key
                )
                if existing_rec is not None:
                    if (
                        existing_rec.get("capabilityId") != capability_id
                        or existing_rec.get("payloadSha256") != payload_sha256
                        or existing_rec.get("artifactSha256") != artifact_sha256
                    ):
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_KEY_CONFLICT", 409, {"idempotencyKey": effective_op_key}
                        )
                    st_val = existing_rec.get("state")
                    if st_val == "COMPLETED" and isinstance(existing_rec.get("envelope"), dict):
                        return copy.deepcopy(existing_rec["envelope"])
                    if st_val == "IN_PROGRESS":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_IN_PROGRESS", 409, {"idempotencyKey": effective_op_key}
                        )
                    if st_val == "OUTCOME_UNKNOWN":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_OUTCOME_UNKNOWN", 409, {"idempotencyKey": effective_op_key}
                        )
                    if st_val == "RECONCILED_NOT_EXECUTED":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_RECONCILED_NOT_EXECUTED", 409, {"idempotencyKey": effective_op_key}
                        )
                    if st_val == "FAILED":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_OPERATION_FAILED",
                            409,
                            {"idempotencyKey": effective_op_key, "outcomeClassification": "COMMITTED_FAILURE"},
                        )

            # Step A: Without a server-issued confirmationToken, issue a 120s challenge with human-readable preview
            if not isinstance(confirmation_token, str) or not confirmation_token.strip():
                create_fn = getattr(self._store, "create_confirmation_challenge", None)
                if not callable(create_fn):
                    raise UiCustomizationV2Error(
                        "CAPABILITY_UNAVAILABLE", 501, {"reason": "confirmation_store_unavailable"}
                    )
                challenge_id = uuid7()
                preview = build_confirmation_preview(capability_id, extension_id, body, payload_sha256)
                summary = str(preview["summary"])
                rec = create_fn(
                    scope,
                    challenge_id=challenge_id,
                    extension_id=extension_id,
                    capability_id=capability_id,
                    release_id=release_id,
                    artifact_sha256=artifact_sha256,
                    payload_sha256=payload_sha256,
                    config_revision=config_revision,
                    revocation_epoch=current_epoch,
                    summary=summary,
                    auth_session_binding=auth_session_binding,
                    operation_id=effective_op_key,
                    confirmation_preview=preview,
                )
                challenge_obj: dict[str, Any] = {
                    "challengeId": rec["challengeId"],
                    "extensionId": rec["extensionId"],
                    "capabilityId": rec["capabilityId"],
                    "releaseId": rec["releaseId"],
                    "artifactSha256": rec["artifactSha256"],
                    "payloadSha256": rec["payloadSha256"],
                    "configRevision": rec["configRevision"],
                    "revocationEpoch": rec["revocationEpoch"],
                    "expiresAt": rec["expiresAt"],
                    "summary": rec["summary"],
                    "confirmationPreview": preview,
                }
                if effective_op_key is not None:
                    challenge_obj["operationId"] = effective_op_key
                raise UiCustomizationV2Error(
                    "USER_CONFIRMATION_REQUIRED",
                    409,
                    {"confirmationChallenge": challenge_obj},
                )

            if not effective_op_key:
                raise UiCustomizationV2Error("IDEMPOTENCY_KEY_REQUIRED", 400, {"capabilityId": capability_id})

            # Step C: Atomically consume single-use confirmation token (strictly bound to session & operationId if set)
            consume_fn = getattr(self._store, "consume_confirmation_token", None)
            if not callable(consume_fn):
                raise UiCustomizationV2Error(
                    "CAPABILITY_UNAVAILABLE", 501, {"reason": "confirmation_store_unavailable"}
                )
            consume_fn(
                scope,
                confirmation_token=confirmation_token.strip(),
                extension_id=extension_id,
                capability_id=capability_id,
                release_id=release_id,
                artifact_sha256=artifact_sha256,
                payload_sha256=payload_sha256,
                config_revision=config_revision,
                revocation_epoch=current_epoch,
                auth_session_binding=auth_session_binding,
                operation_id=effective_op_key,
            )

            # R11-05 / R12-04: Atomically acquire IN_PROGRESS idempotency lock BEFORE downstream invocation
            idem_status, cached = self._acquire_idempotency(
                scope,
                extension_id=extension_id,
                idempotency_key=effective_op_key,
                capability_id=capability_id,
                payload_sha256=payload_sha256,
                artifact_sha256=artifact_sha256,
            )
            if idem_status == "COMPLETED" and cached is not None:
                return cached
            if idem_status == "CLAIMED" and isinstance(cached, Mapping):
                raw_lease = cached.get("leaseToken")
                if isinstance(raw_lease, str) and raw_lease:
                    claim_lease_token = raw_lease
                raw_gen = cached.get("executionGeneration")
                if isinstance(raw_gen, int):
                    claim_generation = raw_gen
            claimed_idempotency = True

        # R11-05: Re-verify authorization immediately before downstream invocation
        try:
            state, rel = self._authorize_execution(
                scope,
                extension_id=extension_id,
                capability_id=capability_id,
                release_sha256=release_sha256,
                revocation_epoch=revocation_epoch,
            )
        except Exception:
            if claimed_idempotency and effective_op_key:
                self._release_idempotency(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=effective_op_key,
                    lease_token=claim_lease_token,
                    execution_generation=claim_generation,
                )
            raise

        result: dict[str, Any]
        try:
            if capability_id == "context.usage.read":
                if self._context_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                result = dict(self._context_service.read_usage(scope, body))
            elif capability_id == "context.compact.run":
                if self._context_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                if _accepts_kwarg(self._context_service.compact, "extension_id"):
                    result = dict(
                        self._context_service.compact(
                            scope, body, idempotency_key=effective_op_key, extension_id=extension_id
                        )
                    )
                else:
                    result = dict(self._context_service.compact(scope, body, idempotency_key=effective_op_key))
            elif capability_id == "usage.summary.read":
                if self._usage_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                result = dict(self._usage_service.read_summary(scope, body))
            elif capability_id == "chat.message.translate":
                text = str(body["text"])
                target_lang = str(body.get("targetLanguage") or "ja").strip()
                if self._translate_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                # Threat T-11: per-(tenant, user, extension) sliding window rate limit
                self._check_rate_limit(scope, extension_id, limit_per_min=TRANSLATE_RATE_LIMIT_PER_MIN)
                result = dict(
                    self._translate_service.translate(
                        scope,
                        text=text,
                        target_language=target_lang,
                        max_output_tokens=TRANSLATE_MAX_OUTPUT_TOKENS,
                    )
                )
            elif capability_id == "chat.messages.send":
                msg = str(body["text"])
                if self._chat_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                if _accepts_kwarg(self._chat_service.send_message, "extension_id"):
                    result = dict(
                        self._chat_service.send_message(
                            scope,
                            text=msg,
                            payload=body,
                            idempotency_key=effective_op_key,
                            extension_id=extension_id,
                        )
                    )
                else:
                    result = dict(
                        self._chat_service.send_message(scope, text=msg, payload=body, idempotency_key=effective_op_key)
                    )
            elif capability_id == "agent.task.read":
                if self._agent_service is None:
                    raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id})
                result = dict(self._agent_service.read_tasks(scope, body))
            elif capability_id == "storage.kv.get":
                key = str(body["key"])
                entry = self._store.kv_get(scope, extension_id=extension_id, key=key)
                result = {"found": entry is not None, "entry": entry}
            elif capability_id == "storage.kv.set":
                key = str(body["key"])
                entry = self._store.kv_set(
                    scope,
                    extension_id=extension_id,
                    key=key,
                    value=body.get("value"),
                    expected_revision=body.get("expectedRevision"),
                )
                result = {"saved": True, "entry": entry}
            elif capability_id == "ui.navigation.open":
                route = _validate_navigation_route(body.get("route"))
                result = {"intent": "ui.navigation.open", "navigateTo": route}
            elif capability_id == "ui.composer.insert":
                snippet = str(body["text"])
                mode = str(body.get("mode") or "append")
                result = {
                    "intent": "ui.composer.insert",
                    "text": snippet,
                    "mode": mode,
                    "insertedChars": len(snippet),
                }
            else:
                raise UiCustomizationV2Error("CAPABILITY_FORBIDDEN", 403)
        except UiCustomizationV2Error as exc:
            if claimed_idempotency and effective_op_key:
                if exc.http_status in _DETERMINISTIC_PRE_SIDE_EFFECT_STATUSES:
                    self._release_idempotency(
                        scope,
                        extension_id=extension_id,
                        idempotency_key=effective_op_key,
                        lease_token=claim_lease_token,
                        execution_generation=claim_generation,
                    )
                else:
                    self._mark_idempotency_unknown(
                        scope,
                        extension_id=extension_id,
                        idempotency_key=effective_op_key,
                        capability_id=capability_id,
                        payload_sha256=payload_sha256,
                        artifact_sha256=artifact_sha256,
                        error_detail=exc.code,
                        failure_stage="DOWNSTREAM_EXECUTION",
                        downstream_committed=False,
                        lease_token=claim_lease_token,
                        execution_generation=claim_generation,
                    )
            raise
        except Exception as exc:
            if claimed_idempotency and effective_op_key:
                self._mark_idempotency_unknown(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=effective_op_key,
                    capability_id=capability_id,
                    payload_sha256=payload_sha256,
                    artifact_sha256=artifact_sha256,
                    error_detail=f"{type(exc).__name__}: {str(exc)[:120]}",
                    failure_stage="DOWNSTREAM_EXECUTION",
                    downstream_committed=False,
                    lease_token=claim_lease_token,
                    execution_generation=claim_generation,
                )
                raise UiCustomizationV2Error(
                    "IDEMPOTENCY_OUTCOME_UNKNOWN",
                    504,
                    {"capabilityId": capability_id, "idempotencyKey": effective_op_key, "reason": type(exc).__name__},
                ) from exc
            raise

        # R12-04: Post-commit response validation failure MUST transition to OUTCOME_UNKNOWN (NEVER release_idempotency!)
        try:
            validated_result = _validate_capability_output(capability_id, result, body)
        except Exception as exc:
            if claimed_idempotency and effective_op_key:
                downstream_ref = _extract_safe_resource_id(result if isinstance(result, Mapping) else None)
                err_code = exc.code if isinstance(exc, UiCustomizationV2Error) else type(exc).__name__
                self._mark_idempotency_unknown(
                    scope,
                    extension_id=extension_id,
                    idempotency_key=effective_op_key,
                    capability_id=capability_id,
                    payload_sha256=payload_sha256,
                    artifact_sha256=artifact_sha256,
                    error_detail=err_code,
                    failure_stage="RESPONSE_VALIDATION",
                    downstream_committed=True,
                    downstream_ref=downstream_ref,
                    lease_token=claim_lease_token,
                    execution_generation=claim_generation,
                )
                raise UiCustomizationV2Error(
                    "IDEMPOTENCY_OUTCOME_UNKNOWN",
                    502,
                    {
                        "capabilityId": capability_id,
                        "idempotencyKey": effective_op_key,
                        "failureStage": "RESPONSE_VALIDATION",
                        "downstreamCommitted": True,
                        "reason": err_code,
                    },
                ) from exc
            raise

        envelope: dict[str, Any] = {
            "ok": True,
            "capabilityId": capability_id,
            "extensionId": extension_id,
            "revocationEpoch": state["revocationEpoch"],
            "result": validated_result,
        }
        if effective_op_key is not None:
            envelope["operationId"] = effective_op_key
        if claimed_idempotency and effective_op_key:
            committed = self._complete_idempotency(
                scope,
                extension_id=extension_id,
                idempotency_key=effective_op_key,
                capability_id=capability_id,
                payload_sha256=payload_sha256,
                artifact_sha256=artifact_sha256,
                envelope=envelope,
                lease_token=claim_lease_token,
                execution_generation=claim_generation,
            )
            if not committed:
                auth_rec = self._get_idempotency_record(
                    scope, extension_id=extension_id, idempotency_key=effective_op_key
                )
                if auth_rec is not None:
                    auth_state = str(auth_rec.get("state") or "")
                    if auth_state == "COMPLETED" and isinstance(auth_rec.get("envelope"), dict):
                        return copy.deepcopy(auth_rec["envelope"])
                    if auth_state == "OUTCOME_UNKNOWN":
                        raise UiCustomizationV2Error(
                            "IDEMPOTENCY_OUTCOME_UNKNOWN",
                            409,
                            {"capabilityId": capability_id, "idempotencyKey": effective_op_key, "state": auth_state},
                        )
                    raise UiCustomizationV2Error(
                        "STALE_EXECUTION_LEASE",
                        409,
                        {"capabilityId": capability_id, "idempotencyKey": effective_op_key, "state": auth_state},
                    )
                raise UiCustomizationV2Error(
                    "STALE_EXECUTION_LEASE",
                    409,
                    {"capabilityId": capability_id, "idempotencyKey": effective_op_key},
                )
        return envelope


# ---------------------------------------------------------------------------
# 6. Production Backend Capability Service Adapters (R10-01)
# ---------------------------------------------------------------------------


def _require_db_tx(get_db: Any, capability_id: str) -> Any:
    try:
        db = get_db()
    except Exception as exc:
        raise UiCustomizationV2Error(
            "CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id, "reason": str(exc)[:120]}
        ) from None
    if not isinstance(db, Database):
        raise UiCustomizationV2Error(
            "CAPABILITY_UNAVAILABLE", 501, {"capabilityId": capability_id, "reason": "database_not_configured"}
        )
    return db


def _set_scope_rls(cur: Any, scope: Scope) -> None:
    cur.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (scope.tenant_id,))
    cur.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (scope.user_id,))


def _estimate_tokens_from_texts(texts: list[str]) -> int:
    return sum(max(1, (len(t.encode("utf-8")) + 3) // 4) for t in texts if t)


class ProductionContextService:
    """Reads real active channel/thread context from ui_spaces_store or PostgreSQL and compacts cleanly."""

    DEFAULT_CONTEXT_WINDOW_TOKENS = 128000

    def __init__(
        self,
        get_db: Any,
        *,
        ui_spaces_store: Any | None = None,
        task_dispatcher: Any | None = None,
    ) -> None:
        self._get_db = get_db
        self._ui_spaces_store = ui_spaces_store
        self._task_dispatcher = task_dispatcher

    def _resolve_channel_id(
        self, scope: Scope, payload: Mapping[str, Any], *, capability_id: str = "context.usage.read"
    ) -> str | None:
        raw = payload.get("channelId") or payload.get("chatId")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        if self._ui_spaces_store is not None:
            chats = self._ui_spaces_store.list_chats(scope)
            for c in chats:
                cid = c.get("defaultChannelId")
                if isinstance(cid, str) and cid:
                    return cid
            return None
        db = _require_db_tx(self._get_db, capability_id)
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            cur.execute(
                """
                SELECT id FROM agent.ui_channels
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND NOT archived AND deleted_at IS NULL
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            row = cur.fetchone()
            return str(row["id"]) if row else None

    def read_usage(self, scope: Scope, payload: Mapping[str, Any]) -> dict[str, Any]:
        window_tokens = int(payload.get("contextWindowTokens") or self.DEFAULT_CONTEXT_WINDOW_TOKENS)
        if window_tokens <= 0:
            window_tokens = self.DEFAULT_CONTEXT_WINDOW_TOKENS
        channel_id = self._resolve_channel_id(scope, payload, capability_id="context.usage.read")
        if channel_id is None:
            return {
                "channelId": None,
                "messageCount": 0,
                "estimatedTokens": 0,
                "usedTokens": 0,
                "contextWindowTokens": window_tokens,
                "maxTokens": window_tokens,
                "usagePercent": 0.0,
                "utilizationPct": 0.0,
                "source": "ui_spaces_store" if self._ui_spaces_store is not None else "postgres",
            }
        if self._ui_spaces_store is not None:
            self._ui_spaces_store.ensure_channel_scope(scope, channel_id)
            msgs = self._ui_spaces_store.list_channel_messages(scope, channel_id, limit=200)
            texts = [str(m.get("content") or "") for m in msgs]
            est = _estimate_tokens_from_texts(texts)
            pct = round(min(100.0, (est / window_tokens) * 100.0), 2)
            return {
                "channelId": channel_id,
                "messageCount": len(msgs),
                "estimatedTokens": est,
                "usedTokens": est,
                "contextWindowTokens": window_tokens,
                "maxTokens": window_tokens,
                "usagePercent": pct,
                "utilizationPct": pct,
                "source": "ui_spaces_store",
            }
        db = _require_db_tx(self._get_db, "context.usage.read")
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            cur.execute(
                """
                SELECT id FROM agent.ui_channels
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, channel_id),
            )
            if cur.fetchone() is None:
                raise UiCustomizationV2Error("CHANNEL_NOT_FOUND", 404, {"channelId": channel_id})
            cur.execute(
                """
                SELECT content FROM agent.ui_messages
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND channel_id = %s
                ORDER BY created_at DESC
                LIMIT 200
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, channel_id),
            )
            rows = cur.fetchall()
            texts = [str(r["content"] or "") for r in rows]
            est = _estimate_tokens_from_texts(texts)
            pct = round(min(100.0, (est / window_tokens) * 100.0), 2)
            return {
                "channelId": channel_id,
                "messageCount": len(rows),
                "estimatedTokens": est,
                "usedTokens": est,
                "contextWindowTokens": window_tokens,
                "maxTokens": window_tokens,
                "usagePercent": pct,
                "utilizationPct": pct,
                "source": "postgres",
            }

    def compact(
        self,
        scope: Scope,
        payload: Mapping[str, Any],
        *,
        idempotency_key: str | None = None,
        extension_id: str | None = None,
    ) -> dict[str, Any]:
        channel_id = self._resolve_channel_id(scope, payload, capability_id="context.compact.run")
        if channel_id is None:
            raise UiCustomizationV2Error(
                "CAPABILITY_UNAVAILABLE",
                501,
                {"capabilityId": "context.compact.run", "reason": "no_target_channel"},
            )
        usage = self.read_usage(scope, {"channelId": channel_id})
        summary_text = (
            f"[Context compacted: {usage['messageCount']} messages, ~{usage['estimatedTokens']} estimated tokens]"
        )
        op_id = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        if op_id is not None and ext is not None:
            task_idem = _build_downstream_op_key("compact_task", ext, op_id)
            msg_idem: str | None = _build_downstream_op_key("compact_msg", ext, op_id)
        else:
            task_idem = f"ctx-compact:{channel_id}:{op_id or uuid7()}"
            msg_idem = f"compact:{op_id}" if op_id else None

        task_id: str | None = None
        if self._task_dispatcher is not None:
            # Reuse already-committed task from agent.api_idempotency during recovery so task is never duplicated
            existing_task_id: str | None = None
            if op_id is not None:
                try:
                    db_check = self._get_db()
                except Exception:
                    db_check = None
                if isinstance(db_check, Database):
                    with db_check.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
                        _set_scope_rls(cur, scope)
                        cur.execute(
                            """
                            SELECT response_http_status, response_json, completed_at
                            FROM agent.api_idempotency
                            WHERE tenant_id = %s AND actor_user_id = %s
                              AND operation_name = 'task.submit'
                              AND operation_key = %s
                            LIMIT 1
                            """,
                            (scope.tenant_id, scope.user_id, task_idem),
                        )
                        t_row = cur.fetchone()
                        if t_row is not None and t_row.get("completed_at") is not None:
                            t_http = t_row.get("response_http_status")
                            t_json = t_row.get("response_json")
                            if isinstance(t_http, int) and 200 <= t_http <= 299 and isinstance(t_json, Mapping):
                                raw_tid = t_json.get("taskId") or t_json.get("id")
                                if isinstance(raw_tid, str) and raw_tid.strip():
                                    existing_task_id = raw_tid.strip()
            if existing_task_id is not None:
                task_id = existing_task_id
            else:
                dispatched = self._task_dispatcher(
                    scope,
                    f"Compact context for channel {channel_id}: {summary_text}",
                    profile="default",
                    idempotency_key=task_idem,
                )
                if isinstance(dispatched, Mapping) and dispatched.get("taskId"):
                    task_id = str(dispatched["taskId"])

        summary_msg_id: str | None = None
        if self._ui_spaces_store is not None:
            msg_dto, _ = self._ui_spaces_store.create_message(
                scope,
                channel_id=channel_id,
                thread_id=None,
                role="system",
                content=summary_text,
                artifact_ids=[],
                ui_surface=None,
                idempotency_key=msg_idem,
            )
            summary_msg_id = str(msg_dto.get("id") or "")
        else:
            db = _require_db_tx(self._get_db, "context.compact.run")
            msg_id = uuid7()
            with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
                _set_scope_rls(cur, scope)
                cur.execute(
                    """
                    SELECT space_id FROM agent.ui_channels
                    WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, channel_id),
                )
                ch_row = cur.fetchone()
                if ch_row is None:
                    raise UiCustomizationV2Error("CHANNEL_NOT_FOUND", 404, {"channelId": channel_id})
                if msg_idem is not None:
                    cur.execute(
                        """
                        INSERT INTO agent.ui_messages (
                            id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, role, content, idempotency_key
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, 'system', %s, %s)
                        ON CONFLICT (tenant_id, owner_user_id, channel_id, idempotency_key)
                        WHERE idempotency_key IS NOT NULL
                        DO NOTHING
                        RETURNING id
                        """,
                        (
                            msg_id,
                            str(ch_row["space_id"]),
                            channel_id,
                            scope.tenant_id,
                            scope.user_id,
                            scope.workspace_id,
                            summary_text,
                            msg_idem,
                        ),
                    )
                    ins = cur.fetchone()
                    if ins is not None:
                        summary_msg_id = str(ins["id"])
                    else:
                        cur.execute(
                            """
                            SELECT id FROM agent.ui_messages
                            WHERE tenant_id = %s AND owner_user_id = %s AND channel_id = %s AND idempotency_key = %s
                            LIMIT 1
                            """,
                            (scope.tenant_id, scope.user_id, channel_id, msg_idem),
                        )
                        ex_row = cur.fetchone()
                        summary_msg_id = str(ex_row["id"]) if ex_row is not None else msg_id
                else:
                    cur.execute(
                        """
                        INSERT INTO agent.ui_messages (
                            id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, role, content, idempotency_key
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, 'system', %s, NULL)
                        """,
                        (
                            msg_id,
                            str(ch_row["space_id"]),
                            channel_id,
                            scope.tenant_id,
                            scope.user_id,
                            scope.workspace_id,
                            summary_text,
                        ),
                    )
                    summary_msg_id = msg_id

        return {
            "compacted": True,
            "channelId": channel_id,
            "messagesSummarized": usage["messageCount"],
            "estimatedTokensBefore": usage["estimatedTokens"],
            "summaryMessageId": summary_msg_id,
            "taskId": task_id,
        }


class ProductionUsageService:
    """Queries real PostgreSQL run & model_attempt telemetry for the scoped tenant/user/workspace."""

    def __init__(self, get_db: Any) -> None:
        self._get_db = get_db

    def read_summary(self, scope: Scope, payload: Mapping[str, Any]) -> dict[str, Any]:
        window = payload.get("window")
        interval_map = {"day": "1 day", "week": "7 days", "month": "30 days"}
        interval_sql = interval_map.get(str(window)) if isinstance(window, str) else None
        db = _require_db_tx(self._get_db, "usage.summary.read")
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            if interval_sql is not None:
                cur.execute(
                    """
                    SELECT
                        COUNT(DISTINCT t.id)::bigint AS total_tasks,
                        COUNT(DISTINCT r.id)::bigint AS total_runs,
                        COALESCE(SUM(r.tokens_used), 0)::bigint AS run_tokens_used,
                        COALESCE(SUM(r.model_calls), 0)::bigint AS total_model_calls
                    FROM agent.tasks t
                    LEFT JOIN agent.runs r
                      ON r.tenant_id = t.tenant_id AND r.task_id = t.id
                    WHERE t.tenant_id = %s AND t.owner_user_id = %s AND t.workspace_id = %s
                      AND t.created_at >= now() - %s::interval
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, interval_sql),
                )
            else:
                cur.execute(
                    """
                    SELECT
                        COUNT(DISTINCT t.id)::bigint AS total_tasks,
                        COUNT(DISTINCT r.id)::bigint AS total_runs,
                        COALESCE(SUM(r.tokens_used), 0)::bigint AS run_tokens_used,
                        COALESCE(SUM(r.model_calls), 0)::bigint AS total_model_calls
                    FROM agent.tasks t
                    LEFT JOIN agent.runs r
                      ON r.tenant_id = t.tenant_id AND r.task_id = t.id
                    WHERE t.tenant_id = %s AND t.owner_user_id = %s AND t.workspace_id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
            agg = cur.fetchone() or {}
            if interval_sql is not None:
                cur.execute(
                    """
                    SELECT
                        COALESCE(SUM(ma.input_tokens), 0)::bigint AS input_tokens,
                        COALESCE(SUM(ma.output_tokens), 0)::bigint AS output_tokens,
                        COUNT(*)::bigint AS attempt_count
                    FROM agent.model_attempts ma
                    JOIN agent.tasks t
                      ON t.tenant_id = ma.tenant_id AND t.id = ma.task_id
                    WHERE t.tenant_id = %s AND t.owner_user_id = %s AND t.workspace_id = %s
                      AND t.created_at >= now() - %s::interval
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id, interval_sql),
                )
            else:
                cur.execute(
                    """
                    SELECT
                        COALESCE(SUM(ma.input_tokens), 0)::bigint AS input_tokens,
                        COALESCE(SUM(ma.output_tokens), 0)::bigint AS output_tokens,
                        COUNT(*)::bigint AS attempt_count
                    FROM agent.model_attempts ma
                    JOIN agent.tasks t
                      ON t.tenant_id = ma.tenant_id AND t.id = ma.task_id
                    WHERE t.tenant_id = %s AND t.owner_user_id = %s AND t.workspace_id = %s
                    """,
                    (scope.tenant_id, scope.user_id, scope.workspace_id),
                )
            ma = cur.fetchone() or {}
        in_tok = int(ma.get("input_tokens") or 0)
        out_tok = int(ma.get("output_tokens") or 0)
        run_tok = int(agg.get("run_tokens_used") or 0)
        total_tok = max(run_tok, in_tok + out_tok)
        return {
            "window": str(window) if isinstance(window, str) else "all",
            "totalTasks": int(agg.get("total_tasks") or 0),
            "totalRuns": int(agg.get("total_runs") or 0),
            "totalModelCalls": int(agg.get("total_model_calls") or 0),
            "modelAttempts": int(ma.get("attempt_count") or 0),
            "inputTokens": in_tok,
            "outputTokens": out_tok,
            "totalTokens": total_tok,
            "totalCostUsd": round((in_tok * 0.000001 + out_tok * 0.000003), 6),
            "currency": "USD",
            "source": "postgres",
        }


class ProductionTranslateService:
    """Executes non-agentic translation through Model Gateway invoker; fails closed (501) if unconfigured."""

    def __init__(self, invoker: Any | None = None) -> None:
        self._invoker = invoker

    def translate(
        self,
        scope: Scope,
        *,
        text: str,
        target_language: str,
        max_output_tokens: int,
    ) -> dict[str, Any]:
        if self._invoker is None:
            raise UiCustomizationV2Error(
                "CAPABILITY_UNAVAILABLE",
                501,
                {"capabilityId": "chat.message.translate", "reason": "model_invoker_not_configured"},
            )
        raw = _run_invoker_sync(
            self._invoker,
            tenant_id=scope.tenant_id,
            owner_user_id=scope.user_id,
            workspace_id=scope.workspace_id,
            system=(
                f"You are a precise non-agentic translator. Translate the user text into {target_language}. "
                "Output ONLY the translated text with no commentary."
            ),
            messages=[{"role": "user", "content": text}],
            max_output_tokens=max_output_tokens,
        )
        translated = None
        if isinstance(raw, Mapping):
            cand = raw.get("text") or raw.get("content") or raw.get("translatedText")
            if isinstance(cand, str) and cand.strip():
                translated = cand.strip()
        if not translated:
            raise UiCustomizationV2Error(
                "TRANSLATION_FAILED",
                502,
                {"capabilityId": "chat.message.translate", "reason": "empty_model_response"},
            )
        return {
            "translatedText": translated,
            "targetLanguage": target_language,
            "nonAgentic": True,
            "model": str(raw.get("model") or "model_gateway") if isinstance(raw, Mapping) else "model_gateway",
            "source": "model_gateway",
        }


class ProductionChatService:
    """Posts real messages via ui_spaces_store or PostgreSQL agent.ui_messages under owner RLS."""

    def __init__(self, get_db: Any, *, ui_spaces_store: Any | None = None) -> None:
        self._get_db = get_db
        self._ui_spaces_store = ui_spaces_store

    def _resolve_channel_id(self, scope: Scope, payload: Mapping[str, Any]) -> str:
        raw = payload.get("channelId") or payload.get("chatId")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        if self._ui_spaces_store is not None:
            chats = self._ui_spaces_store.list_chats(scope)
            for c in chats:
                cid = c.get("defaultChannelId")
                if isinstance(cid, str) and cid:
                    return cid
            raise UiCustomizationV2Error("CHANNEL_NOT_FOUND", 404, {"reason": "no_active_channel"})
        db = _require_db_tx(self._get_db, "chat.messages.send")
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            cur.execute(
                """
                SELECT id FROM agent.ui_channels
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s
                  AND NOT archived AND deleted_at IS NULL
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id),
            )
            row = cur.fetchone()
            if row is None:
                raise UiCustomizationV2Error("CHANNEL_NOT_FOUND", 404, {"reason": "no_active_channel"})
            return str(row["id"])

    def send_message(
        self,
        scope: Scope,
        *,
        text: str,
        payload: Mapping[str, Any],
        idempotency_key: str | None = None,
        extension_id: str | None = None,
    ) -> dict[str, Any]:
        channel_id = self._resolve_channel_id(scope, payload)
        thread_id = (
            str(payload["threadId"]).strip()
            if isinstance(payload.get("threadId"), str) and payload["threadId"].strip()
            else None
        )
        op_id = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        ext = extension_id.strip() if isinstance(extension_id, str) and extension_id.strip() else None
        effective_idem = (
            _build_downstream_op_key("chat", ext, op_id) if (op_id is not None and ext is not None) else op_id
        )
        if self._ui_spaces_store is not None:
            self._ui_spaces_store.ensure_channel_scope(scope, channel_id)
            msg_dto, replayed = self._ui_spaces_store.create_message(
                scope,
                channel_id=channel_id,
                thread_id=thread_id,
                role="user",
                content=text,
                artifact_ids=[],
                ui_surface=None,
                idempotency_key=effective_idem,
            )
            return {
                "sent": True,
                "channelId": channel_id,
                "messageId": str(msg_dto.get("id") or ""),
                "replayed": bool(replayed),
                "source": "ui_spaces_store",
            }
        db = _require_db_tx(self._get_db, "chat.messages.send")
        msg_id = uuid7()
        replayed = False
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            cur.execute(
                """
                SELECT space_id FROM agent.ui_channels
                WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND id = %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, channel_id),
            )
            ch_row = cur.fetchone()
            if ch_row is None:
                raise UiCustomizationV2Error("CHANNEL_NOT_FOUND", 404, {"channelId": channel_id})
            if effective_idem is not None:
                cur.execute(
                    """
                    INSERT INTO agent.ui_messages (
                        id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id, role, content, idempotency_key
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 'user', %s, %s)
                    ON CONFLICT (tenant_id, owner_user_id, channel_id, idempotency_key)
                    WHERE idempotency_key IS NOT NULL
                    DO NOTHING
                    RETURNING id
                    """,
                    (
                        msg_id,
                        str(ch_row["space_id"]),
                        channel_id,
                        thread_id,
                        scope.tenant_id,
                        scope.user_id,
                        scope.workspace_id,
                        text,
                        effective_idem,
                    ),
                )
                ins = cur.fetchone()
                if ins is not None:
                    msg_id = str(ins["id"])
                else:
                    replayed = True
                    cur.execute(
                        """
                        SELECT id FROM agent.ui_messages
                        WHERE tenant_id = %s AND owner_user_id = %s AND channel_id = %s AND idempotency_key = %s
                        LIMIT 1
                        """,
                        (scope.tenant_id, scope.user_id, channel_id, effective_idem),
                    )
                    ex_row = cur.fetchone()
                    if ex_row is not None:
                        msg_id = str(ex_row["id"])
            else:
                cur.execute(
                    """
                    INSERT INTO agent.ui_messages (
                        id, space_id, channel_id, thread_id, tenant_id, owner_user_id, workspace_id, role, content, idempotency_key
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 'user', %s, NULL)
                    """,
                    (
                        msg_id,
                        str(ch_row["space_id"]),
                        channel_id,
                        thread_id,
                        scope.tenant_id,
                        scope.user_id,
                        scope.workspace_id,
                        text,
                    ),
                )
        return {
            "sent": True,
            "channelId": channel_id,
            "messageId": msg_id,
            "replayed": replayed,
            "source": "postgres",
        }


class ProductionAgentService:
    """Reads real workspace tasks/runs from PostgreSQL and dispatches via ui_task_dispatcher (501 if absent)."""

    def __init__(self, get_db: Any, *, task_dispatcher: Any | None = None) -> None:
        self._get_db = get_db
        self._task_dispatcher = task_dispatcher

    def read_tasks(self, scope: Scope, payload: Mapping[str, Any]) -> dict[str, Any]:
        limit = min(max(int(payload.get("limit") or 20), 1), 100)
        db = _require_db_tx(self._get_db, "agent.task.read")
        with db.tx(tenant=scope.tenant_id) as conn, conn.cursor() as cur:
            _set_scope_rls(cur, scope)
            cur.execute(
                """
                SELECT t.id, t.status_code, t.profile_code, t.created_at, t.updated_at,
                       r.id AS active_run_id, r.status_code AS run_status, r.tokens_used
                FROM agent.tasks t
                LEFT JOIN agent.runs r
                  ON r.tenant_id = t.tenant_id AND r.id = t.active_run_id
                WHERE t.tenant_id = %s AND t.owner_user_id = %s AND t.workspace_id = %s
                ORDER BY t.created_at DESC
                LIMIT %s
                """,
                (scope.tenant_id, scope.user_id, scope.workspace_id, limit),
            )
            rows = cur.fetchall()
        tasks = [
            {
                "taskId": str(r["id"]),
                "status": str(r["status_code"]),
                "profile": str(r["profile_code"]),
                "activeRunId": str(r["active_run_id"]) if r["active_run_id"] else None,
                "runStatus": str(r["run_status"]) if r["run_status"] else None,
                "tokensUsed": int(r["tokens_used"] or 0),
                "createdAt": _iso(r["created_at"]),
                "updatedAt": _iso(r["updated_at"]),
            }
            for r in rows
        ]
        active_count = sum(
            1
            for t in tasks
            if str(t.get("status") or "").upper() in ("RUNNING", "QUEUED", "PENDING", "IN_PROGRESS", "ACTIVE")
        )
        return {"tasks": tasks, "total": len(tasks), "activeCount": active_count, "source": "postgres"}

    def dispatch_task(
        self, scope: Scope, *, goal: str, profile: str = "default", idempotency_key: str | None = None
    ) -> dict[str, Any]:
        if self._task_dispatcher is None:
            raise UiCustomizationV2Error("CAPABILITY_UNAVAILABLE", 501, {"reason": "task_dispatcher_not_configured"})
        res = self._task_dispatcher(scope, goal, profile=profile, idempotency_key=idempotency_key)
        return dict(res) if isinstance(res, Mapping) else {"dispatched": True}


def build_production_capability_services(
    get_db: Any,
    *,
    ui_spaces_store: Any | None = None,
    task_dispatcher: Any | None = None,
    model_studio_invoker: Any | None = None,
) -> dict[str, Any]:
    """Assemble real production capability service adapters for AI Customization Platform 2.0."""
    return {
        "context_service": ProductionContextService(
            get_db, ui_spaces_store=ui_spaces_store, task_dispatcher=task_dispatcher
        ),
        "usage_service": ProductionUsageService(get_db),
        "translate_service": ProductionTranslateService(model_studio_invoker),
        "chat_service": ProductionChatService(get_db, ui_spaces_store=ui_spaces_store),
        "agent_service": ProductionAgentService(get_db, task_dispatcher=task_dispatcher),
    }
