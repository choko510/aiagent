"""Backend-driven AI provider schema registry and submission validator (Spec Sections 6.1, 6.2, 6.7)."""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Mapping
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_SCHEMA_REVISION = 1

VALID_FIELD_TYPES: frozenset[str] = frozenset({"text", "secret", "url", "integer", "select", "boolean", "model_select"})
VALID_ACTIONS: frozenset[str] = frozenset({"verify", "discover_models", "save", "codex_windows_import", "oauth_start"})
VALID_ROUTE_KINDS: frozenset[str] = frozenset(
    {"native", "litellm", "openai_compatible", "official_cli", "official_oauth"}
)

_FORBIDDEN_HTML_OR_SCRIPT_RE = re.compile(
    r"(?:<\s*/?\s*(?:script|iframe|object|embed|svg|img|style|link|meta|form|input|button|a)\b"
    r"|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|on[a-z]+\s*=)",
    re.IGNORECASE,
)

_FORBIDDEN_SDK_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "api_base",
        "apiBase",
        "custom_llm_provider",
        "customLlmProvider",
        "litellm_params",
        "litellmParams",
        "drop_params",
        "dropParams",
        "extra_headers",
        "extraHeaders",
        "num_retries",
        "max_retries",
        "routeKind",
        "route_kind",
    }
)


class ProviderSchemaError(ValueError):
    """Raised when a provider schema definition violates schema safety invariants."""


class SchemaRevisionMismatchError(Exception):
    """Raised when a client submits against a stale provider schema revision."""

    def __init__(
        self,
        *,
        submitted_revision: int,
        current_revision: int,
        latest_schema: dict[str, Any],
    ) -> None:
        super().__init__(f"schema revision mismatch: submitted {submitted_revision}, current {current_revision}")
        self.code = "SCHEMA_REVISION_MISMATCH"
        self.submitted_revision = submitted_revision
        self.current_revision = current_revision
        self.latest_schema = latest_schema


class SubmissionValidationError(ValueError):
    """Raised when a connection submission fails schema validation."""

    def __init__(self, code: str, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.field = field
        self.message = message


def _check_safe_text(value: Any, *, context: str) -> None:
    if not isinstance(value, str):
        return
    if _FORBIDDEN_HTML_OR_SCRIPT_RE.search(value):
        raise ProviderSchemaError(f"forbidden HTML/script/executable payload in {context}")


def _validate_default_type(field_def: dict[str, Any]) -> None:
    if "default" not in field_def or field_def["default"] is None:
        return
    ftype = field_def["type"]
    fid = field_def["id"]
    default = field_def["default"]
    if ftype == "secret":
        raise ProviderSchemaError(f"secret field {fid!r} must not define a default value")
    if ftype == "boolean":
        if not isinstance(default, bool):
            raise ProviderSchemaError(f"boolean field {fid!r} default must be bool")
    elif ftype == "integer":
        if isinstance(default, bool) or not isinstance(default, int):
            raise ProviderSchemaError(f"integer field {fid!r} default must be int")
    elif ftype == "select":
        options = field_def.get("options") or []
        valid_values = {opt["value"] if isinstance(opt, dict) else opt for opt in options}
        if default not in valid_values:
            raise ProviderSchemaError(f"select field {fid!r} default {default!r} is not in options")
    elif ftype in ("text", "url", "model_select"):
        if not isinstance(default, str):
            raise ProviderSchemaError(f"{ftype} field {fid!r} default must be str")
        _check_safe_text(default, context=f"field {fid!r} default")


def validate_provider_schema(defn: dict[str, Any]) -> None:
    """Validate a provider schema definition against all safety and structural invariants."""
    if not isinstance(defn, dict):
        raise ProviderSchemaError("provider definition must be a dict")
    pid = defn.get("id")
    if not isinstance(pid, str) or not pid.strip():
        raise ProviderSchemaError("provider definition requires non-empty string 'id'")
    display_name = defn.get("displayName")
    if not isinstance(display_name, str) or not display_name.strip():
        raise ProviderSchemaError(f"provider {pid!r} requires non-empty string 'displayName'")
    route_kind = defn.get("routeKind")
    if route_kind not in VALID_ROUTE_KINDS:
        raise ProviderSchemaError(f"provider {pid!r} has invalid routeKind {route_kind!r}")

    for text_key in ("displayName", "description", "networkNote", "capabilitySummary", "category"):
        if text_key in defn:
            _check_safe_text(defn[text_key], context=f"provider {pid!r}.{text_key}")

    actions = defn.get("actions")
    if not isinstance(actions, list) or not actions:
        raise ProviderSchemaError(f"provider {pid!r} must declare a non-empty actions list")
    for action in actions:
        if not isinstance(action, str) or action not in VALID_ACTIONS:
            raise ProviderSchemaError(f"provider {pid!r} has unsupported action {action!r}")

    fields = defn.get("fields")
    if not isinstance(fields, list):
        raise ProviderSchemaError(f"provider {pid!r} must declare a fields list")

    field_ids: set[str] = set()
    field_map: dict[str, dict[str, Any]] = {}
    for f in fields:
        if not isinstance(f, dict):
            raise ProviderSchemaError(f"provider {pid!r} field must be a dict")
        fid = f.get("id")
        if not isinstance(fid, str) or not fid.strip():
            raise ProviderSchemaError(f"provider {pid!r} field missing valid 'id'")
        if fid in field_ids:
            raise ProviderSchemaError(f"provider {pid!r} has duplicate field id {fid!r}")
        ftype = f.get("type")
        if ftype not in VALID_FIELD_TYPES:
            raise ProviderSchemaError(f"provider {pid!r} field {fid!r} has unsupported type {ftype!r}")
        if ftype == "secret" and "default" in f and f["default"] is not None:
            raise ProviderSchemaError(f"provider {pid!r} secret field {fid!r} must not have a default")
        for text_key in ("label", "helpText", "placeholder"):
            if text_key in f:
                _check_safe_text(f[text_key], context=f"provider {pid!r} field {fid!r}.{text_key}")
        if ftype == "select":
            options = f.get("options")
            if not isinstance(options, list) or not options:
                raise ProviderSchemaError(f"provider {pid!r} select field {fid!r} requires non-empty options")
            for opt in options:
                if isinstance(opt, dict):
                    _check_safe_text(opt.get("label"), context=f"provider {pid!r} field {fid!r} option label")
                    _check_safe_text(opt.get("value"), context=f"provider {pid!r} field {fid!r} option value")
                elif isinstance(opt, str):
                    _check_safe_text(opt, context=f"provider {pid!r} field {fid!r} option")
                else:
                    raise ProviderSchemaError(f"provider {pid!r} field {fid!r} option must be str or dict")
        _validate_default_type(f)
        field_ids.add(fid)
        field_map[fid] = f

    # Validate visibleWhen references and detect cycles.
    deps: dict[str, str] = {}
    for fid, f in field_map.items():
        vw = f.get("visibleWhen")
        if vw is None:
            continue
        if not isinstance(vw, dict) or not isinstance(vw.get("field"), str) or "equals" not in vw:
            raise ProviderSchemaError(
                f"provider {pid!r} field {fid!r} visibleWhen must be {{'field': str, 'equals': value}}"
            )
        target = vw["field"]
        if target not in field_ids:
            raise ProviderSchemaError(
                f"provider {pid!r} field {fid!r} visibleWhen references undefined field {target!r}"
            )
        deps[fid] = target

    for start in deps:
        visited: set[str] = set()
        curr: str | None = start
        while curr is not None:
            if curr in visited:
                raise ProviderSchemaError(f"provider {pid!r} has cyclic visibleWhen reference involving {curr!r}")
            visited.add(curr)
            curr = deps.get(curr)


def _api_key_field(*, required: bool = True, label: str = "API Key") -> dict[str, Any]:
    return {
        "id": "apiKey",
        "type": "secret",
        "label": label,
        "required": required,
        "maxLength": 512,
    }


def _model_select_field(default_model: str | None = None, *, required: bool = False) -> dict[str, Any]:
    f: dict[str, Any] = {
        "id": "defaultModel",
        "type": "model_select",
        "label": "Default Model",
        "required": required,
        "maxLength": 256,
    }
    if default_model is not None:
        f["default"] = default_model
    return f


def _display_name_field() -> dict[str, Any]:
    return {
        "id": "displayName",
        "type": "text",
        "label": "Connection Name",
        "required": False,
        "maxLength": 120,
    }


def build_builtin_providers(env: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """Build built-in v0.4 provider definitions respecting feature flags."""
    environ = env if env is not None else os.environ
    claude_code_enabled = (environ.get("AIAGENT_ENABLE_CLAUDE_CODE_CLI") or "").strip() == "1"
    siwc_enabled = (environ.get("AIAGENT_ENABLE_SIWC_OAUTH") or "").strip() == "1"

    providers: list[dict[str, Any]] = [
        # --- Native direct providers (fixed official hosts) ---
        {
            "id": "openai",
            "displayName": "OpenAI",
            "category": "native",
            "routeKind": "native",
            "fixedHost": "https://api.openai.com/v1",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field("gpt-4o")],
        },
        {
            "id": "anthropic",
            "displayName": "Anthropic",
            "category": "native",
            "routeKind": "native",
            "fixedHost": "https://api.anthropic.com",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                _api_key_field(required=True),
                _model_select_field("claude-sonnet-4-5"),
            ],
        },
        {
            "id": "gemini",
            "displayName": "Google Gemini",
            "category": "native",
            "routeKind": "native",
            "fixedHost": "https://generativelanguage.googleapis.com",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field("gemini-2.5-pro")],
        },
        # --- LiteLLM SDK verified initial 3 ---
        {
            "id": "deepseek",
            "displayName": "DeepSeek",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "deepseek/",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field("deepseek-chat")],
        },
        {
            "id": "groq",
            "displayName": "Groq",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "groq/",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                _api_key_field(required=True),
                _model_select_field("llama-3.3-70b-versatile"),
            ],
        },
        {
            "id": "mistral",
            "displayName": "Mistral AI",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "mistral/",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                _api_key_field(required=True),
                _model_select_field("mistral-large-latest"),
            ],
        },
        # --- LiteLLM SDK extensible unverified (display list vs execution eligibility separation) ---
        {
            "id": "xai",
            "displayName": "xAI (Grok)",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "xai/",
            "verified": False,
            "enabledForExecution": False,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field()],
        },
        {
            "id": "openrouter",
            "displayName": "OpenRouter",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "openrouter/",
            "verified": False,
            "enabledForExecution": False,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field()],
        },
        {
            "id": "cohere",
            "displayName": "Cohere",
            "category": "litellm",
            "routeKind": "litellm",
            "modelPrefix": "cohere/",
            "verified": False,
            "enabledForExecution": False,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [_display_name_field(), _api_key_field(required=True), _model_select_field()],
        },
        # --- Custom OpenAI-compatible ---
        {
            "id": "openai_compatible",
            "displayName": "OpenAI-Compatible Endpoint",
            "category": "custom",
            "routeKind": "openai_compatible",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "baseUrl",
                    "type": "url",
                    "label": "Base URL",
                    "required": True,
                    "maxLength": 1024,
                    "placeholder": "https://api.example.com/v1",
                },
                {
                    "id": "modelId",
                    "type": "text",
                    "label": "Model ID",
                    "required": True,
                    "maxLength": 256,
                },
                {
                    "id": "authMode",
                    "type": "select",
                    "label": "Authentication Mode",
                    "required": True,
                    "default": "api_key",
                    "options": [
                        {"value": "api_key", "label": "API Key"},
                        {"value": "none", "label": "No Authentication"},
                    ],
                },
                {
                    "id": "apiKey",
                    "type": "secret",
                    "label": "API Key",
                    "required": False,
                    "requiredWhenVisible": True,
                    "maxLength": 512,
                    "visibleWhen": {"field": "authMode", "equals": "api_key"},
                },
            ],
        },
        # --- Local AI presets ---
        {
            "id": "ollama",
            "displayName": "Ollama (Local)",
            "category": "local",
            "routeKind": "openai_compatible",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": True,
            "networkNote": "Requires explicit local allowlist entry matching host and port; plaintext HTTP allowed only without API key.",
            "capabilitySummary": "Capabilities are marked unverified until probed via /v1/models.",
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "baseUrl",
                    "type": "url",
                    "label": "Ollama Base URL",
                    "required": True,
                    "default": "http://127.0.0.1:11434/v1",
                    "maxLength": 1024,
                },
                {
                    "id": "modelId",
                    "type": "model_select",
                    "label": "Model ID",
                    "required": True,
                    "maxLength": 256,
                },
                {
                    "id": "authMode",
                    "type": "select",
                    "label": "Authentication Mode",
                    "required": True,
                    "default": "none",
                    "options": [
                        {"value": "none", "label": "No Authentication"},
                        {"value": "api_key", "label": "API Key"},
                    ],
                },
                {
                    "id": "apiKey",
                    "type": "secret",
                    "label": "API Key",
                    "required": False,
                    "requiredWhenVisible": True,
                    "maxLength": 512,
                    "visibleWhen": {"field": "authMode", "equals": "api_key"},
                },
            ],
        },
        {
            "id": "lm_studio",
            "displayName": "LM Studio (Local)",
            "category": "local",
            "routeKind": "openai_compatible",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": True,
            "networkNote": "Requires explicit local allowlist entry matching host and port; plaintext HTTP allowed only without API key.",
            "capabilitySummary": "Capabilities are marked unverified until probed via /v1/models.",
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "baseUrl",
                    "type": "url",
                    "label": "LM Studio Base URL",
                    "required": True,
                    "default": "http://127.0.0.1:1234/v1",
                    "maxLength": 1024,
                },
                {
                    "id": "modelId",
                    "type": "model_select",
                    "label": "Model ID",
                    "required": True,
                    "maxLength": 256,
                },
                {
                    "id": "authMode",
                    "type": "select",
                    "label": "Authentication Mode",
                    "required": True,
                    "default": "none",
                    "options": [
                        {"value": "none", "label": "No Authentication"},
                        {"value": "api_key", "label": "API Key"},
                    ],
                },
                {
                    "id": "apiKey",
                    "type": "secret",
                    "label": "API Key",
                    "required": False,
                    "requiredWhenVisible": True,
                    "maxLength": 512,
                    "visibleWhen": {"field": "authMode", "equals": "api_key"},
                },
            ],
        },
        {
            "id": "vllm",
            "displayName": "vLLM (Local)",
            "category": "local",
            "routeKind": "openai_compatible",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": True,
            "networkNote": "Requires explicit local allowlist entry matching host and port; plaintext HTTP allowed only without API key.",
            "capabilitySummary": "Capabilities are marked unverified until probed via /v1/models.",
            "actions": ["verify", "discover_models", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "baseUrl",
                    "type": "url",
                    "label": "vLLM Base URL",
                    "required": True,
                    "default": "http://127.0.0.1:8000/v1",
                    "maxLength": 1024,
                },
                {
                    "id": "modelId",
                    "type": "model_select",
                    "label": "Model ID",
                    "required": True,
                    "maxLength": 256,
                },
                {
                    "id": "authMode",
                    "type": "select",
                    "label": "Authentication Mode",
                    "required": True,
                    "default": "none",
                    "options": [
                        {"value": "none", "label": "No Authentication"},
                        {"value": "api_key", "label": "API Key"},
                    ],
                },
                {
                    "id": "apiKey",
                    "type": "secret",
                    "label": "API Key",
                    "required": False,
                    "requiredWhenVisible": True,
                    "maxLength": 512,
                    "visibleWhen": {"field": "authMode", "equals": "api_key"},
                },
            ],
        },
        # --- Subscriptions (official CLI / OAuth) ---
        {
            "id": "codex_cli",
            "displayName": "Codex CLI (ChatGPT Subscription)",
            "category": "subscription",
            "routeKind": "official_cli",
            "verified": True,
            "enabledForExecution": True,
            "isLocal": False,
            "platformRestrictions": ["windows"],
            "normalChatFallback": False,
            "dedicatedTaskDelegation": True,
            "actions": ["codex_windows_import", "verify", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "authJson",
                    "type": "secret",
                    "label": "Codex auth.json (ChatGPT login)",
                    "required": True,
                    "maxLength": 262144,
                },
                {
                    "id": "useForDedicatedTasks",
                    "type": "boolean",
                    "label": "Enable Dedicated Task Delegation",
                    "required": False,
                    "default": True,
                },
            ],
        },
        {
            "id": "claude_code_cli",
            "displayName": "Claude Code CLI",
            "category": "subscription",
            "routeKind": "official_cli",
            "verified": claude_code_enabled,
            "enabledForExecution": claude_code_enabled,
            "featureFlag": "AIAGENT_ENABLE_CLAUDE_CODE_CLI",
            "authMethod": "claude_setup_token",
            "isLocal": False,
            "normalChatFallback": False,
            "actions": ["verify", "save"],
            "fields": [
                _display_name_field(),
                {
                    "id": "setupToken",
                    "type": "secret",
                    "label": "Claude Setup Token (claude setup-token)",
                    "required": True,
                    "maxLength": 4096,
                },
            ],
        },
        {
            "id": "chatgpt_siwc",
            "displayName": "ChatGPT (Sign in with ChatGPT)",
            "category": "subscription",
            "routeKind": "official_oauth",
            "verified": siwc_enabled,
            "enabledForExecution": siwc_enabled,
            "featureFlag": "AIAGENT_ENABLE_SIWC_OAUTH",
            "authMethod": "siwc_responses_api",
            "isLocal": False,
            "actions": ["oauth_start", "verify", "save"],
            "fields": [
                _display_name_field(),
                _model_select_field(),
            ],
        },
    ]

    for defn in providers:
        validate_provider_schema(defn)
    return providers


class ProviderSchemaRegistry:
    """Backend-authoritative registry of AI provider schemas and submission validator."""

    def __init__(
        self,
        *,
        schema_revision: int = DEFAULT_SCHEMA_REVISION,
        extra_providers: list[dict[str, Any]] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._schema_revision = schema_revision
        self._env = dict(env) if env is not None else None
        self._providers: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []

        for defn in build_builtin_providers(self._env):
            self._register(defn)
        if extra_providers:
            for extra in extra_providers:
                validate_provider_schema(extra)
                self._register(extra)

    def _register(self, defn: dict[str, Any]) -> None:
        pid = str(defn["id"])
        if pid not in self._providers:
            self._order.append(pid)
        self._providers[pid] = copy.deepcopy(defn)

    @property
    def schema_revision(self) -> int:
        return self._schema_revision

    def get_provider(self, provider_id: str) -> dict[str, Any]:
        defn = self._providers.get(provider_id)
        if defn is None:
            raise SubmissionValidationError("UNKNOWN_PROVIDER", f"unknown provider {provider_id!r}")
        return copy.deepcopy(defn)

    def get_providers_payload(
        self,
        schema_revision: int | None = None,
        extra_providers: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        rev = self._schema_revision if schema_revision is None else schema_revision
        providers_map = {pid: copy.deepcopy(self._providers[pid]) for pid in self._order}
        order = list(self._order)
        if extra_providers:
            for extra in extra_providers:
                validate_provider_schema(extra)
                pid = str(extra["id"])
                if pid not in providers_map:
                    order.append(pid)
                providers_map[pid] = copy.deepcopy(extra)
        return {
            "schemaVersion": SCHEMA_VERSION,
            "revision": rev,
            "providers": [providers_map[pid] for pid in order],
        }

    def validate_submission(
        self,
        provider_id: str,
        payload: dict[str, Any],
        *,
        submitted_revision: int,
        is_edit: bool = False,
    ) -> dict[str, Any]:
        if submitted_revision != self._schema_revision:
            raise SchemaRevisionMismatchError(
                submitted_revision=submitted_revision,
                current_revision=self._schema_revision,
                latest_schema=self.get_providers_payload(),
            )
        if not isinstance(payload, dict):
            raise SubmissionValidationError("INVALID_PAYLOAD", "submission payload must be an object")

        defn = self._providers.get(provider_id)
        if defn is None:
            raise SubmissionValidationError("UNKNOWN_PROVIDER", f"unknown provider {provider_id!r}")

        fields: list[dict[str, Any]] = defn["fields"]
        field_by_id: dict[str, dict[str, Any]] = {f["id"]: f for f in fields}

        # Reject unknown fields and any SDK override keys.
        for key in payload:
            if key in _FORBIDDEN_SDK_OVERRIDE_KEYS and key not in field_by_id:
                raise SubmissionValidationError(
                    "SDK_OVERRIDE_FORBIDDEN",
                    f"SDK override key {key!r} is not allowed",
                    field=key,
                )
            if key not in field_by_id:
                raise SubmissionValidationError(
                    "UNKNOWN_FIELD",
                    f"unknown field {key!r} for provider {provider_id!r}",
                    field=key,
                )

        # Resolve effective values for visibleWhen evaluation (defaults applied for non-secret fields).
        effective_for_eval: dict[str, Any] = {}
        for f in fields:
            fid = f["id"]
            if fid in payload and payload[fid] is not None:
                effective_for_eval[fid] = payload[fid]
            elif "default" in f and f["default"] is not None:
                effective_for_eval[fid] = f["default"]

        def _is_visible(f_def: dict[str, Any]) -> bool:
            vw = f_def.get("visibleWhen")
            if vw is None:
                return True
            ref_id = vw["field"]
            ref_def = field_by_id[ref_id]
            if not _is_visible(ref_def):
                return False
            return bool(effective_for_eval.get(ref_id) == vw["equals"])

        sanitized: dict[str, Any] = {}
        for f in fields:
            fid = f["id"]
            if not _is_visible(f):
                # Strip hidden fields completely.
                continue

            ftype = f["type"]
            required = bool(f.get("required", False)) or bool(f.get("requiredWhenVisible", False))
            raw_val = payload.get(fid)

            if raw_val is None or (isinstance(raw_val, str) and raw_val == ""):
                if ftype == "secret" and is_edit:
                    # Allow omitting unchanged secrets during edit.
                    continue
                if "default" in f and f["default"] is not None:
                    raw_val = f["default"]
                elif required:
                    raise SubmissionValidationError(
                        "FIELD_REQUIRED",
                        f"field {fid!r} is required",
                        field=fid,
                    )
                else:
                    continue

            # Type & constraint validation.
            if ftype == "boolean":
                if not isinstance(raw_val, bool):
                    raise SubmissionValidationError("INVALID_TYPE", f"field {fid!r} must be a boolean", field=fid)
            elif ftype == "integer":
                if isinstance(raw_val, bool) or not isinstance(raw_val, int):
                    raise SubmissionValidationError("INVALID_TYPE", f"field {fid!r} must be an integer", field=fid)
                min_v = f.get("min")
                max_v = f.get("max")
                if min_v is not None and raw_val < min_v:
                    raise SubmissionValidationError(
                        "VALUE_OUT_OF_RANGE", f"field {fid!r} must be >= {min_v}", field=fid
                    )
                if max_v is not None and raw_val > max_v:
                    raise SubmissionValidationError(
                        "VALUE_OUT_OF_RANGE", f"field {fid!r} must be <= {max_v}", field=fid
                    )
            elif ftype == "select":
                options = f.get("options") or []
                valid_values = {opt["value"] if isinstance(opt, dict) else opt for opt in options}
                if raw_val not in valid_values:
                    raise SubmissionValidationError(
                        "INVALID_OPTION", f"field {fid!r} has invalid option {raw_val!r}", field=fid
                    )
            elif ftype in ("text", "secret", "url", "model_select"):
                if not isinstance(raw_val, str):
                    raise SubmissionValidationError("INVALID_TYPE", f"field {fid!r} must be a string", field=fid)
                max_len = f.get("maxLength")
                if isinstance(max_len, int) and len(raw_val) > max_len:
                    raise SubmissionValidationError(
                        "MAX_LENGTH_EXCEEDED",
                        f"field {fid!r} exceeds maxLength {max_len}",
                        field=fid,
                    )
                if ftype != "secret" and _FORBIDDEN_HTML_OR_SCRIPT_RE.search(raw_val):
                    raise SubmissionValidationError(
                        "UNSAFE_TEXT",
                        f"field {fid!r} contains forbidden HTML or script content",
                        field=fid,
                    )

            sanitized[fid] = raw_val

        return sanitized
