"""FastAPI routes for AI Customization Studio & Marketplace Extension Lifecycle (`/v1/ui/studio/*`).

Security invariants:
- Tenant, owner user, and workspace are derived EXCLUSIVELY from the authenticated `scope_dep`
  (`Scope(tenant_id, user_id, workspace_id)`), which also enforces same-origin & CSRF on mutations.
- Wave 5 exclusion: Tier 2 WASM / mcp-html / dynamic JS / HTML script / external CDN fail closed (403).
- Bounded repair loop (max 3 attempts, 32 KiB, 2000 ms) with deterministic IR validation.
- SHA-256 content addressing verified at approve, install, activate, and rollback (409 on mismatch).
- Capability escalation requires explicit re-approval (409 CAPABILITY_REAPPROVAL_REQUIRED).
- Rollback requires `confirmReauth: true` (403 REAUTH_REQUIRED).
- Revocation increments `revocationEpoch` and blocks future lifecycle operations (410 RELEASE_REVOKED).
"""

import asyncio
import json
import re
import uuid
from collections.abc import Callable
from typing import Annotated, Any

from aiagent_core import config
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.ui_customization import (
    PACKAGE_KINDS,
    RELEASE_PACKAGE_KINDS,
    VALID_STATUSES,
    InMemoryUiCustomizationStore,
    PostgresUiCustomizationStore,
    UiCustomizationError,
    UiCustomizationStore,
    assert_safe_customization_text,
    generate_bounded_artifact_via_gateway,
    generate_space_proposal_via_gateway,
    resolve_studio_invoker,
    studio_generation_policy,
)
from fastapi import APIRouter, Depends, HTTPException, Request

from .model_routes import fetch_model_catalog

_MAX_STUDIO_BODY_BYTES = 64 * 1024
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")

__all__ = [
    "InMemoryUiCustomizationStore",
    "PostgresUiCustomizationStore",
    "UiCustomizationError",
    "build_ui_customization_router",
]


def _to_http_exception(exc: UiCustomizationError) -> HTTPException:
    payload: dict[str, Any] = {"error": exc.code, **exc.detail}
    return HTTPException(exc.http_status, detail=payload)


def _parse_path_uuid(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(404, detail={"error": "NOT_FOUND"})
    try:
        return str(uuid.UUID(raw.strip())).lower()
    except ValueError:
        raise HTTPException(404, detail={"error": "NOT_FOUND"}) from None


def _parse_optional_uuid(raw: Any, *, field_name: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    try:
        return str(uuid.UUID(raw.strip())).lower()
    except ValueError:
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"}) from None


def _optional_str(raw: Any, *, field_name: str, max_len: int = 256, allow_empty: bool = False) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    cleaned = raw.strip()
    if not allow_empty and not cleaned:
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    if len(cleaned) > max_len:
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    return cleaned


def _strict_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body or body[key] is None:
        return default
    if type(body[key]) is not bool:
        raise HTTPException(422, detail={"error": f"INVALID_{key.upper()}"})
    return bool(body[key])


async def _parse_json_dict(request: Request, *, allow_empty: bool = False) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > _MAX_STUDIO_BODY_BYTES:
        raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
    if not raw:
        if allow_empty:
            return {}
        raise HTTPException(422, detail={"error": "INVALID_JSON"})
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
    if not isinstance(parsed, dict):
        raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
    return parsed


def build_ui_customization_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    *,
    store: UiCustomizationStore | None = None,
    model_catalog_provider: Any = None,
    model_studio_invoker: Any = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/ui/studio", tags=["ui-studio"])
    S = Annotated[Scope, Depends(scope_dep)]  # type: ignore[valid-type]

    def _store() -> UiCustomizationStore:
        if store is not None:
            return store
        return PostgresUiCustomizationStore(get_db())

    def _run_store(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except UiCustomizationError as exc:
            raise _to_http_exception(exc) from None

    @router.get("/state")
    async def get_studio_state(s: S) -> dict[str, Any]:
        state: dict[str, Any] = dict(await asyncio.to_thread(_run_store, lambda: _store().get_state(s)))
        catalog = await fetch_model_catalog(s.tenant_id, provider=model_catalog_provider)
        invoker = resolve_studio_invoker(
            model_catalog_provider=model_catalog_provider,
            model_studio_invoker=model_studio_invoker,
        )
        gen_policy = studio_generation_policy(catalog, invoker is not None)
        base_policy = dict(state.get("policy") or {})
        _unlock_all = config.unlock_all_enabled()
        base_policy.update(
            {
                "wasmEnabled": _unlock_all,
                "tier2DisabledReason": None if _unlock_all else "WASM_DISABLED_WAVE5",
                "wasmSandbox": {
                    "maxMemoryBytes": config.wasm_max_memory_bytes(),
                    "maxFuel": config.wasm_max_fuel(),
                    "allowedHostCapabilities": ["ui.render", "ui.state_read"],
                },
                "generation": gen_policy,
            }
        )
        state["policy"] = base_policy
        return state

    @router.get("/releases")
    async def list_studio_releases(
        s: S,
        packageKind: str | None = None,
        status: str | None = None,
        extensionId: str | None = None,
    ) -> dict[str, Any]:
        kind_filter = _optional_str(packageKind, field_name="packageKind", max_len=64)
        if kind_filter is not None and kind_filter not in RELEASE_PACKAGE_KINDS:
            raise HTTPException(422, detail={"error": "INVALID_PACKAGE_KIND"})
        status_filter = _optional_str(status, field_name="status", max_len=32)
        if status_filter is not None and status_filter not in VALID_STATUSES:
            raise HTTPException(422, detail={"error": "INVALID_STATUS"})
        ext_filter = _optional_str(extensionId, field_name="extensionId", max_len=128)
        items = await asyncio.to_thread(
            _run_store,
            lambda: _store().list_releases(
                s,
                package_kind=kind_filter,
                status=status_filter,
                extension_id=ext_filter,
            ),
        )
        return {"schemaVersion": "1.0", "items": items}

    @router.post("/generate", status_code=201)
    async def generate_studio_customization(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        package_kind = body.get("packageKind")
        prompt = body.get("prompt")
        if not isinstance(package_kind, str) or not package_kind.strip():
            raise HTTPException(422, detail={"error": "INVALID_PACKAGE_KIND"})
        if not isinstance(prompt, str) or not prompt.strip():
            raise HTTPException(422, detail={"error": "PROMPT_REQUIRED"})

        target_scope = _optional_str(body.get("targetScope"), field_name="targetScope", max_len=128) or "workspace"
        title = _optional_str(body.get("title"), field_name="title", max_len=256)
        extension_id = _optional_str(body.get("extensionId"), field_name="extensionId", max_len=128)
        version = _optional_str(body.get("version"), field_name="version", max_len=64) or "1.0.0"
        if not _VERSION_RE.fullmatch(version):
            raise HTTPException(422, detail={"error": "INVALID_VERSION"})

        raw_sim = body.get("simulateFailureAttempts", 0)
        if isinstance(raw_sim, bool) or not isinstance(raw_sim, int):
            raise HTTPException(422, detail={"error": "INVALID_SIMULATE_FAILURE_ATTEMPTS"})

        raw_options = body.get("options")
        if raw_options is not None and not isinstance(raw_options, dict):
            raise HTTPException(422, detail={"error": "INVALID_OPTIONS"})

        generation_mode = _optional_str(body.get("generationMode"), field_name="generationMode", max_len=32) or "auto"
        requested_model = _optional_str(body.get("model"), field_name="model", max_len=128)
        catalog = await fetch_model_catalog(s.tenant_id, provider=model_catalog_provider)
        invoker = resolve_studio_invoker(
            model_catalog_provider=model_catalog_provider,
            model_studio_invoker=model_studio_invoker,
        )

        try:
            gen = await generate_bounded_artifact_via_gateway(
                scope=s,
                package_kind=package_kind,
                prompt=prompt,
                extension_id=extension_id,
                title=title,
                requested_capabilities=body.get("requestedCapabilities"),
                simulate_failure_attempts=raw_sim,
                options=raw_options,
                generation_mode=generation_mode,
                model=requested_model,
                invoker=invoker,
                catalog=catalog,
            )
        except UiCustomizationError as exc:
            raise _to_http_exception(exc) from None

        if gen["packageKind"] not in PACKAGE_KINDS:
            raise HTTPException(422, detail={"error": "INVALID_PACKAGE_KIND"})

        draft, release = await asyncio.to_thread(
            _run_store,
            lambda: _store().create_generation(
                s,
                package_kind=gen["packageKind"],
                target_scope=target_scope,
                prompt_text=prompt.strip(),
                extension_id=gen["extensionId"],
                version=version,
                title=gen["title"],
                status=gen["status"],
                repair_attempts=gen["repairAttempts"],
                error_log=gen["errorLog"],
                artifact=gen["artifact"],
                artifact_sha256=gen["artifactSha256"],
                requested_capabilities=gen["requestedCapabilities"],
            ),
        )
        return {
            "schemaVersion": "1.0",
            "status": gen["status"],
            "draft": draft,
            "release": release,
            "artifact": gen["artifact"],
            "artifactSha256": gen["artifactSha256"],
            "requestedCapabilities": gen["requestedCapabilities"],
            "repairAttempts": gen["repairAttempts"],
            "errorLog": gen["errorLog"],
            "budgetUsed": gen["budgetUsed"],
            "generationMode": gen["generationMode"],
            "aiGenerated": gen["aiGenerated"],
            "modelUsed": gen["modelUsed"],
            "provider": gen["provider"],
            "usage": gen["usage"],
            "fallbackReason": gen.get("fallbackReason"),
        }

    @router.post("/space-proposal")
    async def generate_studio_space_proposal(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        prompt = _optional_str(body.get("prompt"), field_name="prompt", max_len=4000)
        current_space_name = _optional_str(body.get("currentSpaceName"), field_name="currentSpaceName", max_len=128)
        raw_messages = body.get("messages")
        if raw_messages is not None and not isinstance(raw_messages, list):
            raise HTTPException(422, detail={"error": "INVALID_MESSAGES"})
        generation_mode = _optional_str(body.get("generationMode"), field_name="generationMode", max_len=32) or "auto"
        requested_model = _optional_str(body.get("model"), field_name="model", max_len=128)
        catalog = await fetch_model_catalog(s.tenant_id, provider=model_catalog_provider)
        invoker = resolve_studio_invoker(
            model_catalog_provider=model_catalog_provider,
            model_studio_invoker=model_studio_invoker,
        )
        try:
            res = await generate_space_proposal_via_gateway(
                scope=s,
                prompt=prompt,
                messages=raw_messages,
                current_space_name=current_space_name,
                generation_mode=generation_mode,
                model=requested_model,
                invoker=invoker,
                catalog=catalog,
            )
        except UiCustomizationError as exc:
            raise _to_http_exception(exc) from None
        return {"schemaVersion": "1.0", **res}

    @router.post("/releases/{release_id}/approve")
    async def approve_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        expected_sha = _optional_str(
            body.get("expectedArtifactSha256") or body.get("artifactSha256"),
            field_name="expectedArtifactSha256",
            max_len=128,
        )
        raw_caps = body.get("approvedCapabilities")
        if raw_caps is not None and not isinstance(raw_caps, list):
            raise HTTPException(422, detail={"error": "INVALID_APPROVED_CAPABILITIES"})
        release = await asyncio.to_thread(
            _run_store,
            lambda: _store().approve_release(
                s,
                rid,
                expected_sha256=expected_sha,
                approved_capabilities=raw_caps,
            ),
        )
        return {"schemaVersion": "1.0", "release": release}

    @router.post("/releases/{release_id}/install")
    async def install_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        expected_sha = _optional_str(
            body.get("expectedArtifactSha256") or body.get("artifactSha256"),
            field_name="expectedArtifactSha256",
            max_len=128,
        )
        release = await asyncio.to_thread(
            _run_store,
            lambda: _store().install_release(s, rid, expected_sha256=expected_sha),
        )
        return {"schemaVersion": "1.0", "release": release}

    @router.post("/releases/{release_id}/activate")
    async def activate_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        expected_sha = _optional_str(
            body.get("expectedArtifactSha256") or body.get("artifactSha256"),
            field_name="expectedArtifactSha256",
            max_len=128,
        )
        release, install = await asyncio.to_thread(
            _run_store,
            lambda: _store().activate_release(s, rid, expected_sha256=expected_sha),
        )
        return {"schemaVersion": "1.0", "release": release, "install": install}

    @router.post("/releases/{release_id}/disable")
    async def disable_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        await _parse_json_dict(request, allow_empty=True)
        release = await asyncio.to_thread(_run_store, lambda: _store().disable_release(s, rid))
        return {"schemaVersion": "1.0", "release": release}

    @router.post("/releases/{release_id}/quarantine")
    async def quarantine_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        reason = _optional_str(body.get("reason"), field_name="reason", max_len=1000) or "client_render_fault"
        fault_code = _optional_str(body.get("faultCode"), field_name="faultCode", max_len=128)
        full_reason = f"{fault_code}: {reason}" if fault_code else reason
        try:
            assert_safe_customization_text(full_reason, field_name="reason")
        except UiCustomizationError as exc:
            raise _to_http_exception(exc) from None
        res = await asyncio.to_thread(
            _run_store,
            lambda: _store().quarantine_release(s, rid, reason=full_reason),
        )
        return {"schemaVersion": "1.0", **res}

    @router.post("/releases/{release_id}/revoke")
    async def revoke_studio_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        reason = _optional_str(body.get("reason"), field_name="reason", max_len=1000) or "user_revoked"
        try:
            assert_safe_customization_text(reason, field_name="reason")
        except UiCustomizationError as exc:
            raise _to_http_exception(exc) from None
        res = await asyncio.to_thread(
            _run_store,
            lambda: _store().revoke_release(s, rid, reason=reason),
        )
        return {"schemaVersion": "1.0", **res}

    @router.post("/rollback")
    async def rollback_studio_release(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        confirm_reauth = _strict_bool(body, "confirmReauth", default=False)
        package_kind = _optional_str(body.get("packageKind"), field_name="packageKind", max_len=64) or "client-theme"
        if package_kind not in RELEASE_PACKAGE_KINDS:
            raise HTTPException(422, detail={"error": "INVALID_PACKAGE_KIND"})
        target_release_id = _parse_optional_uuid(body.get("targetReleaseId"), field_name="targetReleaseId")
        expected_sha = _optional_str(
            body.get("expectedArtifactSha256") or body.get("artifactSha256"),
            field_name="expectedArtifactSha256",
            max_len=128,
        )
        res = await asyncio.to_thread(
            _run_store,
            lambda: _store().rollback(
                s,
                package_kind=package_kind,
                confirm_reauth=confirm_reauth,
                target_release_id=target_release_id,
                expected_sha256=expected_sha,
            ),
        )
        return {"schemaVersion": "1.0", **res}

    @router.get("/releases/{release_id}/export")
    async def export_studio_release(release_id: str, s: S) -> dict[str, Any]:
        rid = _parse_path_uuid(release_id)
        return await asyncio.to_thread(_run_store, lambda: _store().export_release(s, rid))

    return router
