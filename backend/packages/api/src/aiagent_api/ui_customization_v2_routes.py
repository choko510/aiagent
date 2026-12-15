"""FastAPI routes for AI Customization Platform 2.0 (`/v1/ui/v2/*`).

Mounted via a minimal 2-line `include_router` in `app.py` so it inherits all
authentication, CSRF, `UntrustedAdmissionError`, and Gateway admission middleware.
"""

import asyncio
import hashlib
import json
import uuid
from collections.abc import Callable, Mapping
from typing import Annotated, Any, cast

from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.ui_customization_v2 import (
    MAX_OPERATION_ID_LENGTH,
    CapabilityDispatcherV2,
    CapabilityRuntimeTracker,
    InMemoryUiCustomizationV2Store,
    PostgresUiCustomizationV2Store,
    StudioV2Service,
    UiCustomizationV2Error,
    UiCustomizationV2Store,
    compose_configuration,
    require_kv_capability,
    validate_operation_id,
)
from fastapi import APIRouter, Depends, Header, HTTPException, Request

_MAX_BODY_BYTES = 256 * 1024
_MAX_COMPOSE_PREVIEW_RELEASES = 64

__all__ = [
    "InMemoryUiCustomizationV2Store",
    "PostgresUiCustomizationV2Store",
    "UiCustomizationV2Error",
    "build_ui_customization_v2_router",
]


def _to_http_exception(exc: UiCustomizationV2Error) -> HTTPException:
    return HTTPException(exc.http_status, detail={"error": exc.code, **exc.detail})


def _parse_uuid(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(404, detail={"error": "NOT_FOUND"})
    try:
        return str(uuid.UUID(raw.strip())).lower()
    except ValueError:
        raise HTTPException(404, detail={"error": "NOT_FOUND"}) from None


async def _parse_json_dict(request: Request, *, allow_empty: bool = False) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > _MAX_BODY_BYTES:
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


def _opt_int(body: dict[str, Any], key: str) -> int | None:
    if key not in body or body[key] is None:
        return None
    val = body[key]
    if type(val) is not int:
        raise HTTPException(422, detail={"error": f"INVALID_{key.upper()}"})
    return val


def _strict_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body or body[key] is None:
        return default
    if type(body[key]) is not bool:
        raise HTTPException(422, detail={"error": f"INVALID_{key.upper()}"})
    return bool(body[key])


def _derive_auth_session_binding(request: Request, scope: Scope) -> str:
    """Derive a non-reversible SHA-256 auth session binding for /v1/ui/v2/capabilities/* (R12-01)."""
    state_binding = getattr(request.state, "auth_session_binding", None)
    if isinstance(state_binding, str) and state_binding.strip():
        return state_binding.strip()

    auth_hdr = request.headers.get("authorization")
    if isinstance(auth_hdr, str) and auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            t_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
            return hashlib.sha256(f"bearer:{t_hash}".encode()).hexdigest()

    raw_cookie = request.cookies.get("aiagent_session")
    if isinstance(raw_cookie, str) and raw_cookie.strip():
        c_hash = hashlib.sha256(raw_cookie.encode("utf-8")).hexdigest()
        return hashlib.sha256(f"session:{c_hash}".encode()).hexdigest()

    for attr in ("session_id", "auth_session_id"):
        sid = getattr(request.state, attr, None)
        if isinstance(sid, str) and sid.strip():
            return hashlib.sha256(f"state:{sid.strip()}".encode()).hexdigest()

    # Deterministic fallback when mounted in unit tests without session cookies/headers
    return hashlib.sha256(f"scope:{scope.tenant_id}:{scope.user_id}:{scope.workspace_id}".encode()).hexdigest()


def build_ui_customization_v2_router(
    get_db: Callable[[], Database],
    scope_dep: Callable[..., Any],
    *,
    store: UiCustomizationV2Store | None = None,
    capability_services: Mapping[str, Any] | None = None,
    studio_invoker: Any | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/ui/v2", tags=["ui-customization-v2"])
    S = Annotated[Scope, Depends(scope_dep)]  # type: ignore[valid-type]

    def _resolve_store(request: Request) -> UiCustomizationV2Store:
        if store is not None:
            return store
        app_store = getattr(request.app.state, "ui_customization_v2_store", None)
        if app_store is not None:
            return cast(UiCustomizationV2Store, app_store)
        pg_store = PostgresUiCustomizationV2Store(get_db())
        request.app.state.ui_customization_v2_store = pg_store
        return pg_store

    def _resolve_tracker(request: Request) -> CapabilityRuntimeTracker:
        tracker = getattr(request.app.state, "ui_v2_capability_tracker", None)
        if tracker is None:
            tracker = CapabilityRuntimeTracker()
            request.app.state.ui_v2_capability_tracker = tracker
        return tracker

    def _resolve_dispatcher(request: Request, st: UiCustomizationV2Store) -> CapabilityDispatcherV2:
        tracker = _resolve_tracker(request)
        app_svcs = getattr(request.app.state, "ui_v2_capability_services", None)
        svcs: Mapping[str, Any] = app_svcs if isinstance(app_svcs, Mapping) else (capability_services or {})
        return CapabilityDispatcherV2(
            st,
            tracker=tracker,
            context_service=svcs.get("context_service"),
            usage_service=svcs.get("usage_service"),
            translate_service=svcs.get("translate_service"),
            chat_service=svcs.get("chat_service"),
            agent_service=svcs.get("agent_service"),
        )

    def _resolve_studio(request: Request) -> StudioV2Service:
        invoker = getattr(request.app.state, "ui_v2_studio_invoker", None)
        if invoker is None:
            invoker = studio_invoker
        return StudioV2Service(invoker=invoker)

    def _run(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except UiCustomizationV2Error as exc:
            raise _to_http_exception(exc) from None

    @router.get("/state")
    async def get_v2_state(request: Request, s: S) -> dict[str, Any]:
        st = _resolve_store(request)
        return await asyncio.to_thread(_run, lambda: st.get_state(s))

    @router.get("/reference-extensions")
    async def list_reference_extensions(request: Request, s: S) -> dict[str, Any]:
        del s
        studio = _resolve_studio(request)
        return {"schemaVersion": 2, "items": studio.list_reference_extensions()}

    @router.get("/releases")
    async def list_v2_releases(request: Request, s: S, extensionId: str | None = None) -> dict[str, Any]:
        st = _resolve_store(request)
        items = await asyncio.to_thread(_run, lambda: st.list_releases(s, extension_id=extensionId))
        return {"schemaVersion": 2, "items": items}

    @router.post("/releases", status_code=201)
    async def create_v2_release(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        st = _resolve_store(request)
        manifest = body.get("manifest")
        if not isinstance(manifest, dict):
            raise HTTPException(422, detail={"error": "INVALID_MANIFEST"})
        ext_id = str(body.get("extensionId") or manifest.get("extensionId", ""))
        version = str(body.get("version") or manifest.get("version", ""))
        pkg_kind = str(body.get("packageKind", "client-ui"))
        events = body.get("events") if isinstance(body.get("events"), dict) else None
        rel = await asyncio.to_thread(
            _run,
            lambda: st.create_release(
                s,
                extension_id=ext_id,
                version=version,
                package_kind=pkg_kind,
                manifest=manifest,
                events=events,
            ),
        )
        return {"release": rel}

    @router.post("/studio/generate", status_code=201)
    async def studio_generate_v2(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        st = _resolve_store(request)
        studio = _resolve_studio(request)
        prompt = body.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise HTTPException(422, detail={"error": "PROMPT_REQUIRED"})
        return await asyncio.to_thread(
            _run,
            lambda: studio.generate_v2(
                s,
                st,
                prompt=prompt,
                extension_id=body.get("extensionId"),
                package_kind=str(body.get("packageKind", "client-ui")),
                version=str(body.get("version", "1.0.0")),
                title=body.get("title"),
                requested_capabilities=body.get("requestedCapabilities"),
                target_slot=str(body["targetSlot"]) if body.get("targetSlot") is not None else None,
            ),
        )

    @router.post("/studio/patch", status_code=201)
    async def studio_patch_v2(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        st = _resolve_store(request)
        studio = _resolve_studio(request)
        base_id = _parse_uuid(str(body.get("baseReleaseId", "")))
        expected_sha = body.get("expectedBaseArtifactSha256")
        prompt = body.get("prompt")
        if not isinstance(expected_sha, str) or not expected_sha:
            raise HTTPException(422, detail={"error": "EXPECTED_BASE_SHA_REQUIRED"})
        if not isinstance(prompt, str) or not prompt.strip():
            raise HTTPException(422, detail={"error": "PROMPT_REQUIRED"})
        return await asyncio.to_thread(
            _run,
            lambda: studio.patch_v2(
                s,
                st,
                base_release_id=base_id,
                expected_base_artifact_sha256=expected_sha,
                prompt=prompt,
                version=body.get("version"),
                add_capabilities=body.get("addCapabilities"),
                patch_title=body.get("title"),
            ),
        )

    @router.post("/compose/preview")
    async def compose_preview_v2(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        st = _resolve_store(request)
        release_ids = body.get("releaseIds")
        if release_ids is not None:
            if not isinstance(release_ids, list):
                raise HTTPException(422, detail={"error": "INVALID_RELEASE_IDS"})
            if len(release_ids) > _MAX_COMPOSE_PREVIEW_RELEASES:
                raise HTTPException(
                    422,
                    detail={"error": "TOO_MANY_RELEASE_IDS", "maxReleaseIds": _MAX_COMPOSE_PREVIEW_RELEASES},
                )
        platform = str(body.get("platform", "desktop_egui"))
        exclusive_owners = body.get("exclusiveOwners") if isinstance(body.get("exclusiveOwners"), dict) else None

        def _preview() -> dict[str, Any]:
            if isinstance(release_ids, list):
                rels = [st.get_release(s, _parse_uuid(str(rid))) for rid in release_ids]
            else:
                state = st.get_state(s)
                rels = [
                    st.get_release(s, inst["activeReleaseId"])
                    for inst in state["installations"]
                    if inst["enabled"] and inst["activeReleaseId"]
                ]
            return compose_configuration(rels, platform=platform, exclusive_owners=exclusive_owners)

        return await asyncio.to_thread(_run, _preview)

    @router.post("/releases/{release_id}/approve")
    async def approve_v2_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_uuid(release_id)
        body = await _parse_json_dict(request)
        expected_sha = body.get("expectedArtifactSha256")
        if not isinstance(expected_sha, str) or not expected_sha:
            raise HTTPException(422, detail={"error": "EXPECTED_ARTIFACT_SHA256_REQUIRED"})
        approved_caps = body.get("approvedCapabilities")
        if not isinstance(approved_caps, list) or not all(isinstance(c, str) for c in approved_caps):
            raise HTTPException(422, detail={"error": "APPROVED_CAPABILITIES_REQUIRED"})
        st = _resolve_store(request)
        rel = await asyncio.to_thread(
            _run,
            lambda: st.approve_release(
                s,
                release_id=rid,
                expected_artifact_sha256=expected_sha,
                approved_capabilities=approved_caps,
            ),
        )
        return {"release": rel}

    @router.post("/releases/{release_id}/activate")
    async def activate_v2_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_uuid(release_id)
        body = await _parse_json_dict(request)
        expected_sha = body.get("expectedArtifactSha256")
        if not isinstance(expected_sha, str) or not expected_sha:
            raise HTTPException(422, detail={"error": "EXPECTED_ARTIFACT_SHA256_REQUIRED"})
        expected_rev = _opt_int(body, "expectedConfigRevision")
        if expected_rev is None:
            raise HTTPException(422, detail={"error": "EXPECTED_CONFIG_REVISION_REQUIRED"})
        expected_epoch = _opt_int(body, "expectedRevocationEpoch")
        expected_snap_sha = body.get("expectedSnapshotSha256")
        if expected_snap_sha is not None and not isinstance(expected_snap_sha, str):
            raise HTTPException(422, detail={"error": "INVALID_EXPECTED_SNAPSHOT_SHA256"})
        exclusive_owners = body.get("exclusiveOwners") if isinstance(body.get("exclusiveOwners"), dict) else None
        platform = str(body.get("platform", "desktop_egui"))
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.activate_release(
                s,
                release_id=rid,
                expected_artifact_sha256=expected_sha,
                expected_config_revision=expected_rev,
                expected_revocation_epoch=expected_epoch,
                expected_snapshot_sha256=expected_snap_sha,
                exclusive_owners=exclusive_owners,
                platform=platform,
            ),
        )

    @router.post("/releases/{release_id}/revoke")
    async def revoke_v2_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_uuid(release_id)
        body = await _parse_json_dict(request, allow_empty=True)
        reason = str(body.get("reason", "revoked_by_user"))
        expected_rev = _opt_int(body, "expectedConfigRevision")
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.revoke_release(s, release_id=rid, reason=reason, expected_config_revision=expected_rev),
        )

    @router.get("/releases/{release_id}/export")
    async def export_v2_release(release_id: str, request: Request, s: S) -> dict[str, Any]:
        rid = _parse_uuid(release_id)
        st = _resolve_store(request)
        return await asyncio.to_thread(_run, lambda: st.export_release(s, release_id=rid))

    @router.post("/releases/import", status_code=201)
    async def import_v2_release(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        st = _resolve_store(request)
        rel = await asyncio.to_thread(_run, lambda: st.import_release(s, bundle=body))
        return {"release": rel}

    @router.post("/lkg/promote")
    async def promote_v2_lkg(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        expected_rev = _opt_int(body, "expectedConfigRevision")
        st = _resolve_store(request)
        return await asyncio.to_thread(_run, lambda: st.promote_lkg(s, expected_config_revision=expected_rev))

    @router.post("/extensions/{extension_id}/disable")
    async def disable_v2_extension(extension_id: str, request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        expected_rev = _opt_int(body, "expectedConfigRevision")
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run, lambda: st.disable_extension(s, extension_id=extension_id, expected_config_revision=expected_rev)
        )

    @router.post("/extensions/{extension_id}/quarantine")
    async def quarantine_v2_extension(extension_id: str, request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        reason = str(body.get("reason", "crash_threshold_exceeded"))
        expected_rev = _opt_int(body, "expectedConfigRevision")
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.quarantine_extension(
                s, extension_id=extension_id, reason=reason, expected_config_revision=expected_rev
            ),
        )

    @router.post("/extensions/{extension_id}/uninstall")
    async def uninstall_v2_extension(extension_id: str, request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        expected_rev = _opt_int(body, "expectedConfigRevision")
        force = _strict_bool(body, "force", default=False)
        purge_storage = _strict_bool(body, "purgeStorage", default=True)
        reason = str(body.get("reason") or "uninstalled_by_user")
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.uninstall_extension(
                s,
                extension_id=extension_id,
                expected_config_revision=expected_rev,
                force=force,
                purge_storage=purge_storage,
                reason=reason,
            ),
        )

    @router.post("/rollback")
    async def rollback_v2(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request, allow_empty=True)
        confirm_reauth = _strict_bool(body, "confirmReauth", default=False)
        target_rev = _opt_int(body, "targetRevision")
        expected_rev = _opt_int(body, "expectedConfigRevision")
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.rollback(
                s,
                confirm_reauth=confirm_reauth,
                target_revision=target_rev,
                expected_config_revision=expected_rev,
            ),
        )

    @router.post("/devices/sync")
    async def sync_v2_device(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        device_id = body.get("deviceId")
        platform = body.get("platform")
        if not isinstance(device_id, str) or not device_id.strip():
            raise HTTPException(422, detail={"error": "INVALID_DEVICE_ID"})
        if not isinstance(platform, str):
            raise HTTPException(422, detail={"error": "INVALID_PLATFORM"})
        st = _resolve_store(request)
        return await asyncio.to_thread(
            _run,
            lambda: st.sync_device(
                s,
                device_id=device_id.strip(),
                platform=platform,
                applied_config_revision=_opt_int(body, "appliedConfigRevision") or 0,
                applied_revocation_epoch=_opt_int(body, "appliedRevocationEpoch") or 0,
                safe_mode_active=_strict_bool(body, "safeModeActive", default=False),
                device_overrides=body.get("deviceOverrides"),
            ),
        )

    @router.get("/kv/{extension_id}")
    async def list_v2_kv(extension_id: str, request: Request, s: S) -> dict[str, Any]:
        st = _resolve_store(request)

        def _do() -> list[dict[str, Any]]:
            require_kv_capability(st, s, extension_id, "storage.kv.get")
            return st.kv_list(s, extension_id=extension_id)

        items = await asyncio.to_thread(_run, _do)
        return {"items": items}

    @router.get("/kv/{extension_id}/{key}")
    async def get_v2_kv(extension_id: str, key: str, request: Request, s: S) -> dict[str, Any]:
        st = _resolve_store(request)

        def _do() -> dict[str, Any] | None:
            require_kv_capability(st, s, extension_id, "storage.kv.get")
            return st.kv_get(s, extension_id=extension_id, key=key)

        entry = await asyncio.to_thread(_run, _do)
        if entry is None:
            raise HTTPException(404, detail={"error": "NOT_FOUND"})
        return {"entry": entry}

    @router.put("/kv/{extension_id}/{key}")
    async def set_v2_kv(extension_id: str, key: str, request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        expected_rev = _opt_int(body, "expectedRevision")
        st = _resolve_store(request)

        def _do() -> dict[str, Any]:
            require_kv_capability(st, s, extension_id, "storage.kv.set")
            return st.kv_set(
                s,
                extension_id=extension_id,
                key=key,
                value=body.get("value"),
                expected_revision=expected_rev,
            )

        entry = await asyncio.to_thread(_run, _do)
        return {"entry": entry}

    @router.delete("/kv/{extension_id}/{key}")
    async def delete_v2_kv(extension_id: str, key: str, request: Request, s: S) -> dict[str, Any]:
        st = _resolve_store(request)

        def _do() -> bool:
            require_kv_capability(st, s, extension_id, "storage.kv.set")
            return st.kv_delete(s, extension_id=extension_id, key=key)

        deleted = await asyncio.to_thread(_run, _do)
        return {"deleted": deleted}

    @router.post("/marketplace/publish", status_code=201)
    async def publish_v2_marketplace(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        rid = _parse_uuid(str(body.get("releaseId", "")))
        visibility = str(body.get("visibility", "private"))
        license_name = str(body.get("license", "UNLICENSED"))
        st = _resolve_store(request)
        pkg = await asyncio.to_thread(
            _run,
            lambda: st.publish_marketplace_package(s, release_id=rid, visibility=visibility, license_name=license_name),
        )
        return {"package": pkg}

    @router.get("/marketplace/packages")
    async def list_v2_marketplace(request: Request, s: S, visibility: str | None = None) -> dict[str, Any]:
        st = _resolve_store(request)
        items = await asyncio.to_thread(_run, lambda: st.list_marketplace_packages(s, visibility=visibility))
        return {"items": items}

    @router.post("/marketplace/packages/{package_id}/install", status_code=201)
    async def install_v2_marketplace(package_id: str, request: Request, s: S) -> dict[str, Any]:
        pid = _parse_uuid(package_id)
        st = _resolve_store(request)
        rel = await asyncio.to_thread(_run, lambda: st.install_marketplace_package(s, package_id=pid))
        return {"release": rel}

    @router.post("/capabilities/confirm")
    async def confirm_v2_capability(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        challenge_id = body.get("challengeId")
        ext_id = body.get("extensionId")
        cap_id = body.get("capabilityId")
        artifact_sha = body.get("artifactSha256")
        payload_sha = body.get("payloadSha256")
        config_rev = _opt_int(body, "configRevision")
        rev_epoch = _opt_int(body, "revocationEpoch")
        raw_op_id = body.get("operationId")
        try:
            norm_op_id = validate_operation_id(raw_op_id)
        except UiCustomizationV2Error as exc:
            raise _to_http_exception(exc) from None
        if (
            not isinstance(challenge_id, str)
            or not challenge_id.strip()
            or not isinstance(ext_id, str)
            or not ext_id.strip()
            or not isinstance(cap_id, str)
            or not cap_id.strip()
            or not isinstance(artifact_sha, str)
            or not artifact_sha.strip()
            or not isinstance(payload_sha, str)
            or not payload_sha.strip()
            or config_rev is None
            or rev_epoch is None
        ):
            raise HTTPException(422, detail={"error": "INVALID_CONFIRMATION_REQUEST"})
        session_binding = _derive_auth_session_binding(request, s)
        st = _resolve_store(request)
        disp = _resolve_dispatcher(request, st)
        return await asyncio.to_thread(
            _run,
            lambda: disp.confirm_challenge(
                s,
                challenge_id=challenge_id.strip(),
                extension_id=ext_id.strip(),
                capability_id=cap_id.strip(),
                artifact_sha256=artifact_sha.strip(),
                payload_sha256=payload_sha.strip(),
                config_revision=config_rev,
                revocation_epoch=rev_epoch,
                auth_session_binding=session_binding,
                operation_id=norm_op_id,
            ),
        )

    @router.post("/capabilities/execute")
    async def execute_v2_capability(
        request: Request,
        s: S,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        ext_id = body.get("extensionId")
        cap_id = body.get("capabilityId")
        rel_sha = body.get("releaseSha256")
        rev_epoch = _opt_int(body, "revocationEpoch")
        if (
            not isinstance(ext_id, str)
            or not isinstance(cap_id, str)
            or not isinstance(rel_sha, str)
            or rev_epoch is None
        ):
            raise HTTPException(422, detail={"error": "INVALID_CAPABILITY_REQUEST"})
        raw_payload = body.get("payload")
        if raw_payload is not None and not isinstance(raw_payload, dict):
            raise HTTPException(422, detail={"error": "INVALID_CAPABILITY_PAYLOAD"})
        raw_tok = body.get("confirmationToken")
        if raw_tok is not None and not isinstance(raw_tok, str):
            raise HTTPException(422, detail={"error": "INVALID_CONFIRMATION_TOKEN"})
        raw_op_id = body.get("operationId")
        raw_body_idem = body.get("idempotencyKey")
        if raw_body_idem is not None and not isinstance(raw_body_idem, str):
            raise HTTPException(422, detail={"error": "INVALID_OPERATION_ID", "maxLength": MAX_OPERATION_ID_LENGTH})
        try:
            norm_op_id = validate_operation_id(raw_op_id)
            idem = validate_operation_id(idempotency_key) or validate_operation_id(raw_body_idem)
        except UiCustomizationV2Error as exc:
            raise _to_http_exception(exc) from None
        session_binding = _derive_auth_session_binding(request, s)
        st = _resolve_store(request)
        disp = _resolve_dispatcher(request, st)
        return await asyncio.to_thread(
            _run,
            lambda: disp.execute(
                s,
                extension_id=ext_id,
                capability_id=cap_id,
                release_sha256=rel_sha,
                revocation_epoch=rev_epoch,
                payload=raw_payload,
                user_confirmed=_strict_bool(body, "userConfirmed", default=False),
                confirmation_token=raw_tok,
                idempotency_key=idem,
                operation_id=norm_op_id,
                auth_session_binding=session_binding,
            ),
        )

    @router.get("/capabilities/receipts/{operation_key}")
    async def get_v2_capability_receipt(
        operation_key: str,
        request: Request,
        s: S,
        extensionId: str | None = None,
    ) -> dict[str, Any]:
        try:
            key = validate_operation_id(operation_key, required=True)
        except UiCustomizationV2Error as exc:
            raise _to_http_exception(exc) from None
        assert key is not None
        ext_id = extensionId.strip() if isinstance(extensionId, str) and extensionId.strip() else None
        if not ext_id:
            raise HTTPException(400, detail={"error": "EXTENSION_ID_REQUIRED"})
        st = _resolve_store(request)
        disp = _resolve_dispatcher(request, st)
        return await asyncio.to_thread(
            _run,
            lambda: disp.get_operation_receipt(
                s,
                operation_key=key,
                extension_id=ext_id,
            ),
        )

    @router.post("/capabilities/reconcile")
    async def reconcile_v2_capability(request: Request, s: S) -> dict[str, Any]:
        body = await _parse_json_dict(request)
        ext_id = body.get("extensionId")
        op_id = body.get("operationId") or body.get("idempotencyKey")
        if not isinstance(ext_id, str) or not ext_id.strip():
            raise HTTPException(422, detail={"error": "INVALID_EXTENSION_ID"})
        try:
            norm_op_id = validate_operation_id(op_id, required=True)
        except UiCustomizationV2Error as exc:
            raise _to_http_exception(exc) from None
        assert norm_op_id is not None
        # HF-02: preserve markNotExecutedIfAbsent parsing for API compatibility; absence alone
        # never transitions an unresolved operation to RECONCILED_NOT_EXECUTED.
        mark_not_exec = _strict_bool(body, "markNotExecutedIfAbsent", default=False)
        st = _resolve_store(request)
        disp = _resolve_dispatcher(request, st)
        return await asyncio.to_thread(
            _run,
            lambda: disp.reconcile_unresolved_operation(
                s,
                extension_id=ext_id.strip(),
                idempotency_key=norm_op_id,
                mark_not_executed_if_absent=mark_not_exec,
            ),
        )

    return router
