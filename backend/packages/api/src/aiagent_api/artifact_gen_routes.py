"""HTTP routes for AI-02 Artifact Generation (generate, list, inspect/preview, download, revise, revoke)."""

import asyncio
import json
import os
import tempfile
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from aiagent_artifact_generation.contracts import (
    FORMAT_CAPABILITIES,
    ArtifactGenError,
    GenerationLimits,
    GenerationRequestV1,
    RevisionRequestV1,
    artgen_availability_decision,
)
from aiagent_artifact_generation.inspector import detect_visual_qa_capabilities
from aiagent_artifact_generation.renderers import deck_backend_status
from aiagent_artifact_generation.service import ArtifactGenerationService
from aiagent_artifact_generation.store import (
    AdmittedImageResolver,
    ArtifactGenBlobStore,
    ArtifactGenStore,
    CompositeAdmittedImageResolver,
    PostgresArtifactGenStore,
    Principal,
    load_artgen_key_ring_from_env,
)
from aiagent_artifact_generation.worker import ArtifactWorker, SubprocessArtifactWorker
from aiagent_core.capability_gate import (
    CapabilityDeniedError,
    evaluate_capability,
    require_capability,
)
from aiagent_core.privacy_storage import is_ephemeral_temp_path, resolve_privacy_storage_root
from aiagent_core.resources import ResourceClass, ResourceExhaustedError, ResourceGovernor
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

_MAX_BODY_BYTES = 2 * 1024 * 1024


def resolve_artifact_gen_blob_root(
    *,
    profile: str,
    blob_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve artifact generation blob storage root using canonical shared storage rules (R16-10)."""
    e = env if env is not None else os.environ
    eff_profile = profile.strip().lower()
    if blob_root is not None:
        if eff_profile == "production" and is_ephemeral_temp_path(blob_root):
            raise HTTPException(
                503,
                detail={
                    "error": "STORAGE_UNCONFIGURED",
                    "message": "Artifact generation storage points to ephemeral temp space in production.",
                },
            )
        return blob_root
    configured = str(e.get("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", "") or "").strip()
    if configured:
        cand = Path(configured).expanduser()
        if eff_profile == "production" and is_ephemeral_temp_path(cand):
            raise HTTPException(
                503,
                detail={
                    "error": "STORAGE_UNCONFIGURED",
                    "message": "AIAGENT_ARTIFACT_GEN_BLOB_ROOT points to ephemeral temp space in production.",
                },
            )
        return cand.resolve()
    shared_env = {
        k: v
        for k, v in e.items()
        if k in {"AIAGENT_PRIVACY_STORAGE_DIR", "AIAGENT_BLOB_DIR", "AIAGENT_PRIVACY_BLOB_ROOT"}
    }
    shared_root = resolve_privacy_storage_root(shared_env, profile=eff_profile, strict=False)
    if shared_root is not None:
        return (shared_root / "artifacts").resolve()
    if eff_profile == "production":
        raise HTTPException(
            503,
            detail={
                "error": "STORAGE_UNCONFIGURED",
                "message": "Artifact generation shared persistent storage is unconfigured in production.",
            },
        )
    return Path(tempfile.gettempdir()) / "aiagent-artifact-gen"


def resolve_artifact_gen_mmi_blob_root(
    *,
    profile: str,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    """Resolve the MMI blob root used for admitted image resolution (R16-10)."""
    e = env if env is not None else os.environ
    eff_profile = profile.strip().lower()
    mmi_raw = str(e.get("AIAGENT_MMI_BLOB_ROOT", "") or "").strip()
    if mmi_raw:
        cand = Path(mmi_raw).expanduser()
        if eff_profile == "production" and is_ephemeral_temp_path(cand):
            raise HTTPException(
                503,
                detail={
                    "error": "STORAGE_UNCONFIGURED",
                    "message": "AIAGENT_MMI_BLOB_ROOT points to ephemeral temp space in production.",
                },
            )
        return cand.resolve()
    shared_root = resolve_privacy_storage_root(e, profile=eff_profile, strict=False)
    if shared_root is not None:
        return (shared_root / "mmi").resolve()
    if eff_profile == "production":
        raise HTTPException(
            503,
            detail={
                "error": "STORAGE_UNCONFIGURED",
                "message": "MMI shared persistent storage is unconfigured in production.",
            },
        )
    return None


def _artgen_runtime_probe(eff_profile: str, _env: Mapping[str, str]) -> tuple[bool, str, tuple[str, ...]]:
    allowed, reason = artgen_availability_decision(profile=eff_profile)
    return allowed, reason, () if allowed else (reason.lower(),)


def build_artifact_gen_router(
    get_db: Callable[[], Any],
    auth_scope: Callable[..., Any],
    *,
    blob_root: Path | None = None,
    store: ArtifactGenStore | None = None,
    worker: ArtifactWorker | None = None,
    image_resolver: AdmittedImageResolver | None = None,
    profile: str = "test",
    resource_governor: ResourceGovernor | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/artifacts/generated", tags=["artifact-generation"])
    lock = threading.Lock()
    holder: dict[str, ArtifactGenerationService] = {}

    def _root() -> Path:
        return resolve_artifact_gen_blob_root(profile=profile, blob_root=blob_root)

    def get_service() -> ArtifactGenerationService:
        try:
            require_capability(
                "artifact_generation",
                profile=profile,
                runtime_probe=_artgen_runtime_probe,
            )
        except CapabilityDeniedError as exc:
            raise HTTPException(exc.http_status, detail={"error": exc.reason}) from None
        with lock:
            if "service" not in holder:
                eff_worker = worker or SubprocessArtifactWorker()
                if profile == "production":
                    if getattr(eff_worker, "is_trusted_isolated_executor", False) is not True:
                        raise HTTPException(503, detail={"error": "NON_ISOLATED_EXECUTOR_REJECTED"})
                    isolation_note = "attested isolated artifact worker active in production"
                elif isinstance(eff_worker, SubprocessArtifactWorker):
                    isolation_note = (
                        "scrubbed subprocess artifact worker (non-production; "
                        "production requires attested isolated worker)"
                    )
                else:
                    isolation_note = "custom artifact worker (non-production; isolation unattested)"
                limits = GenerationLimits()
                keyring = load_artgen_key_ring_from_env(profile=profile)
                blobs = ArtifactGenBlobStore(
                    _root(),
                    max_file_bytes=limits.max_output_bytes,
                    encryption_keys=keyring[0] if keyring is not None else None,
                    active_key_id=keyring[1] if keyring is not None else None,
                    require_encryption=(profile == "production"),
                )
                eff_store: ArtifactGenStore = store if store is not None else PostgresArtifactGenStore(get_db())
                mmi_root = resolve_artifact_gen_mmi_blob_root(profile=profile)
                eff_resolver = image_resolver or CompositeAdmittedImageResolver(
                    artgen_store=eff_store,
                    artgen_blobs=blobs,
                    db=None if store is not None else get_db(),
                    mmi_blob_root=mmi_root,
                    mmi_profile=profile,
                )
                holder["service"] = ArtifactGenerationService(
                    store=eff_store,
                    blobs=blobs,
                    worker=eff_worker,
                    image_resolver=eff_resolver,
                    limits=limits,
                    isolation_note=isolation_note,
                )
            return holder["service"]

    async def principal(s: Annotated[Any, Depends(auth_scope)]) -> Principal:
        return Principal(str(s.tenant_id), str(s.user_id), str(s.workspace_id))

    P = Annotated[Principal, Depends(principal)]

    def _http(exc: ArtifactGenError) -> HTTPException:
        detail: dict[str, Any] = {"error": exc.code, "message": exc.message}
        if exc.retryable:
            detail["retryable"] = True
        return HTTPException(exc.http_status, detail=detail)

    def _admit_governor(resource_class: ResourceClass, p: Principal, op_id: str) -> Any:
        if resource_governor is None:
            return None
        try:
            return resource_governor.admit(
                resource_class,
                owner_key=f"{p.tenant_id}:{p.owner_user_id}",
                task_id=op_id,
                run_id=op_id,
                lease_epoch=0,
            )
        except ResourceExhaustedError as exc:
            raise HTTPException(
                exc.http_status,
                detail={
                    "error": exc.code,
                    "reason": exc.reason,
                    "pressureLevel": exc.pressure_level,
                    "retryAfterSeconds": exc.retry_after_s,
                },
                headers={"Retry-After": str(exc.retry_after_s)},
            ) from None

    async def _json_body(request: Request) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > _MAX_BODY_BYTES:
            raise HTTPException(413, detail={"error": "MAX_INPUT"})
        try:
            parsed = json.loads(raw or b"{}")
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(parsed, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        return parsed

    @router.get("/capabilities")
    async def capabilities(_p: P) -> JSONResponse:
        decision = evaluate_capability(
            "artifact_generation",
            profile=profile,
            runtime_probe=_artgen_runtime_probe,
        )
        deck_info = deck_backend_status()
        vqa_caps = detect_visual_qa_capabilities()
        any_visual_qa = bool(vqa_caps.get("pdftoppmAvailable"))
        if not decision.allowed:
            return JSONResponse(
                {
                    "enabled": False,
                    "reason": decision.reason,
                    "capabilityGate": decision.to_dict(),
                    "formats": [],
                    "formatCapabilities": {},
                    "reviseModes": [],
                    "roundTripEditSupported": False,
                    "deckBackends": deck_info,
                    "visualQaPerformed": False,
                    "visualQaCapabilities": vqa_caps,
                    "repairSupported": False,
                    "revisionInstructionSupported": False,
                    "versionCompareSupported": False,
                    "rollbackSupported": False,
                    "metadataEncryptionSupported": True,
                    "encryptedAtRest": False,
                    "resourceGoverned": resource_governor is not None,
                    "isolation": "unavailable",
                }
            )
        svc = get_service()
        return JSONResponse(
            {
                "enabled": True,
                "reason": "OK",
                "capabilityGate": decision.to_dict(),
                "formats": ["docx", "xlsx", "pptx", "pdf", "png", "svg", "html"],
                "formatCapabilities": FORMAT_CAPABILITIES,
                "reviseModes": ["plan_regeneration"],
                "roundTripEditSupported": False,
                "deckBackends": deck_info,
                "visualQaPerformed": any_visual_qa,
                "visualQaCapabilities": vqa_caps,
                "repairSupported": True,
                "revisionInstructionSupported": True,
                "versionCompareSupported": True,
                "rollbackSupported": True,
                "metadataEncryptionSupported": True,
                "encryptedAtRest": svc.blobs.encrypted_at_rest,
                "keyVersion": svc.blobs.active_key_id,
                "resourceGoverned": resource_governor is not None,
                "isolation": svc.isolation_note,
            }
        )

    @router.post("", status_code=201)
    async def generate_artifact(request: Request, p: P) -> JSONResponse:
        svc = get_service()
        body = await _json_body(request)
        try:
            req = GenerationRequestV1.model_validate(body).model_copy(update={"taskId": None, "runId": None})
        except ArtifactGenError as exc:
            raise _http(exc) from None
        except ValidationError as exc:
            raise HTTPException(
                422, detail={"error": "INVALID_REQUEST", "fields": [str(e["loc"]) for e in exc.errors()]}
            ) from None
        op_id = req.idempotencyKey or f"artgen:{req.fileName}"
        lease = _admit_governor("build", p, op_id)
        try:
            result = await asyncio.to_thread(svc.generate, p, req)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=op_id, lease_epoch=0)
        return JSONResponse(result, status_code=201)

    @router.get("")
    async def list_artifacts(p: P, limit: int = Query(default=50, ge=1, le=100)) -> JSONResponse:
        svc = get_service()
        items = await asyncio.to_thread(svc.list_artifacts, p, limit=limit)
        return JSONResponse({"artifacts": items})

    @router.get("/{artifact_id}")
    async def get_artifact(artifact_id: str, p: P) -> JSONResponse:
        svc = get_service()
        try:
            res = await asyncio.to_thread(svc.get_artifact, p, artifact_id)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        return JSONResponse(res)

    @router.get("/{artifact_id}/preview")
    async def preview_artifact(
        artifact_id: str,
        p: P,
        mode: str = Query(default="auto", pattern="^(auto|visual)$"),
    ) -> JSONResponse:
        svc = get_service()
        op_id = f"preview:{artifact_id}"
        lease = _admit_governor("parser", p, op_id)
        try:
            res = await asyncio.to_thread(svc.inspect_artifact, p, artifact_id, preview_mode=mode)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=op_id, lease_epoch=0)
        return JSONResponse(
            res,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Content-Security-Policy": "sandbox; default-src 'none'",
            },
        )

    @router.get("/{artifact_id}/download")
    async def download_artifact(artifact_id: str, p: P) -> Response:
        svc = get_service()
        try:
            rec, content = await asyncio.to_thread(svc.download_artifact, p, artifact_id)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        encoded_name = quote(rec.file_name, safe="")
        headers = {
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "sandbox; default-src 'none'",
        }
        return Response(content=content, media_type=rec.mime_type, headers=headers)

    @router.post("/{artifact_id}/revise", status_code=201)
    async def revise_artifact(artifact_id: str, request: Request, p: P) -> JSONResponse:
        svc = get_service()
        body = await _json_body(request)
        try:
            rev = RevisionRequestV1.model_validate(body)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        except ValidationError as exc:
            raise HTTPException(
                422, detail={"error": "INVALID_REQUEST", "fields": [str(e["loc"]) for e in exc.errors()]}
            ) from None
        op_id = rev.idempotencyKey or f"revise:{artifact_id}"
        lease = _admit_governor("build", p, op_id)
        try:
            res = await asyncio.to_thread(svc.revise, p, artifact_id, rev)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=op_id, lease_epoch=0)
        return JSONResponse(res, status_code=201)

    @router.get("/{artifact_id}/compare")
    async def compare_artifacts(
        artifact_id: str,
        p: P,
        other_id: str = Query(..., min_length=1, max_length=128),
    ) -> JSONResponse:
        svc = get_service()
        try:
            res = await asyncio.to_thread(svc.compare_versions, p, artifact_id, other_id)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        return JSONResponse(res)

    @router.post("/{artifact_id}/rollback", status_code=201)
    async def rollback_artifact(artifact_id: str, request: Request, p: P) -> JSONResponse:
        svc = get_service()
        body = await _json_body(request)
        target_version = body.get("targetVersion")
        target_artifact_id = body.get("targetArtifactId")
        idem = body.get("idempotencyKey")
        op_id = str(idem) if idem else f"rollback:{artifact_id}"
        lease = _admit_governor("build", p, op_id)
        try:
            res = await asyncio.to_thread(
                svc.rollback_version,
                p,
                artifact_id,
                target_version=int(target_version) if target_version is not None else None,
                target_artifact_id=str(target_artifact_id) if target_artifact_id is not None else None,
                idempotency_key=str(idem) if idem is not None else None,
            )
        except ArtifactGenError as exc:
            raise _http(exc) from None
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, detail={"error": "INVALID_REQUEST", "message": str(exc)}) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=op_id, lease_epoch=0)
        return JSONResponse(res, status_code=201)

    @router.delete("/{artifact_id}")
    async def revoke_artifact(artifact_id: str, p: P) -> JSONResponse:
        svc = get_service()
        try:
            res = await asyncio.to_thread(svc.revoke_artifact, p, artifact_id)
        except ArtifactGenError as exc:
            raise _http(exc) from None
        return JSONResponse(res)

    return router
