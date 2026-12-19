"""HTTP routes for multimodal ingestion.

The router is built with the API's existing auth dependency so it inherits the
same bearer/session + CSRF rules. Every store call receives the authenticated
principal and applies owner predicates; no tenant or owner id is read from a
request body.
"""

import asyncio
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from aiagent_core.capability_gate import (
    CapabilityDeniedError,
    evaluate_capability,
    require_capability,
)
from aiagent_core.config import max_request_body_bytes
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_core.privacy_storage import is_ephemeral_temp_path, resolve_privacy_storage_root
from aiagent_core.resources import ResourceExhaustedError, ResourceGovernor
from aiagent_multimodal.blobstore import QuarantineBlobStore, load_key_ring_from_env
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
from aiagent_multimodal.limits import MmiLimits, mmi_availability_decision
from aiagent_multimodal.parser_registry import supported_formats
from aiagent_multimodal.parsers.audio_video import AUDIO_VIDEO_FORMATS
from aiagent_multimodal.pipeline import AsrWorkerOnlyParserExecutor, InProcessParserExecutor, ParserExecutor
from aiagent_multimodal.service import MultimodalService, ServiceConfig
from aiagent_multimodal.store import PostgresStore, Principal
from aiagent_multimodal.vision_authority import (
    DurableJobVisionBinding,
    DurableVisionConsentStore,
    InMemoryVisionConsentStore,
    PostgresVisionConsentStore,
    compute_crop_scope_hash,
)
from aiagent_multimodal.vision_fallback import (
    DECISION_PROVIDER_UNAVAILABLE,
    DEFAULT_VISION_CONSENT_SCOPE,
    CropSpec,
    ModelGatewayVisionAdapter,
    VisionConsent,
    VisionConsentVerifier,
    VisionFallbackPolicy,
)
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

_MAX_JSON = 16 * 1024


def resolve_mmi_blob_root(
    *,
    profile: str,
    blob_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve multimodal quarantine blob root using canonical shared storage rules (R16-10)."""
    e = env if env is not None else os.environ
    eff_profile = profile.strip().lower()
    if blob_root is not None:
        if eff_profile == "production" and is_ephemeral_temp_path(blob_root):
            raise HTTPException(
                503,
                detail={
                    "error": "STORAGE_UNCONFIGURED",
                    "message": "MMI storage points to ephemeral temp space in production.",
                },
            )
        return blob_root
    configured = str(e.get("AIAGENT_MMI_BLOB_ROOT", "") or "").strip()
    if configured:
        cand = Path(configured).expanduser()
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
    return Path(tempfile.gettempdir()) / "aiagent-mmi-quarantine"


def _mmi_runtime_probe(eff_profile: str, _env: Mapping[str, str]) -> tuple[bool, str, tuple[str, ...]]:
    allowed, reason = mmi_availability_decision(profile=eff_profile)
    return allowed, reason, () if allowed else (reason.lower(),)


async def production_gate(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Reject the production MMI surface before any request body is read unless ASR worker RPC is ready.

    The router's own get_service() gate runs inside the handler, after FastAPI has
    already consumed a JSON body. When production admission is unavailable,
    returning here keeps untrusted bytes out of the trusted API process.
    Capabilities stays reachable to report admission status.
    """
    path = request.url.path
    if (path == "/v1/multimodal" or path.startswith("/v1/multimodal/")) and path != "/v1/multimodal/capabilities":
        decision = evaluate_capability(
            "multimodal_general",
            profile="production",
            runtime_probe=_mmi_runtime_probe,
        )
        if not decision.allowed:
            return JSONResponse({"detail": {"error": decision.reason}}, status_code=503)
    return await call_next(request)


def _parse_bbox(raw: Any, *, field_name: str) -> tuple[float, float, float, float]:
    if not isinstance(raw, list) or len(raw) != 4:
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    try:
        vals = tuple(float(v) for v in raw)
    except (TypeError, ValueError):
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"}) from None
    x0, y0, x1, y1 = vals
    if any(v < 0.0 or v > 1.0 for v in vals) or x1 <= x0 or y1 <= y0:
        raise HTTPException(422, detail={"error": f"INVALID_{field_name.upper()}"})
    return (x0, y0, x1, y1)


def _parse_redaction_boxes(raw: Any) -> tuple[tuple[float, float, float, float], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > 64:
        raise HTTPException(422, detail={"error": "INVALID_VISION_REDACTION_BOXES"})
    return tuple(_parse_bbox(item, field_name="VISION_REDACTION_BOXES") for item in raw)


def _parse_vision_crops(raw: Any) -> list[CropSpec] | None:
    if raw is None:
        return None
    if not isinstance(raw, list) or len(raw) > 16:
        raise HTTPException(422, detail={"error": "INVALID_VISION_CROPS"})
    crops: list[CropSpec] = []
    for idx, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise HTTPException(422, detail={"error": "INVALID_VISION_CROPS"})
        crop_id = item.get("cropId") or f"crop:{idx}"
        if not isinstance(crop_id, str) or not crop_id.strip() or len(crop_id) > 128:
            raise HTTPException(422, detail={"error": "INVALID_VISION_CROPS"})
        bbox = (
            _parse_bbox(item["normalizedBbox"], field_name="VISION_CROPS")
            if "normalizedBbox" in item and item["normalizedBbox"] is not None
            else (0.0, 0.0, 1.0, 1.0)
        )
        redactions = _parse_redaction_boxes(item.get("redactedRegions"))
        page1 = item.get("page1")
        if page1 is not None and (type(page1) is not int or page1 < 1):
            raise HTTPException(422, detail={"error": "INVALID_VISION_CROPS"})
        crops.append(
            CropSpec(
                crop_id=crop_id.strip(),
                normalized_bbox=bbox,
                redacted_regions=redactions,
                page1=page1,
            )
        )
    return crops


def _parse_vision_consent(raw: Any, principal: Principal, *, artifact_id: str | None = None) -> VisionConsent | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    granted = raw.get("granted", False)
    if type(granted) is not bool:
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    token = raw.get("consentToken", "")
    if not isinstance(token, str) or len(token) > 4096:
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    raw_policies = raw.get("consentedRetentionPolicies", [])
    if not isinstance(raw_policies, list) or any(not isinstance(x, str) or len(x) > 64 for x in raw_policies):
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    provider_id = raw.get("providerId")
    if provider_id is not None and (not isinstance(provider_id, str) or len(provider_id) > 128):
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    scope = raw.get("scope", DEFAULT_VISION_CONSENT_SCOPE)
    if not isinstance(scope, str) or not scope.strip() or len(scope) > 64:
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    expires_at = raw.get("expiresAt")
    if expires_at is not None and (not isinstance(expires_at, str) or len(expires_at) > 64):
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    consent_id = raw.get("consentId")
    if consent_id is not None and (not isinstance(consent_id, str) or len(consent_id) > 128):
        raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT"})
    # Always bind principal identity from authenticated scope, never from request body.
    return VisionConsent(
        granted=granted,
        consent_token=token,
        consented_retention_policies=tuple(raw_policies),
        granted_by_user_id=principal.owner_user_id,
        tenant_id=principal.tenant_id,
        workspace_id=principal.workspace_id,
        artifact_id=artifact_id,
        provider_id=provider_id,
        scope=scope.strip(),
        expires_at=expires_at,
        consent_id=consent_id,
    )


def build_router(
    get_db: Callable[[], Any],
    auth_scope: Callable[..., Any],
    *,
    blob_root: Path | None = None,
    executor: ParserExecutor | None = None,
    allow_inprocess: bool | None = None,
    profile: str = "test",
    resource_governor: ResourceGovernor | None = None,
    vision_gateway: ModelGatewayVisionAdapter | None = None,
    vision_policy: VisionFallbackPolicy | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/multimodal", tags=["multimodal"])
    lock = threading.Lock()
    holder: dict[str, MultimodalService] = {}
    # Transient in-process cache ONLY for raw consent tokens submitted during create_job
    # so plaintext tokens are never written to PostgreSQL; durable consent state, crop
    # bindings, and revocations ALWAYS live in PostgreSQL (agent.vision_consents &
    # agent.mmi_job_vision_bindings).
    transient_job_tokens: dict[tuple[str, str, str], tuple[str, float]] = {}
    _TRANSIENT_TOKEN_MAX = 1024
    _TRANSIENT_TOKEN_TTL_S = 1800.0

    def _put_transient_token(key: tuple[str, str, str], tok: str) -> None:
        now_m = time.monotonic()
        with lock:
            expired = [k for k, (_t, exp) in transient_job_tokens.items() if exp <= now_m]
            for k in expired:
                transient_job_tokens.pop(k, None)
            while len(transient_job_tokens) >= _TRANSIENT_TOKEN_MAX:
                oldest = next(iter(transient_job_tokens))
                transient_job_tokens.pop(oldest, None)
            transient_job_tokens[key] = (tok, now_m + _TRANSIENT_TOKEN_TTL_S)

    def _pop_transient_token(key: tuple[str, str, str]) -> str:
        now_m = time.monotonic()
        with lock:
            item = transient_job_tokens.pop(key, None)
        if item is None:
            return ""
        tok, exp = item
        return tok if exp > now_m else ""

    fallback_consent_store = InMemoryVisionConsentStore()

    def _consent_store() -> DurableVisionConsentStore:
        db = get_db()
        if db is None:
            if profile == "production":
                raise HTTPException(503, detail={"error": "VISION_CONSENT_STORE_UNAVAILABLE"})
            return fallback_consent_store
        return PostgresVisionConsentStore(db)

    def _consent_verifier() -> VisionConsentVerifier:
        try:
            return VisionConsentVerifier(consent_store=_consent_store(), profile=profile)
        except ValueError as exc:
            raise HTTPException(
                503,
                detail={"error": "VISION_CONSENT_SECRET_UNCONFIGURED", "message": str(exc)},
            ) from None

    def _external_vision_capability(*, allow_ready: bool) -> tuple[bool, dict[str, Any]]:
        eff_policy = vision_policy or (vision_gateway.policy if vision_gateway is not None else VisionFallbackPolicy())
        if not allow_ready or vision_gateway is None:
            return False, eff_policy.to_capability_dict(enabled=False, reason=DECISION_PROVIDER_UNAVAILABLE)
        return vision_gateway.capability_metadata()

    def _root() -> Path:
        return resolve_mmi_blob_root(profile=profile, blob_root=blob_root)

    def get_service() -> MultimodalService:
        try:
            decision = require_capability(
                "multimodal_general",
                profile=profile,
                runtime_probe=_mmi_runtime_probe,
            )
        except CapabilityDeniedError as exc:
            # Production stays closed unless isolated ASR worker RPC is configured.
            raise HTTPException(exc.http_status, detail={"error": exc.reason}) from None
        reason = decision.reason
        with lock:
            if "service" not in holder:
                import os

                chosen = executor
                if chosen is None:
                    if profile == "production" and reason == "OK_ASR_WORKER_ONLY":
                        chosen = AsrWorkerOnlyParserExecutor()
                    elif profile == "production" and reason in {"OK_ISOLATED_PARSER", "OK_UNLOCK_ALL"}:
                        # Refuse InProcessParserExecutor unconditionally in production (R15-SEC-002).
                        strict_linux = os.environ.get("AIAGENT_MMI_STRICT_LINUX_JAIL", "0") == "1"
                        chosen = SubprocessJailParserExecutor(strict_linux=strict_linux)
                    elif profile == "production":
                        chosen = None
                    else:
                        enabled = allow_inprocess
                        if enabled is None:
                            enabled = os.environ.get("AIAGENT_MMI_ALLOW_INPROCESS") == "1"
                        if enabled:
                            chosen = InProcessParserExecutor()
                        elif os.environ.get("AIAGENT_MMI_ALLOW_SUBPROCESS_JAIL", "1") == "1":
                            strict_linux = os.environ.get("AIAGENT_MMI_STRICT_LINUX_JAIL", "0") == "1"
                            chosen = SubprocessJailParserExecutor(strict_linux=strict_linux)
                if profile == "production":
                    if reason == "OK_ASR_WORKER_ONLY":
                        if not isinstance(chosen, AsrWorkerOnlyParserExecutor):
                            raise HTTPException(503, detail={"error": "NON_ISOLATED_EXECUTOR_REJECTED"})
                    elif chosen is not None and (
                        isinstance(chosen, InProcessParserExecutor)
                        or (
                            reason != "OK_UNLOCK_ALL"
                            and not isinstance(chosen, AsrWorkerOnlyParserExecutor)
                            and getattr(chosen, "is_trusted_isolated_executor", False) is not True
                        )
                    ):
                        raise HTTPException(503, detail={"error": "NON_ISOLATED_EXECUTOR_REJECTED"})
                limits = MmiLimits()
                keyring = load_key_ring_from_env(profile=profile)
                blobs = QuarantineBlobStore(
                    _root(),
                    max_file_bytes=limits.max_file_bytes,
                    encryption_keys=keyring[0] if keyring is not None else None,
                    active_key_id=keyring[1] if keyring is not None else None,
                )
                note = ""
                if isinstance(chosen, AsrWorkerOnlyParserExecutor):
                    note = "isolated ASR worker RPC (audio/video only)"
                elif isinstance(chosen, InProcessParserExecutor):
                    note = "in-process executor is development-only; production requires an isolated worker"
                elif isinstance(chosen, SubprocessJailParserExecutor):
                    note = f"isolated child worker ({chosen.isolation_label})"
                db = get_db()
                if (
                    vision_gateway is not None
                    and getattr(vision_gateway.consent_verifier, "consent_store", None) is None
                ):
                    vision_gateway.consent_verifier.consent_store = _consent_store()
                holder["service"] = MultimodalService(
                    store=PostgresStore(db),
                    blobs=blobs,
                    executor=chosen,
                    limits=limits,
                    config=ServiceConfig.from_env(),
                    isolation_note=note,
                    evidence_store=CanonicalEvidenceStore(
                        db=db,
                        profile=profile,
                        encryption_keys=keyring[0] if keyring is not None else None,
                        active_key_id=keyring[1] if keyring is not None else None,
                    ),
                    vision_gateway=vision_gateway,
                    vision_policy=vision_policy,
                    profile=profile,
                )
            return holder["service"]

    async def principal(s: Annotated[Any, Depends(auth_scope)]) -> Principal:
        return Principal(str(s.tenant_id), str(s.user_id), str(s.workspace_id))

    P = Annotated[Principal, Depends(principal)]

    def _http(exc: MmiError) -> HTTPException:
        detail: dict[str, Any] = {"error": exc.code}
        if exc.retryable:
            detail["retryable"] = True
        return HTTPException(exc.http_status, detail=detail)

    async def _json(request: Request) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > _MAX_JSON:
            raise HTTPException(413, detail={"error": "MAX_INPUT"})
        import json

        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        return body

    def _string(body: dict[str, Any], key: str, *, max_len: int = 512, required: bool = True) -> str:
        value = body.get(key)
        if value is None and not required:
            return ""
        if not isinstance(value, str) or not value or len(value) > max_len:
            raise HTTPException(422, detail={"error": f"INVALID_{key.upper()}"})
        return value

    def _flag(body: dict[str, Any], key: str) -> bool:
        value = body.get(key, False)
        if type(value) is not bool:
            raise HTTPException(422, detail={"error": f"INVALID_{key.upper()}"})
        return value

    _unsupported_formats = ["html", "doc", "xls", "ppt", "docm", "xlsm", "pptm", "svg", "zip", "rtf"]

    def _upload_limits_fields(limits: MmiLimits, chunk_bytes: int) -> dict[str, Any]:
        eff_chunk = min(max(chunk_bytes, 1), 1 << 20)
        req_max = max_request_body_bytes()
        upload_limits = {
            "maxFileBytes": limits.max_file_bytes,
            "maxTaskBytes": limits.max_task_bytes,
            "maxTaskFiles": limits.max_task_files,
            "maxChunkBytes": eff_chunk,
            "maxRequestBytes": req_max,
        }
        return {
            **upload_limits,
            "uploadLimits": upload_limits,
        }

    @router.get("/capabilities")
    async def capabilities(_p: P) -> JSONResponse:
        decision = evaluate_capability(
            "multimodal_general",
            profile=profile,
            runtime_probe=_mmi_runtime_probe,
        )
        if profile == "production":
            ext_vision_ready, ext_vision_policy = _external_vision_capability(allow_ready=False)
            if decision.allowed and decision.reason == "OK_ASR_WORKER_ONLY":
                keyring = load_key_ring_from_env(profile=profile)
                return JSONResponse(
                    {
                        "parserIsolation": "asr_worker_rpc",
                        "externalVision": ext_vision_ready,
                        "externalVisionPolicy": ext_vision_policy,
                        "localOcr": "unavailable",
                        "encryptedAtRest": keyring is not None,
                        "supportedFormats": sorted(AUDIO_VIDEO_FORMATS),
                        "unsupportedFormats": _unsupported_formats,
                        "ocrVerificationPolicy": "unverified_without_independent_verification",
                        "formulaEvaluationPolicy": "unknown_unless_independently_evaluated",
                        "resourceGoverned": resource_governor is not None,
                        "capabilityGate": decision.to_dict(),
                        **_upload_limits_fields(MmiLimits(), ServiceConfig.from_env().chunk_bytes),
                        "note": "isolated ASR worker RPC (audio/video only)",
                    }
                )
            if decision.allowed and decision.reason == "OK_ISOLATED_PARSER":
                keyring = load_key_ring_from_env(profile=profile)
                return JSONResponse(
                    {
                        "parserIsolation": "subprocess_jail",
                        "externalVision": ext_vision_ready,
                        "externalVisionPolicy": ext_vision_policy,
                        "localOcr": "tesseract" if shutil.which("tesseract") else "unavailable",
                        "encryptedAtRest": keyring is not None,
                        "supportedFormats": sorted(
                            {
                                "pdf",
                                "png",
                                "jpeg",
                                "webp",
                                "docx",
                                "xlsx",
                                "pptx",
                                "csv",
                                "txt",
                                "md",
                                *AUDIO_VIDEO_FORMATS,
                            }
                        ),
                        "unsupportedFormats": _unsupported_formats,
                        "ocrVerificationPolicy": "unverified_without_independent_verification",
                        "formulaEvaluationPolicy": "unknown_unless_independently_evaluated",
                        "resourceGoverned": resource_governor is not None,
                        "capabilityGate": decision.to_dict(),
                        **_upload_limits_fields(MmiLimits(), ServiceConfig.from_env().chunk_bytes),
                        "note": "attested isolated parser sandbox active in production",
                    }
                )
            return JSONResponse(
                {
                    "parserIsolation": "unavailable",
                    "externalVision": ext_vision_ready,
                    "externalVisionPolicy": ext_vision_policy,
                    "localOcr": "unavailable",
                    "encryptedAtRest": False,
                    "supportedFormats": [],
                    "unsupportedFormats": _unsupported_formats,
                    "ocrVerificationPolicy": "unverified_without_independent_verification",
                    "formulaEvaluationPolicy": "unknown_unless_independently_evaluated",
                    "resourceGoverned": resource_governor is not None,
                    "capabilityGate": decision.to_dict(),
                    **_upload_limits_fields(MmiLimits(), ServiceConfig.from_env().chunk_bytes),
                    "note": "production multimodal admission is disabled until an attested isolated worker exists",
                }
            )
        service = get_service()
        if service.pipeline is None:
            isolation = "unavailable"
        elif isinstance(service.executor, AsrWorkerOnlyParserExecutor):
            isolation = "asr_worker_rpc"
        elif isinstance(service.executor, InProcessParserExecutor):
            isolation = "in_process_dev"
        elif isinstance(service.executor, SubprocessJailParserExecutor):
            isolation = service.executor.isolation_label
        else:
            # A custom executor's OS-level confinement is not attested here.
            isolation = "unverified"
        ext_vision_ready, ext_vision_policy = _external_vision_capability(allow_ready=service.pipeline is not None)
        return JSONResponse(
            {
                "parserIsolation": isolation,
                "externalVision": ext_vision_ready,
                "externalVisionPolicy": ext_vision_policy,
                "localOcr": "optional",
                "encryptedAtRest": service.blobs.encrypted_at_rest,
                "supportedFormats": sorted(supported_formats()),
                "unsupportedFormats": _unsupported_formats,
                "ocrVerificationPolicy": "unverified_without_independent_verification",
                "formulaEvaluationPolicy": "unknown_unless_independently_evaluated",
                "resourceGoverned": resource_governor is not None,
                "capabilityGate": decision.to_dict(),
                **_upload_limits_fields(service.limits, service.config.chunk_bytes),
                "note": service.isolation_note,
            }
        )

    @router.post("/uploads", status_code=201)
    async def begin_upload(request: Request, p: P) -> JSONResponse:
        body = await _json(request)
        expected_bytes = body.get("byteLength")
        if type(expected_bytes) is not int or expected_bytes < 0:
            raise HTTPException(422, detail={"error": "INVALID_BYTELENGTH"})
        service = get_service()
        try:
            result = await asyncio.to_thread(
                service.begin_upload,
                p,
                original_filename=_string(body, "fileName", max_len=255),
                declared_media_type=_string(body, "declaredMediaType", max_len=128, required=False)
                or "application/octet-stream",
                expected_bytes=expected_bytes,
                content_sha256=_string(body, "sha256", max_len=64),
                idempotency_key=_string(body, "idempotencyKey", max_len=256),
            )
        except MmiError as exc:
            raise _http(exc) from None
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"}) from None
        return JSONResponse(result, status_code=201)

    @router.put("/uploads/{upload_id}/chunks/{index}")
    async def put_chunk(
        upload_id: str,
        index: int,
        request: Request,
        p: P,
        x_chunk_sha256: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        if index < 0 or index > 65535:
            raise HTTPException(422, detail={"error": "INVALID_CHUNK_INDEX"})
        service = get_service()
        max_chunk_bytes = min(max(service.config.chunk_bytes, 1), 1 << 20)
        total = 0
        parts: list[bytes] = []
        async for part in request.stream():
            total += len(part)
            if total > max_chunk_bytes:
                raise HTTPException(413, detail={"error": "MAX_INPUT", "maxChunkBytes": max_chunk_bytes})
            parts.append(part)
        if not parts:
            raise HTTPException(422, detail={"error": "EMPTY_CHUNK"})
        try:
            result = await asyncio.to_thread(service.put_chunk, p, upload_id, index, b"".join(parts), x_chunk_sha256)
        except MmiError as exc:
            raise _http(exc) from None
        return JSONResponse(result)

    @router.post("/uploads/{upload_id}/complete")
    async def complete_upload(upload_id: str, p: P) -> JSONResponse:
        try:
            result = await asyncio.to_thread(get_service().complete_upload, p, upload_id)
        except MmiError as exc:
            raise _http(exc) from None
        return JSONResponse(result)

    @router.get("/artifacts/{artifact_id}")
    async def get_artifact(artifact_id: str, p: P) -> JSONResponse:
        try:
            return JSONResponse(await asyncio.to_thread(get_service().get_artifact, p, artifact_id))
        except MmiError as exc:
            raise _http(exc) from None

    @router.delete("/artifacts/{artifact_id}")
    async def revoke_artifact(artifact_id: str, p: P) -> JSONResponse:
        try:
            return JSONResponse(await asyncio.to_thread(get_service().revoke_artifact, p, artifact_id))
        except MmiError as exc:
            raise _http(exc) from None

    @router.post("/artifacts/{artifact_id}/jobs", status_code=202)
    async def create_job(artifact_id: str, request: Request, p: P) -> JSONResponse:
        body = await _json(request)
        service = get_service()
        if service.pipeline is None:
            raise HTTPException(503, detail={"error": "PARSER_ISOLATION_UNAVAILABLE"})
        fields = body.get("requestedFields", ["amount"])
        if (
            not isinstance(fields, list)
            or not fields
            or len(fields) > 16
            or any(not isinstance(f, str) or not f or len(f) > 128 for f in fields)
        ):
            raise HTTPException(422, detail={"error": "INVALID_REQUESTED_FIELDS"})
        locale = body.get("preferredLocale")
        if locale is not None and (not isinstance(locale, str) or len(locale) > 35):
            raise HTTPException(422, detail={"error": "INVALID_PREFERRED_LOCALE"})
        allow_external_vision = _flag(body, "allowExternalVision")
        vision_consent = _parse_vision_consent(body.get("visionConsent"), p, artifact_id=artifact_id)
        vision_crops = _parse_vision_crops(body.get("visionCrops"))
        vision_redaction_boxes = _parse_redaction_boxes(body.get("visionRedactionBoxes"))
        try:
            artifact = service.get_artifact(p, artifact_id)
            request_v1 = MmiRequestV1(
                source_artifact_id=artifact_id,
                source=MmiSource(kind="user_upload", acquired_at=artifact["createdAt"]),
                requested_fields=tuple(fields),
                preferred_locale=locale,
                allow_local_ocr=_flag(body, "allowLocalOcr"),
                allow_external_vision=allow_external_vision,
                idempotency_key=_string(body, "idempotencyKey", max_len=256),
                deadline_at=(datetime.now(UTC) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
            )
            job = await asyncio.to_thread(
                service.start_parse,
                p,
                artifact_id,
                request=request_v1,
                idempotency_key=request_v1.idempotency_key,
            )
            if vision_consent is not None or vision_crops is not None or vision_redaction_boxes:
                store = _consent_store()
                crops_payload = tuple(
                    {
                        "cropId": c.crop_id,
                        "normalizedBbox": list(c.normalized_bbox),
                        "redactedRegions": [list(r) for r in c.redacted_regions],
                        "page1": c.page1,
                    }
                    for c in (vision_crops or ())
                )
                binding = DurableJobVisionBinding(
                    tenant_id=p.tenant_id,
                    job_id=job.id,
                    owner_user_id=p.owner_user_id,
                    workspace_id=p.workspace_id,
                    artifact_id=artifact_id,
                    content_hash=str(artifact.get("sha256") or artifact.get("contentSha256") or ("0" * 64)),
                    consent_id=vision_consent.consent_id if vision_consent is not None else None,
                    provider_id=vision_consent.provider_id if vision_consent is not None else None,
                    crop_specs=crops_payload,
                    redaction_boxes=tuple(vision_redaction_boxes),
                    crop_scope_hash=compute_crop_scope_hash(crops_payload, vision_redaction_boxes),
                )
                await asyncio.to_thread(store.save_job_binding, binding)
                if vision_consent is not None and vision_consent.consent_token:
                    _put_transient_token((p.tenant_id, p.owner_user_id, job.id), vision_consent.consent_token)
        except MmiError as exc:
            raise _http(exc) from None
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"}) from None
        return JSONResponse(await asyncio.to_thread(service.get_job, p, job.id), status_code=202)

    @router.post("/jobs/{job_id}/run")
    async def run_job(job_id: str, request: Request, p: P) -> JSONResponse:
        service = get_service()
        if service.pipeline is None:
            raise HTTPException(503, detail={"error": "PARSER_ISOLATION_UNAVAILABLE"})
        body = await _json(request)
        durable_binding = await asyncio.to_thread(_consent_store().get_job_binding, p.tenant_id, job_id)
        if durable_binding is not None and durable_binding.owner_user_id != p.owner_user_id:
            durable_binding = None
        cached_tok = _pop_transient_token((p.tenant_id, p.owner_user_id, job_id))
        if "visionConsent" in body:
            vision_consent = _parse_vision_consent(
                body.get("visionConsent"),
                p,
                artifact_id=durable_binding.artifact_id if durable_binding is not None else None,
            )
        elif durable_binding is not None and durable_binding.consent_id:
            stored_consent = await asyncio.to_thread(
                _consent_store().get_consent, p.tenant_id, durable_binding.consent_id
            )
            if stored_consent is not None:
                vision_consent = VisionConsent(
                    granted=stored_consent.revoked_at is None,
                    consent_token=cached_tok,
                    consented_retention_policies=stored_consent.retention_policies,
                    granted_by_user_id=p.owner_user_id,
                    tenant_id=p.tenant_id,
                    workspace_id=p.workspace_id,
                    artifact_id=durable_binding.artifact_id,
                    provider_id=stored_consent.provider_id,
                    scope=stored_consent.scope,
                    expires_at=stored_consent.expires_at,
                    consent_id=stored_consent.consent_id,
                    content_hash=stored_consent.content_hash,
                    crop_scope_hash=stored_consent.crop_scope_hash,
                )
            elif cached_tok:
                vision_consent = VisionConsent(
                    granted=True,
                    consent_token=cached_tok,
                    granted_by_user_id=p.owner_user_id,
                    tenant_id=p.tenant_id,
                    workspace_id=p.workspace_id,
                    artifact_id=durable_binding.artifact_id,
                    provider_id=durable_binding.provider_id,
                    consent_id=durable_binding.consent_id,
                    content_hash=durable_binding.content_hash or None,
                    crop_scope_hash=durable_binding.crop_scope_hash or None,
                )
            else:
                vision_consent = None
        elif durable_binding is not None and cached_tok:
            vision_consent = VisionConsent(
                granted=True,
                consent_token=cached_tok,
                granted_by_user_id=p.owner_user_id,
                tenant_id=p.tenant_id,
                workspace_id=p.workspace_id,
                artifact_id=durable_binding.artifact_id,
                provider_id=durable_binding.provider_id,
                content_hash=durable_binding.content_hash or None,
                crop_scope_hash=durable_binding.crop_scope_hash or None,
            )
        else:
            vision_consent = None

        if "visionCrops" in body:
            vision_crops = _parse_vision_crops(body.get("visionCrops"))
        elif durable_binding is not None and durable_binding.crop_specs:
            vision_crops = _parse_vision_crops(list(durable_binding.crop_specs))
        else:
            vision_crops = None

        if "visionRedactionBoxes" in body:
            vision_redaction_boxes = _parse_redaction_boxes(body.get("visionRedactionBoxes"))
        elif durable_binding is not None and durable_binding.redaction_boxes:
            vision_redaction_boxes = tuple(durable_binding.redaction_boxes)
        else:
            vision_redaction_boxes = ()
        lease = None
        if resource_governor is not None:
            try:
                lease = resource_governor.admit(
                    "parser",
                    owner_key=f"{p.tenant_id}:{p.owner_user_id}",
                    task_id=job_id,
                    run_id=job_id,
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
        try:
            # Parsing and verification are CPU/IO-bound synchronous code. Running them
            # directly in the event loop would stall every other request in this worker.
            await asyncio.to_thread(
                service.run_job,
                p,
                job_id,
                vision_consent=vision_consent,
                vision_crops=vision_crops,
                vision_redaction_boxes=vision_redaction_boxes,
            )
            return JSONResponse(await asyncio.to_thread(service.get_job, p, job_id))
        except MmiError as exc:
            raise _http(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=job_id, lease_epoch=0)

    @router.get("/jobs/{job_id}")
    async def get_job(job_id: str, p: P) -> JSONResponse:
        try:
            return JSONResponse(await asyncio.to_thread(get_service().get_job, p, job_id))
        except MmiError as exc:
            raise _http(exc) from None

    @router.post("/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str, p: P) -> JSONResponse:
        try:
            return JSONResponse(await asyncio.to_thread(get_service().cancel_job, p, job_id))
        except MmiError as exc:
            raise _http(exc) from None

    @router.get("/artifacts/{artifact_id}/context")
    async def context(artifact_id: str, p: P, q: str = "", limit: int = 8) -> JSONResponse:
        if len(q) > 2_000 or limit < 1 or limit > 50:
            raise HTTPException(422, detail={"error": "INVALID_QUERY"})
        try:
            return JSONResponse(await asyncio.to_thread(get_service().retrieve, p, artifact_id, q, limit=limit))
        except MmiError as exc:
            raise _http(exc) from None

    @router.post("/artifacts/{artifact_id}/answer")
    async def answer(artifact_id: str, request: Request, p: P) -> JSONResponse:
        body = await _json(request)
        question = _string(body, "question", max_len=2_000)
        try:
            return JSONResponse(await asyncio.to_thread(get_service().ask, p, artifact_id, question))
        except MmiError as exc:
            raise _http(exc) from None

    @router.get("/jobs/{job_id}/citations")
    async def citations(job_id: str, p: P) -> JSONResponse:
        try:
            citations = await asyncio.to_thread(get_service().citations, p, job_id)
            return JSONResponse({"jobId": job_id, "citations": citations})
        except MmiError as exc:
            raise _http(exc) from None

    @router.post("/maintenance/purge")
    async def purge_expired(p: P) -> JSONResponse:
        try:
            purged = await asyncio.to_thread(get_service().purge_expired, p)
            return JSONResponse({"purged": purged})
        except MmiError as exc:
            raise _http(exc) from None

    @router.post("/vision/consents", status_code=201)
    async def issue_vision_consent(request: Request, p: P) -> JSONResponse:
        body = await _json(request)
        artifact_id = _string(body, "artifactId", max_len=128)
        provider_id = _string(body, "providerId", max_len=128)
        scope_val = _string(body, "scope", max_len=64, required=False) or DEFAULT_VISION_CONSENT_SCOPE
        policy_rev = _string(body, "policyRevision", max_len=128, required=False) or "policy:default"
        raw_policies = body.get("consentedRetentionPolicies", [])
        if not isinstance(raw_policies, list) or any(not isinstance(x, str) or len(x) > 64 for x in raw_policies):
            raise HTTPException(422, detail={"error": "INVALID_RETENTION_POLICIES"})
        ttl_raw = body.get("ttlSeconds", 300)
        if type(ttl_raw) is not int or ttl_raw < 1 or ttl_raw > 86400:
            raise HTTPException(422, detail={"error": "INVALID_TTL_SECONDS"})
        vision_crops = _parse_vision_crops(body.get("visionCrops"))
        service = get_service()
        try:
            artifact = await asyncio.to_thread(service.get_artifact, p, artifact_id)
        except MmiError as exc:
            raise _http(exc) from None
        verifier = _consent_verifier()
        crop_hash = compute_crop_scope_hash(vision_crops or ()) if vision_crops else None
        raw_crev = body.get("consentRevision", 1)
        try:
            if isinstance(raw_crev, bool):
                raise ValueError("consentRevision cannot be bool")
            consent_rev = int(raw_crev)
            if consent_rev < 1:
                raise ValueError("consentRevision must be >= 1")
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_CONSENT_REVISION"}) from None
        try:
            consent = await asyncio.to_thread(
                verifier.issue_consent,
                user_id=p.owner_user_id,
                tenant_id=p.tenant_id,
                workspace_id=p.workspace_id,
                artifact_id=artifact_id,
                provider_id=provider_id,
                scope=scope_val,
                ttl_seconds=ttl_raw,
                consented_retention_policies=raw_policies,
                content_hash=str(artifact.get("sha256") or ""),
                crop_scope_hash=crop_hash,
                policy_revision=policy_rev,
                issuer_id=p.owner_user_id,
                approver_id=p.owner_user_id,
                consent_revision=consent_rev,
            )
        except ValueError as exc:
            raise HTTPException(422, detail={"error": "INVALID_VISION_CONSENT", "message": str(exc)}) from None
        return JSONResponse(
            {
                "consentId": consent.consent_id,
                "consentToken": consent.consent_token,
                "artifactId": consent.artifact_id,
                "providerId": consent.provider_id,
                "scope": consent.scope,
                "contentHash": consent.content_hash,
                "cropScopeHash": consent.crop_scope_hash,
                "consentedRetentionPolicies": list(consent.consented_retention_policies),
                "expiresAt": consent.expires_at,
                "policyRevision": policy_rev,
                "consentRevision": consent_rev,
            },
            status_code=201,
        )

    @router.delete("/vision/consents/{consent_id}")
    async def revoke_vision_consent(consent_id: str, p: P) -> JSONResponse:
        if not consent_id or len(consent_id) > 128:
            raise HTTPException(422, detail={"error": "INVALID_CONSENT_ID"})
        store = _consent_store()
        existing = await asyncio.to_thread(store.get_consent, p.tenant_id, consent_id)
        if existing is None or existing.owner_user_id != p.owner_user_id:
            raise HTTPException(404, detail={"error": "CONSENT_NOT_FOUND"})
        revoked = await asyncio.to_thread(
            store.revoke_consent,
            tenant_id=p.tenant_id,
            consent_id=consent_id,
            reason="user_revoked",
        )
        if not revoked:
            raise HTTPException(404, detail={"error": "CONSENT_NOT_FOUND"})
        return JSONResponse({"consentId": consent_id, "revoked": True})

    return router
