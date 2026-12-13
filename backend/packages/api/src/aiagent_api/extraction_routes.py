"""Owner-scoped HTTP routes for AI-06 Web Extraction Engine.

All routes use the API's authenticated `scope` dependency (bearer/session + CSRF).
Tenant/owner/workspace are derived exclusively from the authenticated Scope; cross-owner
artifacts and jobs return 404 (`NOT_FOUND`). Untrusted HTML is never parsed in the API
process; all parsing is delegated to `SubprocessWebExtractionWorker`.
"""

import asyncio
import base64
import json
import threading
from collections.abc import Callable, Mapping
from typing import Annotated, Any

from aiagent_core.capability_gate import (
    CapabilityDeniedError,
    evaluate_capability,
    require_capability,
)
from aiagent_core.resources import ResourceExhaustedError, ResourceGovernor
from aiagent_web_extraction import PARSER_NAME, PARSER_VERSION
from aiagent_web_extraction.adapters import (
    CANONICAL_EVIDENCE_STORAGE_OWNER,
    canonical_evidence_reference,
    project_to_camp_g_evidence,
    to_evidence_records,
    to_observation_records,
)
from aiagent_web_extraction.contracts import (
    DEFAULT_LIMITS,
    TRUST_LEVEL_UNTRUSTED_WEB,
    ExpectedFieldSpec,
    ResponseArtifact,
    SelectorQuery,
    WebExtractionError,
    build_web_extraction_artifact,
)
from aiagent_web_extraction.service import (
    OwnerPrincipal,
    PostgresWebArtifactStore,
    WebExtractionService,
    evaluate_web_extraction_production_gates,
    load_web_artifact_key_ring,
    web_extraction_availability_decision,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

_MAX_JSON_BODY = 5 * 1024 * 1024  # allow up to 4 MiB HTML + JSON envelope overhead


def _web_extraction_runtime_probe(eff_profile: str, env: Mapping[str, str]) -> tuple[bool, str, tuple[str, ...]]:
    if eff_profile.strip().lower() == "production":
        return evaluate_web_extraction_production_gates(env=env)
    allowed, reason = web_extraction_availability_decision(profile=eff_profile, env=env)
    return allowed, reason, () if allowed else (reason.lower(),)


def build_extraction_router(
    auth_scope: Callable[..., Any],
    *,
    get_db: Callable[[], Any] | None = None,
    service: WebExtractionService | None = None,
    profile: str = "test",
    resource_governor: ResourceGovernor | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/web-extraction", tags=["web-extraction"])
    lock = threading.Lock()
    holder: dict[str, WebExtractionService] = {}
    if service is not None:
        holder["service"] = service

    def _service() -> WebExtractionService:
        try:
            require_capability(
                "web_extraction",
                profile=profile,
                runtime_probe=_web_extraction_runtime_probe,
            )
        except CapabilityDeniedError as exc:
            raise HTTPException(exc.http_status, detail={"error": exc.reason}) from None
        with lock:
            if "service" not in holder:
                if get_db is not None:
                    db = get_db()
                    if db is not None:
                        holder["service"] = WebExtractionService(
                            store=PostgresWebArtifactStore(
                                db,
                                key_ring=load_web_artifact_key_ring(profile=profile),
                            )
                        )
                    else:
                        holder["service"] = WebExtractionService()
                else:
                    holder["service"] = WebExtractionService()
            return holder["service"]

    async def _principal(s: Annotated[Any, Depends(auth_scope)]) -> OwnerPrincipal:
        return OwnerPrincipal(str(s.tenant_id), str(s.user_id), str(s.workspace_id))

    P = Annotated[OwnerPrincipal, Depends(_principal)]

    def _http_err(exc: WebExtractionError) -> HTTPException:
        detail: dict[str, Any] = {"error": exc.code}
        if exc.detail and exc.http_status != 404:
            detail["message"] = exc.detail
        if exc.retryable:
            detail["retryable"] = True
        return HTTPException(exc.http_status, detail=detail)

    def _admit_parser(p: OwnerPrincipal, op_id: str) -> Any:
        if resource_governor is None:
            return None
        try:
            return resource_governor.admit(
                "parser",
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

    async def _read_json(request: Request) -> dict[str, Any]:
        raw_cl = request.headers.get("content-length")
        if raw_cl is not None:
            try:
                if int(raw_cl) > _MAX_JSON_BODY:
                    raise HTTPException(413, detail={"error": "INPUT_TOO_LARGE"})
            except ValueError:
                raise HTTPException(400, detail={"error": "INVALID_CONTENT_LENGTH"}) from None
        buf = bytearray()
        async for chunk in request.stream():
            if len(buf) + len(chunk) > _MAX_JSON_BODY:
                raise HTTPException(413, detail={"error": "INPUT_TOO_LARGE"})
            buf.extend(chunk)
        raw = bytes(buf)
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(data, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        return data

    def _parse_extract_options(body: dict[str, Any]) -> dict[str, Any]:
        raw_ef = body.get("expectedFields") or ()
        raw_sq = body.get("selectors") or ()
        if not isinstance(raw_ef, list | tuple) or not isinstance(raw_sq, list | tuple):
            raise WebExtractionError("INVALID_REQUEST", "expectedFields/selectors must be arrays")
        expected_fields = tuple(ExpectedFieldSpec.from_dict(x) for x in raw_ef if isinstance(x, dict))
        selectors = tuple(SelectorQuery.from_dict(x) for x in raw_sq if isinstance(x, dict))
        locale_hint = str(body["localeHint"]) if isinstance(body.get("localeHint"), str) else None
        timezone_hint = str(body["timezoneHint"]) if isinstance(body.get("timezoneHint"), str) else None
        char_budget = int(body.get("charBudget", 16_384))
        token_budget = int(body.get("tokenBudget", 4_096))
        max_claims = int(body.get("maxClaims", 100))
        return {
            "expected_fields": expected_fields,
            "selectors": selectors,
            "locale_hint": locale_hint,
            "timezone_hint": timezone_hint,
            "char_budget": char_budget,
            "token_budget": token_budget,
            "max_claims": max_claims,
        }

    @router.get("/capabilities")
    async def capabilities(_p: P) -> JSONResponse:
        decision = evaluate_capability(
            "web_extraction",
            profile=profile,
            runtime_probe=_web_extraction_runtime_probe,
        )
        allowed = decision.allowed
        reason = decision.reason
        svc = holder.get("service")
        isolation = (
            svc.worker.isolation_label
            if (allowed and svc is not None)
            else ("subprocess_offline_rlimit" if allowed else "unavailable")
        )
        prod_allowed, _prod_reason, prod_unmet = evaluate_web_extraction_production_gates()
        return JSONResponse(
            {
                "enabled": allowed,
                "reason": reason,
                "capabilityGate": decision.to_dict(),
                "profile": profile,
                "isolation": isolation,
                "parserName": PARSER_NAME,
                "parserVersion": PARSER_VERSION,
                "supportedFormats": ["html", "xhtml"],
                "resourceGoverned": resource_governor is not None,
                "maxInputBytes": DEFAULT_LIMITS.max_input_bytes,
                "maxClaims": DEFAULT_LIMITS.max_claims,
                "developmentOnly": not prod_allowed,
                "retentionGcWired": True,
                "privacyErasureWired": True,
                "encryptionConfigured": load_web_artifact_key_ring(profile=profile) is not None,
                "productionReady": prod_allowed,
                "productionUnmetGates": list(prod_unmet),
                "trustLevel": TRUST_LEVEL_UNTRUSTED_WEB,
                "executableInstructions": False,
                "canonicalEvidenceOwner": CANONICAL_EVIDENCE_STORAGE_OWNER,
                "note": "Isolated offline subprocess worker; production requires enabled flag, encryption keyring, subprocess isolation, and Sentinel egress proxy.",
            }
        )

    @router.get("/artifacts")
    async def list_artifacts(p: P) -> JSONResponse:
        svc = _service()
        return JSONResponse({"artifacts": svc.list_artifacts(p)})

    @router.post("/artifacts", status_code=201)
    async def admit_artifact(request: Request, p: P) -> JSONResponse:
        svc = _service()
        body = await _read_json(request)
        base_url = body.get("baseUrl")
        if not isinstance(base_url, str) or not base_url.strip():
            raise HTTPException(422, detail={"error": "INVALID_BASE_URL"})
        status_code = body.get("statusCode", 200)
        if type(status_code) is not int:
            raise HTTPException(422, detail={"error": "INVALID_STATUS_CODE"})
        content_type = str(body.get("contentType") or "text/html; charset=utf-8")
        encoding = str(body["encoding"]) if isinstance(body.get("encoding"), str) else None
        fetched_at = str(body["fetchedAt"]) if isinstance(body.get("fetchedAt"), str) else None
        truncated = bool(body.get("truncated", False))
        # WEX-01: API admissions are strictly caller-supplied and cannot forge SERVER_FETCH/SERVER_BROWSER provenance.
        requested_kind = body.get("sourceKind")
        if requested_kind is not None and requested_kind not in ("user_upload", "stored_artifact"):
            raise HTTPException(422, detail={"error": "INVALID_SOURCE_KIND"})

        if isinstance(body.get("contentB64"), str):
            try:
                raw_bytes = base64.b64decode(body["contentB64"].encode("ascii"), validate=True)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_CONTENT_B64"}) from None
        elif isinstance(body.get("html"), str):
            raw_bytes = body["html"].encode("utf-8")
        else:
            raise HTTPException(422, detail={"error": "MISSING_HTML_OR_CONTENT_B64"})

        try:
            artifact = ResponseArtifact.from_bytes(
                content_bytes=raw_bytes,
                base_url=base_url,
                status_code=status_code,
                content_type=content_type,
                fetched_at=fetched_at,
                encoding=encoding,
                truncated=truncated,
                source_kind="user_upload",
                provenance_kind="USER_PROVIDED",
            )
            if isinstance(body.get("sourceDigest"), str) and body["sourceDigest"] != artifact.source_digest:
                raise WebExtractionError("SOURCE_DIGEST_MISMATCH", "declared sourceDigest mismatch", http_status=422)
            raw_ttl = body.get("ttlSeconds")
            ttl_seconds = int(raw_ttl) if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) else None
            raw_exp = body.get("expiresAt")
            expires_at = str(raw_exp) if isinstance(raw_exp, str) and raw_exp.strip() else None
            stored = svc.register_artifact(p, artifact, expires_at=expires_at, ttl_seconds=ttl_seconds)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(stored.metadata_dict(), status_code=201)

    @router.get("/artifacts/{artifact_id}")
    async def get_artifact(artifact_id: str, p: P) -> JSONResponse:
        svc = _service()
        try:
            stored = svc.get_artifact(p, artifact_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(stored.metadata_dict())

    @router.post("/artifacts/{artifact_id}/revoke")
    async def revoke_artifact(artifact_id: str, p: P) -> JSONResponse:
        svc = _service()
        try:
            revoked = svc.revoke_artifact(p, artifact_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(revoked.metadata_dict())

    @router.delete("/artifacts/{artifact_id}")
    async def delete_artifact(artifact_id: str, p: P) -> JSONResponse:
        svc = _service()
        try:
            report = svc.delete_artifact(p, artifact_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(report.to_dict())

    @router.post("/artifacts/{artifact_id}/extract")
    async def extract_artifact(
        artifact_id: str,
        request: Request,
        p: P,
    ) -> JSONResponse:
        svc = _service()
        body = await _read_json(request)
        op_id = f"wex:{artifact_id}"
        lease = _admit_parser(p, op_id)
        try:
            opts = _parse_extract_options(body)
            result = await asyncio.to_thread(svc.extract_artifact, p, artifact_id, **opts)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=op_id, lease_epoch=0)
        ev_ref = canonical_evidence_reference(artifact_id, result.source_digest)
        projection = project_to_camp_g_evidence(result, artifact_id=artifact_id)
        wex_artifact = build_web_extraction_artifact(
            result,
            artifact_id=artifact_id,
            evidence_reference=ev_ref,
        )
        out = result.to_dict()
        out["artifactId"] = artifact_id
        out["evidenceReference"] = ev_ref
        out["evidenceProjection"] = projection.to_dict()
        out["extractionArtifact"] = wex_artifact.to_dict()
        out["evidence"] = to_evidence_records(result, artifact_id=artifact_id)
        out["observations"] = to_observation_records(
            result,
            owner_user_id=p.owner_user_id,
            artifact_id=artifact_id,
        )
        return JSONResponse(out)

    @router.post("/jobs", status_code=201)
    async def create_job(request: Request, p: P) -> JSONResponse:
        svc = _service()
        body = await _read_json(request)
        artifact_id = body.get("artifactId")
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            raise HTTPException(422, detail={"error": "INVALID_ARTIFACT_ID"})
        try:
            job = svc.create_job(p, artifact_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(job.to_dict(), status_code=201)

    @router.post("/jobs/{job_id}/run")
    async def run_job(job_id: str, request: Request, p: P) -> JSONResponse:
        svc = _service()
        body = await _read_json(request)
        lease = _admit_parser(p, job_id)
        try:
            opts = _parse_extract_options(body)
            job = await asyncio.to_thread(svc.run_job, p, job_id, **opts)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=job_id, lease_epoch=0)
        return JSONResponse(job.to_dict())

    @router.post("/jobs/{job_id}/cancel")
    async def cancel_job(job_id: str, p: P) -> JSONResponse:
        svc = _service()
        try:
            job = svc.cancel_job(p, job_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(job.to_dict())

    @router.get("/jobs/{job_id}")
    async def get_job(job_id: str, p: P) -> JSONResponse:
        svc = _service()
        try:
            job = svc.get_job(p, job_id)
        except WebExtractionError as exc:
            raise _http_err(exc) from None
        return JSONResponse(job.to_dict())

    return router
