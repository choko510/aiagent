"""FastAPI routes for local ONNX embedding model lifecycle (status, download, activate, delete).

ZERO top-level ``onnxruntime``, ``tokenizers``, ``numpy``, ``torch``, or
``transformers`` imports. All routes require an authenticated ``Scope``;
mutating operations (download, activate, delete) require ``admin_dep``
(fail-closed 403).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

from aiagent_gateways.local_embedding_manager import (
    EmbeddingModelManagerError,
    LocalEmbeddingModelManager,
)
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

_log = logging.getLogger("aiagent_api.embedding_routes")
_NO_STORE_HEADERS: dict[str, str] = {"Cache-Control": "no-store"}


def _manager_error_to_http(exc: EmbeddingModelManagerError) -> HTTPException:
    return HTTPException(
        status_code=exc.status_code,
        detail=exc.to_public_dict(),
        headers=_NO_STORE_HEADERS,
    )


def build_embedding_router(
    scope_dep: Callable[..., Any],
    admin_dep: Callable[..., Any],
    *,
    manager: LocalEmbeddingModelManager | None = None,
) -> APIRouter:
    """Build `/v1/embedding` router for local ONNX embedding model management."""
    router = APIRouter(prefix="/v1/embedding", tags=["embedding-models"])
    scope_depends = Depends(scope_dep)
    admin_depends = Depends(admin_dep)

    mgr = manager or LocalEmbeddingModelManager.from_env()
    _task_lock = asyncio.Lock()
    _active_tasks: dict[str, asyncio.Task[Any]] = {}

    def _status_payload(*, can_manage: bool) -> dict[str, Any]:
        payload = mgr.get_status(check_hashes=False)
        payload["canManage"] = bool(can_manage)
        if not can_manage:
            payload["cacheDir"] = ""
        return payload

    @router.get("/models")
    async def list_embedding_models(s: Any = scope_depends) -> JSONResponse:
        """Return pinned local embedding models, install status, and active download progress."""
        payload = await asyncio.to_thread(_status_payload, can_manage=bool(s.is_admin))
        return JSONResponse(payload, headers=_NO_STORE_HEADERS)

    @router.post("/models/{model_id}/download")
    async def download_embedding_model(model_id: str, s: Any = admin_depends) -> JSONResponse:
        """Start an asynchronous, SSRF-safe download of a pinned local embedding model."""
        try:
            mgr.get_manifest(model_id)
        except EmbeddingModelManagerError as exc:
            raise _manager_error_to_http(exc) from None

        ver = await asyncio.to_thread(mgr.verify_model, model_id, check_hashes=False)
        if ver.is_valid:
            payload = await asyncio.to_thread(_status_payload, can_manage=bool(s.is_admin))
            payload["modelId"] = model_id
            payload["downloadStarted"] = False
            return JSONResponse(payload, status_code=200, headers=_NO_STORE_HEADERS)

        if mgr.offline_mode:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "OFFLINE_MODEL_MISSING",
                    "message": "Offline mode is enabled; cannot download embedding model from network",
                },
                headers=_NO_STORE_HEADERS,
            )

        async with _task_lock:
            existing = _active_tasks.get(model_id)
            started = False
            if existing is None or existing.done():
                manifest = mgr.get_manifest(model_id)
                mgr._set_progress(
                    model_id,
                    state="downloading",
                    downloaded_bytes=0,
                    total_bytes=manifest.total_size_bytes,
                    current_file=manifest.files[0].filename if manifest.files else "",
                )

                async def _run_download() -> None:
                    try:
                        await asyncio.to_thread(mgr.ensure_model, model_id)
                    except EmbeddingModelManagerError as exc:
                        _log.warning("local embedding download failed for %s: %s", model_id, exc.code)
                    except Exception as exc:
                        _log.warning("local embedding download error for %s: %s", model_id, exc)
                    finally:
                        async with _task_lock:
                            cur = _active_tasks.get(model_id)
                            if cur is asyncio.current_task():
                                _active_tasks.pop(model_id, None)

                _active_tasks[model_id] = asyncio.create_task(_run_download())
                started = True

        payload = await asyncio.to_thread(_status_payload, can_manage=bool(s.is_admin))
        payload["modelId"] = model_id
        payload["downloadStarted"] = started
        return JSONResponse(payload, status_code=202, headers=_NO_STORE_HEADERS)

    @router.post("/models/{model_id}/activate")
    async def activate_embedding_model(model_id: str, s: Any = admin_depends) -> JSONResponse:
        """Select an already-installed pinned model as the active managed local embedding model."""
        try:
            await asyncio.to_thread(mgr.activate_model, model_id)
        except EmbeddingModelManagerError as exc:
            raise _manager_error_to_http(exc) from None
        payload = await asyncio.to_thread(_status_payload, can_manage=bool(s.is_admin))
        payload["modelId"] = model_id
        return JSONResponse(payload, status_code=200, headers=_NO_STORE_HEADERS)

    @router.delete("/models/{model_id}")
    async def delete_embedding_model(model_id: str, s: Any = admin_depends) -> JSONResponse:
        """Delete a downloaded local embedding model from the managed cache directory."""
        async with _task_lock:
            existing = _active_tasks.get(model_id)
            if existing is not None and not existing.done():
                raise HTTPException(
                    status_code=409,
                    detail={
                        "error": "DOWNLOAD_IN_PROGRESS",
                        "message": f"Cannot delete {model_id!r} while download is in progress",
                    },
                    headers=_NO_STORE_HEADERS,
                )
        try:
            deleted = await asyncio.to_thread(mgr.delete_model, model_id)
        except EmbeddingModelManagerError as exc:
            raise _manager_error_to_http(exc) from None
        payload = await asyncio.to_thread(_status_payload, can_manage=bool(s.is_admin))
        payload["modelId"] = model_id
        payload["deleted"] = deleted
        return JSONResponse(payload, status_code=200, headers=_NO_STORE_HEADERS)

    return router
