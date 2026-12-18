"""Host-triggered server update routes for Quickstart Web UI (zero extra containers).

Instead of mounting /var/run/docker.sock into the API container, these endpoints
exchange strictly validated JSON trigger/status files via a host-mounted directory
(AIAGENT_UPDATER_DIR, default /run/aiagent/updater). A lightweight host-side
systemd.path watcher (deploy/scripts/host-updater.sh) handles GHCR digest checks,
pre-update pg_dump backups, docker compose pull/up, and /readyz verification.
"""

import json
import os
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from aiagent_core.commands import Scope
from aiagent_core.logging import redact as redact_secrets
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

_TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SETUP_COMMAND = (
    "curl -fsSL https://raw.githubusercontent.com/choko510/aiagent/main/deploy/scripts/install-host-updater.sh | sh"
)


class SystemUpdateActionRequest(BaseModel):
    tag: str | None = Field(default=None, max_length=64)


def _updater_dir() -> Path:
    raw = (os.environ.get("AIAGENT_UPDATER_DIR") or "/run/aiagent/updater").strip()
    return Path(raw or "/run/aiagent/updater")


def _default_target_tag() -> str:
    raw = (os.environ.get("AIAGENT_UPDATE_TARGET_TAG") or os.environ.get("TAG") or "latest").strip()
    if _TAG_RE.fullmatch(raw):
        return raw
    return "latest"


def _validate_tag(tag: str | None) -> str:
    eff = (tag or "").strip() or _default_target_tag()
    if not _TAG_RE.fullmatch(eff):
        raise HTTPException(
            status_code=400,
            detail="INVALID_UPDATE_TAG: tag must match ^[A-Za-z0-9._-]{1,64}$",
        )
    return eff


def _read_json_file(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_request_atomic(updater_dir: Path, payload: dict[str, Any]) -> None:
    if not updater_dir.is_dir():
        raise HTTPException(
            status_code=503,
            detail="HOST_UPDATER_UNCONFIGURED: updater trigger directory is not mounted.",
        )
    req_path = updater_dir / "update-request.json"
    tmp_path = updater_dir / f".update-request.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, req_path)
    except OSError as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise HTTPException(
            status_code=503,
            detail=f"HOST_UPDATER_NOT_WRITABLE: {redact_secrets(str(exc))[:160]}",
        ) from exc


def _project_status(updater_dir: Path) -> dict[str, Any]:
    status_data = _read_json_file(updater_dir / "update-status.json")
    pending_req = _read_json_file(updater_dir / "update-request.json")
    writable = updater_dir.is_dir() and os.access(updater_dir, os.W_OK)
    host_ready = bool(writable and status_data and status_data.get("hostReady") is True)

    pending_action = None
    if pending_req and pending_req.get("action") in ("check", "apply"):
        pending_action = str(pending_req["action"])

    if not status_data:
        state = "unconfigured"
        if pending_action == "check":
            state = "checking"
        elif pending_action == "apply":
            state = "updating"
        return {
            "hostReady": host_ready,
            "dirWritable": writable,
            "state": state,
            "step": "unconfigured" if not pending_action else "queued",
            "targetTag": _default_target_tag(),
            "currentImageId": None,
            "latestDigest": None,
            "updateAvailable": None,
            "message": (
                "ホスト側アップデーターが未設定です。ホストで 1 コマンド登録すると UI から更新できます。"
                if not pending_action
                else "更新リクエストを送信しました（ホスト側の応答待ち）。"
            ),
            "backupFile": None,
            "pendingAction": pending_action,
            "updatedAt": None,
            "setupCommand": _SETUP_COMMAND,
        }

    raw_state = str(status_data.get("state") or "idle")
    if pending_action == "apply" and raw_state not in ("updating",):
        raw_state = "updating"
    elif pending_action == "check" and raw_state in ("idle", "succeeded", "failed"):
        raw_state = "checking"

    raw_msg = str(status_data.get("message") or "")
    return {
        "hostReady": host_ready,
        "dirWritable": writable,
        "state": raw_state,
        "step": str(status_data.get("step") or ""),
        "targetTag": str(status_data.get("targetTag") or _default_target_tag()),
        "currentImageId": status_data.get("currentImageId"),
        "latestDigest": status_data.get("latestDigest"),
        "updateAvailable": status_data.get("updateAvailable"),
        "message": redact_secrets(raw_msg)[:300],
        "backupFile": status_data.get("backupFile"),
        "pendingAction": pending_action,
        "updatedAt": status_data.get("updatedAt"),
        "setupCommand": _SETUP_COMMAND,
    }


def build_system_update_router(admin_dep: Callable[..., Any]) -> APIRouter:
    router = APIRouter(prefix="/v1/system/update", tags=["system-update"])
    AdminS = Annotated[Scope, Depends(admin_dep)]

    @router.get("/status")
    async def get_system_update_status(_scope: AdminS) -> dict[str, Any]:
        """Return secret-free host updater status for Settings -> General UI."""
        return _project_status(_updater_dir())

    @router.post("/check", status_code=202)
    async def trigger_system_update_check(
        _scope: AdminS,
        body: SystemUpdateActionRequest | None = None,
    ) -> dict[str, Any]:
        """Queue a non-destructive GHCR digest check on the host updater."""
        tag = _validate_tag(body.tag if body else None)
        udir = _updater_dir()
        cur = _project_status(udir)
        if cur["state"] == "updating":
            raise HTTPException(status_code=409, detail="UPDATE_IN_PROGRESS")
        req_id = f"chk-{uuid.uuid4().hex[:12]}"
        _write_request_atomic(
            udir,
            {
                "requestId": req_id,
                "action": "check",
                "tag": tag,
                "requestedAt": datetime.now(UTC).isoformat(),
            },
        )
        out = _project_status(udir)
        out["requestId"] = req_id
        return out

    @router.post("/apply", status_code=202)
    async def trigger_system_update_apply(
        _scope: AdminS,
        body: SystemUpdateActionRequest | None = None,
    ) -> dict[str, Any]:
        """Queue a host-side server update (backup -> pull -> migrate -> restart)."""
        tag = _validate_tag(body.tag if body else None)
        udir = _updater_dir()
        cur = _project_status(udir)
        if cur["state"] == "updating":
            raise HTTPException(status_code=409, detail="UPDATE_IN_PROGRESS")
        if not cur["hostReady"]:
            raise HTTPException(
                status_code=503,
                detail="HOST_UPDATER_NOT_READY: run install-host-updater.sh on the host first.",
            )
        req_id = f"upd-{uuid.uuid4().hex[:12]}"
        _write_request_atomic(
            udir,
            {
                "requestId": req_id,
                "action": "apply",
                "tag": tag,
                "requestedAt": datetime.now(UTC).isoformat(),
            },
        )
        out = _project_status(udir)
        out["requestId"] = req_id
        return out

    return router
