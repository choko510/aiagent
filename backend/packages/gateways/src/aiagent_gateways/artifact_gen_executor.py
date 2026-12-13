"""Gateway-mediated, owner-scoped artifact generation executor (AI-02)."""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from typing import Any

from aiagent_artifact_generation.contracts import (
    ArtifactGenError,
    GenerationLimits,
    GenerationRequestV1,
    artgen_availability_decision,
)
from aiagent_artifact_generation.service import ArtifactGenerationService
from aiagent_artifact_generation.store import (
    ArtifactGenBlobStore,
    CompositeAdmittedImageResolver,
    PostgresArtifactGenStore,
    Principal,
    load_artgen_key_ring_from_env,
)
from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database

from .executors import Destination, ExecutorFailed, ExecutorUnknown


def _default_blob_root(profile: str) -> Path:
    configured = os.environ.get("AIAGENT_ARTIFACT_GEN_BLOB_ROOT", "").strip()
    if configured:
        return Path(configured)
    if profile == "production":
        raise ExecutorFailed("ARTGEN_STORAGE_UNAVAILABLE")
    return Path(tempfile.gettempdir()) / "aiagent-artifact-gen"


class ArtifactGenToolExecutor:
    """Executes `generate_artifact` inside an isolated worker with Run fencing and owner scope."""

    def __init__(
        self,
        db: Database,
        *,
        blob_root: Path | None = None,
        service: ArtifactGenerationService | None = None,
    ) -> None:
        self.db = db
        self._blob_root = blob_root
        self._service = service
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None  # offline isolated worker; no external egress

    def _get_service(self) -> ArtifactGenerationService:
        if self._service is not None:
            return self._service
        profile = config.profile()
        limits = GenerationLimits()
        keyring = load_artgen_key_ring_from_env(profile=profile)
        root = self._blob_root or _default_blob_root(profile)
        blobs = ArtifactGenBlobStore(
            root,
            max_file_bytes=limits.max_output_bytes,
            encryption_keys=keyring[0] if keyring is not None else None,
            active_key_id=keyring[1] if keyring is not None else None,
            require_encryption=(profile == "production"),
        )
        store = PostgresArtifactGenStore(self.db)
        mmi_root_raw = os.environ.get("AIAGENT_MMI_BLOB_ROOT", "").strip()
        mmi_root = Path(mmi_root_raw) if mmi_root_raw else None
        resolver = CompositeAdmittedImageResolver(
            artgen_store=store,
            artgen_blobs=blobs,
            db=self.db,
            mmi_blob_root=mmi_root,
            mmi_profile=profile,
        )
        self._service = ArtifactGenerationService(
            store=store,
            blobs=blobs,
            image_resolver=resolver,
            limits=limits,
        )
        return self._service

    def _execute_sync(self, effect_key: str, ctx: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        allowed, reason = artgen_availability_decision(profile=config.profile())
        if not allowed:
            raise ExecutorFailed(reason)

        claim = Claim(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            lease_epoch=int(ctx["lease_epoch"]),
            goal_revision=int(ctx["goal_revision"]),
            worker_ref=str(ctx["worker_ref"]),
            restore_incarnation=int(ctx["restore_incarnation"]),
        )
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as exc:
                raise ExecutorFailed(exc.code) from exc
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (claim.tenant_id, claim.task_id, claim.owner_user_id),
            ).fetchone()
            if task is None:
                raise ExecutorFailed("SCOPE_REVOKED")
            workspace_id = str(task["workspace_id"])
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")

        principal = Principal(claim.tenant_id, claim.owner_user_id, workspace_id)

        def _pre_commit_fence() -> None:
            with self.db.tx(tenant=claim.tenant_id) as c:
                try:
                    control.check_current(c, claim)
                except control.ControlError as exc:
                    raise ArtifactGenError(exc.code, "run fence no longer current", http_status=409) from exc
                if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                    raise ArtifactGenError("SCOPE_REVOKED", "owner scope revoked", http_status=409)

        def _commit_tx_fence(c: Any) -> None:
            try:
                control.check_current(c, claim, for_update=True)
            except control.ControlError as exc:
                raise ArtifactGenError(exc.code, "run fence no longer current", http_status=409) from exc
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ArtifactGenError("SCOPE_REVOKED", "owner scope revoked", http_status=409)

        eff_idem = f"tool:{effect_key}"
        try:
            req = GenerationRequestV1(
                format=args["format"],
                fileName=args["fileName"],
                plan=args["plan"],
                parentArtifactId=args.get("parentArtifactId"),
                idempotencyKey=eff_idem,
                taskId=claim.task_id,
                runId=claim.run_id,
            )
            svc = self._get_service()
            result = svc.generate(
                principal,
                req,
                pre_commit_fence=_pre_commit_fence,
                commit_tx_fence=_commit_tx_fence,
            )
        except ArtifactGenError as exc:
            if exc.code == "COMMIT_OUTCOME_UNKNOWN":
                raise ExecutorUnknown(exc.code) from exc
            raise ExecutorFailed(f"{exc.code}: {exc.message}"[:120]) from exc
        except Exception as exc:
            raise ExecutorFailed(f"ARTGEN_INVALID: {exc}"[:120]) from exc

        out: dict[str, Any] = {
            "receipt": f"artgen:{result['artifact']['artifactId']}",
            "artifact": result["artifact"],
            "manifest": result["manifest"],
            "inspection": result["inspection"],
        }
        if "repairState" in result:
            out["repairState"] = result["repairState"]
        return out

    def _query_sync(self, effect_key: str) -> dict[str, Any] | None:
        allowed, _reason = artgen_availability_decision(profile=config.profile())
        if not allowed:
            return None
        tenant_id, sep, intent_id = effect_key.partition(":")
        if not sep or not tenant_id or not intent_id:
            return None
        with self.db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT i.safe_arguments_json, i.task_id, i.run_id, t.owner_user_id, t.workspace_id"
                " FROM agent.tool_intents i"
                " JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                " WHERE i.tenant_id=%s AND i.id=%s",
                (tenant_id, intent_id),
            ).fetchone()
            if row is None:
                return None
            owner_user_id = str(row["owner_user_id"])
            workspace_id = str(row["workspace_id"])
            if not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                return None
            args_json = row.get("safe_arguments_json")
            expected_task_id = str(row["task_id"])
            expected_run_id = str(row["run_id"]) if row.get("run_id") else None
        if not isinstance(args_json, dict):
            return None
        principal = Principal(tenant_id, owner_user_id, workspace_id)
        svc = self._get_service()
        eff_idem = f"tool:{effect_key}"
        job = svc.store.get_job_by_idempotency(principal, eff_idem)
        if job is None or job.status != "done" or not job.artifact_id or not job.request_digest:
            return None
        if job.task_id != expected_task_id or (expected_run_id is not None and job.run_id != expected_run_id):
            return None
        try:
            req = GenerationRequestV1(
                format=args_json["format"],
                fileName=args_json["fileName"],
                plan=args_json["plan"],
                parentArtifactId=args_json.get("parentArtifactId"),
                idempotencyKey=eff_idem,
                taskId=expected_task_id,
                runId=expected_run_id,
            )
            _, _, _, _, expected_digest = svc.compute_request_digest(principal, req, require_live_inputs=False)
            if job.request_digest != expected_digest:
                return None
            details = svc.get_artifact(principal, job.artifact_id)
            svc.download_artifact(principal, job.artifact_id)
        except Exception:
            return None
        art_id = str(details["artifact"]["artifactId"])
        return {
            "sent": True,
            "receipt": f"artgen:{art_id}",
            "artifactResult": {
                "artifact": details["artifact"],
                "manifest": details["manifest"],
                "inspection": details["inspection"],
            },
        }

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del permit
        ctx = self.context.get(effect_key)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        return await asyncio.to_thread(self._execute_sync, effect_key, ctx, args)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del permit
        return await asyncio.to_thread(self._query_sync, effect_key)
