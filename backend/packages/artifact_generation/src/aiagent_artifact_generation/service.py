"""Orchestration service for isolated artifact generation, inspection, versioning, and owner-scoped delivery."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from typing import Any

from aiagent_domain import uuid7
from aiagent_domain.canonical import canonical_json, sha256_hex

from .contracts import (
    MIME_TYPES,
    ArtifactGenError,
    GenerationLimits,
    GenerationRequestV1,
    RevisionRequestV1,
    assert_safe_artifact_id,
    extract_referenced_image_ids,
    sanitize_filename,
    validate_plan,
)
from .inspector import summarize_visual_qa_status
from .repair import RepairBounds, run_bounded_repair_loop
from .revision import ModelGatewayRevisionAdapter, diff_plans, plan_and_apply_revision
from .storage_port import ScopedArtifactReadPort
from .store import (
    AdmittedImageResolver,
    ArtifactGenBlobStore,
    ArtifactGenStore,
    CompositeAdmittedImageResolver,
    GeneratedArtifactRecord,
    Principal,
    utc_future_iso,
    utc_now_iso,
)
from .worker import ArtifactWorker, SubprocessArtifactWorker


def artifact_ref_dict(
    rec: GeneratedArtifactRecord,
    *,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build safe public ArtifactRef without exposing storage keys or filesystem paths."""
    eff_manifest = manifest if manifest is not None else rec.manifest
    return {
        "artifactId": rec.id,
        "versionGroupId": rec.version_group_id,
        "version": rec.version_number,
        "parentArtifactId": rec.parent_artifact_id,
        "format": rec.format,
        "mimeType": rec.mime_type,
        "fileName": rec.file_name,
        "byteSize": rec.byte_length,
        "sha256": rec.content_sha256,
        "renderer": rec.renderer,
        "rendererVersion": rec.renderer_version,
        "fontStatus": rec.font_status,
        "status": rec.status,
        "metadataEncrypted": rec.metadata_encrypted,
        "keyVersion": rec.key_version,
        "warnings": list(eff_manifest.get("warnings") or []),
        "formulasEvaluated": bool(eff_manifest.get("formulasEvaluated", False)),
        "taskId": rec.task_id,
        "runId": rec.run_id,
        "createdAt": rec.created_at,
        "expiresAt": rec.expires_at,
        "retentionExpiresAt": rec.retention_expires_at or rec.expires_at,
        "revokedAt": rec.revoked_at,
        "downloadUrl": f"/v1/artifacts/generated/{rec.id}/download",
        "inspectUrl": f"/v1/artifacts/generated/{rec.id}",
    }


class ArtifactGenerationService:
    """Owner-fenced service coordinating validation, isolated rendering, inspection, encryption, and versioning."""

    def __init__(
        self,
        *,
        store: ArtifactGenStore,
        blobs: ArtifactGenBlobStore,
        worker: ArtifactWorker | None = None,
        image_resolver: AdmittedImageResolver | None = None,
        limits: GenerationLimits | None = None,
        retention_days: int = 14,
        isolation_note: str = "isolated subprocess worker",
        repair_bounds: RepairBounds | None = None,
        repair_planner: Any = None,
        revision_gateway_adapter: ModelGatewayRevisionAdapter | None = None,
    ) -> None:
        self.store = store
        self.blobs = blobs
        self.worker: ArtifactWorker = worker if worker is not None else SubprocessArtifactWorker()
        self.image_resolver: AdmittedImageResolver = (
            image_resolver
            if image_resolver is not None
            else CompositeAdmittedImageResolver(artgen_store=store, artgen_blobs=blobs)
        )
        self.limits = limits or GenerationLimits()
        self.retention_days = retention_days
        self.isolation_note = isolation_note
        self.read_port = ScopedArtifactReadPort(artgen_store=store, artgen_blobs=blobs)
        self.repair_bounds = repair_bounds or RepairBounds(max_candidate_bytes=self.limits.max_output_bytes)
        self._repair_planner = repair_planner
        self._revision_gateway_adapter = revision_gateway_adapter

    @staticmethod
    def _enrich_inspection_status(inspection_dict: dict[str, Any]) -> dict[str, Any]:
        enriched = dict(inspection_dict)
        vqa = summarize_visual_qa_status(
            visual_qa_performed=bool(enriched.get("visualQaPerformed", False)),
            defects=list(enriched.get("defects") or []),
            structural_passed=bool(enriched.get("passed", False)),
        )
        enriched.update(vqa)
        return enriched

    def _unseal_record(
        self, principal: Principal, rec: GeneratedArtifactRecord
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        if not rec.metadata_encrypted and "__enc__" not in rec.manifest:
            return rec.manifest, rec.inspection, rec.plan
        manifest = self.blobs.unseal_json(principal, rec.id, rec.content_sha256, rec.manifest, purpose="manifest")
        inspection = self.blobs.unseal_json(principal, rec.id, rec.content_sha256, rec.inspection, purpose="inspection")
        plan = self.blobs.unseal_json(principal, rec.id, rec.content_sha256, rec.plan, purpose="plan")
        return manifest, inspection, plan

    def _require_live_artifact(self, principal: Principal, artifact_id: str) -> GeneratedArtifactRecord:
        safe_id = assert_safe_artifact_id(artifact_id, field_name="artifactId")
        rec = self.store.get_artifact(principal, safe_id)
        if rec is None:
            raise ArtifactGenError("ARTIFACT_NOT_FOUND", "artifact not found", http_status=404)
        if rec.status == "revoked" or rec.revoked_at is not None:
            raise ArtifactGenError("ARTIFACT_REVOKED", "artifact has been revoked", http_status=410)
        now_iso = utc_now_iso()
        if rec.expires_at <= now_iso or (rec.retention_expires_at is not None and rec.retention_expires_at <= now_iso):
            raise ArtifactGenError("ARTIFACT_EXPIRED", "artifact retention expired", http_status=410)
        return rec

    def compute_request_digest(
        self,
        principal: Principal,
        request: GenerationRequestV1,
        *,
        require_live_inputs: bool = True,
    ) -> tuple[Any, dict[str, bytes], dict[str, str], GeneratedArtifactRecord | None, str]:
        """Validate request/plan and compute canonical SHA-256 request_digest bound to parent and images."""
        typed_plan = validate_plan(request.format, request.plan)

        parent_rec: GeneratedArtifactRecord | None = None
        if request.parentArtifactId is not None:
            parent_rec = self.store.get_artifact(principal, request.parentArtifactId)
            if parent_rec is None:
                raise ArtifactGenError("PARENT_NOT_FOUND", "parent artifact not found", http_status=404)
            if require_live_inputs:
                if parent_rec.status == "revoked" or parent_rec.revoked_at is not None:
                    raise ArtifactGenError("ARTIFACT_REVOKED", "parent artifact is revoked", http_status=410)
                if parent_rec.expires_at <= utc_now_iso():
                    raise ArtifactGenError("ARTIFACT_EXPIRED", "parent artifact is expired", http_status=410)
            if parent_rec.format != request.format:
                raise ArtifactGenError("INVALID_REQUEST", "revision format must match parent artifact format")

        image_ids = extract_referenced_image_ids(typed_plan)
        images: dict[str, bytes] = {}
        image_hashes: dict[str, str] = {}
        for img_id in image_ids:
            img_bytes = self.image_resolver.resolve_image_bytes(principal, img_id)
            if len(img_bytes) > self.limits.max_image_bytes:
                raise ArtifactGenError(
                    "MAX_INPUT", f"embedded image exceeds max_image_bytes: {img_id}", http_status=413
                )
            images[img_id] = img_bytes
            image_hashes[img_id] = hashlib.sha256(img_bytes).hexdigest()

        req_digest = sha256_hex(
            canonical_json(
                {
                    "format": request.format,
                    "fileName": request.fileName,
                    "parentArtifactId": request.parentArtifactId,
                    "parentSha256": parent_rec.content_sha256 if parent_rec is not None else None,
                    "imageHashes": image_hashes,
                    "plan": typed_plan.model_dump(mode="json"),
                }
            )
        )
        return typed_plan, images, image_hashes, parent_rec, req_digest

    def generate(
        self,
        principal: Principal,
        request: GenerationRequestV1,
        *,
        cancel_event: threading.Event | None = None,
        cancel_check: Callable[[], bool] | None = None,
        rss_mb_provider: Callable[[], float] | None = None,
        pre_commit_fence: Callable[[], None] | None = None,
        commit_tx_fence: Callable[[Any], None] | None = None,
    ) -> dict[str, Any]:
        typed_plan, images, image_hashes, parent_rec, req_digest = self.compute_request_digest(principal, request)

        new_job_id = str(uuid7())
        job, created = self.store.create_job(
            principal,
            job_id=new_job_id,
            fmt=request.format,
            parent_artifact_id=request.parentArtifactId,
            idempotency_key=request.idempotencyKey,
            task_id=request.taskId,
            run_id=request.runId,
            request_digest=req_digest,
        )
        if not created:
            if job.status == "done" and job.artifact_id is not None:
                existing_art = self._require_live_artifact(principal, job.artifact_id)
                manifest, inspection, _ = self._unseal_record(principal, existing_art)
                return {
                    "jobId": job.id,
                    "status": "done",
                    "artifact": artifact_ref_dict(existing_art, manifest=manifest),
                    "manifest": manifest,
                    "inspection": inspection,
                }
            if job.status == "running":
                raise ArtifactGenError(
                    "JOB_IN_PROGRESS",
                    "idempotent job is currently running",
                    http_status=409,
                    retryable=True,
                )
            raise ArtifactGenError(
                job.error_code or "GENERATION_FAILED",
                f"idempotent job already settled with status={job.status}",
                http_status=409,
            )

        job_id = job.id
        timeout_s = request.timeoutSeconds if request.timeoutSeconds is not None else self.limits.wall_timeout_seconds
        try:
            worker_res = self.worker.execute(
                fmt=request.format,
                plan_dict=typed_plan.model_dump(mode="json"),
                images=images,
                parent_artifact_id=request.parentArtifactId,
                limits=self.limits,
                timeout_seconds=timeout_s,
                cancel_event=cancel_event,
                allow_defects=True,
            )
        except ArtifactGenError as exc:
            job_status = (
                "cancelled"
                if exc.code == "CANCELLED"
                else ("timed_out" if exc.code == "GENERATION_TIMEOUT" else "failed")
            )
            self.store.finish_job_failed(principal, job_id, status=job_status, error_code=exc.code)
            raise
        except Exception as exc:
            self.store.finish_job_failed(principal, job_id, status="failed", error_code="WORKER_CRASH")
            raise ArtifactGenError("WORKER_CRASH", f"unexpected worker error: {exc}", http_status=500) from exc

        if cancel_event is not None and cancel_event.is_set():
            self.store.finish_job_failed(principal, job_id, status="cancelled", error_code="CANCELLED")
            raise ArtifactGenError("CANCELLED", "generation cancelled before commit", http_status=409)

        if pre_commit_fence is not None:
            try:
                pre_commit_fence()
            except ArtifactGenError as exc:
                self.store.finish_job_failed(principal, job_id, status="cancelled", error_code=exc.code)
                raise
            except Exception as exc:
                self.store.finish_job_failed(principal, job_id, status="cancelled", error_code="FENCE_REJECTED")
                raise ArtifactGenError("FENCE_REJECTED", f"pre-commit fence rejected: {exc}", http_status=409) from exc

        # Re-verify referenced images did not expire/revoke/mutate during worker execution.
        for img_id, expected_img_sha in image_hashes.items():
            try:
                fresh_bytes = self.image_resolver.resolve_image_bytes(principal, img_id)
            except ArtifactGenError as exc:
                self.store.finish_job_failed(principal, job_id, status="failed", error_code=exc.code)
                raise
            if hashlib.sha256(fresh_bytes).hexdigest() != expected_img_sha:
                self.store.finish_job_failed(principal, job_id, status="failed", error_code="VERIFICATION_FAILED")
                raise ArtifactGenError(
                    "VERIFICATION_FAILED", f"embedded image digest changed before commit: {img_id}", http_status=409
                )

        initial_plan_dict = typed_plan.model_dump(mode="json")
        worker_res, effective_plan_dict, repair_state = run_bounded_repair_loop(
            worker=self.worker,
            fmt=request.format,
            original_plan_dict=initial_plan_dict,
            initial_result=worker_res,
            images=images,
            parent_artifact_id=request.parentArtifactId,
            limits=self.limits,
            timeout_seconds=timeout_s,
            bounds=self.repair_bounds,
            cancel_event=cancel_event,
            cancel_check=cancel_check,
            rss_mb_provider=rss_mb_provider,
            repair_planner=self._repair_planner,
        )
        if repair_state.get("cancelled") or (cancel_check is not None and cancel_check()):
            self.store.finish_job_failed(principal, job_id, status="cancelled", error_code="CANCELLED")
            raise ArtifactGenError("CANCELLED", "generation cancelled during repair loop", http_status=409)
        if not worker_res.inspection.passed:
            self.store.finish_job_failed(principal, job_id, status="failed", error_code="QUALITY_CHECK_FAILED")
            defect_codes = [str(d.get("code")) for d in worker_res.inspection.defects if d.get("severity") == "error"]
            raise ArtifactGenError(
                "QUALITY_CHECK_FAILED",
                f"artifact failed structural/visual quality inspection: {', '.join(defect_codes) or 'unknown'}",
                http_status=422,
            )

        artifact_id = str(uuid7())
        version_group_id = parent_rec.version_group_id if parent_rec is not None else artifact_id
        version_number = None if parent_rec is not None else 1

        storage_key, sha256_hex_val, byte_len = self.blobs.put_blob(principal, artifact_id, worker_res.content)
        manifest_dict = worker_res.manifest.to_dict()
        manifest_dict["repairState"] = repair_state
        inspection_dict = self._enrich_inspection_status(worker_res.inspection.to_dict())
        plan_dict = effective_plan_dict
        if self.blobs.encrypted_at_rest:
            stored_manifest = self.blobs.seal_json(
                principal, artifact_id, sha256_hex_val, manifest_dict, purpose="manifest"
            )
            stored_inspection = self.blobs.seal_json(
                principal, artifact_id, sha256_hex_val, inspection_dict, purpose="inspection"
            )
            stored_plan = self.blobs.seal_json(principal, artifact_id, sha256_hex_val, plan_dict, purpose="plan")
            metadata_encrypted = True
            key_version = self.blobs.active_key_id
        else:
            stored_manifest = manifest_dict
            stored_inspection = inspection_dict
            stored_plan = plan_dict
            metadata_encrypted = False
            key_version = None
        expires_at = utc_future_iso(self.retention_days)
        try:
            rec = self.store.commit_artifact(
                principal,
                job_id=job_id,
                artifact_id=artifact_id,
                version_group_id=version_group_id,
                version_number=version_number,
                parent_artifact_id=request.parentArtifactId,
                fmt=request.format,
                mime_type=MIME_TYPES[request.format],
                file_name=request.fileName,
                byte_length=byte_len,
                content_sha256=sha256_hex_val,
                storage_key=storage_key,
                renderer=worker_res.manifest.renderer,
                renderer_version=worker_res.manifest.renderer_version,
                font_status=worker_res.manifest.font_status,
                manifest=stored_manifest,
                inspection=stored_inspection,
                plan=stored_plan,
                expires_at=expires_at,
                task_id=request.taskId,
                run_id=request.runId,
                tx_fence=commit_tx_fence,
                metadata_encrypted=metadata_encrypted,
                key_version=key_version,
                retention_expires_at=expires_at,
                source_parent_sha256=parent_rec.content_sha256 if parent_rec is not None else None,
                image_deps_sha256=image_hashes,
            )
        except Exception as commit_exc:
            checked_job = None
            query_ok = False
            try:
                checked_job = self.store.get_job(principal, job_id)
                query_ok = True
            except Exception:
                checked_job = None
            if (
                query_ok
                and checked_job is not None
                and checked_job.status == "done"
                and checked_job.artifact_id is not None
            ):
                live_art = self._require_live_artifact(principal, checked_job.artifact_id)
                live_m, live_i, _ = self._unseal_record(principal, live_art)
                return {
                    "jobId": job_id,
                    "status": "done",
                    "artifact": artifact_ref_dict(live_art, manifest=live_m),
                    "manifest": live_m,
                    "inspection": live_i,
                }
            if (
                isinstance(commit_exc, ArtifactGenError)
                and query_ok
                and checked_job is not None
                and checked_job.status == "running"
            ):
                self.blobs.delete_blob(principal, storage_key)
                fail_status = (
                    "cancelled"
                    if commit_exc.code
                    in {
                        "CANCELLED",
                        "CANCELLING",
                        "FENCED",
                        "STALE_GOAL",
                        "TERMINAL",
                        "NOT_CLAIMABLE",
                        "RESTORE_FENCED",
                        "SCOPE_REVOKED",
                        "GOAL_STALE",
                        "PAUSED",
                    }
                    else "failed"
                )
                self.store.finish_job_failed(principal, job_id, status=fail_status, error_code=commit_exc.code)
                raise
            # Uncertain DB/network commit outcome (or non-ArtifactGenError): preserve blob and never mark job failed.
            raise ArtifactGenError(
                "COMMIT_OUTCOME_UNKNOWN",
                "artifact commit outcome uncertain; blob preserved",
                http_status=503,
                retryable=True,
            ) from commit_exc

        return {
            "jobId": job_id,
            "status": "done",
            "artifact": artifact_ref_dict(rec, manifest=manifest_dict),
            "manifest": manifest_dict,
            "inspection": inspection_dict,
            "repairState": repair_state,
        }

    def revise(
        self,
        principal: Principal,
        parent_artifact_id: str,
        revision: RevisionRequestV1,
        *,
        cancel_event: threading.Event | None = None,
        cancel_check: Callable[[], bool] | None = None,
        commit_tx_fence: Callable[[Any], None] | None = None,
        gateway_adapter: ModelGatewayRevisionAdapter | None = None,
    ) -> dict[str, Any]:
        safe_parent_id = assert_safe_artifact_id(parent_artifact_id, field_name="parentArtifactId")
        parent = self.store.get_artifact(principal, safe_parent_id)
        if parent is None:
            raise ArtifactGenError("PARENT_NOT_FOUND", "parent artifact not found", http_status=404)
        if parent.status == "revoked" or parent.revoked_at is not None:
            raise ArtifactGenError("ARTIFACT_REVOKED", "parent artifact is revoked", http_status=410)
        if parent.expires_at <= utc_now_iso():
            raise ArtifactGenError("ARTIFACT_EXPIRED", "parent artifact is expired", http_status=410)
        if revision.editMode != "plan_regeneration":
            raise ArtifactGenError(
                "ROUND_TRIP_EDIT_UNSUPPORTED",
                f"format '{parent.format}' does not support round-trip in-place file editing; use plan_regeneration",
                http_status=422,
            )
        if (
            revision.expectedParentSha256 is not None
            and revision.expectedParentSha256.lower() != parent.content_sha256.lower()
        ):
            raise ArtifactGenError(
                "PARENT_SHA_MISMATCH",
                "parent artifact sha256 does not match expectedParentSha256",
                http_status=409,
            )

        _, _, parent_plan = self._unseal_record(principal, parent)
        revised_plan, rev_plan = plan_and_apply_revision(
            parent.format,
            parent_plan,
            revision,
            parent_artifact_id=parent.id,
            parent_file_name=parent.file_name,
            gateway_adapter=gateway_adapter or self._revision_gateway_adapter,
        )
        next_file_name = (
            sanitize_filename(revision.fileName, parent.format) if revision.fileName is not None else parent.file_name
        )
        if (
            revision.requireOverwriteApproval
            and next_file_name == parent.file_name
            and revision.confirmOverwrite is not True
        ):
            raise ArtifactGenError(
                "OVERWRITE_APPROVAL_REQUIRED",
                "explicit user overwrite confirmation is required when reusing fileName",
                http_status=409,
            )
        req = GenerationRequestV1(
            format=parent.format,
            fileName=next_file_name,
            plan=revised_plan,
            parentArtifactId=parent.id,
            idempotencyKey=revision.idempotencyKey,
            taskId=parent.task_id,
            runId=parent.run_id,
            timeoutSeconds=revision.timeoutSeconds,
        )
        out = self.generate(
            principal,
            req,
            cancel_event=cancel_event,
            cancel_check=cancel_check,
            commit_tx_fence=commit_tx_fence,
        )
        out["reviseMode"] = "plan_regeneration"
        out["roundTripEditSupported"] = False
        out["parentSha256"] = parent.content_sha256
        out["revisionStatus"] = rev_plan.status
        out["editClassification"] = rev_plan.edit_classification
        out["revisionPlan"] = rev_plan.to_dict()
        return out

    def compare_versions(
        self,
        principal: Principal,
        artifact_id: str,
        other_id: str,
    ) -> dict[str, Any]:
        """Compare two owner-scoped artifact versions (structure, plan diff, inspection diff, and byte delta)."""
        base_rec = self._require_live_artifact(principal, artifact_id)
        other_rec = self._require_live_artifact(principal, other_id)
        if base_rec.format != other_rec.format:
            raise ArtifactGenError(
                "INVALID_REQUEST",
                f"cannot compare artifacts of different formats: {base_rec.format} vs {other_rec.format}",
                http_status=422,
            )
        base_m, base_i, base_p = self._unseal_record(principal, base_rec)
        other_m, other_i, other_p = self._unseal_record(principal, other_rec)
        plan_diff = diff_plans(base_rec.format, base_p, other_p)
        base_defects = list(base_i.get("defects") or [])
        other_defects = list(other_i.get("defects") or [])
        return {
            "baseArtifact": artifact_ref_dict(base_rec, manifest=base_m),
            "otherArtifact": artifact_ref_dict(other_rec, manifest=other_m),
            "sameVersionGroup": base_rec.version_group_id == other_rec.version_group_id,
            "sha256Changed": base_rec.content_sha256 != other_rec.content_sha256,
            "byteSizeDelta": other_rec.byte_length - base_rec.byte_length,
            "planDiff": plan_diff,
            "inspectionDiff": {
                "basePassed": bool(base_i.get("passed", False)),
                "otherPassed": bool(other_i.get("passed", False)),
                "baseDefectCount": len(base_defects),
                "otherDefectCount": len(other_defects),
                "defectCountDelta": len(other_defects) - len(base_defects),
                "baseSlideCount": base_i.get("slideCount"),
                "otherSlideCount": other_i.get("slideCount"),
                "basePageCount": base_i.get("pageCount"),
                "otherPageCount": other_i.get("pageCount"),
                "baseSheetCount": base_i.get("sheetCount"),
                "otherSheetCount": other_i.get("sheetCount"),
            },
        }

    def rollback_version(
        self,
        principal: Principal,
        artifact_id: str,
        *,
        target_version: int | None = None,
        target_artifact_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Safely rollback to an earlier immutable version by creating a new version restored from the target."""
        current = self._require_live_artifact(principal, artifact_id)
        versions = [v for v in self.store.list_versions(principal, current.version_group_id) if v.status != "revoked"]
        target: GeneratedArtifactRecord | None = None
        if target_artifact_id is not None:
            safe_target_id = assert_safe_artifact_id(target_artifact_id, field_name="targetArtifactId")
            target = next((v for v in versions if v.id == safe_target_id), None)
        elif target_version is not None:
            target = next((v for v in versions if v.version_number == int(target_version)), None)
        elif current.parent_artifact_id is not None:
            target = next((v for v in versions if v.id == current.parent_artifact_id), None)

        if target is None:
            raise ArtifactGenError("PARENT_NOT_FOUND", "rollback target version not found", http_status=404)
        if target.id == current.id:
            raise ArtifactGenError(
                "REVISION_NO_EFFECTIVE_CHANGE",
                "rollback target is already the current version",
                http_status=422,
            )

        _, _, target_plan = self._unseal_record(principal, target)
        req = GenerationRequestV1(
            format=current.format,
            fileName=current.file_name,
            plan=target_plan,
            parentArtifactId=current.id,
            idempotencyKey=idempotency_key,
            taskId=current.task_id,
            runId=current.run_id,
        )
        out = self.generate(principal, req)
        out["rollback"] = {
            "rolledBackFromArtifactId": current.id,
            "rolledBackFromVersion": current.version_number,
            "restoredFromArtifactId": target.id,
            "restoredFromVersion": target.version_number,
            "preservedOriginalVersions": True,
        }
        return out

    def list_artifacts(self, principal: Principal, *, limit: int = 50) -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        items = [r for r in self.store.list_artifacts(principal, limit=limit) if r.expires_at > now_iso]
        out: list[dict[str, Any]] = []
        for r in items:
            m, _, _ = self._unseal_record(principal, r)
            out.append(artifact_ref_dict(r, manifest=m))
        return out

    def get_artifact(self, principal: Principal, artifact_id: str) -> dict[str, Any]:
        rec = self._require_live_artifact(principal, artifact_id)
        manifest, inspection, _ = self._unseal_record(principal, rec)
        versions = []
        for v in self.store.list_versions(principal, rec.version_group_id):
            if v.status == "revoked":
                continue
            vm, _, _ = self._unseal_record(principal, v)
            versions.append(artifact_ref_dict(v, manifest=vm))
        return {
            "artifact": artifact_ref_dict(rec, manifest=manifest),
            "manifest": manifest,
            "inspection": self._enrich_inspection_status(inspection),
            "versions": versions,
        }

    def inspect_artifact(
        self,
        principal: Principal,
        artifact_id: str,
        *,
        preview_mode: str = "auto",
    ) -> dict[str, Any]:
        rec = self._require_live_artifact(principal, artifact_id)
        manifest, raw_inspection, _ = self._unseal_record(principal, rec)
        inspection = self._enrich_inspection_status(raw_inspection)
        art_ref = artifact_ref_dict(rec, manifest=manifest)
        if preview_mode == "visual" and not inspection.get("visualPreviewAvailable", False):
            return {
                "artifact": art_ref,
                "inspection": inspection,
                "preview": {
                    "available": False,
                    "kind": "unavailable",
                    "reason": inspection.get("visualPreviewReason") or "PREVIEW_UNAVAILABLE",
                },
            }
        preview: dict[str, Any] = {
            "available": bool(inspection.get("previewAvailable", False)),
            "kind": inspection.get("previewKind", "unavailable"),
            "reason": inspection.get("previewReason"),
        }
        if rec.format == "html":
            raw = self.blobs.read_blob(principal, rec.id, rec.storage_key, rec.content_sha256)
            preview["html"] = raw.decode("utf-8")
        elif rec.format in {"png", "svg"}:
            preview["downloadUrl"] = f"/v1/artifacts/generated/{rec.id}/download"
        elif inspection.get("structuredPreview") is not None:
            preview["structured"] = inspection["structuredPreview"]
        return {
            "artifact": art_ref,
            "inspection": inspection,
            "preview": preview,
        }

    def download_artifact(self, principal: Principal, artifact_id: str) -> tuple[GeneratedArtifactRecord, bytes]:
        rec = self._require_live_artifact(principal, artifact_id)
        data = self.blobs.read_blob(principal, rec.id, rec.storage_key, rec.content_sha256)
        return rec, data

    def revoke_artifact(self, principal: Principal, artifact_id: str) -> dict[str, Any]:
        safe_id = assert_safe_artifact_id(artifact_id, field_name="artifactId")
        rec = self.store.revoke_artifact(principal, safe_id)
        if rec is None:
            raise ArtifactGenError("ARTIFACT_NOT_FOUND", "artifact not found", http_status=404)
        self.blobs.delete_blob(principal, rec.storage_key)
        manifest, _, _ = self._unseal_record(principal, rec)
        return {"artifact": artifact_ref_dict(rec, manifest=manifest)}

    def purge_expired(self, principal: Principal) -> int:
        return self.read_port.purge_expired_artgen(principal)

    def gc_orphan_blobs(self, tenant_id: str | None = None, *, grace_seconds: int = 3600) -> int:
        return self.read_port.gc_orphan_artgen_blobs(tenant_id, grace_seconds=grace_seconds)

    def get_job(self, principal: Principal, job_id: str) -> dict[str, Any]:
        safe_id = assert_safe_artifact_id(job_id, field_name="jobId")
        job = self.store.get_job(principal, safe_id)
        if job is None:
            raise ArtifactGenError("ARTIFACT_NOT_FOUND", "generation job not found", http_status=404)
        return {
            "jobId": job.id,
            "format": job.format,
            "parentArtifactId": job.parent_artifact_id,
            "status": job.status,
            "artifactId": job.artifact_id,
            "errorCode": job.error_code,
            "createdAt": job.created_at,
            "updatedAt": job.updated_at,
        }
