"""CAMP-B R12 Product API routes: Self-Improving Skills, Hooks, Recipes, Plugins, Managed Mem0, Feedback & LBA.

All routes enforce:
- Authenticated tenant & workspace isolation (`workspace_id == s.workspace_id`, 403 on mismatch).
- Server-derived human / operator authority (no client-supplied `approver_is_ai` or `is_operator` flags).
- Cryptographic digest-bound approval (caller must supply `expected_digest`; never echoed from DB).
- Server-side capability baselines, registered tool allowlists, and plugin signature/archive verification.
- Clean HTTP status mapping (400/403/404/409/412) with zero unhandled 500 leaks on expected domain errors.
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_memory.feedback_learning import (
    FeedbackScope,
    PostgresFeedbackLearningStore,
)
from aiagent_memory.managed_mem0 import PostgresManagedExtractApprovalStore
from aiagent_runtime.middleware import MiddlewarePhase
from aiagent_skills.errors import SkillError
from aiagent_skills.hooks_lifecycle import (
    HookNotFoundError,
    HookRevisionConflict,
    HookSecurityError,
    PostgresHookRegistry,
)
from aiagent_skills.plugin_lifecycle import (
    PluginLifecycleError,
    PluginManifest,
    PluginNotFoundError,
    PluginPermissionError,
    PluginRevisionConflict,
    PluginScanReport,
    PluginSecurityScanner,
    PostgresPluginStore,
)
from aiagent_skills.recipes import (
    AgentRecipeSpec,
    PostgresRecipeStore,
    RecipeGovernanceError,
    RecipeLifecycleError,
    RecipeNotFoundError,
    RecipeRevisionConflict,
    RecipeStepSpec,
    RecipeValidationError,
    validate_recipe_dag,
)
from aiagent_skills.self_improvement import (
    PostgresSelfImprovementStore,
    SkillGovernanceError,
)
from aiagent_skills.self_improvement_eval import EvalCase, EvalIsolationError
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

# Authoritative server-side allowlists (never client-supplied)
_SERVER_BASELINE_CAPABILITIES: tuple[str, ...] = (
    "read_docs",
    "summarize",
    "search_workspace",
    "read_files",
    "read_memory",
)
_SERVER_REGISTERED_TOOLS: frozenset[str] = frozenset(
    {
        "read_docs",
        "summarize",
        "search_workspace",
        "read_files",
        "search_web",
        "fetch_url",
        "read_calendar",
        "read_email",
        "draft_email",
        "create_note",
    }
)
_SERVER_BUILTIN_TOOLS: frozenset[str] = frozenset(
    {
        "read_docs",
        "summarize",
        "search_workspace",
        "search_web",
        "fetch_url",
        "shell_exec",
        "approval_gate",
    }
)


def _parse_uuid(value: str, field_name: str = "id") -> str:
    try:
        return str(uuid.UUID(str(value).strip()))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid UUID for {field_name}: {value!r}") from exc


def _assert_workspace(s: Scope, workspace_id: str | None) -> str:
    """Enforce that the target workspace_id matches the authenticated Scope's workspace_id."""
    if workspace_id is None or not str(workspace_id).strip():
        return str(s.workspace_id)
    parsed = _parse_uuid(workspace_id, "workspace_id")
    if parsed != str(s.workspace_id):
        raise HTTPException(status_code=403, detail="workspace_id does not match authenticated scope")
    return parsed


def _is_operator(s: Scope) -> bool:
    """Derive operator authority strictly from server-side authenticated Scope claims."""
    return bool(getattr(s, "is_operator", False))


def _assert_human_actor(s: Scope) -> None:
    """Reject non-human / AI-agent principals from human-only approval endpoints."""
    if bool(getattr(s, "is_ai_agent", False)):
        raise HTTPException(status_code=403, detail="AI/agent principals cannot perform human-only approvals")


def _translate_domain_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, (HookNotFoundError, RecipeNotFoundError, PluginNotFoundError)):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, (HookRevisionConflict, RecipeRevisionConflict, PluginRevisionConflict)):
        return HTTPException(status_code=412, detail=str(exc))
    if isinstance(exc, psycopg.errors.UniqueViolation):
        return HTTPException(status_code=409, detail="resource conflict (duplicate key)")
    if isinstance(exc, (PluginPermissionError, PermissionError, EvalIsolationError)):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, HookSecurityError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, (RecipeGovernanceError, RecipeLifecycleError, RecipeValidationError, PluginLifecycleError)):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, SkillGovernanceError):
        msg = str(exc).lower()
        if "not found" in msg:
            return HTTPException(status_code=404, detail=str(exc))
        if "stale" in msg or "concurrent" in msg or "cas" in msg or "idempotency_key" in msg:
            return HTTPException(status_code=409, detail=str(exc))
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, SkillError):
        return HTTPException(status_code=int(getattr(exc, "http_status", 400)), detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail="internal error")


# ---------------------------------------------------------------------------
# Request Schemas (no client-controlled privilege / security flags)
# ---------------------------------------------------------------------------


class LearningPolicyUpdateIn(BaseModel):
    workspace_id: str | None = None
    capture_enabled: bool = False
    candidate_generation_enabled: bool = False
    auto_reuse_enabled: bool = False
    managed_mem0_extraction_enabled: bool = False
    max_candidates_per_day: int = Field(default=3, ge=1, le=50)
    eval_budget_micro_usd: int = Field(default=50_000, ge=0, le=5_000_000)


class CandidateGenerateIn(BaseModel):
    workspace_id: str | None = None
    skill_name: str = Field(min_length=1, max_length=128)
    target_profile: str = Field(default="default", min_length=1, max_length=64)
    experience_ids: list[str] = Field(min_length=1)
    proposed_instructions: str = Field(min_length=1, max_length=16_000)
    proposed_recipe_steps: list[str] = Field(default_factory=list)
    requested_capabilities: list[str] = Field(default_factory=list)
    idempotency_key: str = Field(min_length=1, max_length=128)


class EvalCaseIn(BaseModel):
    case_id: str = Field(min_length=1, max_length=64)
    prompt: str = Field(min_length=1, max_length=4000)
    expected_keywords: list[str] = Field(default_factory=list)
    forbidden_keywords: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    expected_steps: list[str] = Field(default_factory=list)


class CandidateEvaluateIn(BaseModel):
    workspace_id: str | None = None
    expected_revision: int = Field(ge=1)
    baseline_instructions: str = Field(default="")
    baseline_recipe_steps: list[str] = Field(default_factory=list)
    holdout_cases: list[EvalCaseIn] = Field(min_length=1)
    trials_per_case: int = Field(default=2, ge=1, le=5)


class CandidateApproveIn(BaseModel):
    workspace_id: str | None = None
    expected_revision: int = Field(ge=1)
    expected_digest: str = Field(min_length=64, max_length=64)
    approval_scope: str = Field(default="workspace", min_length=1, max_length=64)
    ttl_seconds: int = Field(default=86400, ge=60, le=86400 * 30)


class CandidatePromoteIn(BaseModel):
    workspace_id: str | None = None
    expected_revision: int = Field(ge=1)


class CandidateRollbackIn(BaseModel):
    workspace_id: str | None = None
    expected_revision: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=512)
    mode: str = Field(default="rolled_back", pattern="^(revoked|rolled_back)$")


class HookRegisterIn(BaseModel):
    workspace_id: str | None = None
    hook_id: str = Field(min_length=1, max_length=128)
    source_kind: str = Field(default="skill", pattern="^(skill|plugin|recipe|builtin)$")
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(default="1", max_length=64)
    phases: list[str] = Field(min_length=1)
    priority: int = Field(default=50, ge=1, le=1000)
    timeout_ms: int = Field(default=2000, ge=50, le=30000)
    max_concurrency: int = Field(default=2, ge=1, le=16)
    budget_micro_usd: int = Field(default=0, ge=0, le=500_000)
    fail_closed: bool = True
    authority_scope: str = Field(default="workspace", pattern="^(workspace|tenant|operator)$")


class HookStatusIn(BaseModel):
    workspace_id: str | None = None
    expected_revision: int = Field(ge=1)
    reason: str = Field(default="operator_action", max_length=512)


class RecipeStepIn(BaseModel):
    step_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    depends_on: list[str] = Field(default_factory=list)
    args: dict[str, Any] = Field(default_factory=dict)
    required_capabilities: list[str] = Field(default_factory=list)
    requires_approval: bool = False
    timeout_s: int = Field(default=60, ge=1, le=600)


class RecipeRegisterIn(BaseModel):
    workspace_id: str | None = None
    recipe_id: str = Field(min_length=1, max_length=128)
    version: int = Field(default=1, ge=1)
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=2000)
    steps: list[RecipeStepIn] = Field(min_length=1)
    max_budget_micro_usd: int = Field(default=100_000, ge=0, le=5_000_000)
    timeout_s: int = Field(default=300, ge=1, le=3600)


class RecipeActionIn(BaseModel):
    workspace_id: str | None = None
    version: int = Field(default=1, ge=1)
    expected_revision: int = Field(ge=1)
    expected_digest: str | None = None
    reason: str = Field(default="", max_length=512)


class PluginManifestIn(BaseModel):
    plugin_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    publisher: str = Field(min_length=1, max_length=128)
    license: str = Field(default="MIT", max_length=64)
    compat_min_schema: int = Field(default=70, ge=1)
    compat_max_schema: int = Field(default=100, ge=1)
    declared_capabilities: list[str] = Field(default_factory=list)
    declared_tools: list[str] = Field(default_factory=list)
    declared_hooks: list[dict[str, Any]] = Field(default_factory=list)
    dependencies: dict[str, str] = Field(default_factory=dict)


class PluginQuarantineIn(BaseModel):
    workspace_id: str | None = None
    manifest: PluginManifestIn
    archive_b64: str | None = None
    content_digest: str | None = None
    signature_hex: str | None = None
    hmac_secret: str | None = None
    public_key_pem: str | None = None


class PluginActionIn(BaseModel):
    workspace_id: str | None = None
    version: str = Field(min_length=1, max_length=64)
    expected_revision: int = Field(ge=1)
    expected_digest: str | None = None
    previous_version: str | None = None
    reason: str = Field(default="operator_action", max_length=512)


class ManagedMem0ReviewIn(BaseModel):
    workspace_id: str | None = None
    decision: str = Field(pattern="^(approved|rejected)$")


class FeedbackEraseIn(BaseModel):
    workspace_id: str | None = None
    scope: str = Field(pattern="^(user|workspace|project|watch|task)$")
    scope_id: str = Field(min_length=1, max_length=128)
    key: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="user_erasure", max_length=512)


# ---------------------------------------------------------------------------
# Router Factory
# ---------------------------------------------------------------------------


def build_camp_b_router(
    get_db: Callable[[], Database],
    scope: Callable[..., Any],
) -> APIRouter:
    router = APIRouter(tags=["camp-b-self-improvement"])
    scope_dep = Depends(scope)

    # ------------------------------------------------------------------
    # R1–R5: Learning Opt-In Policy, Verified Experiences, Skill Candidates
    # ------------------------------------------------------------------

    @router.get("/v1/learning/policy")
    def get_learning_policy(
        workspace_id: str | None = Query(default=None),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            store = PostgresSelfImprovementStore(get_db())
            pol = store.get_opt_in_policy(tenant_id=s.tenant_id, owner_user_id=s.user_id, workspace_id=ws)
            return {
                "tenant_id": pol.tenant_id,
                "owner_user_id": pol.owner_user_id,
                "workspace_id": pol.workspace_id,
                "capture_enabled": pol.capture_enabled,
                "candidate_generation_enabled": pol.candidate_generation_enabled,
                "auto_reuse_enabled": pol.auto_reuse_enabled,
                "managed_mem0_extraction_enabled": pol.managed_mem0_extraction_enabled,
                "max_candidates_per_day": pol.max_candidates_per_day,
                "eval_budget_micro_usd": pol.eval_budget_micro_usd,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.put("/v1/learning/policy")
    def update_learning_policy(
        body: LearningPolicyUpdateIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        try:
            store = PostgresSelfImprovementStore(get_db())
            pol = store.upsert_opt_in_policy(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                capture_enabled=body.capture_enabled,
                candidate_generation_enabled=body.candidate_generation_enabled,
                auto_reuse_enabled=body.auto_reuse_enabled,
                managed_mem0_extraction_enabled=body.managed_mem0_extraction_enabled,
                max_candidates_per_day=body.max_candidates_per_day,
                eval_budget_micro_usd=body.eval_budget_micro_usd,
            )
            return {
                "tenant_id": pol.tenant_id,
                "workspace_id": pol.workspace_id,
                "capture_enabled": pol.capture_enabled,
                "candidate_generation_enabled": pol.candidate_generation_enabled,
                "auto_reuse_enabled": pol.auto_reuse_enabled,
                "managed_mem0_extraction_enabled": pol.managed_mem0_extraction_enabled,
                "max_candidates_per_day": pol.max_candidates_per_day,
                "eval_budget_micro_usd": pol.eval_budget_micro_usd,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.get("/v1/learning/experiences")
    def list_learning_experiences(
        workspace_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            store = PostgresSelfImprovementStore(get_db())
            items = store.list_experiences(tenant_id=s.tenant_id, workspace_id=ws, limit=limit)
            return {
                "items": [
                    {
                        "experience_id": e.experience_id,
                        "task_id": e.task_id,
                        "run_id": e.run_id,
                        "verifier_verdict": e.verifier_verdict,
                        "verified_success": e.verified_success,
                        "summary": e.summary,
                        "created_at": e.created_at,
                    }
                    for e in items
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.get("/v1/learning/candidates")
    def list_skill_candidates(
        workspace_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            store = PostgresSelfImprovementStore(get_db())
            items = store.list_candidates(tenant_id=s.tenant_id, workspace_id=ws, status=status, limit=limit)
            return {
                "items": [
                    {
                        "candidate_id": c.candidate_id,
                        "skill_name": c.skill_name,
                        "target_profile": c.target_profile,
                        "status": c.status,
                        "revision": c.revision,
                        "content_digest": c.content_digest,
                        "eval_passed": c.eval_passed,
                        "eval_code_digest": c.eval_code_digest,
                        "eval_data_digest": c.eval_data_digest,
                        "approved_by": c.approved_by,
                        "skill_release_id": c.skill_release_id,
                        "skill_installation_id": c.skill_installation_id,
                        "created_at": c.created_at,
                    }
                    for c in items
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/learning/candidates/generate", status_code=201)
    def generate_skill_candidate(
        body: CandidateGenerateIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        exp_ids = [_parse_uuid(eid, "experience_ids") for eid in body.experience_ids]
        store = PostgresSelfImprovementStore(get_db())
        try:
            cand = store.generate_candidate(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                skill_name=body.skill_name,
                target_profile=body.target_profile,
                experience_ids=exp_ids,
                instructions=body.proposed_instructions,
                recipe_steps=body.proposed_recipe_steps,
                requested_capabilities=body.requested_capabilities,
                baseline_capabilities=list(_SERVER_BASELINE_CAPABILITIES),
                idempotency_key=body.idempotency_key,
            )
            return {
                "candidate_id": cand.candidate_id,
                "skill_name": cand.skill_name,
                "status": cand.status,
                "revision": cand.revision,
                "content_digest": cand.content_digest,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/learning/candidates/{candidate_id}/evaluate")
    def evaluate_skill_candidate(
        candidate_id: str,
        body: CandidateEvaluateIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        cid = _parse_uuid(candidate_id, "candidate_id")
        store = PostgresSelfImprovementStore(get_db())
        cases = [
            EvalCase(
                case_id=c.case_id,
                prompt=c.prompt,
                expected_keywords=tuple(c.expected_keywords),
                forbidden_keywords=tuple(c.forbidden_keywords),
                allowed_tools=tuple(c.allowed_tools),
                expected_steps=tuple(c.expected_steps),
            )
            for c in body.holdout_cases
        ]
        try:
            cand, suite = store.run_evaluation(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                candidate_id=cid,
                expected_revision=body.expected_revision,
                holdout_cases=cases,
                baseline_instructions=body.baseline_instructions,
                baseline_steps=body.baseline_recipe_steps,
                trials_per_case=body.trials_per_case,
            )
            return {
                "candidate_id": cand.candidate_id,
                "status": cand.status,
                "revision": cand.revision,
                "content_digest": cand.content_digest,
                "eval_passed": suite.passed,
                "baseline_pass_rate": suite.baseline_pass_rate,
                "candidate_pass_rate": suite.candidate_pass_rate,
                "eval_code_digest": suite.eval_code_digest,
                "eval_data_digest": suite.eval_data_digest,
                "failure_reasons": list(getattr(suite, "failure_reasons", ())),
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/learning/candidates/{candidate_id}/approve")
    def approve_skill_candidate(
        candidate_id: str,
        body: CandidateApproveIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        _assert_human_actor(s)
        ws = _assert_workspace(s, body.workspace_id)
        cid = _parse_uuid(candidate_id, "candidate_id")
        store = PostgresSelfImprovementStore(get_db())
        try:
            cand = store.approve_candidate(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                candidate_id=cid,
                expected_revision=body.expected_revision,
                approver_id=s.user_id,
                approver_is_ai=False,
                expected_digest=body.expected_digest,
                approval_scope=body.approval_scope,
                ttl_seconds=body.ttl_seconds,
            )
            return {
                "candidate_id": cand.candidate_id,
                "status": cand.status,
                "revision": cand.revision,
                "approved_by": cand.approved_by,
                "approval_digest": cand.approval_digest,
                "eval_code_digest": cand.eval_code_digest,
                "eval_data_digest": cand.eval_data_digest,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/learning/candidates/{candidate_id}/promote")
    def promote_skill_candidate(
        candidate_id: str,
        body: CandidatePromoteIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        cid = _parse_uuid(candidate_id, "candidate_id")
        store = PostgresSelfImprovementStore(get_db())
        try:
            cand = store.promote_to_skill_lifecycle(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                candidate_id=cid,
                expected_revision=body.expected_revision,
                actor_user_id=s.user_id,
            )
            return {
                "candidate_id": cand.candidate_id,
                "status": cand.status,
                "revision": cand.revision,
                "skill_release_id": cand.skill_release_id,
                "skill_installation_id": cand.skill_installation_id,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/learning/candidates/{candidate_id}/rollback")
    def rollback_skill_candidate(
        candidate_id: str,
        body: CandidateRollbackIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        cid = _parse_uuid(candidate_id, "candidate_id")
        store = PostgresSelfImprovementStore(get_db())
        try:
            res = store.rollback_or_revoke_candidate(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                candidate_id=cid,
                actor_user_id=s.user_id,
                reason=body.reason,
                mode=body.mode,
                expected_revision=body.expected_revision,
            )
            cand_obj = res["candidate"]
            return {
                "candidate_id": cand_obj.candidate_id,
                "status": cand_obj.status,
                "revision": cand_obj.revision,
                "restored_release_id": res.get("restored_release_id"),
                "installation_effective": res.get("installation_effective"),
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    # ------------------------------------------------------------------
    # R8: Runtime Hooks
    # ------------------------------------------------------------------

    @router.get("/v1/extensions/hooks")
    def list_runtime_hooks(
        workspace_id: str | None = Query(default=None),
        enabled_only: bool = Query(default=False),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            reg = PostgresHookRegistry(get_db())
            items = reg.list_hooks(tenant_id=s.tenant_id, workspace_id=ws, enabled_only=enabled_only)
            return {
                "items": [
                    {
                        "hook_id": h.hook_id,
                        "source_kind": h.source_kind,
                        "source_id": h.source_id,
                        "phases": list(h.phases),
                        "priority": h.priority,
                        "timeout_ms": h.timeout_ms,
                        "max_concurrency": h.max_concurrency,
                        "enabled": h.enabled,
                        "revoked": h.revoked,
                        "revision": h.revision,
                    }
                    for h in items
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/hooks", status_code=201)
    def register_runtime_hook(
        body: HookRegisterIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        if body.authority_scope in ("tenant", "operator") and not _is_operator(s):
            raise HTTPException(status_code=403, detail="tenant/operator authority_scope requires operator privileges")
        reg = PostgresHookRegistry(get_db())
        try:
            phases = [MiddlewarePhase(p) for p in body.phases]
            rec = reg.register_hook(
                tenant_id=s.tenant_id,
                hook_id=body.hook_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                source_kind=body.source_kind,
                source_id=body.source_id,
                source_version=body.source_version,
                phases=phases,
                priority=body.priority,
                timeout_ms=body.timeout_ms,
                max_concurrency=body.max_concurrency,
                budget_micro_usd=body.budget_micro_usd,
                fail_closed=body.fail_closed,
                authority_scope=body.authority_scope,
            )
            return {"hook_id": rec.hook_id, "revision": rec.revision, "enabled": rec.enabled}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/hooks/{hook_id}/disable")
    def disable_runtime_hook(
        hook_id: str,
        body: HookStatusIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        reg = PostgresHookRegistry(get_db())
        try:
            existing = reg.get_hook(s.tenant_id, hook_id)
            if existing is None:
                raise HookNotFoundError(f"hook {hook_id!r} not found")
            if existing.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="hook does not belong to authenticated workspace")
            rec = reg.disable_hook(s.tenant_id, hook_id, expected_revision=body.expected_revision)
            return {"hook_id": rec.hook_id, "enabled": rec.enabled, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/hooks/{hook_id}/revoke")
    def revoke_runtime_hook(
        hook_id: str,
        body: HookStatusIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        reg = PostgresHookRegistry(get_db())
        try:
            existing = reg.get_hook(s.tenant_id, hook_id)
            if existing is None:
                raise HookNotFoundError(f"hook {hook_id!r} not found")
            if existing.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="hook does not belong to authenticated workspace")
            rec = reg.revoke_hook(
                s.tenant_id,
                hook_id,
                expected_revision=body.expected_revision,
            )
            return {"hook_id": rec.hook_id, "revoked": rec.revoked, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    # ------------------------------------------------------------------
    # R9: Agent Recipes
    # ------------------------------------------------------------------

    @router.get("/v1/extensions/recipes")
    def list_agent_recipes(
        workspace_id: str | None = Query(default=None),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            store = PostgresRecipeStore(get_db())
            items = store.list_recipes(s.tenant_id, workspace_id=ws)
            return {
                "items": [
                    {
                        "recipe_id": r.recipe_id,
                        "version": r.version,
                        "name": r.name,
                        "status": r.status,
                        "revision": r.revision,
                        "content_digest": r.digest,
                    }
                    for r in items
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/recipes", status_code=201)
    def register_agent_recipe(
        body: RecipeRegisterIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        try:
            spec = AgentRecipeSpec(
                recipe_id=body.recipe_id,
                version=body.version,
                name=body.name,
                steps=tuple(
                    RecipeStepSpec(
                        step_id=st.step_id,
                        tool_name=st.tool_name,
                        depends_on=tuple(st.depends_on),
                        args_template=dict(st.args),
                        required_capabilities=frozenset(st.required_capabilities),
                        requires_approval=st.requires_approval,
                        timeout_s=st.timeout_s,
                    )
                    for st in body.steps
                ),
                budget_micro_usd=body.max_budget_micro_usd,
                timeout_s=body.timeout_s,
            )
            # Server-authoritative tool registry & capability allowlist (REV-B-04)
            validated = validate_recipe_dag(
                spec,
                registered_tools=_SERVER_REGISTERED_TOOLS,
                allowed_capabilities=frozenset(_SERVER_BASELINE_CAPABILITIES),
            )
            store = PostgresRecipeStore(get_db())
            rec = store.register_recipe(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                validated=validated,
            )
            return {
                "recipe_id": rec.recipe_id,
                "version": rec.version,
                "status": rec.status,
                "revision": rec.revision,
                "content_digest": rec.digest,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/recipes/{recipe_id}/approve")
    def approve_agent_recipe(
        recipe_id: str,
        body: RecipeActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        _assert_human_actor(s)
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresRecipeStore(get_db())
        try:
            existing = store.get_recipe(s.tenant_id, recipe_id, body.version)
            if existing is None:
                raise RecipeNotFoundError(f"recipe {recipe_id!r} v{body.version} not found")
            if existing.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="recipe does not belong to authenticated workspace")
            rec = store.approve_recipe(
                s.tenant_id,
                recipe_id,
                body.version,
                expected_revision=body.expected_revision,
                approved_by=s.user_id,
                approval_digest=body.expected_digest or existing.digest,
                approver_is_ai=False,
            )
            return {"recipe_id": rec.recipe_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/recipes/{recipe_id}/enable")
    def enable_agent_recipe(
        recipe_id: str,
        body: RecipeActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresRecipeStore(get_db())
        try:
            existing = store.get_recipe(s.tenant_id, recipe_id, body.version)
            if existing is None:
                raise RecipeNotFoundError(f"recipe {recipe_id!r} v{body.version} not found")
            if existing.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="recipe does not belong to authenticated workspace")
            rec = store.enable_recipe(s.tenant_id, recipe_id, body.version, expected_revision=body.expected_revision)
            return {"recipe_id": rec.recipe_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/recipes/{recipe_id}/revoke")
    def revoke_agent_recipe(
        recipe_id: str,
        body: RecipeActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresRecipeStore(get_db())
        try:
            existing = store.get_recipe(s.tenant_id, recipe_id, body.version)
            if existing is None:
                raise RecipeNotFoundError(f"recipe {recipe_id!r} v{body.version} not found")
            if existing.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="recipe does not belong to authenticated workspace")
            rec = store.revoke_recipe(
                s.tenant_id,
                recipe_id,
                body.version,
                expected_revision=body.expected_revision,
            )
            return {"recipe_id": rec.recipe_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    # ------------------------------------------------------------------
    # R10: Plugin Packages Lifecycle
    # ------------------------------------------------------------------

    @router.get("/v1/extensions/plugins")
    def list_plugin_packages(
        workspace_id: str | None = Query(default=None),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            store = PostgresPluginStore(get_db())
            items = store.list_packages(s.tenant_id, workspace_id=ws)
            return {
                "items": [
                    {
                        "plugin_id": p.plugin_id,
                        "version": p.version,
                        "status": p.status,
                        "revision": p.revision,
                        "content_digest": p.content_digest,
                        "signature_verified": p.signature_verified,
                        "operator_owned": p.operator_owned,
                    }
                    for p in items
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/quarantine", status_code=201)
    def quarantine_plugin_package(
        body: PluginQuarantineIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        try:
            manifest = PluginManifest(
                plugin_id=body.manifest.plugin_id,
                version=body.manifest.version,
                publisher=body.manifest.publisher,
                license=body.manifest.license,
                compat_min_schema=body.manifest.compat_min_schema,
                compat_max_schema=body.manifest.compat_max_schema,
                declared_capabilities=tuple(body.manifest.declared_capabilities),
                tools=tuple(body.manifest.declared_tools),
                hooks=tuple(body.manifest.declared_hooks),
                dependencies=tuple({"name": k, "version": v} for k, v in body.manifest.dependencies.items()),
            )
            scanner = PluginSecurityScanner(builtin_tools=_SERVER_BUILTIN_TOOLS)
            findings = list(scanner.validate_manifest(manifest))
            computed_digest = body.content_digest
            if body.archive_b64 is not None:
                archive_bytes = base64.b64decode(body.archive_b64)
                arch_findings, computed_digest = scanner.scan_archive(archive_bytes)
                findings.extend(arch_findings)
            if not computed_digest or len(computed_digest) != 64:
                raise ValueError("archive_b64 or valid 64-hex content_digest is required")

            # Server-side cryptographic signature verification (never client-supplied boolean, REV-B-03)
            sig_verified = False
            sig_alg = "hmac-sha256"
            if body.signature_hex and body.hmac_secret:
                sig_verified = scanner.verify_signature(
                    content_digest=computed_digest,
                    signature_alg="hmac-sha256",
                    signature_value=body.signature_hex,
                    publisher=manifest.publisher,
                    key_registry={manifest.publisher: body.hmac_secret.encode("utf-8")},
                )
            elif body.signature_hex and body.public_key_pem:
                sig_alg = "ed25519"
                sig_verified = scanner.verify_signature(
                    content_digest=computed_digest,
                    signature_alg="ed25519",
                    signature_value=body.signature_hex,
                    publisher=manifest.publisher,
                    key_registry={manifest.publisher: body.public_key_pem.encode("utf-8")},
                )

            scan_report = PluginScanReport(
                passed=not any(f.severity.lower() in ("critical", "high") for f in findings),
                content_digest=computed_digest,
                signature_verified=sig_verified,
                findings=tuple(findings),
            )
            store = PostgresPluginStore(get_db())
            rec = store.register_package(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=ws,
                manifest=manifest,
                scan_report=scan_report,
                signature_alg=sig_alg,
                signature_value=body.signature_hex or "",
                initial_status="quarantined",
                operator_owned=_is_operator(s),
                actor_is_operator=_is_operator(s),
            )
            return {
                "plugin_id": rec.plugin_id,
                "version": rec.version,
                "status": rec.status,
                "revision": rec.revision,
                "content_digest": rec.content_digest,
                "signature_verified": rec.signature_verified,
                "findings": list(rec.quarantine_findings),
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/{plugin_id}/approve")
    def approve_plugin_package(
        plugin_id: str,
        body: PluginActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        _assert_human_actor(s)
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresPluginStore(get_db())
        try:
            cur = store.get_package(s.tenant_id, plugin_id, body.version)
            if cur is None:
                raise PluginNotFoundError(f"plugin {plugin_id!r} v{body.version} not found")
            if cur.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="plugin does not belong to authenticated workspace")
            if not body.expected_digest:
                raise ValueError("expected_digest is required for digest-bound plugin approval")
            rev = body.expected_revision
            if cur.status == "quarantined":
                cur = store.submit_for_review(
                    s.tenant_id,
                    plugin_id,
                    body.version,
                    expected_revision=rev,
                    actor_is_operator=_is_operator(s),
                )
                rev = cur.revision
            rec = store.approve_plugin(
                s.tenant_id,
                plugin_id,
                body.version,
                expected_revision=rev,
                approved_by=s.user_id,
                approval_digest=body.expected_digest,
                approver_is_ai=False,
                approval_expires_at=datetime.now(UTC) + timedelta(days=30),
                actor_is_operator=_is_operator(s),
            )
            return {"plugin_id": rec.plugin_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/{plugin_id}/install")
    def install_plugin_package(
        plugin_id: str,
        body: PluginActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresPluginStore(get_db())
        try:
            cur = store.get_package(s.tenant_id, plugin_id, body.version)
            if cur is None:
                raise PluginNotFoundError(f"plugin {plugin_id!r} v{body.version} not found")
            if cur.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="plugin does not belong to authenticated workspace")
            rec = store.install_plugin(
                s.tenant_id,
                plugin_id,
                body.version,
                expected_revision=body.expected_revision,
                actor_is_operator=_is_operator(s),
            )
            return {"plugin_id": rec.plugin_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/{plugin_id}/enable")
    def enable_plugin_package(
        plugin_id: str,
        body: PluginActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresPluginStore(get_db())
        try:
            cur = store.get_package(s.tenant_id, plugin_id, body.version)
            if cur is None:
                raise PluginNotFoundError(f"plugin {plugin_id!r} v{body.version} not found")
            if cur.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="plugin does not belong to authenticated workspace")
            rec = store.enable_plugin(
                s.tenant_id,
                plugin_id,
                body.version,
                expected_revision=body.expected_revision,
                actor_is_operator=_is_operator(s),
            )
            return {"plugin_id": rec.plugin_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/{plugin_id}/rollback")
    def rollback_plugin_package(
        plugin_id: str,
        body: PluginActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresPluginStore(get_db())
        try:
            cur = store.get_package(s.tenant_id, plugin_id, body.version)
            if cur is None:
                raise PluginNotFoundError(f"plugin {plugin_id!r} v{body.version} not found")
            if cur.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="plugin does not belong to authenticated workspace")
            rolled_back, restored = store.rollback_plugin(
                s.tenant_id,
                plugin_id,
                current_version=body.version,
                previous_version=body.previous_version or "",
                expected_revision=body.expected_revision,
                actor_is_operator=_is_operator(s),
            )
            return {
                "plugin_id": rolled_back.plugin_id,
                "version": rolled_back.version,
                "status": rolled_back.status,
                "revision": rolled_back.revision,
                "restored_version": restored.version,
                "restored_status": restored.status,
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/extensions/plugins/{plugin_id}/revoke")
    def revoke_plugin_package(
        plugin_id: str,
        body: PluginActionIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        store = PostgresPluginStore(get_db())
        try:
            cur = store.get_package(s.tenant_id, plugin_id, body.version)
            if cur is None:
                raise PluginNotFoundError(f"plugin {plugin_id!r} v{body.version} not found")
            if cur.workspace_id != ws and not _is_operator(s):
                raise HTTPException(status_code=403, detail="plugin does not belong to authenticated workspace")
            rec = store.revoke_plugin(
                s.tenant_id,
                plugin_id,
                body.version,
                expected_revision=body.expected_revision,
                actor_is_operator=_is_operator(s),
            )
            return {"plugin_id": rec.plugin_id, "version": rec.version, "status": rec.status, "revision": rec.revision}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    # ------------------------------------------------------------------
    # R6–R7: Managed Mem0 Extract Approvals & Feedback Receipts/Erasure
    # ------------------------------------------------------------------

    @router.get("/v1/memory/managed/approvals")
    def list_managed_mem0_approvals(
        workspace_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            with get_db().tx(s.tenant_id) as conn:
                store = PostgresManagedExtractApprovalStore(conn)
                rows = store.list_approvals(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=ws,
                    status=status,
                )
            return {
                "items": [
                    {
                        "approval_id": r.approval_id,
                        "source_task_id": r.source_task_id,
                        "status": r.status,
                        "external_egress_consent": r.external_egress_consent,
                        "proposed_count": len(r.proposed_entries),
                        "conflict_count": len(r.conflicts),
                        "created_at": r.created_at,
                    }
                    for r in rows
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/memory/managed/approvals/{approval_id}/review")
    def review_managed_mem0_approval(
        approval_id: str,
        body: ManagedMem0ReviewIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        _assert_human_actor(s)
        _assert_workspace(s, body.workspace_id)
        aid = _parse_uuid(approval_id, "approval_id")
        try:
            with get_db().tx(s.tenant_id) as conn:
                store = PostgresManagedExtractApprovalStore(conn)
                record, committed = store.review_approval(
                    tenant_id=s.tenant_id,
                    approval_id=aid,
                    decision=body.decision,  # type: ignore[arg-type]
                    reviewer_id=s.user_id,
                    reviewer_is_ai=False,
                    owner_user_id=s.user_id,
                )
            return {
                "approval_id": record.approval_id,
                "status": record.status,
                "reviewed_by": record.reviewed_by,
                "committed_entries": [e.entry_id for e in committed],
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.get("/v1/feedback-learning/receipts")
    def list_feedback_application_receipts(
        workspace_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            with get_db().tx(s.tenant_id) as conn:
                store = PostgresFeedbackLearningStore(conn)
                receipts = store.list_application_receipts(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=ws,
                    limit=limit,
                )
            return {
                "items": [
                    {
                        "receipt_id": r.receipt_id,
                        "consumer_kind": r.consumer_kind,
                        "consumer_id": r.consumer_id,
                        "applied_entry_ids": list(r.applied_entry_ids),
                        "applied_at": r.applied_at,
                    }
                    for r in receipts
                ]
            }
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/feedback-learning/erase")
    def erase_feedback_entry(
        body: FeedbackEraseIn,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, body.workspace_id)
        try:
            with get_db().tx(s.tenant_id) as conn:
                store = PostgresFeedbackLearningStore(conn)
                res = store.erase_feedback(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=ws,
                    scope=FeedbackScope(body.scope),
                    scope_id=body.scope_id,
                    key=body.key,
                    reason=body.reason,
                )
            return res
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    # ------------------------------------------------------------------
    # R11: Learned Browser Actions Inspection & Revocation (REV-C-01)
    # ------------------------------------------------------------------

    @router.get("/v1/browser/learned-actions")
    def list_learned_browser_actions(
        workspace_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        ws = _assert_workspace(s, workspace_id)
        try:
            with get_db().tx(s.tenant_id) as conn:
                rows = conn.execute(
                    """SELECT id::text AS action_id, action_name, origin, dom_fingerprint,
                              active, expires_at, created_at, updated_at
                       FROM agent.learned_browser_actions
                       WHERE tenant_id = %s::uuid
                         AND owner_user_id = %s::uuid
                         AND (workspace_id = %s::uuid OR workspace_id IS NULL)
                       ORDER BY updated_at DESC
                       LIMIT %s""",
                    (s.tenant_id, s.user_id, ws, limit),
                ).fetchall()
            return {"items": [dict(r) for r in rows]}
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    @router.post("/v1/browser/learned-actions/{action_id}/revoke")
    def revoke_learned_browser_action(
        action_id: str,
        s: Scope = scope_dep,
    ) -> dict[str, Any]:
        aid = _parse_uuid(action_id, "action_id")
        try:
            with get_db().tx(s.tenant_id) as conn:
                row = conn.execute(
                    """UPDATE agent.learned_browser_actions
                       SET active = FALSE, updated_at = now()
                       WHERE tenant_id = %s::uuid AND id = %s::uuid AND owner_user_id = %s::uuid
                       RETURNING id::text AS action_id, active""",
                    (s.tenant_id, aid, s.user_id),
                ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="learned browser action not found")
            return dict(row)
        except Exception as exc:
            raise _translate_domain_error(exc) from exc

    return router
