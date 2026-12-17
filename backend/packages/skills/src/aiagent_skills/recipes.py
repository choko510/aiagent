"""Agent Recipes DAG Validation, Durable Lifecycle & Pipeline-Delegated Execution (CAMP-B R9 / SPEC-GAP-0027).

Enforces:
- Static DAG validation via Kahn's algorithm (acyclic, registered tools only, no capability escalation,
  bounded max_steps/budget_micro_usd/timeout_s, valid input/output schemas, deterministic 64-hex SHA-256 digest).
- Durable PostgreSQL lifecycle (quarantined -> approved [human-only, digest-bound] -> enabled -> disabled/revoked)
  with CAS on revision.
- Step execution delegated strictly to CAMP-A ToolGateway / pipeline callbacks (no second DAG engine,
  no direct HTTP or shell execution).
- Pre-step re-verification of goal_revision, lease_epoch, cancel/pause state (PLG-011), awaiting_approval
  checkpoint/resume, fail-closed halt on UNKNOWN effect, step receipts, and Verifier verdict persistence.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import re
import uuid
from collections.abc import Awaitable, Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import psycopg
from aiagent_core.db import Database
from aiagent_domain.ids import utc_instant

from .errors import LifecycleConflict, RevisionConflict, SkillError, SkillNotAvailable

MAX_RECIPE_STEPS_LIMIT = 64
MIN_RECIPE_STEPS_LIMIT = 1
MAX_RECIPE_TIMEOUT_S = 3600
MIN_RECIPE_TIMEOUT_S = 1
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_SCHEMA_TYPES = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})


class RecipeError(SkillError):
    code = "RECIPE_ERROR"


class RecipeValidationError(RecipeError, ValueError):
    code = "RECIPE_VALIDATION_ERROR"


class RecipeLifecycleError(LifecycleConflict):
    code = "RECIPE_LIFECYCLE_ERROR"


class RecipeRevisionConflict(RevisionConflict):
    code = "RECIPE_STALE_REVISION"


class RecipeNotFoundError(SkillNotAvailable):
    code = "RECIPE_NOT_FOUND"


class RecipeGovernanceError(PermissionError):
    """Raised on AI self-approval, digest mismatch, or revoked recipe execution."""


@dataclass(frozen=True, slots=True)
class RecipeStepSpec:
    step_id: str
    tool_name: str
    depends_on: tuple[str, ...] = ()
    args_template: dict[str, Any] = field(default_factory=dict)
    required_capabilities: frozenset[str] = frozenset()
    requires_approval: bool = False
    timeout_s: int = 30
    estimated_cost_micro_usd: int = 0
    idempotent: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "tool_name": self.tool_name,
            "depends_on": list(self.depends_on),
            "args_template": dict(self.args_template),
            "required_capabilities": sorted(self.required_capabilities),
            "requires_approval": bool(self.requires_approval),
            "timeout_s": int(self.timeout_s),
            "estimated_cost_micro_usd": int(self.estimated_cost_micro_usd),
            "idempotent": bool(self.idempotent),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecipeStepSpec:
        return cls(
            step_id=str(data["step_id"]),
            tool_name=str(data["tool_name"]),
            depends_on=tuple(str(d) for d in (data.get("depends_on") or ())),
            args_template=dict(data.get("args_template") or {}),
            required_capabilities=frozenset(str(c) for c in (data.get("required_capabilities") or ())),
            requires_approval=bool(data.get("requires_approval", False)),
            timeout_s=int(data.get("timeout_s", 30)),
            estimated_cost_micro_usd=int(data.get("estimated_cost_micro_usd", 0)),
            idempotent=bool(data.get("idempotent", True)),
        )


@dataclass(frozen=True, slots=True)
class AgentRecipeSpec:
    recipe_id: str
    version: int
    name: str
    steps: tuple[RecipeStepSpec, ...]
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    required_capabilities: frozenset[str] = frozenset()
    budget_micro_usd: int = 100_000
    max_steps: int = 16
    timeout_s: int = 120
    signature: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ValidatedRecipe:
    spec: AgentRecipeSpec
    topological_order: tuple[str, ...]
    required_tools: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    digest: str


@dataclass(frozen=True, slots=True)
class RecipeRecord:
    tenant_id: str
    recipe_id: str
    version: int
    owner_user_id: str
    workspace_id: str
    name: str
    digest: str
    status: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    dag_steps: tuple[RecipeStepSpec, ...]
    required_tools: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    budget_micro_usd: int
    max_steps: int
    timeout_s: int
    signature: dict[str, Any]
    approved_by: str | None
    approval_digest: str | None
    revision: int
    created_at: str | None = None
    updated_at: str | None = None


@dataclass(frozen=True, slots=True)
class RecipeRunRecord:
    tenant_id: str
    recipe_run_id: str
    recipe_id: str
    recipe_version: int
    owner_user_id: str
    workspace_id: str
    task_id: str
    run_id: str
    goal_revision: int
    lease_epoch: int
    status: str
    step_receipts: tuple[dict[str, Any], ...]
    checkpoint: dict[str, Any]
    verifier_verdict: str | None
    evidence_refs: tuple[str, ...]
    created_at: str | None = None
    updated_at: str | None = None


def _validate_json_schema(schema: Any, *, field_name: str) -> None:
    if not isinstance(schema, dict):
        raise RecipeValidationError(f"{field_name} must be a JSON object dict")
    if "type" in schema:
        schema_type = schema["type"]
        if isinstance(schema_type, str):
            if schema_type not in _VALID_SCHEMA_TYPES:
                raise RecipeValidationError(f"{field_name} has invalid schema type: {schema_type!r}")
        elif isinstance(schema_type, list):
            if not schema_type or not all(isinstance(t, str) and t in _VALID_SCHEMA_TYPES for t in schema_type):
                raise RecipeValidationError(f"{field_name} has invalid schema type list")
        else:
            raise RecipeValidationError(f"{field_name} 'type' must be string or list of strings")
    if "properties" in schema and not isinstance(schema["properties"], dict):
        raise RecipeValidationError(f"{field_name} 'properties' must be a dict")
    if "required" in schema:
        req = schema["required"]
        if not isinstance(req, list) or not all(isinstance(r, str) for r in req):
            raise RecipeValidationError(f"{field_name} 'required' must be a list of strings")


def compute_recipe_digest(spec: AgentRecipeSpec) -> str:
    """Compute deterministic 64-hex SHA-256 digest of a recipe specification."""
    payload = {
        "recipe_id": spec.recipe_id.strip(),
        "version": int(spec.version),
        "name": spec.name.strip(),
        "input_schema": spec.input_schema,
        "output_schema": spec.output_schema,
        "required_capabilities": sorted(spec.required_capabilities),
        "budget_micro_usd": int(spec.budget_micro_usd),
        "max_steps": int(spec.max_steps),
        "timeout_s": int(spec.timeout_s),
        "steps": [s.to_dict() for s in spec.steps],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_recipe_dag(
    spec: AgentRecipeSpec,
    *,
    registered_tools: Collection[str],
    allowed_capabilities: Collection[str],
) -> ValidatedRecipe:
    """Validate an AgentRecipeSpec as an acyclic, bounded, capability-safe DAG using Kahn's algorithm."""
    if not spec.recipe_id.strip() or len(spec.recipe_id.strip()) > 128:
        raise RecipeValidationError("recipe_id must be 1..128 characters")
    if spec.version < 1:
        raise RecipeValidationError("recipe version must be >= 1")
    if not spec.name.strip() or len(spec.name.strip()) > 128:
        raise RecipeValidationError("recipe name must be 1..128 characters")
    if spec.max_steps < MIN_RECIPE_STEPS_LIMIT or spec.max_steps > MAX_RECIPE_STEPS_LIMIT:
        raise RecipeValidationError(
            f"max_steps={spec.max_steps} out of bounds ({MIN_RECIPE_STEPS_LIMIT}..{MAX_RECIPE_STEPS_LIMIT})"
        )
    if spec.timeout_s < MIN_RECIPE_TIMEOUT_S or spec.timeout_s > MAX_RECIPE_TIMEOUT_S:
        raise RecipeValidationError(
            f"timeout_s={spec.timeout_s} out of bounds ({MIN_RECIPE_TIMEOUT_S}..{MAX_RECIPE_TIMEOUT_S})"
        )
    if spec.budget_micro_usd < 0:
        raise RecipeValidationError("budget_micro_usd must be >= 0")

    _validate_json_schema(spec.input_schema, field_name="input_schema")
    _validate_json_schema(spec.output_schema, field_name="output_schema")

    if not spec.steps:
        raise RecipeValidationError("recipe must define at least one step")
    if len(spec.steps) > spec.max_steps:
        raise RecipeValidationError(f"recipe has {len(spec.steps)} steps exceeding max_steps={spec.max_steps}")

    registered_set = frozenset(registered_tools)
    allowed_cap_set = frozenset(allowed_capabilities)

    step_by_id: dict[str, RecipeStepSpec] = {}
    all_tools: set[str] = set()
    all_caps: set[str] = set(spec.required_capabilities)
    total_estimated_cost = 0

    for step in spec.steps:
        sid = step.step_id.strip()
        if not sid:
            raise RecipeValidationError("step_id must be non-empty")
        if sid in step_by_id:
            raise RecipeValidationError(f"duplicate step_id: {sid!r}")
        if not step.tool_name or step.tool_name not in registered_set:
            raise RecipeValidationError(f"step {sid!r} references unregistered tool {step.tool_name!r}")
        if step.timeout_s < 1 or step.timeout_s > spec.timeout_s:
            raise RecipeValidationError(
                f"step {sid!r} timeout_s={step.timeout_s} exceeds recipe timeout_s={spec.timeout_s}"
            )
        if step.estimated_cost_micro_usd < 0:
            raise RecipeValidationError(f"step {sid!r} estimated_cost_micro_usd must be >= 0")
        step_by_id[sid] = step
        all_tools.add(step.tool_name)
        all_caps.update(step.required_capabilities)
        total_estimated_cost += step.estimated_cost_micro_usd

    if not all_caps.issubset(allowed_cap_set):
        escalated = sorted(all_caps - allowed_cap_set)
        raise RecipeValidationError(f"recipe capability escalation rejected: {escalated}")

    if total_estimated_cost > spec.budget_micro_usd:
        raise RecipeValidationError(
            f"sum of estimated step costs ({total_estimated_cost}) exceeds budget_micro_usd ({spec.budget_micro_usd})"
        )

    # Build adjacency + in-degree for Kahn's algorithm
    in_degree: dict[str, int] = {sid: 0 for sid in step_by_id}
    dependents: dict[str, list[str]] = {sid: [] for sid in step_by_id}
    for sid, step in step_by_id.items():
        seen_deps: set[str] = set()
        for dep in step.depends_on:
            if dep == sid:
                raise RecipeValidationError(f"recipe DAG cycle: step {sid!r} depends on itself")
            if dep not in step_by_id:
                raise RecipeValidationError(f"step {sid!r} depends on unknown step {dep!r}")
            if dep not in seen_deps:
                seen_deps.add(dep)
                dependents[dep].append(sid)
                in_degree[sid] += 1

    # Kahn's topological sort with deterministic lexicographic heap order
    heap: list[str] = [sid for sid, deg in in_degree.items() if deg == 0]
    heapq.heapify(heap)
    topo_order: list[str] = []
    while heap:
        current = heapq.heappop(heap)
        topo_order.append(current)
        for nxt in dependents[current]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(heap, nxt)

    if len(topo_order) != len(step_by_id):
        cycle_nodes = sorted(sid for sid, deg in in_degree.items() if deg > 0)
        raise RecipeValidationError(f"recipe DAG contains a cycle involving steps: {cycle_nodes}")

    digest = compute_recipe_digest(spec)
    return ValidatedRecipe(
        spec=spec,
        topological_order=tuple(topo_order),
        required_tools=tuple(sorted(all_tools)),
        required_capabilities=tuple(sorted(all_caps)),
        digest=digest,
    )


def _row_to_dict(row: Any, cur: psycopg.Cursor[Any]) -> dict[str, Any]:
    if isinstance(row, dict):
        return row
    cols = [d.name for d in (cur.description or ())]
    return dict(zip(cols, row, strict=False))


def _ts_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    return utc_instant(val)


def _parse_json(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, str):
        return json.loads(val)
    return val


def _row_to_recipe_record(row: dict[str, Any]) -> RecipeRecord:
    raw_steps = _parse_json(row.get("dag_steps_json"), [])
    return RecipeRecord(
        tenant_id=str(row["tenant_id"]),
        recipe_id=str(row["recipe_id"]),
        version=int(row["version"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        name=str(row["name"]),
        digest=str(row["digest"]),
        status=str(row["status"]),
        input_schema=dict(_parse_json(row.get("input_schema_json"), {})),
        output_schema=dict(_parse_json(row.get("output_schema_json"), {})),
        dag_steps=tuple(RecipeStepSpec.from_dict(s) for s in raw_steps),
        required_tools=tuple(str(t) for t in _parse_json(row.get("required_tools_json"), [])),
        required_capabilities=tuple(str(c) for c in _parse_json(row.get("required_capabilities_json"), [])),
        budget_micro_usd=int(row["budget_micro_usd"]),
        max_steps=int(row["max_steps"]),
        timeout_s=int(row["timeout_s"]),
        signature=dict(_parse_json(row.get("signature_json"), {})),
        approved_by=str(row["approved_by"]) if row.get("approved_by") is not None else None,
        approval_digest=str(row["approval_digest"]) if row.get("approval_digest") is not None else None,
        revision=int(row["revision"]),
        created_at=_ts_str(row.get("created_at")),
        updated_at=_ts_str(row.get("updated_at")),
    )


def _row_to_recipe_run(row: dict[str, Any]) -> RecipeRunRecord:
    return RecipeRunRecord(
        tenant_id=str(row["tenant_id"]),
        recipe_run_id=str(row["recipe_run_id"]),
        recipe_id=str(row["recipe_id"]),
        recipe_version=int(row["recipe_version"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        task_id=str(row["task_id"]),
        run_id=str(row["run_id"]),
        goal_revision=int(row["goal_revision"]),
        lease_epoch=int(row["lease_epoch"]),
        status=str(row["status"]),
        step_receipts=tuple(_parse_json(row.get("step_receipts_json"), [])),
        checkpoint=dict(_parse_json(row.get("checkpoint_json"), {})),
        verifier_verdict=str(row["verifier_verdict"]) if row.get("verifier_verdict") is not None else None,
        evidence_refs=tuple(str(e) for e in _parse_json(row.get("evidence_refs_json"), [])),
        created_at=_ts_str(row.get("created_at")),
        updated_at=_ts_str(row.get("updated_at")),
    )


class PostgresRecipeStore:
    """Durable PostgreSQL store for Agent Recipes and Recipe Runs."""

    def __init__(self, db: Database | psycopg.Connection[Any]) -> None:
        self._db = db

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        if isinstance(self._db, Database):
            with self._db.tx(tenant_id) as conn:
                yield conn
        else:
            conn = self._db
            if conn.autocommit:
                with conn.transaction():
                    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                    yield conn
            else:
                conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                yield conn

    def register_recipe(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        validated: ValidatedRecipe,
    ) -> RecipeRecord:
        spec = validated.spec
        if not _HEX64_RE.match(validated.digest):
            raise RecipeValidationError("validated recipe digest must be 64-hex SHA-256")
        # Persist steps in validated topological order
        step_map = {s.step_id: s for s in spec.steps}
        ordered_steps = [step_map[sid].to_dict() for sid in validated.topological_order]
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.agent_recipes (
                    tenant_id, recipe_id, version, owner_user_id, workspace_id,
                    name, digest, status, input_schema_json, output_schema_json,
                    dag_steps_json, required_tools_json, required_capabilities_json,
                    budget_micro_usd, max_steps, timeout_s, signature_json, revision
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, 'quarantined', %s::jsonb, %s::jsonb,
                    %s::jsonb, %s::jsonb, %s::jsonb,
                    %s, %s, %s, %s::jsonb, 1
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    spec.recipe_id.strip(),
                    int(spec.version),
                    owner_user_id,
                    workspace_id,
                    spec.name.strip(),
                    validated.digest,
                    json.dumps(spec.input_schema),
                    json.dumps(spec.output_schema),
                    json.dumps(ordered_steps),
                    json.dumps(list(validated.required_tools)),
                    json.dumps(list(validated.required_capabilities)),
                    int(spec.budget_micro_usd),
                    int(spec.max_steps),
                    int(spec.timeout_s),
                    json.dumps(spec.signature),
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_recipe_record(_row_to_dict(row, cur))

    def get_recipe(self, tenant_id: str, recipe_id: str, version: int) -> RecipeRecord | None:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                "SELECT * FROM agent.agent_recipes WHERE tenant_id = %s AND recipe_id = %s AND version = %s",
                (tenant_id, recipe_id, int(version)),
            )
            row = cur.fetchone()
            return _row_to_recipe_record(_row_to_dict(row, cur)) if row is not None else None

    def list_recipes(
        self,
        tenant_id: str,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[RecipeRecord]:
        with self._tx(tenant_id) as conn:
            if workspace_id is not None:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.agent_recipes
                    WHERE tenant_id = %s AND workspace_id = %s
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, workspace_id, int(limit)),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.agent_recipes
                    WHERE tenant_id = %s
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, int(limit)),
                )
            return [_row_to_recipe_record(_row_to_dict(r, cur)) for r in cur.fetchall()]

    def approve_recipe(
        self,
        tenant_id: str,
        recipe_id: str,
        version: int,
        *,
        expected_revision: int,
        approved_by: str,
        approval_digest: str,
        approver_is_ai: bool = False,
    ) -> RecipeRecord:
        if approver_is_ai:
            raise RecipeGovernanceError("AI agents cannot self-approve recipes; human approval is required")
        if not approved_by.strip():
            raise RecipeGovernanceError("approved_by human identifier is required")
        existing = self.get_recipe(tenant_id, recipe_id, version)
        if existing is None:
            raise RecipeNotFoundError(f"recipe {recipe_id!r} v{version} not found")
        if existing.status != "quarantined":
            raise RecipeLifecycleError(
                f"recipe {recipe_id!r} v{version} cannot be approved from status={existing.status!r}"
            )
        if approval_digest != existing.digest:
            raise RecipeGovernanceError(
                f"approval_digest mismatch for recipe {recipe_id!r} v{version}: "
                f"expected {existing.digest}, got {approval_digest}"
            )
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.agent_recipes
                SET status = 'approved',
                    approved_by = %s,
                    approval_digest = %s,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND recipe_id = %s
                  AND version = %s
                  AND revision = %s
                  AND status = 'quarantined'
                RETURNING *
                """,
                (approved_by.strip(), approval_digest, tenant_id, recipe_id, int(version), int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise RecipeRevisionConflict(
                    f"CAS conflict approving recipe {recipe_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_recipe_record(_row_to_dict(row, cur))

    def enable_recipe(
        self,
        tenant_id: str,
        recipe_id: str,
        version: int,
        *,
        expected_revision: int,
    ) -> RecipeRecord:
        existing = self.get_recipe(tenant_id, recipe_id, version)
        if existing is None:
            raise RecipeNotFoundError(f"recipe {recipe_id!r} v{version} not found")
        if existing.status not in ("approved", "disabled"):
            raise RecipeLifecycleError(
                f"recipe {recipe_id!r} v{version} must be approved or disabled before enabling (status={existing.status!r})"
            )
        if existing.approval_digest != existing.digest or not existing.approved_by:
            raise RecipeGovernanceError(f"recipe {recipe_id!r} v{version} lacks digest-bound human approval")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.agent_recipes
                SET status = 'enabled',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND recipe_id = %s
                  AND version = %s
                  AND revision = %s
                  AND status IN ('approved', 'disabled')
                RETURNING *
                """,
                (tenant_id, recipe_id, int(version), int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise RecipeRevisionConflict(
                    f"CAS conflict enabling recipe {recipe_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_recipe_record(_row_to_dict(row, cur))

    def disable_recipe(
        self,
        tenant_id: str,
        recipe_id: str,
        version: int,
        *,
        expected_revision: int,
    ) -> RecipeRecord:
        existing = self.get_recipe(tenant_id, recipe_id, version)
        if existing is None:
            raise RecipeNotFoundError(f"recipe {recipe_id!r} v{version} not found")
        if existing.status != "enabled":
            raise RecipeLifecycleError(
                f"recipe {recipe_id!r} v{version} cannot be disabled from status={existing.status!r}"
            )
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.agent_recipes
                SET status = 'disabled',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND recipe_id = %s
                  AND version = %s
                  AND revision = %s
                  AND status = 'enabled'
                RETURNING *
                """,
                (tenant_id, recipe_id, int(version), int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise RecipeRevisionConflict(
                    f"CAS conflict disabling recipe {recipe_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_recipe_record(_row_to_dict(row, cur))

    def revoke_recipe(
        self,
        tenant_id: str,
        recipe_id: str,
        version: int,
        *,
        expected_revision: int,
    ) -> RecipeRecord:
        existing = self.get_recipe(tenant_id, recipe_id, version)
        if existing is None:
            raise RecipeNotFoundError(f"recipe {recipe_id!r} v{version} not found")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.agent_recipes
                SET status = 'revoked',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s
                  AND recipe_id = %s
                  AND version = %s
                  AND revision = %s
                RETURNING *
                """,
                (tenant_id, recipe_id, int(version), int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise RecipeRevisionConflict(
                    f"CAS conflict revoking recipe {recipe_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_recipe_record(_row_to_dict(row, cur))

    def create_run(
        self,
        *,
        tenant_id: str,
        recipe_id: str,
        recipe_version: int,
        owner_user_id: str,
        workspace_id: str,
        task_id: str,
        run_id: str,
        goal_revision: int,
        lease_epoch: int,
        recipe_run_id: str | None = None,
        checkpoint: dict[str, Any] | None = None,
    ) -> RecipeRunRecord:
        rid = recipe_run_id or str(uuid.uuid4())
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.agent_recipe_runs (
                    tenant_id, recipe_run_id, recipe_id, recipe_version,
                    owner_user_id, workspace_id, task_id, run_id,
                    goal_revision, lease_epoch, status,
                    step_receipts_json, checkpoint_json, evidence_refs_json
                )
                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, 'running',
                    '[]'::jsonb, %s::jsonb, '[]'::jsonb
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    rid,
                    recipe_id,
                    int(recipe_version),
                    owner_user_id,
                    workspace_id,
                    task_id,
                    run_id,
                    int(goal_revision),
                    int(lease_epoch),
                    json.dumps(checkpoint or {}),
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_recipe_run(_row_to_dict(row, cur))

    def get_run(self, tenant_id: str, recipe_run_id: str) -> RecipeRunRecord | None:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                "SELECT * FROM agent.agent_recipe_runs WHERE tenant_id = %s AND recipe_run_id = %s",
                (tenant_id, recipe_run_id),
            )
            row = cur.fetchone()
            return _row_to_recipe_run(_row_to_dict(row, cur)) if row is not None else None

    def update_run(
        self,
        tenant_id: str,
        recipe_run_id: str,
        *,
        status: str,
        step_receipts: Collection[dict[str, Any]],
        checkpoint: dict[str, Any],
        verifier_verdict: str | None = None,
        evidence_refs: Collection[str] | None = None,
    ) -> RecipeRunRecord:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.agent_recipe_runs
                SET status = %s,
                    step_receipts_json = %s::jsonb,
                    checkpoint_json = %s::jsonb,
                    verifier_verdict = COALESCE(%s, verifier_verdict),
                    evidence_refs_json = COALESCE(%s::jsonb, evidence_refs_json),
                    updated_at = now()
                WHERE tenant_id = %s AND recipe_run_id = %s
                RETURNING *
                """,
                (
                    status,
                    json.dumps(list(step_receipts)),
                    json.dumps(checkpoint),
                    verifier_verdict,
                    json.dumps(list(evidence_refs)) if evidence_refs is not None else None,
                    tenant_id,
                    recipe_run_id,
                ),
            )
            row = cur.fetchone()
            if row is None:
                raise RecipeNotFoundError(f"recipe run {recipe_run_id!r} not found")
            return _row_to_recipe_run(_row_to_dict(row, cur))


@dataclass(frozen=True, slots=True)
class RunFenceState:
    """Live fencing snapshot checked before every recipe step (PLG-011)."""

    goal_revision: int
    lease_epoch: int
    cancelled: bool = False
    paused: bool = False


@dataclass(frozen=True, slots=True)
class StepExecutionOutcome:
    """Normalized result returned by the delegated CAMP-A ToolGateway / pipeline callback."""

    status: str  # 'ok' | 'awaiting_approval' | 'failed' | 'unknown_effect'
    output: dict[str, Any] = field(default_factory=dict)
    cost_micro_usd: int = 0
    evidence_ref: str | None = None
    error: str | None = None
    approval_request_id: str | None = None


StepGatewayCallback = Callable[[RecipeStepSpec, dict[str, Any]], Awaitable[StepExecutionOutcome]]
FenceCheckerCallback = Callable[[], Awaitable[RunFenceState]]
VerifierCallback = Callable[[RecipeRecord, list[dict[str, Any]], dict[str, Any]], Awaitable[tuple[str, list[str]]]]


class RecipeExecutor:
    """Executes enabled Agent Recipes strictly by delegating each step to CAMP-A ToolGateway / pipeline callbacks."""

    def __init__(
        self,
        store: PostgresRecipeStore,
        *,
        step_gateway: StepGatewayCallback,
        verifier: VerifierCallback | None = None,
    ) -> None:
        self._store = store
        self._step_gateway = step_gateway
        self._verifier = verifier

    async def execute(
        self,
        *,
        tenant_id: str,
        recipe_id: str,
        recipe_version: int,
        owner_user_id: str,
        workspace_id: str,
        task_id: str,
        run_id: str,
        goal_revision: int,
        lease_epoch: int,
        inputs: dict[str, Any],
        fence_checker: FenceCheckerCallback,
        approved_steps: frozenset[str] = frozenset(),
    ) -> RecipeRunRecord:
        recipe = self._store.get_recipe(tenant_id, recipe_id, recipe_version)
        if recipe is None:
            raise RecipeNotFoundError(f"recipe {recipe_id!r} v{recipe_version} not found")
        if recipe.workspace_id != workspace_id:
            raise RecipeGovernanceError(
                f"recipe {recipe_id!r} v{recipe_version} does not belong to workspace {workspace_id!r}"
            )
        if recipe.status != "enabled":
            raise RecipeGovernanceError(
                f"recipe {recipe_id!r} v{recipe_version} is not enabled (status={recipe.status!r})"
            )
        if recipe.approval_digest != recipe.digest:
            raise RecipeGovernanceError(f"recipe {recipe_id!r} v{recipe_version} approval digest mismatch")

        run_rec = self._store.create_run(
            tenant_id=tenant_id,
            recipe_id=recipe_id,
            recipe_version=recipe_version,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            task_id=task_id,
            run_id=run_id,
            goal_revision=goal_revision,
            lease_epoch=lease_epoch,
            checkpoint={
                "inputs": dict(inputs),
                "completed_steps": [],
                "step_outputs": {},
                "spent_micro_usd": 0,
            },
        )
        return await self._drive_run(
            recipe=recipe,
            run_rec=run_rec,
            fence_checker=fence_checker,
            approved_steps=approved_steps,
        )

    async def resume(
        self,
        *,
        tenant_id: str,
        recipe_run_id: str,
        fence_checker: FenceCheckerCallback,
        approved_steps: frozenset[str] = frozenset(),
        workspace_id: str | None = None,
        run_id: str | None = None,
    ) -> RecipeRunRecord:
        run_rec = self._store.get_run(tenant_id, recipe_run_id)
        if run_rec is None:
            raise RecipeNotFoundError(f"recipe run {recipe_run_id!r} not found")
        if workspace_id is not None and run_rec.workspace_id != workspace_id:
            raise RecipeGovernanceError(f"recipe run {recipe_run_id!r} does not belong to workspace {workspace_id!r}")
        if run_id is not None and run_rec.run_id != run_id:
            raise RecipeGovernanceError(f"recipe run {recipe_run_id!r} does not belong to run {run_id!r}")
        if run_rec.status not in ("paused", "awaiting_approval"):
            raise RecipeLifecycleError(f"recipe run {recipe_run_id!r} cannot be resumed from status={run_rec.status!r}")
        recipe = self._store.get_recipe(tenant_id, run_rec.recipe_id, run_rec.recipe_version)
        if recipe is None or recipe.status != "enabled":
            raise RecipeGovernanceError(f"recipe {run_rec.recipe_id!r} v{run_rec.recipe_version} is no longer enabled")
        run_rec = self._store.update_run(
            tenant_id=tenant_id,
            recipe_run_id=recipe_run_id,
            status="running",
            step_receipts=list(run_rec.step_receipts),
            checkpoint=dict(run_rec.checkpoint),
        )
        return await self._drive_run(
            recipe=recipe,
            run_rec=run_rec,
            fence_checker=fence_checker,
            approved_steps=approved_steps,
        )

    async def _drive_run(
        self,
        *,
        recipe: RecipeRecord,
        run_rec: RecipeRunRecord,
        fence_checker: FenceCheckerCallback,
        approved_steps: frozenset[str],
    ) -> RecipeRunRecord:
        checkpoint = dict(run_rec.checkpoint)
        completed_steps: list[str] = list(checkpoint.get("completed_steps") or [])
        completed_set = set(completed_steps)
        step_outputs: dict[str, Any] = dict(checkpoint.get("step_outputs") or {})
        spent_micro_usd = int(checkpoint.get("spent_micro_usd") or 0)
        receipts: list[dict[str, Any]] = list(run_rec.step_receipts)
        evidence_refs: list[str] = list(run_rec.evidence_refs)

        for step in recipe.dag_steps:
            if step.step_id in completed_set:
                continue

            # 1. Re-check live recipe status (revocation fail-closed)
            live_recipe = self._store.get_recipe(recipe.tenant_id, recipe.recipe_id, recipe.version)
            if live_recipe is None or live_recipe.status != "enabled":
                checkpoint["halt_reason"] = "recipe_revoked_or_disabled"
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="cancelled",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="CANCELLED",
                    evidence_refs=evidence_refs,
                )

            # 2. Re-check goal_revision, lease_epoch, cancel, pause before EVERY step (PLG-011)
            fence = await fence_checker()
            if fence.cancelled:
                checkpoint["halt_reason"] = "run_cancelled"
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="cancelled",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="CANCELLED",
                    evidence_refs=evidence_refs,
                )
            if fence.goal_revision != run_rec.goal_revision:
                checkpoint["halt_reason"] = (
                    f"stale_goal_revision: expected={run_rec.goal_revision}, live={fence.goal_revision}"
                )
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="cancelled",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="CANCELLED",
                    evidence_refs=evidence_refs,
                )
            if fence.lease_epoch != run_rec.lease_epoch:
                checkpoint["halt_reason"] = (
                    f"stale_lease_epoch: expected={run_rec.lease_epoch}, live={fence.lease_epoch}"
                )
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="cancelled",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="CANCELLED",
                    evidence_refs=evidence_refs,
                )
            if fence.paused:
                checkpoint["paused_before_step"] = step.step_id
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="paused",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    evidence_refs=evidence_refs,
                )

            # 3. Budget ceiling check
            if spent_micro_usd + step.estimated_cost_micro_usd > recipe.budget_micro_usd:
                checkpoint["halt_reason"] = (
                    f"budget_exceeded: spent={spent_micro_usd}, est={step.estimated_cost_micro_usd}, "
                    f"limit={recipe.budget_micro_usd}"
                )
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="failed",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="VERIFIED_FAILURE",
                    evidence_refs=evidence_refs,
                )

            # 4. Pre-step approval gate
            if step.requires_approval and step.step_id not in approved_steps:
                checkpoint["pending_step_id"] = step.step_id
                checkpoint["awaiting_approval_reason"] = f"step {step.step_id!r} requires human approval"
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="awaiting_approval",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    evidence_refs=evidence_refs,
                )

            # 5. Delegate step execution to CAMP-A ToolGateway / pipeline callback
            step_context = {
                "recipe_id": recipe.recipe_id,
                "recipe_version": recipe.version,
                "recipe_run_id": run_rec.recipe_run_id,
                "task_id": run_rec.task_id,
                "run_id": run_rec.run_id,
                "goal_revision": run_rec.goal_revision,
                "lease_epoch": run_rec.lease_epoch,
                "inputs": checkpoint.get("inputs") or {},
                "prior_outputs": dict(step_outputs),
                "approved": step.step_id in approved_steps,
            }
            outcome = await self._step_gateway(step, step_context)
            spent_micro_usd += max(0, int(outcome.cost_micro_usd))
            checkpoint["spent_micro_usd"] = spent_micro_usd

            if outcome.evidence_ref:
                evidence_refs.append(outcome.evidence_ref)

            receipt = {
                "step_id": step.step_id,
                "tool_name": step.tool_name,
                "status": outcome.status,
                "cost_micro_usd": int(outcome.cost_micro_usd),
                "evidence_ref": outcome.evidence_ref,
                "error": outcome.error,
            }

            if outcome.status == "awaiting_approval":
                checkpoint["pending_step_id"] = step.step_id
                checkpoint["approval_request_id"] = outcome.approval_request_id
                receipts.append(receipt)
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="awaiting_approval",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    evidence_refs=evidence_refs,
                )

            if outcome.status == "unknown_effect":
                # Fail-closed halt: never retry or continue past an UNKNOWN external side effect.
                receipt["effect"] = "UNKNOWN"
                receipts.append(receipt)
                checkpoint["halt_reason"] = f"unknown_effect_at_step:{step.step_id}"
                checkpoint["unknown_effect_step"] = step.step_id
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="unknown_effect",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="UNVERIFIED_INSUFFICIENT_EVIDENCE",
                    evidence_refs=evidence_refs,
                )

            if outcome.status != "ok":
                receipts.append(receipt)
                checkpoint["halt_reason"] = outcome.error or f"step_failed:{step.step_id}"
                return self._store.update_run(
                    run_rec.tenant_id,
                    run_rec.recipe_run_id,
                    status="failed",
                    step_receipts=receipts,
                    checkpoint=checkpoint,
                    verifier_verdict="VERIFIED_FAILURE",
                    evidence_refs=evidence_refs,
                )

            # Step succeeded: persist progress checkpoint
            receipts.append(receipt)
            completed_steps.append(step.step_id)
            completed_set.add(step.step_id)
            step_outputs[step.step_id] = outcome.output
            checkpoint["completed_steps"] = completed_steps
            checkpoint["step_outputs"] = step_outputs
            checkpoint.pop("pending_step_id", None)
            checkpoint.pop("paused_before_step", None)
            self._store.update_run(
                run_rec.tenant_id,
                run_rec.recipe_run_id,
                status="running",
                step_receipts=receipts,
                checkpoint=checkpoint,
                evidence_refs=evidence_refs,
            )

        # All DAG steps completed -> invoke Verifier (or record VERIFIED_SUCCESS)
        verdict = "VERIFIED_SUCCESS"
        if self._verifier is not None:
            verdict, extra_refs = await self._verifier(recipe, receipts, step_outputs)
            evidence_refs.extend(extra_refs)

        final_status = "succeeded" if verdict == "VERIFIED_SUCCESS" else "failed"
        return self._store.update_run(
            run_rec.tenant_id,
            run_rec.recipe_run_id,
            status=final_status,
            step_receipts=receipts,
            checkpoint=checkpoint,
            verifier_verdict=verdict,
            evidence_refs=evidence_refs,
        )
