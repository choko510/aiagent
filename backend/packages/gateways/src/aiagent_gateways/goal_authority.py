"""Unified Persistent Goal & Root Run Authority for Model, Tool, and Connector Gateways (W3-C-02, W3-F-01, W3-B-01, W4-I00)."""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PersistentGoalPolicy:
    """Authoritative DB-resolved restrictions for a task/run bound to a Persistent Goal or GoalSpec."""

    goal_id: str | None = None
    goal_state: str | None = None
    allowed_tools: frozenset[str] | None = None
    forbidden_tools: frozenset[str] = frozenset()
    allowed_providers: frozenset[str] | None = None
    approval_required_tools: frozenset[str] = frozenset()
    require_all_approvals: bool = False


class GoalAuthorityUnavailableError(RuntimeError):
    """Raised when Persistent Goal authority tables cannot be read (DB error, missing privilege/RLS, or missing schema)."""

    def __init__(
        self,
        code: str = "GOAL_AUTHORITY_UNAVAILABLE",
        message: str = "persistent goal authority could not be verified",
    ) -> None:
        super().__init__(message)
        self.code = code


class RootRunUnresolvedError(RuntimeError):
    """Raised when a run-bound operation cannot resolve its DB-authoritative root_run_id."""

    def __init__(self, code: str = "ROOT_RUN_UNRESOLVED", message: str = "root_run_id could not be resolved") -> None:
        super().__init__(message)
        self.code = code


def _normalize_str_set(raw: Any, *, lower: bool = False) -> frozenset[str]:
    if not raw or not isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset()
    out: set[str] = set()
    for item in raw:
        s = str(item or "").strip()
        if s:
            out.add(s.lower() if lower else s)
    return frozenset(out)


def _require_table_select(conn: Any, table_name: str) -> None:
    """Fail-closed check that an authority table exists and is SELECT-readable by current_user.

    Never treats DB errors, missing tables, or revoked/missing SELECT privileges as 'absent'.
    """
    try:
        row = conn.execute(
            "SELECT to_regclass(%s) IS NOT NULL AS exists_ok, "
            "CASE WHEN to_regclass(%s) IS NOT NULL THEN has_table_privilege(current_user, %s, 'SELECT') ELSE false END AS priv_ok",
            (table_name, table_name, table_name),
        ).fetchone()
    except Exception as exc:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_DB_ERROR",
            f"failed to inspect authority table {table_name}: {exc}",
        ) from exc
    if row is None:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_UNREADABLE",
            f"empty metadata result inspecting authority table {table_name}",
        )
    if not row["exists_ok"]:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_SCHEMA_MISSING",
            f"authority table {table_name} does not exist",
        )
    if not row["priv_ok"]:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_PRIVILEGE_DENIED",
            f"current role lacks SELECT privilege on authority table {table_name}",
        )


def resolve_persistent_goal_policy(
    conn: Any,
    tenant_id: str,
    task_id: str,
    goal_revision: int | None = None,
) -> PersistentGoalPolicy:
    """Load authoritative tool/provider/approval restrictions from persistent_goals and task_goal_specs.

    Fail-closed (W4-I00): raises ``GoalAuthorityUnavailableError`` if authority tables are missing,
    unreadable due to privilege/RLS errors, or fail with a DB error. Returns an empty
    ``PersistentGoalPolicy()`` ONLY when both authority tables are readable and no goal/spec row
    matches the task (verified non-Goal task).
    """
    goal_id: str | None = None
    goal_state: str | None = None
    allowed_tools: frozenset[str] | None = None
    forbidden: set[str] = set()
    allowed_providers: frozenset[str] | None = None
    approval_tools: set[str] = set()
    require_all_approvals = False

    _require_table_select(conn, "agent.persistent_goals")
    try:
        pg_row = conn.execute(
            """
            SELECT id::text AS goal_id, state, constraints_json,
                   allowed_tools_json, allowed_providers_json, approval_boundary_json
              FROM agent.persistent_goals
             WHERE tenant_id = %s::uuid
               AND active_task_id = %s
             ORDER BY updated_at DESC
             LIMIT 1
            """,
            (tenant_id, task_id),
        ).fetchone()
    except Exception as exc:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_DB_ERROR",
            f"failed querying agent.persistent_goals: {exc}",
        ) from exc

    if pg_row is not None:
        goal_id = str(pg_row["goal_id"])
        goal_state = str(pg_row["state"] or "").strip().lower() or None
        cj = pg_row["constraints_json"] or {}
        raw_at_col = pg_row.get("allowed_tools_json")
        if isinstance(raw_at_col, list) and len(raw_at_col) > 0:
            allowed_tools = _normalize_str_set(raw_at_col)
        raw_ap_col = pg_row.get("allowed_providers_json")
        if isinstance(raw_ap_col, list) and len(raw_ap_col) > 0:
            allowed_providers = _normalize_str_set(raw_ap_col, lower=True)
        ab = pg_row.get("approval_boundary_json") or {}
        if isinstance(ab, dict):
            approval_tools.update(
                _normalize_str_set(ab.get("required_approvals") or ab.get("approval_required_tools") or ab.get("tools"))
            )
            if bool(ab.get("require_approval") or ab.get("approval_required") or ab.get("require_all")):
                require_all_approvals = True
        if isinstance(cj, dict):
            raw_at = cj.get("allowed_tools") or cj.get("allowedTools")
            if raw_at is not None and allowed_tools is None:
                allowed_tools = _normalize_str_set(raw_at)
            forbidden.update(_normalize_str_set(cj.get("forbidden_tools") or cj.get("forbiddenTools")))
            forbidden.update(_normalize_str_set(cj.get("forbidden_actions") or cj.get("forbiddenActions")))
            raw_ap = cj.get("allowed_providers") or cj.get("allowedProviders")
            if raw_ap is not None and allowed_providers is None:
                allowed_providers = _normalize_str_set(raw_ap, lower=True)
            approval_tools.update(
                _normalize_str_set(
                    cj.get("required_approvals") or cj.get("requiredApprovals") or cj.get("approval_required_tools")
                )
            )
            if bool(cj.get("require_approval") or cj.get("approval_required")):
                require_all_approvals = True

    _require_table_select(conn, "agent.task_goal_specs")
    rev_filter = goal_revision if goal_revision is not None else 2_147_483_647
    try:
        spec_row = conn.execute(
            """
            SELECT forbidden_actions_json, required_approvals_json, hard_constraints_json
              FROM agent.task_goal_specs
             WHERE tenant_id = %s::uuid AND task_id = %s::uuid AND goal_revision <= %s
             ORDER BY goal_revision DESC
             LIMIT 1
            """,
            (tenant_id, task_id, rev_filter),
        ).fetchone()
    except Exception as exc:
        raise GoalAuthorityUnavailableError(
            "GOAL_AUTHORITY_DB_ERROR",
            f"failed querying agent.task_goal_specs: {exc}",
        ) from exc

    if spec_row is not None:
        forbidden.update(_normalize_str_set(spec_row["forbidden_actions_json"]))
        approval_tools.update(_normalize_str_set(spec_row["required_approvals_json"]))
        for hc in spec_row["hard_constraints_json"] or ():
            s = str(hc or "").strip()
            if s.startswith("forbid:"):
                forbidden.add(s[len("forbid:") :].strip())
            elif s.startswith("allow_provider:"):
                prov = s[len("allow_provider:") :].strip().lower()
                if prov:
                    allowed_providers = (allowed_providers or frozenset()) | frozenset({prov})

    return PersistentGoalPolicy(
        goal_id=goal_id,
        goal_state=goal_state,
        allowed_tools=allowed_tools,
        forbidden_tools=frozenset(forbidden),
        allowed_providers=allowed_providers,
        approval_required_tools=frozenset(approval_tools),
        require_all_approvals=require_all_approvals,
    )


def enforce_goal_policy(
    policy: PersistentGoalPolicy,
    *,
    tool_name: str | None = None,
    provider_id: str | None = None,
    check_provider: bool = False,
) -> tuple[bool, str]:
    """Enforce Persistent Goal tool, provider, and active-state authority (W3-C-02).

    Fail-closed: when ``policy.allowed_providers`` is configured and ``check_provider=True``,
    an unknown/empty ``provider_id`` is ALWAYS denied (never bypasses allowlist).
    """
    if policy.goal_state is not None and policy.goal_state != "active":
        return False, f"GOAL_NOT_ACTIVE:{policy.goal_state}"

    if tool_name:
        if tool_name in policy.forbidden_tools:
            return False, f"GOAL_TOOL_FORBIDDEN:{tool_name}"
        if policy.allowed_tools is not None and tool_name not in policy.allowed_tools:
            return False, f"GOAL_TOOL_NOT_ALLOWED:{tool_name}"

    if check_provider and policy.allowed_providers is not None:
        norm_prov = str(provider_id or "").strip().lower()
        if not norm_prov or norm_prov in ("unknown", "none", "null"):
            return False, "GOAL_PROVIDER_UNKNOWN_DENIED"
        if norm_prov not in policy.allowed_providers:
            return False, f"GOAL_PROVIDER_NOT_ALLOWED:{norm_prov}"

    return True, "ok"


def resolve_root_run_and_budget(
    conn: Any,
    tenant_id: str,
    run_id: str,
) -> tuple[str, int | None, int]:
    """Resolve DB-authoritative root_run_id and unified root-run budget/spend (W3-F-01 / W3-B-01 / W4-I00).

    Walks ``agent.subagent_delegations`` upward from ``run_id`` to the top-most parent run.
    Raises ``RootRunUnresolvedError`` if ``run_id`` is not found or authority tables are unreadable (fail-closed).
    """
    cur_run = str(run_id or "").strip()
    if not cur_run:
        raise RootRunUnresolvedError("ROOT_RUN_UNRESOLVED", "empty run_id")

    try:
        exists_row = conn.execute(
            "SELECT id::text AS id FROM agent.runs WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (tenant_id, cur_run),
        ).fetchone()
    except Exception as exc:
        raise RootRunUnresolvedError("ROOT_RUN_DB_ERROR", f"failed querying agent.runs: {exc}") from exc
    if exists_row is None:
        raise RootRunUnresolvedError("ROOT_RUN_UNRESOLVED", f"run_id {cur_run} not found in agent.runs")

    try:
        _require_table_select(conn, "agent.subagent_delegations")
    except GoalAuthorityUnavailableError as exc:
        raise RootRunUnresolvedError("ROOT_RUN_AUTHORITY_UNAVAILABLE", str(exc)) from exc

    visited: set[str] = {cur_run}
    root_run_id = cur_run
    reached_top = False
    for _ in range(16):
        try:
            parent_row = conn.execute(
                """
                SELECT parent_run_id::text AS parent_run_id
                  FROM agent.subagent_delegations
                 WHERE tenant_id = %s::uuid AND child_run_id = %s::uuid
                 LIMIT 1
                """,
                (tenant_id, root_run_id),
            ).fetchone()
        except Exception as exc:
            raise RootRunUnresolvedError(
                "ROOT_RUN_DB_ERROR", f"failed walking agent.subagent_delegations: {exc}"
            ) from exc
        if parent_row is None or not parent_row.get("parent_run_id"):
            reached_top = True
            break
        pid = str(parent_row["parent_run_id"])
        if pid in visited:
            raise RootRunUnresolvedError("ROOT_RUN_UNRESOLVED", "cycle detected in subagent_delegations")
        visited.add(pid)
        root_run_id = pid
    if not reached_top:
        raise RootRunUnresolvedError("ROOT_RUN_UNRESOLVED", "subagent delegation depth exceeded 16")

    try:
        _require_table_select(conn, "agent.task_goal_specs")
    except GoalAuthorityUnavailableError as exc:
        raise RootRunUnresolvedError("ROOT_RUN_AUTHORITY_UNAVAILABLE", str(exc)) from exc

    try:
        budget_row = conn.execute(
            """
            SELECT r.max_cost_micro_usd,
                   tgs.budget_micro_usd AS spec_budget_micro_usd
              FROM agent.runs r
              LEFT JOIN LATERAL (
                SELECT budget_micro_usd
                  FROM agent.task_goal_specs s
                 WHERE s.tenant_id = r.tenant_id AND s.task_id = r.task_id
                 ORDER BY s.goal_revision DESC
                 LIMIT 1
              ) tgs ON TRUE
             WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid
            """,
            (tenant_id, root_run_id),
        ).fetchone()
    except Exception as exc:
        raise RootRunUnresolvedError("ROOT_RUN_DB_ERROR", f"failed resolving root run budget: {exc}") from exc
    if budget_row is None:
        raise RootRunUnresolvedError("ROOT_RUN_UNRESOLVED", f"root_run_id {root_run_id} not found in agent.runs")
    budget_cap: int | None = None
    caps = [
        int(v) for v in (budget_row.get("max_cost_micro_usd"), budget_row.get("spec_budget_micro_usd")) if v is not None
    ]
    if caps:
        budget_cap = min(caps)

    tree_run_ids: list[str] = [root_run_id]
    seen_tree: set[str] = {root_run_id}
    frontier: list[str] = [root_run_id]
    for _ in range(16):
        if not frontier:
            break
        next_frontier: list[str] = []
        for parent_id in frontier:
            try:
                child_rows = conn.execute(
                    """
                    SELECT child_run_id::text AS child_run_id
                      FROM agent.subagent_delegations
                     WHERE tenant_id = %s::uuid AND parent_run_id = %s::uuid
                    """,
                    (tenant_id, parent_id),
                ).fetchall()
            except Exception as exc:
                raise RootRunUnresolvedError("ROOT_RUN_DB_ERROR", f"failed enumerating delegation tree: {exc}") from exc
            for cr in child_rows:
                cid = str(cr.get("child_run_id") or "")
                if cid and cid not in seen_tree:
                    seen_tree.add(cid)
                    tree_run_ids.append(cid)
                    next_frontier.append(cid)
        frontier = next_frontier

    spent = 0
    tx_sp = conn.transaction() if hasattr(conn, "transaction") else nullcontext()
    try:
        with tx_sp:
            for rid in tree_run_ids:
                cost_row = conn.execute(
                    "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                    (tenant_id, rid),
                ).fetchone()
                if cost_row is not None and cost_row.get("spend_micro_usd") is not None:
                    spent += max(0, int(cost_row["spend_micro_usd"]))
    except Exception as exc:
        raise RootRunUnresolvedError("ROOT_RUN_BUDGET_UNAVAILABLE", f"cost settlement failed: {exc}") from exc

    return root_run_id, budget_cap, spent
