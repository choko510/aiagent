"""User/API commands on Task/Run/Approval. Each command is ONE transaction: authorization (tenant via RLS + owner
predicate), state CAS, domain event and outbox row. The API never runs agent work inside the request."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg
from aiagent_domain import sha256_hex, uuid7
from psycopg.types.json import Jsonb

from . import config
from .chat_context import build_token_budgeted_history, resolve_history_token_budget
from .control import TERMINAL, scope_active
from .db import Database, Row
from .events import append_event, enqueue_run_job

DEFAULT_MODELS = {
    "default": ["fake-gateway"],
    "sandbox": ["fake-gateway"],
    "development": ["fake-gateway"],
    "browser": ["fake-gateway"],
    "research": ["fake-gateway"],
    "anthropic": ["claude-sonnet-5-5"],
}


class CommandError(Exception):
    def __init__(self, code: str, http: int = 409, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.http, self.detail = code, http, detail


def _require_commands_admission() -> None:
    try:
        config.require_untrusted_admission("commands")
    except config.UntrustedAdmissionError as exc:
        raise CommandError("ATTESTATION_REQUIRED", http=503, detail=str(exc)) from exc


@dataclass(frozen=True)
class Scope:
    """Authenticated context. Never built from request bodies or queue payloads."""

    tenant_id: str
    user_id: str
    workspace_id: str
    role_code: str = "member"
    must_change_password: bool = False

    @property
    def is_admin(self) -> bool:
        return str(self.role_code).strip().lower() == "admin"

    @property
    def actor(self) -> dict[str, str]:
        return {"type": "user", "id": self.user_id}


def _idem_begin(c: psycopg.Connection[Row], s: Scope, op: str, key: str | None, req: Any) -> Row | None:
    if key is None:
        return None
    h = sha256_hex(req)
    c.execute(
        "INSERT INTO agent.api_idempotency(tenant_id, actor_user_id, operation_name, operation_key, request_sha256,"
        " expires_at) VALUES (%s,%s,%s,%s,%s, now() + interval '1 day') ON CONFLICT DO NOTHING",
        (s.tenant_id, s.user_id, op, key, h),
    )
    row = c.execute(
        "SELECT request_sha256, response_json, completed_at FROM agent.api_idempotency WHERE tenant_id=%s"
        " AND actor_user_id=%s AND operation_name=%s AND operation_key=%s FOR UPDATE",
        (s.tenant_id, s.user_id, op, key),
    ).fetchone()
    assert row is not None
    if row["request_sha256"] != h:
        raise CommandError("IDEMPOTENCY_KEY_REUSED", 409)
    return row if row["completed_at"] is not None else None


def _idem_end(c: psycopg.Connection[Row], s: Scope, op: str, key: str | None, resp: dict[str, Any]) -> None:
    if key is not None:
        c.execute(
            "UPDATE agent.api_idempotency SET response_json=%s, response_http_status=201, completed_at=now()"
            " WHERE tenant_id=%s AND actor_user_id=%s AND operation_name=%s AND operation_key=%s",
            (Jsonb(resp), s.tenant_id, s.user_id, op, key),
        )


def _parse_deadline(deadline_at: datetime | str | None) -> datetime | None:
    if deadline_at is None:
        return None
    if isinstance(deadline_at, datetime):
        parsed = deadline_at if deadline_at.tzinfo is not None else deadline_at.replace(tzinfo=UTC)
    else:
        raw = str(deadline_at).strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise CommandError("INVALID_DEADLINE", 422, str(exc)) from None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
    if parsed <= datetime.now(UTC):
        raise CommandError("DEADLINE_IN_PAST", 422)
    return parsed


def create_task_tx(
    c: psycopg.Connection[Row],
    *,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    goal: str,
    profile: str = "default",
    actor: dict[str, str],
    schedule_id: str | None = None,
    trigger_key: str | None = None,
    occurrence_id: str | None = None,
    token_budget: int | None = None,
    max_model_calls: int | None = None,
    max_tool_calls: int | None = None,
    max_cost_micro_usd: int | None = None,
    allowed_models: list[str] | None = None,
    deadline_at: datetime | str | None = None,
    initial_history: list[dict[str, Any]] | None = None,
    goal_spec: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Task + goal revision 1 + Run attempt 1 + seed HEAD entry + events + run.start outbox, inside caller's TX."""
    _require_commands_admission()
    if not scope_active(c, tenant_id, owner_user_id, workspace_id):
        raise CommandError("SCOPE_REVOKED", 403)
    parsed_deadline = _parse_deadline(deadline_at)
    resolved_models = (
        [str(m).strip() for m in allowed_models if str(m).strip()]
        if allowed_models is not None
        else DEFAULT_MODELS.get(profile, DEFAULT_MODELS["default"])
    )
    if not resolved_models:
        raise CommandError("INVALID_MODEL", 422)

    sanitized_history: list[dict[str, Any]] = []
    if initial_history is not None:
        if not isinstance(initial_history, list):
            raise CommandError("INVALID_HISTORY", 422)
        validated_rows: list[dict[str, Any]] = []
        prior_summary_text: str | None = None
        for item in initial_history:
            if not isinstance(item, dict):
                raise CommandError("INVALID_HISTORY", 422)
            kind = str(item.get("kind") or "").strip().lower()
            raw_content = item.get("content")
            if kind not in ("user", "assistant", "summary") or not isinstance(raw_content, str):
                raise CommandError("INVALID_HISTORY", 422)
            text = raw_content.strip()
            if not text:
                continue
            if kind == "summary":
                prior_summary_text = f"{prior_summary_text}\n{text}" if prior_summary_text else text
                continue
            validated_rows.append({"kind": kind, "content": text})

        history_budget = resolve_history_token_budget(resolved_models[0])
        built = build_token_budgeted_history(
            validated_rows,
            model_id=resolved_models[0],
            token_budget=history_budget,
            existing_compaction={"summary_text": prior_summary_text} if prior_summary_text else None,
        )
        # Persist summary entries with entry_kind='user' (retaining the [Earlier Conversation Summary] header)
        # so control.transcript() -> from_neutral() -> verify_against_head() passes them cleanly to the LLM.
        sanitized_history = [
            {
                "kind": "user" if entry["kind"] == "summary" else entry["kind"],
                "content": entry["content"],
                "tool_calls": [],
            }
            for entry in built.entries
        ]

    all_entries = [*sanitized_history, {"kind": "user", "content": goal, "tool_calls": []}]
    cp_ids = [uuid7() for _ in all_entries]
    head_revision = len(all_entries)
    task_id, run_id, cp_id = uuid7(), uuid7(), cp_ids[-1]
    c.execute(
        "INSERT INTO agent.tasks(tenant_id, id, owner_user_id, workspace_id, profile_code, status_code,"
        " created_from_schedule_id, trigger_key, deadline_at) VALUES (%s,%s,%s,%s,%s,'QUEUED',%s,%s,%s)",
        (tenant_id, task_id, owner_user_id, workspace_id, profile, schedule_id, trigger_key, parsed_deadline),
    )
    c.execute(
        "INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
        " VALUES (%s,%s,1,%s,%s,%s)",
        (tenant_id, task_id, goal, sha256_hex(goal), owner_user_id),
    )
    inc = c.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
    assert inc is not None

    cols = (
        "tenant_id, id, task_id, attempt_no, input_goal_revision, status_code,"
        " allowed_models, restore_incarnation, head_revision, current_checkpoint_id"
    )
    vals: list[Any] = [
        tenant_id,
        run_id,
        task_id,
        resolved_models,
        inc["restore_incarnation"],
        head_revision,
        cp_id,
    ]
    placeholders = "%s,%s,%s,1,1,'CREATED',%s,%s,%s,%s"
    if token_budget is not None:
        if token_budget < 1:
            raise CommandError("INVALID_BUDGET", 422)
        cols += ", token_budget"
        placeholders += ",%s"
        vals.append(int(token_budget))
    if max_model_calls is not None:
        if max_model_calls < 1:
            raise CommandError("INVALID_BUDGET", 422)
        cols += ", max_model_calls"
        placeholders += ",%s"
        vals.append(int(max_model_calls))
    if max_tool_calls is not None:
        if max_tool_calls < 1:
            raise CommandError("INVALID_BUDGET", 422)
        cols += ", max_tool_calls"
        placeholders += ",%s"
        vals.append(int(max_tool_calls))
    if max_cost_micro_usd is not None:
        if max_cost_micro_usd < 0:
            raise CommandError("INVALID_BUDGET", 422)
        cols += ", max_cost_micro_usd"
        placeholders += ",%s"
        vals.append(int(max_cost_micro_usd))
    c.execute(f"INSERT INTO agent.runs({cols}) VALUES ({placeholders})", tuple(vals))
    prev_snap: str | None = None
    for rev, (entry_cp_id, entry) in enumerate(zip(cp_ids, all_entries, strict=True), start=1):
        snap = sha256_hex({"prev": prev_snap, "rev": rev, "kind": entry["kind"], "stream": "main", "payload": entry})
        c.execute(
            "INSERT INTO agent.run_checkpoints(tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,"
            " request_key, writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_json, snapshot_sha256)"
            " VALUES (%s,%s,%s,%s,%s,'main',%s,%s,'api',0,1,%s,%s)",
            (
                tenant_id,
                entry_cp_id,
                task_id,
                run_id,
                rev,
                entry["kind"],
                f"seed-{rev}",
                Jsonb(entry),
                snap,
            ),
        )
        prev_snap = snap
    c.execute("UPDATE agent.tasks SET active_run_id=%s WHERE tenant_id=%s AND id=%s", (run_id, tenant_id, task_id))
    _persist_task_goal_spec(
        c,
        tenant_id=tenant_id,
        task_id=task_id,
        goal_revision=1,
        owner_user_id=owner_user_id,
        goal_text=goal,
        source="user",
        goal_spec=goal_spec,
    )
    append_event(
        c,
        tenant_id=tenant_id,
        aggregate_type="task",
        aggregate_id=task_id,
        kind="task.accepted",
        payload={"goalRevision": "1", "profile": profile},
        actor=actor,
        owner_user_id=owner_user_id,
        task_id=task_id,
    )
    ev = append_event(
        c,
        tenant_id=tenant_id,
        aggregate_type="run",
        aggregate_id=run_id,
        kind="run.created",
        payload={"attemptNo": 1},
        actor=actor,
        owner_user_id=owner_user_id,
        task_id=task_id,
        run_id=run_id,
    )
    enqueue_run_job(
        c,
        tenant_id=tenant_id,
        task_id=task_id,
        run_id=run_id,
        kind="run.start",
        goal_revision=1,
        dedupe_key=f"run:{run_id}:start",
        event_id=ev,
        schedule_occurrence_id=occurrence_id,
    )
    return {"taskId": task_id, "runId": run_id}


def submit_task(
    db: Database,
    s: Scope,
    goal: str,
    *,
    profile: str | None = None,
    model: str | None = None,
    deadline_at: datetime | str | None = None,
    idempotency_key: str | None = None,
    goal_spec: dict[str, Any] | None = None,
) -> dict[str, str]:
    profile = profile or "default"
    if profile not in DEFAULT_MODELS:
        raise CommandError("UNKNOWN_PROFILE", 422)
    req_hash_payload: dict[str, Any] = {"goal": goal, "profile": profile}
    if model is not None:
        req_hash_payload["model"] = model
    if deadline_at is not None:
        req_hash_payload["deadlineAt"] = str(deadline_at)
    with db.tx(tenant=s.tenant_id) as c:
        prior = _idem_begin(c, s, "task.submit", idempotency_key, req_hash_payload)
        if prior is not None:
            return dict(prior["response_json"])
        ws = c.execute(
            "SELECT 1 FROM agent.workspaces w JOIN agent.tenant_memberships m ON m.tenant_id=w.tenant_id"
            " AND m.user_id=w.owner_user_id WHERE w.tenant_id=%s AND w.id=%s AND w.owner_user_id=%s"
            " AND w.disabled_at IS NULL AND m.disabled_at IS NULL",
            (s.tenant_id, s.workspace_id, s.user_id),
        ).fetchone()
        if ws is None:
            raise CommandError("FORBIDDEN", 403)
        out = create_task_tx(
            c,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            goal=goal,
            profile=profile,
            actor=s.actor,
            allowed_models=[model] if model is not None else None,
            deadline_at=deadline_at,
            goal_spec=goal_spec,
        )
        _idem_end(c, s, "task.submit", idempotency_key, out)
        return out


def _lock_owned(c: psycopg.Connection[Row], s: Scope, task_id: str) -> tuple[Row, Row]:
    task = c.execute(
        "SELECT * FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s FOR UPDATE",
        (s.tenant_id, task_id, s.user_id),
    ).fetchone()
    if task is None:
        raise CommandError("NOT_FOUND", 404)  # other owners' tasks are indistinguishable from missing ones
    run = c.execute(
        "SELECT * FROM agent.runs WHERE tenant_id=%s AND id=%s FOR UPDATE", (s.tenant_id, task["active_run_id"])
    ).fetchone()
    assert run is not None
    return task, run


def parse_if_match_revision(if_match: str | None) -> int | None:
    """Parse HTTP If-Match header ('3', '"3"', 'W/"3"') into an integer revision."""
    if not if_match:
        return None
    cleaned = if_match.strip()
    if cleaned.startswith("W/"):
        cleaned = cleaned[2:].strip()
    cleaned = cleaned.strip('"').strip("'")
    if not cleaned:
        return None
    try:
        val = int(cleaned)
    except ValueError:
        raise CommandError("INVALID_IF_MATCH", 400) from None
    if val < 1:
        raise CommandError("INVALID_IF_MATCH", 400)
    return val


def _lookup_control_receipt(
    c: Any,
    *,
    tenant_id: str,
    actor_user_id: str,
    command_kind: str,
    target_id: str,
    idempotency_key: str | None,
    request_sha256: str,
) -> dict[str, str] | None:
    if not idempotency_key:
        return None
    row = c.execute(
        "SELECT request_sha256, response_json FROM agent.control_command_receipts"
        " WHERE tenant_id=%s AND actor_user_id=%s AND command_kind=%s AND target_id=%s AND idempotency_key=%s",
        (tenant_id, actor_user_id, command_kind, target_id, idempotency_key),
    ).fetchone()
    if row is None:
        return None
    if str(row["request_sha256"]) != request_sha256:
        raise CommandError("IDEMPOTENCY_KEY_CONFLICT", 409)
    resp = dict(row["response_json"])
    return {str(k): str(v) for k, v in resp.items()}


def _save_control_receipt(
    c: Any,
    *,
    tenant_id: str,
    actor_user_id: str,
    command_kind: str,
    target_id: str,
    idempotency_key: str | None,
    request_sha256: str,
    expected_revision: int | None,
    resulting_revision: int | None,
    response: dict[str, str],
) -> None:
    if not idempotency_key:
        return
    c.execute(
        "INSERT INTO agent.control_command_receipts("
        " id, tenant_id, actor_user_id, command_kind, target_id, idempotency_key,"
        " request_sha256, expected_revision, resulting_revision, http_status, response_json)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,200,%s)"
        " ON CONFLICT (tenant_id, actor_user_id, command_kind, target_id, idempotency_key) DO NOTHING",
        (
            uuid7(),
            tenant_id,
            actor_user_id,
            command_kind,
            target_id,
            idempotency_key,
            request_sha256,
            expected_revision,
            resulting_revision,
            Jsonb(response),
        ),
    )


def _persist_task_goal_spec(
    c: Any,
    *,
    tenant_id: str,
    task_id: str,
    goal_revision: int,
    owner_user_id: str,
    goal_text: str,
    source: str = "user",
    goal_spec: dict[str, Any] | None = None,
) -> None:
    exists = c.execute("SELECT to_regclass('agent.task_goal_specs') IS NOT NULL AS ok").fetchone()
    if exists is None or not bool(exists["ok"]):
        return
    c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
    spec = goal_spec or {}
    objective = str(spec.get("objective") or goal_text).strip() or goal_text
    hard_constraints = [
        str(x).strip() for x in (spec.get("hard_constraints") or spec.get("constraints") or []) if str(x).strip()
    ]
    soft_preferences = [str(x).strip() for x in (spec.get("soft_preferences") or []) if str(x).strip()]
    acceptance_criteria = [str(x).strip() for x in (spec.get("acceptance_criteria") or []) if str(x).strip()]
    raw_allowed = spec.get("allowed_tools")
    allowed_tools: list[str] | None = (
        sorted({str(x).strip() for x in raw_allowed if str(x).strip()}) if raw_allowed is not None else None
    )
    forbidden_actions = sorted(
        {str(x).strip() for x in (spec.get("forbidden_actions") or spec.get("forbidden_tools") or []) if str(x).strip()}
    )
    required_approvals = [str(x).strip() for x in (spec.get("required_approvals") or []) if str(x).strip()]
    evidence_requirements = [str(x).strip() for x in (spec.get("evidence_requirements") or []) if str(x).strip()]
    budget_micro_usd = spec.get("budget_micro_usd")
    if budget_micro_usd is not None:
        budget_micro_usd = max(0, int(budget_micro_usd))
    deadline_at = spec.get("deadline_at")
    goal_id = str(spec.get("goal_id") or f"goal:{task_id}:r{goal_revision}")
    canonical = {
        "goal_id": goal_id,
        "objective": objective,
        "acceptance_criteria": acceptance_criteria,
        "hard_constraints": hard_constraints,
        "soft_preferences": soft_preferences,
        "allowed_tools": allowed_tools,
        "forbidden_actions": forbidden_actions,
        "budget_micro_usd": budget_micro_usd,
        "deadline_at": deadline_at,
        "required_approvals": required_approvals,
        "evidence_requirements": evidence_requirements,
        "source": source,
    }
    c.execute(
        "INSERT INTO agent.task_goal_specs("
        " id, tenant_id, task_id, goal_revision, owner_user_id, goal_id, objective,"
        " acceptance_criteria_json, hard_constraints_json, soft_preferences_json,"
        " allowed_tools_json, forbidden_actions_json, budget_micro_usd, deadline_at,"
        " required_approvals_json, evidence_requirements_json, source, immutable_sha256)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        " ON CONFLICT (tenant_id, task_id, goal_revision) DO NOTHING",
        (
            uuid7(),
            tenant_id,
            task_id,
            goal_revision,
            owner_user_id,
            goal_id,
            objective,
            Jsonb(acceptance_criteria),
            Jsonb(hard_constraints),
            Jsonb(soft_preferences),
            Jsonb(allowed_tools) if allowed_tools is not None else None,
            Jsonb(forbidden_actions),
            budget_micro_usd,
            deadline_at,
            Jsonb(required_approvals),
            Jsonb(evidence_requirements),
            source,
            sha256_hex(canonical),
        ),
    )


def _propagate_children_control(
    c: Any,
    *,
    tenant_id: str,
    parent_task_id: str,
    action: str,
    actor: dict[str, Any] | None = None,
    owner_user_id: str | None = None,
) -> int:
    """Recursively propagate cancel/pause/resume from a parent task to all active descendant tasks & delegations."""
    desc_rows = c.execute(
        """
        WITH RECURSIVE tree AS (
            SELECT id, 1 AS depth
            FROM agent.tasks
            WHERE tenant_id = %s AND parent_task_id = %s
            UNION ALL
            SELECT t.id, tree.depth + 1
            FROM agent.tasks t
            JOIN tree ON t.parent_task_id = tree.id
            WHERE t.tenant_id = %s AND tree.depth < 8
        )
        SELECT id FROM tree
        """,
        (tenant_id, parent_task_id, tenant_id),
    ).fetchall()
    desc_ids = [str(r["id"]) for r in desc_rows]
    if not desc_ids:
        return 0
    children = c.execute(
        "SELECT t.id AS task_id, t.active_run_id AS run_id, t.goal_revision, t.owner_user_id,"
        " r.status_code AS run_status, r.record_version AS run_ver,"
        " coalesce(r.lease_expires_at > now(), false) AS live"
        " FROM agent.tasks t"
        " JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = t.active_run_id"
        " WHERE t.tenant_id=%s AND t.id = ANY(%s::uuid[])"
        " AND r.status_code NOT IN ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')"
        " ORDER BY t.id ASC"
        " FOR UPDATE OF t, r",
        (tenant_id, desc_ids),
    ).fetchall()
    count = 0
    eff_actor = actor or {"type": "service", "id": "parent_control_propagation"}
    for ch in children:
        ch_owner = owner_user_id or str(ch["owner_user_id"])
        if action == "cancel":
            pending = c.execute(
                "SELECT count(*) AS n FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s"
                " AND status_code IN ('SENDING','UNKNOWN')",
                (tenant_id, ch["run_id"]),
            ).fetchone()
            leased = ch["run_status"] in ("CLAIMED", "RUNNING") and bool(ch["live"])
            if leased:
                target = "CANCELLING"
            elif pending and int(pending["n"]) > 0:
                target = "WAITING_RECONCILIATION"
            else:
                target = "CANCELLED"
            c.execute(
                "UPDATE agent.runs SET cancel_requested=true, status_code=%s,"
                " ended_at=CASE WHEN %s THEN now() ELSE ended_at END,"
                " record_version=record_version+1, updated_at=now() WHERE tenant_id=%s AND id=%s",
                (target, target == "CANCELLED", tenant_id, ch["run_id"]),
            )
            c.execute(
                "UPDATE agent.approval_records SET decision_code='REVOKED', decided_at=now(), record_version=record_version+1"
                " WHERE tenant_id=%s AND run_id=%s AND decision_code='PENDING'",
                (tenant_id, ch["run_id"]),
            )
            c.execute(
                "UPDATE agent.tasks SET status_code=%s, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (target, tenant_id, ch["task_id"]),
            )
            spend_row = c.execute(
                "SELECT spend_micro_usd FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                (tenant_id, ch["run_id"]),
            ).fetchone()
            child_spent = (
                max(0, int(spend_row["spend_micro_usd"]))
                if spend_row is not None and spend_row.get("spend_micro_usd") is not None
                else 0
            )
            c.execute(
                "UPDATE agent.subagent_delegations SET status='cancelled', reserved_micro_usd=0,"
                " spent_micro_usd=GREATEST(spent_micro_usd, %s),"
                " updated_at=now(), settled_at=COALESCE(settled_at, now())"
                " WHERE tenant_id=%s AND child_task_id=%s AND status NOT IN ('completed','failed','cancelled','budget_exceeded')",
                (child_spent, tenant_id, ch["task_id"]),
            )
            count += 1
        elif action == "pause":
            target = (
                "PAUSED" if ch["run_status"] in ("CREATED", "WAITING_APPROVAL", "WAITING_INPUT") else ch["run_status"]
            )
            c.execute(
                "UPDATE agent.runs SET pause_requested=true, status_code=%s, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (target, tenant_id, ch["run_id"]),
            )
            if target == "PAUSED":
                c.execute(
                    "UPDATE agent.tasks SET status_code='PAUSED', record_version=record_version+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s",
                    (tenant_id, ch["task_id"]),
                )
            c.execute(
                "UPDATE agent.subagent_delegations SET status='paused', updated_at=now()"
                " WHERE tenant_id=%s AND child_task_id=%s AND status IN ('queued','running')",
                (tenant_id, ch["task_id"]),
            )
            count += 1
        elif action == "resume":
            c.execute(
                "UPDATE agent.runs SET pause_requested=false, record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (tenant_id, ch["run_id"]),
            )
            if ch["run_status"] == "PAUSED":
                c.execute(
                    "UPDATE agent.tasks SET status_code='RUNNING', record_version=record_version+1, updated_at=now()"
                    " WHERE tenant_id=%s AND id=%s AND status_code='PAUSED'",
                    (tenant_id, ch["task_id"]),
                )
            ev = append_event(
                c,
                tenant_id=tenant_id,
                aggregate_type="run",
                aggregate_id=str(ch["run_id"]),
                kind="run.state_changed",
                payload={"from": ch["run_status"], "to": ch["run_status"], "cause": "parent_resume"},
                actor=eff_actor,
                owner_user_id=ch_owner,
                task_id=str(ch["task_id"]),
                run_id=str(ch["run_id"]),
            )
            enqueue_run_job(
                c,
                tenant_id=tenant_id,
                task_id=str(ch["task_id"]),
                run_id=str(ch["run_id"]),
                kind="run.resume",
                goal_revision=int(ch["goal_revision"]),
                dedupe_key=f"run:{ch['run_id']}:parent-resume:{ch['run_ver']}",
                event_id=ev,
            )
            c.execute(
                "UPDATE agent.subagent_delegations SET status='running', updated_at=now()"
                " WHERE tenant_id=%s AND child_task_id=%s AND status='paused'",
                (tenant_id, ch["task_id"]),
            )
            count += 1
    return count


def steer(
    db: Database,
    s: Scope,
    task_id: str,
    goal: str,
    expected_goal_revision: int,
    *,
    idempotency_key: str | None = None,
    if_match: str | None = None,
    goal_spec: dict[str, Any] | None = None,
) -> dict[str, str]:
    """New immutable goal revision (CAS on goal_revision). Old approvals/intents/snapshots become stale; the active
    run gets the new goal as a HEAD user entry and a resume job. The worker's old claim is refused at its next
    admission (StaleGoal), never silently continued."""
    _require_commands_admission()
    expected_rec_ver = parse_if_match_revision(if_match)
    req_hash = sha256_hex(
        {
            "op": "steer",
            "taskId": task_id,
            "goal": goal,
            "expectedGoalRevision": expected_goal_revision,
            "ifMatch": expected_rec_ver,
            "goalSpec": goal_spec,
        }
    )
    with db.tx(tenant=s.tenant_id) as c:
        task, run = _lock_owned(c, s, task_id)
        cached = _lookup_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="steer",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
        )
        if cached is not None:
            return cached
        if expected_rec_ver is not None and int(task["record_version"]) != expected_rec_ver:
            raise CommandError("PRECONDITION_FAILED", 412)
        if task["status_code"] in TERMINAL or run["status_code"] in TERMINAL:
            raise CommandError("TERMINAL", 409)
        if run["cancel_requested"]:
            raise CommandError("CANCELLED", 409)
        if task["goal_revision"] != expected_goal_revision:
            raise CommandError("GOAL_REVISION_CONFLICT", 409)
        rev = task["goal_revision"] + 1
        c.execute(
            "INSERT INTO agent.task_goal_revisions(tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id)"
            " VALUES (%s,%s,%s,%s,%s,%s)",
            (s.tenant_id, task_id, rev, goal, sha256_hex(goal), s.user_id),
        )
        c.execute(
            "UPDATE agent.tasks SET goal_revision=%s, record_version=record_version+1, updated_at=now()"
            " WHERE tenant_id=%s AND id=%s AND goal_revision=%s",
            (rev, s.tenant_id, task_id, expected_goal_revision),
        )
        # Pending approvals bound to the old goal can never be consumed (gateway re-checks goal too).
        c.execute(
            "UPDATE agent.approval_records SET decision_code='REVOKED', decided_at=now(), record_version=record_version+1,"
            " decided_by_json=%s WHERE tenant_id=%s AND run_id=%s AND decision_code IN ('PENDING','APPROVED')",
            (Jsonb({"type": "service", "id": "steer"}), s.tenant_id, run["id"]),
        )
        prev = c.execute(
            "SELECT snapshot_sha256 FROM agent.run_checkpoints WHERE tenant_id=%s AND run_id=%s AND checkpoint_revision=%s",
            (s.tenant_id, run["id"], run["head_revision"]),
        ).fetchone()
        entry = {"kind": "user", "content": f"[goal revised to revision {rev}] {goal}", "tool_calls": []}
        hrev = run["head_revision"] + 1
        cp = uuid7()
        c.execute(
            "INSERT INTO agent.run_checkpoints(tenant_id, id, task_id, run_id, checkpoint_revision, stream, entry_kind,"
            " request_key, writer_ref, writer_lease_epoch, applied_goal_revision, checkpoint_json, snapshot_sha256)"
            " VALUES (%s,%s,%s,%s,%s,'main','user',%s,'api',%s,%s,%s,%s)",
            (
                s.tenant_id,
                cp,
                task_id,
                run["id"],
                hrev,
                f"seed-{hrev}",
                run["lease_epoch"],
                rev,
                Jsonb(entry),
                sha256_hex(
                    {
                        "prev": prev["snapshot_sha256"] if prev else None,
                        "rev": hrev,
                        "kind": "user",
                        "stream": "main",
                        "payload": entry,
                    }
                ),
            ),
        )
        c.execute(
            "UPDATE agent.runs SET head_revision=%s, current_checkpoint_id=%s, updated_at=now()"
            " WHERE tenant_id=%s AND id=%s AND head_revision=%s",
            (hrev, cp, s.tenant_id, run["id"], run["head_revision"]),
        )
        ev = append_event(
            c,
            tenant_id=s.tenant_id,
            aggregate_type="task",
            aggregate_id=task_id,
            kind="task.goal_revised",
            payload={"goalRevision": str(rev)},
            actor=s.actor,
            owner_user_id=s.user_id,
            task_id=task_id,
            run_id=run["id"],
        )
        enqueue_run_job(
            c,
            tenant_id=s.tenant_id,
            task_id=task_id,
            run_id=run["id"],
            kind="run.resume",
            goal_revision=rev,
            dedupe_key=f"run:{run['id']}:steer:{rev}",
            event_id=ev,
        )
        _persist_task_goal_spec(
            c,
            tenant_id=s.tenant_id,
            task_id=task_id,
            goal_revision=rev,
            owner_user_id=s.user_id,
            goal_text=goal,
            source="steer",
            goal_spec=goal_spec,
        )
        resp = {"taskId": task_id, "goalRevision": str(rev), "recordVersion": str(int(task["record_version"]) + 1)}
        _save_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="steer",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
            expected_revision=expected_rec_ver,
            resulting_revision=int(task["record_version"]) + 1,
            response=resp,
        )
        return resp


def cancel(
    db: Database, s: Scope, task_id: str, *, idempotency_key: str | None = None, if_match: str | None = None
) -> dict[str, str]:
    """Cancel is terminal for admission immediately (gateways refuse new model/tool work); effects that already
    passed final admission keep their ledger state. With SENDING/UNKNOWN effects the run goes to
    WAITING_RECONCILIATION instead of CANCELLED (01-03)."""
    expected_rec_ver = parse_if_match_revision(if_match)
    req_hash = sha256_hex({"op": "cancel", "taskId": task_id, "ifMatch": expected_rec_ver})
    with db.tx(tenant=s.tenant_id) as c:
        _task, run = _lock_owned(c, s, task_id)
        cached = _lookup_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="cancel",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
        )
        if cached is not None:
            return cached
        if expected_rec_ver is not None and int(_task["record_version"]) != expected_rec_ver:
            raise CommandError("PRECONDITION_FAILED", 412)
        if run["status_code"] in TERMINAL:
            resp = {"taskId": task_id, "state": run["status_code"], "recordVersion": str(_task["record_version"])}
            _save_control_receipt(
                c,
                tenant_id=s.tenant_id,
                actor_user_id=s.user_id,
                command_kind="cancel",
                target_id=task_id,
                idempotency_key=idempotency_key,
                request_sha256=req_hash,
                expected_revision=expected_rec_ver,
                resulting_revision=int(_task["record_version"]),
                response=resp,
            )
            return resp
        pending = c.execute(
            "SELECT count(*) AS n FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s"
            " AND status_code IN ('SENDING','UNKNOWN')",
            (s.tenant_id, run["id"]),
        ).fetchone()
        assert pending is not None
        live = c.execute(
            "SELECT coalesce(lease_expires_at > now(), false) AS live FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (s.tenant_id, run["id"]),
        ).fetchone()
        leased = run["status_code"] in ("CLAIMED", "RUNNING") and bool(live and live["live"])
        if leased:
            target = "CANCELLING"
        elif pending["n"]:
            target = "WAITING_RECONCILIATION"
        else:
            target = "CANCELLED"
        c.execute(
            "UPDATE agent.runs SET status_code=%s, cancel_requested=true, ended_at = CASE WHEN %s THEN now() END,"
            " record_version=record_version+1, updated_at=now() WHERE tenant_id=%s AND id=%s",
            (target, target == "CANCELLED", s.tenant_id, run["id"]),
        )
        c.execute(
            "UPDATE agent.approval_records SET decision_code='REVOKED', decided_at=now(), record_version=record_version+1"
            " WHERE tenant_id=%s AND run_id=%s AND decision_code='PENDING'",
            (s.tenant_id, run["id"]),
        )
        tstate = {"CANCELLING": "CANCELLING", "WAITING_RECONCILIATION": "WAITING_RECONCILIATION"}.get(
            target, "CANCELLED"
        )
        c.execute(
            "UPDATE agent.tasks SET status_code=%s, record_version=record_version+1, updated_at=now()"
            " WHERE tenant_id=%s AND id=%s",
            (tstate, s.tenant_id, task_id),
        )
        append_event(
            c,
            tenant_id=s.tenant_id,
            aggregate_type="run",
            aggregate_id=run["id"],
            kind="run.state_changed",
            payload={"from": run["status_code"], "to": target, "cause": "user_cancel"},
            actor=s.actor,
            owner_user_id=s.user_id,
            task_id=task_id,
            run_id=run["id"],
        )
        _propagate_children_control(c, tenant_id=s.tenant_id, parent_task_id=task_id, action="cancel")
        resp = {"taskId": task_id, "state": target, "recordVersion": str(int(_task["record_version"]) + 1)}
        _save_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="cancel",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
            expected_revision=expected_rec_ver,
            resulting_revision=int(_task["record_version"]) + 1,
            response=resp,
        )
        return resp


def pause(
    db: Database, s: Scope, task_id: str, *, idempotency_key: str | None = None, if_match: str | None = None
) -> dict[str, str]:
    expected_rec_ver = parse_if_match_revision(if_match)
    req_hash = sha256_hex({"op": "pause", "taskId": task_id, "ifMatch": expected_rec_ver})
    with db.tx(tenant=s.tenant_id) as c:
        _task, run = _lock_owned(c, s, task_id)
        cached = _lookup_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="pause",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
        )
        if cached is not None:
            return cached
        if expected_rec_ver is not None and int(_task["record_version"]) != expected_rec_ver:
            raise CommandError("PRECONDITION_FAILED", 412)
        if run["status_code"] in TERMINAL or run["cancel_requested"]:
            raise CommandError("NOT_PAUSABLE", 409)
        target = (
            "PAUSED" if run["status_code"] in ("CREATED", "WAITING_APPROVAL", "WAITING_INPUT") else run["status_code"]
        )
        c.execute(
            "UPDATE agent.runs SET pause_requested=true, status_code=%s, record_version=record_version+1,"
            " updated_at=now() WHERE tenant_id=%s AND id=%s",
            (target, s.tenant_id, run["id"]),
        )
        if target == "PAUSED":
            c.execute(
                "UPDATE agent.tasks SET status_code='PAUSED', record_version=record_version+1, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (s.tenant_id, task_id),
            )
        append_event(
            c,
            tenant_id=s.tenant_id,
            aggregate_type="run",
            aggregate_id=run["id"],
            kind="run.state_changed",
            payload={"from": run["status_code"], "to": target, "cause": "user_pause"},
            actor=s.actor,
            owner_user_id=s.user_id,
            task_id=task_id,
            run_id=run["id"],
        )
        _propagate_children_control(c, tenant_id=s.tenant_id, parent_task_id=task_id, action="pause")
        new_ver = int(_task["record_version"]) + (1 if target == "PAUSED" else 0)
        resp = {"taskId": task_id, "state": target, "recordVersion": str(new_ver)}
        _save_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="pause",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
            expected_revision=expected_rec_ver,
            resulting_revision=new_ver,
            response=resp,
        )
        return resp


def resume(
    db: Database, s: Scope, task_id: str, *, idempotency_key: str | None = None, if_match: str | None = None
) -> dict[str, str]:
    _require_commands_admission()
    expected_rec_ver = parse_if_match_revision(if_match)
    req_hash = sha256_hex({"op": "resume", "taskId": task_id, "ifMatch": expected_rec_ver})
    with db.tx(tenant=s.tenant_id) as c:
        task, run = _lock_owned(c, s, task_id)
        cached = _lookup_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="resume",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
        )
        if cached is not None:
            return cached
        if expected_rec_ver is not None and int(task["record_version"]) != expected_rec_ver:
            raise CommandError("PRECONDITION_FAILED", 412)
        if run["status_code"] in TERMINAL or run["cancel_requested"]:
            raise CommandError("NOT_RESUMABLE", 409)
        c.execute(
            "UPDATE agent.runs SET pause_requested=false, record_version=record_version+1, updated_at=now()"
            " WHERE tenant_id=%s AND id=%s",
            (s.tenant_id, run["id"]),
        )
        ev = append_event(
            c,
            tenant_id=s.tenant_id,
            aggregate_type="run",
            aggregate_id=run["id"],
            kind="run.state_changed",
            payload={"from": run["status_code"], "to": run["status_code"], "cause": "user_resume"},
            actor=s.actor,
            owner_user_id=s.user_id,
            task_id=task_id,
            run_id=run["id"],
        )
        enqueue_run_job(
            c,
            tenant_id=s.tenant_id,
            task_id=task_id,
            run_id=run["id"],
            kind="run.resume",
            goal_revision=task["goal_revision"],
            dedupe_key=f"run:{run['id']}:resume:{run['record_version']}",
            event_id=ev,
        )
        _propagate_children_control(
            c, tenant_id=s.tenant_id, parent_task_id=task_id, action="resume", actor=s.actor, owner_user_id=s.user_id
        )
        resp = {"taskId": task_id, "state": run["status_code"], "recordVersion": str(task["record_version"])}
        _save_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind="resume",
            target_id=task_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
            expected_revision=expected_rec_ver,
            resulting_revision=int(task["record_version"]),
            response=resp,
        )
        return resp


def decide_approval(
    db: Database,
    s: Scope,
    approval_id: str,
    decision: str,
    request_sha256: str,
    expected_record_version: int,
    *,
    idempotency_key: str | None = None,
    if_match: str | None = None,
) -> dict[str, str]:
    """Owner decision bound to the frozen request hash and record version; the decision and the resume job are
    committed atomically (outbox). Self-approval by a model is impossible: only an authenticated owner reaches this."""
    if decision not in ("APPROVED", "REJECTED"):
        raise CommandError("BAD_DECISION", 422)
    if decision == "APPROVED":
        _require_commands_admission()
    if_match_ver = parse_if_match_revision(if_match)
    if if_match_ver is not None and if_match_ver != expected_record_version:
        raise CommandError("PRECONDITION_FAILED", 412)
    cmd_kind = "approve" if decision == "APPROVED" else "reject"
    req_hash = sha256_hex(
        {
            "op": cmd_kind,
            "approvalId": approval_id,
            "decision": decision,
            "requestSha256": request_sha256,
            "expectedRecordVersion": expected_record_version,
        }
    )
    with db.tx(tenant=s.tenant_id) as c:
        a = c.execute(
            "SELECT a.*, a.expires_at < now() AS expired, t.goal_revision AS task_goal FROM agent.approval_records a"
            " JOIN agent.tasks t ON t.tenant_id=a.tenant_id AND t.id=a.task_id"
            " WHERE a.tenant_id=%s AND a.id=%s AND a.owner_user_id=%s FOR UPDATE OF a",
            (s.tenant_id, approval_id, s.user_id),
        ).fetchone()
        if a is None:
            raise CommandError("NOT_FOUND", 404)
        cached = _lookup_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind=cmd_kind,
            target_id=approval_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
        )
        if cached is not None:
            return cached
        # ntlint scan authorization is intentionally unavailable until the
        # Credential Broker, per-send budget and Sentinel transport are wired.
        # A forged or premature approval must not activate outbound disclosure.
        if a["tool_key"] == "ntlint.scan" and decision == "APPROVED":
            raise CommandError("NTLINT_UNAVAILABLE", 409)
        if if_match_ver is not None and int(a["record_version"]) != if_match_ver:
            raise CommandError("PRECONDITION_FAILED", 412)
        if a["decision_code"] != "PENDING":
            raise CommandError("NOT_PENDING", 409)
        if a["record_version"] != expected_record_version:
            raise CommandError("VERSION_CONFLICT", 409)
        if a["request_sha256"] != request_sha256:
            raise CommandError("REQUEST_HASH_MISMATCH", 409)
        if a["expired"]:
            c.execute(
                "UPDATE agent.approval_records SET decision_code='EXPIRED', record_version=record_version+1"
                " WHERE tenant_id=%s AND id=%s",
                (s.tenant_id, approval_id),
            )
            raise CommandError("EXPIRED", 409)
        if a["goal_revision"] != a["task_goal"]:
            raise CommandError("STALE_GOAL", 409)
        c.execute(
            "UPDATE agent.approval_records SET decision_code=%s, decided_by_json=%s, decided_at=now(),"
            " record_version=record_version+1 WHERE tenant_id=%s AND id=%s AND record_version=%s",
            (decision, Jsonb(s.actor), s.tenant_id, approval_id, expected_record_version),
        )
        ev = append_event(
            c,
            tenant_id=s.tenant_id,
            aggregate_type="approval",
            aggregate_id=approval_id,
            kind="approval.decided",
            payload={"decision": decision},
            actor=s.actor,
            owner_user_id=s.user_id,
            task_id=a["task_id"],
            run_id=a["run_id"],
        )
        enqueue_run_job(
            c,
            tenant_id=s.tenant_id,
            task_id=a["task_id"],
            run_id=a["run_id"],
            kind="run.resume",
            goal_revision=a["goal_revision"],
            dedupe_key=f"run:{a['run_id']}:approval:{approval_id}",
            event_id=ev,
        )
        resp = {"approvalId": approval_id, "decision": decision, "recordVersion": str(expected_record_version + 1)}
        _save_control_receipt(
            c,
            tenant_id=s.tenant_id,
            actor_user_id=s.user_id,
            command_kind=cmd_kind,
            target_id=approval_id,
            idempotency_key=idempotency_key,
            request_sha256=req_hash,
            expected_revision=expected_record_version,
            resulting_revision=expected_record_version + 1,
            response=resp,
        )
        return resp
