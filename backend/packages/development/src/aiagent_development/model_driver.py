"""Canonical ModelGateway + RuntimeWorker + AutonomousDevelopmentOrchestrator execution driver.

Security boundaries enforced here:
  - Trusted API / Runtime NEVER executes model-generated code (no subprocess).
  - Trusted API / Runtime NEVER writes model-specified paths to the trusted filesystem.
  - All candidate patch paths are validated via `safe_relative_path` and `validate_manifest_paths`
    (rejecting traversal, absolute paths, symlinks, `.git`, and nested collisions) before staging
    inside the isolated Git Provider / Cell boundary.
  - Reviewers inspect canonical diffs through an authorized `diff_reader` port (never raw git
    subprocess in Trusted Runtime) and fail closed on diff-fetch errors, empty diffs, or malformed
    model responses.
  - `production` profile is hard-off at every entry point.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_hex

if TYPE_CHECKING:
    from aiagent_core import control
    from aiagent_core.db import Database

    from .factory import ReviewerCheckSpec
    from .orchestrator import DevelopmentRunOutcome, ProposalRecord

from .contracts import (
    Cycle,
    EffectUnknown,
    ExecutionRequest,
    InvalidEvidence,
    InvalidPath,
    PatchArtifact,
    Phase,
    ProjectScope,
    ReviewFinding,
    ReviewVerdict,
    RunFence,
    ScopeDenied,
    StaleReference,
)
from .paths import safe_relative_path, validate_manifest_paths
from .ports import (
    GatewayAuthorizationPort,
    GitProviderPort,
    ReviewAttestationPort,
    SandboxExecutionPort,
)
from .workflow import DevelopmentWorkflow

_UNSAFE_SECURITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe_eval", re.compile(r"\beval\s*\(")),
    ("unsafe_exec", re.compile(r"\bexec\s*\(")),
    ("unsafe_shell_true", re.compile(r"shell\s*=\s*True")),
    ("unsafe_os_system", re.compile(r"\bos\.system\s*\(")),
)

_MODEL_CALL_PROPOSAL_ROLES: tuple[tuple[str, str], ...] = (
    ("architect", "Focus on clean modular interfaces, clear error handling, and minimal blast radius."),
    ("pragmatist", "Focus on small, testable, maintainable changes that fit the existing codebase."),
    ("security", "Focus on input validation, fail-closed boundaries, and zero unsafe dynamic execution."),
)

_REVIEW_ROLES: tuple[str, ...] = ("functional", "security", "ui-e2e")

PatchPreparer = Callable[[ProjectScope, RunFence, str, Mapping[str, str]], PatchArtifact]
DiffReader = Callable[[ProjectScope, str, str], str]


@dataclass(frozen=True, slots=True)
class DevelopmentExecutionBoundary:
    """Authorized Execution Cell + Isolated Git Provider boundary for a single claimed Run."""

    git_port: GitProviderPort
    sandbox_port: SandboxExecutionPort
    review_attestation: ReviewAttestationPort
    gateway_auth: GatewayAuthorizationPort
    patch_preparer: PatchPreparer
    diff_reader: DiffReader
    repo_root: Path
    required_tests: tuple[str, ...] = ("unit-tests",)
    build_argv: tuple[str, ...] = ("python3", "-m", "py_compile")
    test_argv: tuple[str, ...] = ("python3", "-m", "unittest", "discover", "-s", "tests")
    toolchain_digest: str | None = None
    cycle_store_db: Database | None = None


BoundaryFactory = Callable[["control.Claim", ProjectScope, dict[str, Any]], DevelopmentExecutionBoundary]


_CONSERVATIVE_MODEL_MAX_RATES_MICRO_USD_PER_1K: dict[str, tuple[int, int]] = {
    # Conservative (input_per_1k, output_per_1k) micro-USD ceiling by model prefix
    "gpt-4": (30_000, 60_000),
    "claude-3": (15_000, 75_000),
    "gemini-2": (5_000, 20_000),
    "gemini-1": (5_000, 15_000),
    "fake-gateway": (10, 10),
}


def conservative_max_call_cost_micro_usd(
    model: str,
    *,
    max_input_tokens: int = 4096,
    max_output_tokens: int = 1024,
) -> int:
    """Compute conservative upper-bound reservation from model contract & token limits (R11-02)."""
    low = (model or "").strip().lower()
    in_rate, out_rate = (10_000, 30_000)
    for prefix, rates in _CONSERVATIVE_MODEL_MAX_RATES_MICRO_USD_PER_1K.items():
        if low.startswith(prefix):
            in_rate, out_rate = rates
            break
    est = ((max(1, max_input_tokens) * in_rate) + (max(1, max_output_tokens) * out_rate)) // 1000
    return max(1, est)


class RootRunBudgetLedger:
    """Durable Unified CAMP-A/Wave 3 Root Run Budget Authority (R11-02).

    - Acquires canonical `pg_advisory_xact_lock(hashtext('run_budget:' || tenant_id || ':' || root_run_id))`
      shared with ModelGateway, SearchRouter, VisionAuthority, Connectors Quota, and Subagent Delegation.
    - Persists pre-call reservations and post-send UNKNOWN states durably in `agent.dev_budget_reservations`
      so concurrent workers, subagents, connectors, and worker restarts never lose reservations or overspend.
    - Never fabricates canonical spend from character length.
    """

    def __init__(
        self,
        *,
        db: Database | None,
        tenant_id: str,
        run_id: str,
        limit_micro_usd: int | None,
        default_reserve_micro_usd: int | None = None,
        model: str = "fake-gateway",
        max_input_tokens: int = 4096,
        max_output_tokens: int = 1024,
    ) -> None:
        self._db = db
        self._tenant_id = tenant_id
        self._run_id = run_id
        self._limit = limit_micro_usd
        self._model = model
        self._max_input_tokens = max_input_tokens
        self._max_output_tokens = max_output_tokens
        self._default_reserve = (
            max(1, int(default_reserve_micro_usd))
            if default_reserve_micro_usd is not None
            else conservative_max_call_cost_micro_usd(
                model,
                max_input_tokens=max_input_tokens,
                max_output_tokens=max_output_tokens,
            )
        )
        self._lock = threading.Lock()
        # Fallback in-memory tracking ONLY when db is None (unit tests without PostgreSQL)
        self._mem_reserved: dict[str, int] = {}
        self._mem_settled = 0
        self._mem_unknown = False
        self.calls_made = 0

    def _resolve_root_and_tree(self, conn: Any) -> tuple[str, list[str]]:
        root_id = self._run_id
        visited: set[str] = {root_id}
        for _ in range(16):
            prow = conn.execute(
                "SELECT parent_run_id::text AS parent_run_id FROM agent.subagent_delegations"
                " WHERE tenant_id = %s::uuid AND child_run_id = %s::uuid LIMIT 1",
                (self._tenant_id, root_id),
            ).fetchone()
            if prow is None or not prow.get("parent_run_id"):
                break
            pid = str(prow["parent_run_id"])
            if pid in visited:
                break
            visited.add(pid)
            root_id = pid

        tree_ids: list[str] = [root_id]
        frontier: list[str] = [root_id]
        seen: set[str] = {root_id}
        for _ in range(16):
            if not frontier:
                break
            nxt: list[str] = []
            for pid in frontier:
                crows = conn.execute(
                    "SELECT child_run_id::text AS child_run_id FROM agent.subagent_delegations"
                    " WHERE tenant_id = %s::uuid AND parent_run_id = %s::uuid",
                    (self._tenant_id, pid),
                ).fetchall()
                for cr in crows:
                    cid = str(cr.get("child_run_id") or "")
                    if cid and cid not in seen:
                        seen.add(cid)
                        tree_ids.append(cid)
                        nxt.append(cid)
            frontier = nxt
        return root_id, tree_ids

    def _locked_db_state(self, conn: Any) -> tuple[str, int | None, int, bool]:
        """Under canonical run_budget advisory lock, return `(root_run_id, eff_cap, committed_micro_usd, has_unknown)`."""
        root_id, tree_ids = self._resolve_root_and_tree(conn)
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtext('run_budget:' || %s || ':' || %s))",
            (self._tenant_id, root_id),
        )
        rrow = conn.execute(
            "SELECT r.max_cost_micro_usd,"
            "       tgs.budget_micro_usd AS spec_budget_micro_usd"
            "  FROM agent.runs r"
            "  LEFT JOIN LATERAL ("
            "    SELECT budget_micro_usd FROM agent.task_goal_specs s"
            "     WHERE s.tenant_id = r.tenant_id AND s.task_id = r.task_id"
            "     ORDER BY s.goal_revision DESC LIMIT 1"
            "  ) tgs ON TRUE"
            " WHERE r.tenant_id = %s::uuid AND r.id = %s::uuid",
            (self._tenant_id, root_id),
        ).fetchone()
        caps: list[int] = []
        if self._limit is not None:
            caps.append(self._limit)
        if rrow is not None:
            for col in ("max_cost_micro_usd", "spec_budget_micro_usd"):
                val = rrow.get(col)
                if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                    caps.append(val)
        eff_cap = min(caps) if caps else None

        gw_spent = 0
        has_unknown = False
        for rid in tree_ids:
            srow = conn.execute(
                "SELECT settlement_status, spend_micro_usd  FROM agent.run_cost_settlement_summary(%s::uuid, %s::uuid)",
                (self._tenant_id, rid),
            ).fetchone()
            if srow is not None:
                if str(srow.get("settlement_status") or "").upper() in ("UNKNOWN", "PENDING"):
                    has_unknown = True
                raw_sp = srow.get("spend_micro_usd")
                if isinstance(raw_sp, int) and not isinstance(raw_sp, bool) and raw_sp > 0:
                    gw_spent += raw_sp

        res_row = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status = 'RESERVED' THEN reserved_micro_usd ELSE 0 END), 0)::bigint AS active_reserved,
                COALESCE(SUM(CASE WHEN status = 'SETTLED' THEN COALESCE(settled_micro_usd, 0) ELSE 0 END), 0)::bigint AS dev_settled,
                BOOL_OR(status = 'UNKNOWN') AS has_unknown_res
            FROM agent.dev_budget_reservations
            WHERE tenant_id = %s::uuid AND root_run_id = %s::uuid
            """,
            (self._tenant_id, root_id),
        ).fetchone()
        active_reserved = int(res_row["active_reserved"] or 0) if res_row is not None else 0
        dev_settled = int(res_row["dev_settled"] or 0) if res_row is not None else 0
        if res_row is not None and bool(res_row.get("has_unknown_res")):
            has_unknown = True

        # W4-I02 / E-FINAL-02: Include unified Root Budget state across ModelGateway & ConnectorQuota.
        conn_reserved = 0
        conn_settled = 0
        unified_cost_settled = 0
        fn_ok = conn.execute(
            "SELECT to_regprocedure('agent.unified_root_budget_state(uuid,uuid)') IS NOT NULL AS ok"
        ).fetchone()
        if fn_ok is not None and bool(fn_ok.get("ok")):
            urow = conn.execute(
                "SELECT dev_reserved_micro_usd, dev_settled_micro_usd, dev_unknown_count,"
                "       connector_reserved_micro_usd, connector_settled_micro_usd, connector_unknown_count,"
                "       model_active_attempts, model_unknown_count, cost_usage_settled_micro_usd"
                "  FROM agent.unified_root_budget_state(%s::uuid, %s::uuid)",
                (self._tenant_id, root_id),
            ).fetchone()
            if urow is not None:
                conn_reserved = int(urow.get("connector_reserved_micro_usd") or 0)
                conn_settled = int(urow.get("connector_settled_micro_usd") or 0)
                unified_cost_settled = int(urow.get("cost_usage_settled_micro_usd") or 0)
                if (
                    int(urow.get("dev_unknown_count") or 0) > 0
                    or int(urow.get("connector_unknown_count") or 0) > 0
                    or int(urow.get("model_unknown_count") or 0) > 0
                ):
                    has_unknown = True

        settled_total = max(gw_spent, unified_cost_settled, dev_settled) + conn_settled
        committed = settled_total + active_reserved + conn_reserved
        return (root_id, eff_cap, committed, has_unknown)

    def current_spent(self) -> int:
        if self._db is None:
            with self._lock:
                return self._mem_settled + sum(self._mem_reserved.values())
        try:
            with self._db.tx(tenant=self._tenant_id) as conn:
                _root_id, _cap, committed, _unk = self._locked_db_state(conn)
                return committed
        except Exception as exc:
            raise EffectUnknown("ROOT_RUN_BUDGET_LOOKUP_FAILED") from exc

    def reserve(
        self,
        estimated_micro_usd: int | None = None,
        *,
        stage: str = "model",
        model: str | None = None,
    ) -> str:
        eff_model = model or self._model
        req = (
            conservative_max_call_cost_micro_usd(
                eff_model,
                max_input_tokens=self._max_input_tokens,
                max_output_tokens=self._max_output_tokens,
            )
            if estimated_micro_usd is None
            else max(0, int(estimated_micro_usd))
        )
        res_id = f"bres-{uuid7()}"
        if self._db is None:
            with self._lock:
                if self._mem_unknown:
                    raise EffectUnknown("ROOT_RUN_BUDGET_SETTLEMENT_UNKNOWN")
                committed = self._mem_settled + sum(self._mem_reserved.values())
                if self._limit is not None and committed + req > self._limit:
                    raise ScopeDenied("RUN_BUDGET_EXCEEDED")
                self._mem_reserved[res_id] = req
                return res_id

        if self._mem_unknown:
            raise EffectUnknown("ROOT_RUN_BUDGET_SETTLEMENT_UNKNOWN")
        try:
            with self._db.tx(tenant=self._tenant_id) as conn:
                root_id, eff_cap, committed, has_unknown = self._locked_db_state(conn)
                if has_unknown:
                    raise EffectUnknown("ROOT_RUN_BUDGET_SETTLEMENT_UNKNOWN")
                if eff_cap is not None and committed + req > eff_cap:
                    raise ScopeDenied("RUN_BUDGET_EXCEEDED")
                conn.execute(
                    """
                    INSERT INTO agent.dev_budget_reservations (
                        reservation_id, tenant_id, root_run_id, run_id,
                        stage, model, reserved_micro_usd, status
                    ) VALUES (%s, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, 'RESERVED')
                    """,
                    (res_id, self._tenant_id, root_id, self._run_id, stage[:64], eff_model[:128], req),
                )
                return res_id
        except (ScopeDenied, EffectUnknown):
            raise
        except Exception as exc:
            raise EffectUnknown("ROOT_RUN_BUDGET_RESERVE_FAILED") from exc

    def mark_unknown(self, reservation_id: str) -> None:
        if self._db is None:
            with self._lock:
                self._mem_unknown = True
            return
        try:
            with self._db.tx(tenant=self._tenant_id) as conn:
                root_id = self._run_id or reservation_id
                if self._run_id:
                    cur_rid = self._run_id
                    seen_rids = {cur_rid}
                    for _ in range(16):
                        prow = conn.execute(
                            "SELECT parent_run_id FROM agent.subagent_delegations"
                            " WHERE tenant_id = %s::uuid AND child_run_id = %s::uuid LIMIT 1",
                            (self._tenant_id, cur_rid),
                        ).fetchone()
                        if prow is None or not prow.get("parent_run_id"):
                            break
                        prid = str(prow["parent_run_id"])
                        if prid in seen_rids:
                            break
                        seen_rids.add(prid)
                        cur_rid = prid
                    root_id = cur_rid
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext('run_budget:' || %s || ':' || %s))",
                    (self._tenant_id, root_id),
                )
                conn.execute(
                    """
                    UPDATE agent.dev_budget_reservations
                    SET status = 'UNKNOWN', updated_at = now()
                    WHERE tenant_id = %s::uuid AND reservation_id = %s
                    """,
                    (self._tenant_id, reservation_id),
                )
        except Exception:  # noqa: BLE001 - fail-closed in-process fallback when DB write fails
            self._mem_unknown = True

    def release(self, reservation_id: str) -> None:
        if self._db is None:
            with self._lock:
                self._mem_reserved.pop(reservation_id, None)
            return
        try:
            with self._db.tx(tenant=self._tenant_id) as conn:
                conn.execute(
                    """
                    UPDATE agent.dev_budget_reservations
                    SET status = 'RELEASED', updated_at = now()
                    WHERE tenant_id = %s::uuid AND reservation_id = %s AND status = 'RESERVED'
                    """,
                    (self._tenant_id, reservation_id),
                )
        except Exception:  # noqa: BLE001, S110 - best-effort release on pre-send failure
            pass

    def settle(self, reservation_id: str, gateway_result: Mapping[str, Any]) -> int:
        raw_usage = gateway_result.get("usage")
        usage: Mapping[str, Any] = raw_usage if isinstance(raw_usage, Mapping) else {}
        if bool(gateway_result.get("costUnknown")) or str(usage.get("settlementStatus") or "").upper() == "UNKNOWN":
            self.mark_unknown(reservation_id)
            raise EffectUnknown("MODEL_COST_UNKNOWN")

        raw_cost = gateway_result.get(
            "costMicroUsd",
            usage.get("costMicroUsd", usage.get("cost_micro_usd", usage.get("estimatedCostMicroUsd"))),
        )
        if raw_cost is not None:
            if isinstance(raw_cost, bool) or not isinstance(raw_cost, int) or raw_cost < 0:
                self.mark_unknown(reservation_id)
                raise EffectUnknown("MODEL_COST_INVALID")
            actual_cost = raw_cost
        else:
            # Never fabricate canonical spend from character length; rely on DB settlement.
            actual_cost = 0

        if self._db is None:
            with self._lock:
                self._mem_reserved.pop(reservation_id, None)
                self._mem_settled += actual_cost
                self.calls_made += 1
                total = self._mem_settled + sum(self._mem_reserved.values())
                if self._limit is not None and total > self._limit:
                    raise ScopeDenied("RUN_BUDGET_EXCEEDED")
                return actual_cost

        try:
            with self._db.tx(tenant=self._tenant_id) as conn:
                root_id, _eff_cap0, _c0, _u0 = self._locked_db_state(conn)
                conn.execute(
                    """
                    UPDATE agent.dev_budget_reservations
                    SET status = 'SETTLED', settled_micro_usd = %s, updated_at = now()
                    WHERE tenant_id = %s::uuid AND reservation_id = %s AND root_run_id = %s::uuid
                    """,
                    (actual_cost, self._tenant_id, reservation_id, root_id),
                )
                _r2, eff_cap, total, has_unknown = self._locked_db_state(conn)
                self.calls_made += 1
                if has_unknown:
                    raise EffectUnknown("ROOT_RUN_BUDGET_SETTLEMENT_UNKNOWN")
                if eff_cap is not None and total > eff_cap:
                    raise ScopeDenied("RUN_BUDGET_EXCEEDED")
                return actual_cost
        except (ScopeDenied, EffectUnknown):
            raise
        except Exception as exc:
            raise EffectUnknown("ROOT_RUN_BUDGET_SETTLE_FAILED") from exc


def _invoke_model_gateway_sync(  # noqa: PLR0912, PLR0915
    model_gateway: Any,
    claim: control.Claim,
    *,
    model: str,
    system: str,
    user_prompt: str,
    stream: str = "main",
    cost_ledger: RootRunBudgetLedger | dict[str, int] | None = None,
) -> str:
    """Invoke ModelGateway via authenticated RPC (`model.complete` stream) or in-process `complete`."""
    res_id: str | None = None
    if isinstance(cost_ledger, RootRunBudgetLedger):
        # Reserve a 0-micro-USD durable UNKNOWN-fencing row; ModelGateway atomically enforces est_cost
        # against unified_root_budget_state so the same in-flight call is never double-counted.
        res_id = cost_ledger.reserve(estimated_micro_usd=0, stage=f"model_gw:{stream}", model=model)
    elif isinstance(cost_ledger, dict):
        limit = cost_ledger.get("limit")
        if limit is not None and cost_ledger.get("spent", 0) >= limit:
            raise ScopeDenied("RUN_BUDGET_EXCEEDED")

    wire_payload: dict[str, Any] = {
        "claim": claim.to_wire(),
        "stream": stream,
        "system": system,
        "model": model,
        "messages": [{"kind": "user", "content": user_prompt}],
        "tools": [],
        "streamDeltas": False,
    }

    async def _call() -> dict[str, Any]:
        if hasattr(model_gateway, "stream"):
            final_result: dict[str, Any] | None = None
            async for kind, data in model_gateway.stream("model.complete", wire_payload):
                if kind == "result" and isinstance(data, dict):
                    final_result = data
            if final_result is None:
                raise RuntimeError("MODEL_GATEWAY_EMPTY_STREAM")
            return dict(final_result)
        if hasattr(model_gateway, "complete"):
            from aiagent_gateways.model_gateway import SealedModelRequest  # noqa: PLC0415

            req = SealedModelRequest.from_wire(wire_payload)
            res = model_gateway.complete(req)
            if asyncio.iscoroutine(res):
                return dict(await res)
            return dict(res)
        raise RuntimeError("MODEL_GATEWAY_UNWIRED")

    try:
        result = asyncio.run(_call())
    except Exception as exc:
        err_code = str(getattr(exc, "code", "") or "").upper()
        is_pre_send_reject = (
            err_code
            in (
                "BAD_REQUEST",
                "UNAUTHORIZED",
                "FORBIDDEN",
                "MODEL_NOT_ALLOWED",
                "BUDGET_EXCEEDED",
                "QUOTA_EXCEEDED",
                "RATE_LIMITED",
                "SCOPE_DENIED",
                "RUN_NOT_CURRENT",
            )
            or str(exc) == "MODEL_GATEWAY_UNWIRED"
        )
        is_unknown = (
            isinstance(exc, (TimeoutError, ConnectionError, OSError))
            or str(exc) == "MODEL_GATEWAY_EMPTY_STREAM"
            or err_code in ("MODEL_OUTCOME_UNKNOWN", "PROVIDER_OUTCOME_UNKNOWN", "PROVIDER_INCOMPLETE_STREAM")
            or not is_pre_send_reject
        )
        if is_unknown:
            if isinstance(cost_ledger, RootRunBudgetLedger) and res_id is not None:
                cost_ledger.mark_unknown(res_id)
            raise EffectUnknown(err_code or "MODEL_OUTCOME_UNKNOWN") from exc
        if isinstance(cost_ledger, RootRunBudgetLedger) and res_id is not None:
            cost_ledger.release(res_id)
        raise

    msg = result.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("content"), str):
        out_text = str(msg["content"])
    elif isinstance(result.get("text"), str):
        out_text = str(result["text"])
    elif isinstance(result.get("content"), str):
        out_text = str(result["content"])
    else:
        out_text = json.dumps(result, ensure_ascii=False)

    if isinstance(cost_ledger, RootRunBudgetLedger) and res_id is not None:
        cost_ledger.settle(res_id, result)
    elif isinstance(cost_ledger, dict):
        raw_usage = result.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        if bool(result.get("costUnknown")) or str(usage.get("settlementStatus") or "").upper() == "UNKNOWN":
            raise EffectUnknown("MODEL_COST_UNKNOWN")
        raw_cost = result.get("costMicroUsd", usage.get("cost_micro_usd", usage.get("estimatedCostMicroUsd")))
        if isinstance(raw_cost, int) and not isinstance(raw_cost, bool) and raw_cost >= 0:
            cost_ledger["spent"] = cost_ledger.get("spent", 0) + raw_cost
        limit = cost_ledger.get("limit")
        if limit is not None and cost_ledger.get("spent", 0) > limit:
            raise ScopeDenied("RUN_BUDGET_EXCEEDED")
    return out_text


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Strict JSON object extraction from a model response."""
    stripped = raw.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped).strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _added_lines_from_diff(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, approx_line_no, line_text) for added lines in a unified diff."""
    out: list[tuple[str, int, str]] = []
    cur_file = ""
    cur_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 1
        elif raw.startswith("+") and not raw.startswith("+++"):
            out.append((cur_file, cur_line, raw[1:]))
            cur_line += 1
        elif not raw.startswith("-"):
            cur_line += 1
    return out


def generate_proposals_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    repository: str,
    branch: str,
    cost_ledger: RootRunBudgetLedger | dict[str, int] | None = None,
) -> tuple[ProposalRecord, ProposalRecord, ProposalRecord]:
    """Generate 3 independent development proposals through ModelGateway."""
    from .orchestrator import ProposalRecord  # noqa: PLC0415

    records: list[ProposalRecord] = []
    for idx, (role, guidance) in enumerate(_MODEL_CALL_PROPOSAL_ROLES, start=1):
        raw = _invoke_model_gateway_sync(
            model_gateway,
            claim,
            model=model,
            system=f"You are an independent {role} proposer. {guidance} Return JSON with summary, approach, risks.",
            user_prompt=json.dumps(
                {"stage": "proposal", "role": role, "repository": repository, "branch": branch, "goal": goal},
                ensure_ascii=False,
            ),
            cost_ledger=cost_ledger,
        )
        obj = _extract_json_object(raw)
        if obj is None:
            raise ValueError(f"PROPOSAL_MALFORMED_JSON:{role}")
        summary = str(obj.get("summary") or "").strip()
        approach = str(obj.get("approach") or "").strip()
        if not summary or not approach:
            raise ValueError(f"PROPOSAL_INCOMPLETE:{role}")
        raw_risks = obj.get("risks")
        risks = (
            tuple(str(r) for r in raw_risks if str(r).strip()) if isinstance(raw_risks, list) else ("review_required",)
        )
        records.append(
            ProposalRecord(
                proposal_id=f"proposal-{idx}-{role}",
                author_role=role,
                summary=summary[:240],
                approach=approach[:512],
                risks=risks or ("review_required",),
            )
        )
    return (records[0], records[1], records[2])


def generate_patch_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    repo_root: Path,
    cycle: Cycle,
    is_repair: bool,
    patch_preparer: PatchPreparer,
    cost_ledger: RootRunBudgetLedger | dict[str, int] | None = None,
) -> PatchArtifact:
    """Invoke ModelGateway as Builder/Repairer and stage the patch ONLY through `patch_preparer`.

    Never writes model-specified paths directly to the Trusted filesystem.
    """
    open_findings: list[dict[str, Any]] = []
    if is_repair and cycle.commit is not None:
        for rev in cycle.reviews:
            if rev.target_sha != cycle.commit.commit_sha:
                continue
            for f in rev.findings:
                if f.severity in ("P0", "P1") and f.status in ("OPEN", "UNVERIFIED"):
                    open_findings.append(
                        {
                            "role": rev.reviewer_role,
                            "finding_id": f.finding_id,
                            "severity": f.severity,
                            "status": f.status,
                        }
                    )

    payload = {
        "stage": "repair" if is_repair else "build",
        "round": cycle.round_number,
        "goal": goal,
        "openFindings": open_findings,
    }
    raw = _invoke_model_gateway_sync(
        model_gateway,
        claim,
        model=model,
        system=(
            "You are the Builder in an isolated development workflow. "
            'Return JSON: {"files": {"relative/path.py": "file content"}, "summary": "..."}.'
        ),
        user_prompt=json.dumps(payload, ensure_ascii=False),
        cost_ledger=cost_ledger,
    )
    obj = _extract_json_object(raw)
    if obj is None or not isinstance(obj.get("files"), dict) or not obj["files"]:
        raise ValueError("BUILDER_PATCH_EMPTY_OR_INVALID_JSON")

    validated_files: dict[str, str] = {}
    candidate_paths: list[str] = []
    for raw_path, content in sorted(obj["files"].items()):
        if not isinstance(raw_path, str) or not isinstance(content, str):
            raise InvalidPath("patch file path and content must be strings")
        # Fail closed on traversal, absolute paths, backslashes, NUL/control chars, or `.git` segments.
        clean_path = safe_relative_path(raw_path)
        candidate_paths.append(clean_path)
        validated_files[clean_path] = content

    # Preflight manifest check against repo_root (rejects symlinks, nested file/dir collisions, etc.).
    validate_manifest_paths(repo_root, tuple(candidate_paths))

    parent_sha = cycle.commit.commit_sha if cycle.commit is not None else cycle.scope.base_sha
    return patch_preparer(cycle.scope, cycle.run, parent_sha, validated_files)


def invoke_expert_advisor_via_model_gateway(
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    goal: str,
    domain: str = "software_engineering",
    consent_granted: bool = False,
    cost_ledger: RootRunBudgetLedger | dict[str, int] | None = None,
) -> Any:
    """Optional bounded Expert Advisor route under root budget & explicit consent (0 LLM calls when disabled)."""
    from .orchestrator import ExpertAdvisorAdvice  # noqa: PLC0415

    if not consent_granted:
        raise ScopeDenied("EXPERT_ADVISOR_CONSENT_REQUIRED")
    raw = _invoke_model_gateway_sync(
        model_gateway,
        claim,
        model=model,
        system=(
            "You are a bounded Expert Advisor. Provide concise architectural/risk advice only. "
            'Return JSON: {"recommendations": ["..."], "warnings": ["..."]}.'
        ),
        user_prompt=json.dumps({"stage": "expert_advisor", "domain": domain, "goal": goal}, ensure_ascii=False),
        cost_ledger=cost_ledger,
    )
    obj = _extract_json_object(raw) or {}
    recs = tuple(str(x).strip() for x in (obj.get("recommendations") or []) if str(x).strip())
    warns = tuple(str(x).strip() for x in (obj.get("warnings") or []) if str(x).strip())
    return ExpertAdvisorAdvice(
        advisor_id=f"expert-{claim.task_id[:12]}",
        domain=domain,
        recommendations=recs or ("Verify edge cases and preserve mandatory quality gates.",),
        warnings=warns,
        grants_authority=False,
    )


@dataclass(frozen=True, slots=True)
class ReviewCoverageManifest:
    """Auditable coverage proof that an independent reviewer inspected the full diff for `reviewed_sha`."""

    reviewer_role: str
    reviewed_sha: str
    total_bytes: int
    covered_bytes: int
    chunk_count: int
    chunk_digests: tuple[str, ...]
    complete: bool
    manifest_sha256: str


def _chunk_diff_bounded(diff_text: str, *, chunk_size: int = 7500, max_chunks: int = 24) -> tuple[list[str], bool]:
    """Split `diff_text` into bounded review chunks. Returns `(chunks, complete)`."""
    if not diff_text:
        return ([], False)
    chunks: list[str] = []
    pos = 0
    total = len(diff_text)
    while pos < total and len(chunks) < max_chunks:
        end = min(total, pos + chunk_size)
        if end < total:
            nl = diff_text.rfind("\n", pos, end)
            if nl > pos + (chunk_size // 2):
                end = nl + 1
        chunks.append(diff_text[pos:end])
        pos = end
    return (chunks, pos >= total)


def build_model_gateway_reviewers(  # noqa: PLR0915
    *,
    model_gateway: Any,
    claim: control.Claim,
    model: str,
    diff_reader: DiffReader,
    required_tests: Sequence[str],
    review_preferences: Sequence[str] = (),
    cost_ledger: RootRunBudgetLedger | dict[str, int] | None = None,
    coverage_sink: list[ReviewCoverageManifest] | None = None,
    chunk_size: int = 7500,
    max_chunks: int = 24,
) -> tuple[ReviewerCheckSpec, ...]:
    """Build 3 independent Reviewers backed by ModelGateway + authorized diff_reader + test evidence.

    Fail-closed guarantees:
      - Missing commit, diff_reader error, or empty diff -> P0 OPEN finding (`passed=False`).
      - Malformed or non-JSON model response (or missing `findings` list) -> P1 OPEN finding (`passed=False`).
      - Missing/failed/timed-out/truncated required tests -> P1 OPEN finding (`passed=False`).
      - Unsafe dynamic execution patterns in added diff lines -> P1 OPEN finding (`passed=False`).
    """
    from .factory import ReviewerCheckSpec  # noqa: PLC0415

    specs: list[ReviewerCheckSpec] = []
    req_set = set(required_tests)

    for role in _REVIEW_ROLES:
        reviewer_task_id = f"rev-{role}-{claim.task_id[:12]}"

        def _make_evaluator(  # noqa: PLR0915
            rev_role: str, rev_tid: str
        ) -> tuple[Callable[[Cycle], ReviewVerdict], Callable[[Cycle, Any], ReviewVerdict]]:
            def _evaluate_impl(cycle: Cycle, ntlint_report: Any = None) -> ReviewVerdict:  # noqa: PLR0912, PLR0915
                commit_sha = cycle.commit.commit_sha if cycle.commit is not None else cycle.scope.base_sha
                if cycle.commit is None:
                    return ReviewVerdict(
                        reviewer_task_id=rev_tid,
                        reviewer_role=rev_role,
                        target_sha=commit_sha,
                        passed=False,
                        evidence_ref=f"review:{rev_role}:no-commit",
                        findings=(
                            ReviewFinding(
                                finding_id=f"{rev_role}-no-commit",
                                severity="P0",
                                status="OPEN",
                            ),
                        ),
                    )
                try:
                    diff_text = diff_reader(cycle.scope, cycle.commit.parent_sha, commit_sha)
                except Exception:  # noqa: BLE001
                    diff_text = ""
                if not isinstance(diff_text, str) or not diff_text.strip():
                    return ReviewVerdict(
                        reviewer_task_id=rev_tid,
                        reviewer_role=rev_role,
                        target_sha=commit_sha,
                        passed=False,
                        evidence_ref=f"review:{rev_role}:diff-unavailable",
                        findings=(
                            ReviewFinding(
                                finding_id=f"{rev_role}-diff-unavailable-{commit_sha[:8]}",
                                severity="P0",
                                status="OPEN",
                            ),
                        ),
                    )

                tests_for_sha = [t for t in cycle.tests if t.source_commit_sha == commit_sha]
                findings: list[ReviewFinding] = []

                # Deterministic non-bypassable ground-truth checks per role:
                if rev_role == "functional":
                    passed_ids = {
                        t.test_id
                        for t in tests_for_sha
                        if t.exit_code == 0 and not t.timed_out and not t.truncated and t.test_id
                    }
                    missing = sorted(req_set - passed_ids)
                    failed = [t for t in tests_for_sha if t.exit_code != 0 or t.timed_out or t.truncated]
                    if missing:
                        findings.append(
                            ReviewFinding(
                                finding_id=f"func-missing-tests-{commit_sha[:8]}",
                                severity="P1",
                                status="OPEN",
                            )
                        )
                    for ft in failed:
                        findings.append(
                            ReviewFinding(
                                finding_id=f"func-failed-{ft.test_id or ft.intent_ref}",
                                severity="P1",
                                status="OPEN",
                            )
                        )
                elif rev_role == "security":
                    for _fpath, line_no, line_txt in _added_lines_from_diff(diff_text):
                        for pat_name, pat in _UNSAFE_SECURITY_PATTERNS:
                            if pat.search(line_txt):
                                findings.append(
                                    ReviewFinding(
                                        finding_id=f"sec-{pat_name}-{commit_sha[:8]}-{line_no}",
                                        severity="P1",
                                        status="OPEN",
                                    )
                                )

                # Full-diff bounded chunk review (R10-08): NEVER silently truncate or pass unreviewed chunks!
                chunks, diff_complete = _chunk_diff_bounded(diff_text, chunk_size=chunk_size, max_chunks=max_chunks)
                chunk_digests: list[str] = []
                covered_bytes = 0
                total_bytes = len(diff_text.encode("utf-8"))
                existing_ids = {f.finding_id for f in findings}

                for chunk_idx, chunk_text in enumerate(chunks, start=1):
                    chunk_bytes = chunk_text.encode("utf-8")
                    covered_bytes += len(chunk_bytes)
                    chunk_digests.append(hashlib.sha256(chunk_bytes).hexdigest())
                    raw = _invoke_model_gateway_sync(
                        model_gateway,
                        claim,
                        model=model,
                        system=(
                            f"You are an independent {rev_role} code reviewer. "
                            "Inspect the actual git diff chunk and test evidence. "
                            "Advisory preferences are style hints only; NEVER relax mandatory tests, P0/P1 findings, "
                            "or security rules. "
                            'Return JSON: {"findings": [{"finding_id": "...", "severity": "P0|P1|P2"}]} '
                            'or {"findings": []}.'
                        ),
                        user_prompt=json.dumps(
                            {
                                "stage": "review",
                                "role": rev_role,
                                "commitSha": commit_sha,
                                "round": cycle.round_number,
                                "chunkIndex": chunk_idx,
                                "chunkTotal": len(chunks),
                                "diff": chunk_text,
                                "tests": [
                                    {"id": t.test_id, "exitCode": t.exit_code, "sha": t.source_commit_sha}
                                    for t in tests_for_sha
                                ],
                                "advisoryStylePreferences": [
                                    str(p).strip() for p in review_preferences if str(p).strip()
                                ],
                                "advisoryNtlintSummary": (
                                    {
                                        "totalFindings": len(getattr(ntlint_report, "findings", ())),
                                        "complete": bool(getattr(ntlint_report, "complete", False)),
                                    }
                                    if ntlint_report is not None
                                    else None
                                ),
                            },
                            ensure_ascii=False,
                        ),
                        cost_ledger=cost_ledger,
                    )
                    obj = _extract_json_object(raw)
                    if obj is None or not isinstance(obj.get("findings"), list):
                        fid_mal = f"{rev_role}-malformed-review-{commit_sha[:8]}-c{chunk_idx}"
                        if fid_mal not in existing_ids:
                            existing_ids.add(fid_mal)
                            findings.append(ReviewFinding(finding_id=fid_mal, severity="P1", status="OPEN"))
                        continue
                    for idx, item in enumerate(obj["findings"]):
                        if not isinstance(item, dict):
                            fid_m = f"{rev_role}-malformed-finding-{commit_sha[:8]}-c{chunk_idx}-{idx}"
                            if fid_m not in existing_ids:
                                existing_ids.add(fid_m)
                                findings.append(ReviewFinding(finding_id=fid_m, severity="P1", status="OPEN"))
                            continue
                        sev = str(item.get("severity") or "P2").upper()
                        if sev not in ("P0", "P1", "P2", "P3"):
                            sev = "P2"
                        fid = str(item.get("finding_id") or f"{rev_role}-mgw-{commit_sha[:8]}-c{chunk_idx}-{idx}")
                        if fid in existing_ids:
                            continue
                        existing_ids.add(fid)
                        findings.append(ReviewFinding(finding_id=fid, severity=sev, status="OPEN"))

                if not diff_complete or covered_bytes != total_bytes:
                    fid_inc = f"{rev_role}-diff-incomplete-coverage-{commit_sha[:8]}"
                    if fid_inc not in existing_ids:
                        existing_ids.add(fid_inc)
                        findings.append(ReviewFinding(finding_id=fid_inc, severity="P1", status="OPEN"))

                manifest_sha = sha256_hex(
                    {
                        "role": rev_role,
                        "reviewedSha": commit_sha,
                        "totalBytes": total_bytes,
                        "coveredBytes": covered_bytes,
                        "chunkCount": len(chunks),
                        "chunkDigests": chunk_digests,
                        "complete": diff_complete and covered_bytes == total_bytes,
                    }
                )
                cov_manifest = ReviewCoverageManifest(
                    reviewer_role=rev_role,
                    reviewed_sha=commit_sha,
                    total_bytes=total_bytes,
                    covered_bytes=covered_bytes,
                    chunk_count=len(chunks),
                    chunk_digests=tuple(chunk_digests),
                    complete=bool(diff_complete and covered_bytes == total_bytes),
                    manifest_sha256=manifest_sha,
                )
                if coverage_sink is not None:
                    coverage_sink.append(cov_manifest)

                has_blocking = any(f.severity in ("P0", "P1") and f.status in ("OPEN", "UNVERIFIED") for f in findings)
                return ReviewVerdict(
                    reviewer_task_id=rev_tid,
                    reviewer_role=rev_role,
                    target_sha=commit_sha,
                    passed=not has_blocking,
                    evidence_ref=f"review:{rev_role}:{commit_sha[:12]}:r{cycle.round_number}:cov:{manifest_sha[:12]}",
                    findings=tuple(findings),
                )

            def _evaluate(cycle: Cycle) -> ReviewVerdict:
                return _evaluate_impl(cycle, None)

            def _evaluate_with_ntlint(cycle: Cycle, report: Any) -> ReviewVerdict:
                return _evaluate_impl(cycle, report)

            return _evaluate, _evaluate_with_ntlint

        ev_fn, ev_ntlint_fn = _make_evaluator(role, reviewer_task_id)
        specs.append(
            ReviewerCheckSpec(
                role=role,
                reviewer_task_id=reviewer_task_id,
                evaluator=ev_fn,
                evaluator_with_ntlint=ev_ntlint_fn,
            )
        )
    return tuple(specs)


def _run_stop_requested(db: Database, claim: control.Claim, cycle_id: str) -> bool:
    """Check canonical Run cancel/pause flags and dev_cycles BLOCKED state."""
    from aiagent_core import control  # noqa: PLC0415

    with db.tx(tenant=claim.tenant_id) as c:
        run_row = c.execute(
            "SELECT cancel_requested, pause_requested, status_code FROM agent.runs WHERE tenant_id=%s AND id=%s",
            (claim.tenant_id, claim.run_id),
        ).fetchone()
        if run_row is None:
            return True
        if (
            bool(run_row["cancel_requested"])
            or bool(run_row["pause_requested"])
            or str(run_row["status_code"]) in control.TERMINAL
        ):
            return True
        cyc_row = c.execute(
            "SELECT phase FROM agent.dev_cycles WHERE tenant_id=%s AND id=%s",
            (claim.tenant_id, cycle_id),
        ).fetchone()
        if cyc_row is not None and str(cyc_row["phase"]) == str(Phase.BLOCKED):
            return True
    return False


class DevelopmentCycleRunner:
    """RuntimeWorker-owned executor for `profile_code='development'` queued cycles.

    Runs inside `RuntimeWorker.handle(job)` -> `DeepAgentsRuntime.run_segment(claim, 'development')`,
    reusing Runtime's single-owner Claim, lease, heartbeat, ResourceGovernor, cancel/pause, and
    settlement pipeline without duplicating Run execution or exposing Runtime/Owner DB credentials
    to the API process.
    """

    def __init__(
        self,
        db: Database,
        gateways: Any,
        *,
        model: str = "fake-gateway",
        governor: Any | None = None,
        boundary_factory: BoundaryFactory | None = None,
    ) -> None:
        self._db = db
        self._gateways = gateways
        self._model = model
        self._governor = governor
        self._boundary_factory = boundary_factory
        self.last_outcome: Any = None

    def _execute_sync(self, claim: control.Claim, dev_cycle: dict[str, Any]) -> DevelopmentRunOutcome:  # noqa: PLR0912, PLR0915
        from aiagent_core import config  # noqa: PLC0415

        from .orchestrator import AutonomousDevelopmentOrchestrator, DevelopmentRunConfig  # noqa: PLC0415
        from .pg_store import PostgresCycleStore, PostgresRunAuthority, PostgresWorkspacePort  # noqa: PLC0415

        if not config.development_production_allowed():
            raise ScopeDenied("PRODUCTION_DEVELOPMENT_DISABLED")
        if self._boundary_factory is None:
            raise ScopeDenied("DEVELOPMENT_EXECUTION_BOUNDARY_UNAVAILABLE")

        cycle_id = str(dev_cycle["id"])
        cycle_json = dict(dev_cycle.get("cycle_json") or {})
        dispatch = dict(cycle_json.get("dispatch") or {})
        raw_scope = dict(cycle_json.get("scope") or {})

        project_id = str(dev_cycle["project_id"])
        workspace_id = str(dev_cycle["workspace_id"])
        repository = str(raw_scope.get("repository") or dispatch.get("repository") or "")
        branch = str(raw_scope.get("branch") or dispatch.get("branch") or "feat/autonomous")
        goal = str(dispatch.get("goal") or "").strip()
        model = str(dispatch.get("model") or self._model).strip() or self._model
        max_repairs = int(dispatch.get("max_repairs", 2))
        max_cost_micro_usd = int(dispatch.get("max_cost_micro_usd", 500_000))
        deadline_seconds = int(dispatch.get("deadline_seconds", 900))
        requested_base_sha = str(raw_scope.get("base_sha") or dispatch.get("base_sha") or "").strip()

        if not goal or not repository:
            raise ScopeDenied("DEVELOPMENT_CYCLE_METADATA_INCOMPLETE")

        prelim_scope = ProjectScope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            project_id=project_id,
            workspace_id=workspace_id,
            repository=repository,
            branch=branch,
            base_sha=requested_base_sha or ("0" * 40),
            workspace_revision="1",
        )
        boundary = self._boundary_factory(claim, prelim_scope, dev_cycle)
        live_base_sha = boundary.git_port.head(prelim_scope)
        if requested_base_sha and requested_base_sha != live_base_sha:
            raise StaleReference("branch HEAD moved before cycle start")

        scope = ProjectScope(
            tenant_id=claim.tenant_id,
            owner_user_id=claim.owner_user_id,
            project_id=project_id,
            workspace_id=workspace_id,
            repository=repository,
            branch=branch,
            base_sha=live_base_sha,
            workspace_revision="1",
        )
        run_fence = RunFence(
            task_id=claim.task_id,
            run_id=claim.run_id,
            goal_revision=claim.goal_revision,
            lease_epoch=claim.lease_epoch,
            restore_incarnation=claim.restore_incarnation,
            worker_ref=claim.worker_ref,
        )

        store_db = boundary.cycle_store_db or self._db
        workflow = DevelopmentWorkflow(
            runs=PostgresRunAuthority(store_db),
            reviewers=boundary.review_attestation,
            workspaces=PostgresWorkspacePort(store_db),
            gateway=boundary.gateway_auth,
            sandbox=boundary.sandbox_port,
            git=boundary.git_port,
            store=PostgresCycleStore(store_db),
        )
        model_gw = getattr(self._gateways, "model", self._gateways)
        from .factory_pg_stores import PostgresPerfBenchmarkStore, PostgresReviewPreferenceStore  # noqa: PLC0415

        active_pref_rules: list[str] = []
        try:
            pref_store = PostgresReviewPreferenceStore(store_db)
            active_pref_rules = [
                p.rule_text
                for p in pref_store.active_for_repo(
                    tenant_id=scope.tenant_id,
                    owner_user_id=scope.owner_user_id,
                    repo_binding_id=scope.project_id,
                )
            ]
        except Exception:  # noqa: BLE001 - optional style preferences never block mandatory review
            active_pref_rules = []

        cost_ledger = RootRunBudgetLedger(
            db=store_db,
            tenant_id=scope.tenant_id,
            run_id=claim.run_id,
            limit_micro_usd=max_cost_micro_usd,
            model=model,
        )
        coverage_manifests: list[ReviewCoverageManifest] = []
        reviewers = build_model_gateway_reviewers(
            model_gateway=model_gw,
            claim=claim,
            model=model,
            diff_reader=boundary.diff_reader,
            required_tests=boundary.required_tests,
            review_preferences=active_pref_rules,
            cost_ledger=cost_ledger,
            coverage_sink=coverage_manifests,
        )
        ntlint_loader = None
        if bool(dispatch.get("ntlint_enabled", False)) and dispatch.get("ntlint_paths"):
            from .code_intelligence.scip_service import run_ntlint_cell_scan  # noqa: PLC0415

            ntlint_paths = tuple(str(p) for p in dispatch.get("ntlint_paths") or ())
            ntlint_tc = str(
                dispatch.get("ntlint_toolchain_digest")
                or boundary.toolchain_digest
                or sha256_hex({"tool": "noul-testlint", "version": "0.1.1"})
            )
            ntlint_jsonl_reader = getattr(boundary, "ntlint_jsonl_reader", None) or dispatch.get("ntlint_jsonl_reader")

            def _load_ntlint(sc: ProjectScope, rf: RunFence, sha: str) -> Any:
                if not callable(ntlint_jsonl_reader):
                    return None
                outcome = run_ntlint_cell_scan(
                    sandbox_port=boundary.sandbox_port,
                    scope=sc,
                    run=rf,
                    source_sha=sha,
                    allowed_paths=ntlint_paths,
                    jsonl_reader=ntlint_jsonl_reader,
                    toolchain_digest=ntlint_tc,
                    offline_only=not bool(dispatch.get("ntlint_llm_scan", False)),
                    llm_consent_granted=bool(dispatch.get("ntlint_llm_consent", False)),
                    llm_budget_micro_usd=int(dispatch.get("ntlint_llm_budget_micro_usd", 0) or 0),
                    budget_ledger=cost_ledger,
                    db=store_db,
                    cycle_id=cycle_id,
                )
                return outcome.report

            ntlint_loader = _load_ntlint

        orchestrator = AutonomousDevelopmentOrchestrator(
            workflow=workflow,
            reviewer_specs=reviewers,
            resource_governor=self._governor,
            perf_store=PostgresPerfBenchmarkStore(store_db),
            ntlint_loader=ntlint_loader,
        )
        proposals = generate_proposals_via_model_gateway(
            model_gateway=model_gw,
            claim=claim,
            model=model,
            goal=goal,
            repository=scope.repository,
            branch=scope.branch,
            cost_ledger=cost_ledger,
        )

        deadline_utc = (
            (datetime.now(UTC) + timedelta(seconds=max(30, deadline_seconds))).isoformat().replace("+00:00", "Z")
        )
        run_cfg = DevelopmentRunConfig(
            project_id=scope.project_id,
            workspace_id=scope.workspace_id,
            repository=scope.repository,
            branch=scope.branch,
            base_sha=scope.base_sha,
            goal=goal,
            max_cost_micro_usd=max_cost_micro_usd,
            deadline_utc=deadline_utc,
            max_repairs=max_repairs,
        )
        req_tests = tuple(boundary.required_tests)
        build_cmd = tuple(boundary.build_argv)
        test_cmd = tuple(boundary.test_argv)
        tc_digest = boundary.toolchain_digest or sha256_hex({"build": list(build_cmd), "test": list(test_cmd)})

        def _build_requests(c: Cycle) -> tuple[ExecutionRequest, ...]:
            sha = c.commit.commit_sha if c.commit is not None else scope.base_sha
            plan_ref = c.plan.plan_ref if c.plan is not None else f"plan:{c.cycle_id}"
            return (
                ExecutionRequest(
                    project=scope,
                    run=run_fence,
                    plan_ref=plan_ref,
                    kind="build",
                    argv=build_cmd,
                    toolchain_digest=tc_digest,
                    intent_ref=f"build:{c.cycle_id}:r{c.round_number}",
                    target_commit_sha=sha,
                    snapshot_revision=1 + max(0, c.round_number - 1),
                ),
            )

        def _test_requests(c: Cycle) -> tuple[ExecutionRequest, ...]:
            sha = c.commit.commit_sha if c.commit is not None else scope.base_sha
            plan_ref = c.plan.plan_ref if c.plan is not None else f"plan:{c.cycle_id}"
            return tuple(
                ExecutionRequest(
                    project=scope,
                    run=run_fence,
                    plan_ref=plan_ref,
                    kind="test",
                    argv=test_cmd,
                    toolchain_digest=tc_digest,
                    intent_ref=f"test:{c.cycle_id}:r{c.round_number}:{tid}",
                    test_id=tid,
                    target_commit_sha=sha,
                    snapshot_revision=1 + max(1, c.round_number),
                )
                for tid in req_tests
            )

        expert_advice = None
        if bool(dispatch.get("expert_advisor_enabled", False)):
            expert_advice = invoke_expert_advisor_via_model_gateway(
                model_gateway=model_gw,
                claim=claim,
                model=str(dispatch.get("expert_advisor_model") or model),
                goal=goal,
                consent_granted=bool(dispatch.get("expert_advisor_consent", False)),
                cost_ledger=cost_ledger,
            )

        # R10-04: Resolve canonical Project/Goal Performance Policy from DB (fail-closed if required benchmark missing)
        project_perf_policy: dict[str, Any] = {}
        try:
            with store_db.tx(tenant=scope.tenant_id) as pconn:
                prow = pconn.execute(
                    "SELECT preferences_json FROM agent.dev_projects"
                    " WHERE tenant_id=%s::uuid AND id=%s AND owner_user_id=%s::uuid AND workspace_id=%s::uuid",
                    (scope.tenant_id, scope.project_id, scope.owner_user_id, scope.workspace_id),
                ).fetchone()
                if prow is not None and isinstance(prow.get("preferences_json"), dict):
                    raw_pp = prow["preferences_json"].get("performancePolicy") or prow["preferences_json"].get(
                        "performance_policy"
                    )
                    if isinstance(raw_pp, dict):
                        project_perf_policy = dict(raw_pp)
        except Exception as exc:
            raise EffectUnknown("PERF_POLICY_LOOKUP_FAILED") from exc

        require_perf_guard = bool(
            project_perf_policy.get("required", False) or dispatch.get("require_perf_guard", False)
        )
        raw_bench_argv = project_perf_policy.get("benchmark_argv") or project_perf_policy.get("benchmarkArgv")
        if not raw_bench_argv:
            raw_bench_argv = dispatch.get("benchmark_argv")
        if require_perf_guard and (not isinstance(raw_bench_argv, list) or not raw_bench_argv):
            raise InvalidEvidence("REQUIRED_BENCHMARK_POLICY_UNCONFIGURED")

        perf_runner = None
        if isinstance(raw_bench_argv, list) and raw_bench_argv:
            from .production_boundary import DevFixtureCommandExecutor, run_paired_perf_benchmark  # noqa: PLC0415

            bench_argv = tuple(str(x) for x in raw_bench_argv)
            use_cell_sandbox = not isinstance(boundary.sandbox_port, DevFixtureCommandExecutor)
            warmup_runs = int(project_perf_policy.get("warmup_runs") or dispatch.get("perf_warmup_runs") or 1)
            repetitions = int(project_perf_policy.get("repetitions") or dispatch.get("perf_repetitions") or 3)
            perf_runner = lambda _sc, b_sha, c_sha: run_paired_perf_benchmark(  # noqa: E731
                repo_root=boundary.repo_root,
                base_sha=b_sha,
                candidate_sha=c_sha,
                benchmark_argv=bench_argv,
                toolchain_digest=tc_digest,
                warmup_runs=warmup_runs,
                repetitions=repetitions,
                sandbox_port=boundary.sandbox_port if use_cell_sandbox else None,
                scope=scope,
                run_fence=run_fence,
                plan_ref=f"perf:{cycle_id}",
            )

        # R11-05: Verified Environment Template restore into Cell/workspace with strict mismatch rejection
        env_tpl_id = str(dispatch.get("env_template_id") or "").strip()
        if env_tpl_id:
            import os as _os  # noqa: PLC0415

            from aiagent_core import config as _cfg  # noqa: PLC0415

            from .factory_pg_stores import PostgresEnvTemplateStore  # noqa: PLC0415

            is_prod_env = _cfg.profile() == "production"
            snap_root_raw = (
                _os.environ.get("AIAGENT_DEV_ENV_SNAPSHOT_ROOT", "").strip()
                if is_prod_env
                else str(
                    dispatch.get("env_snapshot_root") or _os.environ.get("AIAGENT_DEV_ENV_SNAPSHOT_ROOT", "")
                ).strip()
            )
            if not snap_root_raw:
                raise ScopeDenied("ENV_TEMPLATE_SNAPSHOT_ROOT_UNCONFIGURED")
            restore_target = (
                Path(snap_root_raw) / "restored" / scope.workspace_id / cycle_id
                if is_prod_env
                else Path(str(dispatch.get("env_restore_dir") or boundary.repo_root))
            )
            if restore_target.resolve() == Path(".").resolve():
                raise ScopeDenied("ENV_TEMPLATE_RESTORE_TARGET_UNISOLATED")
            if is_prod_env and not all(
                dispatch.get(k)
                for k in (
                    "expected_dependency_digest",
                    "expected_runtime_version",
                    "expected_os_arch",
                    "expected_toolchain_digest",
                )
            ):
                raise ScopeDenied("PRODUCTION_ENV_RESTORE_REQUIRES_EXPECTED_SPEC")
            env_store = PostgresEnvTemplateStore(store_db, snapshot_root=Path(snap_root_raw))
            env_store.restore_into_workspace(
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                template_id=env_tpl_id,
                workspace_id=scope.workspace_id,
                target_dir=restore_target,
                expected_dependency_digest=dispatch.get("expected_dependency_digest"),
                expected_runtime_version=dispatch.get("expected_runtime_version"),
                expected_os_arch=dispatch.get("expected_os_arch"),
                expected_toolchain_digest=dispatch.get("expected_toolchain_digest"),
                require_built=is_prod_env,
            )

        # R10-06: Automatic pre-fix ReproductionProof capture for bugfix cycles
        cycle_kind = str(dispatch.get("cycle_kind") or "feature").strip().lower()
        repro_verifier = None
        if cycle_kind == "bugfix":
            raw_repro_argv = dispatch.get("reproduction_argv")
            repro_argv = (
                tuple(str(x) for x in raw_repro_argv)
                if isinstance(raw_repro_argv, list) and raw_repro_argv
                else test_cmd
            )
            repro_test_id = str(dispatch.get("reproduction_test_id") or "reproduction-test")
            pre_fix_ev = boundary.sandbox_port.execute(
                ExecutionRequest(
                    project=scope,
                    run=run_fence,
                    plan_ref=f"repro:{cycle_id}",
                    kind="test",
                    argv=repro_argv,
                    toolchain_digest=tc_digest,
                    intent_ref=f"repro:{cycle_id}:pre:{scope.base_sha[:12]}",
                    test_id=repro_test_id,
                    target_commit_sha=scope.base_sha,
                    snapshot_revision=1,
                )
            )

            def _verify_repro_proof(c: Cycle) -> Any:
                from .reproduction import ReproductionProof  # noqa: PLC0415

                if c.commit is None:
                    raise InvalidEvidence("REPRODUCTION_POST_FIX_COMMIT_MISSING")
                post_fix_ev = boundary.sandbox_port.execute(
                    ExecutionRequest(
                        project=scope,
                        run=run_fence,
                        plan_ref=c.plan.plan_ref if c.plan else f"repro:{cycle_id}",
                        kind="test",
                        argv=repro_argv,
                        toolchain_digest=tc_digest,
                        intent_ref=f"repro:{cycle_id}:post:{c.commit.commit_sha[:12]}",
                        test_id=repro_test_id,
                        target_commit_sha=c.commit.commit_sha,
                        snapshot_revision=1 + max(1, c.round_number),
                    )
                )
                distinct_receipts = (
                    bool(pre_fix_ev.receipt_ref)
                    and bool(post_fix_ev.receipt_ref)
                    and pre_fix_ev.receipt_ref != post_fix_ev.receipt_ref
                )
                pre_failed = (
                    pre_fix_ev.executed
                    and not pre_fix_ev.timed_out
                    and not pre_fix_ev.truncated
                    and pre_fix_ev.exit_code != 0
                )
                post_passed = (
                    post_fix_ev.executed
                    and not post_fix_ev.timed_out
                    and not post_fix_ev.truncated
                    and post_fix_ev.exit_code == 0
                )
                verified = bool(
                    distinct_receipts
                    and pre_failed
                    and post_passed
                    and pre_fix_ev.source_commit_sha == scope.base_sha
                    and post_fix_ev.source_commit_sha == c.commit.commit_sha
                )
                return ReproductionProof(
                    test_id=repro_test_id,
                    pre_fix_commit=scope.base_sha,
                    post_fix_commit=c.commit.commit_sha,
                    before_fail_digest=pre_fix_ev.artifact_sha256 if pre_failed else None,
                    after_pass_digest=post_fix_ev.artifact_sha256 if post_passed else None,
                    flaky=False,
                    verified=verified,
                    reason="verified" if verified else "reproduction_criteria_not_met",
                    pre_evidences=(pre_fix_ev,),
                    post_evidences=(post_fix_ev,),
                )

            repro_verifier = _verify_repro_proof

        # R10-06: Opt-in Patch Tournament inside DevelopmentCycleRunner (2-3 isolated worktrees, shared budget)
        def _build_patch_fn(c: Cycle) -> PatchArtifact:
            if not bool(dispatch.get("tournament_enabled", False)):
                return generate_patch_via_model_gateway(
                    model_gateway=model_gw,
                    claim=claim,
                    model=model,
                    goal=goal,
                    repo_root=boundary.repo_root,
                    cycle=c,
                    is_repair=False,
                    patch_preparer=boundary.patch_preparer,
                    cost_ledger=cost_ledger,
                )
            import tempfile as _tf  # noqa: PLC0415

            from .advanced_factory import RealPatchTournamentRunner  # noqa: PLC0415

            n_cands = max(2, min(3, int(dispatch.get("tournament_candidates", 2))))
            cand_ids = tuple(f"cand-{i}" for i in range(1, n_cands + 1))
            cand_files_map: dict[str, dict[str, str]] = {}

            def _gen_cand(cid: str, _wt: Path) -> tuple[Mapping[str, str], int]:
                before = cost_ledger.current_spent()
                raw = _invoke_model_gateway_sync(
                    model_gateway=model_gw,
                    claim=claim,
                    model=model,
                    system=(
                        f"You are Patch Tournament candidate {cid}. "
                        'Return JSON: {"files": {"relative/path.py": "content"}, "summary": "..."}.'
                    ),
                    user_prompt=json.dumps(
                        {"stage": "build", "tournamentCandidate": cid, "round": c.round_number, "goal": goal},
                        ensure_ascii=False,
                    ),
                    cost_ledger=cost_ledger,
                )
                obj = _extract_json_object(raw)
                if obj is None or not isinstance(obj.get("files"), dict) or not obj["files"]:
                    raise ValueError(f"TOURNAMENT_CANDIDATE_INVALID_JSON:{cid}")
                cleaned: dict[str, str] = {}
                for rp, ct in sorted(obj["files"].items()):
                    cleaned[safe_relative_path(str(rp))] = str(ct)
                cand_files_map[cid] = cleaned
                delta = max(0, cost_ledger.current_spent() - before)
                return (cleaned, delta)

            from .advanced_factory import CellCandidateTournamentExecutor  # noqa: PLC0415
            from .production_boundary import DevFixtureCommandExecutor  # noqa: PLC0415

            is_attested_cell = not isinstance(boundary.sandbox_port, DevFixtureCommandExecutor)
            if config.profile() == "production":
                if not is_attested_cell or not hasattr(boundary.git_port, "prepare_patch"):
                    raise ScopeDenied("PRODUCTION_TOURNAMENT_REQUIRES_ATTESTED_CELL")
                for cid in cand_ids:
                    _gen_cand(cid, boundary.repo_root)

                def _cell_reviewer(
                    _cid: str, files: Mapping[str, str], cell_res: Any
                ) -> tuple[int, int, int, int, int]:
                    diff_lines = sum(len(str(v).splitlines()) for v in files.values())
                    blockers = 0
                    for _fp, body_txt in files.items():
                        for line_txt in str(body_txt).splitlines():
                            for _pname, pat in _UNSAFE_SECURITY_PATTERNS:
                                if pat.search(line_txt):
                                    blockers += 1
                    ok_cell = bool(
                        getattr(cell_res, "executed", True)
                        and getattr(cell_res, "exit_code", 1) == 0
                        and not getattr(cell_res, "timed_out", False)
                        and not getattr(cell_res, "truncated", False)
                    )
                    return (1 if ok_cell else 0, 0 if ok_cell else 1, blockers, 0, diff_lines)

                cell_exec = CellCandidateTournamentExecutor(max_candidates=n_cands)
                t_out, cand_patches = cell_exec.evaluate_candidates_only(
                    scope=scope,
                    run=run_fence,
                    base_sha=scope.base_sha,
                    candidate_files=cand_files_map,
                    sandbox=boundary.sandbox_port,
                    git_provider=boundary.git_port,
                    test_command=test_cmd,
                    reviewer_fn=_cell_reviewer,
                    max_budget_micro_usd=max_cost_micro_usd,
                    per_candidate_cost_micro_usd=max(1, max_cost_micro_usd // max(2, n_cands + 1)),
                )
                if t_out.all_failed or t_out.winner_id is None or t_out.winner_id not in cand_patches:
                    raise InvalidEvidence("TOURNAMENT_ALL_CANDIDATES_FAILED")
                return cand_patches[t_out.winner_id]

            def _test_oracle(wt: Path) -> tuple[bool, float]:
                # R11-04: Use Attested Cell sandbox_port in production; fixture executor only in dev/test
                wt_exec = boundary.sandbox_port if is_attested_cell else DevFixtureCommandExecutor(wt)
                ev = wt_exec.execute(
                    ExecutionRequest(
                        project=scope,
                        run=run_fence,
                        plan_ref=c.plan.plan_ref if c.plan else f"tournament:{cycle_id}",
                        kind="test",
                        argv=test_cmd,
                        toolchain_digest=tc_digest,
                        intent_ref=f"tournament:{cycle_id}:{wt.name}:test",
                        test_id=req_tests[0] if req_tests else "unit-tests",
                        target_commit_sha=scope.base_sha,
                        snapshot_revision=1,
                    )
                )
                ok = ev.executed and ev.exit_code == 0 and not ev.timed_out and not ev.truncated
                score = 1.0 / max(0.01, float(ev.duration_ms or 10.0))
                return (ok, score)

            def _sec_oracle(_wt: Path, diff_txt: str) -> tuple[bool, float]:
                for _fp, _ln, line_txt in _added_lines_from_diff(diff_txt):
                    for _pname, pat in _UNSAFE_SECURITY_PATTERNS:
                        if pat.search(line_txt):
                            return (False, 0.0)
                return (True, 1.0)

            with _tf.TemporaryDirectory(prefix="aiagent_tourney_") as wt_parent:
                runner_t = RealPatchTournamentRunner(max_candidates=n_cands)
                # Evaluate candidates in isolated worktrees without mutating main integration repo yet
                # (DevelopmentWorkflow.commit will apply & commit the winning PatchArtifact with CAS + re-test + triple review!)
                t_out = runner_t.evaluate_candidates_only(
                    repo_root=boundary.repo_root,
                    worktree_parent=Path(wt_parent),
                    base_sha=scope.base_sha,
                    candidate_ids=cand_ids,
                    shared_budget_micro_usd=max_cost_micro_usd,
                    generate_candidate_files=_gen_cand,
                    run_test_oracle=_test_oracle,
                    run_security_oracle=_sec_oracle,
                )
            if t_out.all_failed or t_out.winner_id is None or t_out.winner_id not in cand_files_map:
                raise InvalidEvidence("TOURNAMENT_ALL_CANDIDATES_FAILED")
            parent_sha = c.commit.commit_sha if c.commit is not None else c.scope.base_sha
            return boundary.patch_preparer(c.scope, c.run, parent_sha, cand_files_map[t_out.winner_id])

        def _repair_patch_fn(c: Cycle) -> PatchArtifact:
            nonlocal expert_advice
            if bool(dispatch.get("expert_advisor_on_stall", False)) and c.round_number >= 2 and expert_advice is None:
                expert_advice = invoke_expert_advisor_via_model_gateway(
                    model_gateway=model_gw,
                    claim=claim,
                    model=str(dispatch.get("expert_advisor_model") or model),
                    goal=goal,
                    consent_granted=bool(dispatch.get("expert_advisor_consent", False)),
                    cost_ledger=cost_ledger,
                )
            eff_goal = goal
            if expert_advice is not None and expert_advice.recommendations:
                eff_goal = goal + "\nExpert advisor recommendations: " + "; ".join(expert_advice.recommendations)
            return generate_patch_via_model_gateway(
                model_gateway=model_gw,
                claim=claim,
                model=model,
                goal=eff_goal,
                repo_root=boundary.repo_root,
                cycle=c,
                is_repair=True,
                patch_preparer=boundary.patch_preparer,
                cost_ledger=cost_ledger,
            )

        outcome = orchestrator.run_cycle(
            cycle_id=cycle_id,
            config_spec=run_cfg,
            scope=scope,
            run=run_fence,
            change_request_ref=str(
                cycle_json.get("change_request_ref") or f"task:{claim.task_id}:{sha256_hex(goal)[:12]}"
            ),
            proposals=proposals,
            selected_strategy=f"synthesized:{proposals[0].author_role}+{proposals[2].author_role}",
            required_tests=req_tests,
            repo_root=boundary.repo_root,
            build_requests=_build_requests,
            build_patch=_build_patch_fn,
            test_requests=_test_requests,
            repair_patch=_repair_patch_fn,
            advisor=expert_advice,
            cost_tracker=cost_ledger.current_spent,
            stop_requested=lambda: _run_stop_requested(self._db, claim, cycle_id),
            perf_benchmark_runner=perf_runner,
            require_perf_guard=require_perf_guard,
            cycle_kind=cycle_kind,
            reproduction_verifier=repro_verifier,
        )
        # Persist review coverage manifests into dev_cycles.cycle_json for auditability (R10-08)
        if coverage_manifests:
            try:
                from psycopg.types.json import Jsonb  # noqa: PLC0415

                cov_payload = [
                    {
                        "reviewer_role": m.reviewer_role,
                        "reviewed_sha": m.reviewed_sha,
                        "total_bytes": m.total_bytes,
                        "covered_bytes": m.covered_bytes,
                        "chunk_count": m.chunk_count,
                        "chunk_digests": list(m.chunk_digests),
                        "complete": m.complete,
                        "manifest_sha256": m.manifest_sha256,
                    }
                    for m in coverage_manifests
                ]
                with store_db.tx(tenant=scope.tenant_id) as cconn:
                    cconn.execute(
                        "UPDATE agent.dev_cycles"
                        "   SET cycle_json = jsonb_set(cycle_json, '{review_coverage}', %s::jsonb, true)"
                        " WHERE tenant_id = %s::uuid AND id = %s",
                        (Jsonb(cov_payload), scope.tenant_id, cycle_id),
                    )
            except Exception:
                import logging  # noqa: PLC0415

                logging.getLogger("aiagent.development.model_driver").warning(
                    "review_coverage persistence failed", exc_info=True
                )
        return outcome

    async def run_cycle_segment(self, claim: control.Claim, dev_cycle: dict[str, Any]) -> Any:  # noqa: PLR0911, PLR0912
        """Execute a claimed development cycle inside RuntimeWorker and return a SegmentOutcome."""
        from aiagent_core import config, control  # noqa: PLC0415
        from aiagent_runtime.adapter import SegmentOutcome  # noqa: PLC0415

        if not config.development_production_allowed():
            return SegmentOutcome("CANCELLED", detail="PRODUCTION_DEVELOPMENT_DISABLED")
        try:
            outcome = await asyncio.to_thread(self._execute_sync, claim, dev_cycle)
        except EffectUnknown as exc:
            self.last_outcome = SegmentOutcome("UNKNOWN_EFFECT", detail=str(exc)[:60] or "DEVELOPMENT_EFFECT_UNKNOWN")
            return self.last_outcome
        except StaleReference as exc:
            self.last_outcome = SegmentOutcome("STALEGOAL", detail=str(exc)[:60] or "STALE_REFERENCE")
            return self.last_outcome
        except ScopeDenied as exc:
            self.last_outcome = SegmentOutcome("REVOKED", detail=str(exc)[:60] or "SCOPE_DENIED")
            return self.last_outcome
        except control.Cancelled:
            self.last_outcome = SegmentOutcome("CANCELLED", detail="CANCELLED")
            return self.last_outcome
        except control.Paused:
            self.last_outcome = SegmentOutcome("PAUSED", detail="PAUSED")
            return self.last_outcome
        except control.FencedOut:
            self.last_outcome = SegmentOutcome("FENCEDOUT", detail="FENCED")
            return self.last_outcome
        except control.StaleGoal:
            self.last_outcome = SegmentOutcome("STALEGOAL", detail="STALE_GOAL")
            return self.last_outcome
        except Exception as exc:  # noqa: BLE001
            self.last_outcome = SegmentOutcome("ERROR", detail=f"{type(exc).__name__}:{exc}")
            return self.last_outcome

        if outcome.cycle.phase == Phase.CODE_READY:
            sha = outcome.cycle.commit.commit_sha if outcome.cycle.commit is not None else ""
            return SegmentOutcome("AWAITING_APPROVAL", text=f"CODE_READY:{sha}")
        if outcome.final_status == "STOPPED":
            return SegmentOutcome("CANCELLED", detail="STOP_REQUESTED")
        if outcome.final_status == "BUDGET_EXHAUSTED":
            return SegmentOutcome("BUDGET", detail="BUDGET_EXHAUSTED")
        if outcome.cycle.phase == Phase.UNKNOWN_EXTERNAL_EFFECT:
            return SegmentOutcome("UNKNOWN_EFFECT", detail="UNKNOWN_EXTERNAL_EFFECT")
        if outcome.cycle.phase == Phase.BLOCKED or outcome.final_status == "BLOCKED":
            event_kinds = {ev.kind for ev in outcome.events}
            if "PERF_GATE_BLOCKED" in event_kinds or "PERF_GATE_ERROR" in event_kinds:
                return SegmentOutcome("ERROR", detail="PERF_GATE_BLOCKED")
            if "REPRODUCTION_PROOF_MISSING" in event_kinds or "REPRODUCTION_PROOF_FAILED" in event_kinds:
                return SegmentOutcome("ERROR", detail="REPRODUCTION_PROOF_REQUIRED")
            return SegmentOutcome("ERROR", detail=f"{outcome.cycle.phase}:{outcome.final_status}")
        return SegmentOutcome("FINAL", text=f"{outcome.cycle.phase}:{outcome.final_status}")


def build_development_runner_from_env(
    db: Database,
    gateways: Any,
    *,
    model: str = "fake-gateway",
    governor: Any | None = None,
    boundary_factory: BoundaryFactory | None = None,
) -> DevelopmentCycleRunner | None:
    """Normal startup factory for RuntimeWorker's DevelopmentCycleRunner.

    Returns None when development_production_allowed() is False (default-off in `production` unless attested cell/gateway gates are met). Never falls back to untrusted subprocesses or
    fixture credentials when an authorized Execution Cell / Git Provider boundary is absent.
    """
    from aiagent_core import config  # noqa: PLC0415

    if not config.development_production_allowed():
        return None
    eff_boundary_factory = boundary_factory
    if eff_boundary_factory is None:
        from .production_boundary import build_production_boundary_factory_from_env  # noqa: PLC0415

        eff_boundary_factory = build_production_boundary_factory_from_env(db, gateways)
    return DevelopmentCycleRunner(
        db,
        gateways,
        model=model,
        governor=governor,
        boundary_factory=eff_boundary_factory,
    )
