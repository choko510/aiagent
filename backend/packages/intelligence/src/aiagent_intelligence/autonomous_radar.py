"""Goal-driven Autonomous Opportunity Radar with bounded exploration, dedup, feedback weighting,
durable PostgreSQL frontier persistence, and multi-cycle iterative discovery (BE-18..BE-20, CAMP-C R5/R6).
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal, Protocol

from aiagent_core.db import Database
from aiagent_domain import sha256_hex, uuid7
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .contracts import EntityKind, IntelligenceError, Principal, SourceRecord, ensure_utc
from .opportunity_radar import (
    DiscoveryOutcome,
    DiscoveryStatus,
    RadarCandidateEntry,
    RadarProviderAdapter,
    SlotStrategy,
    execute_discovery_plan,
)
from .opportunity_radar import DiscoveryPlan as RadarDiscoveryPlan
from .opportunity_radar import DiscoverySlot as RadarDiscoverySlot

NextDiscoveryAction = Literal["CONTINUE", "BACKOFF", "IDLE", "STOP"]


@dataclass(frozen=True, slots=True)
class DiscoverySource:
    source_id: str
    url: str
    reliability_score: float
    tags: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class DiscoveryPlan:
    goal_id: str
    selected_sources: tuple[DiscoverySource, ...]
    excluded_sources: tuple[str, ...]
    reused_evidence_ids: tuple[str, ...]


@dataclass(slots=True)
class EventOrderingGuard:
    """Thread-safe, tenant/owner/workspace-scoped duplicate & out-of-order event guard."""

    _last_seq_by_stream: dict[tuple[tuple[str, str, str] | None, str], int] = field(default_factory=dict)
    _seen_ids: set[tuple[tuple[str, str, str] | None, str]] = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def accept(
        self,
        *,
        stream_id: str,
        event_id: str,
        sequence: int,
        scope_key: tuple[str, str, str] | None = None,
    ) -> bool:
        with self._lock:
            seen_key = (scope_key, event_id)
            stream_key = (scope_key, stream_id)
            if seen_key in self._seen_ids:
                return False
            last = self._last_seq_by_stream.get(stream_key, -1)
            if sequence <= last:
                return False
            self._seen_ids.add(seen_key)
            self._last_seq_by_stream[stream_key] = sequence
            return True


class ConnectorDiscoveryProviderPort(Protocol):
    """Typed read-only protocol for CAMP-F Keepa/Buyback/Hotel providers invoked via Tool Registry.

    CAMP-C never duplicates merchant API clients; connectors implement this read-only contract.
    """

    @property
    def provider_id(self) -> str: ...

    def discover_candidates(
        self,
        *,
        slot: RadarDiscoverySlot,
        principal: Principal,
        max_items: int,
    ) -> Sequence[SourceRecord]: ...


class AuthorizedEventWakeEnvelope(BaseModel):
    """Typed event-wake schema & dedup key contract for CAMP-H X/Gmail/webhook event wakes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    event_id: str = Field(min_length=1, max_length=128)
    stream_id: str = Field(min_length=1, max_length=128)
    provider: Literal["x", "gmail", "connector", "webhook", "schedule"]
    tenant_id: str = Field(min_length=1, max_length=128)
    owner_user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    goal_id: str = Field(min_length=1, max_length=128)
    sequence: int = Field(ge=0)
    occurred_at: datetime
    payload_digest: str = Field(min_length=1, max_length=128)
    hints: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at", mode="before")
    @classmethod
    def _val_occurred_at(cls, v: Any) -> datetime | None:
        return ensure_utc(v, field_name="occurred_at")

    def dedup_key(self) -> str:
        return sha256_hex(f"{self.tenant_id}|{self.provider}|{self.stream_id}|{self.event_id}|{self.sequence}")


@dataclass(frozen=True, slots=True)
class FeedbackExclusionSnapshot:
    """Active user exclusions resolved from `agent.feedback_learning_entries`."""

    excluded_sources: frozenset[str] = frozenset()
    excluded_categories: frozenset[str] = frozenset()
    excluded_tags: frozenset[str] = frozenset()
    excluded_candidate_keys: frozenset[str] = frozenset()
    feedback_version: int | None = None


class FeedbackPort(Protocol):
    """Typed read-only port for resolving active user feedback exclusions."""

    def get_exclusions(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
    ) -> FeedbackExclusionSnapshot: ...


def _collect_string_values(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip().lower()]
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
        return [str(v).strip().lower() for v in raw if isinstance(v, str) and v.strip()]
    return []


class PostgresFeedbackPort:
    """Reads latest active `intent='exclusion'` entries from `agent.feedback_learning_entries`."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_exclusions(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
    ) -> FeedbackExclusionSnapshot:
        with self.db.tx(tenant=principal.tenant_id) as c:
            rows = c.execute(
                "SELECT scope, scope_id, entry_key, version, intent, value_json, active"
                " FROM ("
                "   SELECT DISTINCT ON (scope, scope_id, entry_key)"
                "     scope, scope_id, entry_key, version, intent, value_json, active"
                "   FROM agent.feedback_learning_entries"
                "   WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                "   ORDER BY scope, scope_id, entry_key, version DESC"
                " ) latest"
                " WHERE active = true AND intent = 'exclusion'",
                (principal.tenant_id, principal.owner_user_id, principal.workspace_id),
            ).fetchall()

        sources: set[str] = set()
        categories: set[str] = set()
        tags: set[str] = set()
        candidate_keys: set[str] = set()
        max_version: int | None = None

        for row in rows:
            scope = str(row["scope"])
            scope_id = str(row["scope_id"])
            if scope in {"watch", "project", "task"} and goal_id is not None and scope_id != goal_id:
                continue
            ver = int(row["version"])
            max_version = ver if max_version is None else max(max_version, ver)

            key = str(row["entry_key"]).strip().lower()
            val = row["value_json"]
            if isinstance(val, Mapping):
                sources.update(_collect_string_values(val.get("source")))
                sources.update(_collect_string_values(val.get("excludedSources")))
                sources.update(_collect_string_values(val.get("excluded_sources")))
                categories.update(_collect_string_values(val.get("category")))
                categories.update(_collect_string_values(val.get("excludedCategories")))
                categories.update(_collect_string_values(val.get("excluded_categories")))
                tags.update(_collect_string_values(val.get("tag")))
                tags.update(_collect_string_values(val.get("tags")))
                tags.update(_collect_string_values(val.get("excludedTags")))
                tags.update(_collect_string_values(val.get("excluded_tags")))
                candidate_keys.update(_collect_string_values(val.get("candidateKey")))
                candidate_keys.update(_collect_string_values(val.get("candidateKeys")))
            else:
                items = _collect_string_values(val)
                if "source" in key or "provider" in key:
                    sources.update(items)
                elif "category" in key or "cat" in key:
                    categories.update(items)
                elif "candidate" in key:
                    candidate_keys.update(items)
                else:
                    tags.update(items)
                    categories.update(items)

        return FeedbackExclusionSnapshot(
            excluded_sources=frozenset(sources),
            excluded_categories=frozenset(categories),
            excluded_tags=frozenset(tags),
            excluded_candidate_keys=frozenset(candidate_keys),
            feedback_version=max_version,
        )


@dataclass(frozen=True, slots=True)
class DiscoveryFrontierRecord:
    """Durable row representation for `agent.discovery_frontiers`."""

    frontier_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    goal_id: str | None
    goal_revision: int
    plan_id: str
    cycle_number: int
    query_revision: int
    strategy_version: str
    status: DiscoveryStatus
    slots_json: list[dict[str, Any]]
    explored_slots_json: list[str]
    unexplored_slots_json: list[dict[str, str]]
    candidates_json: list[dict[str, Any]]
    excluded_reasons_json: list[dict[str, Any]]
    bias_warnings_json: list[str]
    coverage_ratio: float
    population_known: bool
    actual_cost_micro_usd: int
    feedback_version: int | None
    next_plan_json: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontierId": self.frontier_id,
            "tenantId": self.tenant_id,
            "ownerUserId": self.owner_user_id,
            "workspaceId": self.workspace_id,
            "goalId": self.goal_id,
            "goalRevision": self.goal_revision,
            "planId": self.plan_id,
            "cycleNumber": self.cycle_number,
            "queryRevision": self.query_revision,
            "strategyVersion": self.strategy_version,
            "status": self.status,
            "slots": self.slots_json,
            "exploredSlots": self.explored_slots_json,
            "unexploredSlots": self.unexplored_slots_json,
            "candidates": self.candidates_json,
            "excludedReasons": self.excluded_reasons_json,
            "biasWarnings": self.bias_warnings_json,
            "coverageRatio": self.coverage_ratio,
            "populationKnown": self.population_known,
            "actualCostMicroUsd": self.actual_cost_micro_usd,
            "feedbackVersion": self.feedback_version,
            "nextPlan": self.next_plan_json,
            "createdAt": self.created_at.isoformat(),
            "updatedAt": self.updated_at.isoformat(),
        }


class DiscoveryFrontierStore(Protocol):
    def save_frontier(self, principal: Principal, frontier: DiscoveryFrontierRecord) -> DiscoveryFrontierRecord: ...

    def list_frontiers_for_goal(
        self,
        principal: Principal,
        goal_id: str,
        *,
        limit: int = 50,
    ) -> list[DiscoveryFrontierRecord]: ...

    def get_latest_frontier(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
    ) -> DiscoveryFrontierRecord | None: ...

    def claim_cycle(
        self,
        principal: Principal,
        *,
        frontier_id: str,
        goal_id: str | None,
        goal_revision: int,
        plan_id: str,
        cycle_number: int,
        query_revision: int,
        strategy_version: str,
        population_known: bool,
        feedback_version: int | None,
        now: datetime,
        claim_ttl_seconds: int = 300,
    ) -> DiscoveryFrontierRecord: ...

    def finalize_claimed_cycle(
        self,
        principal: Principal,
        frontier: DiscoveryFrontierRecord,
        *,
        expected_query_revision: int,
    ) -> DiscoveryFrontierRecord: ...

    def find_seen_candidate_fingerprints(
        self,
        principal: Principal,
        *,
        candidate_fingerprints: Sequence[str],
        goal_id: str | None = None,
        plan_id: str | None = None,
        exclude_cycle_number: int | None = None,
        max_history_cycles: int = 500,
    ) -> frozenset[str]: ...

    def get_seen_candidate_keys(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
    ) -> frozenset[str]: ...


class InMemoryDiscoveryFrontierStore:
    """Thread-safe in-memory frontier store for non-PG unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[tuple[str, str, str, str, int], DiscoveryFrontierRecord] = {}

    def save_frontier(self, principal: Principal, frontier: DiscoveryFrontierRecord) -> DiscoveryFrontierRecord:
        if (frontier.tenant_id, frontier.owner_user_id, frontier.workspace_id) != principal.scope_key():
            raise IntelligenceError("CROSS_OWNER_DENIED", "frontier scope mismatch", http_status=404)
        with self._lock:
            self._rows[(*principal.scope_key(), frontier.plan_id, frontier.cycle_number)] = frontier
        return frontier

    def list_frontiers_for_goal(
        self,
        principal: Principal,
        goal_id: str,
        *,
        limit: int = 50,
    ) -> list[DiscoveryFrontierRecord]:
        scope = principal.scope_key()
        with self._lock:
            matched = [r for k, r in self._rows.items() if k[:3] == scope and r.goal_id == goal_id]
        matched.sort(key=lambda r: (r.cycle_number, r.created_at), reverse=True)
        return matched[:limit]

    def get_latest_frontier(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
    ) -> DiscoveryFrontierRecord | None:
        scope = principal.scope_key()
        with self._lock:
            matched = [
                r
                for k, r in self._rows.items()
                if k[:3] == scope
                and (goal_id is None or r.goal_id == goal_id)
                and (plan_id is None or r.plan_id == plan_id)
            ]
        if not matched:
            return None
        matched.sort(key=lambda r: (r.cycle_number, r.created_at), reverse=True)
        return matched[0]

    def claim_cycle(
        self,
        principal: Principal,
        *,
        frontier_id: str,
        goal_id: str | None,
        goal_revision: int,
        plan_id: str,
        cycle_number: int,
        query_revision: int,
        strategy_version: str,
        population_known: bool,
        feedback_version: int | None,
        now: datetime,
        claim_ttl_seconds: int = 300,
    ) -> DiscoveryFrontierRecord:
        eff_ttl = max(0, int(claim_ttl_seconds))
        cutoff = now - timedelta(seconds=eff_ttl)
        scope = principal.scope_key()
        key = (*scope, plan_id, cycle_number)
        rec = DiscoveryFrontierRecord(
            frontier_id=frontier_id,
            tenant_id=principal.tenant_id,
            owner_user_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            goal_id=goal_id,
            goal_revision=goal_revision,
            plan_id=plan_id,
            cycle_number=cycle_number,
            query_revision=query_revision,
            strategy_version=strategy_version,
            status="RUNNING",
            slots_json=[],
            explored_slots_json=[],
            unexplored_slots_json=[],
            candidates_json=[],
            excluded_reasons_json=[],
            bias_warnings_json=[],
            coverage_ratio=0.0,
            population_known=population_known,
            actual_cost_micro_usd=0,
            feedback_version=feedback_version,
            next_plan_json={"nextAction": "CONTINUE", "reason": "CYCLE_CLAIMED"},
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            for existing_key, existing_row in list(self._rows.items()):
                if existing_key[:3] == scope and existing_key[3] == plan_id and existing_row.status == "RUNNING":
                    if existing_row.created_at < cutoff:
                        self._rows[existing_key] = DiscoveryFrontierRecord(
                            frontier_id=existing_row.frontier_id,
                            tenant_id=existing_row.tenant_id,
                            owner_user_id=existing_row.owner_user_id,
                            workspace_id=existing_row.workspace_id,
                            goal_id=existing_row.goal_id,
                            goal_revision=existing_row.goal_revision,
                            plan_id=existing_row.plan_id,
                            cycle_number=existing_row.cycle_number,
                            query_revision=existing_row.query_revision,
                            strategy_version=existing_row.strategy_version,
                            status="FAILED",
                            slots_json=list(existing_row.slots_json),
                            explored_slots_json=list(existing_row.explored_slots_json),
                            unexplored_slots_json=list(existing_row.unexplored_slots_json),
                            candidates_json=list(existing_row.candidates_json),
                            excluded_reasons_json=[
                                *existing_row.excluded_reasons_json,
                                {"reason": "STALE_CLAIM_TTL_EXPIRED"},
                            ],
                            bias_warnings_json=list(existing_row.bias_warnings_json),
                            coverage_ratio=existing_row.coverage_ratio,
                            population_known=existing_row.population_known,
                            actual_cost_micro_usd=existing_row.actual_cost_micro_usd,
                            feedback_version=existing_row.feedback_version,
                            next_plan_json={
                                "nextAction": "CONTINUE",
                                "reason": "STALE_CLAIM_RECOVERED",
                                "slots": [],
                            },
                            created_at=existing_row.created_at,
                            updated_at=now,
                        )
                    else:
                        raise IntelligenceError(
                            "RADAR_CYCLE_CONFLICT",
                            f"plan '{plan_id}' cycle {existing_row.cycle_number} is currently running",
                            http_status=409,
                        )
            if key in self._rows:
                raise IntelligenceError(
                    "RADAR_CYCLE_CONFLICT",
                    f"plan '{plan_id}' cycle {cycle_number} is already claimed",
                    http_status=409,
                )
            self._rows[key] = rec
        return rec

    def finalize_claimed_cycle(
        self,
        principal: Principal,
        frontier: DiscoveryFrontierRecord,
        *,
        expected_query_revision: int,
    ) -> DiscoveryFrontierRecord:
        if (frontier.tenant_id, frontier.owner_user_id, frontier.workspace_id) != principal.scope_key():
            raise IntelligenceError("CROSS_OWNER_DENIED", "frontier scope mismatch", http_status=404)
        key = (*principal.scope_key(), frontier.plan_id, frontier.cycle_number)
        with self._lock:
            cur = self._rows.get(key)
            if (
                cur is None
                or cur.frontier_id != frontier.frontier_id
                or cur.status != "RUNNING"
                or cur.query_revision != expected_query_revision
            ):
                raise IntelligenceError(
                    "RADAR_CYCLE_CAS_CONFLICT",
                    f"frontier claim CAS conflict for plan '{frontier.plan_id}' cycle {frontier.cycle_number}",
                    http_status=409,
                )
            self._rows[key] = frontier
        return frontier

    def find_seen_candidate_fingerprints(
        self,
        principal: Principal,
        *,
        candidate_fingerprints: Sequence[str],
        goal_id: str | None = None,
        plan_id: str | None = None,
        exclude_cycle_number: int | None = None,
        max_history_cycles: int = 500,
    ) -> frozenset[str]:
        targets = {fp for fp in candidate_fingerprints if isinstance(fp, str) and fp}
        if not targets:
            return frozenset()
        scope = principal.scope_key()
        with self._lock:
            matched_rows = [
                r
                for k, r in self._rows.items()
                if k[:3] == scope
                and (goal_id is None or r.goal_id == goal_id)
                and (plan_id is None or r.plan_id == plan_id)
                and (exclude_cycle_number is None or r.cycle_number != exclude_cycle_number)
            ]
        matched_rows.sort(key=lambda r: (r.cycle_number, r.created_at), reverse=True)
        seen: set[str] = set()
        for r in matched_rows[: max(1, max_history_cycles)]:
            for cand in r.candidates_json:
                ck = cand.get("candidateKey")
                rk = cand.get("recordKey")
                if isinstance(ck, str) and ck in targets:
                    seen.add(ck)
                if isinstance(rk, str) and rk in targets:
                    seen.add(rk)
            if len(seen) == len(targets):
                break
        return frozenset(seen)

    def get_seen_candidate_keys(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
    ) -> frozenset[str]:
        scope = principal.scope_key()
        seen: set[str] = set()
        with self._lock:
            for k, r in self._rows.items():
                if k[:3] != scope:
                    continue
                if goal_id is not None and r.goal_id != goal_id:
                    continue
                if plan_id is not None and r.plan_id != plan_id:
                    continue
                for cand in r.candidates_json:
                    ck = cand.get("candidateKey")
                    rk = cand.get("recordKey")
                    if isinstance(ck, str) and ck:
                        seen.add(ck)
                    if isinstance(rk, str) and rk:
                        seen.add(rk)
        return frozenset(seen)


class PostgresDiscoveryFrontierStore:
    """PostgreSQL RLS-enforced durable store backed by `agent.discovery_frontiers` (migration 0075)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _row_to_record(row: Mapping[str, Any]) -> DiscoveryFrontierRecord:
        return DiscoveryFrontierRecord(
            frontier_id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            goal_id=str(row["goal_id"]) if row.get("goal_id") is not None else None,
            goal_revision=int(row["goal_revision"]),
            plan_id=str(row["plan_id"]),
            cycle_number=int(row["cycle_number"]),
            query_revision=int(row["query_revision"]),
            strategy_version=str(row["strategy_version"]),
            status=row["status"],
            slots_json=list(row["slots_json"] or []),
            explored_slots_json=list(row["explored_slots_json"] or []),
            unexplored_slots_json=list(row["unexplored_slots_json"] or []),
            candidates_json=list(row["candidates_json"] or []),
            excluded_reasons_json=list(row["excluded_reasons_json"] or []),
            bias_warnings_json=list(row["bias_warnings_json"] or []),
            coverage_ratio=float(row["coverage_ratio"]),
            population_known=bool(row["population_known"]),
            actual_cost_micro_usd=int(row["actual_cost_micro_usd"]),
            feedback_version=int(row["feedback_version"]) if row.get("feedback_version") is not None else None,
            next_plan_json=dict(row["next_plan_json"] or {}),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def save_frontier(self, principal: Principal, frontier: DiscoveryFrontierRecord) -> DiscoveryFrontierRecord:
        if (frontier.tenant_id, frontier.owner_user_id, frontier.workspace_id) != principal.scope_key():
            raise IntelligenceError("CROSS_OWNER_DENIED", "frontier scope mismatch", http_status=404)
        with self.db.tx(tenant=principal.tenant_id) as c:
            row = c.execute(
                "INSERT INTO agent.discovery_frontiers"
                " (tenant_id, id, owner_user_id, workspace_id, goal_id, goal_revision, plan_id,"
                "  cycle_number, query_revision, strategy_version, status,"
                "  slots_json, explored_slots_json, unexplored_slots_json, candidates_json,"
                "  excluded_reasons_json, bias_warnings_json, coverage_ratio, population_known,"
                "  actual_cost_micro_usd, feedback_version, next_plan_json)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (tenant_id, plan_id, cycle_number) DO UPDATE SET"
                "   goal_revision = EXCLUDED.goal_revision,"
                "   query_revision = EXCLUDED.query_revision,"
                "   strategy_version = EXCLUDED.strategy_version,"
                "   status = EXCLUDED.status,"
                "   slots_json = EXCLUDED.slots_json,"
                "   explored_slots_json = EXCLUDED.explored_slots_json,"
                "   unexplored_slots_json = EXCLUDED.unexplored_slots_json,"
                "   candidates_json = EXCLUDED.candidates_json,"
                "   excluded_reasons_json = EXCLUDED.excluded_reasons_json,"
                "   bias_warnings_json = EXCLUDED.bias_warnings_json,"
                "   coverage_ratio = EXCLUDED.coverage_ratio,"
                "   population_known = EXCLUDED.population_known,"
                "   actual_cost_micro_usd = EXCLUDED.actual_cost_micro_usd,"
                "   feedback_version = EXCLUDED.feedback_version,"
                "   next_plan_json = EXCLUDED.next_plan_json,"
                "   updated_at = now()"
                " WHERE agent.discovery_frontiers.owner_user_id = EXCLUDED.owner_user_id"
                "   AND agent.discovery_frontiers.workspace_id = EXCLUDED.workspace_id"
                " RETURNING *",
                (
                    principal.tenant_id,
                    frontier.frontier_id,
                    principal.owner_user_id,
                    principal.workspace_id,
                    frontier.goal_id,
                    frontier.goal_revision,
                    frontier.plan_id,
                    frontier.cycle_number,
                    frontier.query_revision,
                    frontier.strategy_version,
                    frontier.status,
                    Jsonb(frontier.slots_json),
                    Jsonb(frontier.explored_slots_json),
                    Jsonb(frontier.unexplored_slots_json),
                    Jsonb(frontier.candidates_json),
                    Jsonb(frontier.excluded_reasons_json),
                    Jsonb(frontier.bias_warnings_json),
                    frontier.coverage_ratio,
                    frontier.population_known,
                    frontier.actual_cost_micro_usd,
                    frontier.feedback_version,
                    Jsonb(frontier.next_plan_json),
                ),
            ).fetchone()
        if row is None:
            raise IntelligenceError("CROSS_OWNER_DENIED", "frontier upsert denied by owner scope", http_status=404)
        return self._row_to_record(row)

    def list_frontiers_for_goal(
        self,
        principal: Principal,
        goal_id: str,
        *,
        limit: int = 50,
    ) -> list[DiscoveryFrontierRecord]:
        with self.db.tx(tenant=principal.tenant_id) as c:
            rows = c.execute(
                "SELECT * FROM agent.discovery_frontiers"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND goal_id=%s"
                " ORDER BY cycle_number DESC, created_at DESC LIMIT %s",
                (principal.tenant_id, principal.owner_user_id, principal.workspace_id, goal_id, limit),
            ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get_latest_frontier(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
    ) -> DiscoveryFrontierRecord | None:
        clauses = ["tenant_id=%s", "owner_user_id=%s", "workspace_id=%s"]
        params: list[Any] = [principal.tenant_id, principal.owner_user_id, principal.workspace_id]
        if goal_id is not None:
            clauses.append("goal_id=%s")
            params.append(goal_id)
        if plan_id is not None:
            clauses.append("plan_id=%s")
            params.append(plan_id)
        sql = (
            "SELECT * FROM agent.discovery_frontiers"
            f" WHERE {' AND '.join(clauses)}"
            " ORDER BY cycle_number DESC, created_at DESC LIMIT 1"
        )
        with self.db.tx(tenant=principal.tenant_id) as c:
            row = c.execute(sql, tuple(params)).fetchone()
        return self._row_to_record(row) if row is not None else None

    def claim_cycle(
        self,
        principal: Principal,
        *,
        frontier_id: str,
        goal_id: str | None,
        goal_revision: int,
        plan_id: str,
        cycle_number: int,
        query_revision: int,
        strategy_version: str,
        population_known: bool,
        feedback_version: int | None,
        now: datetime,
        claim_ttl_seconds: int = 300,
    ) -> DiscoveryFrontierRecord:
        del now
        eff_ttl = max(0, int(claim_ttl_seconds))
        with self.db.tx(tenant=principal.tenant_id) as c:
            # Atomically recover stale RUNNING claims older than claim_ttl_seconds so a crashed worker
            # or DB failure during finalize_claimed_cycle never permanently wedges plan_id.
            c.execute(
                "UPDATE agent.discovery_frontiers"
                " SET status = 'FAILED',"
                "     excluded_reasons_json = excluded_reasons_json || '[{"
                '"reason":"STALE_CLAIM_TTL_EXPIRED"}]'
                "'::jsonb,"
                "     next_plan_json = %s,"
                "     updated_at = now()"
                " WHERE tenant_id = %s"
                "   AND plan_id = %s"
                "   AND status = 'RUNNING'"
                "   AND created_at < now() - (%s * interval '1 second')",
                (
                    Jsonb({"nextAction": "CONTINUE", "reason": "STALE_CLAIM_RECOVERED", "slots": []}),
                    principal.tenant_id,
                    plan_id,
                    eff_ttl,
                ),
            )
            active_running = c.execute(
                "SELECT cycle_number FROM agent.discovery_frontiers"
                " WHERE tenant_id = %s AND plan_id = %s AND status = 'RUNNING'"
                " FOR UPDATE LIMIT 1",
                (principal.tenant_id, plan_id),
            ).fetchone()
            if active_running is not None:
                raise IntelligenceError(
                    "RADAR_CYCLE_CONFLICT",
                    f"plan '{plan_id}' cycle {active_running['cycle_number']} is currently running",
                    http_status=409,
                )
            row = c.execute(
                "INSERT INTO agent.discovery_frontiers"
                " (tenant_id, id, owner_user_id, workspace_id, goal_id, goal_revision, plan_id,"
                "  cycle_number, query_revision, strategy_version, status,"
                "  slots_json, explored_slots_json, unexplored_slots_json, candidates_json,"
                "  excluded_reasons_json, bias_warnings_json, coverage_ratio, population_known,"
                "  actual_cost_micro_usd, feedback_version, next_plan_json)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'RUNNING',"
                "  '[]'::jsonb,'[]'::jsonb,'[]'::jsonb,'[]'::jsonb,"
                "  '[]'::jsonb,'[]'::jsonb,0.0,%s,0,%s,%s)"
                " ON CONFLICT (tenant_id, plan_id, cycle_number) DO NOTHING"
                " RETURNING *",
                (
                    principal.tenant_id,
                    frontier_id,
                    principal.owner_user_id,
                    principal.workspace_id,
                    goal_id,
                    goal_revision,
                    plan_id,
                    cycle_number,
                    query_revision,
                    strategy_version,
                    population_known,
                    feedback_version,
                    Jsonb({"nextAction": "CONTINUE", "reason": "CYCLE_CLAIMED"}),
                ),
            ).fetchone()
        if row is None:
            raise IntelligenceError(
                "RADAR_CYCLE_CONFLICT",
                f"plan '{plan_id}' cycle {cycle_number} is already claimed",
                http_status=409,
            )
        return self._row_to_record(row)

    def finalize_claimed_cycle(
        self,
        principal: Principal,
        frontier: DiscoveryFrontierRecord,
        *,
        expected_query_revision: int,
    ) -> DiscoveryFrontierRecord:
        if (frontier.tenant_id, frontier.owner_user_id, frontier.workspace_id) != principal.scope_key():
            raise IntelligenceError("CROSS_OWNER_DENIED", "frontier scope mismatch", http_status=404)
        with self.db.tx(tenant=principal.tenant_id) as c:
            row = c.execute(
                "UPDATE agent.discovery_frontiers"
                " SET goal_revision = %s,"
                "     strategy_version = %s,"
                "     status = %s,"
                "     slots_json = %s,"
                "     explored_slots_json = %s,"
                "     unexplored_slots_json = %s,"
                "     candidates_json = %s,"
                "     excluded_reasons_json = %s,"
                "     bias_warnings_json = %s,"
                "     coverage_ratio = %s,"
                "     population_known = %s,"
                "     actual_cost_micro_usd = %s,"
                "     feedback_version = %s,"
                "     next_plan_json = %s,"
                "     updated_at = now()"
                " WHERE tenant_id = %s AND id = %s"
                "   AND owner_user_id = %s AND workspace_id = %s"
                "   AND plan_id = %s AND cycle_number = %s"
                "   AND query_revision = %s AND status = 'RUNNING'"
                " RETURNING *",
                (
                    frontier.goal_revision,
                    frontier.strategy_version,
                    frontier.status,
                    Jsonb(frontier.slots_json),
                    Jsonb(frontier.explored_slots_json),
                    Jsonb(frontier.unexplored_slots_json),
                    Jsonb(frontier.candidates_json),
                    Jsonb(frontier.excluded_reasons_json),
                    Jsonb(frontier.bias_warnings_json),
                    frontier.coverage_ratio,
                    frontier.population_known,
                    frontier.actual_cost_micro_usd,
                    frontier.feedback_version,
                    Jsonb(frontier.next_plan_json),
                    principal.tenant_id,
                    frontier.frontier_id,
                    principal.owner_user_id,
                    principal.workspace_id,
                    frontier.plan_id,
                    frontier.cycle_number,
                    expected_query_revision,
                ),
            ).fetchone()
        if row is None:
            raise IntelligenceError(
                "RADAR_CYCLE_CAS_CONFLICT",
                f"frontier claim CAS conflict for plan '{frontier.plan_id}' cycle {frontier.cycle_number}",
                http_status=409,
            )
        return self._row_to_record(row)

    def find_seen_candidate_fingerprints(
        self,
        principal: Principal,
        *,
        candidate_fingerprints: Sequence[str],
        goal_id: str | None = None,
        plan_id: str | None = None,
        exclude_cycle_number: int | None = None,
        max_history_cycles: int = 500,
    ) -> frozenset[str]:
        fingerprints = list(dict.fromkeys(fp for fp in candidate_fingerprints if isinstance(fp, str) and fp))
        if not fingerprints:
            return frozenset()
        clauses = ["tenant_id=%s", "owner_user_id=%s", "workspace_id=%s"]
        params: list[Any] = [principal.tenant_id, principal.owner_user_id, principal.workspace_id]
        if goal_id is not None:
            clauses.append("goal_id=%s")
            params.append(goal_id)
        if plan_id is not None:
            clauses.append("plan_id=%s")
            params.append(plan_id)
        if exclude_cycle_number is not None:
            clauses.append("cycle_number <> %s")
            params.append(exclude_cycle_number)
        params.append(max(1, int(max_history_cycles)))
        params.append(fingerprints)
        sql = (
            "SELECT DISTINCT matched_key"
            " FROM ("
            "   SELECT candidates_json"
            "   FROM agent.discovery_frontiers"
            f"  WHERE {' AND '.join(clauses)}"
            "   ORDER BY cycle_number DESC, created_at DESC"
            "   LIMIT %s"
            " ) recent"
            " CROSS JOIN LATERAL jsonb_array_elements(recent.candidates_json) AS elem"
            " CROSS JOIN LATERAL (VALUES (elem->>'candidateKey'), (elem->>'recordKey')) AS k(matched_key)"
            " WHERE matched_key = ANY(%s)"
        )
        with self.db.tx(tenant=principal.tenant_id) as c:
            rows = c.execute(sql, tuple(params)).fetchall()
        return frozenset(str(r["matched_key"]) for r in rows if r.get("matched_key"))

    def list_recent_explored_queries(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
        limit_cycles: int = 20,
    ) -> set[str]:
        clauses = ["tenant_id=%s", "owner_user_id=%s", "workspace_id=%s"]
        params: list[Any] = [principal.tenant_id, principal.owner_user_id, principal.workspace_id]
        if goal_id is not None:
            clauses.append("goal_id=%s")
            params.append(goal_id)
        if plan_id is not None:
            clauses.append("plan_id=%s")
            params.append(plan_id)
        params.append(max(1, int(limit_cycles)))
        sql = (
            "SELECT slots_json, explored_slots_json"
            " FROM agent.discovery_frontiers"
            f" WHERE {' AND '.join(clauses)}"
            " ORDER BY cycle_number DESC, created_at DESC"
            " LIMIT %s"
        )
        with self.db.tx(tenant=principal.tenant_id) as c:
            rows = c.execute(sql, tuple(params)).fetchall()
        executed: set[str] = set()
        for row in rows:
            explored_keys = set(row["explored_slots_json"] or [])
            for s in row["slots_json"] or []:
                if not isinstance(s, Mapping):
                    continue
                q = str(s.get("query") or "").strip().lower()
                skey = str(s.get("slotKey") or "")
                if q and (not skey or skey in explored_keys):
                    executed.add(q)
        return executed

    def get_seen_candidate_keys(
        self,
        principal: Principal,
        *,
        goal_id: str | None = None,
        plan_id: str | None = None,
        limit: int = 50,
    ) -> frozenset[str]:
        clauses = ["tenant_id=%s", "owner_user_id=%s", "workspace_id=%s"]
        params: list[Any] = [principal.tenant_id, principal.owner_user_id, principal.workspace_id]
        if goal_id is not None:
            clauses.append("goal_id=%s")
            params.append(goal_id)
        if plan_id is not None:
            clauses.append("plan_id=%s")
            params.append(plan_id)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT candidates_json FROM agent.discovery_frontiers"
            f" WHERE {' AND '.join(clauses)}"
            " ORDER BY cycle_number DESC, created_at DESC LIMIT %s"
        )
        with self.db.tx(tenant=principal.tenant_id) as c:
            rows = c.execute(sql, tuple(params)).fetchall()
        seen: set[str] = set()
        for row in rows:
            for cand in row["candidates_json"] or []:
                if isinstance(cand, Mapping):
                    ck = cand.get("candidateKey")
                    rk = cand.get("recordKey")
                    if isinstance(ck, str) and ck:
                        seen.add(ck)
                    if isinstance(rk, str) and rk:
                        seen.add(rk)
        return frozenset(seen)


@dataclass(frozen=True, slots=True)
class AutonomousDiscoveryCycleResult:
    """Result of executing one autonomous discovery cycle."""

    frontier: DiscoveryFrontierRecord
    plan: RadarDiscoveryPlan | None
    outcome: DiscoveryOutcome | None
    new_candidates: tuple[RadarCandidateEntry, ...]
    next_action: NextDiscoveryAction
    feedback_exclusions: FeedbackExclusionSnapshot
    searches_executed: int
    skipped_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontier": self.frontier.to_dict(),
            "outcome": self.outcome.to_dict() if self.outcome is not None else None,
            "newCandidates": [c.to_dict() for c in self.new_candidates],
            "nextAction": self.next_action,
            "searchesExecuted": self.searches_executed,
            "skippedReason": self.skipped_reason,
            "autoPurchaseExecuted": False,
            "autoNotifyExecuted": False,
            "autoWatchRegistered": False,
        }


class AutonomousDiscoveryLoop:
    """Multi-cycle autonomous discovery engine backed by durable PG frontiers and user feedback exclusions.

    - Cycle 1 builds an initial DiscoveryPlan with >=1 exploration slot (RAD-003), executes via the
      authorized adapter, persists frontier/coverage/unexplored/cost, and reformulates queries for Cycle 2.
    - Cycle 2+ loads prior frontier + active feedback exclusions, executes reformulated queries to
      discover previously unknown candidates, and persists the updated frontier.
    - Zero-new-evidence cycles transition to BACKOFF/STOP so no infinite search loop can occur.
    """

    def __init__(
        self,
        *,
        frontier_store: DiscoveryFrontierStore,
        adapter: RadarProviderAdapter,
        feedback_port: FeedbackPort | None = None,
        planner: AutonomousDiscoveryPlanner | None = None,
        event_ordering: EventOrderingGuard | None = None,
        durable_ordering: PostgresEventOrderingAuthority | None = None,
        strategy_version: str = "radar.v2",
        default_backoff_seconds: int = 3600,
    ) -> None:
        self.frontier_store = frontier_store
        self.adapter = adapter
        self.feedback_port = feedback_port
        self.planner = planner or AutonomousDiscoveryPlanner()
        self.event_ordering = event_ordering or EventOrderingGuard()
        if durable_ordering is not None:
            self.durable_ordering: PostgresEventOrderingAuthority | None = durable_ordering
        elif isinstance(frontier_store, PostgresDiscoveryFrontierStore):
            self.durable_ordering = PostgresEventOrderingAuthority(frontier_store.db)
        else:
            self.durable_ordering = None
        self.strategy_version = strategy_version
        self.default_backoff_seconds = max(60, int(default_backoff_seconds))

    def _collect_executed_queries(
        self,
        principal: Principal,
        *,
        goal_id: str | None,
        plan_id: str,
        prior: DiscoveryFrontierRecord | None,
    ) -> set[str]:
        list_recent = getattr(self.frontier_store, "list_recent_explored_queries", None)
        if callable(list_recent):
            return set(list_recent(principal, goal_id=goal_id, plan_id=plan_id, limit_cycles=20))
        executed: set[str] = set()
        frontiers: list[DiscoveryFrontierRecord] = []
        if goal_id is not None:
            frontiers = self.frontier_store.list_frontiers_for_goal(principal, goal_id, limit=20)
        elif prior is not None:
            frontiers = [prior]
        for fr in frontiers:
            explored_keys = set(fr.explored_slots_json)
            for s in fr.slots_json:
                if not isinstance(s, Mapping):
                    continue
                q = str(s.get("query") or "").strip().lower()
                skey = str(s.get("slotKey") or "")
                if q and (not skey or skey in explored_keys):
                    executed.add(q)
        return executed

    @staticmethod
    def _slot_from_dict(raw: Mapping[str, Any], *, default_region: str, default_kind: EntityKind) -> RadarDiscoverySlot:
        raw_strategy = str(raw.get("strategy") or "search_expansion")
        valid_strategies: dict[str, SlotStrategy] = {
            "category": "category",
            "deal_feed": "deal_feed",
            "search_expansion": "search_expansion",
            "changed_collection": "changed_collection",
        }
        strategy: SlotStrategy = valid_strategies.get(raw_strategy, "search_expansion")
        return RadarDiscoverySlot(
            provider_id=str(raw["provider_id"]),
            strategy=strategy,
            query=str(raw["query"]),
            region=str(raw.get("region") or default_region),
            category=str(raw.get("category") or "general"),
            entity_kind=raw.get("entity_kind", default_kind),
            is_exploration=bool(raw.get("is_exploration", True)),
            admission=raw.get("admission", "ALLOWED"),
            page_cursor=str(raw["page_cursor"]) if raw.get("page_cursor") is not None else None,
        )

    @staticmethod
    def _slot_to_dict(
        slot: RadarDiscoverySlot, *, tenant_id: str, plan_id: str, strategy_version: str
    ) -> dict[str, Any]:
        return {
            "slotKey": slot.slot_key(tenant_id, plan_id, strategy_version),
            "provider_id": slot.provider_id,
            "strategy": slot.strategy,
            "query": slot.query,
            "region": slot.region,
            "category": slot.category,
            "entity_kind": slot.entity_kind,
            "is_exploration": slot.is_exploration,
            "admission": slot.admission,
            "page_cursor": slot.page_cursor,
        }

    def _build_initial_slots(
        self,
        *,
        seed_queries: Sequence[str],
        providers: Sequence[str],
        regions: tuple[str, ...],
        categories: tuple[str, ...],
        entity_kind: EntityKind,
        exclusions: FeedbackExclusionSnapshot,
        initial_slots: Sequence[RadarDiscoverySlot] = (),
    ) -> list[RadarDiscoverySlot]:
        excluded_sources = exclusions.excluded_sources
        excluded_cats = exclusions.excluded_categories | exclusions.excluded_tags
        slots: list[RadarDiscoverySlot] = []

        if initial_slots:
            for s in initial_slots:
                if s.provider_id.lower() in excluded_sources:
                    continue
                if s.category.lower() in excluded_cats:
                    continue
                slots.append(s)
        else:
            primary_region = regions[0] if regions else "JP"
            valid_providers = [p for p in providers if p.strip() and p.strip().lower() not in excluded_sources]
            valid_cats = [c for c in categories if c.strip() and c.strip().lower() not in excluded_cats] or ["general"]
            for idx, q in enumerate(seed_queries):
                q_clean = q.strip()
                if not q_clean:
                    continue
                for p in valid_providers:
                    cat = valid_cats[idx % len(valid_cats)]
                    slots.append(
                        RadarDiscoverySlot(
                            provider_id=p,
                            strategy="search_expansion" if idx > 0 else "category",
                            query=q_clean,
                            region=primary_region,
                            category=cat,
                            entity_kind=entity_kind,
                            is_exploration=(idx == 0 or idx % 2 == 1),
                            admission="ALLOWED",
                        )
                    )

        # RAD-003: Guarantee at least 1 explicit exploration slot when slots are non-empty.
        if slots and not any(s.is_exploration for s in slots):
            slots[0] = slots[0].model_copy(update={"is_exploration": True})
        return slots

    def _build_reformulated_next_slots(
        self,
        *,
        current_slots: Sequence[RadarDiscoverySlot],
        outcome: DiscoveryOutcome,
        executed_queries: set[str],
        expansion_queries: Sequence[str],
        providers: Sequence[str],
        regions: tuple[str, ...],
        categories: tuple[str, ...],
        entity_kind: EntityKind,
        exclusions: FeedbackExclusionSnapshot,
        tenant_id: str,
        plan_id: str,
    ) -> list[dict[str, Any]]:
        excluded_sources = exclusions.excluded_sources
        excluded_cats = exclusions.excluded_categories | exclusions.excluded_tags
        next_slots: list[dict[str, Any]] = []
        planned_queries: set[str] = set()

        # 1. Re-queue retryable unexplored slots (e.g. MAX_REQUESTS_REACHED / MAX_EXPLORATION_SLOTS_REACHED),
        #    never re-queuing permanently excluded or denied providers/categories.
        retryable_reasons = {"MAX_REQUESTS_REACHED", "MAX_EXPLORATION_SLOTS_REACHED", "MAX_CANDIDATES_REACHED"}
        slot_by_key = {s.slot_key(tenant_id, plan_id, self.strategy_version): s for s in current_slots}
        for u in outcome.unexplored_slots:
            if u.get("reason") not in retryable_reasons:
                continue
            orig = slot_by_key.get(u.get("slotKey", ""))
            if orig is None:
                continue
            if orig.provider_id.lower() in excluded_sources or orig.category.lower() in excluded_cats:
                continue
            q_low = orig.query.strip().lower()
            if q_low in executed_queries or q_low in planned_queries:
                continue
            planned_queries.add(q_low)
            next_slots.append(
                {
                    "provider_id": orig.provider_id,
                    "strategy": "search_expansion",
                    "query": orig.query,
                    "region": orig.region,
                    "category": orig.category,
                    "entity_kind": orig.entity_kind,
                    "is_exploration": True,
                    "admission": "ALLOWED",
                    "page_cursor": orig.page_cursor,
                }
            )

        # 2. Reformulate from explicit expansion queries not yet executed and not excluded.
        primary_region = regions[0] if regions else "JP"
        valid_providers = [p for p in providers if p.strip() and p.strip().lower() not in excluded_sources]
        valid_cats = [c for c in categories if c.strip() and c.strip().lower() not in excluded_cats] or ["general"]
        for idx, eq in enumerate(expansion_queries):
            q_clean = eq.strip()
            q_low = q_clean.lower()
            if not q_clean or q_low in executed_queries or q_low in planned_queries:
                continue
            if any(tag in q_low for tag in excluded_cats):
                continue
            for p in valid_providers:
                cat = valid_cats[idx % len(valid_cats)]
                planned_queries.add(q_low)
                next_slots.append(
                    {
                        "provider_id": p,
                        "strategy": "search_expansion",
                        "query": q_clean,
                        "region": primary_region,
                        "category": cat,
                        "entity_kind": entity_kind,
                        "is_exploration": True,
                        "admission": "ALLOWED",
                        "page_cursor": None,
                    }
                )
                break  # one slot per expansion query per cycle to keep bounded

        return next_slots

    def run_cycle(
        self,
        *,
        principal: Principal,
        goal_id: str | None,
        plan_id: str,
        goal_revision: int = 1,
        seed_queries: Sequence[str] = (),
        initial_slots: Sequence[RadarDiscoverySlot] = (),
        providers: Sequence[str] = (),
        regions: tuple[str, ...] = ("JP",),
        target_classes: tuple[EntityKind, ...] = ("product",),
        categories: tuple[str, ...] = ("general",),
        expansion_queries: Sequence[str] = (),
        reference_records: Sequence[SourceRecord] = (),
        max_requests: int = 20,
        max_candidates: int = 100,
        max_exploration_slots: int = 10,
        target_currency: str = "JPY",
        min_profit_minor: int | None = None,
        deadline_at: datetime | None = None,
        population_known: bool = False,
        max_quote_age_seconds: int = 86_400,
        wake_envelope: AuthorizedEventWakeEnvelope | None = None,
        excluded_sources: Sequence[str] = (),
        excluded_categories: Sequence[str] = (),
        now: datetime | None = None,
        claim_ttl_seconds: int = 300,
    ) -> AutonomousDiscoveryCycleResult:
        """Run one bounded autonomous discovery cycle with durable PG frontier & feedback exclusions."""
        eval_now = ensure_utc(now, field_name="now") or datetime.now(UTC)
        eff_deadline = ensure_utc(deadline_at, field_name="deadline_at") or (eval_now + timedelta(minutes=15))

        durable_wake_claim: EventOrderingClaim | None = None
        if wake_envelope is not None:
            if (
                wake_envelope.tenant_id,
                wake_envelope.owner_user_id,
                wake_envelope.workspace_id,
            ) != principal.scope_key():
                raise IntelligenceError("CROSS_OWNER_DENIED", "wake envelope principal mismatch", http_status=404)
            if goal_id is not None and wake_envelope.goal_id != goal_id:
                raise IntelligenceError("GOAL_MISMATCH", "wake envelope goal_id mismatch", http_status=400)

            wake_accepted = True
            wake_reject_reason = "DUPLICATE_OR_OUT_OF_ORDER_WAKE"
            if self.durable_ordering is not None:
                stream_kind = f"radar:{wake_envelope.provider}"
                stream_key = f"{plan_id}:{wake_envelope.stream_id}"
                event_key = wake_envelope.dedup_key()
                wake_accepted, dur_reason, dur_claim = self.durable_ordering.claim_ordered_with_token(
                    tenant_id=principal.tenant_id,
                    owner_user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    stream_kind=stream_kind,
                    stream_key=stream_key,
                    event_key=event_key,
                    revision=wake_envelope.sequence,
                    goal_id=goal_id,
                    expected_goal_revision=goal_revision if goal_id is not None else None,
                    plan_id=plan_id,
                    claimed_by="autonomous-discovery-loop",
                    now=eval_now,
                )
                if wake_accepted:
                    durable_wake_claim = dur_claim
                elif dur_reason in {"DUPLICATE_EVENT_KEY", "OUT_OF_ORDER_REVISION"}:
                    wake_reject_reason = "DUPLICATE_OR_OUT_OF_ORDER_WAKE"
                else:
                    wake_reject_reason = f"DURABLE_ORDERING_{dur_reason}"
            else:
                wake_accepted = self.event_ordering.accept(
                    stream_id=wake_envelope.stream_id,
                    event_id=wake_envelope.dedup_key(),
                    sequence=wake_envelope.sequence,
                    scope_key=principal.scope_key(),
                )

            if not wake_accepted:
                prior_dup = self.frontier_store.get_latest_frontier(principal, goal_id=goal_id, plan_id=plan_id)
                exclusions = (
                    self.feedback_port.get_exclusions(principal, goal_id=goal_id)
                    if self.feedback_port is not None
                    else FeedbackExclusionSnapshot()
                )
                fallback_frontier = prior_dup or DiscoveryFrontierRecord(
                    frontier_id=str(uuid7()),
                    tenant_id=principal.tenant_id,
                    owner_user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    goal_id=goal_id,
                    goal_revision=goal_revision,
                    plan_id=plan_id,
                    cycle_number=0,
                    query_revision=0,
                    strategy_version="camp-c-v1",
                    status="COMPLETED_EMPTY",
                    slots_json=[],
                    explored_slots_json=[],
                    unexplored_slots_json=[],
                    candidates_json=[],
                    excluded_reasons_json=[],
                    bias_warnings_json=[],
                    coverage_ratio=0.0,
                    population_known=population_known,
                    actual_cost_micro_usd=0,
                    feedback_version=exclusions.feedback_version,
                    next_plan_json={"nextAction": "IDLE", "reason": wake_reject_reason},
                    created_at=eval_now,
                    updated_at=eval_now,
                )
                return AutonomousDiscoveryCycleResult(
                    frontier=fallback_frontier,
                    plan=None,
                    outcome=None,
                    new_candidates=(),
                    next_action="IDLE",
                    feedback_exclusions=exclusions,
                    searches_executed=0,
                    skipped_reason=wake_reject_reason,
                )

        eff_claim_ttl = max(0, int(claim_ttl_seconds))
        prior = self.frontier_store.get_latest_frontier(principal, goal_id=goal_id, plan_id=plan_id)
        if prior is not None and prior.status == "RUNNING":
            ref_now = max(eval_now, datetime.now(UTC))
            if prior.created_at >= ref_now - timedelta(seconds=eff_claim_ttl):
                raise IntelligenceError(
                    "RADAR_CYCLE_CONFLICT",
                    f"plan '{plan_id}' cycle {prior.cycle_number} is currently running",
                    http_status=409,
                )
        base_exclusions = (
            self.feedback_port.get_exclusions(principal, goal_id=goal_id)
            if self.feedback_port is not None
            else FeedbackExclusionSnapshot()
        )
        from dataclasses import replace as _dc_replace

        exclusions = _dc_replace(
            base_exclusions,
            excluded_sources=frozenset(
                base_exclusions.excluded_sources | {s.strip().lower() for s in excluded_sources if s.strip()}
            ),
            excluded_categories=frozenset(
                base_exclusions.excluded_categories | {c.strip().lower() for c in excluded_categories if c.strip()}
            ),
        )

        # If prior frontier already entered BACKOFF/STOP/IDLE and goal_revision hasn't advanced
        # and no fresh wake arrived, short-circuit with 0 wasted searches!
        if prior is not None:
            prior_next_action = str(prior.next_plan_json.get("nextAction") or "")
            if (
                prior_next_action in {"BACKOFF", "STOP", "IDLE"}
                and prior.goal_revision == goal_revision
                and wake_envelope is None
            ):
                return AutonomousDiscoveryCycleResult(
                    frontier=prior,
                    plan=None,
                    outcome=None,
                    new_candidates=(),
                    next_action=prior_next_action,  # type: ignore[arg-type]
                    feedback_exclusions=exclusions,
                    searches_executed=0,
                    skipped_reason=f"PRIOR_FRONTIER_{prior_next_action}",
                )

        cycle_number = (prior.cycle_number + 1) if prior is not None else 1
        query_revision = (prior.query_revision + 1) if prior is not None else 1
        default_kind: EntityKind = target_classes[0] if target_classes else "product"
        default_region = regions[0] if regions else "JP"

        executed_queries = self._collect_executed_queries(principal, goal_id=goal_id, plan_id=plan_id, prior=prior)

        # Build slots for this cycle: Cycle 1 uses seed/initial slots; Cycle 2+ uses prior next_plan_json.
        slots: list[RadarDiscoverySlot] = []
        if prior is not None and isinstance(prior.next_plan_json.get("slots"), list) and prior.next_plan_json["slots"]:
            excluded_sources_set = exclusions.excluded_sources
            excluded_cats = exclusions.excluded_categories | exclusions.excluded_tags
            for raw_slot in prior.next_plan_json["slots"]:
                if not isinstance(raw_slot, Mapping):
                    continue
                s = self._slot_from_dict(raw_slot, default_region=default_region, default_kind=default_kind)
                if s.provider_id.lower() in excluded_sources_set or s.category.lower() in excluded_cats:
                    continue
                if any(tag in s.query.lower() for tag in excluded_cats):
                    continue
                slots.append(s)
        else:
            slots = self._build_initial_slots(
                seed_queries=seed_queries,
                providers=providers,
                regions=regions,
                categories=categories,
                entity_kind=default_kind,
                exclusions=exclusions,
                initial_slots=initial_slots,
            )

        # Atomic Plan/Cycle Claim BEFORE performing any outbound search/fetch so concurrent calls
        # on the same (tenant_id, plan_id, cycle_number) fail closed with 409 RADAR_CYCLE_CONFLICT.
        claimed = self.frontier_store.claim_cycle(
            principal,
            frontier_id=str(uuid7()),
            goal_id=goal_id,
            goal_revision=goal_revision,
            plan_id=plan_id,
            cycle_number=cycle_number,
            query_revision=query_revision,
            strategy_version=self.strategy_version,
            population_known=population_known,
            feedback_version=exclusions.feedback_version,
            now=eval_now,
            claim_ttl_seconds=eff_claim_ttl,
        )

        # If all candidate slots were filtered out (e.g. by feedback exclusions or exhaustion), enter STOP with 0 searches.
        if not slots:
            stop_next_plan: dict[str, Any] = {
                "nextAction": "STOP",
                "reason": "NO_ELIGIBLE_SLOTS_AFTER_EXCLUSIONS",
                "backoffSeconds": self.default_backoff_seconds,
                "slots": [],
            }
            empty_frontier = self.frontier_store.finalize_claimed_cycle(
                principal,
                DiscoveryFrontierRecord(
                    frontier_id=claimed.frontier_id,
                    tenant_id=principal.tenant_id,
                    owner_user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    goal_id=goal_id,
                    goal_revision=goal_revision,
                    plan_id=plan_id,
                    cycle_number=cycle_number,
                    query_revision=query_revision,
                    strategy_version=self.strategy_version,
                    status="COMPLETED_EMPTY",
                    slots_json=[],
                    explored_slots_json=[],
                    unexplored_slots_json=[],
                    candidates_json=[],
                    excluded_reasons_json=[{"reason": "ALL_SLOTS_FILTERED_BY_EXCLUSIONS"}],
                    bias_warnings_json=["NO_ELIGIBLE_SLOTS_AFTER_EXCLUSIONS"],
                    coverage_ratio=0.0,
                    population_known=population_known,
                    actual_cost_micro_usd=0,
                    feedback_version=exclusions.feedback_version,
                    next_plan_json=stop_next_plan,
                    created_at=claimed.created_at,
                    updated_at=eval_now,
                ),
                expected_query_revision=query_revision,
            )
            if durable_wake_claim is not None and self.durable_ordering is not None:
                self.durable_ordering.mark_succeeded(
                    tenant_id=principal.tenant_id,
                    stream_kind=durable_wake_claim.stream_kind,
                    stream_key=durable_wake_claim.stream_key,
                    event_key=durable_wake_claim.event_key,
                    claim=durable_wake_claim,
                    now=eval_now,
                )
            return AutonomousDiscoveryCycleResult(
                frontier=empty_frontier,
                plan=None,
                outcome=None,
                new_candidates=(),
                next_action="STOP",
                feedback_exclusions=exclusions,
                searches_executed=0,
                skipped_reason="NO_ELIGIBLE_SLOTS_AFTER_EXCLUSIONS",
            )

        radar_plan = RadarDiscoveryPlan(
            plan_id=plan_id,
            tenant_id=principal.tenant_id,
            owner_user_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            goal_revision=goal_revision,
            target_classes=target_classes,
            regions=regions,
            excluded_sources=tuple(sorted(exclusions.excluded_sources)),
            excluded_categories=tuple(sorted(exclusions.excluded_categories | exclusions.excluded_tags)),
            slots=tuple(slots),
            max_requests=max_requests,
            max_candidates=max_candidates,
            max_exploration_slots=max_exploration_slots,
            target_currency=target_currency,
            min_profit_minor=min_profit_minor,
            deadline_at=eff_deadline,
            strategy_version=self.strategy_version,
        )

        begin_cycle_fn = getattr(self.adapter, "begin_cycle_budget_tracking", None)
        if callable(begin_cycle_fn):
            begin_cycle_fn()
        adapter_cost_before = int(getattr(self.adapter, "total_cost_micro_usd", 0) or 0)
        adapter_held_before = int(getattr(self.adapter, "held_unknown_cost_micro_usd", 0) or 0)
        if durable_wake_claim is not None and self.durable_ordering is not None:
            in_flight_ok = self.durable_ordering.mark_in_flight(
                tenant_id=principal.tenant_id,
                stream_kind=durable_wake_claim.stream_kind,
                stream_key=durable_wake_claim.stream_key,
                event_key=durable_wake_claim.event_key,
                claim=durable_wake_claim,
                now=eval_now,
            )
            if not in_flight_ok:
                raise IntelligenceError(
                    "RADAR_CLAIM_OR_AUTHORITY_LOST",
                    "durable ordering CAS rejected IN_FLIGHT transition",
                    http_status=409,
                )
        try:
            outcome = execute_discovery_plan(
                radar_plan,
                principal=principal,
                adapter=self.adapter,
                reference_records=reference_records,
                population_known=population_known,
                max_quote_age_seconds=max_quote_age_seconds,
                now=eval_now,
            )
        except Exception as exc:
            accrued_cost = max(0, int(getattr(self.adapter, "total_cost_micro_usd", 0) or 0) - adapter_cost_before)
            accrued_held = max(
                0, int(getattr(self.adapter, "held_unknown_cost_micro_usd", 0) or 0) - adapter_held_before
            )
            try:
                self.frontier_store.finalize_claimed_cycle(
                    principal,
                    DiscoveryFrontierRecord(
                        frontier_id=claimed.frontier_id,
                        tenant_id=principal.tenant_id,
                        owner_user_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        goal_id=goal_id,
                        goal_revision=goal_revision,
                        plan_id=plan_id,
                        cycle_number=cycle_number,
                        query_revision=query_revision,
                        strategy_version=self.strategy_version,
                        status="FAILED",
                        slots_json=[
                            self._slot_to_dict(
                                s,
                                tenant_id=principal.tenant_id,
                                plan_id=plan_id,
                                strategy_version=self.strategy_version,
                            )
                            for s in slots
                        ],
                        explored_slots_json=[],
                        unexplored_slots_json=[],
                        candidates_json=[],
                        excluded_reasons_json=[{"reason": f"CYCLE_EXECUTION_ERROR:{type(exc).__name__}"}],
                        bias_warnings_json=[],
                        coverage_ratio=0.0,
                        population_known=population_known,
                        actual_cost_micro_usd=accrued_cost,
                        feedback_version=exclusions.feedback_version,
                        next_plan_json={
                            "nextAction": "BACKOFF",
                            "reason": "CYCLE_EXECUTION_FAILED",
                            "heldUnknownCostMicroUsd": accrued_held,
                            "slots": [],
                        },
                        created_at=claimed.created_at,
                        updated_at=eval_now,
                    ),
                    expected_query_revision=query_revision,
                )
            except Exception:
                pass
            if durable_wake_claim is not None and self.durable_ordering is not None:
                try:
                    if accrued_held > 0:
                        self.durable_ordering.mark_unknown(
                            tenant_id=principal.tenant_id,
                            stream_kind=durable_wake_claim.stream_kind,
                            stream_key=durable_wake_claim.stream_key,
                            event_key=durable_wake_claim.event_key,
                            claim=durable_wake_claim,
                            now=eval_now,
                        )
                    else:
                        self.durable_ordering.mark_retryable_failure(
                            tenant_id=principal.tenant_id,
                            stream_kind=durable_wake_claim.stream_kind,
                            stream_key=durable_wake_claim.stream_key,
                            event_key=durable_wake_claim.event_key,
                            claim=durable_wake_claim,
                            now=eval_now,
                        )
                except Exception:
                    pass
            raise

        # Update executed queries with slots explored in this cycle.
        explored_set = set(outcome.explored_slots)
        for s in slots:
            skey = s.slot_key(principal.tenant_id, plan_id, self.strategy_version)
            if skey in explored_set:
                executed_queries.add(s.query.strip().lower())

        # Bounded Frontier Seen-Candidate Lookup: only check current cycle's candidate fingerprints in DB (O(current_cycle)).
        all_candidates = (*outcome.verified_opportunities, *outcome.needs_review)
        current_fingerprints: list[str] = []
        for cand in all_candidates:
            current_fingerprints.append(cand.candidate_key)
            current_fingerprints.append(cand.record_key)
        seen_keys = self.frontier_store.find_seen_candidate_fingerprints(
            principal,
            candidate_fingerprints=current_fingerprints,
            goal_id=goal_id,
            plan_id=plan_id,
            exclude_cycle_number=cycle_number,
        )
        new_candidates: list[RadarCandidateEntry] = []
        candidates_json: list[dict[str, Any]] = []
        for cand in all_candidates:
            is_excluded_by_key = cand.candidate_key.lower() in exclusions.excluded_candidate_keys
            is_new = not is_excluded_by_key and cand.candidate_key not in seen_keys and cand.record_key not in seen_keys
            if is_new:
                new_candidates.append(cand)
            d = cand.to_dict()
            d["isNew"] = is_new
            candidates_json.append(d)

        excluded_reasons_json: list[dict[str, Any]] = [
            {
                "candidateKey": c.candidate_key,
                "sourceId": c.source_id,
                "reason": c.exclusion_reason or "EXCLUDED",
            }
            for c in outcome.excluded_candidates
        ]

        next_slots = self._build_reformulated_next_slots(
            current_slots=slots,
            outcome=outcome,
            executed_queries=executed_queries,
            expansion_queries=expansion_queries,
            providers=providers or tuple(dict.fromkeys(s.provider_id for s in slots)),
            regions=regions,
            categories=categories,
            entity_kind=default_kind,
            exclusions=exclusions,
            tenant_id=principal.tenant_id,
            plan_id=plan_id,
        )

        # Decide next action: zero new evidence transitions to BACKOFF / STOP (no infinite loop!).
        if not new_candidates:
            next_action: NextDiscoveryAction = "STOP" if not next_slots else "BACKOFF"
            next_plan_json: dict[str, Any] = {
                "nextAction": next_action,
                "reason": "ZERO_NEW_EVIDENCE",
                "backoffSeconds": self.default_backoff_seconds,
                "backoffUntil": (eval_now + timedelta(seconds=self.default_backoff_seconds)).isoformat(),
                "slots": [],
            }
        elif next_slots:
            next_action = "CONTINUE"
            next_plan_json = {
                "nextAction": "CONTINUE",
                "reason": "COVERAGE_GAP_AND_EXPANSION_REFORMULATION",
                "slots": next_slots,
            }
        else:
            next_action = "BACKOFF"
            next_plan_json = {
                "nextAction": "BACKOFF",
                "reason": "NO_REMAINING_UNEXPLORED_SLOTS",
                "backoffSeconds": self.default_backoff_seconds,
                "backoffUntil": (eval_now + timedelta(seconds=self.default_backoff_seconds)).isoformat(),
                "slots": [],
            }

        if outcome.held_unknown_cost_micro_usd > 0:
            next_plan_json = {**next_plan_json, "heldUnknownCostMicroUsd": outcome.held_unknown_cost_micro_usd}

        try:
            saved_frontier = self.frontier_store.finalize_claimed_cycle(
                principal,
                DiscoveryFrontierRecord(
                    frontier_id=claimed.frontier_id,
                    tenant_id=principal.tenant_id,
                    owner_user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    goal_id=goal_id,
                    goal_revision=goal_revision,
                    plan_id=plan_id,
                    cycle_number=cycle_number,
                    query_revision=query_revision,
                    strategy_version=self.strategy_version,
                    status=outcome.status,
                    slots_json=[
                        self._slot_to_dict(
                            s, tenant_id=principal.tenant_id, plan_id=plan_id, strategy_version=self.strategy_version
                        )
                        for s in slots
                    ],
                    explored_slots_json=list(outcome.explored_slots),
                    unexplored_slots_json=list(outcome.unexplored_slots),
                    candidates_json=candidates_json,
                    excluded_reasons_json=excluded_reasons_json,
                    bias_warnings_json=list(outcome.bias_warnings),
                    coverage_ratio=outcome.coverage_ratio,
                    population_known=outcome.population_known,
                    actual_cost_micro_usd=outcome.actual_cost_micro_usd,
                    feedback_version=exclusions.feedback_version,
                    next_plan_json=next_plan_json,
                    created_at=claimed.created_at,
                    updated_at=eval_now,
                ),
                expected_query_revision=query_revision,
            )
        except Exception:
            if durable_wake_claim is not None and self.durable_ordering is not None:
                try:
                    self.durable_ordering.mark_unknown(
                        tenant_id=principal.tenant_id,
                        stream_kind=durable_wake_claim.stream_kind,
                        stream_key=durable_wake_claim.stream_key,
                        event_key=durable_wake_claim.event_key,
                        claim=durable_wake_claim,
                        now=eval_now,
                    )
                except Exception:
                    pass
            raise

        if durable_wake_claim is not None and self.durable_ordering is not None:
            if outcome.held_unknown_cost_micro_usd > 0:
                self.durable_ordering.mark_unknown(
                    tenant_id=principal.tenant_id,
                    stream_kind=durable_wake_claim.stream_kind,
                    stream_key=durable_wake_claim.stream_key,
                    event_key=durable_wake_claim.event_key,
                    claim=durable_wake_claim,
                    now=eval_now,
                )
            else:
                self.durable_ordering.mark_succeeded(
                    tenant_id=principal.tenant_id,
                    stream_kind=durable_wake_claim.stream_kind,
                    stream_key=durable_wake_claim.stream_key,
                    event_key=durable_wake_claim.event_key,
                    claim=durable_wake_claim,
                    now=eval_now,
                )

        return AutonomousDiscoveryCycleResult(
            frontier=saved_frontier,
            plan=radar_plan,
            outcome=outcome,
            new_candidates=tuple(new_candidates),
            next_action=next_action,
            feedback_exclusions=exclusions,
            searches_executed=len(outcome.explored_slots),
        )


class AutonomousDiscoveryPlanner:
    """Generates bounded, deduplicated discovery plans incorporating Feedback exclusions and cached evidence."""

    def __init__(self, *, max_sources: int = 5) -> None:
        self._max_sources = max_sources
        self._evidence_cache: dict[str, str] = {}

    def cache_evidence(self, source_url: str, evidence_id: str) -> None:
        self._evidence_cache[source_url] = evidence_id

    def build_plan(
        self,
        *,
        goal_id: str,
        candidates: list[DiscoverySource],
        excluded_tags: frozenset[str] = frozenset(),
    ) -> DiscoveryPlan:
        seen_urls: set[str] = set()
        selected: list[DiscoverySource] = []
        excluded: list[str] = []
        reused: list[str] = []

        ordered = sorted(candidates, key=lambda s: (-s.reliability_score, s.source_id))
        for src in ordered:
            if src.url in seen_urls:
                continue
            seen_urls.add(src.url)
            if excluded_tags and (src.tags & excluded_tags):
                excluded.append(src.source_id)
                continue
            if src.url in self._evidence_cache:
                reused.append(self._evidence_cache[src.url])
                continue
            if len(selected) < self._max_sources:
                selected.append(src)

        return DiscoveryPlan(
            goal_id=goal_id,
            selected_sources=tuple(selected),
            excluded_sources=tuple(excluded),
            reused_evidence_ids=tuple(reused),
        )

    def create_loop(
        self,
        *,
        frontier_store: DiscoveryFrontierStore,
        adapter: RadarProviderAdapter,
        feedback_port: FeedbackPort | None = None,
        event_ordering: EventOrderingGuard | None = None,
    ) -> AutonomousDiscoveryLoop:
        """Instantiate an AutonomousDiscoveryLoop wired to this planner."""
        return AutonomousDiscoveryLoop(
            frontier_store=frontier_store,
            adapter=adapter,
            feedback_port=feedback_port,
            planner=self,
            event_ordering=event_ordering,
        )

    @staticmethod
    def authorize_watch_modification(*, approved_by_human: bool) -> bool:
        """Explicit Watch condition modifications require human approval."""
        return approved_by_human


@dataclass(frozen=True, slots=True)
class EventOrderingClaim:
    """Durable CAS claim lease token returned by PostgresEventOrderingAuthority (R9-03)."""

    tenant_id: str
    owner_user_id: str
    workspace_id: str
    stream_kind: str
    stream_key: str
    event_key: str
    claim_token: str
    claim_epoch: int
    goal_id: str | None
    goal_revision: int | None
    restore_incarnation: int


class PostgresEventOrderingAuthority:
    """Durable PostgreSQL CAS event ordering, deduplication, and Goal revision authority (R6/R8-08/R9-03 / SPEC-GAP-0064).

    - Enforces strict DB persistent_goals revision & non-terminal/non-paused state when goal_id is bound.
    - Enforces restore_incarnation fence from agent.schema_control.
    - Binds (owner_user_id, workspace_id, goal_id, goal_revision, restore_incarnation, claim_token, claim_epoch)
      to every state transition via expected-state CAS so stale workers can NEVER overwrite SUCCEEDED/UNKNOWN.
    - Re-verifies watermark, owner/workspace, goal revision, and restore_incarnation on RETRYABLE_FAILURE reclaim.
    - Protects undetermined effects (CLAIMED/IN_FLIGHT/UNKNOWN) from TTL purge so they are never re-executed.
    """

    _ALLOWED_TRANSITIONS: ClassVar[dict[str, tuple[str, ...]]] = {
        "IN_FLIGHT": ("CLAIMED",),
        "SUCCEEDED": ("CLAIMED", "IN_FLIGHT"),
        "RETRYABLE_FAILURE": ("CLAIMED", "IN_FLIGHT"),
        "UNKNOWN": ("CLAIMED", "IN_FLIGHT"),
    }

    def __init__(self, db: Database) -> None:
        self._db = db

    def claim_ordered(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        revision: int,
        goal_id: str | None = None,
        expected_goal_revision: int | None = None,
        plan_id: str | None = None,
        expected_restore_incarnation: int | None = None,
        allow_same_revision_distinct_events: bool = True,
        claimed_by: str | None = None,
        ttl_days: int = 90,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        ok, reason, _ = self.claim_ordered_with_token(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            stream_kind=stream_kind,
            stream_key=stream_key,
            event_key=event_key,
            revision=revision,
            goal_id=goal_id,
            expected_goal_revision=expected_goal_revision,
            plan_id=plan_id,
            expected_restore_incarnation=expected_restore_incarnation,
            allow_same_revision_distinct_events=allow_same_revision_distinct_events,
            claimed_by=claimed_by,
            ttl_days=ttl_days,
            now=now,
        )
        return ok, reason

    def claim_ordered_with_token(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        revision: int,
        goal_id: str | None = None,
        expected_goal_revision: int | None = None,
        plan_id: str | None = None,
        expected_restore_incarnation: int | None = None,
        allow_same_revision_distinct_events: bool = True,
        claimed_by: str | None = None,
        ttl_days: int = 90,
        now: datetime | None = None,
    ) -> tuple[bool, str, EventOrderingClaim | None]:
        if revision < 0:
            return False, "INVALID_REVISION", None
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        exp = eval_now + timedelta(days=max(1, min(int(ttl_days), 365)))
        sk = stream_kind[:64]
        skey = stream_key[:256]
        ekey = event_key[:256]
        worker_label = (claimed_by or "radar-worker")[:128]
        token = secrets.token_hex(16)

        with self._db.tx(tenant=tenant_id) as conn:
            inc_row = conn.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
            cur_incarnation = int(inc_row["restore_incarnation"]) if inc_row is not None else 1
            if expected_restore_incarnation is not None and int(expected_restore_incarnation) != cur_incarnation:
                return False, "RESTORE_INCARNATION_MISMATCH", None

            resolved_goal_rev: int | None = None
            if goal_id is not None:
                grow = conn.execute(
                    """
                    SELECT revision, state
                      FROM agent.persistent_goals
                     WHERE tenant_id = %s::uuid
                       AND id = %s::uuid
                       AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid
                    """,
                    (tenant_id, goal_id, owner_user_id, workspace_id),
                ).fetchone()
                if grow is None:
                    return False, "GOAL_NOT_FOUND", None
                gstate = str(grow["state"] or "").upper()
                if gstate in ("CANCELLED", "COMPLETED", "FAILED"):
                    return False, "GOAL_TERMINAL", None
                if gstate == "PAUSED":
                    return False, "GOAL_PAUSED", None
                db_goal_rev = int(grow["revision"])
                if expected_goal_revision is not None:
                    if int(expected_goal_revision) != db_goal_rev:
                        return False, "STALE_GOAL_REVISION", None
                elif int(revision) < db_goal_rev:
                    return False, "STALE_GOAL_REVISION", None
                resolved_goal_rev = db_goal_rev

            # Check existing seen key lifecycle first (supports safe retry from RETRYABLE_FAILURE with full re-verification).
            existing_seen = conn.execute(
                """
                SELECT state, owner_user_id::text, workspace_id::text, goal_id::text,
                       goal_revision, attempt_count, restore_incarnation, claim_epoch
                  FROM agent.event_ordering_seen_keys
                 WHERE tenant_id = %s::uuid AND stream_kind = %s AND stream_key = %s AND event_key = %s
                   FOR UPDATE
                """,
                (tenant_id, sk, skey, ekey),
            ).fetchone()
            if existing_seen is not None:
                if str(existing_seen["owner_user_id"]) != str(owner_user_id) or str(
                    existing_seen["workspace_id"]
                ) != str(workspace_id):
                    return False, "SCOPE_MISMATCH", None
                st = str(existing_seen["state"] or "SUCCEEDED")
                if st == "RETRYABLE_FAILURE":
                    # R9-03: Re-verify restore_incarnation, goal_id/goal_revision, and watermark before reclaim!
                    if int(existing_seen["restore_incarnation"]) != cur_incarnation:
                        return False, "RESTORE_INCARNATION_MISMATCH", None
                    stored_gid = existing_seen.get("goal_id")
                    stored_grev = existing_seen.get("goal_revision")
                    if stored_gid is not None:
                        if str(stored_gid) != str(goal_id or ""):
                            return False, "GOAL_MISMATCH", None
                        if (
                            stored_grev is not None
                            and resolved_goal_rev is not None
                            and int(stored_grev) != int(resolved_goal_rev)
                        ):
                            return False, "STALE_GOAL_REVISION", None
                    wm_cur = conn.execute(
                        """
                        SELECT last_revision, owner_user_id::text, workspace_id::text, restore_incarnation
                          FROM agent.event_ordering_watermarks
                         WHERE tenant_id = %s::uuid AND stream_kind = %s AND stream_key = %s
                           FOR SHARE
                        """,
                        (tenant_id, sk, skey),
                    ).fetchone()
                    if wm_cur is not None:
                        if str(wm_cur["owner_user_id"]) != str(owner_user_id) or str(wm_cur["workspace_id"]) != str(
                            workspace_id
                        ):
                            return False, "SCOPE_MISMATCH", None
                        if int(wm_cur["restore_incarnation"]) > cur_incarnation:
                            return False, "RESTORE_INCARNATION_MISMATCH", None
                        wm_rev = int(wm_cur["last_revision"])
                        if int(revision) < wm_rev or (
                            not allow_same_revision_distinct_events and int(revision) == wm_rev
                        ):
                            return False, "OUT_OF_ORDER_REVISION", None

                    cur_epoch = int(existing_seen.get("claim_epoch") or 1)
                    reclaimed = conn.execute(
                        """
                        UPDATE agent.event_ordering_seen_keys
                           SET state = 'CLAIMED',
                               claim_token = %s,
                               claim_epoch = claim_epoch + 1,
                               claimed_by = %s,
                               attempt_count = attempt_count + 1,
                               restore_incarnation = %s,
                               updated_at = %s,
                               expires_at = %s
                         WHERE tenant_id = %s::uuid
                           AND stream_kind = %s
                           AND stream_key = %s
                           AND event_key = %s
                           AND state = 'RETRYABLE_FAILURE'
                           AND claim_epoch = %s
                        RETURNING claim_epoch
                        """,
                        (token, worker_label, cur_incarnation, eval_now, exp, tenant_id, sk, skey, ekey, cur_epoch),
                    ).fetchone()
                    if reclaimed is None:
                        return False, "EVENT_IN_FLIGHT", None
                    return (
                        True,
                        "RETRY_CLAIMED",
                        EventOrderingClaim(
                            tenant_id=tenant_id,
                            owner_user_id=owner_user_id,
                            workspace_id=workspace_id,
                            stream_kind=sk,
                            stream_key=skey,
                            event_key=ekey,
                            claim_token=token,
                            claim_epoch=int(reclaimed["claim_epoch"]),
                            goal_id=goal_id,
                            goal_revision=resolved_goal_rev,
                            restore_incarnation=cur_incarnation,
                        ),
                    )
                if st == "UNKNOWN":
                    return False, "EVENT_EFFECT_UNKNOWN", None
                if st in ("CLAIMED", "IN_FLIGHT"):
                    return False, "EVENT_IN_FLIGHT", None
                return False, "DUPLICATE_EVENT_KEY", None

            # Atomic watermark CAS: verify owner/workspace match and monotonic revision/incarnation.
            op = "<=" if allow_same_revision_distinct_events else "<"
            wm = conn.execute(
                f"""
                INSERT INTO agent.event_ordering_watermarks(
                  tenant_id, owner_user_id, workspace_id, stream_kind, stream_key,
                  last_revision, last_event_id, goal_id, goal_revision, restore_incarnation, updated_at, expires_at
                )
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, %s::uuid, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, stream_kind, stream_key) DO UPDATE
                   SET last_revision = EXCLUDED.last_revision,
                       last_event_id = EXCLUDED.last_event_id,
                       goal_id = COALESCE(EXCLUDED.goal_id, agent.event_ordering_watermarks.goal_id),
                       goal_revision = COALESCE(EXCLUDED.goal_revision, agent.event_ordering_watermarks.goal_revision),
                       restore_incarnation = EXCLUDED.restore_incarnation,
                       updated_at = EXCLUDED.updated_at,
                       expires_at = EXCLUDED.expires_at
                 WHERE agent.event_ordering_watermarks.owner_user_id = EXCLUDED.owner_user_id
                   AND agent.event_ordering_watermarks.workspace_id = EXCLUDED.workspace_id
                   AND agent.event_ordering_watermarks.last_revision {op} EXCLUDED.last_revision
                   AND agent.event_ordering_watermarks.restore_incarnation <= EXCLUDED.restore_incarnation
                RETURNING last_revision
                """,
                (
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    sk,
                    skey,
                    int(revision),
                    ekey,
                    goal_id,
                    resolved_goal_rev if resolved_goal_rev is not None else (int(revision) if goal_id else None),
                    cur_incarnation,
                    eval_now,
                    exp,
                ),
            ).fetchone()
            if wm is None:
                return False, "OUT_OF_ORDER_REVISION", None

            seen = conn.execute(
                """
                INSERT INTO agent.event_ordering_seen_keys(
                  tenant_id, owner_user_id, workspace_id, stream_kind, stream_key, event_key, revision,
                  state, claim_token, claim_epoch, claimed_by, plan_id, goal_id, goal_revision,
                  restore_incarnation, attempt_count, created_at, updated_at, expires_at
                )
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, 'CLAIMED', %s, 1, %s, %s, %s::uuid, %s, %s, 1, %s, %s, %s)
                ON CONFLICT DO NOTHING
                RETURNING claim_epoch
                """,
                (
                    tenant_id,
                    owner_user_id,
                    workspace_id,
                    sk,
                    skey,
                    ekey,
                    int(revision),
                    token,
                    worker_label,
                    plan_id[:128] if plan_id else None,
                    goal_id,
                    resolved_goal_rev,
                    cur_incarnation,
                    eval_now,
                    eval_now,
                    exp,
                ),
            ).fetchone()
            if seen is None:
                return False, "DUPLICATE_EVENT_KEY", None
        return (
            True,
            "ACCEPTED",
            EventOrderingClaim(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                stream_kind=sk,
                stream_key=skey,
                event_key=ekey,
                claim_token=token,
                claim_epoch=int(seen["claim_epoch"]),
                goal_id=goal_id,
                goal_revision=resolved_goal_rev,
                restore_incarnation=cur_incarnation,
            ),
        )

    def _transition_state(
        self,
        *,
        tenant_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        new_state: str,
        claim: EventOrderingClaim | None = None,
        claim_token: str | None = None,
        claim_epoch: int | None = None,
        owner_user_id: str | None = None,
        workspace_id: str | None = None,
        goal_id: str | None = None,
        expected_goal_revision: int | None = None,
        expected_restore_incarnation: int | None = None,
        expected_states: tuple[str, ...] | None = None,
        verify_goal_active: bool = False,
        now: datetime | None = None,
    ) -> bool:
        """Expected-state + claim_token/claim_epoch + scope/goal/incarnation CAS state transition (R9-03)."""
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        eff_token = claim.claim_token if claim is not None else claim_token
        eff_epoch = claim.claim_epoch if claim is not None else claim_epoch
        eff_owner = claim.owner_user_id if claim is not None else owner_user_id
        eff_ws = claim.workspace_id if claim is not None else workspace_id
        eff_gid = claim.goal_id if claim is not None else goal_id
        eff_grev = claim.goal_revision if claim is not None else expected_goal_revision
        eff_inc = claim.restore_incarnation if claim is not None else expected_restore_incarnation
        allowed_prev = expected_states or self._ALLOWED_TRANSITIONS.get(new_state, ("CLAIMED", "IN_FLIGHT"))

        with self._db.tx(tenant=tenant_id) as conn:
            if eff_inc is not None:
                inc_row = conn.execute("SELECT restore_incarnation FROM agent.schema_control").fetchone()
                cur_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 1
                if cur_inc != int(eff_inc):
                    return False

            if verify_goal_active and eff_gid is not None and eff_owner is not None and eff_ws is not None:
                grow = conn.execute(
                    """
                    SELECT revision, state
                      FROM agent.persistent_goals
                     WHERE tenant_id = %s::uuid
                       AND id = %s::uuid
                       AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid
                    """,
                    (tenant_id, eff_gid, eff_owner, eff_ws),
                ).fetchone()
                if grow is None:
                    return False
                gstate = str(grow["state"] or "").upper()
                if gstate in ("CANCELLED", "COMPLETED", "FAILED", "PAUSED"):
                    return False
                if eff_grev is not None and int(grow["revision"]) != int(eff_grev):
                    return False

            clauses = [
                "tenant_id = %s::uuid",
                "stream_kind = %s",
                "stream_key = %s",
                "event_key = %s",
                "state = ANY(%s)",
            ]
            params: list[Any] = [
                new_state,
                eval_now,
                tenant_id,
                stream_kind[:64],
                stream_key[:256],
                event_key[:256],
                list(allowed_prev),
            ]
            if eff_token is not None:
                clauses.append("claim_token = %s")
                params.append(eff_token)
            if eff_epoch is not None:
                clauses.append("claim_epoch = %s")
                params.append(int(eff_epoch))
            if eff_owner is not None:
                clauses.append("owner_user_id = %s::uuid")
                params.append(eff_owner)
            if eff_ws is not None:
                clauses.append("workspace_id = %s::uuid")
                params.append(eff_ws)
            if eff_gid is not None:
                clauses.append("goal_id = %s::uuid")
                params.append(eff_gid)
            if eff_inc is not None:
                clauses.append("restore_incarnation = %s")
                params.append(int(eff_inc))

            res = conn.execute(
                f"UPDATE agent.event_ordering_seen_keys SET state = %s, updated_at = %s WHERE {' AND '.join(clauses)}",
                tuple(params),
            )
        return int(res.rowcount or 0) > 0

    def mark_in_flight(
        self,
        *,
        tenant_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        claim: EventOrderingClaim | None = None,
        claim_token: str | None = None,
        claim_epoch: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        return self._transition_state(
            tenant_id=tenant_id,
            stream_kind=stream_kind,
            stream_key=stream_key,
            event_key=event_key,
            new_state="IN_FLIGHT",
            claim=claim,
            claim_token=claim_token,
            claim_epoch=claim_epoch,
            verify_goal_active=True,
            now=now,
        )

    def mark_succeeded(
        self,
        *,
        tenant_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        claim: EventOrderingClaim | None = None,
        claim_token: str | None = None,
        claim_epoch: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        return self._transition_state(
            tenant_id=tenant_id,
            stream_kind=stream_kind,
            stream_key=stream_key,
            event_key=event_key,
            new_state="SUCCEEDED",
            claim=claim,
            claim_token=claim_token,
            claim_epoch=claim_epoch,
            verify_goal_active=False,
            now=now,
        )

    def mark_retryable_failure(
        self,
        *,
        tenant_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        claim: EventOrderingClaim | None = None,
        claim_token: str | None = None,
        claim_epoch: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        return self._transition_state(
            tenant_id=tenant_id,
            stream_kind=stream_kind,
            stream_key=stream_key,
            event_key=event_key,
            new_state="RETRYABLE_FAILURE",
            claim=claim,
            claim_token=claim_token,
            claim_epoch=claim_epoch,
            verify_goal_active=False,
            now=now,
        )

    def mark_unknown(
        self,
        *,
        tenant_id: str,
        stream_kind: str,
        stream_key: str,
        event_key: str,
        claim: EventOrderingClaim | None = None,
        claim_token: str | None = None,
        claim_epoch: int | None = None,
        now: datetime | None = None,
    ) -> bool:
        return self._transition_state(
            tenant_id=tenant_id,
            stream_kind=stream_kind,
            stream_key=stream_key,
            event_key=event_key,
            new_state="UNKNOWN",
            claim=claim,
            claim_token=claim_token,
            claim_epoch=claim_epoch,
            verify_goal_active=False,
            now=now,
        )

    def purge_expired(self, *, now: datetime | None = None, purge_watermarks: bool = False) -> tuple[int, int]:
        """Purge expired terminal seen_keys while protecting undetermined effects (CLAIMED/IN_FLIGHT/UNKNOWN) and watermarks (R8-08/R9-03)."""
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        with self._db.tx() as conn:
            r1 = conn.execute(
                "DELETE FROM agent.event_ordering_seen_keys"
                " WHERE expires_at <= %s"
                "   AND state NOT IN ('CLAIMED', 'IN_FLIGHT', 'UNKNOWN')",
                (eval_now,),
            )
            wm_deleted = 0
            if purge_watermarks:
                r2 = conn.execute(
                    "DELETE FROM agent.event_ordering_watermarks WHERE expires_at <= %s",
                    (eval_now,),
                )
                wm_deleted = int(r2.rowcount or 0)
        return int(r1.rowcount or 0), wm_deleted
