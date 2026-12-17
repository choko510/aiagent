"""Typed Feedback Learning with scope isolation, CAS versioning, undo/revoke, expiry, tombstones, and deterministic retrieval (BE-08, BE-13, BE-14, CAMP-B R7)."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class FeedbackIntent(StrEnum):
    PREFERENCE = "preference"
    CORRECTION = "correction"
    RATING = "rating"
    EXCLUSION = "exclusion"


class FeedbackScope(StrEnum):
    TASK = "task"
    WATCH = "watch"
    PROJECT = "project"
    WORKSPACE = "workspace"
    USER = "user"


class FeedbackError(ValueError):
    """Raised on CAS mismatch, invalid scope, tombstone resurrection, or immutable-evidence violation."""


_SCOPE_PRECEDENCE: dict[FeedbackScope, int] = {
    FeedbackScope.USER: 1,
    FeedbackScope.WORKSPACE: 2,
    FeedbackScope.PROJECT: 3,
    FeedbackScope.WATCH: 4,
    FeedbackScope.TASK: 5,
}

_VALID_CONSUMER_KINDS: frozenset[str] = frozenset({"runtime", "camp_c_goal", "skill_selector"})

ScopeValidator = Callable[[str, str, str, FeedbackScope, str], bool]


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def _iso_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    s = str(value).strip()
    return s or None


@dataclass(frozen=True, slots=True)
class FeedbackProvenance:
    tenant_id: str
    user_id: str
    source_task_id: str | None = None
    evidence_id: str | None = None
    reason: str = ""


@dataclass(frozen=True, slots=True)
class FeedbackEntry:
    entry_id: str
    key: str
    intent: FeedbackIntent
    scope: FeedbackScope
    scope_id: str
    value: Any
    version: int
    provenance: FeedbackProvenance
    active: bool = True
    content_hash: str = ""
    prior_version: int | None = None
    expires_at: str | None = None
    priority: int = 50
    revoked_at: str | None = None


@dataclass(frozen=True, slots=True)
class FeedbackApplication:
    entry_id: str
    key: str
    version: int
    consumer_task_id: str
    scope_matched: FeedbackScope


class FeedbackLearningStore:
    """Authoritative deterministic store for explicit user feedback (Mem0 is never authoritative)."""

    def __init__(self) -> None:
        self._entries: dict[str, list[FeedbackEntry]] = {}
        self._applications: list[FeedbackApplication] = []
        self._seq = 0

    def _slot(self, tenant_id: str, scope: FeedbackScope, scope_id: str, key: str) -> str:
        return f"{tenant_id}|{scope.value}|{scope_id}|{key}"

    @staticmethod
    def _hash_payload(intent: FeedbackIntent, key: str, value: Any) -> str:
        raw = json.dumps({"intent": intent.value, "key": key, "value": value}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def record(
        self,
        *,
        key: str,
        intent: FeedbackIntent,
        scope: FeedbackScope,
        scope_id: str,
        value: Any,
        provenance: FeedbackProvenance,
        expected_version: int | None = None,
        mutates_evidence: bool = False,
        expires_at: str | None = None,
        priority: int = 50,
        revoked_at: str | None = None,
    ) -> FeedbackEntry:
        if mutates_evidence:
            raise FeedbackError("feedback learning must never mutate immutable Evidence records")
        if not key.strip() or not scope_id.strip():
            raise FeedbackError("key and scope_id must be non-empty")

        slot = self._slot(provenance.tenant_id, scope, scope_id, key)
        history = self._entries.get(slot, [])
        current_version = history[-1].version if history else 0

        if expected_version is not None and expected_version != current_version:
            raise FeedbackError(f"CAS mismatch for {key!r}: expected version {expected_version}, got {current_version}")

        digest = self._hash_payload(intent, key, value)
        # Duplicate detection: return existing active entry unchanged
        if history and history[-1].active and history[-1].content_hash == digest:
            return history[-1]

        self._seq += 1
        entry = FeedbackEntry(
            entry_id=f"fb-{self._seq:06d}",
            key=key,
            intent=intent,
            scope=scope,
            scope_id=scope_id,
            value=value,
            version=current_version + 1,
            provenance=provenance,
            active=True,
            content_hash=digest,
            prior_version=current_version if current_version > 0 else None,
            expires_at=expires_at,
            priority=priority,
            revoked_at=revoked_at,
        )
        history.append(entry)
        self._entries[slot] = history
        return entry

    def undo(
        self, *, tenant_id: str, scope: FeedbackScope, scope_id: str, key: str, expected_version: int
    ) -> FeedbackEntry | None:
        """Revert the latest revision and restore prior state (or deactivate if v1)."""
        slot = self._slot(tenant_id, scope, scope_id, key)
        history = self._entries.get(slot, [])
        if not history:
            raise FeedbackError(f"no feedback entry found for {key!r}")
        latest = history[-1]
        if latest.version != expected_version:
            raise FeedbackError(f"CAS mismatch on undo: expected {expected_version}, got {latest.version}")

        self._seq += 1
        if len(history) >= 2 and history[-2].active:
            prev = history[-2]
            restored = FeedbackEntry(
                entry_id=f"fb-{self._seq:06d}",
                key=key,
                intent=prev.intent,
                scope=scope,
                scope_id=scope_id,
                value=prev.value,
                version=latest.version + 1,
                provenance=prev.provenance,
                active=True,
                content_hash=prev.content_hash,
                prior_version=latest.version,
                expires_at=prev.expires_at,
                priority=prev.priority,
                revoked_at=None,
            )
            history.append(restored)
            return restored

        revoked = FeedbackEntry(
            entry_id=f"fb-{self._seq:06d}",
            key=key,
            intent=latest.intent,
            scope=scope,
            scope_id=scope_id,
            value=None,
            version=latest.version + 1,
            provenance=latest.provenance,
            active=False,
            content_hash="",
            prior_version=latest.version,
            expires_at=latest.expires_at,
            priority=latest.priority,
        )
        history.append(revoked)
        return None

    def resolve_deterministic(
        self,
        *,
        tenant_id: str,
        scopes: dict[FeedbackScope, str],
        consumer_task_id: str,
    ) -> dict[str, FeedbackEntry]:
        """Deterministically resolve active feedback for the exact scope chain (most specific scope wins)."""
        now = datetime.now(UTC)
        resolved: dict[str, FeedbackEntry] = {}
        ordered_scopes = sorted(scopes.items(), key=lambda kv: _SCOPE_PRECEDENCE[kv[0]])
        for scope, scope_id in ordered_scopes:
            prefix = f"{tenant_id}|{scope.value}|{scope_id}|"
            for slot, history in self._entries.items():
                if not slot.startswith(prefix) or not history:
                    continue
                latest = history[-1]
                if not latest.active or latest.revoked_at is not None:
                    resolved.pop(latest.key, None)
                    continue
                if latest.expires_at is not None:
                    exp_dt = (
                        latest.expires_at
                        if isinstance(latest.expires_at, datetime)
                        else datetime.fromisoformat(str(latest.expires_at).replace("Z", "+00:00"))
                    )
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=UTC)
                    if exp_dt <= now:
                        continue
                resolved[latest.key] = latest
        for entry in resolved.values():
            self._applications.append(
                FeedbackApplication(
                    entry_id=entry.entry_id,
                    key=entry.key,
                    version=entry.version,
                    consumer_task_id=consumer_task_id,
                    scope_matched=entry.scope,
                )
            )
        return resolved

    def application_history(self, consumer_task_id: str | None = None) -> list[FeedbackApplication]:
        if consumer_task_id is None:
            return list(self._applications)
        return [a for a in self._applications if a.consumer_task_id == consumer_task_id]


def format_feedback_prompt(entries: dict[str, FeedbackEntry]) -> str:
    """Formats deterministic active user feedback into a bounded system-prompt block for ModelGateway."""
    if not entries:
        return ""
    lines = ["[Active User Feedback Preferences — deterministic scope-resolved]"]
    for key in sorted(entries):
        e = entries[key]
        lines.append(f"- ({e.scope.value}/{e.intent.value}) {e.key}: {json.dumps(e.value, ensure_ascii=False)}")
    return "\n".join(lines)


class PostgresFeedbackLearningStore:
    """PostgreSQL-backed authoritative Feedback Learning store with strict tenant+owner+workspace isolation (R2-03, CAMP-B R7)."""

    def __init__(self, conn: Any, *, scope_validator: ScopeValidator | None = None) -> None:
        self._conn = conn
        self._scope_validator = scope_validator

    def validate_scope_ownership(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scope: FeedbackScope,
        scope_id: str,
        conn: Any = None,
    ) -> None:
        """Enforces that a principal can only access/write feedback within scopes that exist and they own (fail closed)."""
        db_conn = conn if conn is not None else self._conn
        if not scope_id or not scope_id.strip():
            raise PermissionError("scope_id must be non-empty")

        if scope == FeedbackScope.USER:
            if scope_id != owner_user_id:
                raise PermissionError("cannot access another user's feedback scope")
            return

        if scope == FeedbackScope.WORKSPACE:
            if scope_id != workspace_id:
                raise PermissionError("cannot access another workspace's feedback scope")
            return

        if scope == FeedbackScope.TASK:
            if not _is_uuid(scope_id):
                raise PermissionError("task scope not owned by caller")
            row = db_conn.execute(
                """
                SELECT 1 FROM agent.tasks
                 WHERE tenant_id = %s::uuid AND id = %s::uuid
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                """,
                (tenant_id, scope_id, owner_user_id, workspace_id),
            ).fetchone()
            if row is None:
                raise PermissionError("task scope not owned by caller")
            return

        if scope in (FeedbackScope.PROJECT, FeedbackScope.WATCH):
            if self._scope_validator is not None:
                if not bool(self._scope_validator(tenant_id, owner_user_id, workspace_id, scope, scope_id)):
                    raise PermissionError(f"{scope.value} scope {scope_id!r} denied by scope validator")
                return

            if scope == FeedbackScope.PROJECT:
                priv_dp = db_conn.execute(
                    "SELECT to_regclass('agent.dev_projects') IS NOT NULL "
                    "AND has_table_privilege(current_user, 'agent.dev_projects', 'SELECT') AS ok"
                ).fetchone()
                if priv_dp and priv_dp["ok"]:
                    row = db_conn.execute(
                        """
                        SELECT 1 FROM agent.dev_projects
                         WHERE tenant_id = %s::uuid AND id = %s
                           AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                        """,
                        (tenant_id, scope_id, owner_user_id, workspace_id),
                    ).fetchone()
                    if row is not None:
                        return
                if _is_uuid(scope_id):
                    goal_row = db_conn.execute(
                        """
                        SELECT 1 FROM agent.persistent_goals
                         WHERE tenant_id = %s::uuid AND id = %s::uuid
                           AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                        """,
                        (tenant_id, scope_id, owner_user_id, workspace_id),
                    ).fetchone()
                    if goal_row is not None:
                        return
                raise PermissionError("project scope not found or not owned by caller")

            # FeedbackScope.WATCH
            priv_aw = db_conn.execute(
                "SELECT to_regclass('agent.automation_watches') IS NOT NULL "
                "AND has_table_privilege(current_user, 'agent.automation_watches', 'SELECT') AS ok"
            ).fetchone()
            if priv_aw and priv_aw["ok"]:
                row = db_conn.execute(
                    """
                    SELECT 1 FROM agent.automation_watches
                     WHERE tenant_id = %s::uuid AND watch_id = %s
                       AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                    """,
                    (tenant_id, scope_id, owner_user_id, workspace_id),
                ).fetchone()
                if row is not None:
                    return
            if _is_uuid(scope_id):
                goal_row = db_conn.execute(
                    """
                    SELECT 1 FROM agent.persistent_goals
                     WHERE tenant_id = %s::uuid AND id = %s::uuid
                       AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                    """,
                    (tenant_id, scope_id, owner_user_id, workspace_id),
                ).fetchone()
                if goal_row is not None:
                    return
            raise PermissionError("watch scope not found or not owned by caller")

        raise PermissionError(f"unsupported feedback scope: {scope!r}")

    def record(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        key: str,
        intent: FeedbackIntent,
        scope: FeedbackScope,
        scope_id: str,
        value: Any,
        expected_version: int | None = None,
        source_task_id: str | None = None,
        evidence_id: str | None = None,
        reason: str = "",
        mutates_evidence: bool = False,
        expires_at: str | datetime | None = None,
        priority: int = 50,
        revoked_at: str | datetime | None = None,
        allow_recreate_tombstoned: bool = False,
    ) -> FeedbackEntry:
        if mutates_evidence:
            raise FeedbackError("feedback learning must never mutate immutable Evidence records")
        if not key.strip() or not scope_id.strip():
            raise FeedbackError("key and scope_id must be non-empty")

        self.validate_scope_ownership(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scope=scope,
            scope_id=scope_id,
        )

        # Check durable tombstone: restore/replay cannot resurrect erased feedback
        tomb_row = self._conn.execute(
            """
            SELECT erased_version
              FROM agent.feedback_tombstones
             WHERE tenant_id = %s::uuid AND scope = %s AND scope_id = %s AND entry_key = %s
            """,
            (tenant_id, scope.value, scope_id, key),
        ).fetchone()
        erased_ver = int(tomb_row["erased_version"]) if tomb_row is not None else 0
        if erased_ver > 0 and not allow_recreate_tombstoned:
            raise FeedbackError(f"feedback entry {key!r} is tombstoned and cannot be resurrected")

        exp_iso = _iso_or_none(expires_at)
        rev_iso = _iso_or_none(revoked_at)
        digest = FeedbackLearningStore._hash_payload(intent, key, value)
        row = self._conn.execute(
            """
            SELECT entry_id::text AS entry_id, version, active, content_hash, prior_version,
                   expires_at, priority, revoked_at,
                   (expires_at IS NOT NULL AND expires_at <= now()) AS is_expired
              FROM agent.feedback_learning_entries
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND scope = %s AND scope_id = %s AND entry_key = %s
             ORDER BY version DESC
             LIMIT 1
            """,
            (tenant_id, owner_user_id, workspace_id, scope.value, scope_id, key),
        ).fetchone()
        cur_ver = int(row["version"]) if row is not None else 0
        if expected_version is not None and expected_version != cur_ver:
            raise FeedbackError(f"CAS mismatch for {key!r}: expected version {expected_version}, got {cur_ver}")

        if (
            row is not None
            and bool(row["active"])
            and row["revoked_at"] is None
            and not bool(row["is_expired"])
            and rev_iso is None
            and str(row["content_hash"]) == digest
            and int(row["priority"]) == int(priority)
            and _iso_or_none(row["expires_at"]) == exp_iso
        ):
            return FeedbackEntry(
                entry_id=str(row["entry_id"]),
                key=key,
                intent=intent,
                scope=scope,
                scope_id=scope_id,
                value=value,
                version=cur_ver,
                provenance=FeedbackProvenance(tenant_id, owner_user_id, source_task_id, evidence_id, reason),
                active=True,
                content_hash=digest,
                prior_version=row["prior_version"],
                expires_at=_iso_or_none(row["expires_at"]),
                priority=int(row["priority"]),
                revoked_at=_iso_or_none(row["revoked_at"]),
            )

        base_ver = max(cur_ver, erased_ver) if allow_recreate_tombstoned else cur_ver
        new_ver = base_ver + 1
        entry_id = str(uuid.uuid4())
        prior = cur_ver if cur_ver > 0 else None
        is_active = rev_iso is None
        try:
            self._conn.execute(
                """
                INSERT INTO agent.feedback_learning_entries (
                  tenant_id, entry_id, owner_user_id, workspace_id, scope, scope_id, entry_key,
                  version, intent, value_json, content_hash, active, prior_version,
                  source_task_id, evidence_id, reason, expires_at, priority, revoked_at
                ) VALUES (
                  %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
                  %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::timestamptz, %s, %s::timestamptz
                )
                """,
                (
                    tenant_id,
                    entry_id,
                    owner_user_id,
                    workspace_id,
                    scope.value,
                    scope_id,
                    key,
                    new_ver,
                    intent.value,
                    json.dumps(value),
                    digest,
                    is_active,
                    prior,
                    source_task_id,
                    evidence_id,
                    reason,
                    exp_iso,
                    int(priority),
                    rev_iso,
                ),
            )
        except Exception as exc:
            raise FeedbackError("CAS conflict writing feedback revision") from exc

        return FeedbackEntry(
            entry_id=entry_id,
            key=key,
            intent=intent,
            scope=scope,
            scope_id=scope_id,
            value=value,
            version=new_ver,
            provenance=FeedbackProvenance(tenant_id, owner_user_id, source_task_id, evidence_id, reason),
            active=is_active,
            content_hash=digest,
            prior_version=prior,
            expires_at=exp_iso,
            priority=int(priority),
            revoked_at=rev_iso,
        )

    def revoke(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scope: FeedbackScope,
        scope_id: str,
        key: str,
    ) -> int:
        """Marks all active revisions of a feedback key as revoked (revoked_at = now(), active = false)."""
        self.validate_scope_ownership(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scope=scope,
            scope_id=scope_id,
        )
        cur = self._conn.execute(
            """
            UPDATE agent.feedback_learning_entries
               SET active = false, revoked_at = now()
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND scope = %s AND scope_id = %s AND entry_key = %s
               AND revoked_at IS NULL
            """,
            (tenant_id, owner_user_id, workspace_id, scope.value, scope_id, key),
        )
        return int(getattr(cur, "rowcount", 0) or 0)

    def list_application_receipts(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = ["tenant_id = %s::uuid", "owner_user_id = %s::uuid"]
        params: list[Any] = [tenant_id, owner_user_id]
        if workspace_id is not None:
            clauses.append("workspace_id = %s::uuid")
            params.append(workspace_id)
        params.append(int(limit))
        where_sql = " AND ".join(clauses)
        rows = self._conn.execute(
            f"""
            SELECT receipt_id::text AS receipt_id,
                   entry_id::text AS entry_id,
                   entry_key,
                   entry_version,
                   scope,
                   scope_id,
                   consumer_task_id,
                   consumer_kind,
                   applied_at
              FROM agent.feedback_application_receipts
             WHERE {where_sql}
             ORDER BY applied_at DESC
             LIMIT %s
            """,
            tuple(params),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            if d.get("applied_at") is not None and not isinstance(d["applied_at"], str):
                d["applied_at"] = d["applied_at"].isoformat()
            out.append(d)
        return out

    def erase_feedback(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scope: FeedbackScope,
        scope_id: str,
        key: str,
        reason: str = "user_erasure",
    ) -> int:
        """Deletes feedback rows AND writes a durable tombstone so restore/replay cannot resurrect erased feedback."""
        self.validate_scope_ownership(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scope=scope,
            scope_id=scope_id,
        )
        max_row = self._conn.execute(
            """
            SELECT COALESCE(MAX(version), 0) AS max_ver
              FROM agent.feedback_learning_entries
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND scope = %s AND scope_id = %s AND entry_key = %s
            """,
            (tenant_id, owner_user_id, workspace_id, scope.value, scope_id, key),
        ).fetchone()
        erased_version = max(1, int(max_row["max_ver"]) if max_row is not None else 0)

        self._conn.execute(
            """
            DELETE FROM agent.feedback_learning_entries
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND scope = %s AND scope_id = %s AND entry_key = %s
            """,
            (tenant_id, owner_user_id, workspace_id, scope.value, scope_id, key),
        )
        self._conn.execute(
            """
            INSERT INTO agent.feedback_tombstones (
              tenant_id, scope, scope_id, entry_key, owner_user_id, workspace_id,
              erased_version, tombstone_reason, erased_at
            ) VALUES (
              %s::uuid, %s, %s, %s, %s::uuid, %s::uuid, %s, %s, now()
            )
            ON CONFLICT (tenant_id, scope, scope_id, entry_key) DO UPDATE
               SET erased_version = GREATEST(agent.feedback_tombstones.erased_version, EXCLUDED.erased_version),
                   tombstone_reason = EXCLUDED.tombstone_reason,
                   erased_at = now()
            """,
            (tenant_id, scope.value, scope_id, key, owner_user_id, workspace_id, erased_version, reason),
        )
        return erased_version

    def undo(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scope: FeedbackScope,
        scope_id: str,
        key: str,
        expected_version: int,
    ) -> FeedbackEntry | None:
        self.validate_scope_ownership(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scope=scope,
            scope_id=scope_id,
        )

        rows = self._conn.execute(
            """
            SELECT entry_id::text AS entry_id, version, intent, value_json, content_hash, active,
                   expires_at, priority, revoked_at
              FROM agent.feedback_learning_entries
             WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
               AND scope = %s AND scope_id = %s AND entry_key = %s
             ORDER BY version DESC
             LIMIT 2
            """,
            (tenant_id, owner_user_id, workspace_id, scope.value, scope_id, key),
        ).fetchall()
        if not rows:
            raise FeedbackError(f"no feedback entry found for {key!r}")
        latest = rows[0]
        if int(latest["version"]) != expected_version:
            raise FeedbackError(f"CAS mismatch on undo: expected {expected_version}, got {latest['version']}")

        new_ver = int(latest["version"]) + 1
        entry_id = str(uuid.uuid4())
        if len(rows) >= 2 and bool(rows[1]["active"]) and rows[1]["revoked_at"] is None:
            prev = rows[1]
            prev_exp = _iso_or_none(prev["expires_at"])
            prev_prio = int(prev["priority"])
            self._conn.execute(
                """
                INSERT INTO agent.feedback_learning_entries (
                  tenant_id, entry_id, owner_user_id, workspace_id, scope, scope_id, entry_key,
                  version, intent, value_json, content_hash, active, prior_version, reason,
                  expires_at, priority, revoked_at
                ) VALUES (
                  %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
                  %s, %s, %s::jsonb, %s, true, %s, 'undo_restore',
                  %s::timestamptz, %s, NULL
                )
                """,
                (
                    tenant_id,
                    entry_id,
                    owner_user_id,
                    workspace_id,
                    scope.value,
                    scope_id,
                    key,
                    new_ver,
                    str(prev["intent"]),
                    json.dumps(prev["value_json"]),
                    str(prev["content_hash"]),
                    int(latest["version"]),
                    prev_exp,
                    prev_prio,
                ),
            )
            return FeedbackEntry(
                entry_id=entry_id,
                key=key,
                intent=FeedbackIntent(str(prev["intent"])),
                scope=scope,
                scope_id=scope_id,
                value=prev["value_json"],
                version=new_ver,
                provenance=FeedbackProvenance(tenant_id, owner_user_id, reason="undo_restore"),
                active=True,
                content_hash=str(prev["content_hash"]),
                prior_version=int(latest["version"]),
                expires_at=prev_exp,
                priority=prev_prio,
                revoked_at=None,
            )

        self._conn.execute(
            """
            INSERT INTO agent.feedback_learning_entries (
              tenant_id, entry_id, owner_user_id, workspace_id, scope, scope_id, entry_key,
              version, intent, value_json, content_hash, active, prior_version, reason, revoked_at
            ) VALUES (
              %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s,
              %s, %s, NULL, '', false, %s, 'undo_revoke', now()
            )
            """,
            (
                tenant_id,
                entry_id,
                owner_user_id,
                workspace_id,
                scope.value,
                scope_id,
                key,
                new_ver,
                str(latest["intent"]),
                int(latest["version"]),
            ),
        )
        return None

    def _query_scope_entries(
        self,
        db_conn: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scopes: dict[FeedbackScope, str],
        hard_constraints: frozenset[str] = frozenset(),
    ) -> dict[str, FeedbackEntry]:
        resolved: dict[str, FeedbackEntry] = {}
        ordered_scopes = sorted(scopes.items(), key=lambda kv: _SCOPE_PRECEDENCE[kv[0]])
        for scope, scope_id in ordered_scopes:
            rows = db_conn.execute(
                """
                SELECT DISTINCT ON (e.entry_key)
                  e.entry_id::text AS entry_id, e.owner_user_id::text AS owner_user_id,
                  e.entry_key, e.version, e.intent, e.value_json, e.content_hash,
                  e.active, e.prior_version, e.source_task_id, e.evidence_id, e.reason,
                  e.expires_at, e.priority, e.revoked_at,
                  (e.expires_at IS NOT NULL AND e.expires_at <= now()) AS is_expired,
                  EXISTS (
                    SELECT 1 FROM agent.feedback_tombstones t
                     WHERE t.tenant_id = e.tenant_id
                       AND t.scope = e.scope
                       AND t.scope_id = e.scope_id
                       AND t.entry_key = e.entry_key
                       AND t.erased_version >= e.version
                  ) AS is_tombstoned
                  FROM agent.feedback_learning_entries e
                 WHERE e.tenant_id = %s::uuid AND e.owner_user_id = %s::uuid AND e.workspace_id = %s::uuid
                   AND e.scope = %s AND e.scope_id = %s
                 ORDER BY e.entry_key, e.version DESC
                """,
                (tenant_id, owner_user_id, workspace_id, scope.value, scope_id),
            ).fetchall()
            for r in rows:
                k = str(r["entry_key"])
                if k in hard_constraints:
                    resolved.pop(k, None)
                    continue
                if (
                    not bool(r["active"])
                    or r["revoked_at"] is not None
                    or bool(r["is_expired"])
                    or bool(r["is_tombstoned"])
                ):
                    resolved.pop(k, None)
                    continue
                resolved[k] = FeedbackEntry(
                    entry_id=str(r["entry_id"]),
                    key=k,
                    intent=FeedbackIntent(str(r["intent"])),
                    scope=scope,
                    scope_id=scope_id,
                    value=r["value_json"],
                    version=int(r["version"]),
                    provenance=FeedbackProvenance(
                        tenant_id,
                        str(r["owner_user_id"]),
                        r["source_task_id"],
                        r["evidence_id"],
                        str(r["reason"] or ""),
                    ),
                    active=True,
                    content_hash=str(r["content_hash"]),
                    prior_version=r["prior_version"],
                    expires_at=_iso_or_none(r["expires_at"]),
                    priority=int(r["priority"]),
                    revoked_at=_iso_or_none(r["revoked_at"]),
                )
        # Order deterministically by scope precedence descending, then priority descending, then key ascending
        ordered_items = sorted(
            resolved.items(),
            key=lambda kv: (-_SCOPE_PRECEDENCE[kv[1].scope], -kv[1].priority, kv[0]),
        )
        return dict(ordered_items)

    def resolve_deterministic(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scopes: dict[FeedbackScope, str],
    ) -> dict[str, FeedbackEntry]:
        return self._query_scope_entries(
            self._conn,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scopes=scopes,
        )

    def resolve_effective_feedback(
        self,
        conn: Any = None,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        user_id: str,
        project_id: str | None = None,
        watch_id: str | None = None,
        task_id: str | None = None,
        consumer_task_id: str,
        consumer_kind: str = "runtime",
        hard_constraints: Sequence[str] | set[str] | frozenset[str] = (),
    ) -> dict[str, FeedbackEntry]:
        """Typed read port for Runtime and CAMP-C: validates scopes, enforces precedence/priority/hard_constraints, and writes durable audit receipts."""
        db_conn = conn if conn is not None else self._conn
        if consumer_kind not in _VALID_CONSUMER_KINDS:
            raise FeedbackError(f"invalid consumer_kind: {consumer_kind!r}")
        if not consumer_task_id or not consumer_task_id.strip():
            raise FeedbackError("consumer_task_id must be non-empty")

        scopes: dict[FeedbackScope, str] = {
            FeedbackScope.USER: user_id,
            FeedbackScope.WORKSPACE: workspace_id,
        }
        if project_id is not None:
            scopes[FeedbackScope.PROJECT] = project_id
        if watch_id is not None:
            scopes[FeedbackScope.WATCH] = watch_id
        if task_id is not None:
            scopes[FeedbackScope.TASK] = task_id

        for scope, scope_id in scopes.items():
            self.validate_scope_ownership(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                scope=scope,
                scope_id=scope_id,
                conn=db_conn,
            )

        constraint_set = frozenset(str(c).strip() for c in hard_constraints if str(c).strip())
        resolved = self._query_scope_entries(
            db_conn,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scopes=scopes,
            hard_constraints=constraint_set,
        )

        for entry in resolved.values():
            db_conn.execute(
                """
                INSERT INTO agent.feedback_application_receipts (
                  tenant_id, receipt_id, owner_user_id, workspace_id,
                  entry_id, entry_key, entry_version, scope, scope_id,
                  consumer_task_id, consumer_kind
                ) VALUES (
                  %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                  %s::uuid, %s, %s, %s, %s,
                  %s, %s
                )
                """,
                (
                    tenant_id,
                    str(uuid.uuid4()),
                    owner_user_id,
                    workspace_id,
                    entry.entry_id,
                    entry.key,
                    entry.version,
                    entry.scope.value,
                    entry.scope_id,
                    consumer_task_id,
                    consumer_kind,
                ),
            )

        return resolved
